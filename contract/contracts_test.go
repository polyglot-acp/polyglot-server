package contract_test

import (
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/contract/runner"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

// GatewayContracts defines real-defect contracts exercised end-to-end against
// the assembled HTTP/WebSocket front door (server.New -> /v1/pair -> /v1/ws).
var GatewayContracts = []runner.GatewayContract{
	{
		ID:          "PR21-oversize-auto-resubscribe-circuit-breaker",
		IncidentRef: "PR #21 (with PR #23 explicit manual vs auto trigger semantics on main)",
		Invariant: "Repeated oversized inbound frames after auto-resubscribe trip a per-node circuit breaker without affecting other nodes; " +
			"auto subscribes stay paused with error auto_resubscribe_paused, missing/unknown triggers return invalid_payload, " +
			"and only explicit manual subscribe or >=5m stable uptime clears the breaker.",
		Steps: []runner.GatewayStep{
			// 1. Pair and connect client, target node, and healthy sibling node.
			{Kind: runner.StepConnect, Peer: "client", Role: auth.RoleClient},
			{Kind: runner.StepConnect, Peer: "nodeA", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeA", MsgType: protocol.TypeNodeRegister, NodeID: "node-oversize", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-oversize", Name: "Oversize Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "registered"},

			{Kind: runner.StepConnect, Peer: "nodeB", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeB", MsgType: protocol.TypeNodeRegister, NodeID: "node-healthy", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-healthy", Name: "Healthy Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeB", ExpectType: protocol.TypeAck, ExpectNodeID: "node-healthy", ExpectDetail: "registered"},

			// 2. Client subscribes manually to both nodes.
			{Kind: runner.StepSend, Peer: "client", MsgType: protocol.TypeSessionSubscribe, NodeID: "node-oversize", Payload: protocol.SessionSubscribePayload{
				NodeID: "node-oversize", SessionID: "sess-oversize", Trigger: protocol.SubscribeTriggerManual,
			}},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "subscribed"},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-oversize", ExpectTrigger: protocol.SubscribeTriggerManual},

			{Kind: runner.StepSend, Peer: "client", MsgType: protocol.TypeSessionSubscribe, NodeID: "node-healthy", Payload: protocol.SessionSubscribePayload{
				NodeID: "node-healthy", SessionID: "sess-healthy", Trigger: protocol.SubscribeTriggerManual,
			}},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeAck, ExpectNodeID: "node-healthy", ExpectDetail: "subscribed"},
			{Kind: runner.StepExpect, Peer: "nodeB", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-healthy", ExpectTrigger: protocol.SubscribeTriggerManual},

			// 3. Initial oversized disconnect preserves subscriptions; reconnect #1 triggers auto-resubscribe.
			{Kind: runner.StepSendOversized, Peer: "nodeA", NodeID: "node-oversize", SizeBytes: hub.DefaultMaxMessageSize + 64},
			{Kind: runner.StepConnect, Peer: "nodeA", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeA", MsgType: protocol.TypeNodeRegister, NodeID: "node-oversize", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-oversize", Name: "Oversize Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "registered"},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-oversize", ExpectTrigger: protocol.SubscribeTriggerAuto},

			// 4. Oversized disconnect #1 after auto-resubscribe (hits=1); reconnect #2 still auto-resubscribes.
			{Kind: runner.StepSendOversized, Peer: "nodeA", NodeID: "node-oversize", SizeBytes: hub.DefaultMaxMessageSize + 64},
			{Kind: runner.StepConnect, Peer: "nodeA", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeA", MsgType: protocol.TypeNodeRegister, NodeID: "node-oversize", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-oversize", Name: "Oversize Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "registered"},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-oversize", ExpectTrigger: protocol.SubscribeTriggerAuto},

			// 5. Oversized disconnect #2 after auto-resubscribe (hits=2 -> breaker trips).
			{Kind: runner.StepSendOversized, Peer: "nodeA", NodeID: "node-oversize", SizeBytes: hub.DefaultMaxMessageSize + 64},

			// 6. Reconnect #3: node registers cleanly, auto-resubscribe is suppressed, client gets auto_resubscribe_paused.
			{Kind: runner.StepConnect, Peer: "nodeA", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeA", MsgType: protocol.TypeNodeRegister, NodeID: "node-oversize", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-oversize", Name: "Oversize Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "registered"},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeError, ExpectNodeID: "node-oversize", ExpectCode: "auto_resubscribe_paused"},
			{Kind: runner.StepAssertNoEnvelope, Peer: "nodeA", NodeID: "node-oversize", ForbiddenType: protocol.TypeSessionSubscribe},

			// 7. Healthy sibling node is completely unaffected by node-oversize's tripped breaker.
			{Kind: runner.StepConnect, Peer: "nodeB", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeB", MsgType: protocol.TypeNodeRegister, NodeID: "node-healthy", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-healthy", Name: "Healthy Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeB", ExpectType: protocol.TypeAck, ExpectNodeID: "node-healthy", ExpectDetail: "registered"},
			{Kind: runner.StepExpect, Peer: "nodeB", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-healthy", ExpectTrigger: protocol.SubscribeTriggerAuto},

			// 8. PR #23 trigger enforcement while tripped: missing/unknown -> invalid_payload; auto -> stays paused.
			{Kind: runner.StepSend, Peer: "client", MsgType: protocol.TypeSessionSubscribe, NodeID: "node-oversize", Payload: protocol.SessionSubscribePayload{
				NodeID: "node-oversize", SessionID: "sess-oversize",
			}},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeError, ExpectCode: "invalid_payload"},

			{Kind: runner.StepSend, Peer: "client", MsgType: protocol.TypeSessionSubscribe, NodeID: "node-oversize", Payload: protocol.SessionSubscribePayload{
				NodeID: "node-oversize", SessionID: "sess-oversize", Trigger: "bogus",
			}},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeError, ExpectCode: "invalid_payload"},

			{Kind: runner.StepSend, Peer: "client", MsgType: protocol.TypeSessionSubscribe, NodeID: "node-oversize", Payload: protocol.SessionSubscribePayload{
				NodeID: "node-oversize", SessionID: "sess-oversize", Trigger: protocol.SubscribeTriggerAuto,
			}},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeError, ExpectNodeID: "node-oversize", ExpectCode: "auto_resubscribe_paused"},
			{Kind: runner.StepAssertNoEnvelope, Peer: "nodeA", NodeID: "node-oversize", ForbiddenType: protocol.TypeSessionSubscribe},

			// 9. Stable uptime (>=5m) + heartbeat clears the tripped breaker so auto subscribe resumes cleanly.
			{Kind: runner.StepAdvanceClock, Advance: 6 * time.Minute},
			{Kind: runner.StepSend, Peer: "nodeA", MsgType: protocol.TypeNodeHeartbeat, NodeID: "node-oversize", Payload: protocol.NodeHeartbeatPayload{
				NodeID: "node-oversize", Status: "online",
			}},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeNodeHeartbeat, ExpectNodeID: "node-oversize"},
			{Kind: runner.StepSend, Peer: "client", MsgType: protocol.TypeSessionSubscribe, NodeID: "node-oversize", Payload: protocol.SessionSubscribePayload{
				NodeID: "node-oversize", SessionID: "sess-oversize", Trigger: protocol.SubscribeTriggerAuto,
			}},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "subscribed"},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-oversize", ExpectTrigger: protocol.SubscribeTriggerAuto},

			// 10. Trip again, then confirm explicit manual subscribe immediately resets the breaker.
			{Kind: runner.StepSendOversized, Peer: "nodeA", NodeID: "node-oversize", SizeBytes: hub.DefaultMaxMessageSize + 64},
			{Kind: runner.StepConnect, Peer: "nodeA", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeA", MsgType: protocol.TypeNodeRegister, NodeID: "node-oversize", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-oversize", Name: "Oversize Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "registered"},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-oversize", ExpectTrigger: protocol.SubscribeTriggerAuto},
			{Kind: runner.StepSendOversized, Peer: "nodeA", NodeID: "node-oversize", SizeBytes: hub.DefaultMaxMessageSize + 64},
			{Kind: runner.StepConnect, Peer: "nodeA", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeA", MsgType: protocol.TypeNodeRegister, NodeID: "node-oversize", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-oversize", Name: "Oversize Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "registered"},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-oversize", ExpectTrigger: protocol.SubscribeTriggerAuto},
			{Kind: runner.StepSendOversized, Peer: "nodeA", NodeID: "node-oversize", SizeBytes: hub.DefaultMaxMessageSize + 64},
			{Kind: runner.StepConnect, Peer: "nodeA", Role: auth.RoleNode},
			{Kind: runner.StepSend, Peer: "nodeA", MsgType: protocol.TypeNodeRegister, NodeID: "node-oversize", Payload: protocol.NodeRegisterPayload{
				NodeID: "node-oversize", Name: "Oversize Node", Kind: "desktop",
			}},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "registered"},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeError, ExpectNodeID: "node-oversize", ExpectCode: "auto_resubscribe_paused"},

			{Kind: runner.StepSend, Peer: "client", MsgType: protocol.TypeSessionSubscribe, NodeID: "node-oversize", Payload: protocol.SessionSubscribePayload{
				NodeID: "node-oversize", SessionID: "sess-oversize", Trigger: protocol.SubscribeTriggerManual,
			}},
			{Kind: runner.StepExpect, Peer: "client", ExpectType: protocol.TypeAck, ExpectNodeID: "node-oversize", ExpectDetail: "subscribed"},
			{Kind: runner.StepExpect, Peer: "nodeA", ExpectType: protocol.TypeSessionSubscribe, ExpectNodeID: "node-oversize", ExpectTrigger: protocol.SubscribeTriggerManual},
		},
	},
}

// SidecarContracts defines real-defect contracts exercised against the real ext/acpdsidecar.Bridge
// over local WebSocket and AF_UNIX UDS listeners.
var SidecarContracts = []runner.SidecarContract{
	{
		ID:          "PR22-backoff-requires-stable-business-progress",
		IncidentRef: "PR #22",
		Invariant: "Sidecar reconnect backoff must escalate on control-only or short-lived sessions and refill to 100ms " +
			"only after confirmed business progress AND >=60s stable connection uptime.",
		Transport:         runner.SidecarTransportWS,
		NodeID:            "acpd-backoff",
		MaxFrameBytes:     4096,
		BackoffResetDelay: 60 * time.Second,
		Sessions: []runner.SidecarSession{
			// 1. Register + heartbeat across 65s with NO business traffic -> no refill (sleeps 100ms, next=200ms).
			{Steps: []runner.SidecarStep{
				{Kind: runner.SidecarRegister},
				{Kind: runner.SidecarHeartbeat},
				{Kind: runner.SidecarAdvanceClock, Advance: 65 * time.Second},
				{Kind: runner.SidecarClose},
			}},
			// 2. Confirmed business delta but only 10s (<60s) uptime -> no refill (sleeps 200ms, next=400ms).
			{Steps: []runner.SidecarStep{
				{Kind: runner.SidecarRegister},
				{Kind: runner.SidecarDelta, SessionID: "sess-1", Seq: 1},
				{Kind: runner.SidecarAdvanceClock, Advance: 10 * time.Second},
				{Kind: runner.SidecarClose},
			}},
			// 3. Confirmed business delta AND 65s (>=60s) uptime -> refills to 100ms.
			{Steps: []runner.SidecarStep{
				{Kind: runner.SidecarRegister},
				{Kind: runner.SidecarDelta, SessionID: "sess-1", Seq: 2},
				{Kind: runner.SidecarAdvanceClock, Advance: 65 * time.Second},
				{Kind: runner.SidecarClose},
			}},
		},
		ExpectedBackoffs: []time.Duration{
			100 * time.Millisecond,
			200 * time.Millisecond,
			100 * time.Millisecond,
		},
	},
	{
		ID:          "PR22-local-read-limit-never-refills-backoff-uds",
		IncidentRef: "PR #22",
		Invariant: "Exceeding the local UDS read limit must never refill bridge backoff even after earlier business progress " +
			"and >=60s uptime, and must surface frame size limit exceeded in bridge status.",
		Transport:         runner.SidecarTransportUDS,
		NodeID:            "acpd-readlimit-uds",
		MaxFrameBytes:     4096,
		BackoffResetDelay: 60 * time.Second,
		Sessions: []runner.SidecarSession{
			// 1. Control-only disconnect advances backoff from 100ms -> 200ms.
			{Steps: []runner.SidecarStep{
				{Kind: runner.SidecarRegister},
				{Kind: runner.SidecarClose},
			}},
			// 2. Business progress + 65s uptime, then oversized inbound frame -> must keep 200ms backoff (no refill).
			{Steps: []runner.SidecarStep{
				{Kind: runner.SidecarRegister},
				{Kind: runner.SidecarDelta, SessionID: "sess-1", Seq: 1},
				{Kind: runner.SidecarAdvanceClock, Advance: 65 * time.Second},
				{Kind: runner.SidecarSendOversized, SizeBytes: 6000},
			}},
		},
		ExpectedBackoffs: []time.Duration{
			100 * time.Millisecond,
			200 * time.Millisecond,
		},
		ExpectedLastErrorPart: "frame size limit exceeded",
	},
	{
		ID:          "PR22-local-read-limit-never-refills-backoff-ws",
		IncidentRef: "PR #22",
		Invariant: "Exceeding the local WS SetReadLimit must never refill bridge backoff even after earlier business progress " +
			"and >=60s uptime, and must surface frame size limit exceeded in bridge status.",
		Transport:         runner.SidecarTransportWS,
		NodeID:            "acpd-readlimit-ws",
		MaxFrameBytes:     4096,
		BackoffResetDelay: 60 * time.Second,
		Sessions: []runner.SidecarSession{
			{Steps: []runner.SidecarStep{
				{Kind: runner.SidecarRegister},
				{Kind: runner.SidecarClose},
			}},
			{Steps: []runner.SidecarStep{
				{Kind: runner.SidecarRegister},
				{Kind: runner.SidecarDelta, SessionID: "sess-1", Seq: 1},
				{Kind: runner.SidecarAdvanceClock, Advance: 65 * time.Second},
				{Kind: runner.SidecarSendOversized, SizeBytes: 6000},
			}},
		},
		ExpectedBackoffs: []time.Duration{
			100 * time.Millisecond,
			200 * time.Millisecond,
		},
		ExpectedLastErrorPart: "frame size limit exceeded",
	},
	{
		ID:          "PR22-outbound-oversize-dropped-without-closing",
		IncidentRef: "PR #22",
		Invariant: "Outbound frames exceeding the sidecar transport cap must be dropped without closing the connection, " +
			"returning correlated error payload_too_large to the requester while subsequent normal frames succeed.",
		Transport:     runner.SidecarTransportUDS,
		NodeID:        "acpd-outbound-cap",
		MaxFrameBytes: 4096,
		Sessions: []runner.SidecarSession{
			{Steps: []runner.SidecarStep{
				{Kind: runner.SidecarRegister},
				{Kind: runner.SidecarClientPrompt, PromptBytes: 6000, ExpectErrorCode: "payload_too_large"},
				{Kind: runner.SidecarClientPrompt, PromptBytes: 64},
			}},
		},
	},
}

func TestGatewayContracts(t *testing.T) {
	for _, c := range GatewayContracts {
		t.Run(c.ID, func(t *testing.T) {
			runner.RunGateway(t, c)
		})
	}
}

func TestSidecarContracts(t *testing.T) {
	for _, c := range SidecarContracts {
		t.Run(c.ID, func(t *testing.T) {
			runner.RunSidecar(t, c)
		})
	}
}
