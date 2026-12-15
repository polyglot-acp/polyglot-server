package hub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestHubSyncFromSeqDeltaReplayAndPromptIdempotency(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Node A", auth.RoleNode)
	_, clientWS := th.pairAndDial("Client B", auth.RoleClient)

	registerNode(t, nodeWS, "node-sync", "Node A", []protocol.SessionSummary{
		{ID: "sess-1", Title: "Sync Test", WorkspacePath: "/repo", AgentID: "agy", Status: "running"},
	})

	// Node emits 3 sequential deltas (seq 1, 2, 3) into Hub's sync ring buffer.
	for seq := int64(1); seq <= 3; seq++ {
		deltaEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
			NodeID:    "node-sync",
			SessionID: "sess-1",
			Seq:       seq,
			Ops: []protocol.TranscriptDeltaOp{
				{Op: "text_append", EntryID: "e1", Field: "text", Delta: "chunk"},
			},
		})
		deltaEnv.NodeID = "node-sync"
		writeEnvelope(t, nodeWS, deltaEnv)
	}

	// Synchronize briefly by issuing a heartbeat on nodeWS so all 3 deltas are processed by Hub.
	hbEnv, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{NodeID: "node-sync"})
	writeEnvelope(t, nodeWS, hbEnv)
	_ = readUntilType(t, nodeWS, protocol.TypeNodeHeartbeat)

	// 1. Client reconnects with fromSeq=1 -> Hub replays seq 2 and seq 3 directly from cache!
	fromSeq := int64(1)
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-sync",
		SessionID: "sess-1",
		FromSeq:   &fromSeq,
	})
	writeEnvelope(t, clientWS, subEnv)

	ack := readUntilType(t, clientWS, protocol.TypeAck)
	if ack.CorrelationID != subEnv.ID {
		t.Fatalf("ack correlationId = %q, want %q", ack.CorrelationID, subEnv.ID)
	}
	ackPayload, err := protocol.DecodePayload[protocol.AckPayload](ack)
	if err != nil || ackPayload.Detail != "replayed" {
		t.Fatalf("expected ack detail=replayed, got %+v (err=%v)", ackPayload, err)
	}

	d2 := readUntilType(t, clientWS, protocol.TypeSessionDelta)
	d3 := readUntilType(t, clientWS, protocol.TypeSessionDelta)
	p2, _ := protocol.DecodePayload[protocol.SessionDeltaPayload](d2)
	p3, _ := protocol.DecodePayload[protocol.SessionDeltaPayload](d3)
	if p2.Seq != 2 || p3.Seq != 3 {
		t.Fatalf("replayed seqs = [%d, %d], want [2, 3]", p2.Seq, p3.Seq)
	}

	// 2. Client sends prompt with clientMessageId twice -> first reaches Node, second gets ack(duplicate_ignored).
	prompt1, _ := protocol.NewEnvelope(protocol.TypePromptSend, protocol.SessionPromptPayload{
		NodeID:          "node-sync",
		SessionID:       "sess-1",
		Prompt:          "Deploy safely",
		ClientMessageID: "cmid-42",
	})
	writeEnvelope(t, clientWS, prompt1)
	fwd := readUntilType(t, nodeWS, protocol.TypePromptSend)
	if fwd.CorrelationID != prompt1.ID {
		t.Fatalf("expected prompt1 forwarded to node, got corr=%q", fwd.CorrelationID)
	}

	prompt2, _ := protocol.NewEnvelope(protocol.TypePromptSend, protocol.SessionPromptPayload{
		NodeID:          "node-sync",
		SessionID:       "sess-1",
		Prompt:          "Deploy safely",
		ClientMessageID: "cmid-42",
	})
	writeEnvelope(t, clientWS, prompt2)
	dupAck := readUntilType(t, clientWS, protocol.TypeAck)
	dupPayload, _ := protocol.DecodePayload[protocol.AckPayload](dupAck)
	if dupAck.CorrelationID != prompt2.ID || dupPayload.Detail != "duplicate_ignored" {
		t.Fatalf("expected duplicate_ignored ack for retry, got corr=%q payload=%+v", dupAck.CorrelationID, dupPayload)
	}
}

func TestHubPaginationRPCRelayAndInventoryCounts(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Node Pager", auth.RoleNode)
	_, clientWS := th.pairAndDial("Client Pager", auth.RoleClient)

	registerNode(t, nodeWS, "node-page", "Node Pager", []protocol.SessionSummary{
		{ID: "sess-a", Title: "Recent A", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"},
	})
	// Registration immediately fans out the node's initial inventory snapshot.
	_ = readUntilType(t, clientWS, protocol.TypeNodeInventory)

	// 1. Node publishes capped node.inventory with totalSessionCount=120, hasMoreSessions=true.
	total := 120
	invEnv, _ := protocol.NewEnvelope(protocol.TypeNodeInventory, protocol.NodeInventoryPayload{
		NodeID:            "node-page",
		Projects:          []protocol.ProjectSummary{},
		Sessions:          []protocol.SessionSummary{{ID: "sess-a", Title: "Recent A", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"}},
		TotalSessionCount: &total,
		HasMoreSessions:   true,
	})
	invEnv.NodeID = "node-page"
	writeEnvelope(t, nodeWS, invEnv)

	invFwd := readUntilType(t, clientWS, protocol.TypeNodeInventory)
	invPayload, err := protocol.DecodePayload[protocol.NodeInventoryPayload](invFwd)
	if err != nil || invPayload.TotalSessionCount == nil || *invPayload.TotalSessionCount != 120 || !invPayload.HasMoreSessions {
		t.Fatalf("expected capped inventory metadata forwarded, got %+v (err=%v)", invPayload, err)
	}

	nodes := th.hub.ListNodes()
	if len(nodes) != 1 || nodes[0].TotalSessionCount != 120 || !nodes[0].HasMoreSessions {
		t.Fatalf("ListNodes() did not retain pagination metadata: %+v", nodes)
	}

	// 2. Client sends session.subscribe with tailLimit=50 -> Hub forwards tailLimit intact to Node.
	tail := 50
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-page",
		SessionID: "sess-a",
		TailLimit: &tail,
	})
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)

	subFwd := readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)
	subPayload, err := protocol.DecodePayload[protocol.SessionSubscribePayload](subFwd)
	if err != nil || subPayload.TailLimit == nil || *subPayload.TailLimit != 50 {
		t.Fatalf("expected tailLimit=50 forwarded to node, got %+v (err=%v)", subPayload, err)
	}

	// 3. Client sends session.entries.page -> Hub relays correlated RPC to Node and routes ack back to Client.
	before := 40
	pageReq, _ := protocol.NewEnvelope(protocol.TypeSessionEntriesPage, protocol.SessionEntriesPagePayload{
		NodeID:    "node-page",
		SessionID: "sess-a",
		BeforeSeq: &before,
		Limit:     25,
	})
	writeEnvelope(t, clientWS, pageReq)

	pageFwd := readUntilType(t, nodeWS, protocol.TypeSessionEntriesPage)
	if pageFwd.CorrelationID != pageReq.ID {
		t.Fatalf("session.entries.page corr=%q, want %q", pageFwd.CorrelationID, pageReq.ID)
	}
	pageReply, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":            true,
		"sessionId":     "sess-a",
		"entries":       []any{},
		"hasMoreBefore": false,
	})
	pageReply.CorrelationID = pageFwd.CorrelationID
	pageReply.NodeID = "node-page"
	writeEnvelope(t, nodeWS, pageReply)

	clientPageAck := readUntilType(t, clientWS, protocol.TypeAck)
	if clientPageAck.CorrelationID != pageReq.ID {
		t.Fatalf("client page ack corr=%q, want %q", clientPageAck.CorrelationID, pageReq.ID)
	}

	// 4. Client sends node.sessions.list -> Hub relays correlated RPC to Node and routes ack back to Client.
	listReq, _ := protocol.NewEnvelope(protocol.TypeNodeSessionsList, protocol.NodeSessionsListPayload{
		NodeID: "node-page",
		Limit:  30,
		Offset: 50,
	})
	writeEnvelope(t, clientWS, listReq)

	listFwd := readUntilType(t, nodeWS, protocol.TypeNodeSessionsList)
	if listFwd.CorrelationID != listReq.ID {
		t.Fatalf("node.sessions.list corr=%q, want %q", listFwd.CorrelationID, listReq.ID)
	}
	listReply, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":         true,
		"sessions":   []any{},
		"totalCount": 120,
		"hasMore":    true,
	})
	listReply.CorrelationID = listFwd.CorrelationID
	listReply.NodeID = "node-page"
	writeEnvelope(t, nodeWS, listReply)

	clientListAck := readUntilType(t, clientWS, protocol.TypeAck)
	if clientListAck.CorrelationID != listReq.ID {
		t.Fatalf("client list ack corr=%q, want %q", clientListAck.CorrelationID, listReq.ID)
	}
}

func TestHubInitialPushAndSessionCreatePreferences(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Node Caps", auth.RoleNode)
	_, earlyClientWS := th.pairAndDial("Early Client", auth.RoleClient)

	modelOpt := json.RawMessage(`{"id":"model","name":"Model","category":"model","currentValue":"gemini-4-neon","options":[{"value":"gemini-4-neon","name":"Gemini 4 Neon"}]}`)
	thoughtOpt := json.RawMessage(`{"id":"thought_level","name":"Effort","category":"thought_level","currentValue":"high","options":[{"value":"low","name":"Low"},{"value":"high","name":"High"}]}`)

	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID: "node-caps",
		Name:   "MacBook Pro",
		Kind:   "desktop",
		Agents: []protocol.AgentDescriptor{
			{
				ID:           "agy",
				Name:         "Antigravity",
				ProviderKind: "antigravity",
				Installed:    true,
				AuthStatus:   "signed_in",
				ConfigOptions: []json.RawMessage{
					modelOpt,
					thoughtOpt,
				},
				ModelConfigOptions: map[string][]json.RawMessage{
					"gemini-4-neon": {thoughtOpt},
				},
			},
		},
		Projects: []protocol.ProjectSummary{},
		Sessions: []protocol.SessionSummary{},
	})
	regEnv.NodeID = "node-caps"
	writeEnvelope(t, nodeWS, regEnv)
	_ = readUntilType(t, nodeWS, protocol.TypeAck)

	// 1. Early connected client receives node.inventory automatically on node.register.
	earlyInvEnv := readUntilType(t, earlyClientWS, protocol.TypeNodeInventory)
	earlyInv, err := protocol.DecodePayload[protocol.NodeInventoryPayload](earlyInvEnv)
	if err != nil || len(earlyInv.Agents) != 1 || len(earlyInv.Agents[0].ConfigOptions) != 2 || len(earlyInv.Agents[0].ModelConfigOptions["gemini-4-neon"]) != 1 {
		t.Fatalf("early client did not receive agent configOptions on register: %+v err=%v", earlyInv, err)
	}

	// 2. Late/reconnecting client receives node.presence + node.inventory immediately upon connect.
	_, lateClientWS := th.pairAndDial("Late Client", auth.RoleClient)
	latePresence := readUntilType(t, lateClientWS, protocol.TypeNodePresence)
	if latePresence.Type != protocol.TypeNodePresence {
		t.Fatalf("expected initial node.presence, got %q", latePresence.Type)
	}
	lateInvEnv := readUntilType(t, lateClientWS, protocol.TypeNodeInventory)
	lateInv, err := protocol.DecodePayload[protocol.NodeInventoryPayload](lateInvEnv)
	if err != nil || lateInv.NodeID != "node-caps" || len(lateInv.Agents) != 1 || len(lateInv.Agents[0].ConfigOptions) != 2 {
		t.Fatalf("late client did not receive cached node.inventory on connect: %+v err=%v", lateInv, err)
	}

	// 3. session.create forwards modelId / thoughtLevel / modeId intact to the node.
	agentID := "agy"
	modelID := "gemini-4-neon"
	thought := "high"
	modeID := "bypass-permissions"
	createEnv, _ := protocol.NewEnvelope(protocol.TypeSessionCreate, protocol.SessionCreatePayload{
		NodeID:       "node-caps",
		AgentID:      &agentID,
		ModelID:      &modelID,
		ThoughtLevel: &thought,
		ModeID:       &modeID,
	})
	createEnv.NodeID = "node-caps"
	writeEnvelope(t, lateClientWS, createEnv)

	nodeCreateEnv := readUntilType(t, nodeWS, protocol.TypeSessionCreate)
	nodeCreate, err := protocol.DecodePayload[protocol.SessionCreatePayload](nodeCreateEnv)
	if err != nil ||
		nodeCreate.ModelID == nil || *nodeCreate.ModelID != "gemini-4-neon" ||
		nodeCreate.ThoughtLevel == nil || *nodeCreate.ThoughtLevel != "high" ||
		nodeCreate.ModeID == nil || *nodeCreate.ModeID != "bypass-permissions" {
		t.Fatalf("session.create preferences not forwarded intact: %+v err=%v", nodeCreate, err)
	}
}

func TestHubUnsubscribeInvalidatesDeltaCacheAndResumesNodeRelay(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Node Resume", auth.RoleNode)
	_, client1WS := th.pairAndDial("Client 1", auth.RoleClient)

	registerNode(t, nodeWS, "node-resume", "Node Resume", []protocol.SessionSummary{
		{ID: "sess-1", Title: "Resume Test", WorkspacePath: "/repo", AgentID: "agy", Status: "running"},
	})

	// 1. Client subscribes and Node streams delta seq 1.
	sub1, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-resume",
		SessionID: "sess-1",
	})
	writeEnvelope(t, client1WS, sub1)
	_ = readUntilType(t, client1WS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	delta1, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		NodeID:    "node-resume",
		SessionID: "sess-1",
		Seq:       1,
		Ops:       []protocol.TranscriptDeltaOp{{Op: "text_append", EntryID: "e1", Field: "text", Delta: "a"}},
	})
	delta1.NodeID = "node-resume"
	writeEnvelope(t, nodeWS, delta1)
	_ = readUntilType(t, client1WS, protocol.TypeSessionDelta)

	// 2. Last subscriber disconnects -> Hub sends session.unsubscribe to Node and invalidates deltaCache.
	_ = client1WS.Close(websocket.StatusNormalClosure, "brief disconnect")
	unsubEnv := readUntilType(t, nodeWS, protocol.TypeSessionUnsubscribe)
	unsubPayload, err := protocol.DecodePayload[protocol.SessionUnsubscribePayload](unsubEnv)
	if err != nil || unsubPayload.SessionID != "sess-1" {
		t.Fatalf("expected session.unsubscribe for sess-1, got %+v err=%v", unsubPayload, err)
	}

	// Simulate an in-flight delta emitted by Node right before processing session.unsubscribe.
	inflightDelta, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		NodeID:    "node-resume",
		SessionID: "sess-1",
		Seq:       2,
		Ops:       []protocol.TranscriptDeltaOp{{Op: "text_append", EntryID: "e1", Field: "text", Delta: "b"}},
	})
	inflightDelta.NodeID = "node-resume"
	writeEnvelope(t, nodeWS, inflightDelta)
	hbEnv, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{NodeID: "node-resume"})
	writeEnvelope(t, nodeWS, hbEnv)
	_ = readUntilType(t, nodeWS, protocol.TypeNodeHeartbeat)

	// 3. Reconnected client subscribes with fromSeq=1 -> Hub MUST forward session.subscribe to Node
	// instead of short-circuiting from stale cache while the Node stopped relaying.
	_, client2WS := th.pairAndDial("Client 2", auth.RoleClient)
	fromSeq := int64(1)
	sub2, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-resume",
		SessionID: "sess-1",
		FromSeq:   &fromSeq,
	})
	writeEnvelope(t, client2WS, sub2)

	ack2 := readUntilType(t, client2WS, protocol.TypeAck)
	ack2Payload, err := protocol.DecodePayload[protocol.AckPayload](ack2)
	if err != nil || ack2Payload.Detail != "subscribed" {
		t.Fatalf("expected ack detail=subscribed after node unsubscribe, got %+v err=%v", ack2Payload, err)
	}

	fwdSub := readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)
	fwdPayload, err := protocol.DecodePayload[protocol.SessionSubscribePayload](fwdSub)
	if err != nil || fwdPayload.SessionID != "sess-1" || fwdPayload.FromSeq == nil || *fwdPayload.FromSeq != 1 {
		t.Fatalf("expected forwarded session.subscribe(fromSeq=1) to node, got %+v err=%v", fwdPayload, err)
	}
}

func TestHubReplacedNodeRegisterResubscribesActiveSessions(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	code, err := th.store.GeneratePairingCode(5*time.Minute, "Node Replace")
	if err != nil {
		t.Fatalf("GeneratePairingCode error = %v", err)
	}
	_, nodeToken, err := th.store.RedeemPairingCode(code.Code, "Node Replace", auth.RoleNode)
	if err != nil {
		t.Fatalf("RedeemPairingCode error = %v", err)
	}

	dialNode := func() *websocket.Conn {
		wsURL := "ws" + strings.TrimPrefix(th.srv.URL, "http") + "/v1/ws"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws, _, dialErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + nodeToken}},
		})
		if dialErr != nil {
			t.Fatalf("websocket.Dial(node) error = %v", dialErr)
		}
		t.Cleanup(func() { _ = ws.CloseNow() })
		return ws
	}

	nodeWS1 := dialNode()
	_, clientWS := th.pairAndDial("Client Sub", auth.RoleClient)

	registerNode(t, nodeWS1, "node-replace", "Node Replace", []protocol.SessionSummary{
		{ID: "sess-active", Title: "Active", WorkspacePath: "/repo", AgentID: "agy", Status: "running"},
	})

	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-replace",
		SessionID: "sess-active",
	})
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS1, protocol.TypeSessionSubscribe)

	// Same device reconnects before old socket disconnects -> replaces old node peer.
	nodeWS2 := dialNode()
	registerNode(t, nodeWS2, "node-replace", "Node Replace", []protocol.SessionSummary{
		{ID: "sess-active", Title: "Active", WorkspacePath: "/repo", AgentID: "agy", Status: "running"},
	})

	resubEnv := readUntilType(t, nodeWS2, protocol.TypeSessionSubscribe)
	resubPayload, err := protocol.DecodePayload[protocol.SessionSubscribePayload](resubEnv)
	if err != nil || resubPayload.SessionID != "sess-active" {
		t.Fatalf("expected replaced node to receive session.subscribe for sess-active, got %+v err=%v", resubPayload, err)
	}
}
