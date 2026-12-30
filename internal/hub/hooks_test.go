package hub_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

type stubHookRunner struct {
	hub.BaseHookRunner
	id             string
	enabled        bool
	subs           []protocol.HookSubscription
	onSessionStart func(context.Context, hub.SessionStartHookContext) (hub.SessionStartHookResult, error)
	onProtocolHook func(context.Context, string, protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error)
}

func (s *stubHookRunner) ID() string                                         { return s.id }
func (s *stubHookRunner) Enabled() bool                                      { return s.enabled }
func (s *stubHookRunner) ProtocolSubscriptions() []protocol.HookSubscription { return s.subs }
func (s *stubHookRunner) OnSessionStart(ctx context.Context, in hub.SessionStartHookContext) (hub.SessionStartHookResult, error) {
	if s.onSessionStart != nil {
		return s.onSessionStart(ctx, in)
	}
	return hub.SessionStartHookResult{}, nil
}
func (s *stubHookRunner) OnProtocolHook(ctx context.Context, nodeID string, invoke protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error) {
	if s.onProtocolHook != nil {
		return s.onProtocolHook(ctx, nodeID, invoke)
	}
	return nil, nil
}

func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }

func TestHookPipelineCollectsDeduplicatedSubscriptionsAndCapsSessionStart(t *testing.T) {
	t.Parallel()

	p := hub.NewHookPipeline(
		&stubHookRunner{
			id:      "runner-a",
			enabled: true,
			subs: []protocol.HookSubscription{
				{Event: protocol.HookEventBeforePrompt, TimeoutMs: intPtr(1000), FailurePolicy: protocol.HookFailurePolicyFailOpen},
			},
			onSessionStart: func(ctx context.Context, in hub.SessionStartHookContext) (hub.SessionStartHookResult, error) {
				return hub.SessionStartHookResult{
					SystemPromptBlocks: []string{strings.Repeat("a", 6000)},
					EnvOverrides:       map[string]string{"FOO": "1"},
				}, nil
			},
		},
		&stubHookRunner{
			id:      "runner-b",
			enabled: true,
			subs: []protocol.HookSubscription{
				{Event: protocol.HookEventBeforePrompt, TimeoutMs: intPtr(4000), FailurePolicy: protocol.HookFailurePolicyFailClosed},
				{Event: protocol.HookEventOnPermissionRequest, TimeoutMs: intPtr(999999), FailurePolicy: protocol.HookFailurePolicyFailClosed},
			},
			onSessionStart: func(ctx context.Context, in hub.SessionStartHookContext) (hub.SessionStartHookResult, error) {
				return hub.SessionStartHookResult{
					SystemPromptBlocks: []string{strings.Repeat("b", 5000)},
					EnvOverrides:       map[string]string{"BAR": "2"},
				}, nil
			},
		},
		&stubHookRunner{
			id:      "runner-disabled",
			enabled: false,
			subs: []protocol.HookSubscription{
				{Event: protocol.HookEventOnPermissionRequest, TimeoutMs: intPtr(500), FailurePolicy: protocol.HookFailurePolicyFailOpen},
			},
		},
	)

	subs := p.CollectProtocolSubscriptions()
	if len(subs) != 2 {
		t.Fatalf("expected 2 deduplicated subscriptions, got %+v", subs)
	}
	if subs[0].Event != protocol.HookEventBeforePrompt || *subs[0].TimeoutMs != 4000 || subs[0].FailurePolicy != protocol.HookFailurePolicyFailClosed {
		t.Fatalf("unexpected merged before_prompt subscription: %+v", subs[0])
	}
	if subs[1].Event != protocol.HookEventOnPermissionRequest || *subs[1].TimeoutMs != protocol.MaxHookTimeoutMs || subs[1].FailurePolicy != protocol.HookFailurePolicyFailClosed {
		t.Fatalf("unexpected clamped permission subscription: %+v", subs[1])
	}

	startRes := p.RunSessionStart(context.Background(), hub.SessionStartHookContext{SessionID: "sess-1"})
	totalRunes := 0
	for _, b := range startRes.SystemPromptBlocks {
		totalRunes += len([]rune(b))
	}
	if totalRunes > hub.MaxHookInjectionChars {
		t.Fatalf("expected combined session start injection <= %d runes, got %d", hub.MaxHookInjectionChars, totalRunes)
	}
	if len(startRes.SystemPromptBlocks) != 2 || !strings.Contains(startRes.SystemPromptBlocks[1], "truncated") {
		t.Fatalf("expected second block to be truncated cleanly, got %d blocks", len(startRes.SystemPromptBlocks))
	}
	if startRes.EnvOverrides["FOO"] != "1" || startRes.EnvOverrides["BAR"] != "2" {
		t.Fatalf("unexpected env overrides: %+v", startRes.EnvOverrides)
	}
}

func TestHubHostHookInvokeRepliesDirectlyToNodeWithoutClientLeak(t *testing.T) {
	t.Parallel()

	pipeline := hub.NewHookPipeline(&stubHookRunner{
		id:      "prompt-rewriter",
		enabled: true,
		subs: []protocol.HookSubscription{
			{Event: protocol.HookEventBeforePrompt, FailurePolicy: protocol.HookFailurePolicyFailOpen},
		},
		onProtocolHook: func(ctx context.Context, nodeID string, invoke protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error) {
			if nodeID != "node-hook-1" {
				t.Errorf("unexpected nodeID: %q", nodeID)
			}
			rewritten := "[guarded] " + *invoke.Prompt
			return &protocol.HostHookResultPayload{
				Action: protocol.HookActionContinue,
				Prompt: &rewritten,
			}, nil
		},
	})

	th := newTestHarness(t, hub.WithHookHandler(pipeline))
	_, nodeWS := th.pairAndDial("worker-node", "node")
	_, clientWS := th.pairAndDial("desktop-client", "client")

	// Register Node and subscribe Client to sess-1.
	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID: "node-hook-1",
		Name:   "Worker 1",
		Kind:   "acpd_daemon",
	})
	writeEnvelope(t, nodeWS, regEnv)
	_ = readUntilType(t, nodeWS, protocol.TypeAck)
	_ = readUntilType(t, clientWS, protocol.TypeNodePresence)

	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-hook-1",
		SessionID: "sess-1",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	// Node sends host.hook.invoke.
	invokeEnv, _ := protocol.NewEnvelope(protocol.TypeHostHookInvoke, protocol.HostHookInvokePayload{
		InvocationID:  "hk_100",
		Event:         protocol.HookEventBeforePrompt,
		SessionID:     "sess-1",
		AgentID:       "codex",
		TimeoutMs:     1500,
		FailurePolicy: protocol.HookFailurePolicyFailOpen,
		Prompt:        strPtr("deploy now"),
	})
	invokeEnv.NodeID = "node-hook-1"
	writeEnvelope(t, nodeWS, invokeEnv)

	reply := readUntilType(t, nodeWS, protocol.TypeHostHookResult)
	if reply.CorrelationID != invokeEnv.ID {
		t.Fatalf("expected correlationId %q, got %q", invokeEnv.ID, reply.CorrelationID)
	}
	resPayload, err := protocol.DecodePayload[protocol.HostHookResultPayload](reply)
	if err != nil {
		t.Fatalf("decode host.hook.result: %v", err)
	}
	if resPayload.InvocationID != "hk_100" || resPayload.Action != protocol.HookActionContinue || resPayload.Prompt == nil || *resPayload.Prompt != "[guarded] deploy now" {
		t.Fatalf("unexpected host.hook.result payload: %+v", resPayload)
	}

	// Ensure subscribed client NEVER receives host.hook.invoke or host.hook.result.
	checkCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	var leaked protocol.Envelope
	if err := wsjson.Read(checkCtx, clientWS, &leaked); err == nil {
		t.Fatalf("client unexpectedly received hook frame: type=%s payload=%s", leaked.Type, string(leaked.Payload))
	}
}

func TestHubRejectsSpoofedClientHookFramesAndEnforcesTimeoutPolicies(t *testing.T) {
	t.Parallel()

	pipeline := hub.NewHookPipeline(&stubHookRunner{
		id:      "slow-or-failing",
		enabled: true,
		subs: []protocol.HookSubscription{
			{Event: protocol.HookEventBeforePrompt, FailurePolicy: protocol.HookFailurePolicyFailOpen},
			{Event: protocol.HookEventOnPermissionRequest, FailurePolicy: protocol.HookFailurePolicyFailClosed},
		},
		onProtocolHook: func(ctx context.Context, nodeID string, invoke protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error) {
			if invoke.InvocationID == "hk_timeout" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, errors.New("policy backend unreachable")
		},
	})

	th := newTestHarness(t, hub.WithHookHandler(pipeline))
	_, nodeWS := th.pairAndDial("worker-node-2", "node")
	_, clientWS := th.pairAndDial("spoof-client", "client")

	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID: "node-hook-2",
		Name:   "Worker 2",
		Kind:   "acpd_daemon",
	})
	writeEnvelope(t, nodeWS, regEnv)
	_ = readUntilType(t, nodeWS, protocol.TypeAck)
	_ = readUntilType(t, clientWS, protocol.TypeNodePresence)

	// 1. Client attempting to spoof host.hook.result MUST receive forbidden error.
	spoofRes, _ := protocol.NewEnvelope(protocol.TypeHostHookResult, protocol.HostHookResultPayload{
		InvocationID: "hk_spoof",
		SessionID:    "sess-1",
		Action:       protocol.HookActionAllow,
	})
	writeEnvelope(t, clientWS, spoofRes)
	errEnv := readUntilType(t, clientWS, protocol.TypeError)
	var errPayload protocol.ErrorPayload
	if err := json.Unmarshal(errEnv.Payload, &errPayload); err != nil {
		t.Fatalf("decode error payload: %v", err)
	}
	if errPayload.Code != "forbidden" {
		t.Fatalf("expected forbidden for client host.hook.result, got %+v", errPayload)
	}

	// 2. Client attempting to spoof host.hook.invoke for node-hook-2 MUST receive forbidden_node.
	spoofInvoke, _ := protocol.NewEnvelope(protocol.TypeHostHookInvoke, protocol.HostHookInvokePayload{
		InvocationID: "hk_spoof_inv",
		Event:        protocol.HookEventBeforePrompt,
		SessionID:    "sess-1",
		AgentID:      "codex",
		TimeoutMs:    500,
	})
	spoofInvoke.NodeID = "node-hook-2"
	writeEnvelope(t, clientWS, spoofInvoke)
	errEnv2 := readUntilType(t, clientWS, protocol.TypeError)
	var errPayload2 protocol.ErrorPayload
	_ = json.Unmarshal(errEnv2.Payload, &errPayload2)
	if errPayload2.Code != "forbidden_node" {
		t.Fatalf("expected forbidden_node for client host.hook.invoke, got %+v", errPayload2)
	}

	// 3. Node timeout with fail_closed on on_permission_request MUST return deny.
	timeoutInvoke, _ := protocol.NewEnvelope(protocol.TypeHostHookInvoke, protocol.HostHookInvokePayload{
		InvocationID:  "hk_timeout",
		Event:         protocol.HookEventOnPermissionRequest,
		SessionID:     "sess-1",
		AgentID:       "codex",
		TimeoutMs:     60,
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
	})
	timeoutInvoke.NodeID = "node-hook-2"
	writeEnvelope(t, nodeWS, timeoutInvoke)
	timeoutReply := readUntilType(t, nodeWS, protocol.TypeHostHookResult)
	timeoutRes, err := protocol.DecodePayload[protocol.HostHookResultPayload](timeoutReply)
	if err != nil {
		t.Fatalf("decode timeout host.hook.result: %v", err)
	}
	if timeoutRes.Action != protocol.HookActionDeny || timeoutRes.Error == nil {
		t.Fatalf("expected fail_closed permission timeout to deny with error, got %+v", timeoutRes)
	}

	// 4. Node runner error with fail_open on before_prompt MUST return continue.
	errInvoke, _ := protocol.NewEnvelope(protocol.TypeHostHookInvoke, protocol.HostHookInvokePayload{
		InvocationID:  "hk_err_open",
		Event:         protocol.HookEventBeforePrompt,
		SessionID:     "sess-1",
		AgentID:       "codex",
		TimeoutMs:     500,
		FailurePolicy: protocol.HookFailurePolicyFailOpen,
		Prompt:        strPtr("hello"),
	})
	errInvoke.NodeID = "node-hook-2"
	writeEnvelope(t, nodeWS, errInvoke)
	openReply := readUntilType(t, nodeWS, protocol.TypeHostHookResult)
	openRes, err := protocol.DecodePayload[protocol.HostHookResultPayload](openReply)
	if err != nil {
		t.Fatalf("decode fail_open host.hook.result: %v", err)
	}
	if openRes.Action != protocol.HookActionContinue {
		t.Fatalf("expected fail_open error to continue, got %+v", openRes)
	}
}

func TestHookPipelineFiltersBySubscriptionAndHonorsResultErrorAndSymmetricDeny(t *testing.T) {
	t.Parallel()

	// 1. Unsubscribed runner must never be invoked for on_permission_request.
	unsubscribedCalled := false
	p1 := hub.NewHookPipeline(&stubHookRunner{
		id:      "before-prompt-only",
		enabled: true,
		subs: []protocol.HookSubscription{
			{Event: protocol.HookEventBeforePrompt, FailurePolicy: protocol.HookFailurePolicyFailOpen},
		},
		onProtocolHook: func(_ context.Context, _ string, invoke protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error) {
			unsubscribedCalled = true
			return &protocol.HostHookResultPayload{Action: protocol.HookActionDeny}, nil
		},
	})
	permRes, err := p1.HandleHostHook(context.Background(), "node-1", protocol.HostHookInvokePayload{
		InvocationID:  "hk_perm_unsub",
		Event:         protocol.HookEventOnPermissionRequest,
		SessionID:     "sess-1",
		AgentID:       "codex",
		TimeoutMs:     500,
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
	})
	if err != nil {
		t.Fatalf("HandleHostHook(perm_unsub) error: %v", err)
	}
	if unsubscribedCalled {
		t.Fatalf("expected runner without on_permission_request subscription to be skipped")
	}
	if permRes.Action != protocol.HookActionAsk {
		t.Fatalf("expected ask when no runner subscribed to on_permission_request, got %+v", permRes)
	}

	// 2. Non-empty res.Error under fail_closed must reject on before_prompt.
	errMsg := "policy engine returned error"
	p2 := hub.NewHookPipeline(&stubHookRunner{
		id:      "err-in-payload",
		enabled: true,
		subs: []protocol.HookSubscription{
			{Event: protocol.HookEventBeforePrompt, FailurePolicy: protocol.HookFailurePolicyFailClosed},
		},
		onProtocolHook: func(_ context.Context, _ string, _ protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error) {
			return &protocol.HostHookResultPayload{
				Action: protocol.HookActionContinue,
				Error:  &errMsg,
			}, nil
		},
	})
	errRes, err := p2.HandleHostHook(context.Background(), "node-1", protocol.HostHookInvokePayload{
		InvocationID:  "hk_payload_err",
		Event:         protocol.HookEventBeforePrompt,
		SessionID:     "sess-1",
		AgentID:       "codex",
		TimeoutMs:     500,
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
		Prompt:        strPtr("run"),
	})
	if err != nil {
		t.Fatalf("HandleHostHook(payload_err) error: %v", err)
	}
	if errRes.Action != protocol.HookActionReject || errRes.Error == nil || *errRes.Error != errMsg {
		t.Fatalf("expected fail_closed payload error to reject, got %+v", errRes)
	}

	// 3. HookActionDeny returned for before_prompt must normalize to HookActionReject.
	p3 := hub.NewHookPipeline(&stubHookRunner{
		id:      "deny-on-prompt",
		enabled: true,
		subs: []protocol.HookSubscription{
			{Event: protocol.HookEventBeforePrompt, FailurePolicy: protocol.HookFailurePolicyFailOpen},
		},
		onProtocolHook: func(_ context.Context, _ string, _ protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error) {
			return &protocol.HostHookResultPayload{
				Action: protocol.HookActionDeny,
				Reason: strPtr("blocked by policy"),
			}, nil
		},
	})
	denyRes, err := p3.HandleHostHook(context.Background(), "node-1", protocol.HostHookInvokePayload{
		InvocationID:  "hk_deny_prompt",
		Event:         protocol.HookEventBeforePrompt,
		SessionID:     "sess-1",
		AgentID:       "codex",
		TimeoutMs:     500,
		FailurePolicy: protocol.HookFailurePolicyFailOpen,
		Prompt:        strPtr("rm -rf /"),
	})
	if err != nil {
		t.Fatalf("HandleHostHook(deny_prompt) error: %v", err)
	}
	if denyRes.Action != protocol.HookActionReject || denyRes.Reason == nil || *denyRes.Reason != "blocked by policy" {
		t.Fatalf("expected HookActionDeny on before_prompt to normalize to reject, got %+v", denyRes)
	}
}
