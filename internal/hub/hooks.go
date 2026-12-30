package hub

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	// MaxHookInjectionChars caps total combined systemPrompt text injected by
	// Host-direct SessionStart/SessionHydrate hooks (ADR 0008 §4.2).
	MaxHookInjectionChars = 8192

	hookTruncationMarker = "\n[...truncated by hook pipeline]"

	// Supported lifecycle event names matching Dart HookEventKind and Hub Protocol v1.
	HookEventSessionStart       = "session_start"
	HookEventSessionHydrate     = "session_hydrate"
	HookEventOnToolCallObserved = "on_tool_call_observed"
	HookEventAfterTurn          = "after_turn"
	HookEventSessionEnd         = "session_end"
)

// HookEventSpec is the single source of truth for all server-supported lifecycle
// hook events, whether they are blocking protocol-boundary hooks, and their
// default pass/fail-closed actions (ADR 0008).
type HookEventSpec struct {
	Name             string
	IsProtocol       bool
	DefaultAction    string
	FailClosedAction string
}

var hookEventSpecs = []HookEventSpec{
	{Name: HookEventSessionStart},
	{Name: HookEventSessionHydrate},
	{
		Name:             protocol.HookEventBeforePrompt,
		IsProtocol:       true,
		DefaultAction:    protocol.HookActionContinue,
		FailClosedAction: protocol.HookActionReject,
	},
	{
		Name:             protocol.HookEventOnPermissionRequest,
		IsProtocol:       true,
		DefaultAction:    protocol.HookActionAsk,
		FailClosedAction: protocol.HookActionDeny,
	},
	{Name: HookEventOnToolCallObserved},
	{Name: HookEventAfterTurn},
	{Name: HookEventSessionEnd},
}

var hookEventSpecByName = func() map[string]HookEventSpec {
	m := make(map[string]HookEventSpec, len(hookEventSpecs))
	for _, spec := range hookEventSpecs {
		m[spec.Name] = spec
	}
	return m
}()

// HookEventSpecs returns a copy of the canonical server lifecycle hook event registry.
func HookEventSpecs() []HookEventSpec {
	out := make([]HookEventSpec, len(hookEventSpecs))
	copy(out, hookEventSpecs)
	return out
}

// LookupHookEventSpec resolves a lifecycle hook event name (case-insensitive)
// against the single server hook event registry.
func LookupHookEventSpec(event string) (HookEventSpec, bool) {
	spec, ok := hookEventSpecByName[strings.TrimSpace(strings.ToLower(event))]
	return spec, ok
}

// SessionStartHookContext provides Host-direct metadata when a cloud session
// initializes or hydrates (ADR 0008 §4.2).
type SessionStartHookContext struct {
	SessionID     string
	UserID        string
	ProfileID     string
	WorkspacePath string
	ProviderID    string
	Model         string
	Track         string // "direct" | "worker" | "c2c"
	IsHydrate     bool
}

// SessionStartHookResult aggregates optional context injections returned by
// Host-direct SessionStart/SessionHydrate runners.
type SessionStartHookResult struct {
	SystemPromptBlocks []string
	EnvOverrides       map[string]string
}

// ToolCallObservedHookContext provides Host-direct metadata when a tool call
// is observed during a session turn (ADR 0008).
type ToolCallObservedHookContext struct {
	SessionID     string
	UserID        string
	ProfileID     string
	WorkspacePath string
	ProviderID    string
	Model         string
	Track         string
	ToolCallID    string
	ToolName      string
	Status        string
	Arguments     any
	Result        any
	ErrorMessage  string
}

// AfterTurnHookContext provides Host-direct metadata when a turn completes.
type AfterTurnHookContext struct {
	SessionID     string
	UserID        string
	ProfileID     string
	ProviderID    string
	Model         string
	Track         string
	UserPrompt    string
	AssistantText string
	ErrorMessage  string
}

// SessionEndHookContext provides Host-direct metadata when a session closes or is deleted.
type SessionEndHookContext struct {
	SessionID string
	UserID    string
	ProfileID string
	Track     string
	Reason    string
}

// HookHandler handles protocol-boundary blocking `host.hook.invoke` RPCs arriving
// from registered acpd Nodes (ADR 0008).
type HookHandler interface {
	HandleHostHook(
		ctx context.Context,
		nodeID string,
		invoke protocol.HostHookInvokePayload,
	) (protocol.HostHookResultPayload, error)
}

// HookRunner is the in-process extension interface implemented by built-in and
// future M3 external (command/http) lifecycle hook plugins on polyglot-server (ADR 0008).
type HookRunner interface {
	ID() string
	Enabled() bool
	ProtocolSubscriptions() []protocol.HookSubscription
	OnSessionStart(ctx context.Context, in SessionStartHookContext) (SessionStartHookResult, error)
	OnProtocolHook(ctx context.Context, nodeID string, invoke protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error)
	OnToolCallObserved(ctx context.Context, in ToolCallObservedHookContext)
	OnAfterTurn(ctx context.Context, in AfterTurnHookContext)
	OnSessionEnd(ctx context.Context, in SessionEndHookContext)
}

// BaseHookRunner provides no-op defaults so concrete runners only override the
// lifecycle events they participate in.
type BaseHookRunner struct{}

func (BaseHookRunner) Enabled() bool                                      { return true }
func (BaseHookRunner) ProtocolSubscriptions() []protocol.HookSubscription { return nil }
func (BaseHookRunner) OnSessionStart(context.Context, SessionStartHookContext) (SessionStartHookResult, error) {
	return SessionStartHookResult{}, nil
}
func (BaseHookRunner) OnProtocolHook(context.Context, string, protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error) {
	return nil, nil
}
func (BaseHookRunner) OnToolCallObserved(context.Context, ToolCallObservedHookContext) {}
func (BaseHookRunner) OnAfterTurn(context.Context, AfterTurnHookContext)               {}
func (BaseHookRunner) OnSessionEnd(context.Context, SessionEndHookContext)             {}

// HookPipeline coordinates ordered execution of registered HookRunners for both
// Host-direct lifecycle events (SessionStart, AfterTurn, SessionEnd) and
// protocol-boundary blocking RPCs (`host.hook.invoke` -> `host.hook.result`).
type HookPipeline struct {
	mu      sync.RWMutex
	runners []HookRunner
}

// NewHookPipeline constructs a thread-safe HookPipeline with optional initial runners.
func NewHookPipeline(runners ...HookRunner) *HookPipeline {
	p := &HookPipeline{}
	for _, r := range runners {
		if r != nil {
			p.runners = append(p.runners, r)
		}
	}
	return p
}

// Register appends a HookRunner to the pipeline. Nil runners are ignored.
func (p *HookPipeline) Register(runner HookRunner) {
	if p == nil || runner == nil {
		return
	}
	p.mu.Lock()
	p.runners = append(p.runners, runner)
	p.mu.Unlock()
}

func (p *HookPipeline) activeRunners() []HookRunner {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]HookRunner, 0, len(p.runners))
	for _, r := range p.runners {
		if r != nil && r.Enabled() {
			out = append(out, r)
		}
	}
	return out
}

// CollectProtocolSubscriptions returns the deduplicated set of opt-in protocol
// subscriptions advertised to acpd Nodes on session create/hydrate/update.
// When multiple runners subscribe to the same event, the pipeline keeps the
// strictest failure policy (fail_closed > fail_open) and the largest clamped timeout.
func (p *HookPipeline) CollectProtocolSubscriptions() []protocol.HookSubscription {
	runners := p.activeRunners()
	if len(runners) == 0 {
		return nil
	}

	order := make([]string, 0, 2)
	byEvent := make(map[string]protocol.HookSubscription, 2)

	for _, r := range runners {
		for _, sub := range r.ProtocolSubscriptions() {
			ev := strings.TrimSpace(sub.Event)
			if ev == "" {
				continue
			}
			timeoutMs := sub.ResolvedTimeoutMs()
			policy := sub.ResolvedFailurePolicy()

			existing, seen := byEvent[ev]
			if !seen {
				order = append(order, ev)
				t := timeoutMs
				byEvent[ev] = protocol.HookSubscription{
					Event:         ev,
					TimeoutMs:     &t,
					FailurePolicy: policy,
				}
				continue
			}

			if existing.TimeoutMs == nil || timeoutMs > *existing.TimeoutMs {
				t := timeoutMs
				existing.TimeoutMs = &t
			}
			if policy == protocol.HookFailurePolicyFailClosed {
				existing.FailurePolicy = protocol.HookFailurePolicyFailClosed
			}
			byEvent[ev] = existing
		}
	}

	out := make([]protocol.HookSubscription, 0, len(order))
	for _, ev := range order {
		out = append(out, byEvent[ev])
	}
	return out
}

// RunSessionStart executes all enabled runners' OnSessionStart hooks in registration
// order, capping combined injected system prompt text at MaxHookInjectionChars.
func (p *HookPipeline) RunSessionStart(ctx context.Context, in SessionStartHookContext) SessionStartHookResult {
	runners := p.activeRunners()
	if len(runners) == 0 {
		return SessionStartHookResult{}
	}

	var (
		blocks    []string
		env       map[string]string
		usedRunes int
	)

	for _, r := range runners {
		if ctx.Err() != nil {
			break
		}
		res, err := invokeSessionStartSafe(ctx, r, in)
		if err != nil {
			continue
		}
		for k, v := range res.EnvOverrides {
			if strings.TrimSpace(k) == "" {
				continue
			}
			if env == nil {
				env = make(map[string]string)
			}
			env[k] = v
		}
		for _, raw := range res.SystemPromptBlocks {
			block := strings.TrimSpace(raw)
			if block == "" || usedRunes >= MaxHookInjectionChars {
				continue
			}
			runes := []rune(block)
			remaining := MaxHookInjectionChars - usedRunes
			if len(runes) <= remaining {
				blocks = append(blocks, block)
				usedRunes += len(runes)
			} else {
				markerRunes := []rune(hookTruncationMarker)
				if remaining > len(markerRunes) {
					truncated := string(runes[:remaining-len(markerRunes)]) + hookTruncationMarker
					blocks = append(blocks, truncated)
				}
				usedRunes = MaxHookInjectionChars
			}
		}
	}

	return SessionStartHookResult{
		SystemPromptBlocks: blocks,
		EnvOverrides:       env,
	}
}

func runnerPolicyForEvent(r HookRunner, event string) (string, bool) {
	found := false
	policy := protocol.HookFailurePolicyFailOpen
	for _, sub := range r.ProtocolSubscriptions() {
		if strings.TrimSpace(sub.Event) != event {
			continue
		}
		found = true
		if sub.ResolvedFailurePolicy() == protocol.HookFailurePolicyFailClosed {
			return protocol.HookFailurePolicyFailClosed, true
		}
	}
	return policy, found
}

// HandleHostHook evaluates a blocking `host.hook.invoke` RPC against registered
// HookRunners subscribed to invoke.Event, honoring prompt rewrites, early decisions,
// explicit res.Error payloads, and per-runner fail_open / fail_closed semantics.
func (p *HookPipeline) HandleHostHook(
	ctx context.Context,
	nodeID string,
	invoke protocol.HostHookInvokePayload,
) (protocol.HostHookResultPayload, error) {
	runners := p.activeRunners()
	if len(runners) == 0 {
		return defaultHookPassResult(invoke), nil
	}

	type subscribedRunner struct {
		runner HookRunner
		policy string
	}
	candidates := make([]subscribedRunner, 0, len(runners))
	for _, r := range runners {
		if runnerPolicy, subscribed := runnerPolicyForEvent(r, invoke.Event); subscribed {
			candidates = append(candidates, subscribedRunner{runner: r, policy: runnerPolicy})
		}
	}
	if len(candidates) == 0 {
		return defaultHookPassResult(invoke), nil
	}

	current := invoke
	promptRewritten := false
	blocksRewritten := false

	for i, c := range candidates {
		r := c.runner
		runnerPolicy := c.policy
		if err := ctx.Err(); err != nil {
			anyRemainingFailClosed := false
			for _, rem := range candidates[i:] {
				if rem.policy == protocol.HookFailurePolicyFailClosed {
					anyRemainingFailClosed = true
					break
				}
			}
			if anyRemainingFailClosed {
				failPayload := invoke
				failPayload.FailurePolicy = protocol.HookFailurePolicyFailClosed
				return failureHookResult(failPayload, err.Error()), nil
			}
			break
		}
		res, err := invokeProtocolHookSafe(ctx, r, nodeID, current)
		if err != nil {
			if runnerPolicy == protocol.HookFailurePolicyFailClosed {
				failPayload := invoke
				failPayload.FailurePolicy = protocol.HookFailurePolicyFailClosed
				return failureHookResult(failPayload, fmt.Sprintf("hook %s failed: %v", r.ID(), err)), nil
			}
			continue
		}
		if res == nil {
			continue
		}
		if res.Error != nil && strings.TrimSpace(*res.Error) != "" {
			if runnerPolicy == protocol.HookFailurePolicyFailClosed {
				failPayload := invoke
				failPayload.FailurePolicy = protocol.HookFailurePolicyFailClosed
				return failureHookResult(failPayload, strings.TrimSpace(*res.Error)), nil
			}
			continue
		}

		res.InvocationID = invoke.InvocationID
		res.SessionID = invoke.SessionID

		switch invoke.Event {
		case protocol.HookEventBeforePrompt:
			switch res.Action {
			case protocol.HookActionReject, protocol.HookActionDeny:
				res.Action = protocol.HookActionReject
				return *res, nil
			case "", protocol.HookActionContinue:
				if res.Prompt != nil {
					pCopy := *res.Prompt
					current.Prompt = &pCopy
					promptRewritten = true
				}
				if len(res.Blocks) > 0 {
					current.Blocks = res.Blocks
					blocksRewritten = true
				}
			}

		case protocol.HookEventOnPermissionRequest:
			switch res.Action {
			case protocol.HookActionAllow:
				return *res, nil
			case protocol.HookActionDeny, protocol.HookActionReject:
				res.Action = protocol.HookActionDeny
				return *res, nil
			case "", protocol.HookActionAsk, protocol.HookActionContinue:
				// Continue to next runner; default remains ask.
			}
		}
	}

	out := defaultHookPassResult(invoke)
	if invoke.Event == protocol.HookEventBeforePrompt {
		if promptRewritten {
			out.Prompt = current.Prompt
		}
		if blocksRewritten {
			out.Blocks = current.Blocks
		}
	}
	return out, nil
}

// RunToolCallObserved notifies all enabled runners when a tool call is observed, isolating any panics.
func (p *HookPipeline) RunToolCallObserved(ctx context.Context, in ToolCallObservedHookContext) {
	for _, r := range p.activeRunners() {
		func(runner HookRunner) {
			defer func() { _ = recover() }()
			runner.OnToolCallObserved(ctx, in)
		}(r)
	}
}

// RunAfterTurn notifies all enabled runners after a turn completes, isolating any panics.
func (p *HookPipeline) RunAfterTurn(ctx context.Context, in AfterTurnHookContext) {
	for _, r := range p.activeRunners() {
		func(runner HookRunner) {
			defer func() { _ = recover() }()
			runner.OnAfterTurn(ctx, in)
		}(r)
	}
}

// RunSessionEnd notifies all enabled runners when a session ends, isolating any panics.
func (p *HookPipeline) RunSessionEnd(ctx context.Context, in SessionEndHookContext) {
	for _, r := range p.activeRunners() {
		func(runner HookRunner) {
			defer func() { _ = recover() }()
			runner.OnSessionEnd(ctx, in)
		}(r)
	}
}

func invokeSessionStartSafe(ctx context.Context, r HookRunner, in SessionStartHookContext) (res SessionStartHookResult, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic in session_start hook %s: %v", r.ID(), rec)
		}
	}()
	return r.OnSessionStart(ctx, in)
}

func invokeProtocolHookSafe(
	ctx context.Context,
	r HookRunner,
	nodeID string,
	invoke protocol.HostHookInvokePayload,
) (res *protocol.HostHookResultPayload, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic in protocol hook %s: %v", r.ID(), rec)
		}
	}()
	return r.OnProtocolHook(ctx, nodeID, invoke)
}

func defaultHookPassResult(invoke protocol.HostHookInvokePayload) protocol.HostHookResultPayload {
	action := protocol.HookActionContinue
	if spec, ok := LookupHookEventSpec(invoke.Event); ok && spec.DefaultAction != "" {
		action = spec.DefaultAction
	}
	return protocol.HostHookResultPayload{
		InvocationID: invoke.InvocationID,
		SessionID:    invoke.SessionID,
		Action:       action,
	}
}

func failureHookResult(invoke protocol.HostHookInvokePayload, errMsg string) protocol.HostHookResultPayload {
	errCopy := errMsg
	if invoke.FailurePolicy == protocol.HookFailurePolicyFailClosed {
		action := protocol.HookActionReject
		if spec, ok := LookupHookEventSpec(invoke.Event); ok && spec.FailClosedAction != "" {
			action = spec.FailClosedAction
		}
		reason := errMsg
		return protocol.HostHookResultPayload{
			InvocationID: invoke.InvocationID,
			SessionID:    invoke.SessionID,
			Action:       action,
			Reason:       &reason,
			Error:        &errCopy,
		}
	}
	out := defaultHookPassResult(invoke)
	out.Error = &errCopy
	return out
}

// WithHookHandler attaches a HookHandler (typically *HookPipeline) to evaluate
// inbound `host.hook.invoke` RPCs emitted by acpd Nodes (ADR 0008).
func WithHookHandler(handler HookHandler) Option {
	return func(h *Hub) {
		h.hookHandler = handler
	}
}

// handleHostHookInvoke intercepts `host.hook.invoke` frames sent by an authenticated,
// registered acpd Node, evaluates them asynchronously against h.hookHandler under the
// clamped invocation timeout, and sends `host.hook.result` strictly back to the
// originating Node without broadcasting to subscribed clients.
func (h *Hub) handleHostHookInvoke(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.HostHookInvokePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}

	nodeID := firstNonEmpty(env.NodeID, peer.NodeID())
	h.mu.RLock()
	entry, ok := h.nodes[nodeID]
	ownsNode := ok && entry != nil && entry.peer == peer
	handler := h.hookHandler
	h.mu.RUnlock()

	if nodeID == "" || !ownsNode {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}
	if strings.TrimSpace(payload.InvocationID) == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.Event) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "host.hook.invoke requires invocationId, sessionId, and event"))
		return
	}

	timeoutMs := protocol.ClampHookTimeoutMs(payload.TimeoutMs)
	corrID := env.ID

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
		defer cancel()

		// Cancel hook evaluation promptly if the originating Node disconnects.
		stopPeerWatch := make(chan struct{})
		defer close(stopPeerWatch)
		go func() {
			select {
			case <-peer.done:
				cancel()
			case <-stopPeerWatch:
			}
		}()

		var res protocol.HostHookResultPayload
		if handler == nil {
			res = failureHookResult(payload, "no host hook handler configured")
		} else {
			doneCh := make(chan struct {
				res protocol.HostHookResultPayload
				err error
			}, 1)
			go func() {
				r, hErr := handler.HandleHostHook(ctx, nodeID, payload)
				doneCh <- struct {
					res protocol.HostHookResultPayload
					err error
				}{res: r, err: hErr}
			}()

			select {
			case out := <-doneCh:
				if out.err != nil {
					h.logger.Warn("host hook evaluation error", "nodeId", nodeID, "sessionId", payload.SessionID, "event", payload.Event, "err", out.err)
					res = failureHookResult(payload, out.err.Error())
				} else {
					res = out.res
					if res.InvocationID == "" {
						res.InvocationID = payload.InvocationID
					}
					if res.SessionID == "" {
						res.SessionID = payload.SessionID
					}
					if res.Action == "" {
						res.Action = defaultHookPassResult(payload).Action
					}
				}
			case <-ctx.Done():
				h.logger.Warn("host hook evaluation timed out", "nodeId", nodeID, "sessionId", payload.SessionID, "event", payload.Event, "timeoutMs", timeoutMs)
				res = failureHookResult(payload, fmt.Sprintf("host hook timed out after %dms", timeoutMs))
			}
		}

		replyEnv, err := protocol.NewEnvelope(protocol.TypeHostHookResult, res)
		if err != nil {
			h.logger.Error("failed to marshal host.hook.result", "nodeId", nodeID, "invocationId", payload.InvocationID, "err", err)
			return
		}
		replyEnv.NodeID = nodeID
		replyEnv.CorrelationID = corrID
		peer.SendPriority(replyEnv)
	}()
}

// handleHostHookResult rejects client-injected or spoofed `host.hook.result` envelopes:
// in Hub-hosted topologies, only polyglot-server's Hub authors `host.hook.result`
// directly to the originating worker Node.
func (h *Hub) handleHostHookResult(peer *Peer, env protocol.Envelope) {
	peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", "host.hook.result is hub-authored only"))
}
