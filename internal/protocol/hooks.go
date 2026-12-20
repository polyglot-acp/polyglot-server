package protocol

import "encoding/json"

// Hook protocol constants aligned with ADR 0008 and `polyglot-acpd/spec/hub-protocol-v1.schema.json`.
const (
	MinHookTimeoutMs                 = 50
	MaxHookTimeoutMs                 = 30_000
	DefaultBeforePromptHookTimeoutMs = 2_000
	DefaultPermissionHookTimeoutMs   = 5_000

	HookEventBeforePrompt        = "before_prompt"
	HookEventOnPermissionRequest = "on_permission_request"

	HookFailurePolicyFailOpen   = "fail_open"
	HookFailurePolicyFailClosed = "fail_closed"

	HookBranchScopeMainline   = "mainline"
	HookBranchScopeSideBranch = "side_branch"

	HookActionContinue = "continue"
	HookActionReject   = "reject"
	HookActionAllow    = "allow"
	HookActionDeny     = "deny"
	HookActionAsk      = "ask"
)

// DefaultHookTimeoutMs returns the canonical default timeout for a protocol hook event.
func DefaultHookTimeoutMs(event string) int {
	if event == HookEventOnPermissionRequest {
		return DefaultPermissionHookTimeoutMs
	}
	return DefaultBeforePromptHookTimeoutMs
}

// ClampHookTimeoutMs clamps an explicit hook timeout to [MinHookTimeoutMs, MaxHookTimeoutMs]
// (matching Rust acpd-core and Dart client semantics where explicit 0 clamps to 50ms).
func ClampHookTimeoutMs(timeoutMs int) int {
	if timeoutMs < MinHookTimeoutMs {
		return MinHookTimeoutMs
	}
	if timeoutMs > MaxHookTimeoutMs {
		return MaxHookTimeoutMs
	}
	return timeoutMs
}

// ResolveHookTimeoutMs resolves an optional timeout (falling back to the event default
// only when nil) and clamps to [MinHookTimeoutMs, MaxHookTimeoutMs].
func ResolveHookTimeoutMs(event string, timeoutMs *int) int {
	if timeoutMs == nil {
		return DefaultHookTimeoutMs(event)
	}
	return ClampHookTimeoutMs(*timeoutMs)
}

// HookSubscription advertises an opt-in protocol-boundary hook on `session.create`,
// `session.hydrate`, or `session.update` (ADR 0008).
type HookSubscription struct {
	Event         string `json:"event"`
	TimeoutMs     *int   `json:"timeoutMs,omitempty"`
	FailurePolicy string `json:"failurePolicy,omitempty"`
}

// ResolvedTimeoutMs returns the effective clamped timeout in milliseconds.
func (s HookSubscription) ResolvedTimeoutMs() int {
	return ResolveHookTimeoutMs(s.Event, s.TimeoutMs)
}

// ResolvedFailurePolicy returns the effective failure policy, defaulting to fail_open.
func (s HookSubscription) ResolvedFailurePolicy() string {
	if s.FailurePolicy == HookFailurePolicyFailClosed {
		return HookFailurePolicyFailClosed
	}
	return HookFailurePolicyFailOpen
}

// HostHookInvokePayload mirrors HostHookInvokeEvent in hub-protocol-v1.schema.json (ADR 0008).
type HostHookInvokePayload struct {
	InvocationID  string                    `json:"invocationId"`
	Event         string                    `json:"event"`
	SessionID     string                    `json:"sessionId"`
	ProjectID     *string                   `json:"projectId,omitempty"`
	WorkspacePath string                    `json:"workspacePath,omitempty"`
	AgentID       string                    `json:"agentId"`
	BranchID      *string                   `json:"branchId,omitempty"`
	BranchScope   string                    `json:"branchScope,omitempty"`
	MainlineEpoch uint64                    `json:"mainlineEpoch,omitempty"`
	TimeoutMs     int                       `json:"timeoutMs"`
	FailurePolicy string                    `json:"failurePolicy,omitempty"`
	Prompt        *string                   `json:"prompt,omitempty"`
	Blocks        []json.RawMessage         `json:"blocks,omitempty"`
	Permission    *PendingPermissionPayload `json:"permission,omitempty"`
}

// HostHookResultPayload mirrors HostHookResultRequest in hub-protocol-v1.schema.json (ADR 0008).
type HostHookResultPayload struct {
	InvocationID       string            `json:"invocationId"`
	SessionID          string            `json:"sessionId"`
	Action             string            `json:"action"`
	Reason             *string           `json:"reason,omitempty"`
	Prompt             *string           `json:"prompt,omitempty"`
	Blocks             []json.RawMessage `json:"blocks,omitempty"`
	PermissionOptionID *string           `json:"permissionOptionId,omitempty"`
	Error              *string           `json:"error,omitempty"`
}
