package hub

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	// HookConfigSchemaVersion is the supported schemaVersion for declarative hooks.json (ADR 0008 §4.3).
	HookConfigSchemaVersion = 1

	// MaxHookResponseBytes caps webhook response payloads so misbehaving endpoints cannot OOM the Hub.
	MaxHookResponseBytes = 256 * 1024

	HookRuleTypeCommand = "command"
	HookRuleTypeHTTP    = "http"
)

// HookRuleMatcher restricts when a declarative hook rule fires based on agent,
// project, workspace path glob, or branch scope (ADR 0008 §4.3).
type HookRuleMatcher struct {
	AgentIDs       []string `json:"agentIds,omitempty"`
	ProjectIDs     []string `json:"projectIds,omitempty"`
	WorkspaceGlobs []string `json:"workspaceGlobs,omitempty"`
	BranchScopes   []string `json:"branchScopes,omitempty"`
}

// Matches returns true when all non-empty matcher dimensions match the invocation metadata.
func (m HookRuleMatcher) Matches(agentID, projectID, workspacePath, branchScope string) bool {
	if len(m.AgentIDs) > 0 {
		matched := false
		for _, candidate := range m.AgentIDs {
			if strings.EqualFold(strings.TrimSpace(candidate), strings.TrimSpace(agentID)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(m.ProjectIDs) > 0 {
		matched := false
		for _, candidate := range m.ProjectIDs {
			if strings.TrimSpace(candidate) == strings.TrimSpace(projectID) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(m.BranchScopes) > 0 {
		scope := strings.TrimSpace(branchScope)
		if scope == "" {
			scope = protocol.HookBranchScopeMainline
		}
		matched := false
		for _, candidate := range m.BranchScopes {
			if strings.EqualFold(strings.TrimSpace(candidate), scope) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(m.WorkspaceGlobs) > 0 {
		normPath := normalizeHookPath(workspacePath)
		matched := false
		for _, glob := range m.WorkspaceGlobs {
			if matchWorkspaceGlob(glob, normPath) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	return true
}

// HookRuleConfig represents one declarative entry in hooks.json (ADR 0008 M3).
type HookRuleConfig struct {
	ID            string            `json:"id"`
	Name          string            `json:"name,omitempty"`
	Enabled       *bool             `json:"enabled,omitempty"`
	Type          string            `json:"type"`
	Events        []string          `json:"events"`
	TimeoutMs     *int              `json:"timeoutMs,omitempty"`
	FailurePolicy string            `json:"failurePolicy,omitempty"`
	Match         HookRuleMatcher   `json:"match,omitempty"`
	Command       string            `json:"command,omitempty"`
	Args          []string          `json:"args,omitempty"`
	URL           string            `json:"url,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Secret        string            `json:"secret,omitempty"`
	SecretEnv     string            `json:"secretEnv,omitempty"`
}

// IsEnabled returns whether the rule is active (defaults to true when omitted).
func (r HookRuleConfig) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

// ResolvedFailurePolicy normalizes the rule's failure policy to fail_open or fail_closed.
func (r HookRuleConfig) ResolvedFailurePolicy() string {
	if strings.TrimSpace(r.FailurePolicy) == protocol.HookFailurePolicyFailClosed {
		return protocol.HookFailurePolicyFailClosed
	}
	return protocol.HookFailurePolicyFailOpen
}

// ResolvedTimeoutMs returns the effective clamped timeout for the given event.
func (r HookRuleConfig) ResolvedTimeoutMs(event string) int {
	return protocol.ResolveHookTimeoutMs(event, r.TimeoutMs)
}

// HookConfigDocument is the top-level JSON structure of hooks.json (ADR 0008 M3).
type HookConfigDocument struct {
	SchemaVersion int              `json:"schemaVersion"`
	Hooks         []HookRuleConfig `json:"hooks"`
}

// HookLoaderOptions configures declarative hook loading and HTTP egress rules on polyglot-server.
type HookLoaderOptions struct {
	// AllowedHosts lists explicit hostnames, wildcard suffixes (e.g. *.internal.example),
	// or IP addresses permitted for webhook egress (including plain http:// or private IPs
	// when explicitly allowlisted). When non-empty, hosts outside this list are blocked.
	AllowedHosts []string
	Logger       *slog.Logger
	// EnvLookup resolves secretEnv variables; defaults to os.LookupEnv.
	EnvLookup func(string) (string, bool)
	// Now overrides the signing timestamp clock for deterministic tests.
	Now func() time.Time
}

// ParseHookConfig parses and validates a declarative hooks.json payload.
func ParseHookConfig(data []byte) (HookConfigDocument, error) {
	var doc HookConfigDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return HookConfigDocument{}, fmt.Errorf("parse hooks.json: %w", err)
	}
	if doc.SchemaVersion == 0 {
		doc.SchemaVersion = HookConfigSchemaVersion
	}
	if doc.SchemaVersion != HookConfigSchemaVersion {
		return HookConfigDocument{}, fmt.Errorf("unsupported hooks.json schemaVersion %d (expected %d)", doc.SchemaVersion, HookConfigSchemaVersion)
	}
	return doc, nil
}

// LoadHookRunnersFromFile reads a declarative hooks.json file and constructs
// server-safe HookRunners. Per ADR 0008 §5, local `type: "command"` rules are
// refused on polyglot-server with a warning rather than spawning shell processes.
func LoadHookRunnersFromFile(path string, opts HookLoaderOptions) ([]HookRunner, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read hooks config %q: %w", path, err)
	}
	doc, err := ParseHookConfig(raw)
	if err != nil {
		return nil, err
	}
	return BuildServerHookRunners(doc, opts), nil
}

// BuildServerHookRunners converts parsed hooks.json rules into server-safe HookRunners.
// Local `type: "command"` entries and malformed/disallowed entries are skipped with
// structured warnings so one bad rule never breaks server startup.
func BuildServerHookRunners(doc HookConfigDocument, opts HookLoaderOptions) []HookRunner {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	runners := make([]HookRunner, 0, len(doc.Hooks))
	seenIDs := make(map[string]struct{}, len(doc.Hooks))

	for _, rule := range doc.Hooks {
		id := strings.TrimSpace(rule.ID)
		if id == "" {
			logger.Warn("skipping hook rule with empty id")
			continue
		}
		if _, dup := seenIDs[id]; dup {
			logger.Warn("skipping duplicate hook rule id", "hookId", id)
			continue
		}
		seenIDs[id] = struct{}{}
		rule.ID = id

		events, unsupported := normalizeServerHookEvents(rule.Events)
		for _, u := range unsupported {
			logger.Warn("ignoring unsupported server-side hook event", "hookId", id, "event", u)
		}
		if len(events) == 0 {
			logger.Warn("skipping hook rule with no valid server events", "hookId", id)
			continue
		}
		rule.Events = events

		switch strings.TrimSpace(strings.ToLower(rule.Type)) {
		case HookRuleTypeCommand:
			logger.Warn("refusing command hook on polyglot-server (cloud control plane only permits signed http webhooks)", "hookId", id)
			continue
		case HookRuleTypeHTTP:
			runner, err := NewHTTPWebhookHookRunner(rule, opts)
			if err != nil {
				logger.Warn("skipping invalid http hook rule", "hookId", id, "err", err)
				continue
			}
			runners = append(runners, runner)
		default:
			logger.Warn("skipping hook rule with unsupported type", "hookId", id, "type", rule.Type)
		}
	}

	return runners
}

// HTTPWebhookHookRunner executes declarative `type: "http"` hooks over signed
// HTTPS/HTTP POST requests with SSRF and response-size guardrails (ADR 0008 §5).
type HTTPWebhookHookRunner struct {
	BaseHookRunner
	rule         HookRuleConfig
	targetURL    *url.URL
	eventSet     map[string]struct{}
	allowedHosts []string
	logger       *slog.Logger
	envLookup    func(string) (string, bool)
	now          func() time.Time
	client       *http.Client
}

// NewHTTPWebhookHookRunner validates a declarative HTTP hook rule and builds a runner.
func NewHTTPWebhookHookRunner(rule HookRuleConfig, opts HookLoaderOptions) (*HTTPWebhookHookRunner, error) {
	if strings.TrimSpace(rule.ID) == "" {
		return nil, errors.New("hook id is required")
	}
	parsed, err := ValidateWebhookURL(rule.URL, opts.AllowedHosts)
	if err != nil {
		return nil, err
	}
	events, _ := normalizeServerHookEvents(rule.Events)
	if len(events) == 0 {
		return nil, errors.New("hook requires at least one valid server event")
	}
	rule.Events = events

	eventSet := make(map[string]struct{}, len(events))
	for _, ev := range events {
		eventSet[ev] = struct{}{}
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	envLookup := opts.EnvLookup
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	allowed := normalizeHostPatterns(opts.AllowedHosts)
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         safeWebhookDialContext(allowed),
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &HTTPWebhookHookRunner{
		rule:         rule,
		targetURL:    parsed,
		eventSet:     eventSet,
		allowedHosts: allowed,
		logger:       logger,
		envLookup:    envLookup,
		now:          nowFn,
		client:       client,
	}, nil
}

func (r *HTTPWebhookHookRunner) ID() string    { return r.rule.ID }
func (r *HTTPWebhookHookRunner) Enabled() bool { return r.rule.IsEnabled() }

func (r *HTTPWebhookHookRunner) subscribes(event string) bool {
	_, ok := r.eventSet[event]
	return ok
}

// ProtocolSubscriptions returns opt-in protocol-boundary subscriptions for this rule.
func (r *HTTPWebhookHookRunner) ProtocolSubscriptions() []protocol.HookSubscription {
	if !r.Enabled() {
		return nil
	}
	var subs []protocol.HookSubscription
	for _, ev := range r.rule.Events {
		spec, ok := LookupHookEventSpec(ev)
		if !ok || !spec.IsProtocol {
			continue
		}
		timeout := r.rule.ResolvedTimeoutMs(ev)
		subs = append(subs, protocol.HookSubscription{
			Event:         ev,
			TimeoutMs:     &timeout,
			FailurePolicy: r.rule.ResolvedFailurePolicy(),
		})
	}
	return subs
}

// OnSessionStart dispatches `session_start` or `session_hydrate` to the configured webhook.
func (r *HTTPWebhookHookRunner) OnSessionStart(ctx context.Context, in SessionStartHookContext) (SessionStartHookResult, error) {
	event := HookEventSessionStart
	if in.IsHydrate {
		event = HookEventSessionHydrate
	}
	if !r.Enabled() || !r.subscribes(event) {
		return SessionStartHookResult{}, nil
	}
	if !r.rule.Match.Matches(in.ProviderID, "", in.WorkspacePath, protocol.HookBranchScopeMainline) {
		return SessionStartHookResult{}, nil
	}

	payload := map[string]any{
		"schemaVersion": HookConfigSchemaVersion,
		"hookId":        r.rule.ID,
		"event":         event,
		"sessionId":     in.SessionID,
		"userId":        in.UserID,
		"profileId":     in.ProfileID,
		"workspacePath": in.WorkspacePath,
		"agentId":       in.ProviderID,
		"model":         in.Model,
		"track":         in.Track,
		"isHydrate":     in.IsHydrate,
	}

	body, err := r.postJSON(ctx, event, payload, r.rule.ResolvedTimeoutMs(event))
	if err != nil {
		return SessionStartHookResult{}, err
	}
	if len(body) == 0 {
		return SessionStartHookResult{}, nil
	}

	var resp struct {
		SystemPrompt       string            `json:"systemPrompt"`
		SystemPromptBlocks []string          `json:"systemPromptBlocks"`
		EnvOverrides       map[string]string `json:"envOverrides"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return SessionStartHookResult{}, fmt.Errorf("invalid webhook JSON response: %w", err)
	}

	var out SessionStartHookResult
	if trimmed := strings.TrimSpace(resp.SystemPrompt); trimmed != "" {
		out.SystemPromptBlocks = append(out.SystemPromptBlocks, trimmed)
	}
	for _, block := range resp.SystemPromptBlocks {
		if trimmed := strings.TrimSpace(block); trimmed != "" {
			out.SystemPromptBlocks = append(out.SystemPromptBlocks, trimmed)
		}
	}
	if len(resp.EnvOverrides) > 0 {
		out.EnvOverrides = resp.EnvOverrides
	}
	return out, nil
}

// OnProtocolHook dispatches `before_prompt` or `on_permission_request` and parses the decision.
func (r *HTTPWebhookHookRunner) OnProtocolHook(
	ctx context.Context,
	nodeID string,
	invoke protocol.HostHookInvokePayload,
) (*protocol.HostHookResultPayload, error) {
	if !r.Enabled() || !r.subscribes(invoke.Event) {
		return nil, nil
	}
	projectID := ""
	if invoke.ProjectID != nil {
		projectID = *invoke.ProjectID
	}
	if !r.rule.Match.Matches(invoke.AgentID, projectID, invoke.WorkspacePath, invoke.BranchScope) {
		return nil, nil
	}

	payload := map[string]any{
		"schemaVersion": HookConfigSchemaVersion,
		"hookId":        r.rule.ID,
		"nodeId":        nodeID,
		"invocationId":  invoke.InvocationID,
		"event":         invoke.Event,
		"sessionId":     invoke.SessionID,
		"agentId":       invoke.AgentID,
		"workspacePath": invoke.WorkspacePath,
		"branchScope":   invoke.BranchScope,
		"mainlineEpoch": invoke.MainlineEpoch,
		"timeoutMs":     invoke.TimeoutMs,
		"failurePolicy": invoke.FailurePolicy,
	}
	if invoke.ProjectID != nil {
		payload["projectId"] = *invoke.ProjectID
	}
	if invoke.BranchID != nil {
		payload["branchId"] = *invoke.BranchID
	}
	if invoke.Prompt != nil {
		payload["prompt"] = *invoke.Prompt
	}
	if len(invoke.Blocks) > 0 {
		payload["blocks"] = invoke.Blocks
	}
	if invoke.Permission != nil {
		payload["permission"] = invoke.Permission
	}

	effectiveTimeout := r.rule.ResolvedTimeoutMs(invoke.Event)
	if invoke.TimeoutMs > 0 && protocol.ClampHookTimeoutMs(invoke.TimeoutMs) < effectiveTimeout {
		effectiveTimeout = protocol.ClampHookTimeoutMs(invoke.TimeoutMs)
	}

	body, err := r.postJSON(ctx, invoke.Event, payload, effectiveTimeout)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, nil
	}

	var resp struct {
		Action             string            `json:"action"`
		Reason             *string           `json:"reason"`
		Prompt             *string           `json:"prompt"`
		Blocks             []json.RawMessage `json:"blocks"`
		PermissionOptionID *string           `json:"permissionOptionId"`
		Error              *string           `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("invalid webhook JSON response: %w", err)
	}

	action := strings.TrimSpace(resp.Action)
	if action == "" {
		if spec, ok := LookupHookEventSpec(invoke.Event); ok && spec.DefaultAction != "" {
			action = spec.DefaultAction
		} else {
			action = protocol.HookActionContinue
		}
	}

	return &protocol.HostHookResultPayload{
		InvocationID:       invoke.InvocationID,
		SessionID:          invoke.SessionID,
		Action:             action,
		Reason:             resp.Reason,
		Prompt:             resp.Prompt,
		Blocks:             resp.Blocks,
		PermissionOptionID: resp.PermissionOptionID,
		Error:              resp.Error,
	}, nil
}

// OnToolCallObserved sends a non-blocking tool call observation notification if subscribed.
func (r *HTTPWebhookHookRunner) OnToolCallObserved(ctx context.Context, in ToolCallObservedHookContext) {
	if !r.Enabled() || !r.subscribes(HookEventOnToolCallObserved) {
		return
	}
	if !r.rule.Match.Matches(in.ProviderID, "", in.WorkspacePath, protocol.HookBranchScopeMainline) {
		return
	}
	payload := map[string]any{
		"schemaVersion": HookConfigSchemaVersion,
		"hookId":        r.rule.ID,
		"event":         HookEventOnToolCallObserved,
		"sessionId":     in.SessionID,
		"userId":        in.UserID,
		"profileId":     in.ProfileID,
		"workspacePath": in.WorkspacePath,
		"agentId":       in.ProviderID,
		"model":         in.Model,
		"track":         in.Track,
		"toolCallId":    in.ToolCallID,
		"toolName":      in.ToolName,
		"status":        in.Status,
	}
	if in.Arguments != nil {
		payload["arguments"] = in.Arguments
	}
	if in.Result != nil {
		payload["result"] = in.Result
	}
	if in.ErrorMessage != "" {
		payload["errorMessage"] = in.ErrorMessage
	}
	_, _ = r.postJSON(ctx, HookEventOnToolCallObserved, payload, r.rule.ResolvedTimeoutMs(HookEventOnToolCallObserved))
}

// OnAfterTurn sends a non-blocking turn completion notification if subscribed.
func (r *HTTPWebhookHookRunner) OnAfterTurn(ctx context.Context, in AfterTurnHookContext) {
	if !r.Enabled() || !r.subscribes(HookEventAfterTurn) {
		return
	}
	if !r.rule.Match.Matches(in.ProviderID, "", "", protocol.HookBranchScopeMainline) {
		return
	}
	payload := map[string]any{
		"schemaVersion": HookConfigSchemaVersion,
		"hookId":        r.rule.ID,
		"event":         HookEventAfterTurn,
		"sessionId":     in.SessionID,
		"userId":        in.UserID,
		"profileId":     in.ProfileID,
		"agentId":       in.ProviderID,
		"model":         in.Model,
		"track":         in.Track,
		"userPrompt":    in.UserPrompt,
		"assistantText": in.AssistantText,
		"errorMessage":  in.ErrorMessage,
	}
	_, _ = r.postJSON(ctx, HookEventAfterTurn, payload, r.rule.ResolvedTimeoutMs(HookEventAfterTurn))
}

// OnSessionEnd sends a non-blocking session termination notification if subscribed.
func (r *HTTPWebhookHookRunner) OnSessionEnd(ctx context.Context, in SessionEndHookContext) {
	if !r.Enabled() || !r.subscribes(HookEventSessionEnd) {
		return
	}
	if !r.rule.Match.Matches("", "", "", protocol.HookBranchScopeMainline) {
		return
	}
	payload := map[string]any{
		"schemaVersion": HookConfigSchemaVersion,
		"hookId":        r.rule.ID,
		"event":         HookEventSessionEnd,
		"sessionId":     in.SessionID,
		"userId":        in.UserID,
		"profileId":     in.ProfileID,
		"track":         in.Track,
		"reason":        in.Reason,
	}
	_, _ = r.postJSON(ctx, HookEventSessionEnd, payload, r.rule.ResolvedTimeoutMs(HookEventSessionEnd))
}

func (r *HTTPWebhookHookRunner) postJSON(
	ctx context.Context,
	event string,
	payload map[string]any,
	timeoutMs int,
) ([]byte, error) {
	start := time.Now()
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal hook payload: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(protocol.ClampHookTimeoutMs(timeoutMs))*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, r.targetURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("build webhook request: %w", err)
	}
	for k, v := range r.rule.Headers {
		key := strings.TrimSpace(k)
		if key == "" || isReservedWebhookHeader(key) {
			continue
		}
		req.Header.Set(key, v)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Polyglot-Hooks/1.0")
	req.Header.Set("X-Polyglot-Event", event)
	req.Header.Set("X-Polyglot-Hook-Id", r.rule.ID)

	secret := r.resolveSecret()
	if secret != "" {
		ts := strconv.FormatInt(r.now().Unix(), 10)
		sig := ComputeWebhookSignature(secret, ts, bodyBytes)
		req.Header.Set("X-Polyglot-Timestamp", ts)
		req.Header.Set("X-Polyglot-Signature", "sha256="+sig)
	}

	resp, err := r.client.Do(req)
	if err != nil {
		redactedErr := redactHookError(err, secret)
		r.logger.Warn("http hook failed",
			"hookId", r.rule.ID,
			"event", event,
			"durationMs", time.Since(start).Milliseconds(),
			"err", redactedErr,
		)
		return nil, errors.New(redactedErr)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, MaxHookResponseBytes+1)
	respBytes, readErr := io.ReadAll(limited)
	if readErr != nil {
		return nil, fmt.Errorf("read webhook response: %w", readErr)
	}
	if len(respBytes) > MaxHookResponseBytes {
		return nil, fmt.Errorf("webhook response exceeded %d bytes", MaxHookResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		r.logger.Warn("http hook returned non-2xx status",
			"hookId", r.rule.ID,
			"event", event,
			"statusCode", resp.StatusCode,
			"durationMs", time.Since(start).Milliseconds(),
		)
		return nil, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}

	r.logger.Debug("http hook succeeded",
		"hookId", r.rule.ID,
		"event", event,
		"statusCode", resp.StatusCode,
		"durationMs", time.Since(start).Milliseconds(),
	)
	return bytes.TrimSpace(respBytes), nil
}

func (r *HTTPWebhookHookRunner) resolveSecret() string {
	if envName := strings.TrimSpace(r.rule.SecretEnv); envName != "" {
		if val, ok := r.envLookup(envName); ok && strings.TrimSpace(val) != "" {
			return strings.TrimSpace(val)
		}
	}
	return strings.TrimSpace(r.rule.Secret)
}

// ComputeWebhookSignature returns the lowercase hex HMAC-SHA256 of `<timestamp>.<body>`.
func ComputeWebhookSignature(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// ValidateWebhookURL checks scheme, host, cloud metadata blocklist, and optional allowlist.
func ValidateWebhookURL(rawURL string, allowedHosts []string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid webhook URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, fmt.Errorf("webhook URL scheme %q not permitted (use https)", parsed.Scheme)
	}
	host := canonicalWebhookHost(parsed.Hostname())
	if host == "" {
		return nil, errors.New("webhook URL missing host")
	}

	// Cloud metadata hosts & IPs are unconditionally blocked, even under allowlists.
	if isBlockedMetadataHost(host) {
		return nil, fmt.Errorf("webhook host %q is blocked (cloud metadata endpoint)", host)
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if isMetadataAddr(addr) {
			return nil, fmt.Errorf("webhook IP %q is blocked (cloud metadata/link-local)", host)
		}
	}

	patterns := normalizeHostPatterns(allowedHosts)
	explicitlyAllowed := hostMatchesAnyPattern(host, patterns)

	if len(patterns) > 0 && !explicitlyAllowed {
		return nil, fmt.Errorf("webhook host %q is not in configured allowlist", host)
	}
	if scheme == "http" && !explicitlyAllowed {
		return nil, fmt.Errorf("plain http:// webhook host %q requires explicit allowlist; use https://", host)
	}
	if !explicitlyAllowed {
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil && isPrivateOrLocalAddr(addr) {
			return nil, fmt.Errorf("webhook IP %q is private/loopback and not allowlisted", host)
		}
	}
	return parsed, nil
}

// ParseHookAllowedHosts splits a comma-separated allowlist flag/env value into normalized host patterns.
func ParseHookAllowedHosts(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	return normalizeHostPatterns(parts)
}

func safeWebhookDialContext(allowedPatterns []string) func(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		lowerHost := canonicalWebhookHost(host)
		if isBlockedMetadataHost(lowerHost) {
			return nil, fmt.Errorf("egress blocked to cloud metadata host %q", lowerHost)
		}
		explicitlyAllowed := hostMatchesAnyPattern(lowerHost, allowedPatterns)

		if addr, parseErr := netip.ParseAddr(lowerHost); parseErr == nil {
			addr = addr.Unmap()
			if isMetadataAddr(addr) {
				return nil, fmt.Errorf("egress blocked to cloud metadata IP %s", addr.String())
			}
			if !explicitlyAllowed && isPrivateOrLocalAddr(addr) {
				return nil, fmt.Errorf("egress blocked to non-public IP %s", addr.String())
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", lowerHost)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", lowerHost)
		}

		// Validate every resolved IP before attempting any connection.
		candidates := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			ip = ip.Unmap()
			if isMetadataAddr(ip) {
				return nil, fmt.Errorf("egress blocked: host %q resolved to cloud metadata IP %s", lowerHost, ip.String())
			}
			if !explicitlyAllowed && isPrivateOrLocalAddr(ip) {
				return nil, fmt.Errorf("egress blocked: host %q resolved to non-public IP %s", lowerHost, ip.String())
			}
			candidates = append(candidates, ip)
		}

		// Try validated IPs in order so IPv4-only containers recover if AAAA fails first.
		var lastErr error
		for _, ip := range candidates {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

var (
	thisNetworkPrefix = netip.MustParsePrefix("0.0.0.0/8")
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	linkLocalV4Prefix = netip.MustParsePrefix("169.254.0.0/16")
	reservedV4Prefix  = netip.MustParsePrefix("240.0.0.0/4")
	alibabaIMDSAddr   = netip.MustParseAddr("100.100.100.200")
	awsIMDSv6Addr     = netip.MustParseAddr("fd00:ec2::254")
	nat64WellKnown    = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local        = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFourPrefix   = netip.MustParsePrefix("2002::/16")
	teredoPrefix      = netip.MustParsePrefix("2001::/32")
)

func extractEmbeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr, true
	}
	if nat64WellKnown.Contains(addr) {
		b := addr.As16()
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	// Deprecated IPv4-compatible IPv6 `::a.b.c.d` (`::/96` excluding `::` and `::1`).
	if addr.Is6() {
		b := addr.As16()
		allZeroPrefix := true
		for i := 0; i < 12; i++ {
			if b[i] != 0 {
				allZeroPrefix = false
				break
			}
		}
		if allZeroPrefix && (b[12] != 0 || b[13] != 0 || b[14] != 0 || b[15] > 1) {
			return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
		}
	}
	return netip.Addr{}, false
}

func isMetadataAddr(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if addr == awsIMDSv6Addr {
		return true
	}
	if v4, ok := extractEmbeddedIPv4(addr); ok {
		return linkLocalV4Prefix.Contains(v4) || v4 == alibabaIMDSAddr
	}
	return false
}

func isPrivateOrLocalAddr(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if isMetadataAddr(addr) {
		return true
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() {
		return true
	}
	if v4, ok := extractEmbeddedIPv4(addr); ok {
		if thisNetworkPrefix.Contains(v4) ||
			cgnatPrefix.Contains(v4) ||
			reservedV4Prefix.Contains(v4) ||
			v4.IsPrivate() ||
			v4.IsLoopback() {
			return true
		}
	}
	return nat64WellKnown.Contains(addr) ||
		nat64Local.Contains(addr) ||
		sixToFourPrefix.Contains(addr) ||
		teredoPrefix.Contains(addr)
}

func canonicalWebhookHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return strings.TrimRight(h, ".")
}

func isBlockedMetadataHost(host string) bool {
	switch canonicalWebhookHost(host) {
	case "169.254.169.254", "169.254.170.2", "100.100.100.200", "metadata.google.internal", "metadata.goog", "fd00:ec2::254":
		return true
	default:
		return false
	}
}

func isReservedWebhookHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == "host" ||
		lower == "content-length" ||
		lower == "transfer-encoding" ||
		strings.HasPrefix(lower, "x-polyglot-")
}

func normalizeHostPatterns(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := canonicalWebhookHost(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func hostMatchesAnyPattern(host string, patterns []string) bool {
	host = canonicalWebhookHost(host)
	for _, p := range patterns {
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		} else if host == p {
			return true
		}
	}
	return false
}

func normalizeServerHookEvents(raw []string) ([]string, []string) {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	var unsupported []string
	for _, item := range raw {
		ev := strings.TrimSpace(strings.ToLower(item))
		if ev == "" {
			continue
		}
		spec, ok := LookupHookEventSpec(ev)
		if !ok {
			unsupported = append(unsupported, ev)
			continue
		}
		if _, dup := seen[spec.Name]; !dup {
			seen[spec.Name] = struct{}{}
			out = append(out, spec.Name)
		}
	}
	return out, unsupported
}

func normalizeHookPath(p string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	for len(norm) > 1 && strings.HasSuffix(norm, "/") {
		norm = strings.TrimSuffix(norm, "/")
	}
	return norm
}

func matchWorkspaceGlob(glob, normPath string) bool {
	pattern := normalizeHookPath(glob)
	if pattern == "" || normPath == "" {
		return false
	}
	var b strings.Builder
	if runtime.GOOS == "windows" {
		b.WriteString("(?i)^")
	} else {
		b.WriteString("^")
	}
	runes := []rune(pattern)
	for i := 0; i < len(runes); i++ {
		if i+2 < len(runes) && runes[i] == '*' && runes[i+1] == '*' && runes[i+2] == '/' {
			b.WriteString("(?:.*/)?")
			i += 2
			continue
		}
		ch := runes[i]
		if ch == '*' {
			if i+1 < len(runes) && runes[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		} else if ch == '?' {
			b.WriteString("[^/]")
		} else {
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(normPath)
}

var (
	urlUserinfoRe = regexp.MustCompile(`(?i)(https?://)([^/\s@]+)@`)
	urlQueryRe    = regexp.MustCompile(`(?i)(https?://[^\s?]+)\?[^\s"<>]+`)
)

func redactHookError(err error, secret string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	msg = urlUserinfoRe.ReplaceAllString(msg, "${1}[REDACTED]@")
	msg = urlQueryRe.ReplaceAllString(msg, "${1}?[REDACTED]")
	if s := strings.TrimSpace(secret); len(s) >= 4 {
		msg = strings.ReplaceAll(msg, s, "[REDACTED]")
	}
	runes := []rune(msg)
	if len(runes) > 200 {
		msg = string(runes[:200]) + "..."
	}
	return msg
}
