package hub

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestBuildServerHookRunners_RefusesCommandHooks(t *testing.T) {
	doc := HookConfigDocument{
		SchemaVersion: 1,
		Hooks: []HookRuleConfig{
			{
				ID:      "local-cmd-not-allowed",
				Type:    HookRuleTypeCommand,
				Events:  []string{protocol.HookEventBeforePrompt},
				Command: "sh",
				Args:    []string{"-c", "echo '{}'"},
			},
			{
				ID:     "valid-https-hook",
				Type:   HookRuleTypeHTTP,
				Events: []string{protocol.HookEventBeforePrompt},
				URL:    "https://hooks.example.com/polyglot/before-prompt",
			},
		},
	}

	runners := BuildServerHookRunners(doc, HookLoaderOptions{})
	if len(runners) != 1 {
		t.Fatalf("expected 1 valid http runner (command refused), got %d", len(runners))
	}
	if runners[0].ID() != "valid-https-hook" {
		t.Fatalf("unexpected runner id: %q", runners[0].ID())
	}
}

func TestValidateWebhookURL_SSRFAndAllowlistGuards(t *testing.T) {
	cases := []struct {
		name      string
		url       string
		allowlist []string
		wantErr   bool
	}{
		{
			name:    "https public host allowed by default",
			url:     "https://hooks.example.com/v1/events",
			wantErr: false,
		},
		{
			name:    "plain http blocked without allowlist",
			url:     "http://hooks.example.com/v1/events",
			wantErr: true,
		},
		{
			name:    "cloud metadata IP blocked",
			url:     "https://169.254.169.254/latest/meta-data",
			wantErr: true,
		},
		{
			name:    "private RFC1918 IP blocked by default",
			url:     "https://10.0.0.15/hooks",
			wantErr: true,
		},
		{
			name:    "loopback blocked by default on server",
			url:     "http://127.0.0.1:9090/hooks",
			wantErr: true,
		},
		{
			name:      "loopback allowed when explicitly allowlisted",
			url:       "http://127.0.0.1:9090/hooks",
			allowlist: []string{"127.0.0.1"},
			wantErr:   false,
		},
		{
			name:      "wildcard allowlist permits matching subdomain",
			url:       "https://audit.internal.example/hooks",
			allowlist: []string{"*.internal.example"},
			wantErr:   false,
		},
		{
			name:      "wildcard allowlist blocks non-matching host",
			url:       "https://evil.example.com/hooks",
			allowlist: []string{"*.internal.example"},
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateWebhookURL(tc.url, tc.allowlist)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q, got nil", tc.url)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.url, err)
			}
		})
	}
}

func TestHookRuleMatcher_MatchesAllDimensions(t *testing.T) {
	m := HookRuleMatcher{
		AgentIDs:       []string{"agy", "codex"},
		ProjectIDs:     []string{"acme/demo-app"},
		WorkspaceGlobs: []string{"**/polyglot*"},
		BranchScopes:   []string{"mainline"},
	}

	if !m.Matches("AGY", "acme/demo-app", `C:\Users\dev\Code\polyglot-server`, "mainline") {
		t.Fatal("expected matcher to accept matching agent/project/workspace/branch")
	}
	if m.Matches("claude", "acme/demo-app", `/work/polyglot`, "mainline") {
		t.Fatal("expected non-matching agentId to fail")
	}
	if m.Matches("agy", "other/repo", `/work/polyglot`, "mainline") {
		t.Fatal("expected non-matching projectId to fail")
	}
	if m.Matches("agy", "acme/demo-app", `/work/unrelated`, "mainline") {
		t.Fatal("expected non-matching workspaceGlob to fail")
	}
	if m.Matches("agy", "acme/demo-app", `/work/polyglot`, "side_branch") {
		t.Fatal("expected non-matching branchScope to fail")
	}
}

func TestHTTPWebhookHookRunner_HMACSigningAndLifecycle(t *testing.T) {
	const testSecret = "CUSTOM_WEBHOOK_SECRET_EXAMPLE"
	fixedNow := time.Unix(1735000000, 0).UTC()

	var (
		gotEvent  string
		gotHookID string
		gotTS     string
		gotSig    string
		gotHeader string
		gotBody   []byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEvent = r.Header.Get("X-Polyglot-Event")
		gotHookID = r.Header.Get("X-Polyglot-Hook-Id")
		gotTS = r.Header.Get("X-Polyglot-Timestamp")
		gotSig = r.Header.Get("X-Polyglot-Signature")
		gotHeader = r.Header.Get("X-Custom-Tenant")

		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch gotEvent {
		case HookEventSessionStart:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"systemPromptBlocks": []string{"[Policy] Enforce repository hygiene."},
				"envOverrides":       map[string]string{"POLYGLOT_AUDIT_MODE": "strict"},
			})
		case protocol.HookEventBeforePrompt:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"action": protocol.HookActionContinue,
				"prompt": "[GUARDED] deploy check",
			})
		case protocol.HookEventOnPermissionRequest:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"action": protocol.HookActionDeny,
				"reason": "destructive command blocked by policy",
			})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "hooks.json")
	cfgJSON := map[string]any{
		"schemaVersion": 1,
		"hooks": []map[string]any{
			{
				"id":            "policy-webhook",
				"name":          "Policy Webhook",
				"enabled":       true,
				"type":          "http",
				"events":        []string{"session_start", "before_prompt", "on_permission_request"},
				"timeoutMs":     3000,
				"failurePolicy": "fail_closed",
				"url":           srv.URL,
				"headers":       map[string]string{"X-Custom-Tenant": "acme"},
				"secretEnv":     "CUSTOM_HOOK_SECRET_ENV",
				"match": map[string]any{
					"agentIds": []string{"agy"},
				},
			},
		},
	}
	rawCfg, err := json.Marshal(cfgJSON)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	runners, err := LoadHookRunnersFromFile(cfgPath, HookLoaderOptions{
		AllowedHosts: []string{"127.0.0.1"},
		EnvLookup: func(key string) (string, bool) {
			if key == "CUSTOM_HOOK_SECRET_ENV" {
				return testSecret, true
			}
			return "", false
		},
		Now: func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("LoadHookRunnersFromFile: %v", err)
	}
	if len(runners) != 1 {
		t.Fatalf("expected 1 runner, got %d", len(runners))
	}

	pipeline := NewHookPipeline(runners...)

	// 1. Verify opt-in protocol subscriptions
	subs := pipeline.CollectProtocolSubscriptions()
	if len(subs) != 2 {
		t.Fatalf("expected 2 protocol subscriptions, got %d", len(subs))
	}
	if subs[0].FailurePolicy != protocol.HookFailurePolicyFailClosed {
		t.Fatalf("expected fail_closed policy, got %q", subs[0].FailurePolicy)
	}

	// 2. Verify SessionStart injection + HMAC signature
	startRes := pipeline.RunSessionStart(context.Background(), SessionStartHookContext{
		SessionID:  "sess-1",
		ProviderID: "agy",
		Track:      "worker",
	})
	if len(startRes.SystemPromptBlocks) != 1 || startRes.SystemPromptBlocks[0] != "[Policy] Enforce repository hygiene." {
		t.Fatalf("unexpected SessionStart blocks: %#v", startRes.SystemPromptBlocks)
	}
	if startRes.EnvOverrides["POLYGLOT_AUDIT_MODE"] != "strict" {
		t.Fatalf("unexpected env overrides: %#v", startRes.EnvOverrides)
	}
	if gotHookID != "policy-webhook" || gotHeader != "acme" || gotTS != "1735000000" {
		t.Fatalf("unexpected headers: hookId=%q tenant=%q ts=%q", gotHookID, gotHeader, gotTS)
	}
	wantSig := "sha256=" + ComputeWebhookSignature(testSecret, "1735000000", gotBody)
	if gotSig != wantSig {
		t.Fatalf("HMAC signature mismatch: got %q, want %q", gotSig, wantSig)
	}

	// 3. Verify before_prompt rewrite
	origPrompt := "deploy check"
	res, err := pipeline.HandleHostHook(context.Background(), "node-1", protocol.HostHookInvokePayload{
		InvocationID:  "inv-1",
		Event:         protocol.HookEventBeforePrompt,
		SessionID:     "sess-1",
		AgentID:       "agy",
		TimeoutMs:     2000,
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
		Prompt:        &origPrompt,
	})
	if err != nil {
		t.Fatalf("HandleHostHook before_prompt: %v", err)
	}
	if res.Action != protocol.HookActionContinue || res.Prompt == nil || *res.Prompt != "[GUARDED] deploy check" {
		t.Fatalf("unexpected before_prompt result: %#v", res)
	}

	// 4. Verify on_permission_request deny
	permRes, err := pipeline.HandleHostHook(context.Background(), "node-1", protocol.HostHookInvokePayload{
		InvocationID:  "inv-2",
		Event:         protocol.HookEventOnPermissionRequest,
		SessionID:     "sess-1",
		AgentID:       "agy",
		TimeoutMs:     2000,
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
	})
	if err != nil {
		t.Fatalf("HandleHostHook on_permission_request: %v", err)
	}
	if permRes.Action != protocol.HookActionDeny || permRes.Reason == nil || !strings.Contains(*permRes.Reason, "destructive") {
		t.Fatalf("unexpected permission result: %#v", permRes)
	}
}

func TestValidateWebhookURL_BlocksMetadataEvenUnderAllowlistAndNAT64(t *testing.T) {
	blocked := []struct {
		url       string
		allowlist []string
	}{
		{"https://169.254.169.254/latest/meta-data", []string{"169.254.169.254"}},
		{"https://metadata.google.internal./computeMetadata/v1/", []string{"*.google.internal"}},
		{"https://[::ffff:169.254.169.254]/latest/meta-data", nil},
		{"https://[64:ff9b::169.254.169.254]/latest/meta-data", nil},
		{"https://100.100.100.200/latest/meta-data", []string{"100.100.100.200"}},
		{"https://0.0.0.1/internal", nil},
	}
	for _, tc := range blocked {
		if _, err := ValidateWebhookURL(tc.url, tc.allowlist); err == nil {
			t.Fatalf("expected metadata/non-public URL %q to be blocked", tc.url)
		}
	}
}

func TestHookPipeline_MixedFailOpenAndFailClosed(t *testing.T) {
	failOpenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failOpenSrv.Close()

	failClosedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"action": protocol.HookActionContinue})
	}))
	defer failClosedSrv.Close()

	rOpen, err := NewHTTPWebhookHookRunner(HookRuleConfig{
		ID:            "open-rule",
		Type:          HookRuleTypeHTTP,
		Events:        []string{protocol.HookEventBeforePrompt},
		FailurePolicy: protocol.HookFailurePolicyFailOpen,
		URL:           failOpenSrv.URL,
	}, HookLoaderOptions{AllowedHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("rOpen: %v", err)
	}
	rClosed, err := NewHTTPWebhookHookRunner(HookRuleConfig{
		ID:            "closed-rule",
		Type:          HookRuleTypeHTTP,
		Events:        []string{protocol.HookEventBeforePrompt},
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
		URL:           failClosedSrv.URL,
	}, HookLoaderOptions{AllowedHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("rClosed: %v", err)
	}

	pipeline := NewHookPipeline(rOpen, rClosed)
	// Merged subscription advertises fail_closed to acpd.
	subs := pipeline.CollectProtocolSubscriptions()
	if len(subs) != 1 || subs[0].FailurePolicy != protocol.HookFailurePolicyFailClosed {
		t.Fatalf("expected merged fail_closed subscription, got %#v", subs)
	}

	// Failure in rOpen (fail_open) must NOT reject the prompt even though invoke carries fail_closed.
	p := "hello"
	res, err := pipeline.HandleHostHook(context.Background(), "node-1", protocol.HostHookInvokePayload{
		InvocationID:  "inv-mixed",
		Event:         protocol.HookEventBeforePrompt,
		SessionID:     "sess-1",
		AgentID:       "agy",
		TimeoutMs:     2000,
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
		Prompt:        &p,
	})
	if err != nil {
		t.Fatalf("HandleHostHook: %v", err)
	}
	if res.Action != protocol.HookActionContinue {
		t.Fatalf("expected continue when only fail_open runner failed, got %q (reason=%v)", res.Action, res.Reason)
	}
}

func TestRedactHookErrorAndGlobParity(t *testing.T) {
	rawErr := io.EOF
	_ = rawErr
	msg := redactHookError(
		&testErr{s: "Post https://alice:topsecret@hooks.example.com/hook?token=abc123&sig=CUSTOM_SECRET: EOF"},
		"CUSTOM_SECRET",
	)
	if strings.Contains(msg, "topsecret") || strings.Contains(msg, "abc123") || strings.Contains(msg, "CUSTOM_SECRET") {
		t.Fatalf("expected credentials/query/secret redacted, got %q", msg)
	}
	// Rune-safe truncation must not corrupt multi-byte UTF-8.
	longCJK := strings.Repeat("中文", 120)
	trunc := redactHookError(&testErr{s: longCJK}, "")
	if !strings.HasSuffix(trunc, "...") || len([]rune(trunc)) != 203 {
		t.Fatalf("expected rune-safe 200+3 truncation, got len=%d", len([]rune(trunc)))
	}
	if !matchWorkspaceGlob("**/polyglot", "polyglot") {
		t.Fatal("expected **/polyglot to match zero-prefix path 'polyglot'")
	}
	if !matchWorkspaceGlob("**/项目/demo", "/workspace/项目/demo") {
		t.Fatal("expected non-ASCII rune glob to match UTF-8 path")
	}
}

func TestSSRFIPv6ZoneAndDeprecatedCompatBlocked(t *testing.T) {
	blocked := []string{
		"https://[fd00:ec2::254%25eth0]/latest/meta-data/",
		"https://[::169.254.169.254]/latest/meta-data/",
		"https://255.255.255.255/hook",
	}
	for _, raw := range blocked {
		if _, err := ValidateWebhookURL(raw, nil); err == nil {
			t.Fatalf("expected %s to be blocked", raw)
		}
	}
	// Zone-ID AWS IMDSv2 IPv6 must stay blocked even under an explicit allowlist.
	if !isMetadataAddr(netip.MustParseAddr("fd00:ec2::254%eth0")) {
		t.Fatal("expected isMetadataAddr to normalize IPv6 zone IDs")
	}
}

func TestMixedPolicyContextExpirySkipsRemainingFailOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rClosed := &stubCancelRunner{
		id:     "closed-first",
		policy: protocol.HookFailurePolicyFailClosed,
		onInvoke: func() {
			cancel()
		},
		rewrite: "rewritten-by-closed",
	}
	rOpen := &stubCancelRunner{
		id:     "open-second",
		policy: protocol.HookFailurePolicyFailOpen,
	}
	pipeline := NewHookPipeline(rClosed, rOpen)
	p := "original"
	res, err := pipeline.HandleHostHook(ctx, "node-1", protocol.HostHookInvokePayload{
		InvocationID:  "inv-budget-mixed",
		Event:         protocol.HookEventBeforePrompt,
		SessionID:     "sess-1",
		AgentID:       "agy",
		TimeoutMs:     2000,
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
		Prompt:        &p,
	})
	if err != nil {
		t.Fatalf("HandleHostHook: %v", err)
	}
	if res.Action != protocol.HookActionContinue {
		t.Fatalf("expected continue when only remaining runner is fail_open, got %q", res.Action)
	}
	if res.Prompt == nil || *res.Prompt != "rewritten-by-closed" {
		t.Fatalf("expected rewrite preserved, got %v", res.Prompt)
	}
}

type stubCancelRunner struct {
	BaseHookRunner
	id       string
	policy   string
	onInvoke func()
	rewrite  string
}

func (s *stubCancelRunner) ID() string { return s.id }
func (s *stubCancelRunner) ProtocolSubscriptions() []protocol.HookSubscription {
	ms := 1000
	return []protocol.HookSubscription{{Event: protocol.HookEventBeforePrompt, FailurePolicy: s.policy, TimeoutMs: &ms}}
}
func (s *stubCancelRunner) OnProtocolHook(_ context.Context, _ string, invoke protocol.HostHookInvokePayload) (*protocol.HostHookResultPayload, error) {
	if s.onInvoke != nil {
		s.onInvoke()
	}
	res := &protocol.HostHookResultPayload{
		InvocationID: invoke.InvocationID,
		SessionID:    invoke.SessionID,
		Action:       protocol.HookActionContinue,
	}
	if s.rewrite != "" {
		rw := s.rewrite
		res.Prompt = &rw
	}
	return res, nil
}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }
