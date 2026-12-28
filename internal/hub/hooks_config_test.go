package hub

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
	if len(runners) != 1 || runners[0].ID() != "valid-https-hook" {
		t.Fatalf("expected 1 valid http runner (command refused), got %d", len(runners))
	}
}

func TestValidateWebhookURL_SSRFAndAllowlistGuards(t *testing.T) {
	cases := []struct {
		name      string
		url       string
		allowlist []string
		wantErr   bool
	}{
		{name: "https public host allowed by default", url: "https://hooks.example.com/v1/events", wantErr: false},
		{name: "plain http blocked without allowlist", url: "http://hooks.example.com/v1/events", wantErr: true},
		{name: "cloud metadata IP blocked", url: "https://169.254.169.254/latest/meta-data", wantErr: true},
		{name: "cloud metadata IP blocked even when allowlisted", url: "https://169.254.169.254/latest/meta-data", allowlist: []string{"169.254.169.254"}, wantErr: true},
		{name: "gcp metadata hostname blocked even under wildcard allowlist", url: "https://metadata.google.internal./computeMetadata/v1/", allowlist: []string{"*.google.internal"}, wantErr: true},
		{name: "ipv4-mapped metadata blocked", url: "https://[::ffff:169.254.169.254]/latest/meta-data", wantErr: true},
		{name: "nat64 metadata blocked", url: "https://[64:ff9b::169.254.169.254]/latest/meta-data", wantErr: true},
		{name: "cgnat metadata IP blocked even when allowlisted", url: "https://100.100.100.200/latest/meta-data", allowlist: []string{"100.100.100.200"}, wantErr: true},
		{name: "aws imdsv2 ipv6 with zone ID blocked even when allowlisted", url: "https://[fd00:ec2::254%25eth0]/latest/meta-data/", allowlist: []string{"fd00:ec2::254"}, wantErr: true},
		{name: "deprecated ipv4-compatible metadata blocked", url: "https://[::169.254.169.254]/latest/meta-data/", wantErr: true},
		{name: "this-network 0.0.0.1 blocked", url: "https://0.0.0.1/internal", wantErr: true},
		{name: "broadcast 255.255.255.255 blocked", url: "https://255.255.255.255/hook", wantErr: true},
		{name: "private RFC1918 IP blocked by default", url: "https://10.0.0.15/hooks", wantErr: true},
		{name: "loopback blocked by default on server", url: "http://127.0.0.1:9090/hooks", wantErr: true},
		{name: "loopback allowed when explicitly allowlisted", url: "http://127.0.0.1:9090/hooks", allowlist: []string{"127.0.0.1"}, wantErr: false},
		{name: "wildcard allowlist permits matching subdomain", url: "https://audit.internal.example/hooks", allowlist: []string{"*.internal.example"}, wantErr: false},
		{name: "wildcard allowlist blocks non-matching host", url: "https://evil.example.com/hooks", allowlist: []string{"*.internal.example"}, wantErr: true},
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

	cfgPath := filepath.Join(t.TempDir(), "hooks.json")
	rawCfg, err := json.Marshal(map[string]any{
		"schemaVersion": 1,
		"hooks": []map[string]any{{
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
			"match":         map[string]any{"agentIds": []string{"agy"}},
		}},
	})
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

	// 1. Opt-in protocol subscriptions
	subs := pipeline.CollectProtocolSubscriptions()
	if len(subs) != 2 || subs[0].FailurePolicy != protocol.HookFailurePolicyFailClosed {
		t.Fatalf("unexpected protocol subscriptions: %#v", subs)
	}

	// 2. SessionStart injection + HMAC signature
	startRes := pipeline.RunSessionStart(context.Background(), SessionStartHookContext{
		SessionID:  "sess-1",
		ProviderID: "agy",
		Track:      "worker",
	})
	if len(startRes.SystemPromptBlocks) != 1 || startRes.SystemPromptBlocks[0] != "[Policy] Enforce repository hygiene." {
		t.Fatalf("unexpected SessionStart blocks: %#v", startRes.SystemPromptBlocks)
	}
	if startRes.EnvOverrides["POLYGLOT_AUDIT_MODE"] != "strict" || gotHookID != "policy-webhook" || gotHeader != "acme" || gotTS != "1735000000" {
		t.Fatalf("unexpected SessionStart metadata: env=%#v hookId=%q tenant=%q ts=%q", startRes.EnvOverrides, gotHookID, gotHeader, gotTS)
	}
	wantSig := "sha256=" + ComputeWebhookSignature(testSecret, "1735000000", gotBody)
	if gotSig != wantSig {
		t.Fatalf("HMAC signature mismatch: got %q, want %q", gotSig, wantSig)
	}

	// 3. before_prompt rewrite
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
	if err != nil || res.Action != protocol.HookActionContinue || res.Prompt == nil || *res.Prompt != "[GUARDED] deploy check" {
		t.Fatalf("unexpected before_prompt result: (%#v, %v)", res, err)
	}

	// 4. on_permission_request deny
	permRes, err := pipeline.HandleHostHook(context.Background(), "node-1", protocol.HostHookInvokePayload{
		InvocationID:  "inv-2",
		Event:         protocol.HookEventOnPermissionRequest,
		SessionID:     "sess-1",
		AgentID:       "agy",
		TimeoutMs:     2000,
		FailurePolicy: protocol.HookFailurePolicyFailClosed,
	})
	if err != nil || permRes.Action != protocol.HookActionDeny || permRes.Reason == nil || !strings.Contains(*permRes.Reason, "destructive") {
		t.Fatalf("unexpected permission result: (%#v, %v)", permRes, err)
	}
}

func TestHookPipeline_MixedFailOpenAndFailClosed(t *testing.T) {
	t.Run("fail_open error does not trip fail_closed merged subscription", func(t *testing.T) {
		failOpenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer failOpenSrv.Close()

		failClosedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
		subs := pipeline.CollectProtocolSubscriptions()
		if len(subs) != 1 || subs[0].FailurePolicy != protocol.HookFailurePolicyFailClosed {
			t.Fatalf("expected merged fail_closed subscription, got %#v", subs)
		}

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
		if err != nil || res.Action != protocol.HookActionContinue {
			t.Fatalf("expected continue when only fail_open runner failed, got (%#v, %v)", res, err)
		}
	})

	t.Run("context expiry skips remaining fail_open runner and preserves rewrite", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		rClosed := &stubCancelRunner{
			id:       "closed-first",
			policy:   protocol.HookFailurePolicyFailClosed,
			onInvoke: cancel,
			rewrite:  "rewritten-by-closed",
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
		if err != nil || res.Action != protocol.HookActionContinue || res.Prompt == nil || *res.Prompt != "rewritten-by-closed" {
			t.Fatalf("expected continue with preserved rewrite, got (%#v, %v)", res, err)
		}
	})
}

func TestRedactHookErrorAndGlobParity(t *testing.T) {
	msg := redactHookError(
		&testErr{s: "Post https://alice:topsecret@hooks.example.com/hook?token=abc123&sig=CUSTOM_SECRET: EOF"},
		"CUSTOM_SECRET",
	)
	if strings.Contains(msg, "topsecret") || strings.Contains(msg, "abc123") || strings.Contains(msg, "CUSTOM_SECRET") {
		t.Fatalf("expected credentials/query/secret redacted, got %q", msg)
	}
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

func TestHookEventSpecAndToolCallObservedDispatch(t *testing.T) {
	var (
		gotEvent  string
		gotHookID string
		gotBody   map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEvent = r.Header.Get("X-Polyglot-Event")
		gotHookID = r.Header.Get("X-Polyglot-Hook-Id")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	doc := HookConfigDocument{
		SchemaVersion: 1,
		Hooks: []HookRuleConfig{
			{
				ID:     "tool-audit",
				Type:   HookRuleTypeHTTP,
				Events: []string{HookEventOnToolCallObserved, protocol.HookEventBeforePrompt},
				URL:    srv.URL,
			},
		},
	}

	runners := BuildServerHookRunners(doc, HookLoaderOptions{
		AllowedHosts: []string{"127.0.0.1"},
	})
	if len(runners) != 1 {
		t.Fatalf("expected HookEventOnToolCallObserved rule to load, got %d runners", len(runners))
	}
	subs := runners[0].ProtocolSubscriptions()
	if len(subs) != 1 || subs[0].Event != protocol.HookEventBeforePrompt {
		t.Fatalf("expected only protocol events in ProtocolSubscriptions, got %+v", subs)
	}

	pipeline := NewHookPipeline(runners...)
	pipeline.RunToolCallObserved(context.Background(), ToolCallObservedHookContext{
		SessionID:     "sess_tool_1",
		UserID:        "usr_1",
		ProviderID:    "gemini",
		WorkspacePath: "/work/repo",
		ToolCallID:    "tc_1",
		ToolName:      "read_file",
		Status:        "completed",
		Arguments:     map[string]any{"path": "README.md"},
	})

	if gotEvent != HookEventOnToolCallObserved || gotHookID != "tool-audit" {
		t.Fatalf("unexpected webhook headers: event=%q hookId=%q", gotEvent, gotHookID)
	}
	if gotBody["toolName"] != "read_file" || gotBody["toolCallId"] != "tc_1" || gotBody["sessionId"] != "sess_tool_1" {
		t.Fatalf("unexpected tool call webhook payload: %+v", gotBody)
	}
}
