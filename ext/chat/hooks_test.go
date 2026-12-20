package chat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

type recordingChatHookRunner struct {
	hub.BaseHookRunner
	mu         sync.Mutex
	starts     []hub.SessionStartHookContext
	afterTurns []hub.AfterTurnHookContext
	ends       []hub.SessionEndHookContext
	subs       []protocol.HookSubscription
	promptText string
	env        map[string]string
}

func (r *recordingChatHookRunner) ID() string { return "recording-chat-hook" }
func (r *recordingChatHookRunner) ProtocolSubscriptions() []protocol.HookSubscription {
	return r.subs
}
func (r *recordingChatHookRunner) OnSessionStart(_ context.Context, in hub.SessionStartHookContext) (hub.SessionStartHookResult, error) {
	r.mu.Lock()
	r.starts = append(r.starts, in)
	r.mu.Unlock()
	var blocks []string
	if r.promptText != "" {
		blocks = []string{r.promptText}
	}
	return hub.SessionStartHookResult{
		SystemPromptBlocks: blocks,
		EnvOverrides:       r.env,
	}, nil
}
func (r *recordingChatHookRunner) OnAfterTurn(_ context.Context, in hub.AfterTurnHookContext) {
	r.mu.Lock()
	r.afterTurns = append(r.afterTurns, in)
	r.mu.Unlock()
}
func (r *recordingChatHookRunner) OnSessionEnd(_ context.Context, in hub.SessionEndHookContext) {
	r.mu.Lock()
	r.ends = append(r.ends, in)
	r.mu.Unlock()
}

type captureNodeTransport struct {
	inbound  chan protocol.Envelope
	outbound chan protocol.Envelope
	closed   chan struct{}
	once     sync.Once
}

func newCaptureNodeTransport() *captureNodeTransport {
	return &captureNodeTransport{
		inbound:  make(chan protocol.Envelope, 16),
		outbound: make(chan protocol.Envelope, 16),
		closed:   make(chan struct{}),
	}
}

func (t *captureNodeTransport) ReadEnvelope(ctx context.Context) (protocol.Envelope, error) {
	select {
	case env := <-t.inbound:
		return env, nil
	case <-t.closed:
		return protocol.Envelope{}, context.Canceled
	case <-ctx.Done():
		return protocol.Envelope{}, ctx.Err()
	}
}

func (t *captureNodeTransport) WriteEnvelope(ctx context.Context, env protocol.Envelope) error {
	select {
	case t.outbound <- env:
		return nil
	case <-t.closed:
		return context.Canceled
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *captureNodeTransport) Close(string) error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

func TestChatManagerDirectTrackExecutesSessionStartAfterTurnAndSessionEndHooks(t *testing.T) {
	t.Parallel()

	var capturedSystem string
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SystemInstruction struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"systemInstruction"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.SystemInstruction.Parts) > 0 {
			capturedSystem = body.SystemInstruction.Parts[0].Text
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hook-ack\"}]},\"finishReason\":\"STOP\"}]}\n\n"))
	}))
	defer mockLLM.Close()

	runner := &recordingChatHookRunner{
		promptText: "[Hook Context] Recent summary attached.",
	}
	pipeline := hub.NewHookPipeline(runner)

	creds := &fakeCredentialResolver{
		entries: []fakeCredEntry{
			{
				binding: CredentialBinding{
					ID:         "cred-1",
					ProfileID:  "prof-1",
					ProviderID: direct.ProviderGemini,
					Mode:       db.CredentialModeAPIKey,
					BaseURL:    mockLLM.URL,
				},
				apiKey: "CUSTOM_API_KEY",
			},
		},
	}

	mgr, err := NewManager(Deps{
		Creds:  creds,
		Direct: direct.NewDefaultRegistry(mockLLM.Client()),
		Hooks:  pipeline,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	policy := db.CapabilityPolicy{AllowShell: true, AllowFileWrite: true, AllowNetwork: true}

	sess, err := mgr.CreateSession(context.Background(), CreateSessionInput{
		UserID:          "user-1",
		ProfileID:       "prof-1",
		Title:           "Direct Hook Test",
		ModePreference:  ModeDirect,
		ProviderID:      direct.ProviderGemini,
		SystemPrompt:    "User base prompt.",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if !strings.Contains(sess.SystemPrompt, "[Hook Context] Recent summary attached.") || !strings.Contains(sess.SystemPrompt, "User base prompt.") {
		t.Fatalf("expected hook context merged with user systemPrompt, got %q", sess.SystemPrompt)
	}

	turnRes, _, err := mgr.ExecuteDirectTurn(context.Background(), DirectTurnInput{
		SessionID:       sess.ID,
		UserID:          "user-1",
		Prompt:          "hello hooks",
		EffectivePolicy: policy,
	}, nil)
	if err != nil {
		t.Fatalf("ExecuteDirectTurn: %v", err)
	}
	if turnRes.Text != "hook-ack" {
		t.Fatalf("unexpected assistant text: %q", turnRes.Text)
	}
	if !strings.Contains(capturedSystem, "[Hook Context] Recent summary attached.") {
		t.Fatalf("expected direct LLM request systemInstruction to carry hook context, got %q", capturedSystem)
	}

	if err := mgr.DeleteSession(context.Background(), sess.ID); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}

	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.starts) != 1 || len(runner.afterTurns) != 1 || len(runner.ends) != 1 {
		t.Fatalf("expected 1 start / 1 afterTurn / 1 end, got starts=%d afterTurns=%d ends=%d",
			len(runner.starts), len(runner.afterTurns), len(runner.ends))
	}
	if runner.afterTurns[0].UserPrompt != "hello hooks" || runner.afterTurns[0].AssistantText != "hook-ack" {
		t.Fatalf("unexpected afterTurn payload: %+v", runner.afterTurns[0])
	}
	if runner.ends[0].Reason != "session_deleted" {
		t.Fatalf("unexpected session end reason: %+v", runner.ends[0])
	}
}

func TestChatManagerWorkerHydrateCarriesHookSubscriptionsAndSafeEnvOverrides(t *testing.T) {
	t.Parallel()

	timeoutMs := 1500
	runner := &recordingChatHookRunner{
		promptText: "[Worker Hook Context]",
		env: map[string]string{
			"HOOK_FLAG":      "enabled",
			"GEMINI_API_KEY": "should-not-override-secret",
		},
		subs: []protocol.HookSubscription{
			{
				Event:         protocol.HookEventBeforePrompt,
				TimeoutMs:     &timeoutMs,
				FailurePolicy: protocol.HookFailurePolicyFailClosed,
			},
		},
	}
	pipeline := hub.NewHookPipeline(runner)
	h := hub.New(hub.WithHookHandler(pipeline))
	defer h.Close()

	nodeTransport := newCaptureNodeTransport()
	nodeCtx, nodeCancel := context.WithCancel(context.Background())
	defer nodeCancel()
	go h.ServeTransport(nodeCtx, nodeTransport, auth.DeviceRecord{ID: "dev-node", Name: "Worker", Role: auth.RoleNode})

	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID: "worker-node-hook-1",
		Name:   "Worker Hook Node",
		Kind:   "acpd_daemon",
	})
	nodeTransport.inbound <- regEnv
	select {
	case <-nodeTransport.outbound: // ack
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for node.register ack")
	}

	creds := &fakeCredentialResolver{
		entries: []fakeCredEntry{
			{
				binding: CredentialBinding{
					ID:         "cred-2",
					ProfileID:  "prof-2",
					ProviderID: direct.ProviderGemini,
					Mode:       db.CredentialModeAPIKey,
				},
				apiKey: "REAL_GEMINI_KEY",
			},
		},
	}
	workers := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{WorkerID: "wrk-1", NodeID: "worker-node-hook-1"}, nil
		},
	}

	mgr, err := NewManager(Deps{
		Creds:   creds,
		Workers: workers,
		Hub:     h,
		Hooks:   pipeline,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	_, err = mgr.CreateSession(context.Background(), CreateSessionInput{
		UserID:          "user-2",
		ProfileID:       "prof-2",
		Title:           "Worker Hook Test",
		ModePreference:  ModeWorker,
		ProviderID:      direct.ProviderGemini,
		EffectivePolicy: db.CapabilityPolicy{AllowShell: true, AllowFileWrite: true, AllowNetwork: true},
	})
	if err != nil {
		t.Fatalf("CreateSession worker: %v", err)
	}

	select {
	case env := <-nodeTransport.outbound:
		if env.Type != protocol.TypeSessionHydrate {
			t.Fatalf("expected session.hydrate envelope, got %q", env.Type)
		}
		var payload struct {
			SystemPrompt      string                      `json:"systemPrompt"`
			EnvOverrides      map[string]string           `json:"envOverrides"`
			HookSubscriptions []protocol.HookSubscription `json:"hookSubscriptions"`
		}
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			t.Fatalf("unmarshal session.hydrate payload: %v", err)
		}
		if !strings.Contains(payload.SystemPrompt, "[Worker Hook Context]") {
			t.Fatalf("expected systemPrompt in session.hydrate, got %q", payload.SystemPrompt)
		}
		if payload.EnvOverrides["HOOK_FLAG"] != "enabled" {
			t.Fatalf("expected HOOK_FLAG env override, got %+v", payload.EnvOverrides)
		}
		if payload.EnvOverrides["GEMINI_API_KEY"] != "REAL_GEMINI_KEY" {
			t.Fatalf("hook env override must not clobber decrypted credential; got %q", payload.EnvOverrides["GEMINI_API_KEY"])
		}
		if len(payload.HookSubscriptions) != 1 || payload.HookSubscriptions[0].Event != protocol.HookEventBeforePrompt {
			t.Fatalf("expected hookSubscriptions in session.hydrate, got %+v", payload.HookSubscriptions)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for session.hydrate envelope")
	}
}

func TestChatManagerSwitchTrackRunsHydrateHooksWithoutDuplicatingSystemPrompt(t *testing.T) {
	t.Parallel()

	timeoutMs := 1200
	runner := &recordingChatHookRunner{
		promptText: "[SwitchTrack Hook Context]",
		env: map[string]string{
			"HYDRATE_FLAG":   "yes",
			"GEMINI_API_KEY": "must-not-clobber",
		},
		subs: []protocol.HookSubscription{
			{
				Event:         protocol.HookEventBeforePrompt,
				TimeoutMs:     &timeoutMs,
				FailurePolicy: protocol.HookFailurePolicyFailClosed,
			},
		},
	}
	pipeline := hub.NewHookPipeline(runner)
	h := hub.New(hub.WithHookHandler(pipeline))
	defer h.Close()

	nodeTransport := newCaptureNodeTransport()
	nodeCtx, nodeCancel := context.WithCancel(context.Background())
	defer nodeCancel()
	go h.ServeTransport(nodeCtx, nodeTransport, auth.DeviceRecord{ID: "dev-node-sw", Name: "Worker", Role: auth.RoleNode})

	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID: "worker-node-switch-1",
		Name:   "Worker Switch Node",
		Kind:   "acpd_daemon",
	})
	nodeTransport.inbound <- regEnv
	select {
	case <-nodeTransport.outbound: // ack
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for node.register ack")
	}

	creds := &fakeCredentialResolver{
		entries: []fakeCredEntry{
			{
				binding: CredentialBinding{
					ID:         "cred-sw",
					ProfileID:  "prof-sw",
					ProviderID: direct.ProviderGemini,
					Mode:       db.CredentialModeAPIKey,
				},
				apiKey: "REAL_SWITCH_KEY",
			},
		},
	}
	workers := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{WorkerID: "wrk-sw-1", NodeID: "worker-node-switch-1"}, nil
		},
	}

	policy := db.CapabilityPolicy{AllowShell: true, AllowFileWrite: true, AllowNetwork: true}
	mgr, err := NewManager(Deps{
		Creds:   creds,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: workers,
		Hub:     h,
		Hooks:   pipeline,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	sess, err := mgr.CreateSession(context.Background(), CreateSessionInput{
		UserID:          "user-sw",
		ProfileID:       "prof-sw",
		Title:           "Switch Track Hook Test",
		ModePreference:  ModeDirect,
		ProviderID:      direct.ProviderGemini,
		SystemPrompt:    "User base prompt.",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession direct: %v", err)
	}

	_, err = mgr.SwitchTrack(context.Background(), SwitchTrackInput{
		SessionID:       sess.ID,
		TargetTrack:     TrackWorker,
		WorkspacePath:   "/workspace/repo",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("SwitchTrack direct -> worker: %v", err)
	}

	select {
	case env := <-nodeTransport.outbound:
		if env.Type != protocol.TypeSessionHydrate {
			t.Fatalf("expected session.hydrate envelope after SwitchTrack, got %q", env.Type)
		}
		var payload struct {
			SystemPrompt      string                      `json:"systemPrompt"`
			EnvOverrides      map[string]string           `json:"envOverrides"`
			HookSubscriptions []protocol.HookSubscription `json:"hookSubscriptions"`
		}
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			t.Fatalf("unmarshal session.hydrate payload: %v", err)
		}
		if count := strings.Count(payload.SystemPrompt, "[SwitchTrack Hook Context]"); count != 1 {
			t.Fatalf("expected [SwitchTrack Hook Context] exactly once in hydrated systemPrompt, got count=%d (%q)", count, payload.SystemPrompt)
		}
		if payload.EnvOverrides["HYDRATE_FLAG"] != "yes" {
			t.Fatalf("expected HYDRATE_FLAG in hydrated envOverrides, got %+v", payload.EnvOverrides)
		}
		if payload.EnvOverrides["GEMINI_API_KEY"] != "REAL_SWITCH_KEY" {
			t.Fatalf("expected credential to take precedence over hook env override, got %q", payload.EnvOverrides["GEMINI_API_KEY"])
		}
		if len(payload.HookSubscriptions) != 1 || payload.HookSubscriptions[0].Event != protocol.HookEventBeforePrompt {
			t.Fatalf("expected hookSubscriptions on SwitchTrack hydrate, got %+v", payload.HookSubscriptions)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for SwitchTrack session.hydrate envelope")
	}

	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.starts) != 2 {
		t.Fatalf("expected 2 OnSessionStart calls (initial create + hydrate), got %d", len(runner.starts))
	}
	if runner.starts[0].IsHydrate || !runner.starts[1].IsHydrate {
		t.Fatalf("expected first start IsHydrate=false and second start IsHydrate=true, got %+v", runner.starts)
	}
	if runner.starts[1].Track != TrackWorker || runner.starts[1].ProviderID != direct.ProviderGemini {
		t.Fatalf("expected hydrate hook context to carry target track=%q provider=%q, got %+v", TrackWorker, direct.ProviderGemini, runner.starts[1])
	}
	if runner.starts[1].WorkspacePath != "/workspace/repo" {
		t.Fatalf("expected hydrate workspace path /workspace/repo, got %q", runner.starts[1].WorkspacePath)
	}
}
