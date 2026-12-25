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

func attachCaptureNode(t *testing.T, h *hub.Hub, deviceID, nodeID string) *captureNodeTransport {
	t.Helper()
	tr := &captureNodeTransport{
		inbound:  make(chan protocol.Envelope, 16),
		outbound: make(chan protocol.Envelope, 16),
		closed:   make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.ServeTransport(ctx, tr, auth.DeviceRecord{ID: deviceID, Name: "Worker", Role: auth.RoleNode})

	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID: nodeID,
		Name:   "Worker Hook Node",
		Kind:   "acpd_daemon",
	})
	tr.inbound <- regEnv
	select {
	case <-tr.outbound: // node.register ack
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for node.register ack on %s", nodeID)
	}
	return tr
}

func (tr *captureNodeTransport) ReadEnvelope(ctx context.Context) (protocol.Envelope, error) {
	select {
	case env := <-tr.inbound:
		return env, nil
	case <-tr.closed:
		return protocol.Envelope{}, context.Canceled
	case <-ctx.Done():
		return protocol.Envelope{}, ctx.Err()
	}
}

func (tr *captureNodeTransport) WriteEnvelope(ctx context.Context, env protocol.Envelope) error {
	select {
	case tr.outbound <- env:
		return nil
	case <-tr.closed:
		return context.Canceled
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (tr *captureNodeTransport) Close(string) error {
	tr.once.Do(func() { close(tr.closed) })
	return nil
}

func (tr *captureNodeTransport) expectHydrate(t *testing.T) protocol.SessionHydratePayload {
	t.Helper()
	select {
	case env := <-tr.outbound:
		if env.Type != protocol.TypeSessionHydrate {
			t.Fatalf("expected session.hydrate envelope, got %q", env.Type)
		}
		payload, err := protocol.DecodePayload[protocol.SessionHydratePayload](env)
		if err != nil {
			t.Fatalf("decode session.hydrate payload: %v", err)
		}
		return payload
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for session.hydrate envelope")
		return protocol.SessionHydratePayload{}
	}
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

	runner := &recordingChatHookRunner{promptText: "[Hook Context] Recent summary attached."}
	mgr, err := NewManager(Deps{
		Creds: &fakeCredentialResolver{
			entries: []fakeCredEntry{{
				binding: CredentialBinding{
					ID:         "cred-1",
					ProfileID:  "prof-1",
					ProviderID: direct.ProviderGemini,
					Mode:       db.CredentialModeAPIKey,
					BaseURL:    mockLLM.URL,
				},
				apiKey: "CUSTOM_API_KEY",
			}},
		},
		Direct: direct.NewDefaultRegistry(mockLLM.Client()),
		Hooks:  hub.NewHookPipeline(runner),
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
	if turnRes.Text != "hook-ack" || !strings.Contains(capturedSystem, "[Hook Context] Recent summary attached.") {
		t.Fatalf("unexpected direct turn result text=%q capturedSystem=%q", turnRes.Text, capturedSystem)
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
	if runner.afterTurns[0].UserPrompt != "hello hooks" || runner.afterTurns[0].AssistantText != "hook-ack" || runner.ends[0].Reason != "session_deleted" {
		t.Fatalf("unexpected hook payloads: afterTurn=%+v end=%+v", runner.afterTurns[0], runner.ends[0])
	}
}

func TestChatManagerWorkerAndSwitchTrackHydrateHooks(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		startDirect  bool
		workspace    string
		wantStarts   int
		wantPromptCt int
	}{
		{
			name:         "worker create carries hook subscriptions and safe env overrides",
			startDirect:  false,
			workspace:    "/workspace",
			wantStarts:   1,
			wantPromptCt: 1,
		},
		{
			name:         "switch direct to worker hydrates hooks without duplicating systemPrompt",
			startDirect:  true,
			workspace:    "/workspace/repo",
			wantStarts:   2,
			wantPromptCt: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			timeoutMs := 1500
			runner := &recordingChatHookRunner{
				promptText: "[Worker Hook Context]",
				env: map[string]string{
					"HOOK_FLAG":      "enabled",
					"GEMINI_API_KEY": "should-not-override-secret",
				},
				subs: []protocol.HookSubscription{{
					Event:         protocol.HookEventBeforePrompt,
					TimeoutMs:     &timeoutMs,
					FailurePolicy: protocol.HookFailurePolicyFailClosed,
				}},
			}
			pipeline := hub.NewHookPipeline(runner)
			h := hub.New(hub.WithHookHandler(pipeline))
			defer h.Close()

			nodeID := "worker-hook-node"
			tr := attachCaptureNode(t, h, "dev-node", nodeID)

			mgr, err := NewManager(Deps{
				Creds: &fakeCredentialResolver{
					entries: []fakeCredEntry{{
						binding: CredentialBinding{
							ID:         "cred-hook",
							ProfileID:  "prof-hook",
							ProviderID: direct.ProviderGemini,
							Mode:       db.CredentialModeAPIKey,
						},
						apiKey: "CUSTOM_API_KEY",
					}},
				},
				Direct: direct.NewDefaultRegistry(nil),
				Workers: &fakeWorkerRunner{
					enabled: true,
					ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
						return WorkerLease{WorkerID: "wrk-hook-1", NodeID: nodeID}, nil
					},
				},
				Hub:   h,
				Hooks: pipeline,
			})
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}

			policy := db.CapabilityPolicy{AllowShell: true, AllowFileWrite: true, AllowNetwork: true}
			mode := ModeWorker
			if tc.startDirect {
				mode = ModeDirect
			}
			sess, err := mgr.CreateSession(context.Background(), CreateSessionInput{
				UserID:          "user-hook",
				ProfileID:       "prof-hook",
				Title:           tc.name,
				ModePreference:  mode,
				ProviderID:      direct.ProviderGemini,
				SystemPrompt:    "User base prompt.",
				EffectivePolicy: policy,
			})
			if err != nil {
				t.Fatalf("CreateSession: %v", err)
			}

			if tc.startDirect {
				if _, err := mgr.SwitchTrack(context.Background(), SwitchTrackInput{
					SessionID:       sess.ID,
					TargetTrack:     TrackWorker,
					WorkspacePath:   tc.workspace,
					EffectivePolicy: policy,
				}); err != nil {
					t.Fatalf("SwitchTrack: %v", err)
				}
			}

			payload := tr.expectHydrate(t)
			if count := strings.Count(payload.SystemPrompt, "[Worker Hook Context]"); count != tc.wantPromptCt {
				t.Fatalf("expected [Worker Hook Context] count=%d, got %d (%q)", tc.wantPromptCt, count, payload.SystemPrompt)
			}
			if payload.EnvOverrides["HOOK_FLAG"] != "enabled" || payload.EnvOverrides["GEMINI_API_KEY"] != "CUSTOM_API_KEY" {
				t.Fatalf("unexpected envOverrides (credentials must take precedence): %+v", payload.EnvOverrides)
			}
			if len(payload.HookSubscriptions) != 1 || payload.HookSubscriptions[0].Event != protocol.HookEventBeforePrompt {
				t.Fatalf("unexpected hookSubscriptions: %+v", payload.HookSubscriptions)
			}

			runner.mu.Lock()
			defer runner.mu.Unlock()
			if len(runner.starts) != tc.wantStarts {
				t.Fatalf("expected %d OnSessionStart calls, got %d", tc.wantStarts, len(runner.starts))
			}
			if tc.startDirect {
				if runner.starts[0].IsHydrate || !runner.starts[1].IsHydrate {
					t.Fatalf("expected create IsHydrate=false then switch IsHydrate=true, got %+v", runner.starts)
				}
				if runner.starts[1].Track != TrackWorker || runner.starts[1].ProviderID != direct.ProviderGemini || runner.starts[1].WorkspacePath != tc.workspace {
					t.Fatalf("unexpected hydrate hook context: %+v", runner.starts[1])
				}
			}
		})
	}
}
