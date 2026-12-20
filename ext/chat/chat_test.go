package chat

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

type fakeCredEntry struct {
	binding CredentialBinding
	apiKey  string
}

type fakeCredentialResolver struct {
	entries []fakeCredEntry
}

func (f *fakeCredentialResolver) FindBinding(
	_ context.Context,
	profileID string,
	providerID string,
	canonical func(string) string,
) (CredentialBinding, bool, error) {
	target := providerID
	if canonical != nil {
		target = canonical(providerID)
	}
	for _, e := range f.entries {
		if e.binding.ProfileID != profileID {
			continue
		}
		cand := e.binding.ProviderID
		if canonical != nil {
			cand = canonical(cand)
		}
		if strings.EqualFold(e.binding.ProviderID, providerID) || cand == target {
			return e.binding, true, nil
		}
	}
	return CredentialBinding{}, false, nil
}

func (f *fakeCredentialResolver) DecryptDirectAPIKey(
	ctx context.Context,
	profileID string,
	providerID string,
	canonical func(string) string,
) (string, string, error) {
	b, ok, err := f.FindBinding(ctx, profileID, providerID, canonical)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", direct.ErrMissingAPIKey
	}
	if b.Mode != db.CredentialModeAPIKey {
		return "", "", fmt.Errorf("%w: mode %q is not api_key", ErrComplianceRejected, b.Mode)
	}
	for _, e := range f.entries {
		if e.binding.ID == b.ID {
			return e.apiKey, b.BaseURL, nil
		}
	}
	return "", "", direct.ErrMissingAPIKey
}

type fakeWorkerRunner struct {
	enabled bool
	ensure  func(ctx context.Context, in WorkerEnsureInput) (WorkerLease, error)
	onStop  func(workerID, reason string)
	mu      sync.Mutex
	stopped []string
}

func (f *fakeWorkerRunner) Enabled() bool { return f.enabled }

func (f *fakeWorkerRunner) EnsureWorker(ctx context.Context, in WorkerEnsureInput) (WorkerLease, error) {
	if !f.enabled {
		return WorkerLease{}, ErrWorkerUnavailable
	}
	return f.ensure(ctx, in)
}

func (f *fakeWorkerRunner) StopWorker(_ context.Context, workerID, reason string) error {
	f.mu.Lock()
	f.stopped = append(f.stopped, workerID)
	f.mu.Unlock()
	if f.onStop != nil {
		f.onStop(workerID, reason)
	}
	return nil
}

func TestDecideTrackComplianceAndPolicyGuardrails(t *testing.T) {
	familyPolicy := db.CapabilityPolicy{
		AllowedProviders: []string{"gemini"},
		AllowedModels:    []string{"gemini-4-hydrogen", "gemini-3.5-flash-lite"},
		AllowShell:       false,
		AllowFileWrite:   false,
		AllowComputerUse: false,
	}

	// 1. Official api_key + no OS needs + supported provider -> auto selects direct.
	dec, err := DecideTrack(DecisionInput{
		ModePreference: ModeAuto,
		ProviderID:     "gemini",
		Model:          "gemini-4-hydrogen",
		CredentialMode: db.CredentialModeAPIKey,
		Policy:         familyPolicy,
		DirectSupports: true,
	})
	if err != nil || dec.Track != TrackDirect {
		t.Fatalf("expected direct track, got dec=%+v err=%v", dec, err)
	}

	// 2. oauth_home MUST be unconditionally rejected on direct track (ADR 0003 compliance guardrail).
	if _, err := DecideTrack(DecisionInput{
		ModePreference: ModeDirect,
		ProviderID:     "gemini",
		Model:          "gemini-4-hydrogen",
		CredentialMode: db.CredentialModeOAuthHome,
		Policy:         familyPolicy,
		DirectSupports: true,
	}); err == nil || !strings.Contains(err.Error(), "oauth_home") {
		t.Fatalf("expected compliance rejection for oauth_home on direct, got %v", err)
	}

	// 3. Disallowed model rejected with ErrPolicyForbidden.
	if _, err := DecideTrack(DecisionInput{
		ModePreference: ModeDirect,
		ProviderID:     "gemini",
		Model:          "gemini-4-carbon",
		CredentialMode: db.CredentialModeAPIKey,
		Policy:         familyPolicy,
		DirectSupports: true,
	}); err == nil {
		t.Fatalf("expected disallowed model to be rejected")
	}

	// 4. Restricted M profile cannot escalate to shell on worker upgrade.
	if _, err := DecideTrack(DecisionInput{
		ModePreference: ModeWorker,
		ProviderID:     "gemini",
		Model:          "gemini-4-hydrogen",
		CredentialMode: db.CredentialModeAPIKey,
		Policy:         familyPolicy,
		Requirements:   CapabilityRequirements{NeedShell: true},
		DirectSupports: true,
		WorkerEnabled:  true,
	}); err == nil {
		t.Fatalf("expected shell escalation to be forbidden")
	}

	// 5. Developer profile needing shell routes to worker in auto mode.
	devPolicy := db.CapabilityPolicy{AllowShell: true, AllowFileWrite: true, AllowNetwork: true}
	dec2, err := DecideTrack(DecisionInput{
		ModePreference: ModeAuto,
		ProviderID:     "gemini",
		Model:          "gemini-4-hydrogen",
		CredentialMode: db.CredentialModeAPIKey,
		Policy:         devPolicy,
		Requirements:   CapabilityRequirements{NeedShell: true},
		DirectSupports: true,
		WorkerEnabled:  true,
	})
	if err != nil || dec2.Track != TrackWorker {
		t.Fatalf("expected worker track for shell request, got dec=%+v err=%v", dec2, err)
	}
}

func TestDirectGeminiTurnUpgradeToWorkerHydrateAndDowngrade(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 15, 30, 0, 0, time.UTC)

	sqlStore, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sqlStore.Close() }()

	authStore, err := auth.OpenWithBackend(sqlStore)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	h := hub.New()
	defer h.Close()

	// Mock official Gemini SSE endpoint.
	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "AIza-family-key-123" {
			http.Error(w, "invalid api key", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"Hydrogen "}]}}]}`)
		_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"ready!"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":3,"totalTokenCount":11}}`)
	}))
	defer geminiSrv.Close()

	// Seed SA profile in Core DB + inject fake CredentialResolver (zero ext/credentials import!).
	prof := db.ProfileRecord{
		ID:        "prof_home",
		UserID:    db.DefaultAdminUserID,
		Name:      "Home Gemini",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowedProviders: []string{"gemini"},
			AllowedModels:    []string{"gemini-4-hydrogen"},
			AllowShell:       true,
			AllowFileWrite:   true,
			AllowNetwork:     true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sqlStore.UpsertProfile(ctx, prof); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	credsFake := &fakeCredentialResolver{
		entries: []fakeCredEntry{{
			binding: CredentialBinding{
				ID:         "cred_gemini",
				ProfileID:  prof.ID,
				ProviderID: "gemini",
				Mode:       db.CredentialModeAPIKey,
				BaseURL:    geminiSrv.URL,
				Ref:        "profiles/prof_home/credentials/gemini",
			},
			apiKey: "AIza-family-key-123",
		}},
	}

	var hydrateMu sync.Mutex
	var hydratedEnv *protocol.Envelope
	hydrateDone := make(chan struct{}, 1)

	var srvURL string
	_, workerToken, err := authStore.MintWorkerToken(auth.WorkerTokenOptions{
		UserID: db.DefaultAdminUserID,
		NodeID: "worker-upgrade-1",
	})
	if err != nil {
		t.Fatalf("MintWorkerToken: %v", err)
	}

	workerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(ctx context.Context, in WorkerEnsureInput) (WorkerLease, error) {
			// Simulate worker node registering on Hub WS with its ephemeral worker token.
			wsURL := "ws" + strings.TrimPrefix(srvURL, "http") + "/v1/ws"
			dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			ws, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
				HTTPHeader: http.Header{"Authorization": []string{"Bearer " + workerToken}},
			})
			if err != nil {
				return WorkerLease{}, err
			}
			t.Cleanup(func() { _ = ws.CloseNow() })

			reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
				NodeID: "worker-upgrade-1",
				Name:   "Upgraded Worker",
			})
			rawReg, _ := json.Marshal(reg)
			_ = ws.Write(dialCtx, websocket.MessageText, rawReg)

			go func() {
				for {
					_, msg, err := ws.Read(context.Background())
					if err != nil {
						return
					}
					var env protocol.Envelope
					if json.Unmarshal(msg, &env) == nil && env.Type == protocol.TypeSessionHydrate {
						hydrateMu.Lock()
						cp := env
						hydratedEnv = &cp
						hydrateMu.Unlock()
						select {
						case hydrateDone <- struct{}{}:
						default:
						}
					}
				}
			}()

			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if _, online := h.FindNode("worker-upgrade-1"); online {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			return WorkerLease{WorkerID: "wrk_upgrade_1", NodeID: "worker-upgrade-1"}, nil
		},
	}

	reg := direct.NewDefaultRegistry(geminiSrv.Client())
	chatMgr, err := NewManager(Deps{
		SQLDB:   sqlStore.SQLDB(),
		Creds:   credsFake,
		Direct:  reg,
		Workers: workerFake,
		Hub:     h,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	mux := http.NewServeMux()
	NewHandler(chatMgr, authStore).RegisterRoutes(mux, auth.RequireBearer(authStore))
	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	// Mint SA device Bearer token.
	code, err := authStore.GeneratePairingCodeForUser(5*time.Minute, "test", db.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	_, saToken, err := authStore.RedeemPairingCode(code.Code, "SA Web", auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode: %v", err)
	}

	// 1. Create cloud session in mode=auto -> automatically chooses sandbox-free "direct" track.
	createReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cloud-sessions",
		strings.NewReader(`{"profileId":"prof_home","title":"Family Chat","mode":"auto","providerId":"gemini","enableGoogleSearch":true}`))
	createReq.Header.Set("Authorization", "Bearer "+saToken)
	createResp, err := http.DefaultClient.Do(createReq)
	if err != nil {
		t.Fatalf("POST /v1/cloud-sessions: %v", err)
	}
	var createOut struct {
		OK      bool          `json:"ok"`
		Session SessionRecord `json:"session"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&createOut)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated || createOut.Session.Track != TrackDirect || createOut.Session.Model != direct.DefaultGeminiModel {
		t.Fatalf("create session failed: status=%d out=%+v", createResp.StatusCode, createOut)
	}

	// 2. Execute direct turn with Accept: text/event-stream SSE.
	turnReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cloud-sessions/"+createOut.Session.ID+"/turns",
		strings.NewReader(`{"prompt":"Hello Hydrogen!"}`))
	turnReq.Header.Set("Authorization", "Bearer "+saToken)
	turnReq.Header.Set("Accept", "text/event-stream")
	turnResp, err := http.DefaultClient.Do(turnReq)
	if err != nil {
		t.Fatalf("POST turn SSE: %v", err)
	}
	sseBytes, _ := io.ReadAll(turnResp.Body)
	_ = turnResp.Body.Close()
	sseText := string(sseBytes)
	if turnResp.StatusCode != http.StatusOK || !strings.Contains(sseText, "event: delta") || !strings.Contains(sseText, "Hydrogen ready!") || !strings.Contains(sseText, "event: done") {
		t.Fatalf("unexpected SSE output (status=%d): %s", turnResp.StatusCode, sseText)
	}

	// 3. Upgrade session direct -> worker; verify session.hydrate carried history + GEMINI_API_KEY.
	switchReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cloud-sessions/"+createOut.Session.ID+"/switch",
		strings.NewReader(`{"targetTrack":"worker","workspacePath":"/workspace","requirements":{"needShell":true}}`))
	switchReq.Header.Set("Authorization", "Bearer "+saToken)
	switchResp, err := http.DefaultClient.Do(switchReq)
	if err != nil {
		t.Fatalf("POST switch to worker: %v", err)
	}
	var switchOut struct {
		OK      bool          `json:"ok"`
		Session SessionRecord `json:"session"`
	}
	_ = json.NewDecoder(switchResp.Body).Decode(&switchOut)
	_ = switchResp.Body.Close()
	if switchResp.StatusCode != http.StatusOK || switchOut.Session.Track != TrackWorker || switchOut.Session.UpgradedFrom != TrackDirect || switchOut.Session.WorkerID != "wrk_upgrade_1" || !switchOut.Session.Hydrated {
		t.Fatalf("switch to worker failed: status=%d out=%+v", switchResp.StatusCode, switchOut)
	}
	if len(switchOut.Session.Transcript) != 2 {
		t.Fatalf("expected 2 transcript messages preserved on upgrade, got %d", len(switchOut.Session.Transcript))
	}

	select {
	case <-hydrateDone:
		hydrateMu.Lock()
		rawPayload := string(hydratedEnv.Payload)
		hydrateMu.Unlock()
		if !strings.Contains(rawPayload, "Hello Hydrogen!") || !strings.Contains(rawPayload, "AIza-family-key-123") {
			t.Fatalf("hydrate payload missing transcript or envOverrides: %s", rawPayload)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for session.hydrate on worker")
	}

	// Calling direct turn while on worker track must return 409 Conflict (ErrTrackMismatch).
	mismatchReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cloud-sessions/"+createOut.Session.ID+"/turns",
		strings.NewReader(`{"prompt":"Should fail on worker track"}`))
	mismatchReq.Header.Set("Authorization", "Bearer "+saToken)
	mismatchResp, err := http.DefaultClient.Do(mismatchReq)
	if err != nil {
		t.Fatalf("mismatch turn: %v", err)
	}
	_ = mismatchResp.Body.Close()
	if mismatchResp.StatusCode != http.StatusConflict {
		t.Fatalf("direct turn on worker session status = %d, want 409", mismatchResp.StatusCode)
	}

	// 4. Downgrade worker -> direct: must stop the worker immediately and keep transcript intact.
	downReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cloud-sessions/"+createOut.Session.ID+"/switch",
		strings.NewReader(`{"targetTrack":"direct"}`))
	downReq.Header.Set("Authorization", "Bearer "+saToken)
	downResp, err := http.DefaultClient.Do(downReq)
	if err != nil {
		t.Fatalf("POST downgrade to direct: %v", err)
	}
	var downOut struct {
		OK      bool          `json:"ok"`
		Session SessionRecord `json:"session"`
	}
	_ = json.NewDecoder(downResp.Body).Decode(&downOut)
	_ = downResp.Body.Close()
	if downResp.StatusCode != http.StatusOK || downOut.Session.Track != TrackDirect || downOut.Session.WorkerID != "" || downOut.Session.UpgradedFrom != TrackWorker {
		t.Fatalf("downgrade to direct failed: status=%d out=%+v", downResp.StatusCode, downOut)
	}
	workerFake.mu.Lock()
	if len(workerFake.stopped) != 1 || workerFake.stopped[0] != "wrk_upgrade_1" {
		t.Fatalf("expected wrk_upgrade_1 stopped on downgrade, got %+v", workerFake.stopped)
	}
	workerFake.mu.Unlock()
}

func TestDirectToC2CDesktopHandoffDeliversSessionHydrate(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)

	sqlStore, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sqlStore.Close() }()

	authStore, err := auth.OpenWithBackend(sqlStore)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	h := hub.New()
	defer h.Close()

	prof := db.ProfileRecord{
		ID:        "prof_c2c",
		UserID:    db.DefaultAdminUserID,
		Name:      "Default",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowShell:     true,
			AllowFileWrite: true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	_ = sqlStore.UpsertProfile(ctx, prof)

	credsFake := &fakeCredentialResolver{
		entries: []fakeCredEntry{{
			binding: CredentialBinding{
				ID:         "cred_c2c",
				ProfileID:  prof.ID,
				ProviderID: "gemini",
				Mode:       db.CredentialModeAPIKey,
				Ref:        "profiles/prof_c2c/credentials/gemini",
			},
			apiKey: "AIza-desktop-key",
		}},
	}

	chatMgr, err := NewManager(Deps{
		SQLDB:  sqlStore.SQLDB(),
		Creds:  credsFake,
		Direct: direct.NewDefaultRegistry(nil),
		Hub:    h,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	mux := http.NewServeMux()
	NewHandler(chatMgr, authStore).RegisterRoutes(mux, auth.RequireBearer(authStore))
	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	code, _ := authStore.GeneratePairingCodeForUser(5*time.Minute, "desktop", db.DefaultAdminUserID)
	_, devToken, _ := authStore.RedeemPairingCode(code.Code, "My Desktop", auth.RoleDual)

	// Connect an online C2C Desktop Node to Hub /v1/ws.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + devToken}},
	})
	if err != nil {
		t.Fatalf("dial desktop node: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()

	reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID: "desktop-home-1",
		Name:   "Home PC",
	})
	rawReg, _ := json.Marshal(reg)
	_ = ws.Write(dialCtx, websocket.MessageText, rawReg)

	// Wait for node registration.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, online := h.FindNode("desktop-home-1"); online {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Create a direct session, seed a message in its transcript, and hand it off to desktop-home-1.
	sess, err := chatMgr.CreateSession(ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       prof.ID,
		Title:           "Hand Me Off",
		ModePreference:  ModeDirect,
		ProviderID:      "gemini",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	chatMgr.mu.Lock()
	chatMgr.sessions[sess.ID].Transcript = []direct.Message{
		{Role: "user", Text: "Draft a Rust CLI"},
		{Role: "assistant", Text: "Sure, here is the plan."},
	}
	chatMgr.mu.Unlock()

	hydrateCh := make(chan protocol.Envelope, 1)
	go func() {
		for {
			_, msg, err := ws.Read(dialCtx)
			if err != nil {
				return
			}
			var env protocol.Envelope
			if json.Unmarshal(msg, &env) == nil && env.Type == protocol.TypeSessionHydrate {
				hydrateCh <- env
				return
			}
		}
	}()

	switched, err := chatMgr.SwitchTrack(ctx, SwitchTrackInput{
		SessionID:       sess.ID,
		TargetTrack:     TrackC2C,
		TargetNodeID:    "desktop-home-1",
		WorkspacePath:   "/Users/dev/polyglot",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("SwitchTrack to c2c: %v", err)
	}
	if switched.Track != TrackC2C || !switched.Hydrated || switched.NodeID != "desktop-home-1" {
		t.Fatalf("unexpected c2c switched session: %+v", switched)
	}

	select {
	case env := <-hydrateCh:
		payloadStr := string(env.Payload)
		if !strings.Contains(payloadStr, "Draft a Rust CLI") || !strings.Contains(payloadStr, "GEMINI_API_KEY") || !strings.Contains(payloadStr, "/Users/dev/polyglot") || !strings.Contains(payloadStr, `"entries"`) {
			t.Fatalf("unexpected hydrate payload: %s", payloadStr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for session.hydrate envelope on C2C Desktop Node")
	}
}

func TestCreateWorkerSessionHydratesWithCanonicalAgentAndWorkspace(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 17, 30, 0, 0, time.UTC)

	sqlStore, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sqlStore.Close() }()

	authStore, err := auth.OpenWithBackend(sqlStore)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	h := hub.New()
	defer h.Close()

	prof := db.ProfileRecord{
		ID:        "prof_worker_create",
		UserID:    db.DefaultAdminUserID,
		Name:      "Worker Direct Profile",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowShell:     true,
			AllowFileWrite: true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	_ = sqlStore.UpsertProfile(ctx, prof)

	credsFake := &fakeCredentialResolver{
		entries: []fakeCredEntry{{
			binding: CredentialBinding{
				ID:         "cred_worker_gemini",
				ProfileID:  prof.ID,
				ProviderID: "gemini",
				Mode:       db.CredentialModeAPIKey,
				Ref:        "profiles/prof_worker_create/credentials/gemini",
			},
			apiKey: "AIza-sandbox-key-999",
		}},
	}

	mux := http.NewServeMux()
	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, workerToken, err := authStore.MintWorkerToken(auth.WorkerTokenOptions{
		UserID: db.DefaultAdminUserID,
		NodeID: "worker-create-1",
	})
	if err != nil {
		t.Fatalf("MintWorkerToken: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	ws, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + workerToken}},
	})
	if err != nil {
		t.Fatalf("dial worker ws: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()

	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:          "worker-create-1",
		Name:            "Polyglot Cloud Sandbox",
		Kind:            "acpd_daemon",
		Platform:        "linux",
		AppVersion:      "0.1.0",
		ProtocolVersion: protocol.ProtocolVersion,
	})
	rawReg, _ := json.Marshal(regEnv)
	if err := ws.Write(dialCtx, websocket.MessageText, rawReg); err != nil {
		t.Fatalf("write node.register: %v", err)
	}
	for i := 0; i < 40; i++ {
		if _, ok := h.FindNode("worker-create-1"); ok {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	hydrateCh := make(chan protocol.Envelope, 1)
	go func() {
		for {
			_, msg, err := ws.Read(dialCtx)
			if err != nil {
				return
			}
			var env protocol.Envelope
			if json.Unmarshal(msg, &env) == nil && env.Type == protocol.TypeSessionHydrate {
				hydrateCh <- env
				return
			}
		}
	}()

	workerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{
				WorkerID: "wrk_create_1",
				NodeID:   "worker-create-1",
			}, nil
		},
	}

	chatMgr, err := NewManager(Deps{
		SQLDB:   sqlStore.SQLDB(),
		Creds:   credsFake,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: workerFake,
		Hub:     h,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	sess, err := chatMgr.CreateSession(ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       prof.ID,
		Title:           "Sandbox Direct Create",
		ModePreference:  ModeWorker,
		ProviderID:      "google",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("CreateSession(worker): %v", err)
	}
	if sess.Track != TrackWorker || !sess.Hydrated || sess.NodeID != "worker-create-1" {
		t.Fatalf("unexpected worker session: %+v", sess)
	}

	select {
	case env := <-hydrateCh:
		var payload struct {
			SessionID     string            `json:"sessionId"`
			AgentID       string            `json:"agentId"`
			WorkspacePath string            `json:"workspacePath"`
			Entries       []json.RawMessage `json:"entries"`
			EnvOverrides  map[string]string `json:"envOverrides"`
		}
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			t.Fatalf("unmarshal hydrate payload: %v", err)
		}
		if payload.SessionID != sess.ID || payload.AgentID != "gemini" || payload.WorkspacePath != "/workspace" || payload.EnvOverrides["GEMINI_API_KEY"] != "AIza-sandbox-key-999" {
			t.Fatalf("unexpected hydrate payload: %+v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for session.hydrate on newly created worker")
	}
}

func TestSwitchTrackWorkerToDirectSyncsCanonicalEntries(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	sqlStore, err := db.OpenSQLite(ctx, filepath.Join(t.TempDir(), "polyglot.db"), db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sqlStore.Close() }()

	authStore, err := auth.OpenWithBackend(sqlStore)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	h := hub.New()
	defer h.Close()

	prof := db.ProfileRecord{
		ID:        "prof_worker_return",
		UserID:    db.DefaultAdminUserID,
		Name:      "Worker Return Profile",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowShell:     true,
			AllowFileWrite: true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	_ = sqlStore.UpsertProfile(ctx, prof)

	credsFake := &fakeCredentialResolver{
		entries: []fakeCredEntry{{
			binding: CredentialBinding{
				ID:         "cred_return_gemini",
				ProfileID:  prof.ID,
				ProviderID: "gemini",
				Mode:       db.CredentialModeAPIKey,
				Ref:        "profiles/prof_worker_return/credentials/gemini",
			},
			apiKey: "AIza-return-key-123",
		}},
	}

	mux := http.NewServeMux()
	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, workerToken, err := authStore.MintWorkerToken(auth.WorkerTokenOptions{
		UserID: db.DefaultAdminUserID,
		NodeID: "worker-return-1",
	})
	if err != nil {
		t.Fatalf("MintWorkerToken: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	ws, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + workerToken}},
	})
	if err != nil {
		t.Fatalf("dial worker ws: %v", err)
	}
	defer func() { _ = ws.CloseNow() }()

	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:          "worker-return-1",
		Name:            "Polyglot Cloud Sandbox",
		Kind:            "acpd_daemon",
		Platform:        "linux",
		AppVersion:      "0.1.0",
		ProtocolVersion: protocol.ProtocolVersion,
	})
	rawReg, _ := json.Marshal(regEnv)
	if err := ws.Write(dialCtx, websocket.MessageText, rawReg); err != nil {
		t.Fatalf("write node.register: %v", err)
	}
	for i := 0; i < 40; i++ {
		if _, ok := h.FindNode("worker-return-1"); ok {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Track ordering: snapshot pull must happen BEFORE StopWorker is invoked.
	var order []string
	var orderMu sync.Mutex
	recordOrder := func(step string) {
		orderMu.Lock()
		order = append(order, step)
		orderMu.Unlock()
	}

	var createdSessionID string
	go func() {
		for {
			_, msg, err := ws.Read(dialCtx)
			if err != nil {
				return
			}
			var env protocol.Envelope
			if json.Unmarshal(msg, &env) != nil {
				continue
			}
			if env.Type == protocol.TypeSessionSubscribe {
				recordOrder("snapshot_fetched")
				streamingTrue := true
				sideBranchID := "br_side_1"
				snapEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, map[string]any{
					"header": map[string]any{
						"id":     createdSessionID,
						"nodeId": "worker-return-1",
					},
					"seq": 5,
					"entries": []protocol.TranscriptEntry{
						{
							ID:        "wrk_u_1",
							Timestamp: now.Add(time.Second),
							Type:      protocol.EntryTypeUserPrompt,
							Text:      "Create /tmp/test.txt inside sandbox",
						},
						{
							ID:          "wrk_a_1",
							Timestamp:   now.Add(2 * time.Second),
							Type:        protocol.EntryTypeAssistantMessage,
							Text:        "Created /tmp/test.txt successfully.",
							IsStreaming: &streamingTrue,
						},
						{
							ID:        "wrk_detached_1",
							Timestamp: now.Add(3 * time.Second),
							Type:      protocol.EntryTypeAssistantMessage,
							Text:      "Detached turn should be excluded",
							Detached:  true,
						},
						{
							ID:        "wrk_branch_1",
							Timestamp: now.Add(4 * time.Second),
							Type:      protocol.EntryTypeAssistantMessage,
							Text:      "Side-branch turn should be excluded",
							BranchID:  &sideBranchID,
						},
					},
				})
				rawSnap, _ := json.Marshal(snapEnv)
				_ = ws.Write(dialCtx, websocket.MessageText, rawSnap)
			}
		}
	}()

	workerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{
				WorkerID: "wrk_return_1",
				NodeID:   "worker-return-1",
			}, nil
		},
		onStop: func(_ string, _ string) {
			recordOrder("worker_stopped")
		},
	}

	chatMgr, err := NewManager(Deps{
		SQLDB:   sqlStore.SQLDB(),
		Creds:   credsFake,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: workerFake,
		Hub:     h,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	sess, err := chatMgr.CreateSession(ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       prof.ID,
		Title:           "Worker Return Sync",
		ModePreference:  ModeWorker,
		ProviderID:      "gemini",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("CreateSession(worker): %v", err)
	}
	createdSessionID = sess.ID

	// Seed an existing entry with the same ID as wrk_u_1 to verify deduplication.
	if err := chatMgr.store.appendEntries(ctx, sess.ID, 0, []protocol.TranscriptEntry{{
		ID:        "wrk_u_1",
		Timestamp: now.Add(time.Second),
		Type:      protocol.EntryTypeUserPrompt,
		Text:      "Create /tmp/test.txt inside sandbox",
	}}, "", now); err != nil {
		t.Fatalf("seed existing entry: %v", err)
	}
	chatMgr.mu.Lock()
	chatMgr.sessions[sess.ID].Entries = []protocol.TranscriptEntry{{
		ID:        "wrk_u_1",
		Timestamp: now.Add(time.Second),
		Type:      protocol.EntryTypeUserPrompt,
		Text:      "Create /tmp/test.txt inside sandbox",
	}}
	chatMgr.sessions[sess.ID].EntryCount = 1
	chatMgr.sessions[sess.ID].entriesLoaded = true
	chatMgr.mu.Unlock()

	downgraded, err := chatMgr.SwitchTrack(ctx, SwitchTrackInput{
		SessionID:       sess.ID,
		TargetTrack:     TrackDirect,
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("SwitchTrack(direct): %v", err)
	}
	if downgraded.Track != TrackDirect || downgraded.WorkerID != "" || downgraded.NodeID != "" {
		t.Fatalf("unexpected downgraded state: %+v", downgraded)
	}
	if len(downgraded.Entries) != 2 || len(downgraded.Transcript) != 2 {
		t.Fatalf("expected 2 deduplicated active mainline entries after downgrade, got entries=%d transcript=%d", len(downgraded.Entries), len(downgraded.Transcript))
	}
	if downgraded.Entries[0].IsStreaming != nil {
		t.Fatalf("expected user_prompt IsStreaming to be nil, got %v", *downgraded.Entries[0].IsStreaming)
	}
	if downgraded.Entries[1].IsStreaming == nil || *downgraded.Entries[1].IsStreaming {
		t.Fatalf("expected synced assistant_message IsStreaming to be explicit false (required by hub-protocol-v1 schema), got %v", downgraded.Entries[1].IsStreaming)
	}
	if downgraded.Transcript[0].Text != "Create /tmp/test.txt inside sandbox" || downgraded.Transcript[1].Text != "Created /tmp/test.txt successfully." {
		t.Fatalf("unexpected synced transcript: %+v", downgraded.Transcript)
	}

	// Verify snapshot pull happened BEFORE worker stop.
	orderMu.Lock()
	gotOrder := append([]string(nil), order...)
	orderMu.Unlock()
	if len(gotOrder) != 2 || gotOrder[0] != "snapshot_fetched" || gotOrder[1] != "worker_stopped" {
		t.Fatalf("unexpected teardown order: %v, want [snapshot_fetched worker_stopped]", gotOrder)
	}

	// Verify persistence across Manager restart (SQLite reload).
	reloadedMgr, err := NewManager(Deps{
		SQLDB:   sqlStore.SQLDB(),
		Creds:   credsFake,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: workerFake,
		Hub:     h,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager(reload): %v", err)
	}
	reloaded, ok := reloadedMgr.GetSession(sess.ID)
	if !ok || len(reloaded.Entries) != 2 || len(reloaded.Transcript) != 2 {
		t.Fatalf("expected synced entries persisted in SQLite, got ok=%v entries=%d", ok, len(reloaded.Entries))
	}
}

func TestSwitchTrackWorkerToC2CSyncsEntriesAndOfflineWorkerStillStops(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)

	sqlStore, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sqlStore.Close() }()

	authStore, err := auth.OpenWithBackend(sqlStore)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	h := hub.New()
	defer h.Close()

	prof := db.ProfileRecord{
		ID:        "prof_worker_c2c",
		UserID:    db.DefaultAdminUserID,
		Name:      "Worker C2C Profile",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowShell:     true,
			AllowFileWrite: true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	_ = sqlStore.UpsertProfile(ctx, prof)

	credsFake := &fakeCredentialResolver{
		entries: []fakeCredEntry{{
			binding: CredentialBinding{
				ID:         "cred_c2c_gemini",
				ProfileID:  prof.ID,
				ProviderID: "gemini",
				Mode:       db.CredentialModeAPIKey,
				Ref:        "profiles/prof_worker_c2c/credentials/gemini",
			},
			apiKey: "AIza-c2c-key-456",
		}},
	}

	mux := http.NewServeMux()
	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"

	dialNode := func(nodeID string) *websocket.Conn {
		t.Helper()
		_, tok, err := authStore.MintWorkerToken(auth.WorkerTokenOptions{
			UserID: db.DefaultAdminUserID,
			NodeID: nodeID,
		})
		if err != nil {
			t.Fatalf("MintWorkerToken(%s): %v", nodeID, err)
		}
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		defer dcancel()
		ws, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + tok}},
		})
		if err != nil {
			t.Fatalf("dial %s: %v", nodeID, err)
		}
		reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID:          nodeID,
			Name:            nodeID,
			Kind:            "acpd_daemon",
			Platform:        "linux",
			AppVersion:      "0.1.0",
			ProtocolVersion: protocol.ProtocolVersion,
		})
		raw, _ := json.Marshal(reg)
		if err := ws.Write(dctx, websocket.MessageText, raw); err != nil {
			t.Fatalf("register %s: %v", nodeID, err)
		}
		for i := 0; i < 40; i++ {
			if _, ok := h.FindNode(nodeID); ok {
				return ws
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("node %s did not come online", nodeID)
		return nil
	}

	workerWS := dialNode("worker-c2c-src")
	defer func() { _ = workerWS.CloseNow() }()
	desktopWS := dialNode("desktop-c2c-dst")
	defer func() { _ = desktopWS.CloseNow() }()

	readCtx, readCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readCancel()

	var sessID string
	go func() {
		for {
			_, msg, err := workerWS.Read(readCtx)
			if err != nil {
				return
			}
			var env protocol.Envelope
			if json.Unmarshal(msg, &env) == nil && env.Type == protocol.TypeSessionSubscribe {
				snap, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, map[string]any{
					"header": map[string]any{"id": sessID, "nodeId": "worker-c2c-src"},
					"seq":    2,
					"entries": []protocol.TranscriptEntry{
						{ID: "c2c_u_1", Timestamp: now, Type: protocol.EntryTypeUserPrompt, Text: "sandbox prompt"},
						{ID: "c2c_a_1", Timestamp: now, Type: protocol.EntryTypeAssistantMessage, Text: "sandbox answer"},
					},
				})
				raw, _ := json.Marshal(snap)
				_ = workerWS.Write(readCtx, websocket.MessageText, raw)
			}
		}
	}()

	c2cHydrateCh := make(chan protocol.Envelope, 1)
	go func() {
		for {
			_, msg, err := desktopWS.Read(readCtx)
			if err != nil {
				return
			}
			var env protocol.Envelope
			if json.Unmarshal(msg, &env) == nil && env.Type == protocol.TypeSessionHydrate {
				c2cHydrateCh <- env
				return
			}
		}
	}()

	workerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{WorkerID: "wrk_c2c_1", NodeID: "worker-c2c-src"}, nil
		},
	}

	chatMgr, err := NewManager(Deps{
		SQLDB:   sqlStore.SQLDB(),
		Creds:   credsFake,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: workerFake,
		Hub:     h,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Worker -> C2C carries synced worker turns into C2C session.hydrate before StopWorker.
	sess, err := chatMgr.CreateSession(ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       prof.ID,
		Title:           "Worker to C2C",
		ModePreference:  ModeWorker,
		ProviderID:      "gemini",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sessID = sess.ID

	switched, err := chatMgr.SwitchTrack(ctx, SwitchTrackInput{
		SessionID:       sess.ID,
		TargetTrack:     TrackC2C,
		TargetNodeID:    "desktop-c2c-dst",
		WorkspacePath:   "/repo",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("SwitchTrack(c2c): %v", err)
	}
	if switched.Track != TrackC2C || !switched.Hydrated || len(switched.Entries) != 2 {
		t.Fatalf("unexpected C2C switched session: track=%s hydrated=%v entries=%d", switched.Track, switched.Hydrated, len(switched.Entries))
	}
	select {
	case env := <-c2cHydrateCh:
		var payload struct {
			Entries []protocol.TranscriptEntry `json:"entries"`
		}
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			t.Fatalf("unmarshal c2c hydrate: %v", err)
		}
		if len(payload.Entries) != 2 || payload.Entries[1].Text != "sandbox answer" {
			t.Fatalf("expected 2 synced worker entries in C2C hydrate, got %+v", payload.Entries)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for C2C session.hydrate")
	}

	// 2. Offline worker fallback: StopWorker still executes and SwitchTrack(direct) succeeds cleanly.
	offlineWorkerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{WorkerID: "wrk_offline_1", NodeID: "worker-already-gone"}, nil
		},
	}
	offlineMgr, err := NewManager(Deps{
		SQLDB:   sqlStore.SQLDB(),
		Creds:   credsFake,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: offlineWorkerFake,
		Hub:     h,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewManager(offline): %v", err)
	}
	offSess, err := offlineMgr.CreateSession(ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       prof.ID,
		Title:           "Offline Worker Fallback",
		ModePreference:  ModeWorker,
		ProviderID:      "gemini",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("CreateSession(offline): %v", err)
	}
	offDowngraded, err := offlineMgr.SwitchTrack(ctx, SwitchTrackInput{
		SessionID:       offSess.ID,
		TargetTrack:     TrackDirect,
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("SwitchTrack(direct) with offline worker should still succeed: %v", err)
	}
	if offDowngraded.Track != TrackDirect {
		t.Fatalf("expected TrackDirect, got %s", offDowngraded.Track)
	}
	offlineWorkerFake.mu.Lock()
	stoppedCount := len(offlineWorkerFake.stopped)
	offlineWorkerFake.mu.Unlock()
	if stoppedCount != 1 {
		t.Fatalf("expected StopWorker called once even when node offline, got %d", stoppedCount)
	}
}
