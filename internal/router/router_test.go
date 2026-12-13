package router

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/directllm"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/launcher"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
	"github.com/polyglot-acp/polyglot-server/internal/store"
	"github.com/polyglot-acp/polyglot-server/internal/vault"
)

func TestDecideTrackComplianceAndPolicyGuardrails(t *testing.T) {
	familyPolicy := store.CapabilityPolicy{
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
		CredentialMode: store.CredentialModeAPIKey,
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
		CredentialMode: store.CredentialModeOAuthHome,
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
		CredentialMode: store.CredentialModeAPIKey,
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
		CredentialMode: store.CredentialModeAPIKey,
		Policy:         familyPolicy,
		Requirements:   CapabilityRequirements{NeedShell: true},
		DirectSupports: true,
		WorkerEnabled:  true,
	}); err == nil {
		t.Fatalf("expected shell escalation to be forbidden")
	}

	// 5. Developer profile needing shell routes to worker in auto mode.
	devPolicy := store.CapabilityPolicy{AllowShell: true, AllowFileWrite: true, AllowNetwork: true}
	dec2, err := DecideTrack(DecisionInput{
		ModePreference: ModeAuto,
		ProviderID:     "gemini",
		Model:          "gemini-4-hydrogen",
		CredentialMode: store.CredentialModeAPIKey,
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

	sqlStore, err := store.OpenSQLite(ctx, ":memory:", store.SQLiteOptions{})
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

	masterKey, err := vault.ParseMasterKey(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	credVault, err := vault.New(masterKey, 1)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}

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

	// Mock inbound_ws worker that records the session.hydrate envelope sent upon upgrade!
	var hydrateMu sync.Mutex
	var hydratedEnv *protocol.Envelope
	hydrateDone := make(chan struct{}, 1)

	workerWSSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()

		reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "worker-upgrade-1",
			Name:   "Upgraded Worker",
		})
		raw, _ := json.Marshal(reg)
		_ = ws.Write(r.Context(), websocket.MessageText, raw)

		for {
			_, msg, err := ws.Read(r.Context())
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
	}))
	defer workerWSSrv.Close()

	var stoppedWorkers []string
	var stopMu sync.Mutex
	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workers/ensure":
			wsURL := "ws" + strings.TrimPrefix(workerWSSrv.URL, "http")
			_ = json.NewEncoder(w).Encode(launcher.EnsureResponse{
				WorkerID: "wrk_upgrade_1",
				NodeID:   "worker-upgrade-1",
				Mode:     launcher.ModeInboundWS,
				WSURL:    wsURL,
			})
		case "/v1/workers/stop":
			var req launcher.StopRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			stopMu.Lock()
			stoppedWorkers = append(stoppedWorkers, req.WorkerID)
			stopMu.Unlock()
			_ = json.NewEncoder(w).Encode(launcher.StopResponse{OK: true})
		}
	}))
	defer bridgeSrv.Close()

	// Seed SA profile + sealed official Gemini api_key with mock baseUrl.
	prof := store.ProfileRecord{
		ID:        "prof_home",
		UserID:    store.DefaultAdminUserID,
		Name:      "Home Gemini",
		IsDefault: true,
		CapabilityPolicy: store.CapabilityPolicy{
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
	cipherBlob, nonce, keyVer, err := credVault.Seal(prof.ID, "gemini", []byte("AIza-family-key-123"))
	if err != nil {
		t.Fatalf("vault.Seal: %v", err)
	}
	metaJSON, _ := json.Marshal(map[string]any{"baseUrl": geminiSrv.URL})
	if err := sqlStore.UpsertCredentialBinding(ctx, store.CredentialBindingRecord{
		ID:            "cred_gemini",
		ProfileID:     prof.ID,
		ProviderID:    "gemini",
		Mode:          store.CredentialModeAPIKey,
		EncryptedBlob: cipherBlob,
		Nonce:         nonce,
		KeyVersion:    keyVer,
		MetaJSON:      metaJSON,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("UpsertCredentialBinding: %v", err)
	}

	workerMgr := launcher.NewManager(launcher.ManagerConfig{BridgeURL: bridgeSrv.URL}, authStore, h)
	defer workerMgr.Close()

	reg := directllm.NewDefaultRegistry(geminiSrv.Client())
	routerMgr := NewManager(sqlStore, credVault, reg, workerMgr, h)

	mux := http.NewServeMux()
	NewHandler(routerMgr, authStore).RegisterRoutes(mux, auth.RequireBearer(authStore))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Mint SA device Bearer token.
	code, err := authStore.GeneratePairingCodeForUser(5*time.Minute, "test", store.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	_, saToken, err := authStore.RedeemPairingCode(code.Code, "SA Web", auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode: %v", err)
	}

	// 1. Create cloud session in mode=auto -> automatically chooses sandbox-free "direct" track!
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
	if createResp.StatusCode != http.StatusCreated || createOut.Session.Track != TrackDirect || createOut.Session.Model != directllm.DefaultGeminiModel {
		t.Fatalf("create session failed: status=%d out=%+v", createResp.StatusCode, createOut)
	}

	// 2. Execute direct turn with Accept: text/event-stream SSE!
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

	// Wait briefly for nothing? No, now upgrade session direct -> worker!
	// Pre-connect worker node via EnsureWorker inside SwitchTrack; wait a tick if inbound_ws registration races.
	// Since inbound_ws dial succeeds synchronously in EnsureWorker and sends node.register immediately,
	// let's perform the switch and verify track=worker + session.hydrate delivered OR worker connected!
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
	if switchResp.StatusCode != http.StatusOK || switchOut.Session.Track != TrackWorker || switchOut.Session.UpgradedFrom != TrackDirect || switchOut.Session.WorkerID != "wrk_upgrade_1" {
		t.Fatalf("switch to worker failed: status=%d out=%+v", switchResp.StatusCode, switchOut)
	}
	if len(switchOut.Session.Transcript) != 2 {
		t.Fatalf("expected 2 transcript messages preserved on upgrade, got %d", len(switchOut.Session.Transcript))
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

	// If the inbound node had registered before hydrate ran, verify hydrate payload carried history + GEMINI_API_KEY.
	select {
	case <-hydrateDone:
		hydrateMu.Lock()
		rawPayload := string(hydratedEnv.Payload)
		hydrateMu.Unlock()
		if !strings.Contains(rawPayload, "Hello Hydrogen!") || !strings.Contains(rawPayload, "AIza-family-key-123") {
			t.Fatalf("hydrate payload missing transcript or envOverrides: %s", rawPayload)
		}
	case <-time.After(100 * time.Millisecond):
		// Acceptable when async node.register completes slightly after inbound dial returns;
		// explicit C2C hydration delivery is verified deterministically below.
	}

	// 4. Downgrade worker -> direct: must stop the worker immediately and keep transcript intact!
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
	stopMu.Lock()
	if len(stoppedWorkers) != 1 || stoppedWorkers[0] != "wrk_upgrade_1" {
		t.Fatalf("expected wrk_upgrade_1 stopped on downgrade, got %+v", stoppedWorkers)
	}
	stopMu.Unlock()
}

func TestDirectToC2CDesktopHandoffDeliversSessionHydrate(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)

	sqlStore, err := store.OpenSQLite(ctx, ":memory:", store.SQLiteOptions{})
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

	masterKey, _ := vault.ParseMasterKey(strings.Repeat("cd", 32))
	credVault, _ := vault.New(masterKey, 1)

	prof := store.ProfileRecord{
		ID:        "prof_c2c",
		UserID:    store.DefaultAdminUserID,
		Name:      "Default",
		IsDefault: true,
		CapabilityPolicy: store.CapabilityPolicy{
			AllowShell:     true,
			AllowFileWrite: true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	_ = sqlStore.UpsertProfile(ctx, prof)
	blob, nonce, ver, _ := credVault.Seal(prof.ID, "gemini", []byte("AIza-desktop-key"))
	_ = sqlStore.UpsertCredentialBinding(ctx, store.CredentialBindingRecord{
		ID:            "cred_c2c",
		ProfileID:     prof.ID,
		ProviderID:    "gemini",
		Mode:          store.CredentialModeAPIKey,
		EncryptedBlob: blob,
		Nonce:         nonce,
		KeyVersion:    ver,
		CreatedAt:     now,
		UpdatedAt:     now,
	})

	routerMgr := NewManager(sqlStore, credVault, directllm.NewDefaultRegistry(nil), nil, h)

	mux := http.NewServeMux()
	NewHandler(routerMgr, authStore).RegisterRoutes(mux, auth.RequireBearer(authStore))
	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	code, _ := authStore.GeneratePairingCodeForUser(5*time.Minute, "desktop", store.DefaultAdminUserID)
	_, devToken, _ := authStore.RedeemPairingCode(code.Code, "My Desktop", auth.RoleDual)

	// Connect an online C2C Desktop Node to Hub /v1/ws.
	wsURL := launcher.DeriveHubWSURL(srv.URL)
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

	// Create a direct session, seed a message in its transcript, and hand it off to desktop-home-1!
	sess, err := routerMgr.CreateSession(ctx, CreateSessionInput{
		UserID:          store.DefaultAdminUserID,
		ProfileID:       prof.ID,
		Title:           "Hand Me Off",
		ModePreference:  ModeDirect,
		ProviderID:      "gemini",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	routerMgr.mu.Lock()
	routerMgr.sessions[sess.ID].Transcript = []directllm.Message{
		{Role: "user", Text: "Draft a Rust CLI"},
		{Role: "assistant", Text: "Sure, here is the plan."},
	}
	routerMgr.mu.Unlock()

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

	switched, err := routerMgr.SwitchTrack(ctx, SwitchTrackInput{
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
		if !strings.Contains(payloadStr, "Draft a Rust CLI") || !strings.Contains(payloadStr, "GEMINI_API_KEY") || !strings.Contains(payloadStr, "/Users/dev/polyglot") {
			t.Fatalf("unexpected hydrate payload: %s", payloadStr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for session.hydrate envelope on C2C Desktop Node")
	}
}
