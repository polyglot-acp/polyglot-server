package workers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func setupSQLiteAuthAndHub(t *testing.T, nowFn func() time.Time) (*db.SQLiteStore, *auth.Store, *hub.Hub) {
	t.Helper()
	sqlStore, err := db.OpenSQLite(context.Background(), ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = sqlStore.Close() })

	authStore, err := auth.OpenWithBackend(sqlStore, auth.WithClock(nowFn))
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	h := hub.New()
	t.Cleanup(func() { h.Close() })
	return sqlStore, authStore, h
}

func mintUserBearer(t *testing.T, authStore *auth.Store, userID, deviceName string) string {
	t.Helper()
	code, err := authStore.GeneratePairingCodeForUser(5*time.Minute, "test", userID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	_, token, err := authStore.RedeemPairingCode(code.Code, deviceName, auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode: %v", err)
	}
	return token
}

func TestDeriveHubWSURL(t *testing.T) {
	cases := map[string]string{
		"https://hub.example.com":     "wss://hub.example.com/v1/ws",
		"https://hub.example.com/":    "wss://hub.example.com/v1/ws",
		"http://127.0.0.1:8787":       "ws://127.0.0.1:8787/v1/ws",
		"wss://hub.example.com/v1/ws": "wss://hub.example.com/v1/ws",
		"wss://hub.example.com":       "wss://hub.example.com/v1/ws",
		"":                            "",
		"not-a-url":                   "",
	}
	for in, want := range cases {
		if got := DeriveHubWSURL(in); got != want {
			t.Errorf("DeriveHubWSURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOutboundWorkerEnsureReuseWSConnectAndStop(t *testing.T) {
	now := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)
	sqlStore, authStore, h := setupSQLiteAuthAndHub(t, func() time.Time { return now })

	var mu sync.Mutex
	var ensureCalls []EnsureRequest
	var stopCalls []StopRequest
	var seenBridgeAuth string

	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenBridgeAuth = r.Header.Get("Authorization")
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/workers/ensure":
			var req EnsureRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			ensureCalls = append(ensureCalls, req)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(EnsureResponse{
				WorkerID: "cloud_" + req.WorkerID, // test provider-assigned distinct ID
				NodeID:   req.NodeID,
				Mode:     ModeOutboundWS,
			})
		case "/v1/workers/stop":
			var req StopRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			stopCalls = append(stopCalls, req)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(StopResponse{OK: true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer bridgeSrv.Close()

	// Seed a profile and a credential binding for default SA admin.
	prof := db.ProfileRecord{
		ID:        "prof_dev",
		UserID:    db.DefaultAdminUserID,
		Name:      "Dev Coding",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowedProviders: []string{"codex", "gemini"},
			AllowShell:       true,
			AllowFileWrite:   true,
			AllowNetwork:     true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sqlStore.UpsertProfile(context.Background(), prof); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if err := sqlStore.UpsertCredentialBinding(context.Background(), db.CredentialBindingRecord{
		ID:         "cred_1",
		ProfileID:  prof.ID,
		ProviderID: "codex",
		Mode:       db.CredentialModeAPIKey,
		KeyVersion: 1,
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatalf("UpsertCredentialBinding: %v", err)
	}

	// Build a full HTTP test server exposing /v1/ws (RequireBearerOrWorker) and /v1/workers/* (RequireBearer).
	mux := http.NewServeMux()
	var mgr *Manager
	var hubSrv *httptest.Server

	hubSrv = httptest.NewServer(mux)
	defer hubSrv.Close()

	hubWSURL := DeriveHubWSURL(hubSrv.URL)
	mgr = NewManager(ManagerConfig{
		BridgeURL:   bridgeSrv.URL,
		BridgeToken: "bridge-secret-123",
		HubWSURL:    hubWSURL,
		IdleTTL:     10 * time.Minute,
		Now:         func() time.Time { return now },
	}, authStore, h)
	defer mgr.Close()

	NewHandler(mgr, authStore).RegisterRoutes(mux, auth.RequireBearer(authStore))
	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeWS)))

	saToken := mintUserBearer(t, authStore, db.DefaultAdminUserID, "SA Desktop")

	// 1. Ensure worker via REST endpoint.
	body := `{"profileId":"prof_dev","sessionId":"sess_42","providerId":"codex"}`
	req, _ := http.NewRequest(http.MethodPost, hubSrv.URL+"/v1/workers/ensure", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+saToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/workers/ensure: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var ensureOut struct {
		OK     bool        `json:"ok"`
		Worker WorkerLease `json:"worker"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ensureOut); err != nil {
		t.Fatalf("decode ensureOut: %v", err)
	}
	if !ensureOut.OK || ensureOut.Worker.Mode != ModeOutboundWS || ensureOut.Worker.CredentialRef != "profiles/prof_dev/credentials/codex" {
		t.Fatalf("unexpected ensureOut: %+v", ensureOut)
	}

	mu.Lock()
	if seenBridgeAuth != "Bearer bridge-secret-123" {
		t.Fatalf("bridge auth header = %q", seenBridgeAuth)
	}
	if len(ensureCalls) != 1 {
		t.Fatalf("ensureCalls = %d, want 1", len(ensureCalls))
	}
	ephemeralToken := ensureCalls[0].EphemeralNodeToken
	if !strings.HasPrefix(ephemeralToken, "pgw_") || ensureCalls[0].HubWSURL != hubWSURL {
		t.Fatalf("unexpected bridge ensure request: %+v", ensureCalls[0])
	}
	mu.Unlock()

	// 2. Calling ensure again for the same (user, profile, session) reuses the active lease without re-calling bridge.
	req2, _ := http.NewRequest(http.MethodPost, hubSrv.URL+"/v1/workers/ensure", strings.NewReader(body))
	req2.Header.Set("Authorization", "Bearer "+saToken)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("second ensure: %v", err)
	}
	_ = resp2.Body.Close()
	mu.Lock()
	if len(ensureCalls) != 1 {
		t.Fatalf("expected lease reuse (1 bridge call), got %d", len(ensureCalls))
	}
	mu.Unlock()

	// 3. Ephemeral worker token MUST be rejected by /v1/workers (REST isolation),
	//    and ACCEPTED by /v1/ws to register as a Hub Node.
	badRestReq, _ := http.NewRequest(http.MethodGet, hubSrv.URL+"/v1/workers", nil)
	badRestReq.Header.Set("Authorization", "Bearer "+ephemeralToken)
	badRestResp, err := http.DefaultClient.Do(badRestReq)
	if err != nil {
		t.Fatalf("worker REST attempt: %v", err)
	}
	_ = badRestResp.Body.Close()
	if badRestResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("worker token on GET /v1/workers status = %d, want 401", badRestResp.StatusCode)
	}

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	wsConn, _, err := websocket.Dial(dialCtx, hubWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + ephemeralToken}},
	})
	if err != nil {
		t.Fatalf("worker dial /v1/ws failed: %v", err)
	}
	defer func() { _ = wsConn.CloseNow() }()

	regEnv, err := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID: ensureOut.Worker.NodeID,
		Name:   "Isolated Worker",
	})
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	rawReg, _ := json.Marshal(regEnv)
	if err := wsConn.Write(dialCtx, websocket.MessageText, rawReg); err != nil {
		t.Fatalf("ws write node.register: %v", err)
	}

	// Reading the Hub's registration ack guarantees the node is registered before checking state.
	_, rawAck, err := wsConn.Read(dialCtx)
	if err != nil {
		t.Fatalf("ws read node.register ack: %v", err)
	}
	var ackEnv protocol.Envelope
	if err := json.Unmarshal(rawAck, &ackEnv); err != nil || ackEnv.Type != protocol.TypeAck || ackEnv.CorrelationID != regEnv.ID {
		t.Fatalf("unexpected registration ack: %s (err=%v)", string(rawAck), err)
	}
	if l, ok := mgr.GetWorker(ensureOut.Worker.WorkerID); !ok || l.State != WorkerStateConnected {
		t.Fatalf("expected worker state connected after registration ack, got ok=%v lease=%+v", ok, l)
	}

	// 4. Stopping the worker revokes the ephemeral token (even with bridge-assigned distinct workerId)
	//    and calls POST /v1/workers/stop.
	stopReq, _ := http.NewRequest(http.MethodPost, hubSrv.URL+"/v1/workers/"+ensureOut.Worker.WorkerID+"/stop", bytes.NewBufferString(`{"reason":"done"}`))
	stopReq.Header.Set("Authorization", "Bearer "+saToken)
	stopResp, err := http.DefaultClient.Do(stopReq)
	if err != nil {
		t.Fatalf("POST stop: %v", err)
	}
	_ = stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusOK {
		t.Fatalf("stop status = %d, want 200", stopResp.StatusCode)
	}
	if _, valid := authStore.AuthenticateWorker(ephemeralToken); valid {
		t.Fatalf("ephemeral worker token must be revoked immediately on stop")
	}
	mu.Lock()
	if len(stopCalls) != 1 || stopCalls[0].WorkerID != ensureOut.Worker.WorkerID || stopCalls[0].Reason != "done" {
		t.Fatalf("unexpected stopCalls: %+v", stopCalls)
	}
	mu.Unlock()
}

func TestInboundWSWorkerDialAndIdleReaper(t *testing.T) {
	now := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	_, authStore, h := setupSQLiteAuthAndHub(t, func() time.Time { return now })

	// Mock inbound_ws worker endpoint that verifies signed header and registers its node on connect.
	var gotInboundHeader string
	var mu sync.Mutex
	inboundNodeID := "worker-microvm-1"
	workerWSSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotInboundHeader = r.Header.Get("X-Signed-Session")
		mu.Unlock()
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		// Simulate an AgentCore container daemon announcing its default nodeId ("acpd-local")
		// while polyglot-server authoritatively pins the peer to resp.NodeID (inboundNodeID).
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "acpd-local",
			Name:   "MicroVM Worker",
		})
		raw, _ := json.Marshal(regEnv)
		_ = ws.Write(r.Context(), websocket.MessageText, raw)
		// Keep open until server closes.
		for {
			if _, _, err := ws.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer workerWSSrv.Close()

	stoppedIDs := make([]string, 0)
	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workers/ensure":
			wsURL := "ws" + strings.TrimPrefix(workerWSSrv.URL, "http")
			_ = json.NewEncoder(w).Encode(EnsureResponse{
				WorkerID: "vm_1",
				NodeID:   inboundNodeID,
				Mode:     ModeInboundWS,
				WSURL:    wsURL,
				Headers:  map[string]string{"X-Signed-Session": "sigv4-ok"},
			})
		case "/v1/workers/stop":
			var req StopRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			stoppedIDs = append(stoppedIDs, req.WorkerID)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(StopResponse{OK: true})
		}
	}))
	defer bridgeSrv.Close()

	mgr := NewManager(ManagerConfig{
		BridgeURL: bridgeSrv.URL,
		IdleTTL:   5 * time.Minute,
		Now:       func() time.Time { return now },
	}, authStore, h)
	defer mgr.Close()

	lease, err := mgr.EnsureWorker(context.Background(), EnsureWorkerInput{
		UserID:    db.DefaultAdminUserID,
		SessionID: "sess_inbound",
	})
	if err != nil {
		t.Fatalf("EnsureWorker inbound_ws: %v", err)
	}
	if lease.Mode != ModeInboundWS || lease.State != WorkerStateConnected {
		t.Fatalf("unexpected inbound lease: %+v", lease)
	}

	if _, ok := h.FindNode(inboundNodeID); !ok {
		t.Fatalf("expected Hub to immediately register bound inbound_ws worker node %q", inboundNodeID)
	}
	if _, leaked := h.FindNode("acpd-local"); leaked {
		t.Fatalf("expected daemon default nodeId acpd-local not to leak into Hub node registry")
	}

	mu.Lock()
	if gotInboundHeader != "sigv4-ok" {
		t.Fatalf("inbound header = %q, want sigv4-ok", gotInboundHeader)
	}
	mu.Unlock()

	// Advance clock past idleTTL and run ReapIdle.
	now = now.Add(6 * time.Minute)
	if reaped := mgr.ReapIdle(context.Background()); reaped != 1 {
		t.Fatalf("ReapIdle = %d, want 1", reaped)
	}
	if mgr.Status().ActiveWorkers != 0 {
		t.Fatalf("expected 0 active workers after reap")
	}
	mu.Lock()
	if len(stoppedIDs) != 1 || stoppedIDs[0] != "vm_1" {
		t.Fatalf("unexpected stoppedIDs: %+v", stoppedIDs)
	}
	mu.Unlock()
}

func TestWorkerRBACIsolationAndBridgeFailureRevokesToken(t *testing.T) {
	now := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)
	sqlStore, authStore, h := setupSQLiteAuthAndHub(t, func() time.Time { return now })

	failBridge := false
	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failBridge {
			http.Error(w, "capacity exceeded", http.StatusServiceUnavailable)
			return
		}
		var req EnsureRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if r.URL.Path == "/v1/workers/ensure" {
			_ = json.NewEncoder(w).Encode(EnsureResponse{
				WorkerID: req.WorkerID,
				NodeID:   req.NodeID,
				Mode:     ModeOutboundWS,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(StopResponse{OK: true})
	}))
	defer bridgeSrv.Close()

	// Create two member users: Alice (only gemini allowed) and Bob.
	aliceRole := db.RoleRecord{
		ID:       "role_family_gemini",
		Name:     "Family Gemini",
		BaseTier: db.TierM,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowedProviders: []string{"gemini"},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sqlStore.UpsertRole(context.Background(), aliceRole); err != nil {
		t.Fatalf("UpsertRole: %v", err)
	}
	for _, u := range []db.UserRecord{
		{ID: "usr_alice", Username: "alice", DisplayName: "Alice", RoleID: aliceRole.ID, CreatedAt: now, UpdatedAt: now},
		{ID: "usr_bob", Username: "bob", DisplayName: "Bob", RoleID: db.PresetRoleMember, CreatedAt: now, UpdatedAt: now},
	} {
		if err := sqlStore.UpsertUser(context.Background(), u); err != nil {
			t.Fatalf("UpsertUser %s: %v", u.ID, err)
		}
	}
	aliceProf := db.ProfileRecord{
		ID:        "prof_alice",
		UserID:    "usr_alice",
		Name:      "Alice Default",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowedProviders: []string{"gemini"},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sqlStore.UpsertProfile(context.Background(), aliceProf); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	mgr := NewManager(ManagerConfig{
		BridgeURL: bridgeSrv.URL,
		HubWSURL:  "wss://hub.example.com/v1/ws",
		Now:       func() time.Time { return now },
	}, authStore, h)
	defer mgr.Close()

	mux := http.NewServeMux()
	NewHandler(mgr, authStore).RegisterRoutes(mux, auth.RequireBearer(authStore))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	aliceTok := mintUserBearer(t, authStore, "usr_alice", "Alice Web")
	bobTok := mintUserBearer(t, authStore, "usr_bob", "Bob Web")

	// Alice cannot launch a disallowed provider ("codex").
	reqDisallowed, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/workers/ensure",
		strings.NewReader(`{"profileId":"prof_alice","sessionId":"s1","providerId":"codex"}`))
	reqDisallowed.Header.Set("Authorization", "Bearer "+aliceTok)
	respDisallowed, err := http.DefaultClient.Do(reqDisallowed)
	if err != nil {
		t.Fatalf("disallowed provider request: %v", err)
	}
	_ = respDisallowed.Body.Close()
	if respDisallowed.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed provider status = %d, want 403", respDisallowed.StatusCode)
	}

	// Bob cannot launch using Alice's profile.
	reqCrossProf, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/workers/ensure",
		strings.NewReader(`{"profileId":"prof_alice","sessionId":"s1","providerId":"gemini"}`))
	reqCrossProf.Header.Set("Authorization", "Bearer "+bobTok)
	respCrossProf, err := http.DefaultClient.Do(reqCrossProf)
	if err != nil {
		t.Fatalf("cross-profile request: %v", err)
	}
	_ = respCrossProf.Body.Close()
	if respCrossProf.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-profile status = %d, want 403", respCrossProf.StatusCode)
	}

	// Alice launches a valid worker; Bob cannot list or stop Alice's worker.
	reqAlice, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/workers/ensure",
		strings.NewReader(`{"profileId":"prof_alice","sessionId":"s1","providerId":"gemini"}`))
	reqAlice.Header.Set("Authorization", "Bearer "+aliceTok)
	respAlice, err := http.DefaultClient.Do(reqAlice)
	if err != nil {
		t.Fatalf("alice ensure: %v", err)
	}
	var out struct {
		Worker WorkerLease `json:"worker"`
	}
	_ = json.NewDecoder(respAlice.Body).Decode(&out)
	_ = respAlice.Body.Close()
	if respAlice.StatusCode != http.StatusOK || out.Worker.WorkerID == "" {
		t.Fatalf("alice ensure failed: status=%d out=%+v", respAlice.StatusCode, out)
	}

	reqBobStop, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/workers/"+out.Worker.WorkerID+"/stop", nil)
	reqBobStop.Header.Set("Authorization", "Bearer "+bobTok)
	respBobStop, err := http.DefaultClient.Do(reqBobStop)
	if err != nil {
		t.Fatalf("bob stop: %v", err)
	}
	_ = respBobStop.Body.Close()
	if respBobStop.StatusCode != http.StatusForbidden {
		t.Fatalf("bob stopping alice worker status = %d, want 403", respBobStop.StatusCode)
	}

	// Bridge error must immediately revoke the newly minted ephemeral token (no leaked tokens).
	activeBefore := len(authStore.ListActiveWorkerTokens())
	failBridge = true
	if _, err := mgr.EnsureWorker(context.Background(), EnsureWorkerInput{
		UserID:    "usr_bob",
		SessionID: "s_fail",
	}); err == nil {
		t.Fatalf("expected bridge failure error")
	}
	if activeAfter := len(authStore.ListActiveWorkerTokens()); activeAfter != activeBefore {
		t.Fatalf("expected failed ensure to leave active tokens at %d, got %d", activeBefore, activeAfter)
	}
}

func TestWorkerInboundWSRecoversViaLivenessProbeWhenInitialRegisterDropped(t *testing.T) {
	now := time.Date(2026, 12, 20, 2, 35, 0, 0, time.UTC)
	_, authStore, h := setupSQLiteAuthAndHub(t, func() time.Time { return now })

	inboundNodeID := "pgw-wrk_probe-1234567890abcdef1234567890"
	workerWSSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		// Intentionally do NOT send an initial node.register frame (simulating an upstream
		// WebSocket proxy swallowing server-pushed frames during upgrade). Wait for the Hub's
		// session.list liveness probe and reply with session.list.result.
		for {
			_, raw, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			var inEnv protocol.Envelope
			if json.Unmarshal(raw, &inEnv) == nil && inEnv.Type == protocol.TypeSessionList {
				reply, _ := protocol.NewEnvelope(protocol.TypeSessionListResult, protocol.SessionListResultPayload{
					Sessions: []protocol.SessionSummary{},
				})
				reply.CorrelationID = inEnv.ID
				b, _ := json.Marshal(reply)
				_ = ws.Write(r.Context(), websocket.MessageText, b)
			}
		}
	}))
	defer workerWSSrv.Close()

	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workers/ensure":
			wsURL := "ws" + strings.TrimPrefix(workerWSSrv.URL, "http")
			_ = json.NewEncoder(w).Encode(EnsureResponse{
				WorkerID: inboundNodeID,
				NodeID:   inboundNodeID,
				Mode:     ModeInboundWS,
				WSURL:    wsURL,
			})
		case "/v1/workers/stop":
			_ = json.NewEncoder(w).Encode(StopResponse{OK: true})
		}
	}))
	defer bridgeSrv.Close()

	mgr := NewManager(ManagerConfig{
		BridgeURL: bridgeSrv.URL,
		IdleTTL:   5 * time.Minute,
		Now:       func() time.Time { return now },
	}, authStore, h)
	defer mgr.Close()

	lease, err := mgr.EnsureWorker(context.Background(), EnsureWorkerInput{
		UserID:    db.DefaultAdminUserID,
		SessionID: "sess_probe",
	})
	if err != nil {
		t.Fatalf("EnsureWorker with dropped initial register: %v", err)
	}
	if lease.NodeID != inboundNodeID || lease.State != WorkerStateConnected {
		t.Fatalf("unexpected lease: %+v", lease)
	}
	node, ok := h.FindNode(inboundNodeID)
	if !ok || !node.Online {
		t.Fatalf("expected Hub to provisionally register %q after liveness reply, got ok=%v node=%+v", inboundNodeID, ok, node)
	}
}

func TestWorkerInboundWSRegistrationTimeoutRollsBackTokenAndStopsBridge(t *testing.T) {
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	_, authStore, h := setupSQLiteAuthAndHub(t, func() time.Time { return now })

	// Silent WS server accepts upgrade but never registers or answers session.list probes.
	silentWSSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		for {
			if _, _, err := ws.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer silentWSSrv.Close()

	var mu sync.Mutex
	var stopReqs []StopRequest
	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workers/ensure":
			wsURL := "ws" + strings.TrimPrefix(silentWSSrv.URL, "http")
			_ = json.NewEncoder(w).Encode(EnsureResponse{
				WorkerID: "vm_timeout_1",
				NodeID:   "pgw-timeout-node-1",
				Mode:     ModeInboundWS,
				WSURL:    wsURL,
			})
		case "/v1/workers/stop":
			var req StopRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			stopReqs = append(stopReqs, req)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(StopResponse{OK: true})
		}
	}))
	defer bridgeSrv.Close()

	mgr := NewManager(ManagerConfig{
		BridgeURL:       bridgeSrv.URL,
		IdleTTL:         5 * time.Minute,
		RegisterTimeout: 80 * time.Millisecond,
		Now:             func() time.Time { return now },
	}, authStore, h)
	defer mgr.Close()

	_, err := mgr.EnsureWorker(context.Background(), EnsureWorkerInput{
		UserID:    db.DefaultAdminUserID,
		SessionID: "sess_timeout",
	})
	if err == nil || !strings.Contains(err.Error(), "did not register") {
		t.Fatalf("expected registration timeout error, got %v", err)
	}
	if active := len(authStore.ListActiveWorkerTokens()); active != 0 {
		t.Fatalf("expected ephemeral worker token revoked on registration timeout, got %d active", active)
	}
	if mgr.Status().ActiveWorkers != 0 {
		t.Fatalf("expected 0 active worker leases after timeout rollback, got %d", mgr.Status().ActiveWorkers)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(stopReqs) != 1 || stopReqs[0].WorkerID != "vm_timeout_1" || stopReqs[0].Reason != "inbound_ws_register_timeout" {
		t.Fatalf("expected bridge.Stop(vm_timeout_1, inbound_ws_register_timeout), got %+v", stopReqs)
	}
}

func TestEnsureWorkerAliasPolicyAndBindingMatch(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	sqlStore, authStore, h := setupSQLiteAuthAndHub(t, func() time.Time { return now })
	ctx := context.Background()

	// Create a profile restricting providers to canonical ["gemini", "openai"]
	// and store a credential binding under legacy alias "codex".
	prof := db.ProfileRecord{
		ID:        "prof_alias_test",
		UserID:    db.DefaultAdminUserID,
		Name:      "Alias Profile",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowedProviders: []string{"gemini", "openai"},
			AllowShell:       true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sqlStore.UpsertProfile(ctx, prof); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if err := sqlStore.UpsertCredentialBinding(ctx, db.CredentialBindingRecord{
		ID:         "cred_codex_alias",
		ProfileID:  prof.ID,
		ProviderID: "codex",
		Mode:       db.CredentialModeAPIKey,
		KeyVersion: 1,
		CreatedAt:  now,
		UpdatedAt:  now,
	}); err != nil {
		t.Fatalf("UpsertCredentialBinding: %v", err)
	}

	var gotReq EnsureRequest
	bridgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workers/ensure" {
			_ = json.NewDecoder(r.Body).Decode(&gotReq)
			_ = json.NewEncoder(w).Encode(EnsureResponse{
				WorkerID: "wrk_alias_1",
				NodeID:   "pgw-alias-1",
				Mode:     ModeOutboundWS,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(StopResponse{OK: true})
	}))
	defer bridgeSrv.Close()

	mgr := NewManager(ManagerConfig{
		BridgeURL: bridgeSrv.URL,
		HubWSURL:  "wss://hub.example/v1/ws",
		Now:       func() time.Time { return now },
	}, authStore, h)
	defer mgr.Close()

	handler := NewHandler(mgr, authStore)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux, auth.RequireBearer(authStore))

	code, err := authStore.GeneratePairingCodeForUser(5*time.Minute, "sa", db.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	_, token, err := authStore.RedeemPairingCode(code.Code, "Admin", auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode: %v", err)
	}

	// 1. Requesting providerId="google" under AllowedProviders=["gemini","openai"] succeeds.
	reqGoogle := httptest.NewRequest(http.MethodPost, "/v1/workers/ensure", strings.NewReader(`{"profileId":"prof_alias_test","sessionId":"sess_google","providerId":"google"}`))
	reqGoogle.Header.Set("Authorization", "Bearer "+token)
	rrGoogle := httptest.NewRecorder()
	mux.ServeHTTP(rrGoogle, reqGoogle)
	if rrGoogle.Code != http.StatusOK {
		t.Fatalf("POST /v1/workers/ensure (google) = %d, body=%s", rrGoogle.Code, rrGoogle.Body.String())
	}

	// 2. Requesting providerId="openai" matches the binding stored under legacy alias "codex".
	reqOpenAI := httptest.NewRequest(http.MethodPost, "/v1/workers/ensure", strings.NewReader(`{"profileId":"prof_alias_test","sessionId":"sess_openai","providerId":"openai"}`))
	reqOpenAI.Header.Set("Authorization", "Bearer "+token)
	rrOpenAI := httptest.NewRecorder()
	mux.ServeHTTP(rrOpenAI, reqOpenAI)
	if rrOpenAI.Code != http.StatusOK {
		t.Fatalf("POST /v1/workers/ensure (openai) = %d, body=%s", rrOpenAI.Code, rrOpenAI.Body.String())
	}
	if gotReq.CredentialRef != "profiles/prof_alias_test/credentials/codex" {
		t.Fatalf("expected openai request to match codex credential binding, got credRef=%q", gotReq.CredentialRef)
	}
}
