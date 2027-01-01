package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/polyglot-acp/polyglot-server/ext/chat"
	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/ext/credentials"
	"github.com/polyglot-acp/polyglot-server/ext/docs"
	"github.com/polyglot-acp/polyglot-server/ext/o11y"
	"github.com/polyglot-acp/polyglot-server/ext/workers"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestHTTPHealthPairAndNodesFlow(t *testing.T) {
	t.Parallel()

	authStore, err := auth.Open(t.TempDir())
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	h := hub.New()
	defer h.Close()

	ts := httptest.NewServer(newHTTPHandler(authStore, h, "0.1.0-test", nil, nil))
	defer ts.Close()

	// 1. Health endpoint responds cleanly.
	resp, err := http.Get(ts.URL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/health status = %d, want 200", resp.StatusCode)
	}

	// 2. /v1/nodes requires Bearer auth.
	unauthResp, err := http.Get(ts.URL + "/v1/nodes")
	if err != nil {
		t.Fatalf("GET /v1/nodes (unauth) error = %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /v1/nodes (unauth) status = %d, want 401", unauthResp.StatusCode)
	}

	// 3. Mint a pairing code and redeem via POST /v1/pair.
	pairing, err := authStore.GeneratePairingCode(5*time.Minute, "test")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	pairBody, _ := json.Marshal(map[string]any{
		"pairingCode": pairing.Code,
		"deviceName":  "Desktop A",
		"role":        auth.RoleDual,
	})
	pairResp, err := http.Post(ts.URL+"/v1/pair", "application/json", bytes.NewReader(pairBody))
	if err != nil {
		t.Fatalf("POST /v1/pair error = %v", err)
	}
	defer pairResp.Body.Close()
	if pairResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/pair status = %d, want 201", pairResp.StatusCode)
	}
	var paired struct {
		OK       bool   `json:"ok"`
		DeviceID string `json:"deviceId"`
		Token    string `json:"token"`
	}
	if err := json.NewDecoder(pairResp.Body).Decode(&paired); err != nil {
		t.Fatalf("decode pair response: %v", err)
	}
	if !paired.OK || paired.Token == "" || paired.DeviceID == "" {
		t.Fatalf("unexpected pair response: %+v", paired)
	}

	// 4. Authenticated GET /v1/nodes succeeds.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/nodes", nil)
	req.Header.Set("Authorization", "Bearer "+paired.Token)
	nodesResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/nodes error = %v", err)
	}
	defer nodesResp.Body.Close()
	if nodesResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/nodes status = %d, want 200", nodesResp.StatusCode)
	}

	// 5. Unauthenticated POST /v1/pairing-codes is rejected.
	unauthMint, err := http.Post(ts.URL+"/v1/pairing-codes", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("POST /v1/pairing-codes (unauth) error = %v", err)
	}
	_ = unauthMint.Body.Close()
	if unauthMint.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /v1/pairing-codes (unauth) status = %d, want 401", unauthMint.StatusCode)
	}

	// 6. Authenticated device mints a second single-use pairing code and Device B redeems it.
	mintReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/pairing-codes", bytes.NewReader([]byte(`{"ttlSeconds":120,"label":"second-device"}`)))
	mintReq.Header.Set("Authorization", "Bearer "+paired.Token)
	mintReq.Header.Set("Content-Type", "application/json")
	mintResp, err := http.DefaultClient.Do(mintReq)
	if err != nil {
		t.Fatalf("POST /v1/pairing-codes error = %v", err)
	}
	defer mintResp.Body.Close()
	if mintResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/pairing-codes status = %d, want 201", mintResp.StatusCode)
	}
	var minted struct {
		OK          bool   `json:"ok"`
		PairingCode string `json:"pairingCode"`
		ExpiresAt   string `json:"expiresAt"`
	}
	if err := json.NewDecoder(mintResp.Body).Decode(&minted); err != nil {
		t.Fatalf("decode minted pairing code: %v", err)
	}
	if !minted.OK || minted.PairingCode == "" || minted.ExpiresAt == "" {
		t.Fatalf("unexpected minted pairing response: %+v", minted)
	}

	pairBBody, _ := json.Marshal(map[string]any{
		"pairingCode": minted.PairingCode,
		"deviceName":  "Desktop B",
		"role":        auth.RoleDual,
	})
	pairBResp, err := http.Post(ts.URL+"/v1/pair", "application/json", bytes.NewReader(pairBBody))
	if err != nil {
		t.Fatalf("POST /v1/pair (Desktop B) error = %v", err)
	}
	defer pairBResp.Body.Close()
	if pairBResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/pair (Desktop B) status = %d, want 201", pairBResp.StatusCode)
	}
}

func TestShouldMintStartupPairingCode(t *testing.T) {
	t.Parallel()

	authStore, err := auth.Open(t.TempDir())
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}

	if shouldMintStartupPairingCode(authStore, false, false) {
		t.Fatalf("expected false when neither flag is set")
	}
	if !shouldMintStartupPairingCode(authStore, false, true) {
		t.Fatalf("expected true when --pair-if-empty is set on empty store")
	}

	code, err := authStore.GeneratePairingCode(time.Minute, "test")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	dev, _, err := authStore.RedeemPairingCode(code.Code, "Primary", auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}

	if shouldMintStartupPairingCode(authStore, false, true) {
		t.Fatalf("expected false when active device exists and only --pair-if-empty is set")
	}
	if !shouldMintStartupPairingCode(authStore, true, false) {
		t.Fatalf("expected true when --pair is explicitly set")
	}

	if err := authStore.RevokeDevice(dev.ID); err != nil {
		t.Fatalf("RevokeDevice() error = %v", err)
	}
	if !shouldMintStartupPairingCode(authStore, false, true) {
		t.Fatalf("expected true when all existing devices are revoked")
	}
}

func TestPairEndpointEnforcesIPRateLimit(t *testing.T) {
	t.Parallel()

	authStore, err := auth.Open(t.TempDir())
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	h := hub.New()
	defer h.Close()

	now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	limiter := auth.NewIPRateLimiter(auth.RateLimiterConfig{
		Burst:             2,
		RefillPerSecond:   0.1,
		TrustPrivateProxy: true,
		Now:               func() time.Time { return now },
	})
	ts := httptest.NewServer(newHTTPHandler(authStore, h, "0.1.0-test", nil, limiter))
	defer ts.Close()

	body := []byte(`{"pairingCode":"XXXX-XXXX-XXXX","deviceName":"Attacker"}`)
	for i := 0; i < 2; i++ {
		resp, err := http.Post(ts.URL+"/v1/pair", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("attempt %d error = %v", i+1, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, resp.StatusCode)
		}
	}

	resp3, err := http.Post(ts.URL+"/v1/pair", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("attempt 3 error = %v", err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("attempt 3 status = %d, want 429", resp3.StatusCode)
	}
}

func TestSnapshotCLIExportAndImportFileToSQLite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	fileDir := t.TempDir()
	fileBackend, err := openStorageBackend(ctx, db.DriverFile, fileDir, "")
	if err != nil {
		t.Fatalf("openStorageBackend(file) error = %v", err)
	}
	defer fileBackend.Close()

	authStore, err := auth.OpenWithBackend(fileBackend)
	if err != nil {
		t.Fatalf("OpenWithBackend(file) error = %v", err)
	}
	code, err := authStore.GeneratePairingCode(time.Minute, "migrate")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	dev, token, err := authStore.RedeemPairingCode(code.Code, "Primary Desktop", auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}

	snapPath := filepath.Join(t.TempDir(), "snapshot.json")
	if err := runExportSnapshot(ctx, fileBackend, snapPath); err != nil {
		t.Fatalf("runExportSnapshot() error = %v", err)
	}

	sqliteDir := t.TempDir()
	sqliteBackend, err := openStorageBackend(ctx, db.DriverSQLite, sqliteDir, "")
	if err != nil {
		t.Fatalf("openStorageBackend(sqlite) error = %v", err)
	}
	defer sqliteBackend.Close()

	if err := runImportSnapshot(ctx, sqliteBackend, snapPath); err != nil {
		t.Fatalf("runImportSnapshot() error = %v", err)
	}

	migratedAuth, err := auth.OpenWithBackend(sqliteBackend)
	if err != nil {
		t.Fatalf("OpenWithBackend(sqlite) error = %v", err)
	}
	got, ok := migratedAuth.Authenticate(token)
	if !ok || got.ID != dev.ID {
		t.Fatalf("migrated device auth = (%+v, %v), want %q", got, ok, dev.ID)
	}
}

func TestDocsAndCORSAllowlistMiddleware(t *testing.T) {
	t.Parallel()

	authStore, err := auth.Open(t.TempDir())
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	adminHandler, err := auth.NewAdminHandler(authStore, nil)
	if err != nil {
		t.Fatalf("auth.NewAdminHandler() error = %v", err)
	}
	h := hub.New()
	defer h.Close()

	ts := httptest.NewServer(newHTTPHandler(authStore, h, "0.1.0-test", nil, nil, httpHandlerOptions{
		adminHandler:   adminHandler,
		enableDocs:     true,
		allowedOrigins: parseOriginAllowlist("https://docs.example.com, *"),
	}))
	defer ts.Close()

	// 1. /openapi.yaml and /docs return 200.
	respYAML, err := http.Get(ts.URL + "/openapi.yaml")
	if err != nil || respYAML.StatusCode != http.StatusOK {
		t.Fatalf("GET /openapi.yaml = (%v, %v)", respYAML, err)
	}
	_ = respYAML.Body.Close()

	respDocs, err := http.Get(ts.URL + "/docs")
	if err != nil || respDocs.StatusCode != http.StatusOK {
		t.Fatalf("GET /docs = (%v, %v)", respDocs, err)
	}
	_ = respDocs.Body.Close()

	// 2. Allowed origin gets exact Access-Control-Allow-Origin on preflight OPTIONS.
	preReq, _ := http.NewRequest(http.MethodOptions, ts.URL+"/v1/me", nil)
	preReq.Header.Set("Origin", "https://docs.example.com")
	preResp, err := http.DefaultClient.Do(preReq)
	if err != nil {
		t.Fatalf("OPTIONS /v1/me error = %v", err)
	}
	_ = preResp.Body.Close()
	if preResp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", preResp.StatusCode)
	}
	if got := preResp.Header.Get("Access-Control-Allow-Origin"); got != "https://docs.example.com" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want https://docs.example.com", got)
	}

	// 3. Disallowed origin gets no CORS header (even though '*' was passed in input CSV).
	badReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/health", nil)
	badReq.Header.Set("Origin", "https://evil.example.net")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("GET /v1/health error = %v", err)
	}
	_ = badResp.Body.Close()
	if got := badResp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unexpected CORS header for disallowed origin: %q", got)
	}
}

func TestWSTicketEndpointAndUpgradeFlow(t *testing.T) {
	t.Parallel()

	authStore, err := auth.Open(t.TempDir())
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	h := hub.New()
	defer h.Close()

	ts := httptest.NewServer(newHTTPHandler(authStore, h, "0.1.0-test", nil, nil))
	defer ts.Close()

	code, err := authStore.GeneratePairingCode(5*time.Minute, "browser")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	_, bearerToken, err := authStore.RedeemPairingCode(code.Code, "Web Browser", auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}

	// 1. Ephemeral worker token is rejected on POST /v1/ws-ticket.
	_, workerToken, err := authStore.MintWorkerToken(auth.WorkerTokenOptions{
		UserID: "usr_admin",
		NodeID: "worker-1",
	})
	if err != nil {
		t.Fatalf("MintWorkerToken() error = %v", err)
	}
	wrkReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ws-ticket", nil)
	wrkReq.Header.Set("Authorization", "Bearer "+workerToken)
	wrkResp, err := http.DefaultClient.Do(wrkReq)
	if err != nil {
		t.Fatalf("POST /v1/ws-ticket (worker) error = %v", err)
	}
	_ = wrkResp.Body.Close()
	if wrkResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("worker token on /v1/ws-ticket status = %d, want 401", wrkResp.StatusCode)
	}

	// 2. Valid device token mints a single-use pgtkt_* ticket.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ws-ticket", nil)
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/ws-ticket error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/ws-ticket status = %d, want 201", resp.StatusCode)
	}
	var ticketResp struct {
		OK         bool   `json:"ok"`
		Ticket     string `json:"ticket"`
		TTLSeconds int    `json:"ttlSeconds"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ticketResp); err != nil {
		t.Fatalf("decode ws-ticket response: %v", err)
	}
	if !ticketResp.OK || !strings.HasPrefix(ticketResp.Ticket, "pgtkt_") || ticketResp.TTLSeconds != 30 {
		t.Fatalf("unexpected ws-ticket response: %+v", ticketResp)
	}

	// 3. Upgrade /v1/ws?ticket=... succeeds without Authorization header.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws?ticket=" + ticketResp.Ticket
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial(?ticket=) error = %v", err)
	}
	_ = ws.Close(websocket.StatusNormalClosure, "done")

	// 4. Replaying the same single-use ticket fails with HTTP 401.
	_, replayResp, replayErr := websocket.Dial(ctx, wsURL, nil)
	if replayErr == nil {
		t.Fatal("expected replayed ticket WS dial to fail")
	}
	if replayResp == nil || replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed ticket WS status = %v, want 401", replayResp)
	}
}

func TestFederationDIWiringCredentialsAndChat(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	sqlStore, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sqlStore.Close() }()

	authStore, err := auth.OpenWithBackend(sqlStore)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}

	masterKey, err := credentials.ParseMasterKey(strings.Repeat("ef", 32))
	if err != nil {
		t.Fatalf("ParseMasterKey: %v", err)
	}
	credVault, err := credentials.NewVault(masterKey, 1)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	credsSvc, err := credentials.New(credentials.Deps{
		AuthStore: authStore,
		Vault:     credVault,
	})
	if err != nil {
		t.Fatalf("credentials.New: %v", err)
	}
	adminHandler, err := auth.NewAdminHandler(authStore, credsSvc.VaultConfigured)
	if err != nil {
		t.Fatalf("NewAdminHandler: %v", err)
	}

	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "AIza-wired-di-key" {
			http.Error(w, "bad key", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"Wired OK"}]},"finishReason":"STOP"}]}`)
	}))
	defer geminiSrv.Close()

	h := hub.New()
	defer h.Close()
	workerMgr := workers.NewManager(workers.ManagerConfig{}, authStore, h)
	defer workerMgr.Close()
	directReg := direct.NewDefaultRegistry(geminiSrv.Client())

	chatMgr, err := chat.NewManager(chat.Deps{
		SQLDB:   sqlStore.SQLDB(),
		Creds:   chatCredentialsAdapter{svc: credsSvc},
		Direct:  directReg,
		Workers: chatWorkersAdapter{mgr: workerMgr},
		Hub:     h,
	})
	if err != nil {
		t.Fatalf("chat.NewManager: %v", err)
	}
	ts := httptest.NewServer(newHTTPHandler(authStore, h, "0.1.0-test", nil, nil, httpHandlerOptions{
		adminHandler:    adminHandler,
		credentialsSvc:  credsSvc,
		workerManager:   workerMgr,
		workerHandler:   workers.NewHandler(workerMgr, authStore),
		directRegistry:  directReg,
		chatManager:     chatMgr,
		chatHandler:     chat.NewHandler(chatMgr, authStore),
		vaultConfigured: credsSvc.VaultConfigured(),
	}))
	defer ts.Close()

	code, err := authStore.GeneratePairingCodeForUser(time.Minute, "sa", db.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	_, saToken, err := authStore.RedeemPairingCode(code.Code, "SA Web", auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode: %v", err)
	}

	// 1. Core /v1/me reports vaultConfigured=true via DI callback.
	meReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+saToken)
	meResp, err := http.DefaultClient.Do(meReq)
	if err != nil || meResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/me failed: %v %v", meResp, err)
	}
	var meOut struct {
		VaultConfigured bool `json:"vaultConfigured"`
	}
	_ = json.NewDecoder(meResp.Body).Decode(&meOut)
	_ = meResp.Body.Close()
	if !meOut.VaultConfigured {
		t.Fatalf("expected /v1/me vaultConfigured=true via DI callback")
	}

	// 2. Create Profile + bind official Gemini API key via ext/credentials REST API.
	profReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/profiles", strings.NewReader(`{"name":"Home","isDefault":true}`))
	profReq.Header.Set("Authorization", "Bearer "+saToken)
	profResp, err := http.DefaultClient.Do(profReq)
	if err != nil || profResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/profiles failed: %v %v", profResp, err)
	}
	var profOut struct {
		Profile struct {
			ID string `json:"id"`
		} `json:"profile"`
	}
	_ = json.NewDecoder(profResp.Body).Decode(&profOut)
	_ = profResp.Body.Close()

	bindBody := fmt.Sprintf(`{"mode":"api_key","secret":"AIza-wired-di-key","meta":{"baseUrl":%q}}`, geminiSrv.URL)
	bindReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/v1/profiles/"+profOut.Profile.ID+"/credentials/gemini", strings.NewReader(bindBody))
	bindReq.Header.Set("Authorization", "Bearer "+saToken)
	bindResp, err := http.DefaultClient.Do(bindReq)
	if err != nil || bindResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT credential failed: %v %v", bindResp, err)
	}
	_ = bindResp.Body.Close()

	// 3. Create direct cloud session & run a turn via ext/chat -> chatCredentialsAdapter -> ext/credentials!
	sessReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/cloud-sessions", strings.NewReader(`{"mode":"auto","providerId":"gemini"}`))
	sessReq.Header.Set("Authorization", "Bearer "+saToken)
	sessResp, err := http.DefaultClient.Do(sessReq)
	if err != nil || sessResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/cloud-sessions failed: %v %v", sessResp, err)
	}
	var sessOut struct {
		Session struct {
			ID    string `json:"id"`
			Track string `json:"track"`
		} `json:"session"`
	}
	_ = json.NewDecoder(sessResp.Body).Decode(&sessOut)
	_ = sessResp.Body.Close()
	if sessOut.Session.Track != chat.TrackDirect {
		t.Fatalf("expected direct track, got %q", sessOut.Session.Track)
	}

	turnReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/cloud-sessions/"+sessOut.Session.ID+"/turns", strings.NewReader(`{"prompt":"ping"}`))
	turnReq.Header.Set("Authorization", "Bearer "+saToken)
	turnResp, err := http.DefaultClient.Do(turnReq)
	if err != nil || turnResp.StatusCode != http.StatusOK {
		t.Fatalf("POST turn failed: %v %v", turnResp, err)
	}
	var turnOut struct {
		Result struct {
			Text string `json:"text"`
		} `json:"result"`
	}
	_ = json.NewDecoder(turnResp.Body).Decode(&turnOut)
	_ = turnResp.Body.Close()
	if turnOut.Result.Text != "Wired OK" {
		t.Fatalf("turn result = %q, want %q", turnOut.Result.Text, "Wired OK")
	}
}

func TestInternalChildSpansAndOutboundTracePropagation(t *testing.T) {
	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	})

	ctx := context.Background()
	sqlStore, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sqlStore.Close() }()

	authStore, err := auth.OpenWithBackend(sqlStore)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	masterKey, _ := credentials.ParseMasterKey(strings.Repeat("ab", 32))
	credVault, _ := credentials.NewVault(masterKey, 1)
	credsSvc, _ := credentials.New(credentials.Deps{AuthStore: authStore, Vault: credVault})
	adminHandler, _ := auth.NewAdminHandler(authStore, credsSvc.VaultConfigured)

	var outboundTraceparent string
	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outboundTraceparent = r.Header.Get("traceparent")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"Traced OK"}]},"finishReason":"STOP"}]}`)
	}))
	defer geminiSrv.Close()

	h := hub.New()
	defer h.Close()
	workerMgr := workers.NewManager(workers.ManagerConfig{}, authStore, h)
	defer workerMgr.Close()
	directReg := direct.NewDefaultRegistry(geminiSrv.Client())
	chatMgr, _ := chat.NewManager(chat.Deps{
		SQLDB:   sqlStore.SQLDB(),
		Creds:   chatCredentialsAdapter{svc: credsSvc},
		Direct:  directReg,
		Workers: chatWorkersAdapter{mgr: workerMgr},
		Hub:     h,
	})

	baseHandler := newHTTPHandler(authStore, h, "0.1.0-test", nil, nil, httpHandlerOptions{
		adminHandler:    adminHandler,
		credentialsSvc:  credsSvc,
		workerManager:   workerMgr,
		workerHandler:   workers.NewHandler(workerMgr, authStore),
		directRegistry:  directReg,
		chatManager:     chatMgr,
		chatHandler:     chat.NewHandler(chatMgr, authStore),
		vaultConfigured: true,
	})
	// Simulate edge/HTTPMiddleware extracting traceparent before routing.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCtx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		reqCtx, sp := otel.Tracer("test-http").Start(reqCtx, r.Method+" "+r.URL.Path)
		defer sp.End()
		baseHandler.ServeHTTP(w, r.WithContext(reqCtx))
	}))
	defer ts.Close()

	code, _ := authStore.GeneratePairingCodeForUser(time.Minute, "sa", db.DefaultAdminUserID)
	_, saToken, _ := authStore.RedeemPairingCode(code.Code, "SA Web", auth.RoleClient)

	const rootTraceID = "0af7651916cd43dd8448eb211c80319c"
	const parentSpanID = "b7ad6b7169203331"
	tpHeader := "00-" + rootTraceID + "-" + parentSpanID + "-01"

	doReq := func(method, path, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+saToken)
		req.Header.Set("traceparent", tpHeader)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s error: %v", method, path, err)
		}
		return resp
	}

	profResp := doReq(http.MethodPost, "/v1/profiles", `{"name":"Traced","isDefault":true}`)
	var profOut struct {
		Profile struct{ ID string `json:"id"` } `json:"profile"`
	}
	_ = json.NewDecoder(profResp.Body).Decode(&profOut)
	_ = profResp.Body.Close()

	bindBody := fmt.Sprintf(`{"mode":"api_key","secret":"AIza-trace-key","meta":{"baseUrl":%q}}`, geminiSrv.URL)
	bindResp := doReq(http.MethodPut, "/v1/profiles/"+profOut.Profile.ID+"/credentials/gemini", bindBody)
	_ = bindResp.Body.Close()

	sessResp := doReq(http.MethodPost, "/v1/cloud-sessions", `{"mode":"auto","providerId":"gemini"}`)
	var sessOut struct {
		Session struct{ ID string `json:"id"` } `json:"session"`
	}
	_ = json.NewDecoder(sessResp.Body).Decode(&sessOut)
	_ = sessResp.Body.Close()

	turnResp := doReq(http.MethodPost, "/v1/cloud-sessions/"+sessOut.Session.ID+"/turns", `{"prompt":"trace me"}`)
	_ = turnResp.Body.Close()
	if turnResp.StatusCode != http.StatusOK {
		t.Fatalf("POST turn status = %d, want 200", turnResp.StatusCode)
	}

	if !strings.HasPrefix(outboundTraceparent, "00-"+rootTraceID+"-") {
		t.Fatalf("expected outbound LLM traceparent with trace %s, got %q", rootTraceID, outboundTraceparent)
	}

	seen := map[string]bool{}
	for _, sp := range recorder.Ended() {
		if sp.SpanContext().TraceID().String() == rootTraceID {
			seen[sp.Name()] = true
		}
	}
	wantSpans := []string{
		"auth.require_bearer",
		"auth.resolve_caller",
		"credentials.vault_seal",
		"chat.create_session",
		"chat.sqlite.insert_session",
		"chat.execute_direct_turn",
		"credentials.decrypt_api_key",
		"llm.direct.gemini",
		"chat.sqlite.append_entries",
	}
	for _, name := range wantSpans {
		if !seen[name] {
			t.Errorf("missing expected child span %q under trace %s (seen: %v)", name, rootTraceID, seen)
		}
	}
}

type testRecordingMux struct {
	*http.ServeMux
	patterns []string
}

func (m *testRecordingMux) Handle(pattern string, handler http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, handler)
}

func (m *testRecordingMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.HandleFunc(pattern, handler)
}

func TestProductionServeMuxAlignedWithOpenAPIAndO11yRoutes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	backend, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("db.OpenSQLite() error = %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	authStore, err := auth.OpenWithBackend(backend)
	if err != nil {
		t.Fatalf("auth.OpenWithBackend() error = %v", err)
	}
	h := hub.New()
	t.Cleanup(h.Close)

	credsSvc, err := credentials.New(credentials.Deps{AuthStore: authStore})
	if err != nil {
		t.Fatalf("credentials.New() error = %v", err)
	}
	adminHandler, err := auth.NewAdminHandler(authStore, credsSvc.VaultConfigured)
	if err != nil {
		t.Fatalf("auth.NewAdminHandler() error = %v", err)
	}
	workerMgr := workers.NewManager(workers.ManagerConfig{}, authStore, h)
	t.Cleanup(workerMgr.Close)
	workerHandler := workers.NewHandler(workerMgr, authStore)

	directReg := direct.NewDefaultRegistry(nil)
	chatMgr, err := chat.NewManager(chat.Deps{
		SQLDB:  backend.SQLDB(),
		Direct: directReg,
		Hub:    h,
	})
	if err != nil {
		t.Fatalf("chat.NewManager() error = %v", err)
	}
	chatHandler := chat.NewHandler(chatMgr, authStore)

	recMux := &testRecordingMux{ServeMux: http.NewServeMux()}
	registerHTTPRoutes(recMux, authStore, h, "0.1.0-test", nil, nil, httpHandlerOptions{
		adminHandler:   adminHandler,
		credentialsSvc: credsSvc,
		workerManager:  workerMgr,
		workerHandler:  workerHandler,
		directRegistry: directReg,
		chatManager:    chatMgr,
		chatHandler:    chatHandler,
		enableDocs:     true,
	})

	specPaths := docs.ParseOpenAPIPaths(docs.OpenAPIV1YAML)
	if len(specPaths) == 0 {
		t.Fatal("ParseOpenAPIPaths returned empty map")
	}

	// 1. ServeMux -> OpenAPI: every registered /v1/* API route (excluding /v1/openapi.yaml) is documented.
	for _, pattern := range recMux.patterns {
		method, path := "", strings.TrimSpace(pattern)
		if m, p, ok := strings.Cut(path, " "); ok {
			method = strings.ToUpper(strings.TrimSpace(m))
			path = strings.TrimSpace(p)
		}
		if !strings.HasPrefix(path, "/v1/") || path == "/v1/openapi.yaml" {
			continue
		}
		methods, ok := specPaths[path]
		if !ok {
			t.Errorf("production ServeMux route %q missing from openapi-v1.yaml", pattern)
			continue
		}
		if method != "" && !slices.Contains(methods, method) {
			t.Errorf("production ServeMux route %q method %s missing from openapi-v1.yaml path %q (have %v)", pattern, method, path, methods)
		}
	}

	// 2. OpenAPI -> ServeMux: every documented path+method matches a real non-fallback ServeMux pattern.
	for specPath, methods := range specPaths {
		concretePath := strings.NewReplacer(
			"{id}", "id_1",
			"{providerId}", "gemini",
			"{workerId}", "wrk_1",
			"{nodeId}", "node_1",
			"{transferId}", "tr_1",
			"{streamId}", "fs_1",
		).Replace(specPath)
		for _, method := range methods {
			req := httptest.NewRequest(method, concretePath, nil)
			_, matchedPattern := recMux.ServeMux.Handler(req)
			_, matchedPath := "", matchedPattern
			if _, p, ok := strings.Cut(matchedPattern, " "); ok {
				matchedPath = p
			}
			if matchedPath != specPath {
				t.Errorf("OpenAPI %s %s resolved in ServeMux to %q (path %q), want %q", method, specPath, matchedPattern, matchedPath, specPath)
			}
		}
	}

	// 3. Verify o11y.HTTPMiddleware extracts exact templates from the production ServeMux without route collapse.
	var logBuf bytes.Buffer
	tel, err := o11y.Init(ctx, o11y.Config{
		ServiceVersion: "0.1.0-test",
		LogFormat:      "json",
		LogOutput:      &logBuf,
	})
	if err != nil {
		t.Fatalf("o11y.Init() error = %v", err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })

	instrumented := tel.HTTPMiddleware(recMux.ServeMux)
	o11yChecks := []struct {
		method string
		target string
		want   string
	}{
		{http.MethodPost, "/v1/workers/ensure", "/v1/workers/ensure"},
		{http.MethodPut, "/v1/nodes/node-1/transfers/tr-1/chunks?offset=0", "/v1/nodes/{nodeId}/transfers/{transferId}/chunks"},
		{http.MethodGet, "/v1/nodes/node-1/files/raw?path=a.txt", "/v1/nodes/{nodeId}/files/raw"},
		{http.MethodPut, "/v1/nodes/node-1/file-streams/fs-1", "/v1/nodes/{nodeId}/file-streams/{streamId}"},
		{http.MethodPost, "/v1/admin/users/usr-1/pairing-codes", "/v1/admin/users/{id}/pairing-codes"},
		{http.MethodGet, "/does/not/exist", "/other"},
	}
	for _, tc := range o11yChecks {
		logBuf.Reset()
		instrumented.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, tc.target, nil))
		var entry map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entry); err != nil {
			t.Fatalf("%s %s: parse o11y log %q: %v", tc.method, tc.target, logBuf.String(), err)
		}
		if got, _ := entry["route"].(string); got != tc.want {
			t.Errorf("o11y route for %s %s = %q, want %q", tc.method, tc.target, got, tc.want)
		}
	}
}

func TestHTTPPeerPublicKeyIrohAccessAndNodesVisibilityFlow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	sq, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = sq.Close() })

	authStore, err := auth.OpenWithBackend(sq)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	adminHandler, err := auth.NewAdminHandler(authStore, nil)
	if err != nil {
		t.Fatalf("NewAdminHandler: %v", err)
	}
	h := hub.New(hub.WithDeviceLookup(authStore.GetDevice))
	t.Cleanup(h.Close)
	adminHandler.SetOnPeerKeyUpdated(h.SyncDevicePeerPublicKey)
	adminHandler.SetOnDeviceRevoked(h.RevokeDeviceConnections)

	// 1. Default handler (no irohAccessToken) returns 404 for /internal/iroh-access.
	disabledSrv := httptest.NewServer(newHTTPHandler(authStore, h, "0.1.0-test", nil, nil, httpHandlerOptions{
		adminHandler: adminHandler,
	}))
	t.Cleanup(disabledSrv.Close)
	resp404, err := http.Post(disabledSrv.URL+"/internal/iroh-access", "text/plain", nil)
	if err != nil {
		t.Fatalf("POST /internal/iroh-access (disabled): %v", err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled /internal/iroh-access status = %d, want 404", resp404.StatusCode)
	}

	const webhookSecret = "iroh-relay-secret-example0001"
	ts := httptest.NewServer(newHTTPHandler(authStore, h, "0.1.0-test", nil, nil, httpHandlerOptions{
		adminHandler:    adminHandler,
		irohAccessToken: webhookSecret,
	}))
	t.Cleanup(ts.Close)

	// Create a second user ("bob") so we verify GET /v1/nodes tenant redaction.
	now := time.Now().UTC()
	if err := sq.UpsertUser(ctx, db.UserRecord{
		ID:          "usr_bob",
		Username:    "bob",
		DisplayName: "Bob",
		RoleID:      db.PresetRoleMember,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("UpsertUser(bob): %v", err)
	}

	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub1Hex := hex.EncodeToString(pub1)
	pubForged, _, _ := ed25519.GenerateKey(rand.Reader)
	pubForgedHex := hex.EncodeToString(pubForged)

	// 2. Pair SA desktop with Ed25519 PoP via POST /v1/pair (bad proof -> 400 without consuming code).
	codeSA, err := authStore.GeneratePairingCodeForUser(5*time.Minute, "sa-desktop", db.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	badPairBody, _ := json.Marshal(map[string]any{
		"pairingCode":   codeSA.Code,
		"deviceName":    "SA Desktop",
		"role":          auth.RoleDual,
		"peerPublicKey": pub1Hex,
		"peerKeyProof":  strings.Repeat("00", 64),
	})
	badPairResp, err := http.Post(ts.URL+"/v1/pair", "application/json", bytes.NewReader(badPairBody))
	if err != nil {
		t.Fatalf("POST /v1/pair (bad proof): %v", err)
	}
	_ = badPairResp.Body.Close()
	if badPairResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /v1/pair (bad proof) status = %d, want 400", badPairResp.StatusCode)
	}

	goodSig := hex.EncodeToString(ed25519.Sign(priv1, []byte(auth.BuildPairKeyProofMessage(codeSA.Code, pub1Hex))))
	goodPairBody, _ := json.Marshal(map[string]any{
		"pairingCode":     codeSA.Code,
		"deviceName":      "SA Desktop",
		"role":            auth.RoleDual,
		"peerPublicKey":   pub1Hex,
		"peerKeyProof":    goodSig,
		"certFingerprint": "sha256:sa-cert-0001",
	})
	goodPairResp, err := http.Post(ts.URL+"/v1/pair", "application/json", bytes.NewReader(goodPairBody))
	if err != nil {
		t.Fatalf("POST /v1/pair (good proof): %v", err)
	}
	defer goodPairResp.Body.Close()
	if goodPairResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/pair (good proof) status = %d, want 201", goodPairResp.StatusCode)
	}
	var paired struct {
		DeviceID      string `json:"deviceId"`
		Token         string `json:"token"`
		PeerPublicKey string `json:"peerPublicKey"`
	}
	if err := json.NewDecoder(goodPairResp.Body).Decode(&paired); err != nil {
		t.Fatalf("decode pair resp: %v", err)
	}
	if paired.PeerPublicKey != pub1Hex {
		t.Fatalf("paired.PeerPublicKey = %q, want %q", paired.PeerPublicKey, pub1Hex)
	}

	// Pair a Bob client for cross-tenant GET /v1/nodes verification.
	codeBob, _ := authStore.GeneratePairingCodeForUser(5*time.Minute, "bob-phone", "usr_bob")
	_, bobToken, err := authStore.RedeemPairingCode(codeBob.Code, "Bob Phone", auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode(bob): %v", err)
	}

	// 3. Connect SA Desktop over /v1/ws, register with directHints & forged peerPublicKey.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + paired.Token}},
	})
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	t.Cleanup(func() { _ = ws.CloseNow() })

	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:          "node-sa-desktop",
		Name:            "SA Desktop",
		Kind:            "desktop",
		Platform:        "linux",
		AppVersion:      "0.5.0",
		ProtocolVersion: protocol.ProtocolVersion,
		PeerPublicKey:   pubForgedHex,
		DirectHints: &protocol.DirectHints{
			LanAddrs:        []string{"192.0.2.42:8443"},
			IrohEndpointID:  pubForgedHex,
			CertFingerprint: "sha256:sa-cert-0001",
		},
	})
	if err := wsjson.Write(dialCtx, ws, regEnv); err != nil {
		t.Fatalf("wsjson.Write(node.register): %v", err)
	}
	var ack protocol.Envelope
	if err := wsjson.Read(dialCtx, ws, &ack); err != nil || ack.Type != protocol.TypeAck {
		t.Fatalf("expected ack after node.register, got (%+v, %v)", ack, err)
	}

	// 4. GET /v1/nodes as SA exposes authoritative pub1Hex & directHints; as Bob redacts them.
	fetchNodes := func(token string) []protocol.NodeInfo {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/nodes", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /v1/nodes: %v", err)
		}
		defer resp.Body.Close()
		var out struct {
			Nodes []protocol.NodeInfo `json:"nodes"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode /v1/nodes: %v", err)
		}
		return out.Nodes
	}

	saNodes := fetchNodes(paired.Token)
	if len(saNodes) != 1 || saNodes[0].PeerPublicKey != pub1Hex ||
		saNodes[0].DirectHints == nil || saNodes[0].DirectHints.IrohEndpointID != pub1Hex ||
		len(saNodes[0].DirectHints.LanAddrs) != 1 || saNodes[0].DirectHints.LanAddrs[0] != "192.0.2.42:8443" {
		t.Fatalf("unexpected SA /v1/nodes: %+v", saNodes)
	}
	bobNodes := fetchNodes(bobToken)
	if len(bobNodes) != 1 || bobNodes[0].PeerPublicKey != "" || bobNodes[0].DirectHints != nil {
		t.Fatalf("cross-tenant leak in Bob /v1/nodes: %+v", bobNodes)
	}

	// 5. /internal/iroh-access end-to-end: wrong token -> 401, active -> 200 "true", revoked -> 403 "false".
	checkIroh := func(tok, endpointID string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/internal/iroh-access", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if endpointID != "" {
			req.Header.Set(auth.HeaderIrohEndpointID, endpointID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /internal/iroh-access: %v", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	if code, _ := checkIroh("bad-token", pub1Hex); code != http.StatusUnauthorized {
		t.Fatalf("wrong webhook token status = %d, want 401", code)
	}
	if code, body := checkIroh(webhookSecret, pub1Hex); code != http.StatusOK || body != "true" {
		t.Fatalf("active device iroh-access = (%d, %q), want (200, \"true\")", code, body)
	}

	// Pair a second SA client to observe live node.presence and GET /v1/nodes after online revoke.
	codeSA2, _ := authStore.GeneratePairingCodeForUser(5*time.Minute, "sa-phone", db.DefaultAdminUserID)
	_, saPhoneToken, err := authStore.RedeemPairingCode(codeSA2.Code, "SA Phone", auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode(sa-phone): %v", err)
	}
	phoneWS, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + saPhoneToken}},
	})
	if err != nil {
		t.Fatalf("websocket.Dial(sa-phone): %v", err)
	}
	t.Cleanup(func() { _ = phoneWS.CloseNow() })
	var initPres protocol.Envelope
	if err := wsjson.Read(dialCtx, phoneWS, &initPres); err != nil || initPres.Type != protocol.TypeNodePresence {
		t.Fatalf("expected initial node.presence on sa-phone, got (%+v, %v)", initPres, err)
	}

	// Revoke the online desktop via POST /v1/admin/devices/{id}/revoke.
	revReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/admin/devices/"+paired.DeviceID+"/revoke", nil)
	revReq.Header.Set("Authorization", "Bearer "+saPhoneToken)
	revResp, err := http.DefaultClient.Do(revReq)
	if err != nil {
		t.Fatalf("POST revoke: %v", err)
	}
	_ = revResp.Body.Close()
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("POST revoke status = %d, want 200", revResp.StatusCode)
	}

	// Revoked desktop's WS connection must close promptly and phone must see cleared node.presence.
	readCtx, cancelRead := context.WithTimeout(ctx, 3*time.Second)
	defer cancelRead()
	for {
		var deadEnv protocol.Envelope
		if err := wsjson.Read(readCtx, ws, &deadEnv); err != nil {
			if readCtx.Err() != nil {
				t.Fatalf("timed out waiting for revoked desktop WS to close: %v", err)
			}
			break
		}
	}

	var postRevPres protocol.Envelope
	if err := wsjson.Read(readCtx, phoneWS, &postRevPres); err != nil || postRevPres.Type != protocol.TypeNodePresence {
		t.Fatalf("expected post-revoke node.presence, got (%+v, %v)", postRevPres, err)
	}
	presPayload, err := protocol.DecodePayload[protocol.NodePresencePayload](postRevPres)
	if err != nil {
		t.Fatalf("decode post-revoke presence: %v", err)
	}
	for _, n := range presPayload.Nodes {
		if n.NodeID == "node-sa-desktop" && (n.PeerPublicKey != "" || n.DirectHints != nil) {
			t.Fatalf("post-revoke node.presence leaked peerPublicKey/directHints: %+v", n)
		}
	}

	// GET /v1/nodes immediately shows no leaked peerPublicKey/directHints for the revoked desktop.
	for _, n := range fetchNodes(saPhoneToken) {
		if n.NodeID == "node-sa-desktop" && (n.PeerPublicKey != "" || n.DirectHints != nil) {
			t.Fatalf("post-revoke GET /v1/nodes leaked peerPublicKey/directHints: %+v", n)
		}
	}
	if code, body := checkIroh(webhookSecret, pub1Hex); code != http.StatusForbidden || body != "false" {
		t.Fatalf("revoked device iroh-access = (%d, %q), want (403, \"false\")", code, body)
	}
}
