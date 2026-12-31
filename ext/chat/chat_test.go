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

func (f *fakeWorkerRunner) stoppedIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.stopped...)
}

type chatTestEnv struct {
	t         *testing.T
	ctx       context.Context
	now       time.Time
	sqlStore  *db.SQLiteStore
	authStore *auth.Store
	hub       *hub.Hub
	creds     *fakeCredentialResolver
	profile   db.ProfileRecord
	srv       *httptest.Server
	wsURL     string
}

func newChatTestEnv(t *testing.T, dbPath, profileID, apiKey, geminiBaseURL string, policy db.CapabilityPolicy) *chatTestEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	sqlStore, err := db.OpenSQLite(ctx, dbPath, db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = sqlStore.Close() })

	authStore, err := auth.OpenWithBackend(sqlStore)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	h := hub.New()
	t.Cleanup(h.Close)

	prof := db.ProfileRecord{
		ID:               profileID,
		UserID:           db.DefaultAdminUserID,
		Name:             "Test Profile",
		IsDefault:        true,
		CapabilityPolicy: policy,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := sqlStore.UpsertProfile(ctx, prof); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	creds := &fakeCredentialResolver{
		entries: []fakeCredEntry{{
			binding: CredentialBinding{
				ID:         "cred_" + profileID,
				ProfileID:  prof.ID,
				ProviderID: "gemini",
				Mode:       db.CredentialModeAPIKey,
				BaseURL:    geminiBaseURL,
				Ref:        "profiles/" + profileID + "/credentials/gemini",
			},
			apiKey: apiKey,
		}},
	}

	return &chatTestEnv{
		t:         t,
		ctx:       ctx,
		now:       now,
		sqlStore:  sqlStore,
		authStore: authStore,
		hub:       h,
		creds:     creds,
		profile:   prof,
	}
}

func (e *chatTestEnv) startServer(mgr *Manager) {
	e.t.Helper()
	mux := http.NewServeMux()
	if mgr != nil {
		NewHandler(mgr, e.authStore).RegisterRoutes(mux, auth.RequireBearer(e.authStore))
	}
	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(e.authStore)(http.HandlerFunc(e.hub.ServeWS)))
	mux.Handle("/v1/nodes/{nodeId}/file-streams/{streamId}", auth.RequireBearerOrWorker(e.authStore)(http.HandlerFunc(e.hub.ServeNodeFileStreamUpload)))
	e.srv = httptest.NewServer(mux)
	e.wsURL = "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/v1/ws"
	e.t.Cleanup(e.srv.Close)
}

func (e *chatTestEnv) mintClientToken(deviceName, role string) string {
	e.t.Helper()
	code, err := e.authStore.GeneratePairingCodeForUser(5*time.Minute, "test", db.DefaultAdminUserID)
	if err != nil {
		e.t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	_, tok, err := e.authStore.RedeemPairingCode(code.Code, deviceName, role)
	if err != nil {
		e.t.Fatalf("RedeemPairingCode: %v", err)
	}
	return tok
}

// dialAndRegisterNode connects a real WebSocket node and blocks deterministically on the Hub's
// node.register ack envelope (zero time.Sleep polling).
func (e *chatTestEnv) dialAndRegisterNode(nodeID, bearerToken string) *websocket.Conn {
	e.t.Helper()
	if bearerToken == "" {
		_, tok, err := e.authStore.MintWorkerToken(auth.WorkerTokenOptions{
			UserID: db.DefaultAdminUserID,
			NodeID: nodeID,
		})
		if err != nil {
			e.t.Fatalf("MintWorkerToken(%s): %v", nodeID, err)
		}
		bearerToken = tok
	}

	dialCtx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(dialCtx, e.wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + bearerToken}},
	})
	if err != nil {
		e.t.Fatalf("dial %s: %v", nodeID, err)
	}
	e.t.Cleanup(func() { _ = ws.CloseNow() })

	regEnv, err := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:          nodeID,
		Name:            nodeID,
		Kind:            "acpd_daemon",
		Platform:        "linux",
		AppVersion:      "0.1.0",
		ProtocolVersion: protocol.ProtocolVersion,
	})
	if err != nil {
		e.t.Fatalf("new node.register: %v", err)
	}
	rawReg, _ := json.Marshal(regEnv)
	if err := ws.Write(dialCtx, websocket.MessageText, rawReg); err != nil {
		e.t.Fatalf("write node.register(%s): %v", nodeID, err)
	}
	for {
		_, msg, err := ws.Read(dialCtx)
		if err != nil {
			e.t.Fatalf("wait register ack(%s): %v", nodeID, err)
		}
		var env protocol.Envelope
		if json.Unmarshal(msg, &env) == nil && env.Type == protocol.TypeAck && env.CorrelationID == regEnv.ID {
			return ws
		}
	}
}

func (e *chatTestEnv) doJSON(method, path, token, body string) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, raw
}

func TestDecideTrackComplianceAndPolicyGuardrails(t *testing.T) {
	familyPolicy := db.CapabilityPolicy{
		AllowedProviders: []string{"gemini"},
		AllowedModels:    []string{"gemini-4-hydrogen", "gemini-3.5-flash-lite"},
	}
	devPolicy := db.CapabilityPolicy{AllowShell: true, AllowFileWrite: true, AllowNetwork: true}

	cases := []struct {
		name      string
		in        DecisionInput
		wantTrack string
		wantErr   string
	}{
		{
			name: "api_key auto without OS needs selects direct",
			in: DecisionInput{
				ModePreference: ModeAuto,
				ProviderID:     "gemini",
				Model:          "gemini-4-hydrogen",
				CredentialMode: db.CredentialModeAPIKey,
				Policy:         familyPolicy,
				DirectSupports: true,
			},
			wantTrack: TrackDirect,
		},
		{
			name: "oauth_home rejected on direct track",
			in: DecisionInput{
				ModePreference: ModeDirect,
				ProviderID:     "gemini",
				Model:          "gemini-4-hydrogen",
				CredentialMode: db.CredentialModeOAuthHome,
				Policy:         familyPolicy,
				DirectSupports: true,
			},
			wantErr: "oauth_home",
		},
		{
			name: "disallowed model rejected",
			in: DecisionInput{
				ModePreference: ModeDirect,
				ProviderID:     "gemini",
				Model:          "gemini-4-carbon",
				CredentialMode: db.CredentialModeAPIKey,
				Policy:         familyPolicy,
				DirectSupports: true,
			},
			wantErr: ErrPolicyForbidden.Error(),
		},
		{
			name: "restricted profile cannot escalate to shell on worker",
			in: DecisionInput{
				ModePreference: ModeWorker,
				ProviderID:     "gemini",
				Model:          "gemini-4-hydrogen",
				CredentialMode: db.CredentialModeAPIKey,
				Policy:         familyPolicy,
				Requirements:   CapabilityRequirements{NeedShell: true},
				DirectSupports: true,
				WorkerEnabled:  true,
			},
			wantErr: ErrPolicyForbidden.Error(),
		},
		{
			name: "developer profile needing shell routes to worker in auto mode",
			in: DecisionInput{
				ModePreference: ModeAuto,
				ProviderID:     "gemini",
				Model:          "gemini-4-hydrogen",
				CredentialMode: db.CredentialModeAPIKey,
				Policy:         devPolicy,
				Requirements:   CapabilityRequirements{NeedShell: true},
				DirectSupports: true,
				WorkerEnabled:  true,
			},
			wantTrack: TrackWorker,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := DecideTrack(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("DecideTrack error = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || dec.Track != tc.wantTrack {
				t.Fatalf("DecideTrack = (%+v, %v), want track %q", dec, err, tc.wantTrack)
			}
		})
	}
}

// TestDirectWorkerDirectRoundTripContinuityAndPersistence verifies the full symmetric lifecycle:
// Direct SSE Turn 1 -> Upgrade to Worker (typed session.hydrate) -> 409 guard ->
// Worker snapshot pull BEFORE StopWorker (dedup + mainline-only filtering + IsStreaming normalization) ->
// Downgrade to Direct -> SQLite reload -> Follow-up Direct Turn 2 actually receives BOTH pre-upgrade
// direct turns and synced worker turns (excluding detached & side-branch entries).
func TestDirectWorkerDirectRoundTripContinuityAndPersistence(t *testing.T) {
	type geminiTurnReq struct {
		Contents []struct {
			Role  string `json:"role"`
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"contents"`
	}

	var reqMu sync.Mutex
	var capturedRequests []geminiTurnReq
	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "CUSTOM_API_KEY" {
			http.Error(w, "invalid api key", http.StatusUnauthorized)
			return
		}
		var body geminiTurnReq
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reqMu.Lock()
		turnNo := len(capturedRequests) + 1
		capturedRequests = append(capturedRequests, body)
		reqMu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		if turnNo == 1 {
			_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"Hydrogen "}]}}]}`)
			_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"ready!"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":3,"totalTokenCount":11}}`)
			return
		}
		_, _ = fmt.Fprintln(w, `data: {"candidates":[{"content":{"parts":[{"text":"Verified sandbox continuity."}]},"finishReason":"STOP"}]}`)
	}))
	defer geminiSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "polyglot.db")
	policy := db.CapabilityPolicy{
		AllowedProviders: []string{"gemini"},
		AllowedModels:    []string{"gemini-4-hydrogen"},
		AllowShell:       true,
		AllowFileWrite:   true,
		AllowNetwork:     true,
	}
	env := newChatTestEnv(t, dbPath, "prof_roundtrip", "CUSTOM_API_KEY", geminiSrv.URL, policy)

	var (
		orderMu     sync.Mutex
		order       []string
		sessionIDMu sync.Mutex
		sessionID   string
	)
	recordOrder := func(step string) {
		orderMu.Lock()
		order = append(order, step)
		orderMu.Unlock()
	}

	hydrateCh := make(chan protocol.SessionHydratePayload, 1)
	readCtx, readCancel := context.WithCancel(env.ctx)
	defer readCancel()

	workerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			ws := env.dialAndRegisterNode("worker-roundtrip-1", "")
			go func() {
				for {
					_, msg, err := ws.Read(readCtx)
					if err != nil {
						return
					}
					var frame protocol.Envelope
					if json.Unmarshal(msg, &frame) != nil {
						continue
					}
					switch frame.Type {
					case protocol.TypeSessionHydrate:
						payload, err := protocol.DecodePayload[protocol.SessionHydratePayload](frame)
						if err == nil {
							select {
							case hydrateCh <- payload:
							default:
							}
						}
					case protocol.TypeSessionSubscribe:
						recordOrder("snapshot_fetched")
						sessionIDMu.Lock()
						sid := sessionID
						sessionIDMu.Unlock()
						ts1 := env.now.Add(time.Second).Format(time.RFC3339)
						ts2 := env.now.Add(2 * time.Second).Format(time.RFC3339)
						ts3 := env.now.Add(3 * time.Second).Format(time.RFC3339)
						ts4 := env.now.Add(4 * time.Second).Format(time.RFC3339)
						snapEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, protocol.SessionSnapshotPayload{
							Header: protocol.SessionSummary{
								ID: sid, NodeID: "worker-roundtrip-1", Title: "Worker Roundtrip",
								WorkspacePath: "/workspace", HasWorkspace: true, AgentID: "gemini",
								Pinned: false, Status: "idle", EntryCount: 4,
							},
							Seq: 5,
							Entries: []json.RawMessage{
								json.RawMessage(`{"type":"user_prompt","id":"wrk_u_1","seq":0,"timestamp":"` + ts1 + `","text":"Create /tmp/test.txt inside sandbox","textSlice":{"offsetBytes":0,"lengthBytes":35,"totalBytes":35,"isComplete":true}}`),
								json.RawMessage(`{"type":"assistant_message","id":"wrk_a_1","seq":1,"timestamp":"` + ts2 + `","text":"Created /tmp/test.txt successfully.","textSlice":{"offsetBytes":0,"lengthBytes":35,"totalBytes":35,"isComplete":true},"isStreaming":true}`),
								json.RawMessage(`{"type":"assistant_message","id":"wrk_detached_1","seq":2,"timestamp":"` + ts3 + `","text":"Detached turn should be excluded","textSlice":{"offsetBytes":0,"lengthBytes":32,"totalBytes":32,"isComplete":true},"isStreaming":false,"detached":true}`),
								json.RawMessage(`{"type":"assistant_message","id":"wrk_branch_1","seq":3,"timestamp":"` + ts4 + `","text":"Side-branch turn should be excluded","textSlice":{"offsetBytes":0,"lengthBytes":35,"totalBytes":35,"isComplete":true},"isStreaming":false,"branchId":"br_side_1"}`),
							},
							TotalEntryCount:    4,
							HasMoreBefore:      false,
							NextBeforeCursor:   nil,
							PendingApprovalIDs: []string{},
						})
						rawSnap, _ := json.Marshal(snapEnv)
						_ = ws.Write(readCtx, websocket.MessageText, rawSnap)
					}
				}
			}()
			return WorkerLease{WorkerID: "wrk_roundtrip_1", NodeID: "worker-roundtrip-1"}, nil
		},
		onStop: func(_, _ string) {
			recordOrder("worker_stopped")
		},
	}

	chatMgr, err := NewManager(Deps{
		SQLDB:   env.sqlStore.SQLDB(),
		Creds:   env.creds,
		Direct:  direct.NewDefaultRegistry(geminiSrv.Client()),
		Workers: workerFake,
		Hub:     env.hub,
		Now:     func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	env.startServer(chatMgr)
	saToken := env.mintClientToken("SA Web", auth.RoleClient)

	// 1. Create cloud session in mode=auto -> direct track.
	resp, raw := env.doJSON(http.MethodPost, "/v1/cloud-sessions", saToken,
		`{"profileId":"prof_roundtrip","title":"Roundtrip Chat","mode":"auto","providerId":"gemini","enableGoogleSearch":true}`)
	var createOut struct {
		OK      bool          `json:"ok"`
		Session SessionRecord `json:"session"`
	}
	_ = json.Unmarshal(raw, &createOut)
	if resp.StatusCode != http.StatusCreated || createOut.Session.Track != TrackDirect || createOut.Session.Model != direct.DefaultGeminiModel {
		t.Fatalf("create session failed: status=%d body=%s", resp.StatusCode, string(raw))
	}
	sessionIDMu.Lock()
	sessionID = createOut.Session.ID
	sessionIDMu.Unlock()

	// 2. Direct Turn 1 via SSE.
	turnReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/v1/cloud-sessions/"+createOut.Session.ID+"/turns",
		strings.NewReader(`{"prompt":"Hello Hydrogen!"}`))
	turnReq.Header.Set("Authorization", "Bearer "+saToken)
	turnReq.Header.Set("Accept", "text/event-stream")
	turnResp, err := http.DefaultClient.Do(turnReq)
	if err != nil {
		t.Fatalf("POST turn 1 SSE: %v", err)
	}
	sseBytes, _ := io.ReadAll(turnResp.Body)
	_ = turnResp.Body.Close()
	if turnResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBytes), "event: delta") || !strings.Contains(string(sseBytes), "Hydrogen ready!") || !strings.Contains(string(sseBytes), "event: done") {
		t.Fatalf("unexpected Turn 1 SSE (status=%d): %s", turnResp.StatusCode, string(sseBytes))
	}

	// 3. Upgrade direct -> worker and verify typed session.hydrate carries history + API key.
	resp, raw = env.doJSON(http.MethodPost, "/v1/cloud-sessions/"+createOut.Session.ID+"/switch", saToken,
		`{"targetTrack":"worker","workspacePath":"/workspace","requirements":{"needShell":true}}`)
	var switchOut struct {
		OK      bool          `json:"ok"`
		Session SessionRecord `json:"session"`
	}
	_ = json.Unmarshal(raw, &switchOut)
	if resp.StatusCode != http.StatusOK || switchOut.Session.Track != TrackWorker || switchOut.Session.UpgradedFrom != TrackDirect || switchOut.Session.WorkerID != "wrk_roundtrip_1" || !switchOut.Session.Hydrated {
		t.Fatalf("switch to worker failed: status=%d body=%s", resp.StatusCode, string(raw))
	}
	select {
	case hp := <-hydrateCh:
		if hp.SessionID != createOut.Session.ID || hp.AgentID != "gemini" || hp.WorkspacePath != "/workspace" || hp.EnvOverrides["GEMINI_API_KEY"] != "CUSTOM_API_KEY" {
			t.Fatalf("unexpected hydrate payload metadata: %+v", hp)
		}
		if len(hp.History) != 2 || hp.History[0].Text != "Hello Hydrogen!" || hp.History[1].Text != "Hydrogen ready!" {
			t.Fatalf("expected 2 direct history messages in hydrate payload, got %+v", hp.History)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for session.hydrate on worker")
	}

	// Direct turn on worker session must fail with 409 Conflict.
	mismatchResp, _ := env.doJSON(http.MethodPost, "/v1/cloud-sessions/"+createOut.Session.ID+"/turns", saToken,
		`{"prompt":"Should fail on worker track"}`)
	if mismatchResp.StatusCode != http.StatusConflict {
		t.Fatalf("direct turn on worker session status = %d, want 409", mismatchResp.StatusCode)
	}

	// Seed one overlapping worker entry ID to verify deduplication during downgrade sync.
	dupEntry := protocol.TranscriptEntry{
		ID:        "wrk_u_1",
		Timestamp: env.now.Add(time.Second),
		Type:      protocol.EntryTypeUserPrompt,
		Text:      "Create /tmp/test.txt inside sandbox",
	}
	if err := chatMgr.store.appendEntries(env.ctx, createOut.Session.ID, 2, []protocol.TranscriptEntry{dupEntry}, "", env.now); err != nil {
		t.Fatalf("seed duplicate entry: %v", err)
	}
	chatMgr.mu.Lock()
	chatMgr.sessions[createOut.Session.ID].Entries = append(chatMgr.sessions[createOut.Session.ID].Entries, dupEntry)
	chatMgr.sessions[createOut.Session.ID].EntryCount = len(chatMgr.sessions[createOut.Session.ID].Entries)
	chatMgr.sessions[createOut.Session.ID].entriesLoaded = true
	chatMgr.mu.Unlock()

	// 4. Downgrade worker -> direct: must fetch snapshot BEFORE StopWorker, deduplicate,
	// filter out detached & side-branch entries, and normalize assistant IsStreaming=false.
	resp, raw = env.doJSON(http.MethodPost, "/v1/cloud-sessions/"+createOut.Session.ID+"/switch", saToken,
		`{"targetTrack":"direct"}`)
	var downOut struct {
		OK      bool          `json:"ok"`
		Session SessionRecord `json:"session"`
	}
	_ = json.Unmarshal(raw, &downOut)
	if resp.StatusCode != http.StatusOK || downOut.Session.Track != TrackDirect || downOut.Session.WorkerID != "" || downOut.Session.UpgradedFrom != TrackWorker {
		t.Fatalf("downgrade to direct failed: status=%d body=%s", resp.StatusCode, string(raw))
	}
	if len(downOut.Session.Entries) != 4 || len(downOut.Session.Transcript) != 4 {
		t.Fatalf("expected 4 active mainline entries (2 direct + 2 synced worker), got entries=%d transcript=%d", len(downOut.Session.Entries), len(downOut.Session.Transcript))
	}
	if downOut.Session.Entries[2].IsStreaming != nil {
		t.Fatalf("expected synced user_prompt IsStreaming nil, got %v", *downOut.Session.Entries[2].IsStreaming)
	}
	if downOut.Session.Entries[3].IsStreaming == nil || *downOut.Session.Entries[3].IsStreaming {
		t.Fatalf("expected synced assistant_message IsStreaming=false, got %v", downOut.Session.Entries[3].IsStreaming)
	}
	orderMu.Lock()
	gotOrder := append([]string(nil), order...)
	orderMu.Unlock()
	if len(gotOrder) != 2 || gotOrder[0] != "snapshot_fetched" || gotOrder[1] != "worker_stopped" {
		t.Fatalf("unexpected teardown order: %v, want [snapshot_fetched worker_stopped]", gotOrder)
	}
	if stopped := workerFake.stoppedIDs(); len(stopped) != 1 || stopped[0] != "wrk_roundtrip_1" {
		t.Fatalf("expected wrk_roundtrip_1 stopped once, got %+v", stopped)
	}

	// 5. Reload Manager from SQLite and execute follow-up Direct Turn 2 to prove end-to-end
	// direct <-> worker <-> direct LLM context continuity.
	reloadedMgr, err := NewManager(Deps{
		SQLDB:   env.sqlStore.SQLDB(),
		Creds:   env.creds,
		Direct:  direct.NewDefaultRegistry(geminiSrv.Client()),
		Workers: workerFake,
		Hub:     env.hub,
		Now:     func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("NewManager(reload): %v", err)
	}
	reloaded, ok := reloadedMgr.GetSession(createOut.Session.ID)
	if !ok || len(reloaded.Entries) != 4 || len(reloaded.Transcript) != 4 {
		t.Fatalf("expected 4 persisted entries after SQLite reload, got ok=%v entries=%d", ok, len(reloaded.Entries))
	}

	turn2Res, _, err := reloadedMgr.ExecuteDirectTurn(env.ctx, DirectTurnInput{
		SessionID:       createOut.Session.ID,
		UserID:          db.DefaultAdminUserID,
		Prompt:          "Summarize what happened in the sandbox.",
		EffectivePolicy: policy,
	}, nil)
	if err != nil {
		t.Fatalf("ExecuteDirectTurn(post-downgrade): %v", err)
	}
	if turn2Res.Text != "Verified sandbox continuity." {
		t.Fatalf("unexpected Turn 2 reply: %q", turn2Res.Text)
	}

	reqMu.Lock()
	defer reqMu.Unlock()
	if len(capturedRequests) != 2 {
		t.Fatalf("expected 2 direct LLM requests, got %d", len(capturedRequests))
	}
	turn2Contents := capturedRequests[1].Contents
	wantMsgs := []struct {
		role string
		text string
	}{
		{"user", "Hello Hydrogen!"},
		{"model", "Hydrogen ready!"},
		{"user", "Create /tmp/test.txt inside sandbox"},
		{"model", "Created /tmp/test.txt successfully."},
		{"user", "Summarize what happened in the sandbox."},
	}
	if len(turn2Contents) != len(wantMsgs) {
		t.Fatalf("Turn 2 LLM contents count = %d, want %d (got %+v)", len(turn2Contents), len(wantMsgs), turn2Contents)
	}
	for i, want := range wantMsgs {
		gotRole := turn2Contents[i].Role
		gotText := ""
		if len(turn2Contents[i].Parts) > 0 {
			gotText = turn2Contents[i].Parts[0].Text
		}
		if gotRole != want.role || gotText != want.text {
			t.Fatalf("Turn 2 contents[%d] = (%q, %q), want (%q, %q)", i, gotRole, gotText, want.role, want.text)
		}
	}
}

func TestWorkerCreateC2CHandoffAndOfflineFallback(t *testing.T) {
	policy := db.CapabilityPolicy{AllowShell: true, AllowFileWrite: true}
	env := newChatTestEnv(t, ":memory:", "prof_handoff", "CUSTOM_API_KEY", "", policy)
	env.startServer(nil)

	workerWS := env.dialAndRegisterNode("worker-handoff-1", "")
	desktopToken := env.mintClientToken("My Desktop", auth.RoleDual)
	desktopWS := env.dialAndRegisterNode("desktop-handoff-1", desktopToken)

	readCtx, readCancel := context.WithCancel(env.ctx)
	defer readCancel()

	workerHydrateCh := make(chan protocol.SessionHydratePayload, 2)
	var activeSessMu sync.Mutex
	var activeSessID string
	go func() {
		for {
			_, msg, err := workerWS.Read(readCtx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(msg, &frame) != nil {
				continue
			}
			switch frame.Type {
			case protocol.TypeSessionHydrate:
				if p, err := protocol.DecodePayload[protocol.SessionHydratePayload](frame); err == nil {
					workerHydrateCh <- p
				}
			case protocol.TypeSessionSubscribe:
				activeSessMu.Lock()
				sid := activeSessID
				activeSessMu.Unlock()
				ts := env.now.Format(time.RFC3339)
				snapEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, protocol.SessionSnapshotPayload{
					Header: protocol.SessionSummary{
						ID: sid, NodeID: "worker-handoff-1", Title: "Worker Handoff",
						WorkspacePath: "/workspace", HasWorkspace: true, AgentID: "gemini",
						Pinned: false, Status: "idle", EntryCount: 2,
					},
					Seq: 2,
					Entries: []json.RawMessage{
						json.RawMessage(`{"type":"user_prompt","id":"c2c_u_1","seq":0,"timestamp":"` + ts + `","text":"sandbox prompt","textSlice":{"offsetBytes":0,"lengthBytes":14,"totalBytes":14,"isComplete":true}}`),
						json.RawMessage(`{"type":"assistant_message","id":"c2c_a_1","seq":1,"timestamp":"` + ts + `","text":"sandbox answer","textSlice":{"offsetBytes":0,"lengthBytes":14,"totalBytes":14,"isComplete":true},"isStreaming":false}`),
					},
					TotalEntryCount:    2,
					HasMoreBefore:      false,
					NextBeforeCursor:   nil,
					PendingApprovalIDs: []string{},
				})
				raw, _ := json.Marshal(snapEnv)
				_ = workerWS.Write(readCtx, websocket.MessageText, raw)
			}
		}
	}()

	desktopHydrateCh := make(chan protocol.SessionHydratePayload, 2)
	go func() {
		for {
			_, msg, err := desktopWS.Read(readCtx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(msg, &frame) == nil && frame.Type == protocol.TypeSessionHydrate {
				if p, err := protocol.DecodePayload[protocol.SessionHydratePayload](frame); err == nil {
					desktopHydrateCh <- p
				}
			}
		}
	}()

	workerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{WorkerID: "wrk_handoff_1", NodeID: "worker-handoff-1"}, nil
		},
	}
	chatMgr, err := NewManager(Deps{
		SQLDB:   env.sqlStore.SQLDB(),
		Creds:   env.creds,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: workerFake,
		Hub:     env.hub,
		Now:     func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Direct CreateSession(ModeWorker, providerId="google") normalizes agentId="gemini" and /workspace.
	sess, err := chatMgr.CreateSession(env.ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       env.profile.ID,
		Title:           "Sandbox Direct Create",
		ModePreference:  ModeWorker,
		ProviderID:      "google",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession(worker): %v", err)
	}
	if sess.Track != TrackWorker || !sess.Hydrated || sess.NodeID != "worker-handoff-1" {
		t.Fatalf("unexpected worker session: %+v", sess)
	}
	activeSessMu.Lock()
	activeSessID = sess.ID
	activeSessMu.Unlock()

	select {
	case hp := <-workerHydrateCh:
		if hp.SessionID != sess.ID || hp.AgentID != "gemini" || hp.WorkspacePath != "/workspace" || hp.EnvOverrides["GEMINI_API_KEY"] != "CUSTOM_API_KEY" {
			t.Fatalf("unexpected worker create hydrate payload: %+v", hp)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for worker create session.hydrate")
	}

	// 2. Worker -> C2C handoff pulls worker snapshot and hydrates desktop node before StopWorker.
	switched, err := chatMgr.SwitchTrack(env.ctx, SwitchTrackInput{
		SessionID:       sess.ID,
		TargetTrack:     TrackC2C,
		TargetNodeID:    "desktop-handoff-1",
		WorkspacePath:   "/repo",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("SwitchTrack(worker->c2c): %v", err)
	}
	if switched.Track != TrackC2C || !switched.Hydrated || switched.NodeID != "desktop-handoff-1" || len(switched.Entries) != 2 {
		t.Fatalf("unexpected worker->c2c session: %+v", switched)
	}
	select {
	case hp := <-desktopHydrateCh:
		if hp.WorkspacePath != "/repo" || hp.EnvOverrides["GEMINI_API_KEY"] != "CUSTOM_API_KEY" || len(hp.Entries) != 2 || hp.Entries[1].Text != "sandbox answer" {
			t.Fatalf("unexpected worker->c2c hydrate payload: %+v", hp)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for worker->c2c session.hydrate")
	}

	// 3. Direct -> C2C handoff delivers existing direct transcript + entries + workspacePath.
	directSess, err := chatMgr.CreateSession(env.ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       env.profile.ID,
		Title:           "Direct to C2C",
		ModePreference:  ModeDirect,
		ProviderID:      "gemini",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession(direct): %v", err)
	}
	chatMgr.mu.Lock()
	chatMgr.sessions[directSess.ID].Transcript = []direct.Message{
		{Role: "user", Text: "Draft a Rust CLI"},
		{Role: "assistant", Text: "Sure, here is the plan."},
	}
	chatMgr.mu.Unlock()

	c2cSess, err := chatMgr.SwitchTrack(env.ctx, SwitchTrackInput{
		SessionID:       directSess.ID,
		TargetTrack:     TrackC2C,
		TargetNodeID:    "desktop-handoff-1",
		WorkspacePath:   "/Users/dev/polyglot",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("SwitchTrack(direct->c2c): %v", err)
	}
	if c2cSess.Track != TrackC2C || !c2cSess.Hydrated {
		t.Fatalf("unexpected direct->c2c session: %+v", c2cSess)
	}
	select {
	case hp := <-desktopHydrateCh:
		if hp.WorkspacePath != "/Users/dev/polyglot" || len(hp.History) != 2 || hp.History[0].Text != "Draft a Rust CLI" || len(hp.Entries) == 0 {
			t.Fatalf("unexpected direct->c2c hydrate payload: %+v", hp)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for direct->c2c session.hydrate")
	}

	// 4. Offline worker fallback: downgrade still calls StopWorker and transitions cleanly to direct.
	offlineFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{WorkerID: "wrk_offline_1", NodeID: "worker-already-gone"}, nil
		},
	}
	offlineMgr, err := NewManager(Deps{
		SQLDB:   env.sqlStore.SQLDB(),
		Creds:   env.creds,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: offlineFake,
		Hub:     env.hub,
		Now:     func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("NewManager(offline): %v", err)
	}
	offSess, err := offlineMgr.CreateSession(env.ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       env.profile.ID,
		Title:           "Offline Fallback",
		ModePreference:  ModeWorker,
		ProviderID:      "gemini",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession(offline): %v", err)
	}
	offDown, err := offlineMgr.SwitchTrack(env.ctx, SwitchTrackInput{
		SessionID:       offSess.ID,
		TargetTrack:     TrackDirect,
		EffectivePolicy: policy,
	})
	if err != nil || offDown.Track != TrackDirect {
		t.Fatalf("SwitchTrack(offline->direct) = (%+v, %v), want TrackDirect", offDown, err)
	}
	if stopped := offlineFake.stoppedIDs(); len(stopped) != 1 || stopped[0] != "wrk_offline_1" {
		t.Fatalf("expected StopWorker called once for offline worker, got %+v", stopped)
	}
}

func TestProviderAliasPolicyAndCodexWorkerHydrateEnvInjection(t *testing.T) {
	policy := db.CapabilityPolicy{
		AllowedProviders: []string{"gemini", "openai"},
		AllowShell:       true,
		AllowNetwork:     true,
	}
	env := newChatTestEnv(t, filepath.Join(t.TempDir(), "chat_alias.db"), "prof_alias", "AIza-gemini-secret", "", policy)
	env.creds.entries = append(env.creds.entries, fakeCredEntry{
		binding: CredentialBinding{
			ID:         "cred_openai",
			ProfileID:  env.profile.ID,
			ProviderID: "openai",
			Mode:       db.CredentialModeAPIKey,
			BaseURL:    "https://proxy.openai.example/v1",
			Ref:        "profiles/prof_alias/credentials/openai",
		},
		apiKey: "sk-codex-secret-123",
	})
	env.startServer(nil)

	const workerNodeID = "worker-codex-hydrate-1"
	workerWS := env.dialAndRegisterNode(workerNodeID, "")
	hydrateCh := make(chan protocol.SessionHydratePayload, 1)
	go func() {
		for {
			_, raw, err := workerWS.Read(env.ctx)
			if err != nil {
				return
			}
			var msg protocol.Envelope
			if json.Unmarshal(raw, &msg) != nil {
				continue
			}
			if msg.Type == protocol.TypeSessionHydrate {
				hp, err := protocol.DecodePayload[protocol.SessionHydratePayload](msg)
				if err == nil {
					hydrateCh <- hp
				}
				ack := protocol.NewAckEnvelope(msg.CorrelationID, workerNodeID, "hydrated")
				out, _ := json.Marshal(ack)
				_ = workerWS.Write(env.ctx, websocket.MessageText, out)
			}
		}
	}()

	fakeWorkers := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, _ WorkerEnsureInput) (WorkerLease, error) {
			return WorkerLease{WorkerID: "wrk_codex_1", NodeID: workerNodeID}, nil
		},
	}
	mgr, err := NewManager(Deps{
		SQLDB:   env.sqlStore.SQLDB(),
		Creds:   env.creds,
		Direct:  direct.NewDefaultRegistry(nil),
		Workers: fakeWorkers,
		Hub:     env.hub,
		Now:     func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	googleSess, err := mgr.CreateSession(env.ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       env.profile.ID,
		ModePreference:  ModeDirect,
		ProviderID:      "google",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession(provider=google under gemini allowlist): %v", err)
	}
	if googleSess.ProviderID != db.ProviderGemini {
		t.Fatalf("expected canonical ProviderID gemini, got %q", googleSess.ProviderID)
	}

	codexSess, err := mgr.CreateSession(env.ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       env.profile.ID,
		ModePreference:  ModeWorker,
		ProviderID:      "codex",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession(provider=codex under openai allowlist): %v", err)
	}
	if codexSess.ProviderID != db.ProviderOpenAI {
		t.Fatalf("expected canonical ProviderID openai, got %q", codexSess.ProviderID)
	}

	select {
	case hp := <-hydrateCh:
		if hp.EnvOverrides["OPENAI_API_KEY"] != "sk-codex-secret-123" ||
			hp.EnvOverrides["CODEX_API_KEY"] != "sk-codex-secret-123" ||
			hp.EnvOverrides["OPENAI_BASE_URL"] != "https://proxy.openai.example/v1" {
			t.Fatalf("missing expected openai/codex env overrides: %+v", hp.EnvOverrides)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for codex worker session.hydrate")
	}
}
