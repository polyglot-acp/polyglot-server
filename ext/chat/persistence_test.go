package chat

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestSQLitePersistenceRestartHydrationRenameDeleteAndSoTSchema(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "polyglot-chat.db")
	now := time.Date(2026, 12, 13, 16, 10, 0, 0, time.UTC)

	sqlStore, err := db.OpenSQLite(ctx, dbPath, db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite #1: %v", err)
	}

	// Seed SA profile + a second Member user (Alice) for RBAC isolation checks.
	prof := db.ProfileRecord{
		ID:        "prof_persist",
		UserID:    db.DefaultAdminUserID,
		Name:      "Persist Home",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowedProviders: []string{"gemini"},
			AllowedModels:    []string{"gemini-4-hydrogen"},
			AllowNetwork:     true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sqlStore.UpsertProfile(ctx, prof); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if err := sqlStore.UpsertUser(ctx, db.UserRecord{
		ID:          "usr_alice",
		Username:    "alice",
		DisplayName: "Alice",
		RoleID:      db.PresetRoleMember,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("UpsertUser(alice): %v", err)
	}

	turnNum := 0
	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		turnNum++
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Reply #%d\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":%d,\"candidatesTokenCount\":%d,\"totalTokenCount\":%d}}\n",
			turnNum, 10*turnNum, 5*turnNum, 15*turnNum)
	}))
	defer geminiSrv.Close()

	credsFake := &fakeCredentialResolver{
		entries: []fakeCredEntry{{
			binding: CredentialBinding{
				ID:         "cred_g",
				ProfileID:  prof.ID,
				ProviderID: "gemini",
				Mode:       db.CredentialModeAPIKey,
				BaseURL:    geminiSrv.URL,
				Ref:        "profiles/prof_persist/credentials/gemini",
			},
			apiKey: "AIza-persist-test",
		}},
	}

	tick := 0
	clock := func() time.Time {
		tick++
		return now.Add(time.Duration(tick) * time.Second)
	}

	mgr1, err := NewManager(Deps{
		SQLDB:  sqlStore.SQLDB(),
		Creds:  credsFake,
		Direct: direct.NewDefaultRegistry(geminiSrv.Client()),
		Now:    clock,
	})
	if err != nil {
		t.Fatalf("NewManager #1: %v", err)
	}
	if !mgr1.Persistent() {
		t.Fatalf("expected Persistent() == true when SQLDB is provided")
	}

	sess, err := mgr1.CreateSession(ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       prof.ID,
		Title:           "Initial Title",
		ModePreference:  ModeDirect,
		ProviderID:      "gemini",
		EffectivePolicy: prof.CapabilityPolicy,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Execute 2 turns so cloud_entries gets 4 O(1) appended rows (seq 0..3).
	for i, prompt := range []string{"First prompt", "Second prompt"} {
		_, updated, err := mgr1.ExecuteDirectTurn(ctx, DirectTurnInput{
			SessionID:       sess.ID,
			UserID:          db.DefaultAdminUserID,
			Prompt:          prompt,
			EffectivePolicy: prof.CapabilityPolicy,
		}, nil)
		if err != nil {
			t.Fatalf("ExecuteDirectTurn #%d: %v", i+1, err)
		}
		if len(updated.Entries) != (i+1)*2 || len(updated.Transcript) != (i+1)*2 {
			t.Fatalf("turn #%d lengths: entries=%d transcript=%d, want %d", i+1, len(updated.Entries), len(updated.Transcript), (i+1)*2)
		}
	}

	// Validate EVERY persisted payload_json row in SQLite directly against the neutral SoT schema!
	validatePersistedCloudEntriesAgainstSoTSchema(t, sqlStore, sess.ID, 4)

	// Simulate full process restart: close SQLite #1, reopen SQLite #2 + brand-new Manager #2!
	if err := sqlStore.Close(); err != nil {
		t.Fatalf("Close SQLite #1: %v", err)
	}

	sqlStore2, err := db.OpenSQLite(ctx, dbPath, db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite #2: %v", err)
	}
	defer func() { _ = sqlStore2.Close() }()

	authStore2, err := auth.OpenWithBackend(sqlStore2)
	if err != nil {
		t.Fatalf("OpenWithBackend #2: %v", err)
	}

	workerFake := &fakeWorkerRunner{enabled: true}
	mgr2, err := NewManager(Deps{
		SQLDB:   sqlStore2.SQLDB(),
		Creds:   credsFake,
		Direct:  direct.NewDefaultRegistry(geminiSrv.Client()),
		Workers: workerFake,
		Now:     clock,
	})
	if err != nil {
		t.Fatalf("NewManager #2 (post-restart): %v", err)
	}

	restored, ok := mgr2.GetSession(sess.ID)
	if !ok {
		t.Fatalf("session %q was NOT restored after restart", sess.ID)
	}
	if restored.Title != "Initial Title" || len(restored.Entries) != 4 || len(restored.Transcript) != 4 {
		t.Fatalf("unexpected restored session: title=%q entries=%d transcript=%d", restored.Title, len(restored.Entries), len(restored.Transcript))
	}
	if restored.Entries[0].Type != protocol.EntryTypeUserPrompt || restored.Entries[0].Text != "First prompt" {
		t.Fatalf("restored entry[0] = %+v", restored.Entries[0])
	}
	if restored.Entries[3].Type != protocol.EntryTypeAssistantMessage || restored.Entries[3].Text != "Reply #2" ||
		restored.Entries[3].IsStreaming == nil || *restored.Entries[3].IsStreaming != false ||
		restored.Entries[3].TurnUsage == nil || restored.Entries[3].TurnUsage.TotalTokens == nil || *restored.Entries[3].TurnUsage.TotalTokens != 30 {
		t.Fatalf("restored entry[3] missing canonical metadata: %+v", restored.Entries[3])
	}

	// HTTP REST tests: PATCH rename, RBAC isolation, DELETE cascade + worker stop.
	mux := http.NewServeMux()
	NewHandler(mgr2, authStore2).RegisterRoutes(mux, auth.RequireBearer(authStore2))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	saCode, _ := authStore2.GeneratePairingCodeForUser(time.Minute, "sa", db.DefaultAdminUserID)
	_, saToken, _ := authStore2.RedeemPairingCode(saCode.Code, "SA Web", auth.RoleClient)

	aliceCode, _ := authStore2.GeneratePairingCodeForUser(time.Minute, "alice", "usr_alice")
	_, aliceToken, _ := authStore2.RedeemPairingCode(aliceCode.Code, "Alice Web", auth.RoleClient)

	// 1. Alice (Member) CANNOT rename or delete SA's session -> 403 Forbidden.
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		var body *strings.Reader
		if method == http.MethodPatch {
			body = strings.NewReader(`{"title":"Hacked"}`)
		} else {
			body = strings.NewReader("")
		}
		req, _ := http.NewRequest(method, srv.URL+"/v1/cloud-sessions/"+sess.ID, body)
		req.Header.Set("Authorization", "Bearer "+aliceToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Alice %s error: %v", method, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Alice %s status = %d, want 403", method, resp.StatusCode)
		}
	}

	// 2. SA renames session via PATCH /v1/cloud-sessions/{id}.
	patchReq, _ := http.NewRequest(http.MethodPatch, srv.URL+"/v1/cloud-sessions/"+sess.ID,
		strings.NewReader(`{"title":"Renamed Durable Chat"}`))
	patchReq.Header.Set("Authorization", "Bearer "+saToken)
	patchResp, err := http.DefaultClient.Do(patchReq)
	if err != nil {
		t.Fatalf("PATCH session: %v", err)
	}
	var patchOut struct {
		OK      bool          `json:"ok"`
		Session SessionRecord `json:"session"`
	}
	_ = json.NewDecoder(patchResp.Body).Decode(&patchOut)
	_ = patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusOK || !patchOut.OK || patchOut.Session.Title != "Renamed Durable Chat" {
		t.Fatalf("PATCH failed: status=%d out=%+v", patchResp.StatusCode, patchOut)
	}

	// Verify rename hit SQLite directly.
	var dbTitle string
	if err := sqlStore2.SQLDB().QueryRowContext(ctx, `SELECT title FROM cloud_sessions WHERE id = ?`, sess.ID).Scan(&dbTitle); err != nil {
		t.Fatalf("query renamed title: %v", err)
	}
	if dbTitle != "Renamed Durable Chat" {
		t.Fatalf("SQLite title = %q, want Renamed Durable Chat", dbTitle)
	}

	// Attach a synthetic worker ID to verify DELETE also stops active workers to halt billing.
	mgr2.mu.Lock()
	mgr2.sessions[sess.ID].WorkerID = "wrk_cleanup_99"
	mgr2.mu.Unlock()

	// 3. SA deletes session via DELETE /v1/cloud-sessions/{id}.
	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/cloud-sessions/"+sess.ID, nil)
	delReq.Header.Set("Authorization", "Bearer "+saToken)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE session: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE status = %d, want 200", delResp.StatusCode)
	}

	// Confirm session removed from memory, SQLite cloud_sessions, cascaded cloud_entries, and worker stopped.
	if _, exists := mgr2.GetSession(sess.ID); exists {
		t.Fatalf("deleted session still present in memory")
	}
	var sessCount, entryCount int
	_ = sqlStore2.SQLDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_sessions WHERE id = ?`, sess.ID).Scan(&sessCount)
	_ = sqlStore2.SQLDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_entries WHERE session_id = ?`, sess.ID).Scan(&entryCount)
	if sessCount != 0 || entryCount != 0 {
		t.Fatalf("SQLite cascade failed: sessions=%d entries=%d, want 0/0", sessCount, entryCount)
	}
	workerFake.mu.Lock()
	if len(workerFake.stopped) != 1 || workerFake.stopped[0] != "wrk_cleanup_99" {
		t.Fatalf("expected attached worker stopped on delete, got %+v", workerFake.stopped)
	}
	workerFake.mu.Unlock()
}

func TestInMemoryFallbackWhenSQLDBIsNil(t *testing.T) {
	mgr, err := NewManager(Deps{
		Direct: direct.NewDefaultRegistry(nil),
	})
	if err != nil {
		t.Fatalf("NewManager(nil SQLDB): %v", err)
	}
	if mgr.Persistent() {
		t.Fatalf("expected Persistent() == false when SQLDB is nil")
	}
	sess, err := mgr.CreateSession(context.Background(), CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		Title:           "Ephemeral Chat",
		ModePreference:  ModeDirect,
		ProviderID:      "gemini",
		EffectivePolicy: db.CapabilityPolicy{AllowNetwork: true},
	})
	if err != nil {
		t.Fatalf("CreateSession(in-memory): %v", err)
	}
	renamed, err := mgr.RenameSession(context.Background(), sess.ID, "Renamed In Memory")
	if err != nil || renamed.Title != "Renamed In Memory" {
		t.Fatalf("RenameSession(in-memory): (%+v, %v)", renamed, err)
	}
	if err := mgr.DeleteSession(context.Background(), sess.ID); err != nil {
		t.Fatalf("DeleteSession(in-memory): %v", err)
	}
}

func TestCloudChatLazyStartupSummaryListAndSQLiteEntryPagination(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "polyglot-chat-page.db")
	now := time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)

	sqlStore1, err := db.OpenSQLite(ctx, dbPath, db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite #1: %v", err)
	}
	prof := db.ProfileRecord{
		ID:        "prof_page",
		UserID:    db.DefaultAdminUserID,
		Name:      "Page Profile",
		IsDefault: true,
		CapabilityPolicy: db.CapabilityPolicy{
			AllowedProviders: []string{"gemini"},
			AllowedModels:    []string{"gemini-4-hydrogen"},
			AllowNetwork:     true,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sqlStore1.UpsertProfile(ctx, prof); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	turnNum := 0
	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		turnNum++
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Paged Reply #%d\"}]},\"finishReason\":\"STOP\"}]}\n", turnNum)
	}))
	defer geminiSrv.Close()

	credsFake := &fakeCredentialResolver{
		entries: []fakeCredEntry{{
			binding: CredentialBinding{
				ID:         "cred_page",
				ProfileID:  prof.ID,
				ProviderID: "gemini",
				Mode:       db.CredentialModeAPIKey,
				BaseURL:    geminiSrv.URL,
				Ref:        "profiles/prof_page/credentials/gemini",
			},
			apiKey: "AIza-page-test",
		}},
	}

	tick := 0
	clock := func() time.Time {
		tick++
		return now.Add(time.Duration(tick) * time.Second)
	}

	mgr1, err := NewManager(Deps{
		SQLDB:  sqlStore1.SQLDB(),
		Creds:  credsFake,
		Direct: direct.NewDefaultRegistry(geminiSrv.Client()),
		Now:    clock,
	})
	if err != nil {
		t.Fatalf("NewManager #1: %v", err)
	}

	// Create 3 sessions; populate the first with 3 turns (6 canonical entries: seq 0..5).
	var sessIDs []string
	for i := 0; i < 3; i++ {
		s, err := mgr1.CreateSession(ctx, CreateSessionInput{
			UserID:          db.DefaultAdminUserID,
			ProfileID:       prof.ID,
			Title:           fmt.Sprintf("Session %d", i+1),
			ModePreference:  ModeDirect,
			ProviderID:      "gemini",
			EffectivePolicy: prof.CapabilityPolicy,
		})
		if err != nil {
			t.Fatalf("CreateSession #%d: %v", i, err)
		}
		sessIDs = append(sessIDs, s.ID)
	}
	for i := 1; i <= 3; i++ {
		if _, _, err := mgr1.ExecuteDirectTurn(ctx, DirectTurnInput{
			SessionID:       sessIDs[0],
			UserID:          db.DefaultAdminUserID,
			Prompt:          fmt.Sprintf("Prompt #%d", i),
			EffectivePolicy: prof.CapabilityPolicy,
		}, nil); err != nil {
			t.Fatalf("ExecuteDirectTurn #%d: %v", i, err)
		}
	}
	if err := sqlStore1.Close(); err != nil {
		t.Fatalf("Close SQLite #1: %v", err)
	}

	// Restart: verify headers load lazily (entries NOT hydrated into memory on boot).
	sqlStore2, err := db.OpenSQLite(ctx, dbPath, db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite #2: %v", err)
	}
	defer func() { _ = sqlStore2.Close() }()

	authStore2, err := auth.OpenWithBackend(sqlStore2)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}
	mgr2, err := NewManager(Deps{
		SQLDB:  sqlStore2.SQLDB(),
		Creds:  credsFake,
		Direct: direct.NewDefaultRegistry(geminiSrv.Client()),
		Now:    clock,
	})
	if err != nil {
		t.Fatalf("NewManager #2: %v", err)
	}

	// Confirm cold lazy state in RAM before HTTP reads.
	mgr2.mu.RLock()
	coldRec := mgr2.sessions[sessIDs[0]]
	if coldRec.entriesLoaded || len(coldRec.Entries) != 0 || coldRec.EntryCount != 6 {
		mgr2.mu.RUnlock()
		t.Fatalf("expected lazy startup header (entriesLoaded=false, len=0, count=6), got loaded=%v len=%d count=%d",
			coldRec.entriesLoaded, len(coldRec.Entries), coldRec.EntryCount)
	}
	mgr2.mu.RUnlock()

	mux := http.NewServeMux()
	NewHandler(mgr2, authStore2).RegisterRoutes(mux, auth.RequireBearer(authStore2))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	saCode, _ := authStore2.GeneratePairingCodeForUser(time.Minute, "sa", db.DefaultAdminUserID)
	_, saToken, _ := authStore2.RedeemPairingCode(saCode.Code, "SA Web", auth.RoleClient)

	// 1. GET /v1/cloud-sessions?limit=2&offset=0 returns lightweight summaries with empty entries!
	listReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/cloud-sessions?limit=2&offset=0", nil)
	listReq.Header.Set("Authorization", "Bearer "+saToken)
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatalf("GET /v1/cloud-sessions: %v", err)
	}
	defer listResp.Body.Close()
	var listOut struct {
		OK         bool            `json:"ok"`
		Sessions   []SessionRecord `json:"sessions"`
		TotalCount int             `json:"totalCount"`
		HasMore    bool            `json:"hasMore"`
		NextOffset int             `json:"nextOffset"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listOut); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if !listOut.OK || len(listOut.Sessions) != 2 || listOut.TotalCount != 3 || !listOut.HasMore || listOut.NextOffset != 2 {
		t.Fatalf("unexpected list page: %+v", listOut)
	}
	if listOut.Sessions[0].ID != sessIDs[0] || listOut.Sessions[0].EntryCount != 6 || len(listOut.Sessions[0].Entries) != 0 || len(listOut.Sessions[0].Transcript) != 0 {
		t.Fatalf("expected lightweight summary for session[0], got id=%s count=%d entries=%d transcript=%d",
			listOut.Sessions[0].ID, listOut.Sessions[0].EntryCount, len(listOut.Sessions[0].Entries), len(listOut.Sessions[0].Transcript))
	}

	// 2. GET /v1/cloud-sessions/{id}?limit=2 returns tail entries (seq 4, 5) + oldestSeq=4, hasMoreBefore=true.
	page1Req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/cloud-sessions/"+sessIDs[0]+"?limit=2", nil)
	page1Req.Header.Set("Authorization", "Bearer "+saToken)
	page1Resp, err := http.DefaultClient.Do(page1Req)
	if err != nil {
		t.Fatalf("GET session page1: %v", err)
	}
	defer page1Resp.Body.Close()
	var page1Out struct {
		OK         bool          `json:"ok"`
		Session    SessionRecord `json:"session"`
		Pagination struct {
			TotalEntryCount int  `json:"totalEntryCount"`
			HasMoreBefore   bool `json:"hasMoreBefore"`
			OldestSeq       *int `json:"oldestSeq"`
		} `json:"pagination"`
	}
	if err := json.NewDecoder(page1Resp.Body).Decode(&page1Out); err != nil {
		t.Fatalf("decode page1: %v", err)
	}
	if !page1Out.OK || len(page1Out.Session.Entries) != 2 || page1Out.Pagination.TotalEntryCount != 6 ||
		!page1Out.Pagination.HasMoreBefore || page1Out.Pagination.OldestSeq == nil || *page1Out.Pagination.OldestSeq != 4 ||
		page1Out.Session.Entries[0].Text != "Prompt #3" || page1Out.Session.Entries[1].Text != "Paged Reply #3" {
		t.Fatalf("unexpected page1: %+v", page1Out)
	}

	// 3. Fetch older page using beforeSeq=4&limit=2 -> returns seq 2, 3 (Prompt #2, Paged Reply #2).
	page2Req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/cloud-sessions/%s?limit=2&beforeSeq=%d", srv.URL, sessIDs[0], *page1Out.Pagination.OldestSeq), nil)
	page2Req.Header.Set("Authorization", "Bearer "+saToken)
	page2Resp, err := http.DefaultClient.Do(page2Req)
	if err != nil {
		t.Fatalf("GET session page2: %v", err)
	}
	defer page2Resp.Body.Close()
	var page2Out struct {
		OK         bool          `json:"ok"`
		Session    SessionRecord `json:"session"`
		Pagination struct {
			HasMoreBefore bool `json:"hasMoreBefore"`
			OldestSeq     *int `json:"oldestSeq"`
		} `json:"pagination"`
	}
	if err := json.NewDecoder(page2Resp.Body).Decode(&page2Out); err != nil {
		t.Fatalf("decode page2: %v", err)
	}
	if !page2Out.OK || len(page2Out.Session.Entries) != 2 || !page2Out.Pagination.HasMoreBefore ||
		page2Out.Pagination.OldestSeq == nil || *page2Out.Pagination.OldestSeq != 2 ||
		page2Out.Session.Entries[0].Text != "Prompt #2" {
		t.Fatalf("unexpected page2: %+v", page2Out)
	}

	// 4. Executing a turn on the STILL-cold session appends at seq 6, 7 cleanly without overwriting seq 0..5.
	if _, _, err := mgr2.ExecuteDirectTurn(ctx, DirectTurnInput{
		SessionID:       sessIDs[0],
		UserID:          db.DefaultAdminUserID,
		Prompt:          "Prompt #4 after restart",
		EffectivePolicy: prof.CapabilityPolicy,
	}, nil); err != nil {
		t.Fatalf("ExecuteDirectTurn #4: %v", err)
	}
	validatePersistedCloudEntriesAgainstSoTSchema(t, sqlStore2, sessIDs[0], 8)
}

// validatePersistedCloudEntriesAgainstSoTSchema reads the neutral hub-protocol-v1.schema.json
// pinned in internal/protocol/testdata and verifies every cloud_entries.payload_json row conforms
// to required properties and additionalProperties:false.
func validatePersistedCloudEntriesAgainstSoTSchema(t *testing.T, sqlStore *db.SQLiteStore, sessionID string, wantCount int) {
	t.Helper()

	schemaRaw, err := os.ReadFile(filepath.Join("..", "..", "internal", "protocol", "testdata", "hub-protocol-v1.schema.json"))
	if err != nil {
		t.Fatalf("read pinned SoT schema: %v", err)
	}
	var doc struct {
		Defs map[string]struct {
			Required             []string               `json:"required"`
			AdditionalProperties any                    `json:"additionalProperties"`
			Properties           map[string]struct {
				Const any `json:"const"`
			} `json:"properties"`
			OneOf []struct {
				Ref string `json:"$ref"`
			} `json:"oneOf"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schemaRaw, &doc); err != nil {
		t.Fatalf("parse pinned SoT schema: %v", err)
	}

	rows, err := sqlStore.SQLDB().Query(`SELECT seq, kind, payload_json FROM cloud_entries WHERE session_id = ? ORDER BY seq ASC`, sessionID)
	if err != nil {
		t.Fatalf("query cloud_entries: %v", err)
	}
	defer rows.Close()

	count := 0
	for rows.Next() {
		var seq int
		var kind, payload string
		if err := rows.Scan(&seq, &kind, &payload); err != nil {
			t.Fatalf("scan cloud_entries: %v", err)
		}
		if seq != count {
			t.Fatalf("expected contiguous seq=%d, got %d", count, seq)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(payload), &obj); err != nil {
			t.Fatalf("unmarshal payload_json seq=%d: %v", seq, err)
		}
		if obj["type"] != kind {
			t.Fatalf("seq=%d kind column (%q) != payload.type (%v)", seq, kind, obj["type"])
		}

		matchedDef := false
		for _, branch := range doc.Defs["TranscriptEntry"].OneOf {
			defName := strings.TrimPrefix(branch.Ref, "#/$defs/")
			def := doc.Defs[defName]
			if def.Properties["type"].Const != kind {
				continue
			}
			matchedDef = true
			for _, req := range def.Required {
				if _, ok := obj[req]; !ok {
					t.Fatalf("seq=%d (%s) missing SoT required field %q: %s", seq, defName, req, payload)
				}
			}
			if allowExtra, ok := def.AdditionalProperties.(bool); ok && !allowExtra {
				for k := range obj {
					if _, allowed := def.Properties[k]; !allowed {
						t.Fatalf("seq=%d (%s) has forbidden extra field %q: %s", seq, defName, k, payload)
					}
				}
			}
			tsStr, _ := obj["timestamp"].(string)
			if _, err := time.Parse(time.RFC3339Nano, tsStr); err != nil {
				t.Fatalf("seq=%d invalid RFC3339 timestamp %q: %v", seq, tsStr, err)
			}
		}
		if !matchedDef {
			t.Fatalf("seq=%d unknown entry type %q in SoT schema", seq, kind)
		}
		count++
	}
	if count != wantCount {
		t.Fatalf("persisted cloud_entries count = %d, want %d", count, wantCount)
	}
}

func TestLegacyCloudChatSchemaUpgradesIdempotentlyWithADR0007Columns(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy-cloud-chat.db")
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	sqlStore, err := db.OpenSQLite(ctx, dbPath, db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sqlStore.Close() }()

	// Seed pre-ADR-0007 cloud_sessions & cloud_entries tables lacking branch columns.
	legacyDDL := `
CREATE TABLE cloud_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  profile_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  track TEXT NOT NULL,
  mode_preference TEXT NOT NULL,
  routing_reason TEXT NOT NULL DEFAULT '',
  provider_id TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT '',
  system_prompt TEXT NOT NULL DEFAULT '',
  enable_google_search INTEGER NOT NULL DEFAULT 0,
  worker_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  upgraded_from TEXT NOT NULL DEFAULT '',
  hydrated INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE TABLE cloud_entries (
  id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  kind TEXT NOT NULL,
  agent_id TEXT,
  model_id TEXT,
  model_label TEXT,
  payload_json TEXT NOT NULL,
  timestamp_ms INTEGER NOT NULL,
  PRIMARY KEY (session_id, seq),
  FOREIGN KEY (session_id) REFERENCES cloud_sessions(id) ON DELETE CASCADE
);`
	if _, err := sqlStore.SQLDB().ExecContext(ctx, legacyDDL); err != nil {
		t.Fatalf("create legacy tables: %v", err)
	}

	if _, err := sqlStore.SQLDB().ExecContext(ctx, `
INSERT INTO cloud_sessions (id, user_id, title, track, mode_preference, provider_id, created_at_ms, updated_at_ms)
VALUES ('cs_legacy_1', 'usr_sa', 'Legacy Session', 'direct', 'direct', 'gemini', ?, ?)`,
		now.UnixMilli(), now.UnixMilli(),
	); err != nil {
		t.Fatalf("insert legacy session: %v", err)
	}
	entryJSON, _ := json.Marshal(protocol.NewUserPromptEntry("ent_1", "Legacy prompt", now))
	if _, err := sqlStore.SQLDB().ExecContext(ctx, `
INSERT INTO cloud_entries (id, session_id, seq, kind, payload_json, timestamp_ms)
VALUES ('ent_1', 'cs_legacy_1', 0, 'user_prompt', ?, ?)`,
		string(entryJSON), now.UnixMilli(),
	); err != nil {
		t.Fatalf("insert legacy entry: %v", err)
	}

	// Opening sessionStore twice must upgrade legacy tables idempotently and preserve existing rows.
	store1, err := openSessionStore(ctx, sqlStore.SQLDB())
	if err != nil {
		t.Fatalf("openSessionStore #1: %v", err)
	}
	if _, err := openSessionStore(ctx, sqlStore.SQLDB()); err != nil {
		t.Fatalf("openSessionStore #2 (idempotency): %v", err)
	}

	// Verify ADR 0007 columns exist with safe defaults.
	var mainlineEpoch int64
	var sideBranchesJSON, branchHandlesJSON string
	if err := sqlStore.SQLDB().QueryRowContext(ctx,
		`SELECT mainline_epoch, side_branches_json, branch_handles_json FROM cloud_sessions WHERE id = 'cs_legacy_1'`,
	).Scan(&mainlineEpoch, &sideBranchesJSON, &branchHandlesJSON); err != nil {
		t.Fatalf("query upgraded cloud_sessions columns: %v", err)
	}
	if mainlineEpoch != 0 || sideBranchesJSON != "[]" || branchHandlesJSON != "[]" {
		t.Fatalf("unexpected upgraded defaults: epoch=%d branches=%q handles=%q", mainlineEpoch, sideBranchesJSON, branchHandlesJSON)
	}

	// Append one branch entry and one detached entry; loadSessionHeaders must count only active mainline entries.
	brID := "br_side_1"
	sideEntry := protocol.NewAssistantMessageEntry("ent_side_1", "Side branch draft", now.Add(time.Second), "gemini", "gemini-4-hydrogen", nil, nil)
	sideEntry.BranchID = &brID
	detachedEntry := protocol.NewAssistantMessageEntry("ent_det_1", "Detached mainline reply", now.Add(2*time.Second), "gemini", "gemini-4-hydrogen", nil, nil)
	detachedEntry.Detached = true
	landedEntry := protocol.NewAssistantMessageEntry("ent_land_1", "Landed reply", now.Add(3*time.Second), "gemini", "gemini-4-hydrogen", nil, nil)
	landedEntry.SummaryOfBranchID = &brID
	landedEntry.LandedBy = protocol.BranchLandedByAgent
	landedEntry.MergeGroupID = "mg_legacy_1"

	if err := store1.appendEntries(ctx, "cs_legacy_1", 1, []protocol.TranscriptEntry{sideEntry, detachedEntry, landedEntry}, "gemini-4-hydrogen", now.Add(3*time.Second)); err != nil {
		t.Fatalf("appendEntries with ADR 0007 metadata: %v", err)
	}

	headers, err := store1.loadSessionHeaders(ctx)
	if err != nil {
		t.Fatalf("loadSessionHeaders: %v", err)
	}
	rec := headers["cs_legacy_1"]
	if rec == nil || rec.EntryCount != 2 {
		t.Fatalf("expected active mainline EntryCount == 2 (legacy user_prompt + landed reply), got %+v", rec)
	}
	loadedEntries, err := store1.loadAllEntries(ctx, "cs_legacy_1")
	if err != nil {
		t.Fatalf("loadAllEntries: %v", err)
	}
	if len(loadedEntries) != 4 || loadedEntries[3].MergeGroupID != "mg_legacy_1" {
		t.Fatalf("expected landed entry MergeGroupID preserved in SQLite payload_json, got %+v", loadedEntries)
	}
	validatePersistedCloudEntriesAgainstSoTSchema(t, sqlStore, "cs_legacy_1", 4)
}
