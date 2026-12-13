package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWorkerTokensLifecycleAndIsolation(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	st, err := Open("", WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if _, _, err := st.MintWorkerToken(WorkerTokenOptions{SessionID: "sess_1"}); err == nil {
		t.Fatalf("expected error when userId is empty")
	}

	rec, tok, err := st.MintWorkerToken(WorkerTokenOptions{
		UserID:    "usr_alice",
		ProfileID: "prof_coding",
		SessionID: "sess_1",
		TTL:       30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("MintWorkerToken: %v", err)
	}
	if !strings.HasPrefix(tok, "pgw_") {
		t.Fatalf("expected pgw_ token prefix, got %q", tok)
	}
	if rec.UserID != "usr_alice" || rec.ProfileID != "prof_coding" || rec.SessionID != "sess_1" {
		t.Fatalf("unexpected worker record: %+v", rec)
	}

	// Worker token MUST authenticate via AuthenticateWorker, NEVER via Authenticate (devices).
	if _, ok := st.Authenticate(tok); ok {
		t.Fatalf("worker token must not authenticate as persisted device")
	}
	got, ok := st.AuthenticateWorker(tok)
	if !ok || got.WorkerID != rec.WorkerID {
		t.Fatalf("AuthenticateWorker failed: ok=%v got=%+v", ok, got)
	}

	// RequireBearer (REST/Admin) MUST reject worker tokens with 401.
	restReq := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	restReq.Header.Set("Authorization", "Bearer "+tok)
	restRec := httptest.NewRecorder()
	RequireBearer(st)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusUnauthorized {
		t.Fatalf("RequireBearer status = %d, want 401", restRec.Code)
	}

	// RequireBearerOrWorker (/v1/ws) MUST accept worker tokens and attach both Worker and synthetic Device.
	wsReq := httptest.NewRequest(http.MethodGet, "/v1/ws", nil)
	wsReq.Header.Set("Authorization", "Bearer "+tok)
	wsRec := httptest.NewRecorder()
	RequireBearerOrWorker(st)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrk, hasWrk := WorkerFromContext(r.Context())
		dev, hasDev := DeviceFromContext(r.Context())
		if !hasWrk || !hasDev {
			t.Fatalf("missing context records: hasWrk=%v hasDev=%v", hasWrk, hasDev)
		}
		if wrk.UserID != "usr_alice" || dev.UserID != "usr_alice" || dev.Role != RoleNode {
			t.Fatalf("unexpected context records: wrk=%+v dev=%+v", wrk, dev)
		}
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusOK {
		t.Fatalf("RequireBearerOrWorker status = %d, want 200", wsRec.Code)
	}

	// Expiry invalidates the token.
	now = now.Add(31 * time.Minute)
	if _, ok := st.AuthenticateWorker(tok); ok {
		t.Fatalf("expired worker token should fail authentication")
	}
	if active := st.ListActiveWorkerTokens(); len(active) != 0 {
		t.Fatalf("expected 0 active worker tokens after expiry, got %d", len(active))
	}

	// Mint a second token and revoke immediately.
	rec2, tok2, err := st.MintWorkerToken(WorkerTokenOptions{
		UserID:    "usr_bob",
		SessionID: "sess_2",
		TTL:       10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("MintWorkerToken 2: %v", err)
	}
	if !st.RevokeWorkerToken(rec2.WorkerID) {
		t.Fatalf("expected RevokeWorkerToken to return true")
	}
	if _, ok := st.AuthenticateWorker(tok2); ok {
		t.Fatalf("revoked worker token should fail authentication")
	}
}
