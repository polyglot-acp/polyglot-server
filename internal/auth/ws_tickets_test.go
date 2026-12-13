package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWSTicketSingleUseExpiryAndRevocation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	st, err := Open("", WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	code, err := st.GeneratePairingCode(5*time.Minute, "browser")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	dev, _, err := st.RedeemPairingCode(code.Code, "Browser Client", RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}

	// 1. Valid ticket consumes once and rejects replay.
	ticket, expiresAt, err := st.IssueWSTicket(dev.ID, 30*time.Second)
	if err != nil {
		t.Fatalf("IssueWSTicket() error = %v", err)
	}
	if !strings.HasPrefix(ticket, "pgtkt_") {
		t.Fatalf("ticket = %q, want pgtkt_ prefix", ticket)
	}
	if !expiresAt.Equal(now.Add(30 * time.Second)) {
		t.Fatalf("expiresAt = %v, want %v", expiresAt, now.Add(30*time.Second))
	}

	got, ok := st.ConsumeWSTicket(ticket)
	if !ok || got.ID != dev.ID {
		t.Fatalf("first ConsumeWSTicket() = (%+v, %v), want device %q", got, ok, dev.ID)
	}
	if _, replayOK := st.ConsumeWSTicket(ticket); replayOK {
		t.Fatal("replayed WS ticket should be rejected")
	}

	// 2. Expired ticket is rejected.
	expiredTicket, _, err := st.IssueWSTicket(dev.ID, 30*time.Second)
	if err != nil {
		t.Fatalf("IssueWSTicket(expired) error = %v", err)
	}
	now = now.Add(31 * time.Second)
	if _, ok := st.ConsumeWSTicket(expiredTicket); ok {
		t.Fatal("expired WS ticket should be rejected")
	}

	// 3. Ticket for revoked device is rejected even before expiry.
	revokedTicket, _, err := st.IssueWSTicket(dev.ID, 30*time.Second)
	if err != nil {
		t.Fatalf("IssueWSTicket(revoked) error = %v", err)
	}
	if err := st.RevokeDevice(dev.ID); err != nil {
		t.Fatalf("RevokeDevice() error = %v", err)
	}
	if _, ok := st.ConsumeWSTicket(revokedTicket); ok {
		t.Fatal("WS ticket for revoked device should be rejected")
	}
}

func TestMiddlewareWSTicketAcceptedOnlyOnWSAndNotREST(t *testing.T) {
	t.Parallel()
	st, err := Open("")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	code, _ := st.GeneratePairingCode(5*time.Minute, "web")
	dev, _, err := st.RedeemPairingCode(code.Code, "Web", RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}

	// Ticket must NOT authenticate RequireBearer REST routes.
	t1, _, err := st.IssueWSTicket(dev.ID, 30*time.Second)
	if err != nil {
		t.Fatalf("IssueWSTicket() error = %v", err)
	}
	restHandler := RequireBearer(st)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	recRest := httptest.NewRecorder()
	restHandler.ServeHTTP(recRest, httptest.NewRequest(http.MethodGet, "/v1/me?ticket="+t1, nil))
	if recRest.Code != http.StatusUnauthorized {
		t.Fatalf("REST route with ?ticket= status = %d, want 401", recRest.Code)
	}

	// Same unconsumed ticket MUST authenticate RequireBearerOrWorker (/v1/ws) once, then fail replay.
	var authedDeviceID string
	wsHandler := RequireBearerOrWorker(st)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d, ok := DeviceFromContext(r.Context()); ok {
			authedDeviceID = d.ID
		}
		w.WriteHeader(http.StatusOK)
	}))

	recWS1 := httptest.NewRecorder()
	wsHandler.ServeHTTP(recWS1, httptest.NewRequest(http.MethodGet, "/v1/ws?ticket="+t1, nil))
	if recWS1.Code != http.StatusOK || authedDeviceID != dev.ID {
		t.Fatalf("first WS ?ticket= status=%d device=%q, want 200 / %q", recWS1.Code, authedDeviceID, dev.ID)
	}

	recWS2 := httptest.NewRecorder()
	wsHandler.ServeHTTP(recWS2, httptest.NewRequest(http.MethodGet, "/v1/ws?ticket="+t1, nil))
	if recWS2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed WS ?ticket= status = %d, want 401", recWS2.Code)
	}
}
