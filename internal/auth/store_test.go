package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/store"
)

func TestPairingLifecycleAndPersistence(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	now := time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	store, err := Open(dir, WithClock(clock))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	pairing, err := store.GeneratePairingCode(5*time.Minute, "laptop")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	if len(pairing.Code) != 14 { // XXXX-XXXX-XXXX
		t.Fatalf("unexpected pairing code format: %q", pairing.Code)
	}

	// Redeem with lower-case and stripped hyphens to verify normalization.
	rawNoHyphens := strings.ToLower(strings.ReplaceAll(pairing.Code, "-", ""))
	device, token, err := store.RedeemPairingCode(rawNoHyphens, "Workstation A", RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}
	if !strings.HasPrefix(device.ID, "dev_") {
		t.Fatalf("unexpected device ID: %q", device.ID)
	}
	if !strings.HasPrefix(token, "pgt_") {
		t.Fatalf("unexpected token prefix: %q", token)
	}
	if device.Name != "Workstation A" || device.Role != RoleDual {
		t.Fatalf("unexpected device fields: %+v", device)
	}

	// Pairing codes are strictly single-use.
	if _, _, err := store.RedeemPairingCode(pairing.Code, "Replay", RoleClient); err == nil {
		t.Fatal("expected replay of consumed pairing code to fail")
	}

	// Token must authenticate immediately.
	got, ok := store.Authenticate(token)
	if !ok || got.ID != device.ID {
		t.Fatalf("Authenticate() = (%+v, %v), want device %q", got, ok, device.ID)
	}

	// Verify raw token is NOT stored on disk.
	rawDisk, err := os.ReadFile(filepath.Join(dir, devicesFileName))
	if err != nil {
		t.Fatalf("ReadFile(devices.json) error = %v", err)
	}
	if strings.Contains(string(rawDisk), token) {
		t.Fatal("plaintext bearer token must never be persisted to disk")
	}

	// Reload store from disk and confirm token still validates.
	reloaded, err := Open(dir, WithClock(clock))
	if err != nil {
		t.Fatalf("Open(reload) error = %v", err)
	}
	if _, ok := reloaded.Authenticate(token); !ok {
		t.Fatal("expected token to remain valid after store reload")
	}

	// Revoke device and confirm immediate rejection + persistence across reload.
	if err := reloaded.RevokeDevice(device.ID); err != nil {
		t.Fatalf("RevokeDevice() error = %v", err)
	}
	if _, ok := reloaded.Authenticate(token); ok {
		t.Fatal("expected revoked token to be rejected")
	}

	reloadedAfterRevoke, err := Open(dir, WithClock(clock))
	if err != nil {
		t.Fatalf("Open(reload after revoke) error = %v", err)
	}
	if _, ok := reloadedAfterRevoke.Authenticate(token); ok {
		t.Fatal("expected revocation to persist across reload")
	}
}

func TestPairingCodeExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)
	store, err := Open("", WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	pairing, err := store.GeneratePairingCode(2*time.Minute, "")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}

	now = now.Add(2*time.Minute + time.Second)
	if _, _, err := store.RedeemPairingCode(pairing.Code, "Late Device", RoleClient); err == nil {
		t.Fatal("expected expired pairing code to be rejected")
	}
}

func TestRequireBearerMiddleware(t *testing.T) {
	t.Parallel()

	store, err := Open("")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	code, err := store.GeneratePairingCode(time.Minute, "")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	device, token, err := store.RedeemPairingCode(code.Code, "Phone", RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}

	handler := RequireBearer(store)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := DeviceFromContext(r.Context())
		if !ok {
			t.Error("expected DeviceRecord in request context")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "deviceId": got.ID})
	}))

	// Missing Authorization header -> 401.
	reqMissing := httptest.NewRequest(http.MethodGet, "/v1/nodes", nil)
	recMissing := httptest.NewRecorder()
	handler.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusUnauthorized {
		t.Fatalf("missing header status = %d, want 401", recMissing.Code)
	}

	// Wrong token -> 401.
	reqBad := httptest.NewRequest(http.MethodGet, "/v1/nodes", nil)
	reqBad.Header.Set("Authorization", "Bearer pgt_wrong")
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", recBad.Code)
	}

	// Valid Bearer token -> 200 with DeviceRecord in context.
	reqOK := httptest.NewRequest(http.MethodGet, "/v1/nodes", nil)
	reqOK.Header.Set("Authorization", "Bearer "+token)
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", recOK.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(recOK.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["deviceId"] != device.ID {
		t.Fatalf("deviceId = %v, want %q", body["deviceId"], device.ID)
	}
}

func TestAuthStoreWithSQLiteBackend(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dbPath := filepath.Join(t.TempDir(), "polyglot.db")
	sq, err := store.OpenSQLite(ctx, dbPath, store.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer sq.Close()

	authStore, err := OpenWithBackend(sq)
	if err != nil {
		t.Fatalf("OpenWithBackend() error = %v", err)
	}
	code, err := authStore.GeneratePairingCode(5*time.Minute, "sqlite-test")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	dev, token, err := authStore.RedeemPairingCode(code.Code, "SQLite Laptop", RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}
	if dev.UserID != store.DefaultAdminUserID {
		t.Fatalf("dev.UserID = %q, want %q", dev.UserID, store.DefaultAdminUserID)
	}

	reloaded, err := OpenWithBackend(sq)
	if err != nil {
		t.Fatalf("OpenWithBackend(reload) error = %v", err)
	}
	if _, ok := reloaded.Authenticate(token); !ok {
		t.Fatal("expected SQLite-backed token to validate after reload")
	}
	if err := reloaded.RevokeDevice(dev.ID); err != nil {
		t.Fatalf("RevokeDevice() error = %v", err)
	}
	if _, ok := reloaded.Authenticate(token); ok {
		t.Fatal("expected revoked SQLite-backed token to fail")
	}
}
