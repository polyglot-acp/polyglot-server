package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
)

func TestHTTPHealthPairAndNodesFlow(t *testing.T) {
	t.Parallel()

	store, err := auth.Open(t.TempDir())
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	h := hub.New()
	defer h.Close()

	ts := httptest.NewServer(newHTTPHandler(store, h, "0.1.0-test", nil))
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
	pairing, err := store.GeneratePairingCode(5*time.Minute, "test")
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

	store, err := auth.Open(t.TempDir())
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}

	if shouldMintStartupPairingCode(store, false, false) {
		t.Fatalf("expected false when neither flag is set")
	}
	if !shouldMintStartupPairingCode(store, false, true) {
		t.Fatalf("expected true when --pair-if-empty is set on empty store")
	}

	code, err := store.GeneratePairingCode(time.Minute, "test")
	if err != nil {
		t.Fatalf("GeneratePairingCode() error = %v", err)
	}
	dev, _, err := store.RedeemPairingCode(code.Code, "Primary", auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}

	if shouldMintStartupPairingCode(store, false, true) {
		t.Fatalf("expected false when active device exists and only --pair-if-empty is set")
	}
	if !shouldMintStartupPairingCode(store, true, false) {
		t.Fatalf("expected true when --pair is explicitly set")
	}

	if err := store.RevokeDevice(dev.ID); err != nil {
		t.Fatalf("RevokeDevice() error = %v", err)
	}
	if !shouldMintStartupPairingCode(store, false, true) {
		t.Fatalf("expected true when all existing devices are revoked")
	}
}
