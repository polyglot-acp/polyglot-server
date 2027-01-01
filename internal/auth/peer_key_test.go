package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/db"
)

func generateTestEd25519Key(t *testing.T) (pubHex string, priv ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return hex.EncodeToString(pub), priv
}

func signPairPoPHex(priv ed25519.PrivateKey, pairingCode, pubHex string) string {
	msg := BuildPairKeyProofMessage(pairingCode, pubHex)
	return hex.EncodeToString(ed25519.Sign(priv, []byte(msg)))
}

func signPeerPoPBase64(priv ed25519.PrivateKey, deviceID, pubHex string) string {
	msg := BuildPeerKeyProofMessage(deviceID, pubHex)
	return base64.RawStdEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg)))
}

func TestPairingEd25519PoPValidationConflictAndRevocation(t *testing.T) {
	t.Parallel()

	store, err := Open("")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	pub1, priv1 := generateTestEd25519Key(t)
	pub2, priv2 := generateTestEd25519Key(t)

	code1, err := store.GeneratePairingCode(5*time.Minute, "desktop-1")
	if err != nil {
		t.Fatalf("GeneratePairingCode: %v", err)
	}

	// 1. Uppercase hex must be rejected without consuming pairing code.
	if _, _, err := store.RedeemPairingCodeWithPeerKey(code1.Code, "Desktop 1", RoleDual, PeerKeyRegistration{
		PeerPublicKey: strings.ToUpper(pub1),
		PeerKeyProof:  signPairPoPHex(priv1, code1.Code, strings.ToUpper(pub1)),
	}); !errors.Is(err, ErrInvalidPeerPublicKey) {
		t.Fatalf("uppercase pubkey err = %v, want ErrInvalidPeerPublicKey", err)
	}

	// 2. Forged signature (signed by wrong private key) must be rejected without consuming code.
	if _, _, err := store.RedeemPairingCodeWithPeerKey(code1.Code, "Desktop 1", RoleDual, PeerKeyRegistration{
		PeerPublicKey: pub1,
		PeerKeyProof:  signPairPoPHex(priv2, code1.Code, pub1),
	}); !errors.Is(err, ErrInvalidPeerKeyProof) {
		t.Fatalf("forged PoP err = %v, want ErrInvalidPeerKeyProof", err)
	}

	// 3. Valid PoP succeeds and stores peerPublicKey + certFingerprint.
	dev1, _, err := store.RedeemPairingCodeWithPeerKey(code1.Code, "Desktop 1", RoleDual, PeerKeyRegistration{
		PeerPublicKey:   pub1,
		PeerKeyProof:    signPairPoPHex(priv1, code1.Code, pub1),
		CertFingerprint: "sha256:example0001",
	})
	if err != nil {
		t.Fatalf("valid RedeemPairingCodeWithPeerKey: %v", err)
	}
	if dev1.PeerPublicKey != pub1 || dev1.PeerCertFingerprint != "sha256:example0001" {
		t.Fatalf("unexpected dev1 peer fields: %+v", dev1)
	}

	// 4. Conflicting peerPublicKey on second device fails with db.ErrConflict without burning code2.
	code2, err := store.GeneratePairingCode(5*time.Minute, "desktop-2")
	if err != nil {
		t.Fatalf("GeneratePairingCode(2): %v", err)
	}
	if _, _, err := store.RedeemPairingCodeWithPeerKey(code2.Code, "Desktop 2", RoleDual, PeerKeyRegistration{
		PeerPublicKey: pub1,
		PeerKeyProof:  signPairPoPHex(priv1, code2.Code, pub1),
	}); !errors.Is(err, db.ErrConflict) {
		t.Fatalf("duplicate active pubkey err = %v, want db.ErrConflict", err)
	}

	// 5. After revoking dev1, code2 can still be redeemed with pub1.
	if err := store.RevokeDevice(dev1.ID); err != nil {
		t.Fatalf("RevokeDevice(dev1): %v", err)
	}
	dev2, _, err := store.RedeemPairingCodeWithPeerKey(code2.Code, "Desktop 2", RoleDual, PeerKeyRegistration{
		PeerPublicKey: pub1,
		PeerKeyProof:  signPairPoPHex(priv1, code2.Code, pub1),
	})
	if err != nil {
		t.Fatalf("reclaim pub1 after revoke: %v", err)
	}
	if dev2.PeerPublicKey != pub1 {
		t.Fatalf("dev2.PeerPublicKey = %q, want %q", dev2.PeerPublicKey, pub1)
	}
	_ = pub2
}

func TestDevicePeerKeyEndpointTrustedPeersTenantIsolationAndRevocationEpoch(t *testing.T) {
	t.Parallel()
	env := newAdminTestEnv(t)

	// Create two separate M-tier users (Alice and Bob) to verify strict tenant isolation.
	createUser := func(username string) string {
		rec := env.doJSON(t, http.MethodPost, "/v1/admin/users", env.saToken, map[string]any{
			"username":    username,
			"displayName": username,
			"roleId":      db.PresetRoleMember,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create user %s: status=%d body=%s", username, rec.Code, rec.Body.String())
		}
		var out struct {
			User db.UserRecord `json:"user"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.User.ID
	}

	aliceID := createUser("alice")
	bobID := createUser("bob")

	aliceTok1 := env.issueTokenForUser(t, env.saToken, aliceID, "Alice Desktop")
	aliceTok2 := env.issueTokenForUser(t, env.saToken, aliceID, "Alice Phone")
	bobTok := env.issueTokenForUser(t, env.saToken, bobID, "Bob Laptop")

	aliceDev1, _ := env.authStore.Authenticate(aliceTok1)
	aliceDev2, _ := env.authStore.Authenticate(aliceTok2)
	bobDev, _ := env.authStore.Authenticate(bobTok)

	alicePub1, alicePriv1 := generateTestEd25519Key(t)
	alicePub1Rot, alicePriv1Rot := generateTestEd25519Key(t)
	alicePub2, alicePriv2 := generateTestEd25519Key(t)
	bobPub, bobPriv := generateTestEd25519Key(t)

	// 1. Wrong deviceId in PoP signature -> 400 Bad Request.
	badRec := env.doJSON(t, http.MethodPut, "/v1/devices/me/peer-key", aliceTok1, map[string]any{
		"peerPublicKey": alicePub1,
		"peerKeyProof":  signPeerPoPBase64(alicePriv1, aliceDev2.ID, alicePub1),
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("wrong deviceId PoP status = %d, want 400 (body=%s)", badRec.Code, badRec.Body.String())
	}

	// 2. Register Alice device 1, Alice device 2, and Bob device.
	for _, tc := range []struct {
		tok   string
		devID string
		pub   string
		priv  ed25519.PrivateKey
		fp    string
	}{
		{aliceTok1, aliceDev1.ID, alicePub1, alicePriv1, "sha256:alice-1"},
		{aliceTok2, aliceDev2.ID, alicePub2, alicePriv2, "sha256:alice-2"},
		{bobTok, bobDev.ID, bobPub, bobPriv, "sha256:bob-1"},
	} {
		rec := env.doJSON(t, http.MethodPut, "/v1/devices/me/peer-key", tc.tok, map[string]any{
			"peerPublicKey":   tc.pub,
			"peerKeyProof":    signPeerPoPBase64(tc.priv, tc.devID, tc.pub),
			"certFingerprint": tc.fp,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT /v1/devices/me/peer-key (%s) status=%d body=%s", tc.devID, rec.Code, rec.Body.String())
		}
	}

	// 3. Cross-tenant conflict: Bob cannot claim Alice's active peerPublicKey -> 409 Conflict.
	conflictRec := env.doJSON(t, http.MethodPut, "/v1/devices/me/peer-key", bobTok, map[string]any{
		"peerPublicKey": alicePub1,
		"peerKeyProof":  signPeerPoPBase64(alicePriv1, bobDev.ID, alicePub1),
	})
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("duplicate key PUT status = %d, want 409 (body=%s)", conflictRec.Code, conflictRec.Body.String())
	}

	// 4. Rotate Alice device 1 key seamlessly.
	rotRec := env.doJSON(t, http.MethodPut, "/v1/devices/me/peer-key", aliceTok1, map[string]any{
		"peerPublicKey":   alicePub1Rot,
		"peerKeyProof":    signPeerPoPBase64(alicePriv1Rot, aliceDev1.ID, alicePub1Rot),
		"certFingerprint": "sha256:alice-1-rot",
	})
	if rotRec.Code != http.StatusOK {
		t.Fatalf("rotate peer key status = %d, want 200 (body=%s)", rotRec.Code, rotRec.Body.String())
	}
	cached, ok := env.authStore.GetDevice(aliceDev1.ID)
	if !ok || cached.PeerPublicKey != alicePub1Rot {
		t.Fatalf("authStore cache not updated after PUT peer-key: (%+v, %v)", cached, ok)
	}

	// 5. GET /v1/devices/trusted-peers enforces strict tenant isolation.
	type trustedResp struct {
		OK              bool              `json:"ok"`
		RevocationEpoch int64             `json:"revocationEpoch"`
		Peers           []TrustedPeerView `json:"peers"`
	}
	getTrusted := func(tok string) trustedResp {
		t.Helper()
		rec := env.doJSON(t, http.MethodGet, "/v1/devices/trusted-peers", tok, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/devices/trusted-peers status=%d body=%s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "tokenHash") {
			t.Fatalf("trusted-peers response must never expose tokenHash: %s", rec.Body.String())
		}
		var out trustedResp
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode trusted-peers: %v", err)
		}
		return out
	}

	aliceTrusted := getTrusted(aliceTok1)
	if !aliceTrusted.OK || aliceTrusted.RevocationEpoch != 0 || len(aliceTrusted.Peers) != 2 {
		t.Fatalf("alice trusted peers = %+v, want epoch=0 len=2", aliceTrusted)
	}
	for _, p := range aliceTrusted.Peers {
		if p.UserID != aliceID || p.PeerPublicKey == bobPub {
			t.Fatalf("tenant leak in alice trusted-peers: %+v", p)
		}
	}

	bobTrusted := getTrusted(bobTok)
	if !bobTrusted.OK || len(bobTrusted.Peers) != 1 || bobTrusted.Peers[0].DeviceID != bobDev.ID {
		t.Fatalf("bob trusted peers = %+v, want only bob device", bobTrusted)
	}

	// 6. Revoke Alice device 2 -> Alice sees epoch=1 and only device 1 remains.
	revokeRec := env.doJSON(t, http.MethodPost, "/v1/admin/devices/"+aliceDev2.ID+"/revoke", aliceTok1, nil)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke aliceDev2 status=%d body=%s", revokeRec.Code, revokeRec.Body.String())
	}
	aliceTrustedAfter := getTrusted(aliceTok1)
	if aliceTrustedAfter.RevocationEpoch != 1 || len(aliceTrustedAfter.Peers) != 1 || aliceTrustedAfter.Peers[0].DeviceID != aliceDev1.ID {
		t.Fatalf("alice trusted peers after revoke = %+v, want epoch=1 and [aliceDev1]", aliceTrustedAfter)
	}
}

func TestIrohAccessWebhookContract(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	sq, err := db.OpenSQLite(ctx, ":memory:", db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = sq.Close() })

	authStore, err := OpenWithBackend(sq)
	if err != nil {
		t.Fatalf("OpenWithBackend: %v", err)
	}

	pubActive, privActive := generateTestEd25519Key(t)
	pubUnknown, _ := generateTestEd25519Key(t)

	code, err := authStore.GeneratePairingCodeForUser(5*time.Minute, "iroh-dev", db.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	dev, _, err := authStore.RedeemPairingCodeWithPeerKey(code.Code, "Iroh Desktop", RoleDual, PeerKeyRegistration{
		PeerPublicKey: pubActive,
		PeerKeyProof:  signPairPoPHex(privActive, code.Code, pubActive),
	})
	if err != nil {
		t.Fatalf("RedeemPairingCodeWithPeerKey: %v", err)
	}

	// 1. Unconfigured token -> 404 Not Found (zero exposure surface).
	disabledHandler := NewIrohAccessHandler(sq, "")
	recDisabled := httptest.NewRecorder()
	reqDisabled := httptest.NewRequest(http.MethodPost, "/internal/iroh-access", nil)
	reqDisabled.Header.Set(HeaderIrohEndpointID, pubActive)
	disabledHandler.ServeHTTP(recDisabled, reqDisabled)
	if recDisabled.Code != http.StatusNotFound {
		t.Fatalf("disabled /internal/iroh-access status = %d, want 404", recDisabled.Code)
	}

	const secret = "iroh-webhook-secret-example0001"
	handler := NewIrohAccessHandler(sq, secret)

	call := func(method, bearer, endpointHdr, legacyHdr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/internal/iroh-access", bytes.NewReader(nil))
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if endpointHdr != "" {
			req.Header.Set(HeaderIrohEndpointID, endpointHdr)
		}
		if legacyHdr != "" {
			req.Header.Set(HeaderIrohNodeIDDeprecated, legacyHdr)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 2. Non-POST -> 405.
	if rec := call(http.MethodGet, secret, pubActive, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", rec.Code)
	}

	// 3. Missing or wrong Bearer token -> 401.
	if rec := call(http.MethodPost, "", pubActive, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	if rec := call(http.MethodPost, "wrong-secret", pubActive, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}

	// 4. Valid token + active peer (exact upstream iroh-relay 1.x dual headers) -> 200 OK with exact body "true".
	recOK := call(http.MethodPost, secret, pubActive, pubActive)
	if recOK.Code != http.StatusOK || recOK.Body.String() != "true" {
		t.Fatalf("active peer response = (%d, %q), want (200, \"true\")", recOK.Code, recOK.Body.String())
	}

	// 5. Legacy X-Iroh-NodeId header alone still accepted; mismatched pair rejected with 403.
	recLegacy := call(http.MethodPost, secret, "", pubActive)
	if recLegacy.Code != http.StatusOK || recLegacy.Body.String() != "true" {
		t.Fatalf("legacy header response = (%d, %q), want (200, \"true\")", recLegacy.Code, recLegacy.Body.String())
	}
	recMismatch := call(http.MethodPost, secret, pubActive, pubUnknown)
	if recMismatch.Code != http.StatusForbidden || recMismatch.Body.String() != "false" {
		t.Fatalf("mismatched headers response = (%d, %q), want (403, \"false\")", recMismatch.Code, recMismatch.Body.String())
	}

	// 6. Unknown or malformed peer key -> 403 Forbidden "false".
	if rec := call(http.MethodPost, secret, pubUnknown, ""); rec.Code != http.StatusForbidden || rec.Body.String() != "false" {
		t.Fatalf("unknown peer response = (%d, %q), want (403, \"false\")", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, secret, "not-a-hex-key", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("malformed peer status = %d, want 403", rec.Code)
	}

	// 7. Revoke device -> immediately denied with 403 Forbidden "false".
	if err := authStore.RevokeDevice(dev.ID); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if rec := call(http.MethodPost, secret, pubActive, pubActive); rec.Code != http.StatusForbidden || rec.Body.String() != "false" {
		t.Fatalf("revoked peer response = (%d, %q), want (403, \"false\")", rec.Code, rec.Body.String())
	}
}

func TestRejectsAllEd25519SmallOrderAndNonCanonicalPoints(t *testing.T) {
	t.Parallel()

	// All 8 canonical Ed25519 small-order (torsion) points, plus the 2 non-canonical
	// negative-zero encodings and 3 non-canonical y >= p encodings.
	rejectedKeys := []struct {
		name   string
		pubHex string
	}{
		{"order1_identity", "0100000000000000000000000000000000000000000000000000000000000000"},
		{"order1_identity_neg0", "0100000000000000000000000000000000000000000000000000000000000080"},
		{"order2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		{"order2_neg0", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
		{"order4_pos", "0000000000000000000000000000000000000000000000000000000000000000"},
		{"order4_neg", "0000000000000000000000000000000000000000000000000000000000000080"},
		{"order8_a_pos", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"},
		{"order8_a_neg", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"},
		{"order8_b_pos", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"},
		{"order8_b_neg", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"},
		{"non_canonical_y_eq_p", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		{"non_canonical_y_eq_p_plus_1", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		{"non_canonical_y_max", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	}

	// Prove Go stdlib crypto/ed25519.Verify accepts the zero-private-key forgery
	// (A = identity, R = identity, S = 0) so this regression test verifies a real bypass.
	identityHex := rejectedKeys[0].pubHex
	identityBytes, _ := hex.DecodeString(identityHex)
	forgedSigBytes := make([]byte, ed25519.SignatureSize)
	copy(forgedSigBytes[:32], identityBytes) // R = identity, S = 0
	forgedSigHex := hex.EncodeToString(forgedSigBytes)

	msg := []byte(BuildPairKeyProofMessage("ABCD-EFGH-2345", identityHex))
	if !ed25519.Verify(ed25519.PublicKey(identityBytes), msg, forgedSigBytes) {
		t.Fatalf("expected Go stdlib ed25519.Verify to accept identity torsion forgery as baseline")
	}

	store, err := Open("")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	code, err := store.GeneratePairingCode(5*time.Minute, "torsion-check")
	if err != nil {
		t.Fatalf("GeneratePairingCode: %v", err)
	}

	env := newAdminTestEnv(t)

	for _, tc := range rejectedKeys {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidatePeerPublicKeyHex(tc.pubHex); !errors.Is(err, ErrInvalidPeerPublicKey) {
				t.Fatalf("ValidatePeerPublicKeyHex(%s) = %v, want ErrInvalidPeerPublicKey", tc.name, err)
			}
			// Forged signature with R = identity, S = 0 must be rejected on both PoP paths.
			if err := VerifyPairKeyProof(tc.pubHex, code.Code, forgedSigHex); !errors.Is(err, ErrInvalidPeerPublicKey) {
				t.Fatalf("VerifyPairKeyProof(%s) = %v, want ErrInvalidPeerPublicKey", tc.name, err)
			}
			if err := VerifyPeerKeyProof(tc.pubHex, "dev_example0001", forgedSigHex); !errors.Is(err, ErrInvalidPeerPublicKey) {
				t.Fatalf("VerifyPeerKeyProof(%s) = %v, want ErrInvalidPeerPublicKey", tc.name, err)
			}
			// Pairing attempt with torsion key must fail with ErrInvalidPeerPublicKey without consuming code.
			if _, _, err := store.RedeemPairingCodeWithPeerKey(code.Code, "Attacker", RoleDual, PeerKeyRegistration{
				PeerPublicKey: tc.pubHex,
				PeerKeyProof:  forgedSigHex,
			}); !errors.Is(err, ErrInvalidPeerPublicKey) {
				t.Fatalf("RedeemPairingCodeWithPeerKey(%s) = %v, want ErrInvalidPeerPublicKey", tc.name, err)
			}
			// Authenticated PUT /v1/devices/me/peer-key must reject with 400.
			rec := env.doJSON(t, http.MethodPut, "/v1/devices/me/peer-key", env.saToken, map[string]any{
				"peerPublicKey": tc.pubHex,
				"peerKeyProof":  forgedSigHex,
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("PUT /v1/devices/me/peer-key (%s) status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	// Confirm the pairing code was never consumed by any rejected torsion attempt.
	validPub, validPriv := generateTestEd25519Key(t)
	if _, _, err := store.RedeemPairingCodeWithPeerKey(code.Code, "Legit Device", RoleDual, PeerKeyRegistration{
		PeerPublicKey: validPub,
		PeerKeyProof:  signPairPoPHex(validPriv, code.Code, validPub),
	}); err != nil {
		t.Fatalf("legit pairing after torsion rejections failed: %v", err)
	}
}
