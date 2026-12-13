package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/store"
	"github.com/polyglot-acp/polyglot-server/internal/vault"
)

type testEnv struct {
	sq        *store.SQLiteStore
	authStore *auth.Store
	vault     *vault.Vault
	mux       *http.ServeMux
	saToken   string
}

func newTestEnv(t *testing.T, withVault bool) *testEnv {
	t.Helper()
	ctx := context.Background()

	sq, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "polyglot.db"), store.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	t.Cleanup(func() { _ = sq.Close() })

	authStore, err := auth.OpenWithBackend(sq)
	if err != nil {
		t.Fatalf("OpenWithBackend() error = %v", err)
	}

	var v *vault.Vault
	if withVault {
		v, err = vault.New(bytes.Repeat([]byte{0x5a}, vault.MasterKeyBytes), 1)
		if err != nil {
			t.Fatalf("vault.New() error = %v", err)
		}
	}

	handler, err := NewHandler(authStore, v)
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}

	mux := http.NewServeMux()
	handler.RegisterRoutes(mux, auth.RequireBearer(authStore))

	code, err := authStore.GeneratePairingCodeForUser(time.Minute, "sa-bootstrap", store.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser(SA) error = %v", err)
	}
	_, saToken, err := authStore.RedeemPairingCode(code.Code, "SA Workstation", auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode(SA) error = %v", err)
	}

	return &testEnv{
		sq:        sq,
		authStore: authStore,
		vault:     v,
		mux:       mux,
		saToken:   saToken,
	}
}

func (e *testEnv) doJSON(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) issueTokenForUser(t *testing.T, inviterToken, userID, deviceName string) string {
	t.Helper()
	rec := e.doJSON(t, http.MethodPost, "/v1/admin/users/"+userID+"/pairing-codes", inviterToken, map[string]any{
		"ttlSeconds": 120,
		"label":      "test-invite",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("mint pairing code for %s: status=%d body=%s", userID, rec.Code, rec.Body.String())
	}
	var resp struct {
		PairingCode string `json:"pairingCode"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode pairing code: %v", err)
	}
	_, token, err := e.authStore.RedeemPairingCode(resp.PairingCode, deviceName, auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode(%s) error = %v", userID, err)
	}
	return token
}

func TestHierarchicalRBACQuotasOwnershipAndLastSAProtection(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, true)

	// 1. SA creates two A-tier organization admins (alice & bob).
	createUser := func(token, username, roleID string) string {
		rec := env.doJSON(t, http.MethodPost, "/v1/admin/users", token, map[string]any{
			"username":    username,
			"displayName": username,
			"roleId":      roleID,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create user %s: status=%d body=%s", username, rec.Code, rec.Body.String())
		}
		var out struct {
			User store.UserRecord `json:"user"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.User.ID
	}

	aliceID := createUser(env.saToken, "alice", store.PresetRoleAdmin)
	bobID := createUser(env.saToken, "bob", store.PresetRoleAdmin)
	aliceToken := env.issueTokenForUser(t, env.saToken, aliceID, "Alice Laptop")
	bobToken := env.issueTokenForUser(t, env.saToken, bobID, "Bob Laptop")

	// 2. A-tier Alice CANNOT create an A-tier role or escalate allowComputerUse beyond her own preset.
	recEscTier := env.doJSON(t, http.MethodPost, "/v1/admin/roles", aliceToken, map[string]any{
		"name":        "rogue_admin",
		"baseTier":    store.TierA,
		"permissions": []string{store.PermUsersRead},
	})
	if recEscTier.Code != http.StatusForbidden {
		t.Fatalf("A creating A-tier role status=%d, want 403", recEscTier.Code)
	}

	recEscCap := env.doJSON(t, http.MethodPost, "/v1/admin/roles", aliceToken, map[string]any{
		"name":     "rogue_member",
		"baseTier": store.TierM,
		"capabilityPolicy": store.CapabilityPolicy{
			AllowComputerUse: true,
		},
	})
	if recEscCap.Code != http.StatusForbidden {
		t.Fatalf("A escalating allowComputerUse status=%d, want 403", recEscCap.Code)
	}

	// 3. A-tier Alice creates 5 custom M-tier roles (reaching her per-admin cap = 5); 6th MUST fail.
	var firstRoleID string
	for i := 1; i <= 5; i++ {
		rec := env.doJSON(t, http.MethodPost, "/v1/admin/roles", aliceToken, map[string]any{
			"name":     fmt.Sprintf("family_%d", i),
			"baseTier": store.TierM,
			"capabilityPolicy": store.CapabilityPolicy{
				AllowedProviders:   []string{"gemini"},
				AllowShell:         false,
				AllowFileWrite:     false,
				AllowNetwork:       true,
				MonthlyBudgetCents: 1000,
			},
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("alice custom role #%d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
		if i == 1 {
			var out struct {
				Role store.RoleRecord `json:"role"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			firstRoleID = out.Role.ID
		}
	}

	rec6 := env.doJSON(t, http.MethodPost, "/v1/admin/roles", aliceToken, map[string]any{
		"name":     "family_6_over_quota",
		"baseTier": store.TierM,
	})
	if rec6.Code != http.StatusForbidden {
		t.Fatalf("alice 6th custom M role status=%d, want 403 quota exceeded", rec6.Code)
	}

	// 4. Peer A-tier Bob CANNOT modify or delete Alice's custom M role.
	recBobPatch := env.doJSON(t, http.MethodPatch, "/v1/admin/roles/"+firstRoleID, bobToken, map[string]any{
		"name": "hijacked_by_bob",
	})
	if recBobPatch.Code != http.StatusForbidden {
		t.Fatalf("bob modifying alice's role status=%d, want 403", recBobPatch.Code)
	}

	// 5. Alice creates a family M-tier user bound to firstRoleID, invites them, and family user calls /v1/me.
	momID := createUser(aliceToken, "mom", firstRoleID)
	momToken := env.issueTokenForUser(t, aliceToken, momID, "Mom Phone")

	recMe := env.doJSON(t, http.MethodGet, "/v1/me", momToken, nil)
	if recMe.Code != http.StatusOK {
		t.Fatalf("mom /v1/me status=%d body=%s", recMe.Code, recMe.Body.String())
	}
	if !strings.Contains(recMe.Body.String(), `"username":"mom"`) {
		t.Fatalf("unexpected /v1/me body: %s", recMe.Body.String())
	}

	// Mom (M-tier) cannot access admin endpoints.
	if rec := env.doJSON(t, http.MethodGet, "/v1/admin/users", momToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("M-tier /v1/admin/users status=%d, want 403", rec.Code)
	}

	// Deleting firstRoleID while mom is assigned -> 409 Conflict.
	if rec := env.doJSON(t, http.MethodDelete, "/v1/admin/roles/"+firstRoleID, aliceToken, nil); rec.Code != http.StatusConflict {
		t.Fatalf("deleting in-use role status=%d, want 409", rec.Code)
	}

	// Alice cannot modify SA or peer admin Bob.
	if rec := env.doJSON(t, http.MethodPatch, "/v1/admin/users/"+bobID, aliceToken, map[string]any{"disabled": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("alice disabling peer A bob status=%d, want 403", rec.Code)
	}

	// SA cannot disable or demote the last active SA.
	if rec := env.doJSON(t, http.MethodPatch, "/v1/admin/users/"+store.DefaultAdminUserID, env.saToken, map[string]any{"disabled": true}); rec.Code != http.StatusConflict {
		t.Fatalf("disabling last active SA status=%d, want 409", rec.Code)
	}
	if rec := env.doJSON(t, http.MethodPatch, "/v1/admin/users/"+store.DefaultAdminUserID, env.saToken, map[string]any{"roleId": store.PresetRoleAdmin}); rec.Code != http.StatusConflict {
		t.Fatalf("demoting last active SA status=%d, want 409", rec.Code)
	}
}

func TestProfilesAndEncryptedCredentialVaultBoundary(t *testing.T) {
	t.Parallel()

	// 1. Without POLYGLOT_VAULT_KEY: remote_node works, api_key returns 503 (never stores plaintext).
	envNoVault := newTestEnv(t, false)
	recProf := envNoVault.doJSON(t, http.MethodPost, "/v1/profiles", envNoVault.saToken, map[string]any{
		"name":             "Dev",
		"isDefault":        true,
		"capabilityPolicy": store.CapabilityPolicy{AllowShell: true, AllowNetwork: true},
	})
	if recProf.Code != http.StatusCreated {
		t.Fatalf("create profile status=%d body=%s", recProf.Code, recProf.Body.String())
	}
	var profResp struct {
		Profile store.ProfileRecord `json:"profile"`
	}
	_ = json.Unmarshal(recProf.Body.Bytes(), &profResp)

	recRemote := envNoVault.doJSON(t, http.MethodPut, "/v1/profiles/"+profResp.Profile.ID+"/credentials/claude", envNoVault.saToken, map[string]any{
		"mode":   store.CredentialModeRemoteNode,
		"nodeId": "dev_local_desktop",
	})
	if recRemote.Code != http.StatusOK {
		t.Fatalf("remote_node without vault status=%d body=%s", recRemote.Code, recRemote.Body.String())
	}

	recNoVaultKey := envNoVault.doJSON(t, http.MethodPut, "/v1/profiles/"+profResp.Profile.ID+"/credentials/openai", envNoVault.saToken, map[string]any{
		"mode":   store.CredentialModeAPIKey,
		"secret": "sk-proj-secret-1234567890",
	})
	if recNoVaultKey.Code != http.StatusServiceUnavailable {
		t.Fatalf("api_key without vault status=%d, want 503", recNoVaultKey.Code)
	}

	// 2. With Vault enabled: api_key is AES-256-GCM sealed and never returned in plaintext over GET.
	envVault := newTestEnv(t, true)
	recP := envVault.doJSON(t, http.MethodPost, "/v1/profiles", envVault.saToken, map[string]any{
		"name":             "Work",
		"isDefault":        true,
		"capabilityPolicy": store.CapabilityPolicy{AllowShell: true, AllowNetwork: true},
	})
	var pResp struct {
		Profile store.ProfileRecord `json:"profile"`
	}
	_ = json.Unmarshal(recP.Body.Bytes(), &pResp)

	rawSecret := "sk-ant-api03-very-sensitive-key-9988"
	recPut := envVault.doJSON(t, http.MethodPut, "/v1/profiles/"+pResp.Profile.ID+"/credentials/anthropic", envVault.saToken, map[string]any{
		"mode":   store.CredentialModeAPIKey,
		"secret": rawSecret,
	})
	if recPut.Code != http.StatusOK {
		t.Fatalf("PUT api_key status=%d body=%s", recPut.Code, recPut.Body.String())
	}
	if strings.Contains(recPut.Body.String(), rawSecret) {
		t.Fatal("PUT response must never echo plaintext secret")
	}

	recGet := envVault.doJSON(t, http.MethodGet, "/v1/profiles/"+pResp.Profile.ID+"/credentials", envVault.saToken, nil)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET credentials status=%d body=%s", recGet.Code, recGet.Body.String())
	}
	if strings.Contains(recGet.Body.String(), rawSecret) || strings.Contains(recGet.Body.String(), "encryptedBlob") {
		t.Fatalf("GET credentials leaked secret or raw blob: %s", recGet.Body.String())
	}
	if !strings.Contains(recGet.Body.String(), `"masked":"sk-a...9988"`) {
		t.Fatalf("expected masked hint in GET credentials response: %s", recGet.Body.String())
	}

	// Verify stored ciphertext actually decrypts cleanly via vault.Open with bound AAD.
	stored, err := envVault.sq.ListCredentialBindings(context.Background(), pResp.Profile.ID)
	if err != nil || len(stored) != 1 {
		t.Fatalf("ListCredentialBindings = (%+v, %v)", stored, err)
	}
	opened, err := envVault.vault.Open(pResp.Profile.ID, "anthropic", stored[0].EncryptedBlob, stored[0].Nonce)
	if err != nil || string(opened) != rawSecret {
		t.Fatalf("vault.Open() = (%q, %v), want %q", string(opened), err, rawSecret)
	}

	// 3. Profile narrowing enforcement: a family member cannot create a profile with allowShell=true.
	recFamRole := envVault.doJSON(t, http.MethodPost, "/v1/admin/roles", envVault.saToken, map[string]any{
		"name":     "chat_only",
		"baseTier": store.TierM,
		"capabilityPolicy": store.CapabilityPolicy{
			AllowShell:   false,
			AllowNetwork: true,
		},
	})
	var famRoleOut struct {
		Role store.RoleRecord `json:"role"`
	}
	_ = json.Unmarshal(recFamRole.Body.Bytes(), &famRoleOut)

	recFamUser := envVault.doJSON(t, http.MethodPost, "/v1/admin/users", envVault.saToken, map[string]any{
		"username": "dad",
		"roleId":   famRoleOut.Role.ID,
	})
	var famUserOut struct {
		User store.UserRecord `json:"user"`
	}
	_ = json.Unmarshal(recFamUser.Body.Bytes(), &famUserOut)
	dadToken := envVault.issueTokenForUser(t, envVault.saToken, famUserOut.User.ID, "Dad Tablet")

	recWiden := envVault.doJSON(t, http.MethodPost, "/v1/profiles", dadToken, map[string]any{
		"name":             "Escalated",
		"capabilityPolicy": store.CapabilityPolicy{AllowShell: true, AllowNetwork: true},
	})
	if recWiden.Code != http.StatusForbidden {
		t.Fatalf("profile widening allowShell beyond role status=%d, want 403", recWiden.Code)
	}
}
