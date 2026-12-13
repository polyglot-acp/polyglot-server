package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
)

type credTestEnv struct {
	sq        *db.SQLiteStore
	authStore *auth.Store
	vault     *Vault
	service   *Service
	mux       *http.ServeMux
	saToken   string
}

func newCredTestEnv(t *testing.T, withVault bool) *credTestEnv {
	t.Helper()
	ctx := context.Background()

	sq, err := db.OpenSQLite(ctx, filepath.Join(t.TempDir(), "polyglot.db"), db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	t.Cleanup(func() { _ = sq.Close() })

	authStore, err := auth.OpenWithBackend(sq)
	if err != nil {
		t.Fatalf("OpenWithBackend() error = %v", err)
	}

	var v *Vault
	if withVault {
		v, err = NewVault(bytes.Repeat([]byte{0x5a}, MasterKeyBytes), 1)
		if err != nil {
			t.Fatalf("NewVault() error = %v", err)
		}
	}

	svc, err := New(Deps{AuthStore: authStore, Vault: v})
	if err != nil {
		t.Fatalf("credentials.New() error = %v", err)
	}
	adminH, err := auth.NewAdminHandler(authStore, svc.VaultConfigured)
	if err != nil {
		t.Fatalf("auth.NewAdminHandler() error = %v", err)
	}

	mux := http.NewServeMux()
	requireAuth := auth.RequireBearer(authStore)
	adminH.RegisterRoutes(mux, requireAuth)
	svc.RegisterRoutes(mux, requireAuth)

	code, err := authStore.GeneratePairingCodeForUser(time.Minute, "sa-bootstrap", db.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser() error = %v", err)
	}
	_, saToken, err := authStore.RedeemPairingCode(code.Code, "SA Workstation", auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode() error = %v", err)
	}

	return &credTestEnv{
		sq:        sq,
		authStore: authStore,
		vault:     v,
		service:   svc,
		mux:       mux,
		saToken:   saToken,
	}
}

func (e *credTestEnv) doJSON(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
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

func TestProfilesVaultBoundaryAndResolution(t *testing.T) {
	t.Parallel()

	// 1. Without POLYGLOT_VAULT_KEY: remote_node works, api_key returns 503.
	envNoVault := newCredTestEnv(t, false)
	recProf := envNoVault.doJSON(t, http.MethodPost, "/v1/profiles", envNoVault.saToken, map[string]any{
		"name":             "Dev",
		"isDefault":        true,
		"capabilityPolicy": db.CapabilityPolicy{AllowShell: true, AllowNetwork: true},
	})
	if recProf.Code != http.StatusCreated {
		t.Fatalf("create profile status=%d body=%s", recProf.Code, recProf.Body.String())
	}
	var profResp struct {
		Profile db.ProfileRecord `json:"profile"`
	}
	_ = json.Unmarshal(recProf.Body.Bytes(), &profResp)

	recRemote := envNoVault.doJSON(t, http.MethodPut, "/v1/profiles/"+profResp.Profile.ID+"/credentials/claude", envNoVault.saToken, map[string]any{
		"mode":   db.CredentialModeRemoteNode,
		"nodeId": "dev_local_desktop",
	})
	if recRemote.Code != http.StatusOK {
		t.Fatalf("remote_node without vault status=%d body=%s", recRemote.Code, recRemote.Body.String())
	}

	recNoVaultKey := envNoVault.doJSON(t, http.MethodPut, "/v1/profiles/"+profResp.Profile.ID+"/credentials/openai", envNoVault.saToken, map[string]any{
		"mode":   db.CredentialModeAPIKey,
		"secret": "sk-proj-secret-1234567890",
	})
	if recNoVaultKey.Code != http.StatusServiceUnavailable {
		t.Fatalf("api_key without vault status=%d, want 503", recNoVaultKey.Code)
	}

	// 2. With Vault enabled: api_key seals cleanly, masks on GET, and decrypts via DecryptDirectAPIKey.
	envVault := newCredTestEnv(t, true)
	recP := envVault.doJSON(t, http.MethodPost, "/v1/profiles", envVault.saToken, map[string]any{
		"name":             "Work",
		"isDefault":        true,
		"capabilityPolicy": db.CapabilityPolicy{AllowShell: true, AllowNetwork: true},
	})
	var pResp struct {
		Profile db.ProfileRecord `json:"profile"`
	}
	_ = json.Unmarshal(recP.Body.Bytes(), &pResp)

	rawSecret := "sk-ant-api03-very-sensitive-key-9988"
	recPut := envVault.doJSON(t, http.MethodPut, "/v1/profiles/"+pResp.Profile.ID+"/credentials/anthropic", envVault.saToken, map[string]any{
		"mode":   db.CredentialModeAPIKey,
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

	// Verify Service.DecryptDirectAPIKey returns plaintext & rejects oauth_home.
	gotKey, _, err := envVault.service.DecryptDirectAPIKey(context.Background(), pResp.Profile.ID, "anthropic", nil)
	if err != nil || gotKey != rawSecret {
		t.Fatalf("DecryptDirectAPIKey() = (%q, %v), want %q", gotKey, err, rawSecret)
	}

	_ = envVault.doJSON(t, http.MethodPut, "/v1/profiles/"+pResp.Profile.ID+"/credentials/codex", envVault.saToken, map[string]any{
		"mode":   db.CredentialModeOAuthHome,
		"secret": "oauth-bundle-blob",
	})
	if _, _, err := envVault.service.DecryptDirectAPIKey(context.Background(), pResp.Profile.ID, "codex", nil); !errors.Is(err, ErrNonAPIKeyBinding) {
		t.Fatalf("DecryptDirectAPIKey(oauth_home) err = %v, want ErrNonAPIKeyBinding", err)
	}

	// 3. Profile narrowing enforcement: M-tier member cannot widen allowShell beyond role ceiling.
	recFamRole := envVault.doJSON(t, http.MethodPost, "/v1/admin/roles", envVault.saToken, map[string]any{
		"name":     "chat_only",
		"baseTier": db.TierM,
		"capabilityPolicy": db.CapabilityPolicy{
			AllowShell:   false,
			AllowNetwork: true,
		},
	})
	var famRoleOut struct {
		Role db.RoleRecord `json:"role"`
	}
	_ = json.Unmarshal(recFamRole.Body.Bytes(), &famRoleOut)

	recFamUser := envVault.doJSON(t, http.MethodPost, "/v1/admin/users", envVault.saToken, map[string]any{
		"username": "dad",
		"roleId":   famRoleOut.Role.ID,
	})
	var famUserOut struct {
		User db.UserRecord `json:"user"`
	}
	_ = json.Unmarshal(recFamUser.Body.Bytes(), &famUserOut)

	recCode := envVault.doJSON(t, http.MethodPost, "/v1/admin/users/"+famUserOut.User.ID+"/pairing-codes", envVault.saToken, map[string]any{
		"ttlSeconds": 120,
	})
	var codeOut struct {
		PairingCode string `json:"pairingCode"`
	}
	_ = json.Unmarshal(recCode.Body.Bytes(), &codeOut)
	_, dadToken, _ := envVault.authStore.RedeemPairingCode(codeOut.PairingCode, "Dad Tablet", auth.RoleClient)

	recWiden := envVault.doJSON(t, http.MethodPost, "/v1/profiles", dadToken, map[string]any{
		"name":             "Escalated",
		"capabilityPolicy": db.CapabilityPolicy{AllowShell: true, AllowNetwork: true},
	})
	if recWiden.Code != http.StatusForbidden {
		t.Fatalf("profile widening allowShell beyond role status=%d, want 403", recWiden.Code)
	}
}
