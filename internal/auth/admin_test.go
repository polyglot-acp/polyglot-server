package auth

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

	"github.com/polyglot-acp/polyglot-server/internal/db"
)

type adminTestEnv struct {
	sq        *db.SQLiteStore
	authStore *Store
	mux       *http.ServeMux
	saToken   string
}

func newAdminTestEnv(t *testing.T) *adminTestEnv {
	t.Helper()
	ctx := context.Background()

	sq, err := db.OpenSQLite(ctx, filepath.Join(t.TempDir(), "polyglot.db"), db.SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	t.Cleanup(func() { _ = sq.Close() })

	authStore, err := OpenWithBackend(sq)
	if err != nil {
		t.Fatalf("OpenWithBackend() error = %v", err)
	}

	handler, err := NewAdminHandler(authStore, func() bool { return true })
	if err != nil {
		t.Fatalf("NewAdminHandler() error = %v", err)
	}

	mux := http.NewServeMux()
	handler.RegisterRoutes(mux, RequireBearer(authStore))

	code, err := authStore.GeneratePairingCodeForUser(time.Minute, "sa-bootstrap", db.DefaultAdminUserID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser(SA) error = %v", err)
	}
	_, saToken, err := authStore.RedeemPairingCode(code.Code, "SA Workstation", RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode(SA) error = %v", err)
	}

	return &adminTestEnv{
		sq:        sq,
		authStore: authStore,
		mux:       mux,
		saToken:   saToken,
	}
}

func (e *adminTestEnv) doJSON(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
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

func (e *adminTestEnv) issueTokenForUser(t *testing.T, inviterToken, userID, deviceName string) string {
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
	_, token, err := e.authStore.RedeemPairingCode(resp.PairingCode, deviceName, RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode(%s) error = %v", userID, err)
	}
	return token
}

func TestHierarchicalRBACQuotasOwnershipAndLastSAProtection(t *testing.T) {
	t.Parallel()
	env := newAdminTestEnv(t)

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
			User db.UserRecord `json:"user"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.User.ID
	}

	aliceID := createUser(env.saToken, "alice", db.PresetRoleAdmin)
	bobID := createUser(env.saToken, "bob", db.PresetRoleAdmin)
	aliceToken := env.issueTokenForUser(t, env.saToken, aliceID, "Alice Laptop")
	bobToken := env.issueTokenForUser(t, env.saToken, bobID, "Bob Laptop")

	// 2. A-tier Alice CANNOT create an A-tier role or escalate allowComputerUse beyond her own preset.
	recEscTier := env.doJSON(t, http.MethodPost, "/v1/admin/roles", aliceToken, map[string]any{
		"name":        "rogue_admin",
		"baseTier":    db.TierA,
		"permissions": []string{db.PermUsersRead},
	})
	if recEscTier.Code != http.StatusForbidden {
		t.Fatalf("A creating A-tier role status=%d, want 403", recEscTier.Code)
	}

	recEscCap := env.doJSON(t, http.MethodPost, "/v1/admin/roles", aliceToken, map[string]any{
		"name":     "rogue_member",
		"baseTier": db.TierM,
		"capabilityPolicy": db.CapabilityPolicy{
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
			"baseTier": db.TierM,
			"capabilityPolicy": db.CapabilityPolicy{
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
				Role db.RoleRecord `json:"role"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			firstRoleID = out.Role.ID
		}
	}

	rec6 := env.doJSON(t, http.MethodPost, "/v1/admin/roles", aliceToken, map[string]any{
		"name":     "family_6_over_quota",
		"baseTier": db.TierM,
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
	if rec := env.doJSON(t, http.MethodPatch, "/v1/admin/users/"+db.DefaultAdminUserID, env.saToken, map[string]any{"disabled": true}); rec.Code != http.StatusConflict {
		t.Fatalf("disabling last active SA status=%d, want 409", rec.Code)
	}
	if rec := env.doJSON(t, http.MethodPatch, "/v1/admin/users/"+db.DefaultAdminUserID, env.saToken, map[string]any{"roleId": db.PresetRoleAdmin}); rec.Code != http.StatusConflict {
		t.Fatalf("demoting last active SA status=%d, want 409", rec.Code)
	}
}
