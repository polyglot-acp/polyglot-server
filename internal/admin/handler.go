package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/store"
	"github.com/polyglot-acp/polyglot-server/internal/vault"
)

// Handler serves single-organization SA/A/M RBAC, User, Role, Profile, and Credential APIs.
type Handler struct {
	authStore *auth.Store
	store     store.Store
	vault     *vault.Vault
	presets   store.PresetConfig
	now       func() time.Time
}

// NewHandler constructs an admin API Handler backed by authStore (whose Backend provides persistence)
// and an optional AES-256-GCM Vault (may be nil when POLYGLOT_VAULT_KEY is unset).
func NewHandler(authStore *auth.Store, credVault *vault.Vault) (*Handler, error) {
	if authStore == nil || authStore.Backend() == nil {
		return nil, fmt.Errorf("admin handler requires non-nil authStore with backend")
	}
	presets, err := store.LoadPresets()
	if err != nil {
		return nil, err
	}
	return &Handler{
		authStore: authStore,
		store:     authStore.Backend(),
		vault:     credVault,
		presets:   presets,
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// RegisterRoutes mounts all /v1/me, /v1/admin/*, and /v1/profiles/* routes on mux behind requireAuth.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, requireAuth func(http.Handler) http.Handler) {
	protect := func(fn func(http.ResponseWriter, *http.Request, callerContext)) http.Handler {
		return requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller, ok := h.resolveCaller(w, r)
			if !ok {
				return
			}
			fn(w, r, caller)
		}))
	}

	// Self-inspection & static preset metadata
	mux.Handle("GET /v1/me", protect(h.handleGetMe))
	mux.Handle("GET /v1/admin/presets", protect(h.handleGetPresets))

	// Roles (SA/A/M presets + bounded custom roles)
	mux.Handle("GET /v1/admin/roles", protect(h.handleListRoles))
	mux.Handle("POST /v1/admin/roles", protect(h.handleCreateRole))
	mux.Handle("PATCH /v1/admin/roles/{id}", protect(h.handleUpdateRole))
	mux.Handle("DELETE /v1/admin/roles/{id}", protect(h.handleDeleteRole))

	// Users & user-scoped pairing invitations
	mux.Handle("GET /v1/admin/users", protect(h.handleListUsers))
	mux.Handle("POST /v1/admin/users", protect(h.handleCreateUser))
	mux.Handle("PATCH /v1/admin/users/{id}", protect(h.handleUpdateUser))
	mux.Handle("POST /v1/admin/users/{id}/pairing-codes", protect(h.handleMintUserPairingCode))

	// Devices
	mux.Handle("GET /v1/admin/devices", protect(h.handleListDevices))
	mux.Handle("POST /v1/admin/devices/{id}/revoke", protect(h.handleRevokeDevice))

	// Profiles & encrypted Credential Bindings
	mux.Handle("GET /v1/profiles", protect(h.handleListProfiles))
	mux.Handle("POST /v1/profiles", protect(h.handleCreateProfile))
	mux.Handle("PATCH /v1/profiles/{id}", protect(h.handleUpdateProfile))
	mux.Handle("DELETE /v1/profiles/{id}", protect(h.handleDeleteProfile))
	mux.Handle("GET /v1/profiles/{id}/credentials", protect(h.handleListCredentials))
	mux.Handle("PUT /v1/profiles/{id}/credentials/{providerId}", protect(h.handlePutCredential))
	mux.Handle("DELETE /v1/profiles/{id}/credentials/{providerId}", protect(h.handleDeleteCredential))
}

type callerContext struct {
	Device auth.DeviceRecord
	User   store.UserRecord
	Role   store.RoleRecord
}

func (c callerContext) isSA() bool {
	return c.Role.BaseTier == store.TierSA
}

func (c callerContext) isA() bool {
	return c.Role.BaseTier == store.TierA
}

func (h *Handler) resolveCaller(w http.ResponseWriter, r *http.Request) (callerContext, bool) {
	dev, ok := auth.DeviceFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return callerContext{}, false
	}

	userID := strings.TrimSpace(dev.UserID)
	if userID == "" {
		userID = store.DefaultAdminUserID
	}

	user, err := h.store.GetUser(r.Context(), userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "Device user account not found")
			return callerContext{}, false
		}
		writeError(w, http.StatusInternalServerError, "Failed to resolve caller account")
		return callerContext{}, false
	}
	if user.IsDisabled() {
		writeError(w, http.StatusForbidden, "User account is disabled")
		return callerContext{}, false
	}

	role, err := h.store.GetRole(r.Context(), user.RoleID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to resolve caller role")
		return callerContext{}, false
	}

	return callerContext{
		Device: dev,
		User:   user,
		Role:   role,
	}, true
}

func (h *Handler) canManageUser(ctx context.Context, caller callerContext, target store.UserRecord) (bool, error) {
	if caller.isSA() {
		return true, nil
	}
	if !caller.isA() || !caller.Role.HasPermission(store.PermUsersManageM) {
		return false, nil
	}
	targetRole, err := h.store.GetRole(ctx, target.RoleID)
	if err != nil {
		return false, err
	}
	return targetRole.BaseTier == store.TierM, nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "Expected JSON object body")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "Expected JSON object body")
			return false
		}
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

func writeStoreError(w http.ResponseWriter, err error, fallbackMsg string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "Resource not found")
	case errors.Is(err, store.ErrUnsupported):
		writeError(w, http.StatusNotImplemented, err.Error())
	case errors.Is(err, store.ErrRoleInUse), errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrPrivilegeEscalation), errors.Is(err, store.ErrQuotaExceeded):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, vault.ErrVaultUnconfigured):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, fallbackMsg)
	}
}

func randomID(prefix string) (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}
