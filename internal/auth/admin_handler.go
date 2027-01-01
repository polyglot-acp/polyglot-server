package auth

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

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/polyglot-acp/polyglot-server/internal/db"
)

// Caller represents a resolved authenticated caller (Device + User + Role).
type Caller struct {
	Device DeviceRecord
	User   db.UserRecord
	Role   db.RoleRecord
	Multi  bool // true on multi-user DB drivers (e.g. sqlite); false on single-operator file store
}

// IsSA reports whether the caller holds the Super Account (SA) tier.
func (c Caller) IsSA() bool {
	return c.Role.BaseTier == db.TierSA
}

// IsA reports whether the caller holds the Organization Admin (A) tier.
func (c Caller) IsA() bool {
	return c.Role.BaseTier == db.TierA
}

// ResolveCaller resolves the authenticated DeviceRecord in ctx into a full Caller
// (Device + User + Role). On single-operator file-backed stores without user/role tables,
// it synthesizes the default SA caller cleanly.
func ResolveCaller(ctx context.Context, authStore *Store) (Caller, int, string) {
	ctx, span := otel.Tracer("polyglot-server/auth").Start(ctx, "auth.resolve_caller")
	defer span.End()

	dev, ok := DeviceFromContext(ctx)
	if !ok {
		span.SetStatus(codes.Error, "missing device in context")
		return Caller{}, http.StatusUnauthorized, "Unauthorized"
	}

	backend := authStore.Backend()
	if backend == nil || backend.Driver() == db.DriverFile {
		presets, _ := db.LoadPresets()
		var saRole db.RoleRecord
		for _, p := range presets.Presets {
			if p.BaseTier == db.TierSA {
				saRole = p
				break
			}
		}
		userID := strings.TrimSpace(dev.UserID)
		if userID == "" {
			userID = db.DefaultAdminUserID
		}
		span.SetAttributes(
			attribute.Bool("auth.multi_user", false),
			attribute.String("auth.base_tier", string(saRole.BaseTier)),
		)
		return Caller{
			Device: dev,
			User:   db.UserRecord{ID: userID, Username: db.DefaultAdminUsername, RoleID: db.PresetRoleSA},
			Role:   saRole,
			Multi:  false,
		}, http.StatusOK, ""
	}

	userID := strings.TrimSpace(dev.UserID)
	if userID == "" {
		userID = db.DefaultAdminUserID
	}
	user, err := backend.GetUser(ctx, userID)
	if err != nil {
		span.RecordError(err)
		if errors.Is(err, db.ErrNotFound) {
			span.SetStatus(codes.Error, "user not found")
			return Caller{}, http.StatusForbidden, "Device user account not found"
		}
		span.SetStatus(codes.Error, "failed to load user")
		return Caller{}, http.StatusInternalServerError, "Failed to resolve caller account"
	}
	if user.IsDisabled() {
		span.SetStatus(codes.Error, "user disabled")
		return Caller{}, http.StatusForbidden, "User account is disabled"
	}
	role, err := backend.GetRole(ctx, user.RoleID)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "failed to load role")
		return Caller{}, http.StatusInternalServerError, "Failed to resolve caller role"
	}
	span.SetAttributes(
		attribute.Bool("auth.multi_user", true),
		attribute.String("auth.base_tier", string(role.BaseTier)),
	)
	return Caller{
		Device: dev,
		User:   user,
		Role:   role,
		Multi:  true,
	}, http.StatusOK, ""
}

// CanManageUser reports whether caller is authorized to manage target under the frozen SA/A/M hierarchy.
func CanManageUser(ctx context.Context, st db.Store, caller Caller, target db.UserRecord) (bool, error) {
	if caller.IsSA() {
		return true, nil
	}
	if !caller.IsA() || !caller.Role.HasPermission(db.PermUsersManageM) {
		return false, nil
	}
	targetRole, err := st.GetRole(ctx, target.RoleID)
	if err != nil {
		return false, err
	}
	return targetRole.BaseTier == db.TierM, nil
}

// AdminHandler serves the frozen Core identity & hierarchical RBAC/ABAC REST APIs:
// /v1/me, /v1/admin/presets, /v1/admin/roles*, /v1/admin/users*, and /v1/admin/devices*.
type AdminHandler struct {
	authStore       *Store
	db              db.Store
	vaultConfigured func() bool
	onPeerKeyUpdate func(deviceID, peerPublicKey string)
	onDeviceRevoked func(deviceID string)
	presets         db.PresetConfig
	now             func() time.Time
}

// SetOnPeerKeyUpdated registers an optional callback invoked after a device
// successfully registers or rotates its Ed25519 peer public key (outside store locks).
func (h *AdminHandler) SetOnPeerKeyUpdated(fn func(deviceID, peerPublicKey string)) {
	h.onPeerKeyUpdate = fn
}

// SetOnDeviceRevoked registers an optional callback invoked after a device is
// revoked (outside store locks) so the live Hub can immediately clear peer keys,
// broadcast updated presence, and terminate active WebSocket connections.
func (h *AdminHandler) SetOnDeviceRevoked(fn func(deviceID string)) {
	h.onDeviceRevoked = fn
}

// NewAdminHandler constructs a Core identity/RBAC AdminHandler.
// vaultConfigured is an optional DI callback reporting whether the credentials extension
// has an active master key (keeps internal/auth decoupled from ext/credentials).
func NewAdminHandler(authStore *Store, vaultConfigured func() bool) (*AdminHandler, error) {
	if authStore == nil || authStore.Backend() == nil {
		return nil, fmt.Errorf("admin handler requires non-nil authStore with backend")
	}
	presets, err := db.LoadPresets()
	if err != nil {
		return nil, err
	}
	return &AdminHandler{
		authStore:       authStore,
		db:              authStore.Backend(),
		vaultConfigured: vaultConfigured,
		presets:         presets,
		now:             func() time.Time { return time.Now().UTC() },
	}, nil
}

func (h *AdminHandler) isVaultConfigured() bool {
	return h.vaultConfigured != nil && h.vaultConfigured()
}

// RegisterRoutes mounts /v1/me and /v1/admin/* identity & RBAC endpoints behind requireAuth.
func (h *AdminHandler) RegisterRoutes(mux interface {
	Handle(string, http.Handler)
}, requireAuth func(http.Handler) http.Handler) {
	protect := func(fn func(http.ResponseWriter, *http.Request, Caller)) http.Handler {
		return requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller, status, errMsg := ResolveCaller(r.Context(), h.authStore)
			if errMsg != "" {
				writeError(w, status, errMsg)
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
	mux.Handle("PUT /v1/devices/me/peer-key", protect(h.handleUpdateMyPeerKey))
	mux.Handle("GET /v1/devices/trusted-peers", protect(h.handleListTrustedPeers))
	mux.Handle("GET /v1/admin/devices", protect(h.handleListDevices))
	mux.Handle("POST /v1/admin/devices/{id}/revoke", protect(h.handleRevokeDevice))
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
	case errors.Is(err, db.ErrNotFound):
		writeError(w, http.StatusNotFound, "Resource not found")
	case errors.Is(err, db.ErrUnsupported):
		writeError(w, http.StatusNotImplemented, err.Error())
	case errors.Is(err, db.ErrRoleInUse), errors.Is(err, db.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, db.ErrPrivilegeEscalation), errors.Is(err, db.ErrQuotaExceeded):
		writeError(w, http.StatusForbidden, err.Error())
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
