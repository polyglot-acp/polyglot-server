package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/store"
)

// DeviceView omits TokenHash so secret hashes are never serialized in REST APIs.
type DeviceView struct {
	ID         string     `json:"id"`
	UserID     string     `json:"userId,omitempty"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastSeenAt *time.Time `json:"lastSeenAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

func toDeviceView(d store.DeviceRecord) DeviceView {
	return DeviceView{
		ID:         d.ID,
		UserID:     d.UserID,
		Name:       d.Name,
		Role:       d.Role,
		CreatedAt:  d.CreatedAt,
		LastSeenAt: d.LastSeenAt,
		RevokedAt:  d.RevokedAt,
	}
}

type createUserRequest struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	RoleID      string `json:"roleId"`
}

type updateUserRequest struct {
	DisplayName *string `json:"displayName"`
	RoleID      *string `json:"roleId"`
	Disabled    *bool   `json:"disabled"`
}

type mintUserPairingRequest struct {
	TTLSeconds int    `json:"ttlSeconds"`
	Label      string `json:"label"`
}

func (h *Handler) handleGetMe(w http.ResponseWriter, _ *http.Request, caller callerContext) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"user":            caller.User,
		"role":            caller.Role,
		"device":          toDeviceView(caller.Device),
		"quotas":          h.presets.Quotas,
		"storageDriver":   h.store.Driver(),
		"vaultConfigured": h.vault != nil,
	})
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request, caller callerContext) {
	if !caller.isSA() && !caller.Role.HasPermission(store.PermUsersRead) {
		writeError(w, http.StatusForbidden, "Insufficient permissions to list users")
		return
	}
	users, err := h.store.ListUsers(r.Context())
	if err != nil {
		writeStoreError(w, err, "Failed to list users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"users": users,
	})
}

func (h *Handler) handleCreateUser(w http.ResponseWriter, r *http.Request, caller callerContext) {
	var req createUserRequest
	if !decodeJSON(w, r, 16<<10, &req) {
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || len(username) > 64 {
		writeError(w, http.StatusBadRequest, "username must be 1..64 characters")
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = username
	}
	roleID := strings.TrimSpace(req.RoleID)
	if roleID == "" {
		roleID = store.PresetRoleMember
	}

	targetRole, err := h.store.GetRole(r.Context(), roleID)
	if err != nil {
		writeStoreError(w, err, "Invalid roleId")
		return
	}
	if !h.canAssignRole(caller, targetRole) {
		writeError(w, http.StatusForbidden, "Insufficient permissions to assign target role")
		return
	}

	userID, err := randomID("usr_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to generate user id")
		return
	}
	now := h.now()
	user := store.UserRecord{
		ID:          userID,
		Username:    username,
		DisplayName: displayName,
		RoleID:      targetRole.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := h.store.UpsertUser(r.Context(), user); err != nil {
		writeStoreError(w, err, "Failed to create user")
		return
	}

	var defaultProfile *store.ProfileRecord
	if profID, err := randomID("prof_"); err == nil {
		prof := store.ProfileRecord{
			ID:               profID,
			UserID:           user.ID,
			Name:             "Default",
			IsDefault:        true,
			CapabilityPolicy: targetRole.CapabilityPolicy,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := h.store.UpsertProfile(r.Context(), prof); err == nil {
			defaultProfile = &prof
		}
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":             true,
		"user":           user,
		"defaultProfile": defaultProfile,
	})
}

func (h *Handler) handleUpdateUser(w http.ResponseWriter, r *http.Request, caller callerContext) {
	targetID := strings.TrimSpace(r.PathValue("id"))
	target, err := h.store.GetUser(r.Context(), targetID)
	if err != nil {
		writeStoreError(w, err, "Failed to load user")
		return
	}

	allowed, err := h.canManageUser(r.Context(), caller, target)
	if err != nil {
		writeStoreError(w, err, "Failed to evaluate user permissions")
		return
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "Insufficient permissions to modify this user")
		return
	}

	var req updateUserRequest
	if !decodeJSON(w, r, 16<<10, &req) {
		return
	}

	currentRole, err := h.store.GetRole(r.Context(), target.RoleID)
	if err != nil {
		writeStoreError(w, err, "Failed to load user's current role")
		return
	}

	updated := target
	nextRole := currentRole
	if req.DisplayName != nil {
		name := strings.TrimSpace(*req.DisplayName)
		if name == "" || len(name) > 128 {
			writeError(w, http.StatusBadRequest, "displayName must be 1..128 characters")
			return
		}
		updated.DisplayName = name
	}
	if req.RoleID != nil && strings.TrimSpace(*req.RoleID) != target.RoleID {
		candidateRole, err := h.store.GetRole(r.Context(), strings.TrimSpace(*req.RoleID))
		if err != nil {
			writeStoreError(w, err, "Invalid roleId")
			return
		}
		if !h.canAssignRole(caller, candidateRole) {
			writeError(w, http.StatusForbidden, "Insufficient permissions to assign target role")
			return
		}
		updated.RoleID = candidateRole.ID
		nextRole = candidateRole
	}
	if req.Disabled != nil {
		if *req.Disabled {
			if updated.DisabledAt == nil {
				ts := h.now()
				updated.DisabledAt = &ts
			}
		} else {
			updated.DisabledAt = nil
		}
	}

	// Guard against locking out the organization by disabling or demoting the last active SA.
	wasActiveSA := currentRole.BaseTier == store.TierSA && !target.IsDisabled()
	remainsActiveSA := nextRole.BaseTier == store.TierSA && !updated.IsDisabled()
	if wasActiveSA && !remainsActiveSA {
		otherSA, err := h.hasAnotherActiveSA(r.Context(), target.ID)
		if err != nil {
			writeStoreError(w, err, "Failed to verify active super admins")
			return
		}
		if !otherSA {
			writeError(w, http.StatusConflict, "Cannot disable or demote the last active super admin")
			return
		}
	}

	updated.UpdatedAt = h.now()
	if err := h.store.UpsertUser(r.Context(), updated); err != nil {
		writeStoreError(w, err, "Failed to update user")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"user": updated,
	})
}

func (h *Handler) handleMintUserPairingCode(w http.ResponseWriter, r *http.Request, caller callerContext) {
	targetID := strings.TrimSpace(r.PathValue("id"))
	target, err := h.store.GetUser(r.Context(), targetID)
	if err != nil {
		writeStoreError(w, err, "Failed to load target user")
		return
	}
	if target.IsDisabled() {
		writeError(w, http.StatusBadRequest, "Cannot mint pairing code for a disabled user")
		return
	}

	if target.ID != caller.User.ID {
		allowed, err := h.canManageUser(r.Context(), caller, target)
		if err != nil {
			writeStoreError(w, err, "Failed to evaluate user permissions")
			return
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "Insufficient permissions to invite devices for this user")
			return
		}
	}

	var req mintUserPairingRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "Expected JSON object body")
			return
		}
	}
	ttl := auth.DefaultPairingTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
		if ttl < 30*time.Second {
			ttl = 30 * time.Second
		}
		if ttl > 24*time.Hour {
			ttl = 24 * time.Hour
		}
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "invite:" + target.Username
	}

	code, err := h.authStore.GeneratePairingCodeForUser(ttl, label, target.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to generate pairing code")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":          true,
		"pairingCode": code.Code,
		"expiresAt":   code.ExpiresAt.UTC().Format(time.RFC3339),
		"label":       code.Label,
		"userId":      target.ID,
	})
}

func (h *Handler) handleListDevices(w http.ResponseWriter, r *http.Request, caller callerContext) {
	if !caller.isSA() && !caller.Role.HasPermission(store.PermUsersRead) {
		writeError(w, http.StatusForbidden, "Insufficient permissions to list devices")
		return
	}
	devices, err := h.store.ListDevices(r.Context())
	if err != nil {
		writeStoreError(w, err, "Failed to list devices")
		return
	}
	views := make([]DeviceView, 0, len(devices))
	for _, d := range devices {
		views = append(views, toDeviceView(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"devices": views,
	})
}

func (h *Handler) handleRevokeDevice(w http.ResponseWriter, r *http.Request, caller callerContext) {
	deviceID := strings.TrimSpace(r.PathValue("id"))
	dev, err := h.store.GetDevice(r.Context(), deviceID)
	if err != nil {
		writeStoreError(w, err, "Failed to load device")
		return
	}

	if dev.UserID != caller.User.ID && !caller.isSA() {
		ownerID := dev.UserID
		if ownerID == "" {
			ownerID = store.DefaultAdminUserID
		}
		owner, err := h.store.GetUser(r.Context(), ownerID)
		if err != nil {
			writeError(w, http.StatusForbidden, "Insufficient permissions to revoke device")
			return
		}
		allowed, err := h.canManageUser(r.Context(), caller, owner)
		if err != nil || !allowed {
			writeError(w, http.StatusForbidden, "Insufficient permissions to revoke device")
			return
		}
	}

	if err := h.authStore.RevokeDevice(deviceID); err != nil {
		if errors.Is(err, auth.ErrDeviceNotFound) {
			writeError(w, http.StatusNotFound, "Device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to revoke device")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"deviceId": deviceID,
		"revoked":  true,
	})
}

func (h *Handler) canAssignRole(caller callerContext, targetRole store.RoleRecord) bool {
	if caller.isSA() {
		switch targetRole.BaseTier {
		case store.TierSA:
			return caller.Role.HasPermission(store.PermSystemManage)
		case store.TierA:
			return caller.Role.HasPermission(store.PermUsersManageA)
		case store.TierM:
			return caller.Role.HasPermission(store.PermUsersManageM)
		}
		return false
	}
	if caller.isA() {
		return targetRole.BaseTier == store.TierM && caller.Role.HasPermission(store.PermUsersManageM)
	}
	return false
}

func (h *Handler) hasAnotherActiveSA(ctx context.Context, excludeUserID string) (bool, error) {
	users, err := h.store.ListUsers(ctx)
	if err != nil {
		return false, err
	}
	roles, err := h.store.ListRoles(ctx)
	if err != nil {
		return false, err
	}
	tierByRole := make(map[string]string, len(roles))
	for _, r := range roles {
		tierByRole[r.ID] = r.BaseTier
	}
	for _, u := range users {
		if u.ID == excludeUserID || u.IsDisabled() {
			continue
		}
		if tierByRole[u.RoleID] == store.TierSA {
			return true, nil
		}
	}
	return false, nil
}
