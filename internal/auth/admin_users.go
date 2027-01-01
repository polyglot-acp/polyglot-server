package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/db"
)

const (
	defaultAdminPageLimit = 100
	maxAdminPageLimit     = 500
)

func parseAdminPageParams(r *http.Request) (limit, offset int) {
	limit = defaultAdminPageLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > maxAdminPageLimit {
		limit = maxAdminPageLimit
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			offset = v
		}
	}
	return limit, offset
}

func paginateSlice[T any](items []T, limit, offset int) (page []T, total int, hasMore bool, nextOffset int) {
	total = len(items)
	if offset >= total {
		return []T{}, total, false, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return items[offset:end], total, end < total, end
}

// DeviceView omits TokenHash so secret hashes are never serialized in REST APIs.
type DeviceView struct {
	ID                  string     `json:"id"`
	UserID              string     `json:"userId,omitempty"`
	Name                string     `json:"name"`
	Role                string     `json:"role"`
	PeerPublicKey       string     `json:"peerPublicKey,omitempty"`
	PeerCertFingerprint string     `json:"peerCertFingerprint,omitempty"`
	CreatedAt           time.Time  `json:"createdAt"`
	LastSeenAt          *time.Time `json:"lastSeenAt,omitempty"`
	RevokedAt           *time.Time `json:"revokedAt,omitempty"`
}

func toDeviceView(d db.DeviceRecord) DeviceView {
	return DeviceView{
		ID:                  d.ID,
		UserID:              d.UserID,
		Name:                d.Name,
		Role:                d.Role,
		PeerPublicKey:       d.PeerPublicKey,
		PeerCertFingerprint: d.PeerCertFingerprint,
		CreatedAt:           d.CreatedAt,
		LastSeenAt:          d.LastSeenAt,
		RevokedAt:           d.RevokedAt,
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

func (h *AdminHandler) handleGetMe(w http.ResponseWriter, _ *http.Request, caller Caller) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"user":            caller.User,
		"role":            caller.Role,
		"device":          toDeviceView(caller.Device),
		"quotas":          h.presets.Quotas,
		"storageDriver":   h.db.Driver(),
		"vaultConfigured": h.isVaultConfigured(),
	})
}

func (h *AdminHandler) handleListUsers(w http.ResponseWriter, r *http.Request, caller Caller) {
	if !caller.IsSA() && !caller.Role.HasPermission(db.PermUsersRead) {
		writeError(w, http.StatusForbidden, "Insufficient permissions to list users")
		return
	}
	users, err := h.db.ListUsers(r.Context())
	if err != nil {
		writeStoreError(w, err, "Failed to list users")
		return
	}
	limit, offset := parseAdminPageParams(r)
	page, total, hasMore, nextOffset := paginateSlice(users, limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"users":      page,
		"totalCount": total,
		"limit":      limit,
		"offset":     offset,
		"hasMore":    hasMore,
		"nextOffset": nextOffset,
	})
}

func (h *AdminHandler) handleCreateUser(w http.ResponseWriter, r *http.Request, caller Caller) {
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
		roleID = db.PresetRoleMember
	}

	targetRole, err := h.db.GetRole(r.Context(), roleID)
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
	user := db.UserRecord{
		ID:          userID,
		Username:    username,
		DisplayName: displayName,
		RoleID:      targetRole.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := h.db.UpsertUser(r.Context(), user); err != nil {
		writeStoreError(w, err, "Failed to create user")
		return
	}

	var defaultProfile *db.ProfileRecord
	if profID, err := randomID("prof_"); err == nil {
		prof := db.ProfileRecord{
			ID:               profID,
			UserID:           user.ID,
			Name:             "Default",
			IsDefault:        true,
			CapabilityPolicy: targetRole.CapabilityPolicy,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := h.db.UpsertProfile(r.Context(), prof); err == nil {
			defaultProfile = &prof
		}
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":             true,
		"user":           user,
		"defaultProfile": defaultProfile,
	})
}

func (h *AdminHandler) handleUpdateUser(w http.ResponseWriter, r *http.Request, caller Caller) {
	targetID := strings.TrimSpace(r.PathValue("id"))
	target, err := h.db.GetUser(r.Context(), targetID)
	if err != nil {
		writeStoreError(w, err, "Failed to load user")
		return
	}

	allowed, err := CanManageUser(r.Context(), h.db, caller, target)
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

	currentRole, err := h.db.GetRole(r.Context(), target.RoleID)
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
		candidateRole, err := h.db.GetRole(r.Context(), strings.TrimSpace(*req.RoleID))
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
	wasActiveSA := currentRole.BaseTier == db.TierSA && !target.IsDisabled()
	remainsActiveSA := nextRole.BaseTier == db.TierSA && !updated.IsDisabled()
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
	if err := h.db.UpsertUser(r.Context(), updated); err != nil {
		writeStoreError(w, err, "Failed to update user")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"user": updated,
	})
}

func (h *AdminHandler) handleMintUserPairingCode(w http.ResponseWriter, r *http.Request, caller Caller) {
	targetID := strings.TrimSpace(r.PathValue("id"))
	target, err := h.db.GetUser(r.Context(), targetID)
	if err != nil {
		writeStoreError(w, err, "Failed to load target user")
		return
	}
	if target.IsDisabled() {
		writeError(w, http.StatusBadRequest, "Cannot mint pairing code for a disabled user")
		return
	}

	if target.ID != caller.User.ID {
		allowed, err := CanManageUser(r.Context(), h.db, caller, target)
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
	ttl := DefaultPairingTTL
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

func (h *AdminHandler) handleListDevices(w http.ResponseWriter, r *http.Request, caller Caller) {
	if !caller.IsSA() && !caller.Role.HasPermission(db.PermUsersRead) {
		writeError(w, http.StatusForbidden, "Insufficient permissions to list devices")
		return
	}
	devices, err := h.db.ListDevices(r.Context())
	if err != nil {
		writeStoreError(w, err, "Failed to list devices")
		return
	}
	views := make([]DeviceView, 0, len(devices))
	for _, d := range devices {
		views = append(views, toDeviceView(d))
	}
	limit, offset := parseAdminPageParams(r)
	page, total, hasMore, nextOffset := paginateSlice(views, limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"devices":    page,
		"totalCount": total,
		"limit":      limit,
		"offset":     offset,
		"hasMore":    hasMore,
		"nextOffset": nextOffset,
	})
}

func (h *AdminHandler) handleRevokeDevice(w http.ResponseWriter, r *http.Request, caller Caller) {
	deviceID := strings.TrimSpace(r.PathValue("id"))
	dev, err := h.db.GetDevice(r.Context(), deviceID)
	if err != nil {
		writeStoreError(w, err, "Failed to load device")
		return
	}

	if dev.UserID != caller.User.ID && !caller.IsSA() {
		ownerID := dev.UserID
		if ownerID == "" {
			ownerID = db.DefaultAdminUserID
		}
		owner, err := h.db.GetUser(r.Context(), ownerID)
		if err != nil {
			writeError(w, http.StatusForbidden, "Insufficient permissions to revoke device")
			return
		}
		allowed, err := CanManageUser(r.Context(), h.db, caller, owner)
		if err != nil || !allowed {
			writeError(w, http.StatusForbidden, "Insufficient permissions to revoke device")
			return
		}
	}

	if err := h.authStore.RevokeDevice(deviceID); err != nil {
		if errors.Is(err, ErrDeviceNotFound) {
			writeError(w, http.StatusNotFound, "Device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to revoke device")
		return
	}
	if h.onDeviceRevoked != nil {
		h.onDeviceRevoked(deviceID)
	} else if h.onPeerKeyUpdate != nil {
		h.onPeerKeyUpdate(deviceID, "")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"deviceId": deviceID,
		"revoked":  true,
	})
}

func (h *AdminHandler) canAssignRole(caller Caller, targetRole db.RoleRecord) bool {
	if caller.IsSA() {
		switch targetRole.BaseTier {
		case db.TierSA:
			return caller.Role.HasPermission(db.PermSystemManage)
		case db.TierA:
			return caller.Role.HasPermission(db.PermUsersManageA)
		case db.TierM:
			return caller.Role.HasPermission(db.PermUsersManageM)
		}
		return false
	}
	if caller.IsA() {
		return targetRole.BaseTier == db.TierM && caller.Role.HasPermission(db.PermUsersManageM)
	}
	return false
}

func (h *AdminHandler) hasAnotherActiveSA(ctx context.Context, excludeUserID string) (bool, error) {
	users, err := h.db.ListUsers(ctx)
	if err != nil {
		return false, err
	}
	roles, err := h.db.ListRoles(ctx)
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
		if tierByRole[u.RoleID] == db.TierSA {
			return true, nil
		}
	}
	return false, nil
}
