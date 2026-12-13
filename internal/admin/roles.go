package admin

import (
	"net/http"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/store"
)

type createRoleRequest struct {
	Name             string                 `json:"name"`
	BaseTier         string                 `json:"baseTier"`
	Permissions      []string               `json:"permissions"`
	CapabilityPolicy store.CapabilityPolicy `json:"capabilityPolicy"`
}

type updateRoleRequest struct {
	Name             *string                 `json:"name"`
	Permissions      *[]string               `json:"permissions"`
	CapabilityPolicy *store.CapabilityPolicy `json:"capabilityPolicy"`
}

func (h *Handler) handleGetPresets(w http.ResponseWriter, _ *http.Request, _ callerContext) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"version":          h.presets.Version,
		"quotas":           h.presets.Quotas,
		"adminPermissions": h.presets.AdminPermissions,
		"presets":          h.presets.Presets,
	})
}

func (h *Handler) handleListRoles(w http.ResponseWriter, r *http.Request, caller callerContext) {
	if !caller.isSA() && !caller.Role.HasPermission(store.PermUsersRead) && !caller.Role.HasPermission(store.PermRolesManageM) {
		writeError(w, http.StatusForbidden, "Insufficient permissions to list roles")
		return
	}
	roles, err := h.store.ListRoles(r.Context())
	if err != nil {
		writeStoreError(w, err, "Failed to list roles")
		return
	}
	counts, err := h.store.CountCustomMRoles(r.Context(), caller.User.ID)
	if err != nil {
		writeStoreError(w, err, "Failed to count custom roles")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"roles":             roles,
		"quotas":            h.presets.Quotas,
		"customMRoleCounts": counts,
	})
}

func (h *Handler) handleCreateRole(w http.ResponseWriter, r *http.Request, caller callerContext) {
	var req createRoleRequest
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		writeError(w, http.StatusBadRequest, "Role name must be 1..64 characters")
		return
	}
	tier := strings.ToUpper(strings.TrimSpace(req.BaseTier))
	if tier == "" {
		tier = store.TierM
	}

	roleID, err := randomID("role_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to generate role id")
		return
	}
	now := h.now()
	perms := req.Permissions
	if perms == nil {
		perms = []string{}
	}

	candidate := store.RoleRecord{
		ID:               roleID,
		Name:             name,
		BaseTier:         tier,
		IsPreset:         false,
		CreatedByUserID:  caller.User.ID,
		Permissions:      perms,
		CapabilityPolicy: req.CapabilityPolicy,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	if err := store.ValidateCustomRoleMutation(caller.Role, candidate); err != nil {
		writeStoreError(w, err, "Invalid role definition")
		return
	}

	// Enforce strict custom M-tier quotas for A-tier organization admins (SA is exempt).
	if caller.isA() {
		counts, err := h.store.CountCustomMRoles(r.Context(), caller.User.ID)
		if err != nil {
			writeStoreError(w, err, "Failed to evaluate custom role quota")
			return
		}
		if counts.ByCreator >= h.presets.Quotas.MaxCustomMRolesPerAdmin {
			writeError(w, http.StatusForbidden, "Custom M-tier role quota per admin exceeded")
			return
		}
		if counts.OrgTotal >= h.presets.Quotas.MaxCustomMRolesOrgTotal {
			writeError(w, http.StatusForbidden, "Organization-wide custom M-tier role quota exceeded")
			return
		}
	}

	if err := h.store.UpsertRole(r.Context(), candidate); err != nil {
		writeStoreError(w, err, "Failed to create role")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":   true,
		"role": candidate,
	})
}

func (h *Handler) handleUpdateRole(w http.ResponseWriter, r *http.Request, caller callerContext) {
	roleID := strings.TrimSpace(r.PathValue("id"))
	existing, err := h.store.GetRole(r.Context(), roleID)
	if err != nil {
		writeStoreError(w, err, "Failed to load role")
		return
	}
	if existing.IsPreset {
		writeError(w, http.StatusForbidden, "Built-in preset roles cannot be modified")
		return
	}
	if !caller.isSA() {
		if !caller.isA() || !caller.Role.HasPermission(store.PermRolesManageM) || existing.BaseTier != store.TierM || existing.CreatedByUserID != caller.User.ID {
			writeError(w, http.StatusForbidden, "Insufficient permissions to modify this role")
			return
		}
	}

	var req updateRoleRequest
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}

	updated := existing
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" || len(name) > 64 {
			writeError(w, http.StatusBadRequest, "Role name must be 1..64 characters")
			return
		}
		updated.Name = name
	}
	if req.Permissions != nil {
		updated.Permissions = *req.Permissions
	}
	if req.CapabilityPolicy != nil {
		updated.CapabilityPolicy = *req.CapabilityPolicy
	}
	updated.UpdatedAt = h.now()

	if err := store.ValidateCustomRoleMutation(caller.Role, updated); err != nil {
		writeStoreError(w, err, "Invalid role update")
		return
	}

	if err := h.store.UpsertRole(r.Context(), updated); err != nil {
		writeStoreError(w, err, "Failed to update role")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"role": updated,
	})
}

func (h *Handler) handleDeleteRole(w http.ResponseWriter, r *http.Request, caller callerContext) {
	roleID := strings.TrimSpace(r.PathValue("id"))
	existing, err := h.store.GetRole(r.Context(), roleID)
	if err != nil {
		writeStoreError(w, err, "Failed to load role")
		return
	}
	if existing.IsPreset {
		writeError(w, http.StatusForbidden, "Built-in preset roles cannot be deleted")
		return
	}
	if !caller.isSA() {
		if !caller.isA() || !caller.Role.HasPermission(store.PermRolesManageM) || existing.BaseTier != store.TierM || existing.CreatedByUserID != caller.User.ID {
			writeError(w, http.StatusForbidden, "Insufficient permissions to delete this role")
			return
		}
	}

	if err := h.store.DeleteRole(r.Context(), roleID); err != nil {
		writeStoreError(w, err, "Failed to delete role")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": roleID,
	})
}
