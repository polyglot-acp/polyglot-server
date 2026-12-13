package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/store"
	"github.com/polyglot-acp/polyglot-server/internal/vault"
)

// CredentialBindingView never exposes ciphertext, nonces, or plaintext secrets over REST APIs.
type CredentialBindingView struct {
	ID         string          `json:"id"`
	ProfileID  string          `json:"profileId"`
	ProviderID string          `json:"providerId"`
	Mode       string          `json:"mode"`
	KeyVersion int             `json:"keyVersion"`
	HasSecret  bool            `json:"hasSecret"`
	Meta       json.RawMessage `json:"meta,omitempty"`
	CreatedAt  time.Time       `json:"createdAt"`
	UpdatedAt  time.Time       `json:"updatedAt"`
}

func toCredentialView(rec store.CredentialBindingRecord) CredentialBindingView {
	return CredentialBindingView{
		ID:         rec.ID,
		ProfileID:  rec.ProfileID,
		ProviderID: rec.ProviderID,
		Mode:       rec.Mode,
		KeyVersion: rec.KeyVersion,
		HasSecret:  len(rec.EncryptedBlob) > 0,
		Meta:       rec.MetaJSON,
		CreatedAt:  rec.CreatedAt,
		UpdatedAt:  rec.UpdatedAt,
	}
}

type createProfileRequest struct {
	UserID           string                 `json:"userId"`
	Name             string                 `json:"name"`
	IsDefault        bool                   `json:"isDefault"`
	CapabilityPolicy store.CapabilityPolicy `json:"capabilityPolicy"`
}

type updateProfileRequest struct {
	Name             *string                 `json:"name"`
	IsDefault        *bool                   `json:"isDefault"`
	CapabilityPolicy *store.CapabilityPolicy `json:"capabilityPolicy"`
}

type putCredentialRequest struct {
	Mode   string         `json:"mode"`
	Secret string         `json:"secret"`
	NodeID string         `json:"nodeId"`
	Meta   map[string]any `json:"meta"`
}

func (h *Handler) handleListProfiles(w http.ResponseWriter, r *http.Request, caller callerContext) {
	targetUserID := strings.TrimSpace(r.URL.Query().Get("userId"))
	if targetUserID == "" {
		targetUserID = caller.User.ID
	}
	if targetUserID != caller.User.ID {
		targetUser, err := h.store.GetUser(r.Context(), targetUserID)
		if err != nil {
			writeStoreError(w, err, "Failed to load target user")
			return
		}
		allowed, err := h.canManageUser(r.Context(), caller, targetUser)
		if err != nil || !allowed {
			writeError(w, http.StatusForbidden, "Insufficient permissions to view this user's profiles")
			return
		}
	}

	profiles, err := h.store.ListProfiles(r.Context(), targetUserID)
	if err != nil {
		writeStoreError(w, err, "Failed to list profiles")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"profiles": profiles,
	})
}

func (h *Handler) handleCreateProfile(w http.ResponseWriter, r *http.Request, caller callerContext) {
	var req createProfileRequest
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		writeError(w, http.StatusBadRequest, "Profile name must be 1..64 characters")
		return
	}

	owner, ownerRole, ok := h.resolveProfileOwner(w, r.Context(), caller, req.UserID)
	if !ok {
		return
	}

	if err := req.CapabilityPolicy.IsSubsetOf(ownerRole.CapabilityPolicy); err != nil {
		writeStoreError(w, err, "Profile capability policy exceeds user role ceiling")
		return
	}

	profID, err := randomID("prof_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to generate profile id")
		return
	}
	now := h.now()
	prof := store.ProfileRecord{
		ID:               profID,
		UserID:           owner.ID,
		Name:             name,
		IsDefault:        req.IsDefault,
		CapabilityPolicy: req.CapabilityPolicy,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := h.store.UpsertProfile(r.Context(), prof); err != nil {
		writeStoreError(w, err, "Failed to create profile")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":      true,
		"profile": prof,
	})
}

func (h *Handler) handleUpdateProfile(w http.ResponseWriter, r *http.Request, caller callerContext) {
	profID := strings.TrimSpace(r.PathValue("id"))
	existing, ownerRole, ok := h.loadAuthorizedProfile(w, r.Context(), caller, profID)
	if !ok {
		return
	}

	var req updateProfileRequest
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}

	updated := existing
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" || len(name) > 64 {
			writeError(w, http.StatusBadRequest, "Profile name must be 1..64 characters")
			return
		}
		updated.Name = name
	}
	if req.IsDefault != nil {
		updated.IsDefault = *req.IsDefault
	}
	if req.CapabilityPolicy != nil {
		if err := req.CapabilityPolicy.IsSubsetOf(ownerRole.CapabilityPolicy); err != nil {
			writeStoreError(w, err, "Profile capability policy exceeds user role ceiling")
			return
		}
		updated.CapabilityPolicy = *req.CapabilityPolicy
	}
	updated.UpdatedAt = h.now()

	if err := h.store.UpsertProfile(r.Context(), updated); err != nil {
		writeStoreError(w, err, "Failed to update profile")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"profile": updated,
	})
}

func (h *Handler) handleDeleteProfile(w http.ResponseWriter, r *http.Request, caller callerContext) {
	profID := strings.TrimSpace(r.PathValue("id"))
	if _, _, ok := h.loadAuthorizedProfile(w, r.Context(), caller, profID); !ok {
		return
	}
	if err := h.store.DeleteProfile(r.Context(), profID); err != nil {
		writeStoreError(w, err, "Failed to delete profile")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": profID,
	})
}

func (h *Handler) handleListCredentials(w http.ResponseWriter, r *http.Request, caller callerContext) {
	profID := strings.TrimSpace(r.PathValue("id"))
	if _, _, ok := h.loadAuthorizedProfile(w, r.Context(), caller, profID); !ok {
		return
	}
	bindings, err := h.store.ListCredentialBindings(r.Context(), profID)
	if err != nil {
		writeStoreError(w, err, "Failed to list credentials")
		return
	}
	views := make([]CredentialBindingView, 0, len(bindings))
	for _, b := range bindings {
		views = append(views, toCredentialView(b))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"credentials": views,
	})
}

func (h *Handler) handlePutCredential(w http.ResponseWriter, r *http.Request, caller callerContext) {
	profID := strings.TrimSpace(r.PathValue("id"))
	providerID := strings.ToLower(strings.TrimSpace(r.PathValue("providerId")))
	if providerID == "" || len(providerID) > 64 {
		writeError(w, http.StatusBadRequest, "providerId must be 1..64 characters")
		return
	}

	if _, _, ok := h.loadAuthorizedProfile(w, r.Context(), caller, profID); !ok {
		return
	}

	var req putCredentialRequest
	if !decodeJSON(w, r, 64<<10, &req) {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))

	metaMap := make(map[string]any)
	for k, v := range req.Meta {
		metaMap[k] = v
	}

	var (
		encryptedBlob []byte
		nonce         []byte
		keyVersion    = 1
	)

	switch mode {
	case store.CredentialModeRemoteNode:
		nodeID := strings.TrimSpace(req.NodeID)
		if nodeID == "" {
			writeError(w, http.StatusBadRequest, "remote_node mode requires nodeId")
			return
		}
		metaMap["nodeId"] = nodeID
	case store.CredentialModeAPIKey, store.CredentialModeOAuthHome:
		secret := strings.TrimSpace(req.Secret)
		if secret == "" {
			writeError(w, http.StatusBadRequest, mode+" mode requires non-empty secret")
			return
		}
		ct, iv, kv, err := h.vault.Seal(profID, providerID, []byte(secret))
		if err != nil {
			writeStoreError(w, err, "Failed to encrypt credential")
			return
		}
		encryptedBlob = ct
		nonce = iv
		keyVersion = kv
		if mode == store.CredentialModeAPIKey {
			metaMap["masked"] = vault.MaskSecret(secret)
		} else {
			metaMap["format"] = "oauth_home_bundle"
		}
	default:
		writeError(w, http.StatusBadRequest, "Invalid credential mode (expected remote_node, oauth_home, or api_key)")
		return
	}

	metaBytes, err := json.Marshal(metaMap)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid meta object")
		return
	}

	// Preserve existing ID if replacing the same (profileId, providerId) binding.
	existingList, err := h.store.ListCredentialBindings(r.Context(), profID)
	if err != nil {
		writeStoreError(w, err, "Failed to inspect existing credentials")
		return
	}
	bindingID := ""
	var createdAt time.Time
	for _, b := range existingList {
		if strings.EqualFold(b.ProviderID, providerID) {
			bindingID = b.ID
			createdAt = b.CreatedAt
			break
		}
	}
	now := h.now()
	if bindingID == "" {
		bindingID, err = randomID("cred_")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to generate credential id")
			return
		}
		createdAt = now
	}

	rec := store.CredentialBindingRecord{
		ID:            bindingID,
		ProfileID:     profID,
		ProviderID:    providerID,
		Mode:          mode,
		EncryptedBlob: encryptedBlob,
		Nonce:         nonce,
		KeyVersion:    keyVersion,
		MetaJSON:      metaBytes,
		CreatedAt:     createdAt,
		UpdatedAt:     now,
	}
	if err := h.store.UpsertCredentialBinding(r.Context(), rec); err != nil {
		writeStoreError(w, err, "Failed to save credential binding")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"credential": toCredentialView(rec),
	})
}

func (h *Handler) handleDeleteCredential(w http.ResponseWriter, r *http.Request, caller callerContext) {
	profID := strings.TrimSpace(r.PathValue("id"))
	providerID := strings.ToLower(strings.TrimSpace(r.PathValue("providerId")))
	if _, _, ok := h.loadAuthorizedProfile(w, r.Context(), caller, profID); !ok {
		return
	}
	existingList, err := h.store.ListCredentialBindings(r.Context(), profID)
	if err != nil {
		writeStoreError(w, err, "Failed to list credentials")
		return
	}
	for _, b := range existingList {
		if strings.EqualFold(b.ProviderID, providerID) {
			if err := h.store.DeleteCredentialBinding(r.Context(), b.ID); err != nil {
				writeStoreError(w, err, "Failed to delete credential")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         true,
				"deleted":    b.ID,
				"providerId": providerID,
			})
			return
		}
	}
	writeError(w, http.StatusNotFound, "Credential binding not found")
}

func (h *Handler) resolveProfileOwner(
	w http.ResponseWriter,
	ctx context.Context,
	caller callerContext,
	requestedUserID string,
) (store.UserRecord, store.RoleRecord, bool) {
	targetID := strings.TrimSpace(requestedUserID)
	if targetID == "" || targetID == caller.User.ID {
		return caller.User, caller.Role, true
	}
	owner, err := h.store.GetUser(ctx, targetID)
	if err != nil {
		writeStoreError(w, err, "Target user not found")
		return store.UserRecord{}, store.RoleRecord{}, false
	}
	allowed, err := h.canManageUser(ctx, caller, owner)
	if err != nil || !allowed {
		writeError(w, http.StatusForbidden, "Insufficient permissions to manage profiles for this user")
		return store.UserRecord{}, store.RoleRecord{}, false
	}
	ownerRole, err := h.store.GetRole(ctx, owner.RoleID)
	if err != nil {
		writeStoreError(w, err, "Failed to resolve owner role")
		return store.UserRecord{}, store.RoleRecord{}, false
	}
	return owner, ownerRole, true
}

func (h *Handler) loadAuthorizedProfile(
	w http.ResponseWriter,
	ctx context.Context,
	caller callerContext,
	profileID string,
) (store.ProfileRecord, store.RoleRecord, bool) {
	prof, err := h.store.GetProfile(ctx, profileID)
	if err != nil {
		writeStoreError(w, err, "Profile not found")
		return store.ProfileRecord{}, store.RoleRecord{}, false
	}
	if prof.UserID == caller.User.ID {
		return prof, caller.Role, true
	}
	owner, err := h.store.GetUser(ctx, prof.UserID)
	if err != nil {
		writeError(w, http.StatusForbidden, "Insufficient permissions to access profile")
		return store.ProfileRecord{}, store.RoleRecord{}, false
	}
	allowed, err := h.canManageUser(ctx, caller, owner)
	if err != nil || !allowed {
		writeError(w, http.StatusForbidden, "Insufficient permissions to access profile")
		return store.ProfileRecord{}, store.RoleRecord{}, false
	}
	ownerRole, err := h.store.GetRole(ctx, owner.RoleID)
	if err != nil {
		writeStoreError(w, err, "Failed to resolve profile owner role")
		return store.ProfileRecord{}, store.RoleRecord{}, false
	}
	return prof, ownerRole, true
}
