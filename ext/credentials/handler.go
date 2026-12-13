package credentials

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
)

func parseCredPageParams(r *http.Request) (limit, offset int) {
	limit = 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > 500 {
		limit = 500
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			offset = v
		}
	}
	return limit, offset
}

var (
	// ErrMissingAPIKey is returned when no provider credential binding exists for the profile.
	ErrMissingAPIKey = errors.New("official provider API key is required")
	// ErrNonAPIKeyBinding is returned when attempting direct API decryption on oauth_home or remote_node credentials.
	ErrNonAPIKeyBinding = errors.New("credential binding mode is not an official api_key")
)

// Deps supplies Core dependencies to the BYOK credentials extension via plain Go constructor DI.
type Deps struct {
	AuthStore *auth.Store
	Vault     *Vault
	Now       func() time.Time
}

// ResolvedBinding is the normalized non-secret view of a credential binding returned to callers.
type ResolvedBinding struct {
	ID         string
	ProfileID  string
	ProviderID string
	Mode       string
	NodeID     string
	BaseURL    string
	Ref        string
}

// Service owns BYOK Profiles, AES-256-GCM encrypted provider bindings, REST endpoints (/v1/profiles*),
// and narrow runtime credential resolution for execution extensions (injected via DI in main.go).
type Service struct {
	authStore *auth.Store
	store     db.Store
	vault     *Vault
	now       func() time.Time
}

// New constructs a credentials Service from explicit Core dependencies.
func New(deps Deps) (*Service, error) {
	if deps.AuthStore == nil || deps.AuthStore.Backend() == nil {
		return nil, fmt.Errorf("credentials service requires non-nil AuthStore with db backend")
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		authStore: deps.AuthStore,
		store:     deps.AuthStore.Backend(),
		vault:     deps.Vault,
		now:       nowFn,
	}, nil
}

// VaultConfigured reports whether an AES-256-GCM master key (POLYGLOT_VAULT_KEY) is active.
func (s *Service) VaultConfigured() bool {
	return s != nil && s.vault != nil
}

// FindBinding locates the credential binding for (profileID, providerID), honoring optional canonical alias matching.
func (s *Service) FindBinding(
	ctx context.Context,
	profileID string,
	providerID string,
	canonical func(string) string,
) (ResolvedBinding, bool, error) {
	rec, found, err := s.findRawBinding(ctx, profileID, providerID, canonical)
	if err != nil || !found {
		return ResolvedBinding{}, false, err
	}
	return ResolvedBinding{
		ID:         rec.ID,
		ProfileID:  rec.ProfileID,
		ProviderID: rec.ProviderID,
		Mode:       rec.Mode,
		NodeID:     extractMetaString(rec.MetaJSON, "nodeId"),
		BaseURL:    extractMetaString(rec.MetaJSON, "baseUrl"),
		Ref:        "profiles/" + rec.ProfileID + "/credentials/" + rec.ProviderID,
	}, true, nil
}

// DecryptDirectAPIKey decrypts an official api_key binding strictly in memory, rejecting
// consumer oauth_home and remote_node bindings per ADR 0003.
func (s *Service) DecryptDirectAPIKey(
	ctx context.Context,
	profileID string,
	providerID string,
	canonical func(string) string,
) (apiKey string, baseURL string, err error) {
	ctx, span := otel.Tracer("polyglot-server/credentials").Start(ctx, "credentials.decrypt_api_key")
	span.SetAttributes(attribute.String("provider.id", strings.ToLower(strings.TrimSpace(providerID))))
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	rec, found, err := s.findRawBinding(ctx, profileID, providerID, canonical)
	if err != nil {
		return "", "", err
	}
	if !found {
		return "", "", ErrMissingAPIKey
	}
	span.SetAttributes(attribute.String("credential.mode", rec.Mode))
	if rec.Mode == db.CredentialModeOAuthHome {
		return "", "", fmt.Errorf("%w: oauth_home credentials are prohibited on sandbox-free direct track", ErrNonAPIKeyBinding)
	}
	if rec.Mode != db.CredentialModeAPIKey {
		return "", "", fmt.Errorf("%w: got mode %q", ErrNonAPIKeyBinding, rec.Mode)
	}
	if s.vault == nil {
		return "", "", ErrVaultUnconfigured
	}
	plaintext, err := s.vault.Open(rec.ProfileID, rec.ProviderID, rec.EncryptedBlob, rec.Nonce)
	if err != nil {
		return "", "", fmt.Errorf("decrypt provider api_key: %w", err)
	}
	return strings.TrimSpace(string(plaintext)), extractMetaString(rec.MetaJSON, "baseUrl"), nil
}

func (s *Service) findRawBinding(
	ctx context.Context,
	profileID string,
	providerID string,
	canonical func(string) string,
) (db.CredentialBindingRecord, bool, error) {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" || s.store == nil || s.store.Driver() == db.DriverFile {
		return db.CredentialBindingRecord{}, false, nil
	}
	bindings, err := s.store.ListCredentialBindings(ctx, profileID)
	if err != nil {
		return db.CredentialBindingRecord{}, false, err
	}
	targetCanon := strings.ToLower(strings.TrimSpace(providerID))
	if canonical != nil {
		targetCanon = canonical(providerID)
	}
	for _, b := range bindings {
		bCanon := strings.ToLower(strings.TrimSpace(b.ProviderID))
		if canonical != nil {
			bCanon = canonical(b.ProviderID)
		}
		if strings.EqualFold(b.ProviderID, providerID) || bCanon == targetCanon {
			return b, true, nil
		}
	}
	return db.CredentialBindingRecord{}, false, nil
}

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

func toCredentialView(rec db.CredentialBindingRecord) CredentialBindingView {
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
	UserID           string              `json:"userId"`
	Name             string              `json:"name"`
	IsDefault        bool                `json:"isDefault"`
	CapabilityPolicy db.CapabilityPolicy `json:"capabilityPolicy"`
}

type updateProfileRequest struct {
	Name             *string              `json:"name"`
	IsDefault        *bool                `json:"isDefault"`
	CapabilityPolicy *db.CapabilityPolicy `json:"capabilityPolicy"`
}

type putCredentialRequest struct {
	Mode   string         `json:"mode"`
	Secret string         `json:"secret"`
	NodeID string         `json:"nodeId"`
	Meta   map[string]any `json:"meta"`
}

// RegisterRoutes mounts /v1/profiles* and /v1/profiles/{id}/credentials* behind requireAuth.
func (s *Service) RegisterRoutes(mux *http.ServeMux, requireAuth func(http.Handler) http.Handler) {
	protect := func(fn func(http.ResponseWriter, *http.Request, auth.Caller)) http.Handler {
		return requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller, status, errMsg := auth.ResolveCaller(r.Context(), s.authStore)
			if errMsg != "" {
				writeError(w, status, errMsg)
				return
			}
			fn(w, r, caller)
		}))
	}

	mux.Handle("GET /v1/profiles", protect(s.handleListProfiles))
	mux.Handle("POST /v1/profiles", protect(s.handleCreateProfile))
	mux.Handle("PATCH /v1/profiles/{id}", protect(s.handleUpdateProfile))
	mux.Handle("DELETE /v1/profiles/{id}", protect(s.handleDeleteProfile))
	mux.Handle("GET /v1/profiles/{id}/credentials", protect(s.handleListCredentials))
	mux.Handle("PUT /v1/profiles/{id}/credentials/{providerId}", protect(s.handlePutCredential))
	mux.Handle("DELETE /v1/profiles/{id}/credentials/{providerId}", protect(s.handleDeleteCredential))
}

func (s *Service) handleListProfiles(w http.ResponseWriter, r *http.Request, caller auth.Caller) {
	targetUserID := strings.TrimSpace(r.URL.Query().Get("userId"))
	if targetUserID == "" {
		targetUserID = caller.User.ID
	}
	if targetUserID != caller.User.ID {
		targetUser, err := s.store.GetUser(r.Context(), targetUserID)
		if err != nil {
			writeStoreError(w, err, "Failed to load target user")
			return
		}
		allowed, err := auth.CanManageUser(r.Context(), s.store, caller, targetUser)
		if err != nil || !allowed {
			writeError(w, http.StatusForbidden, "Insufficient permissions to view this user's profiles")
			return
		}
	}

	profiles, err := s.store.ListProfiles(r.Context(), targetUserID)
	if err != nil {
		writeStoreError(w, err, "Failed to list profiles")
		return
	}
	limit, offset := parseCredPageParams(r)
	total := len(profiles)
	var page []db.ProfileRecord
	end := total
	if offset >= total {
		page = []db.ProfileRecord{}
	} else {
		end = offset + limit
		if end > total {
			end = total
		}
		page = profiles[offset:end]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"profiles":   page,
		"totalCount": total,
		"limit":      limit,
		"offset":     offset,
		"hasMore":    end < total,
		"nextOffset": end,
	})
}

func (s *Service) handleCreateProfile(w http.ResponseWriter, r *http.Request, caller auth.Caller) {
	var req createProfileRequest
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		writeError(w, http.StatusBadRequest, "Profile name must be 1..64 characters")
		return
	}

	owner, ownerRole, ok := s.resolveProfileOwner(w, r.Context(), caller, req.UserID)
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
	now := s.now()
	prof := db.ProfileRecord{
		ID:               profID,
		UserID:           owner.ID,
		Name:             name,
		IsDefault:        req.IsDefault,
		CapabilityPolicy: req.CapabilityPolicy,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := s.store.UpsertProfile(r.Context(), prof); err != nil {
		writeStoreError(w, err, "Failed to create profile")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":      true,
		"profile": prof,
	})
}

func (s *Service) handleUpdateProfile(w http.ResponseWriter, r *http.Request, caller auth.Caller) {
	profID := strings.TrimSpace(r.PathValue("id"))
	existing, ownerRole, ok := s.loadAuthorizedProfile(w, r.Context(), caller, profID)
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
	updated.UpdatedAt = s.now()

	if err := s.store.UpsertProfile(r.Context(), updated); err != nil {
		writeStoreError(w, err, "Failed to update profile")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"profile": updated,
	})
}

func (s *Service) handleDeleteProfile(w http.ResponseWriter, r *http.Request, caller auth.Caller) {
	profID := strings.TrimSpace(r.PathValue("id"))
	if _, _, ok := s.loadAuthorizedProfile(w, r.Context(), caller, profID); !ok {
		return
	}
	if err := s.store.DeleteProfile(r.Context(), profID); err != nil {
		writeStoreError(w, err, "Failed to delete profile")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": profID,
	})
}

func (s *Service) handleListCredentials(w http.ResponseWriter, r *http.Request, caller auth.Caller) {
	profID := strings.TrimSpace(r.PathValue("id"))
	if _, _, ok := s.loadAuthorizedProfile(w, r.Context(), caller, profID); !ok {
		return
	}
	bindings, err := s.store.ListCredentialBindings(r.Context(), profID)
	if err != nil {
		writeStoreError(w, err, "Failed to list credentials")
		return
	}
	views := make([]CredentialBindingView, 0, len(bindings))
	for _, b := range bindings {
		views = append(views, toCredentialView(b))
	}
	limit, offset := parseCredPageParams(r)
	total := len(views)
	var page []CredentialBindingView
	end := total
	if offset >= total {
		page = []CredentialBindingView{}
	} else {
		end = offset + limit
		if end > total {
			end = total
		}
		page = views[offset:end]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"credentials": page,
		"totalCount":  total,
		"limit":       limit,
		"offset":      offset,
		"hasMore":     end < total,
		"nextOffset":  end,
	})
}

func (s *Service) handlePutCredential(w http.ResponseWriter, r *http.Request, caller auth.Caller) {
	profID := strings.TrimSpace(r.PathValue("id"))
	providerID := strings.ToLower(strings.TrimSpace(r.PathValue("providerId")))
	if providerID == "" || len(providerID) > 64 {
		writeError(w, http.StatusBadRequest, "providerId must be 1..64 characters")
		return
	}

	if _, _, ok := s.loadAuthorizedProfile(w, r.Context(), caller, profID); !ok {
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
	case db.CredentialModeRemoteNode:
		nodeID := strings.TrimSpace(req.NodeID)
		if nodeID == "" {
			writeError(w, http.StatusBadRequest, "remote_node mode requires nodeId")
			return
		}
		metaMap["nodeId"] = nodeID
	case db.CredentialModeAPIKey, db.CredentialModeOAuthHome:
		secret := strings.TrimSpace(req.Secret)
		if secret == "" {
			writeError(w, http.StatusBadRequest, mode+" mode requires non-empty secret")
			return
		}
		_, sealSpan := otel.Tracer("polyglot-server/credentials").Start(r.Context(), "credentials.vault_seal")
		sealSpan.SetAttributes(
			attribute.String("provider.id", providerID),
			attribute.String("credential.mode", mode),
		)
		ct, iv, kv, err := s.vault.Seal(profID, providerID, []byte(secret))
		if err != nil {
			sealSpan.RecordError(err)
			sealSpan.SetStatus(codes.Error, "vault seal failed")
			sealSpan.End()
			writeStoreError(w, err, "Failed to encrypt credential")
			return
		}
		sealSpan.End()
		encryptedBlob = ct
		nonce = iv
		keyVersion = kv
		if mode == db.CredentialModeAPIKey {
			metaMap["masked"] = MaskSecret(secret)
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

	existingList, err := s.store.ListCredentialBindings(r.Context(), profID)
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
	now := s.now()
	if bindingID == "" {
		bindingID, err = randomID("cred_")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to generate credential id")
			return
		}
		createdAt = now
	}

	rec := db.CredentialBindingRecord{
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
	if err := s.store.UpsertCredentialBinding(r.Context(), rec); err != nil {
		writeStoreError(w, err, "Failed to save credential binding")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"credential": toCredentialView(rec),
	})
}

func (s *Service) handleDeleteCredential(w http.ResponseWriter, r *http.Request, caller auth.Caller) {
	profID := strings.TrimSpace(r.PathValue("id"))
	providerID := strings.ToLower(strings.TrimSpace(r.PathValue("providerId")))
	if _, _, ok := s.loadAuthorizedProfile(w, r.Context(), caller, profID); !ok {
		return
	}
	existingList, err := s.store.ListCredentialBindings(r.Context(), profID)
	if err != nil {
		writeStoreError(w, err, "Failed to list credentials")
		return
	}
	for _, b := range existingList {
		if strings.EqualFold(b.ProviderID, providerID) {
			if err := s.store.DeleteCredentialBinding(r.Context(), b.ID); err != nil {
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

func (s *Service) resolveProfileOwner(
	w http.ResponseWriter,
	ctx context.Context,
	caller auth.Caller,
	requestedUserID string,
) (db.UserRecord, db.RoleRecord, bool) {
	targetID := strings.TrimSpace(requestedUserID)
	if targetID == "" || targetID == caller.User.ID {
		return caller.User, caller.Role, true
	}
	owner, err := s.store.GetUser(ctx, targetID)
	if err != nil {
		writeStoreError(w, err, "Target user not found")
		return db.UserRecord{}, db.RoleRecord{}, false
	}
	allowed, err := auth.CanManageUser(ctx, s.store, caller, owner)
	if err != nil || !allowed {
		writeError(w, http.StatusForbidden, "Insufficient permissions to manage profiles for this user")
		return db.UserRecord{}, db.RoleRecord{}, false
	}
	ownerRole, err := s.store.GetRole(ctx, owner.RoleID)
	if err != nil {
		writeStoreError(w, err, "Failed to resolve owner role")
		return db.UserRecord{}, db.RoleRecord{}, false
	}
	return owner, ownerRole, true
}

func (s *Service) loadAuthorizedProfile(
	w http.ResponseWriter,
	ctx context.Context,
	caller auth.Caller,
	profileID string,
) (db.ProfileRecord, db.RoleRecord, bool) {
	prof, err := s.store.GetProfile(ctx, profileID)
	if err != nil {
		writeStoreError(w, err, "Profile not found")
		return db.ProfileRecord{}, db.RoleRecord{}, false
	}
	if prof.UserID == caller.User.ID {
		return prof, caller.Role, true
	}
	owner, err := s.store.GetUser(ctx, prof.UserID)
	if err != nil {
		writeError(w, http.StatusForbidden, "Insufficient permissions to access profile")
		return db.ProfileRecord{}, db.RoleRecord{}, false
	}
	allowed, err := auth.CanManageUser(ctx, s.store, caller, owner)
	if err != nil || !allowed {
		writeError(w, http.StatusForbidden, "Insufficient permissions to access profile")
		return db.ProfileRecord{}, db.RoleRecord{}, false
	}
	ownerRole, err := s.store.GetRole(ctx, owner.RoleID)
	if err != nil {
		writeStoreError(w, err, "Failed to resolve profile owner role")
		return db.ProfileRecord{}, db.RoleRecord{}, false
	}
	return prof, ownerRole, true
}

func extractMetaString(raw json.RawMessage, key string) string {
	if len(raw) == 0 {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	if val, ok := obj[key].(string); ok {
		return strings.TrimSpace(val)
	}
	return ""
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
	case errors.Is(err, db.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, db.ErrPrivilegeEscalation):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrVaultUnconfigured):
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
