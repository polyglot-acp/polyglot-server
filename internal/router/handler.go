package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/directllm"
	"github.com/polyglot-acp/polyglot-server/internal/launcher"
	"github.com/polyglot-acp/polyglot-server/internal/store"
	"github.com/polyglot-acp/polyglot-server/internal/vault"
)

// Handler exposes authenticated REST & SSE routes for dual-track cloud sessions
// (sandbox-free direct LLM turns + seamless track switching & upgrade).
type Handler struct {
	manager   *Manager
	authStore *auth.Store
}

// NewHandler constructs a cloud session REST/SSE Handler.
func NewHandler(manager *Manager, authStore *auth.Store) *Handler {
	return &Handler{
		manager:   manager,
		authStore: authStore,
	}
}

// RegisterRoutes mounts /v1/cloud-sessions* behind RequireBearer (never accessible with worker tokens).
func (h *Handler) RegisterRoutes(mux *http.ServeMux, requireAuth func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/cloud-sessions", requireAuth(http.HandlerFunc(h.handleListSessions)))
	mux.Handle("POST /v1/cloud-sessions", requireAuth(http.HandlerFunc(h.handleCreateSession)))
	mux.Handle("GET /v1/cloud-sessions/{id}", requireAuth(http.HandlerFunc(h.handleGetSession)))
	mux.Handle("POST /v1/cloud-sessions/{id}/turns", requireAuth(http.HandlerFunc(h.handleExecuteTurn)))
	mux.Handle("POST /v1/cloud-sessions/{id}/switch", requireAuth(http.HandlerFunc(h.handleSwitchTrack)))
}

type createSessionHTTPRequest struct {
	ProfileID          string                 `json:"profileId"`
	Title              string                 `json:"title"`
	Mode               string                 `json:"mode"` // "auto" | "direct" | "worker" | "c2c"
	ProviderID         string                 `json:"providerId"`
	Model              string                 `json:"model"`
	SystemPrompt       string                 `json:"systemPrompt"`
	EnableGoogleSearch bool                   `json:"enableGoogleSearch"`
	TargetNodeID       string                 `json:"targetNodeId"`
	Requirements       CapabilityRequirements `json:"requirements"`
}

type executeTurnHTTPRequest struct {
	Prompt             string `json:"prompt"`
	Model              string `json:"model"`
	EnableGoogleSearch *bool  `json:"enableGoogleSearch"`
	MaxOutputTokens    int    `json:"maxOutputTokens"`
}

type switchTrackHTTPRequest struct {
	TargetTrack    string                 `json:"targetTrack"` // "worker" | "direct" | "c2c"
	TargetNodeID   string                 `json:"targetNodeId"`
	TargetProvider string                 `json:"targetProvider"`
	TargetModel    string                 `json:"targetModel"`
	WorkspacePath  string                 `json:"workspacePath"`
	Requirements   CapabilityRequirements `json:"requirements"`
}

type resolvedCaller struct {
	User  store.UserRecord
	Role  store.RoleRecord
	Multi bool
}

func (h *Handler) resolveCaller(w http.ResponseWriter, r *http.Request) (resolvedCaller, bool) {
	dev, ok := auth.DeviceFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return resolvedCaller{}, false
	}

	backend := h.authStore.Backend()
	if backend == nil || backend.Driver() == store.DriverFile {
		presets, _ := store.LoadPresets()
		var saRole store.RoleRecord
		for _, p := range presets.Presets {
			if p.BaseTier == store.TierSA {
				saRole = p
				break
			}
		}
		userID := strings.TrimSpace(dev.UserID)
		if userID == "" {
			userID = store.DefaultAdminUserID
		}
		return resolvedCaller{
			User:  store.UserRecord{ID: userID, Username: store.DefaultAdminUsername, RoleID: store.PresetRoleSA},
			Role:  saRole,
			Multi: false,
		}, true
	}

	userID := strings.TrimSpace(dev.UserID)
	if userID == "" {
		userID = store.DefaultAdminUserID
	}
	user, err := backend.GetUser(r.Context(), userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "Device user account not found")
			return resolvedCaller{}, false
		}
		writeError(w, http.StatusInternalServerError, "Failed to resolve caller user")
		return resolvedCaller{}, false
	}
	if user.IsDisabled() {
		writeError(w, http.StatusForbidden, "User account is disabled")
		return resolvedCaller{}, false
	}
	role, err := backend.GetRole(r.Context(), user.RoleID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to resolve caller role")
		return resolvedCaller{}, false
	}
	return resolvedCaller{User: user, Role: role, Multi: true}, true
}

func (h *Handler) resolveProfilePolicy(
	ctx context.Context,
	caller resolvedCaller,
	profileID string,
) (string, store.CapabilityPolicy, error) {
	if !caller.Multi {
		return strings.TrimSpace(profileID), caller.Role.CapabilityPolicy, nil
	}
	backend := h.authStore.Backend()
	pid := strings.TrimSpace(profileID)
	if pid == "" {
		profiles, err := backend.ListProfiles(ctx, caller.User.ID)
		if err != nil {
			return "", store.CapabilityPolicy{}, err
		}
		for _, p := range profiles {
			if p.IsDefault {
				return p.ID, caller.Role.CapabilityPolicy.Intersect(p.CapabilityPolicy), nil
			}
		}
		return "", caller.Role.CapabilityPolicy, nil
	}
	prof, err := backend.GetProfile(ctx, pid)
	if err != nil {
		return "", store.CapabilityPolicy{}, err
	}
	if prof.UserID != caller.User.ID && caller.Role.BaseTier != store.TierSA {
		return "", store.CapabilityPolicy{}, ErrPolicyForbidden
	}
	return prof.ID, caller.Role.CapabilityPolicy.Intersect(prof.CapabilityPolicy), nil
}

func (h *Handler) handleListSessions(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	filterUserID := caller.User.ID
	if caller.Role.BaseTier == store.TierSA {
		filterUserID = strings.TrimSpace(r.URL.Query().Get("userId"))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"sessions":  h.manager.ListSessions(filterUserID),
		"providers": h.manager.directRegistry.SupportedProviders(),
	})
}

func (h *Handler) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	var req createSessionHTTPRequest
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}

	resolvedProfileID, effectivePolicy, err := h.resolveProfilePolicy(r.Context(), caller, req.ProfileID)
	if err != nil {
		writeRouterError(w, err)
		return
	}

	sess, err := h.manager.CreateSession(r.Context(), CreateSessionInput{
		UserID:             caller.User.ID,
		ProfileID:          resolvedProfileID,
		Title:              req.Title,
		ModePreference:     req.Mode,
		ProviderID:         req.ProviderID,
		Model:              req.Model,
		SystemPrompt:       req.SystemPrompt,
		EnableGoogleSearch: req.EnableGoogleSearch,
		TargetNodeID:       req.TargetNodeID,
		Requirements:       req.Requirements,
		EffectivePolicy:    effectivePolicy,
	})
	if err != nil {
		writeRouterError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":      true,
		"session": sess,
	})
}

func (h *Handler) handleGetSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	sess, exists := h.manager.GetSession(r.PathValue("id"))
	if !exists {
		writeError(w, http.StatusNotFound, "Cloud session not found")
		return
	}
	if sess.UserID != caller.User.ID && caller.Role.BaseTier != store.TierSA {
		writeError(w, http.StatusForbidden, "Cannot view another user's cloud session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"session": sess,
	})
}

func (h *Handler) handleExecuteTurn(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	sessID := strings.TrimSpace(r.PathValue("id"))
	sess, exists := h.manager.GetSession(sessID)
	if !exists {
		writeError(w, http.StatusNotFound, "Cloud session not found")
		return
	}
	if sess.UserID != caller.User.ID && caller.Role.BaseTier != store.TierSA {
		writeError(w, http.StatusForbidden, "Cannot execute turns on another user's cloud session")
		return
	}

	var req executeTurnHTTPRequest
	if !decodeJSON(w, r, 128<<10, &req) {
		return
	}

	_, effectivePolicy, err := h.resolveProfilePolicy(r.Context(), caller, sess.ProfileID)
	if err != nil {
		writeRouterError(w, err)
		return
	}

	wantSSE := strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
	if !wantSSE {
		result, updated, err := h.manager.ExecuteDirectTurn(r.Context(), DirectTurnInput{
			SessionID:          sessID,
			UserID:             caller.User.ID,
			Prompt:             req.Prompt,
			ModelOverride:      req.Model,
			EnableGoogleSearch: req.EnableGoogleSearch,
			MaxOutputTokens:    req.MaxOutputTokens,
			EffectivePolicy:    effectivePolicy,
		}, nil)
		if err != nil {
			writeRouterError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"result":  result,
			"session": updated,
		})
		return
	}

	flusher, canFlush := w.(http.Flusher)
	streamStarted := false
	startStream := func() {
		if streamStarted {
			return
		}
		streamStarted = true
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
	}

	result, updated, err := h.manager.ExecuteDirectTurn(r.Context(), DirectTurnInput{
		SessionID:          sessID,
		UserID:             caller.User.ID,
		Prompt:             req.Prompt,
		ModelOverride:      req.Model,
		EnableGoogleSearch: req.EnableGoogleSearch,
		MaxOutputTokens:    req.MaxOutputTokens,
		EffectivePolicy:    effectivePolicy,
	}, func(chunk string) error {
		startStream()
		payload, _ := json.Marshal(map[string]any{"type": "delta", "text": chunk})
		_, _ = fmt.Fprintf(w, "event: delta\ndata: %s\n\n", payload)
		if canFlush {
			flusher.Flush()
		}
		return nil
	})
	if err != nil {
		if !streamStarted {
			writeRouterError(w, err)
			return
		}
		payload, _ := json.Marshal(map[string]any{"type": "error", "error": err.Error()})
		_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", payload)
		if canFlush {
			flusher.Flush()
		}
		return
	}

	startStream()
	donePayload, _ := json.Marshal(map[string]any{
		"type":    "done",
		"result":  result,
		"session": updated,
	})
	_, _ = fmt.Fprintf(w, "event: done\ndata: %s\n\n", donePayload)
	if canFlush {
		flusher.Flush()
	}
}

func (h *Handler) handleSwitchTrack(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	sessID := strings.TrimSpace(r.PathValue("id"))
	sess, exists := h.manager.GetSession(sessID)
	if !exists {
		writeError(w, http.StatusNotFound, "Cloud session not found")
		return
	}
	if sess.UserID != caller.User.ID && caller.Role.BaseTier != store.TierSA {
		writeError(w, http.StatusForbidden, "Cannot switch another user's cloud session")
		return
	}

	var req switchTrackHTTPRequest
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}

	_, effectivePolicy, err := h.resolveProfilePolicy(r.Context(), caller, sess.ProfileID)
	if err != nil {
		writeRouterError(w, err)
		return
	}

	updated, err := h.manager.SwitchTrack(r.Context(), SwitchTrackInput{
		SessionID:       sessID,
		TargetTrack:     req.TargetTrack,
		TargetNodeID:    req.TargetNodeID,
		TargetProvider:  req.TargetProvider,
		TargetModel:     req.TargetModel,
		WorkspacePath:   req.WorkspacePath,
		Requirements:    req.Requirements,
		EffectivePolicy: effectivePolicy,
	})
	if err != nil {
		writeRouterError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"session": updated,
	})
}

func writeRouterError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrSessionNotFound), errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrPolicyForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrComplianceRejected), errors.Is(err, directllm.ErrUnsupportedProvider), errors.Is(err, directllm.ErrMissingAPIKey):
		writeError(w, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, ErrNodeOffline):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrTrackMismatch):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, launcher.ErrBridgeNotConfigured), errors.Is(err, vault.ErrVaultUnconfigured):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "Request body is required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "Expected valid JSON body")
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
