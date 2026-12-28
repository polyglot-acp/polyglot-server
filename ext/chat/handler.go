package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
)

// Handler exposes authenticated REST & SSE routes for dual-track cloud sessions
// (sandbox-free direct LLM turns + seamless track switching & upgrade + rename/delete).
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
func (h *Handler) RegisterRoutes(mux interface {
	Handle(string, http.Handler)
}, requireAuth func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/cloud-sessions", requireAuth(http.HandlerFunc(h.handleListSessions)))
	mux.Handle("POST /v1/cloud-sessions", requireAuth(http.HandlerFunc(h.handleCreateSession)))
	mux.Handle("GET /v1/cloud-sessions/{id}", requireAuth(http.HandlerFunc(h.handleGetSession)))
	mux.Handle("PATCH /v1/cloud-sessions/{id}", requireAuth(http.HandlerFunc(h.handleRenameSession)))
	mux.Handle("DELETE /v1/cloud-sessions/{id}", requireAuth(http.HandlerFunc(h.handleDeleteSession)))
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

type renameSessionHTTPRequest struct {
	Title string `json:"title"`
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

func (h *Handler) resolveCaller(w http.ResponseWriter, r *http.Request) (auth.Caller, bool) {
	caller, status, msg := auth.ResolveCaller(r.Context(), h.authStore)
	if status != http.StatusOK {
		writeError(w, status, msg)
		return auth.Caller{}, false
	}
	return caller, true
}

func (h *Handler) resolveProfilePolicy(
	ctx context.Context,
	caller auth.Caller,
	profileID string,
) (string, db.CapabilityPolicy, error) {
	if !caller.Multi {
		return strings.TrimSpace(profileID), caller.Role.CapabilityPolicy, nil
	}
	backend := h.authStore.Backend()
	pid := strings.TrimSpace(profileID)
	if pid == "" {
		profiles, err := backend.ListProfiles(ctx, caller.User.ID)
		if err != nil {
			return "", db.CapabilityPolicy{}, err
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
		return "", db.CapabilityPolicy{}, err
	}
	if prof.UserID != caller.User.ID && !caller.IsSA() {
		return "", db.CapabilityPolicy{}, ErrPolicyForbidden
	}
	return prof.ID, caller.Role.CapabilityPolicy.Intersect(prof.CapabilityPolicy), nil
}

func parsePositiveIntQuery(r *http.Request, key string, fallback, maxVal int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	if maxVal > 0 && v > maxVal {
		return maxVal
	}
	return v
}

func parseNonNegativeIntQuery(r *http.Request, key string) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return 0, false
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func (h *Handler) handleListSessions(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	filterUserID := caller.User.ID
	if caller.IsSA() {
		filterUserID = strings.TrimSpace(r.URL.Query().Get("userId"))
	}
	limit := parsePositiveIntQuery(r, "limit", DefaultSessionListLimit, MaxSessionListLimit)
	offset, _ := parseNonNegativeIntQuery(r, "offset")
	page := h.manager.ListSessionsPage(filterUserID, limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"sessions":   page.Sessions,
		"totalCount": page.TotalCount,
		"limit":      page.Limit,
		"offset":     page.Offset,
		"hasMore":    page.HasMore,
		"nextOffset": page.NextOffset,
		"providers":  h.manager.directRegistry.SupportedProviders(),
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
		writeChatError(w, err)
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
		writeChatError(w, err)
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
	meta, exists := h.manager.GetSessionMeta(r.PathValue("id"))
	if !exists {
		writeError(w, http.StatusNotFound, "Cloud session not found")
		return
	}
	if meta.UserID != caller.User.ID && !caller.IsSA() {
		writeError(w, http.StatusForbidden, "Cannot view another user's cloud session")
		return
	}
	limit := parsePositiveIntQuery(r, "limit", DefaultEntryPageLimit, MaxEntryPageLimit)
	var beforeSeq *int
	if v, has := parseNonNegativeIntQuery(r, "beforeSeq"); has {
		beforeSeq = &v
	}
	page, found, err := h.manager.GetSessionPage(r.Context(), meta.ID, limit, beforeSeq)
	if err != nil {
		writeChatError(w, err)
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "Cloud session not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"session": page.Session,
		"pagination": map[string]any{
			"totalEntryCount": page.TotalEntryCount,
			"hasMoreBefore":   page.HasMoreBefore,
			"oldestSeq":       page.OldestSeq,
			"limit":           page.Limit,
		},
	})
}

func (h *Handler) handleRenameSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	sessID := strings.TrimSpace(r.PathValue("id"))
	sess, exists := h.manager.GetSessionMeta(sessID)
	if !exists {
		writeError(w, http.StatusNotFound, "Cloud session not found")
		return
	}
	if sess.UserID != caller.User.ID && !caller.IsSA() {
		writeError(w, http.StatusForbidden, "Cannot rename another user's cloud session")
		return
	}

	var req renameSessionHTTPRequest
	if !decodeJSON(w, r, 8<<10, &req) {
		return
	}
	updated, err := h.manager.RenameSession(r.Context(), sessID, req.Title)
	if err != nil {
		writeChatError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"session": updated,
	})
}

func (h *Handler) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	sessID := strings.TrimSpace(r.PathValue("id"))
	sess, exists := h.manager.GetSessionMeta(sessID)
	if !exists {
		writeError(w, http.StatusNotFound, "Cloud session not found")
		return
	}
	if sess.UserID != caller.User.ID && !caller.IsSA() {
		writeError(w, http.StatusForbidden, "Cannot delete another user's cloud session")
		return
	}
	if err := h.manager.DeleteSession(r.Context(), sessID); err != nil {
		writeChatError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": true,
		"id":      sessID,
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
	if sess.UserID != caller.User.ID && !caller.IsSA() {
		writeError(w, http.StatusForbidden, "Cannot execute turns on another user's cloud session")
		return
	}

	var req executeTurnHTTPRequest
	if !decodeJSON(w, r, 128<<10, &req) {
		return
	}

	_, effectivePolicy, err := h.resolveProfilePolicy(r.Context(), caller, sess.ProfileID)
	if err != nil {
		writeChatError(w, err)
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
			writeChatError(w, err)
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
			writeChatError(w, err)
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
	if sess.UserID != caller.User.ID && !caller.IsSA() {
		writeError(w, http.StatusForbidden, "Cannot switch another user's cloud session")
		return
	}

	var req switchTrackHTTPRequest
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}

	_, effectivePolicy, err := h.resolveProfilePolicy(r.Context(), caller, sess.ProfileID)
	if err != nil {
		writeChatError(w, err)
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
		writeChatError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"session": updated,
	})
}

func writeChatError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrSessionNotFound), errors.Is(err, db.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrPolicyForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrComplianceRejected), errors.Is(err, direct.ErrUnsupportedProvider), errors.Is(err, direct.ErrMissingAPIKey):
		writeError(w, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, ErrNodeOffline), errors.Is(err, ErrTrackMismatch):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrWorkerUnavailable), errors.Is(err, ErrVaultUnconfigured):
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
