package workers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
)

// Handler exposes authenticated REST control endpoints for managing isolated compute workers.
// All routes MUST sit behind auth.RequireBearer (never accepting ephemeral worker tokens).
type Handler struct {
	manager   *Manager
	authStore *auth.Store
}

// NewHandler constructs a REST Handler backed by manager and authStore.
func NewHandler(manager *Manager, authStore *auth.Store) *Handler {
	return &Handler{
		manager:   manager,
		authStore: authStore,
	}
}

// RegisterRoutes mounts /v1/workers, /v1/workers/ensure, and /v1/workers/{workerId}/stop.
func (h *Handler) RegisterRoutes(mux interface {
	Handle(string, http.Handler)
}, requireAuth func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/workers", requireAuth(http.HandlerFunc(h.handleListWorkers)))
	mux.Handle("POST /v1/workers/ensure", requireAuth(http.HandlerFunc(h.handleEnsureWorker)))
	mux.Handle("POST /v1/workers/{workerId}/stop", requireAuth(http.HandlerFunc(h.handleStopWorker)))
}

type ensureWorkerHTTPRequest struct {
	ProfileID  string `json:"profileId"`
	SessionID  string `json:"sessionId"`
	ProviderID string `json:"providerId"`
}

type stopWorkerHTTPRequest struct {
	Reason string `json:"reason"`
}

func (h *Handler) resolveCaller(w http.ResponseWriter, r *http.Request) (auth.Caller, bool) {
	caller, status, msg := auth.ResolveCaller(r.Context(), h.authStore)
	if status != http.StatusOK {
		writeError(w, status, msg)
		return auth.Caller{}, false
	}
	return caller, true
}

func (h *Handler) handleListWorkers(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	filterUserID := caller.User.ID
	if caller.Role.BaseTier == db.TierSA {
		filterUserID = strings.TrimSpace(r.URL.Query().Get("userId"))
	}
	workers := h.manager.ListWorkers(filterUserID)
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > 500 {
		limit = 500
	}
	offset := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			offset = v
		}
	}
	total := len(workers)
	var page []WorkerLease
	end := total
	if offset >= total {
		page = []WorkerLease{}
	} else {
		end = offset + limit
		if end > total {
			end = total
		}
		page = workers[offset:end]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"enabled":    h.manager.Enabled(),
		"workers":    page,
		"totalCount": total,
		"limit":      limit,
		"offset":     offset,
		"hasMore":    end < total,
		"nextOffset": end,
	})
}

func (h *Handler) handleEnsureWorker(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	if !h.manager.Enabled() {
		writeError(w, http.StatusServiceUnavailable, ErrBridgeNotConfigured.Error())
		return
	}

	var req ensureWorkerHTTPRequest
	if !decodeJSON(w, r, 16<<10, &req) {
		return
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, "sessionId is required")
		return
	}

	effectivePolicy := caller.Role.CapabilityPolicy
	profileID := strings.TrimSpace(req.ProfileID)
	rawProviderID := strings.TrimSpace(req.ProviderID)
	providerID := db.CanonicalProviderID(rawProviderID)
	credRef := ""
	credMode := ""

	if caller.Multi {
		resolvedProfile, policy, err := h.resolveProfileAndPolicy(r.Context(), caller, profileID)
		if err != nil {
			switch {
			case errors.Is(err, ErrForbidden):
				writeError(w, http.StatusForbidden, "Cannot launch worker for another user's profile")
			case errors.Is(err, db.ErrNotFound):
				writeError(w, http.StatusNotFound, "Profile not found")
			default:
				writeError(w, http.StatusInternalServerError, "Failed to resolve profile")
			}
			return
		}
		if resolvedProfile != nil {
			profileID = resolvedProfile.ID
		}
		effectivePolicy = policy

		if providerID != "" {
			if !effectivePolicy.AllowsProvider(providerID) {
				writeError(w, http.StatusForbidden, "Provider is not permitted by effective capability policy")
				return
			}
			if profileID != "" {
				bindings, err := h.authStore.Backend().ListCredentialBindings(r.Context(), profileID)
				if err != nil {
					writeError(w, http.StatusInternalServerError, "Failed to load credential bindings")
					return
				}
				if matched, ok := db.MatchCredentialBinding(bindings, rawProviderID, db.CanonicalProviderID); ok {
					credRef = "profiles/" + profileID + "/credentials/" + matched.ProviderID
					credMode = matched.Mode
				}
			}
		}
	} else if providerID != "" && !effectivePolicy.AllowsProvider(providerID) {
		writeError(w, http.StatusForbidden, "Provider is not permitted by effective capability policy")
		return
	}

	lease, err := h.manager.EnsureWorker(r.Context(), EnsureWorkerInput{
		UserID:            caller.User.ID,
		ProfileID:         profileID,
		SessionID:         sessionID,
		CredentialRef:     credRef,
		CredentialMode:    credMode,
		CapabilityProfile: effectivePolicy,
	})
	if err != nil {
		if errors.Is(err, ErrBridgeNotConfigured) {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"worker": lease,
	})
}

func (h *Handler) handleStopWorker(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}

	workerID := strings.TrimSpace(r.PathValue("workerId"))
	if workerID == "" {
		writeError(w, http.StatusBadRequest, "workerId is required")
		return
	}

	lease, exists := h.manager.GetWorker(workerID)
	if !exists {
		writeError(w, http.StatusNotFound, "Worker not found")
		return
	}
	if lease.UserID != caller.User.ID && caller.Role.BaseTier != db.TierSA {
		writeError(w, http.StatusForbidden, "Cannot stop another user's worker")
		return
	}

	var req stopWorkerHTTPRequest
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "Expected JSON object body")
			return
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "user_requested"
	}

	if err := h.manager.StopWorker(r.Context(), workerID, reason); err != nil {
		if errors.Is(err, ErrWorkerNotFound) {
			writeError(w, http.StatusNotFound, "Worker not found")
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"workerId": workerID,
		"stopped":  true,
	})
}

func (h *Handler) resolveProfileAndPolicy(
	ctx context.Context,
	caller auth.Caller,
	profileID string,
) (*db.ProfileRecord, db.CapabilityPolicy, error) {
	backend := h.authStore.Backend()
	if profileID == "" {
		profiles, err := backend.ListProfiles(ctx, caller.User.ID)
		if err != nil {
			return nil, db.CapabilityPolicy{}, err
		}
		for i := range profiles {
			if profiles[i].IsDefault {
				p := profiles[i]
				return &p, caller.Role.CapabilityPolicy.Intersect(p.CapabilityPolicy), nil
			}
		}
		return nil, caller.Role.CapabilityPolicy, nil
	}

	prof, err := backend.GetProfile(ctx, profileID)
	if err != nil {
		return nil, db.CapabilityPolicy{}, err
	}
	if prof.UserID != caller.User.ID && caller.Role.BaseTier != db.TierSA {
		return nil, db.CapabilityPolicy{}, ErrForbidden
	}
	return &prof, caller.Role.CapabilityPolicy.Intersect(prof.CapabilityPolicy), nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "Request body is required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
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
