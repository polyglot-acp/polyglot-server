package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/store"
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
func (h *Handler) RegisterRoutes(mux *http.ServeMux, requireAuth func(http.Handler) http.Handler) {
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

type resolvedCaller struct {
	Device auth.DeviceRecord
	User   store.UserRecord
	Role   store.RoleRecord
	Multi  bool // true when backed by multi-user store (sqlite); false on file store
}

func (h *Handler) resolveCaller(w http.ResponseWriter, r *http.Request) (resolvedCaller, bool) {
	dev, ok := auth.DeviceFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return resolvedCaller{}, false
	}

	backend := h.authStore.Backend()
	if backend == nil || backend.Driver() == store.DriverFile {
		// File-backed C2C relay has no user/role tables; treat paired device as single-operator SA.
		presets, err := store.LoadPresets()
		var saRole store.RoleRecord
		if err == nil {
			for _, p := range presets.Presets {
				if p.BaseTier == store.TierSA {
					saRole = p
					break
				}
			}
		}
		userID := strings.TrimSpace(dev.UserID)
		if userID == "" {
			userID = store.DefaultAdminUserID
		}
		return resolvedCaller{
			Device: dev,
			User:   store.UserRecord{ID: userID, Username: store.DefaultAdminUsername, RoleID: store.PresetRoleSA},
			Role:   saRole,
			Multi:  false,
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
	return resolvedCaller{
		Device: dev,
		User:   user,
		Role:   role,
		Multi:  true,
	}, true
}

func (h *Handler) handleListWorkers(w http.ResponseWriter, r *http.Request) {
	caller, ok := h.resolveCaller(w, r)
	if !ok {
		return
	}
	filterUserID := caller.User.ID
	if caller.Role.BaseTier == store.TierSA {
		filterUserID = strings.TrimSpace(r.URL.Query().Get("userId"))
	}
	workers := h.manager.ListWorkers(filterUserID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"enabled": h.manager.Enabled(),
		"workers": workers,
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
	providerID := strings.TrimSpace(req.ProviderID)
	credRef := ""
	credMode := ""

	if caller.Multi {
		resolvedProfile, policy, err := h.resolveProfileAndPolicy(r.Context(), caller, profileID)
		if err != nil {
			switch {
			case errors.Is(err, ErrForbidden):
				writeError(w, http.StatusForbidden, "Cannot launch worker for another user's profile")
			case errors.Is(err, store.ErrNotFound):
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
				for _, b := range bindings {
					if strings.EqualFold(b.ProviderID, providerID) {
						credRef = "profiles/" + profileID + "/credentials/" + b.ProviderID
						credMode = b.Mode
						break
					}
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
	if lease.UserID != caller.User.ID && caller.Role.BaseTier != store.TierSA {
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
	caller resolvedCaller,
	profileID string,
) (*store.ProfileRecord, store.CapabilityPolicy, error) {
	backend := h.authStore.Backend()
	if profileID == "" {
		profiles, err := backend.ListProfiles(ctx, caller.User.ID)
		if err != nil {
			return nil, store.CapabilityPolicy{}, err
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
		return nil, store.CapabilityPolicy{}, err
	}
	if prof.UserID != caller.User.ID && caller.Role.BaseTier != store.TierSA {
		return nil, store.CapabilityPolicy{}, ErrForbidden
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
