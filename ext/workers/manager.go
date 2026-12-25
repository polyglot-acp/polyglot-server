package workers

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
)

const (
	// DefaultIdleTTL is how long an unused worker lease remains active before idle reaping.
	DefaultIdleTTL = 15 * time.Minute
	// DefaultRegisterTimeout is how long EnsureWorker waits for an inbound_ws worker to register on Hub.
	DefaultRegisterTimeout = 12 * time.Second

	// WorkerStateStarting indicates the bridge accepted ensure and the worker is connecting.
	WorkerStateStarting = "starting"
	// WorkerStateConnected indicates the worker node is currently registered on the Hub.
	WorkerStateConnected = "connected"
	// WorkerStateStopped indicates the worker has been stopped and its token revoked.
	WorkerStateStopped = "stopped"
)

// ManagerConfig configures the cloud-agnostic worker lifecycle Manager.
type ManagerConfig struct {
	BridgeURL       string
	BridgeToken     string
	HubWSURL        string
	TokenTTL        time.Duration
	IdleTTL         time.Duration
	RegisterTimeout time.Duration
	HTTPClient      *http.Client
	Logger          *slog.Logger
	Now             func() time.Time
}

// Status summarizes worker launcher readiness for /v1/health.
type Status struct {
	Enabled       bool `json:"enabled"`
	ActiveWorkers int  `json:"activeWorkers"`
}

// EnsureWorkerInput describes an authenticated request to ensure an isolated compute worker.
type EnsureWorkerInput struct {
	UserID            string
	ProfileID         string
	SessionID         string
	CredentialRef     string
	CredentialMode    string
	CapabilityProfile db.CapabilityPolicy
}

// WorkerLease is the sanitized, JSON-safe view of a live worker allocation.
// Ephemeral tokens and inbound auth headers are never exposed here.
type WorkerLease struct {
	WorkerID          string              `json:"workerId"`
	NodeID            string              `json:"nodeId"`
	UserID            string              `json:"userId"`
	ProfileID         string              `json:"profileId,omitempty"`
	SessionID         string              `json:"sessionId"`
	Mode              string              `json:"mode"`
	State             string              `json:"state"`
	CredentialRef     string              `json:"credentialRef,omitempty"`
	CredentialMode    string              `json:"credentialMode,omitempty"`
	CapabilityProfile db.CapabilityPolicy `json:"capabilityProfile"`
	CreatedAt         time.Time           `json:"createdAt"`
	LastUsedAt        time.Time           `json:"lastUsedAt"`
	ExpiresAt         time.Time           `json:"expiresAt"`
}

type leaseKey struct {
	userID    string
	profileID string
	sessionID string
}

type activeLease struct {
	lease         WorkerLease
	tokenWorkerID string
	cancelConn    context.CancelFunc
}

// Manager coordinates vendor-neutral worker provisioning, ephemeral single-user token minting,
// inbound_ws dialing into Hub, and idle worker reaping.
type Manager struct {
	bridge          *BridgeClient
	authStore       *auth.Store
	hub             *hub.Hub
	hubWSURL        string
	tokenTTL        time.Duration
	idleTTL         time.Duration
	registerTimeout time.Duration
	logger          *slog.Logger
	now             func() time.Time

	mu      sync.RWMutex
	byID    map[string]*activeLease
	byScope map[leaseKey]string

	reaperCancel context.CancelFunc
	wg           sync.WaitGroup
}

// NewManager constructs a worker Manager. When cfg.BridgeURL is empty, Enabled() returns false
// and EnsureWorker returns ErrBridgeNotConfigured.
func NewManager(cfg ManagerConfig, authStore *auth.Store, h *hub.Hub) *Manager {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	tokenTTL := cfg.TokenTTL
	if tokenTTL <= 0 {
		tokenTTL = auth.DefaultWorkerTokenTTL
	}
	idleTTL := cfg.IdleTTL
	if idleTTL <= 0 {
		idleTTL = DefaultIdleTTL
	}
	registerTimeout := cfg.RegisterTimeout
	if registerTimeout <= 0 {
		registerTimeout = DefaultRegisterTimeout
	}
	return &Manager{
		bridge:          NewBridgeClient(cfg.BridgeURL, cfg.BridgeToken, cfg.HTTPClient),
		authStore:       authStore,
		hub:             h,
		hubWSURL:        strings.TrimSpace(cfg.HubWSURL),
		tokenTTL:        tokenTTL,
		idleTTL:         idleTTL,
		registerTimeout: registerTimeout,
		logger:          logger,
		now:             nowFn,
		byID:            make(map[string]*activeLease),
		byScope:         make(map[leaseKey]string),
	}
}

// DeriveHubWSURL converts a public HTTP(S) Hub base URL into its /v1/ws WebSocket URL.
func DeriveHubWSURL(apiBaseURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if trimmed == "" {
		return ""
	}
	switch {
	case strings.HasPrefix(trimmed, "https://"):
		return "wss://" + strings.TrimPrefix(trimmed, "https://") + "/v1/ws"
	case strings.HasPrefix(trimmed, "http://"):
		return "ws://" + strings.TrimPrefix(trimmed, "http://") + "/v1/ws"
	case strings.HasPrefix(trimmed, "wss://") || strings.HasPrefix(trimmed, "ws://"):
		if strings.HasSuffix(trimmed, "/v1/ws") {
			return trimmed
		}
		return trimmed + "/v1/ws"
	default:
		return ""
	}
}

// Enabled reports whether a worker bridge URL is configured.
func (m *Manager) Enabled() bool {
	return m != nil && m.bridge.Enabled()
}

// Status returns a health snapshot of the worker workers.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.RLock()
	active := len(m.byID)
	m.mu.RUnlock()
	return Status{
		Enabled:       m.bridge.Enabled(),
		ActiveWorkers: active,
	}
}

// Start begins background idle reaping while ctx is alive.
func (m *Manager) Start(parentCtx context.Context) {
	if m == nil || !m.Enabled() {
		return
	}
	ctx, cancel := context.WithCancel(parentCtx)
	m.mu.Lock()
	m.reaperCancel = cancel
	m.mu.Unlock()

	interval := m.idleTTL / 4
	if interval < 15*time.Second {
		interval = 15 * time.Second
	}
	if interval > 5*time.Minute {
		interval = 5 * time.Minute
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.ReapIdle(ctx)
			}
		}
	}()
}

// Close cancels background reaping and closes any inbound_ws worker connections.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	cancelReaper := m.reaperCancel
	m.reaperCancel = nil
	cancels := make([]context.CancelFunc, 0, len(m.byID))
	for _, entry := range m.byID {
		if entry.cancelConn != nil {
			cancels = append(cancels, entry.cancelConn)
		}
	}
	m.mu.Unlock()

	if cancelReaper != nil {
		cancelReaper()
	}
	for _, c := range cancels {
		c()
	}
	m.wg.Wait()
}

// EnsureWorker ensures an isolated compute worker is running for (UserID, ProfileID, SessionID),
// reusing an existing unexpired lease if one is already active.
func (m *Manager) EnsureWorker(ctx context.Context, in EnsureWorkerInput) (leaseOut WorkerLease, err error) {
	ctx, span := otel.Tracer("polyglot-server/workers").Start(ctx, "workers.ensure")
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	if !m.Enabled() {
		return WorkerLease{}, ErrBridgeNotConfigured
	}
	userID := strings.TrimSpace(in.UserID)
	sessionID := strings.TrimSpace(in.SessionID)
	profileID := strings.TrimSpace(in.ProfileID)
	if userID == "" {
		return WorkerLease{}, fmt.Errorf("userId is required")
	}
	if sessionID == "" {
		return WorkerLease{}, fmt.Errorf("sessionId is required")
	}

	key := leaseKey{userID: userID, profileID: profileID, sessionID: sessionID}
	now := m.now().UTC()

	// Fast-path: reuse active unexpired lease for the same user/profile/session.
	m.mu.Lock()
	if existingID, ok := m.byScope[key]; ok {
		if entry, exists := m.byID[existingID]; exists && now.Before(entry.lease.ExpiresAt) {
			entry.lease.LastUsedAt = now
			lease := m.enrichStateLocked(entry.lease)
			m.mu.Unlock()
			span.SetAttributes(
				attribute.Bool("workers.reused", true),
				attribute.String("workers.mode", lease.Mode),
			)
			return lease, nil
		}
		delete(m.byScope, key)
	}
	m.mu.Unlock()
	span.SetAttributes(attribute.Bool("workers.reused", false))

	tokRec, plainToken, err := m.authStore.MintWorkerToken(auth.WorkerTokenOptions{
		UserID:    userID,
		ProfileID: profileID,
		SessionID: sessionID,
		TTL:       m.tokenTTL,
	})
	if err != nil {
		return WorkerLease{}, fmt.Errorf("mint ephemeral worker token: %w", err)
	}

	req := EnsureRequest{
		WorkerID:           tokRec.WorkerID,
		NodeID:             tokRec.NodeID,
		UserID:             userID,
		ProfileID:          profileID,
		SessionID:          sessionID,
		HubWSURL:           m.hubWSURL,
		EphemeralNodeToken: plainToken,
		CredentialRef:      strings.TrimSpace(in.CredentialRef),
		CredentialMode:     strings.TrimSpace(in.CredentialMode),
		CapabilityProfile:  in.CapabilityProfile,
	}

	resp, err := m.bridge.Ensure(ctx, req)
	if err != nil {
		// Always revoke the newly minted ephemeral token if provisioning failed.
		m.authStore.RevokeWorkerToken(tokRec.WorkerID)
		return WorkerLease{}, err
	}

	workerID := strings.TrimSpace(resp.WorkerID)
	if workerID == "" {
		workerID = tokRec.WorkerID
	}
	nodeID := strings.TrimSpace(resp.NodeID)
	if nodeID == "" {
		nodeID = tokRec.NodeID
	}

	lease := WorkerLease{
		WorkerID:          workerID,
		NodeID:            nodeID,
		UserID:            userID,
		ProfileID:         profileID,
		SessionID:         sessionID,
		Mode:              resp.Mode,
		State:             WorkerStateStarting,
		CredentialRef:     req.CredentialRef,
		CredentialMode:    req.CredentialMode,
		CapabilityProfile: in.CapabilityProfile,
		CreatedAt:         now,
		LastUsedAt:        now,
		ExpiresAt:         tokRec.ExpiresAt,
	}

	var cancelConn context.CancelFunc
	if resp.Mode == ModeInboundWS {
		// For inbound_ws workers, polyglot-server dials the pre-signed worker WS endpoint directly
		// and attaches it to Hub as a scoped node peer pinned authoritatively to nodeID.
		connCtx, cancel := context.WithCancel(context.Background())
		if err := m.dialInboundWorker(ctx, connCtx, resp.WSURL, resp.Headers, tokRec.SyntheticDevice(), workerID, nodeID); err != nil {
			cancel()
			m.authStore.RevokeWorkerToken(tokRec.WorkerID)
			_ = m.bridge.Stop(context.Background(), StopRequest{WorkerID: workerID, Reason: "inbound_ws_dial_failed"})
			return WorkerLease{}, fmt.Errorf("dial inbound worker %s: %w", workerID, err)
		}
		cancelConn = cancel
		if !m.waitForNodeRegistration(ctx, nodeID, m.registerTimeout) {
			cancel()
			m.authStore.RevokeWorkerToken(tokRec.WorkerID)
			_ = m.bridge.Stop(context.Background(), StopRequest{WorkerID: workerID, Reason: "inbound_ws_register_timeout"})
			return WorkerLease{}, fmt.Errorf("inbound worker %s connected but did not register node %q within %s", workerID, nodeID, m.registerTimeout)
		}
		lease.State = WorkerStateConnected
	}

	m.mu.Lock()
	m.byID[workerID] = &activeLease{
		lease:         lease,
		tokenWorkerID: tokRec.WorkerID,
		cancelConn:    cancelConn,
	}
	m.byScope[key] = workerID
	enriched := m.enrichStateLocked(lease)
	m.mu.Unlock()
	span.SetAttributes(attribute.String("workers.mode", resp.Mode))

	m.logger.Info("ensured isolated compute worker",
		"workerId", workerID,
		"nodeId", nodeID,
		"userId", userID,
		"sessionId", sessionID,
		"mode", resp.Mode,
	)
	return enriched, nil
}

// StopWorker immediately revokes the worker's ephemeral token, terminates any inbound_ws dialer,
// removes the lease, and calls POST $WORKER_BRIDGE_URL/v1/workers/stop.
func (m *Manager) StopWorker(ctx context.Context, workerID, reason string) (err error) {
	ctx, span := otel.Tracer("polyglot-server/workers").Start(ctx, "workers.stop")
	span.SetAttributes(attribute.String("workers.stop_reason", strings.TrimSpace(reason)))
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return ErrWorkerNotFound
	}

	m.mu.Lock()
	entry, ok := m.byID[workerID]
	if ok {
		delete(m.byID, workerID)
		key := leaseKey{
			userID:    entry.lease.UserID,
			profileID: entry.lease.ProfileID,
			sessionID: entry.lease.SessionID,
		}
		if m.byScope[key] == workerID {
			delete(m.byScope, key)
		}
	}
	m.mu.Unlock()

	if !ok {
		return ErrWorkerNotFound
	}

	m.authStore.RevokeWorkerToken(entry.tokenWorkerID)
	if entry.cancelConn != nil {
		entry.cancelConn()
	}

	if err := m.bridge.Stop(ctx, StopRequest{WorkerID: workerID, Reason: strings.TrimSpace(reason)}); err != nil {
		return fmt.Errorf("stop worker %s via bridge: %w", workerID, err)
	}

	m.logger.Info("stopped isolated compute worker",
		"workerId", workerID,
		"userId", entry.lease.UserID,
		"reason", reason,
	)
	return nil
}

// GetWorker returns the sanitized WorkerLease for workerID if active.
func (m *Manager) GetWorker(workerID string) (WorkerLease, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry, ok := m.byID[strings.TrimSpace(workerID)]
	if !ok {
		return WorkerLease{}, false
	}
	return m.enrichStateLocked(entry.lease), true
}

// ListWorkers lists active worker leases, optionally filtered to a single userID.
func (m *Manager) ListWorkers(filterUserID string) []WorkerLease {
	filter := strings.TrimSpace(filterUserID)
	m.mu.RLock()
	out := make([]WorkerLease, 0, len(m.byID))
	for _, entry := range m.byID {
		if filter != "" && entry.lease.UserID != filter {
			continue
		}
		out = append(out, m.enrichStateLocked(entry.lease))
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// TouchSession refreshes LastUsedAt for any active worker bound to (userID, sessionID).
func (m *Manager) TouchSession(userID, sessionID string) {
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, entry := range m.byID {
		if entry.lease.UserID == userID && entry.lease.SessionID == sessionID {
			entry.lease.LastUsedAt = now
		}
	}
}

// ReapIdle stops all active workers whose LastUsedAt exceeds idleTTL or whose token expired.
func (m *Manager) ReapIdle(ctx context.Context) int {
	now := m.now().UTC()
	var expired []string

	m.mu.RLock()
	for id, entry := range m.byID {
		if now.After(entry.lease.ExpiresAt) || now.Sub(entry.lease.LastUsedAt) >= m.idleTTL {
			expired = append(expired, id)
		}
	}
	m.mu.RUnlock()

	reaped := 0
	for _, id := range expired {
		if err := m.StopWorker(ctx, id, "idle_timeout"); err != nil {
			m.logger.Warn("failed to reap idle worker", "workerId", id, "err", err)
			continue
		}
		reaped++
	}
	return reaped
}

func (m *Manager) dialInboundWorker(
	dialCtx context.Context,
	connCtx context.Context,
	wsURL string,
	headers map[string]string,
	device auth.DeviceRecord,
	workerID string,
	nodeID string,
) error {
	httpHeader := http.Header{}
	for k, v := range headers {
		if strings.TrimSpace(k) != "" {
			httpHeader.Set(k, v)
		}
	}
	wsConn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: httpHeader,
	})
	if err != nil {
		return err
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer func() { _ = wsConn.CloseNow() }()
		if m.hub != nil {
			m.hub.ServeBoundNodeConn(connCtx, wsConn, device, nodeID)
		}
		m.logger.Debug("inbound_ws worker connection closed", "workerId", workerID, "nodeId", nodeID)
	}()
	return nil
}

func (m *Manager) waitForNodeRegistration(ctx context.Context, nodeID string, timeout time.Duration) bool {
	if m.hub == nil || strings.TrimSpace(nodeID) == "" {
		return false
	}
	if _, ok := m.hub.FindNode(nodeID); ok {
		return true
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			_, ok := m.hub.FindNode(nodeID)
			return ok
		case <-ticker.C:
			if _, ok := m.hub.FindNode(nodeID); ok {
				return true
			}
		}
	}
}

func (m *Manager) enrichStateLocked(lease WorkerLease) WorkerLease {
	if m.hub != nil && lease.NodeID != "" {
		for _, node := range m.hub.ListNodes() {
			if node.NodeID == lease.NodeID {
				lease.State = WorkerStateConnected
				return lease
			}
		}
	}
	return lease
}
