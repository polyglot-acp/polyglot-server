package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	// DefaultMaxDelegationDepth matches Polyglot's cross-session recursion guardrail.
	DefaultMaxDelegationDepth = 5
	// MaxBroadcastTargets matches ADR 0007 v2's broadcast target concurrency cap (1..=10).
	MaxBroadcastTargets = 10

	defaultOversizeTripThreshold  = 2
	defaultOversizeWindow         = 2 * time.Minute
	defaultOversizeStableRecovery = 5 * time.Minute
)

type nodeOversizeBreaker struct {
	consecutiveHits int
	lastHitAt       time.Time
	tripped         bool
	trippedAt       time.Time
}

type sessionKey struct {
	nodeID    string
	sessionID string
}

type nodeEntry struct {
	peer *Peer
	info protocol.NodeInfo
}

type pendingRequest struct {
	requester  *Peer
	targetPeer *Peer
}

type pendingApproval struct {
	msgType    string
	request    protocol.ApprovalRequestPayload
	nodeID     string
	sessionID  string
	createdAt  time.Time
	recipients map[string]*Peer
}

// Option configures a Hub instance.
type Option func(*Hub)

// WithLogger sets a structured logger for hub events.
func WithLogger(logger *slog.Logger) Option {
	return func(h *Hub) {
		if logger != nil {
			h.logger = logger
		}
	}
}

// WithClock overrides the Hub's clock for deterministic testing.
func WithClock(now func() time.Time) Option {
	return func(h *Hub) {
		if now != nil {
			h.now = now
		}
	}
}

// WithMaxDelegationDepth overrides the maximum cross-session delegation depth.
func WithMaxDelegationDepth(depth int) Option {
	return func(h *Hub) {
		if depth > 0 {
			h.maxDelegationDepth = depth
		}
	}
}

// WithDevLatency injects a synthetic round-trip delay across forwarded Hub
// frames for local weak-network testing. Zero disables latency injection.
func WithDevLatency(rtt time.Duration) Option {
	return func(h *Hub) {
		if rtt > 0 {
			h.devLatency = rtt
		}
	}
}

// WithKeepalive configures the transport-level WebSocket Ping interval and Pong
// timeout used to keep NAT/proxy C2C connections alive and evict dead peers.
// Passing interval <= 0 disables periodic server-initiated pings.
func WithKeepalive(interval, timeout time.Duration) Option {
	return func(h *Hub) {
		h.keepaliveInterval = interval
		if timeout > 0 {
			h.keepaliveTimeout = timeout
		}
	}
}

// WithObserver attaches an optional observability sink for Hub gauges, dispatch
// metrics, and trace spans without coupling internal/hub to any OTel SDK.
func WithObserver(obs Observer) Option {
	return func(h *Hub) {
		if obs != nil {
			h.observer = obs
		}
	}
}

// WithFileStreamHandshakeTimeout overrides how long the Hub waits for a Node to
// begin uploading bytes after dispatching `node.file.stream.pull`.
func WithFileStreamHandshakeTimeout(timeout time.Duration) Option {
	return func(h *Hub) {
		if timeout > 0 {
			h.fileStreamHandshakeTimeout = timeout
		}
	}
}

// WithMaxFileStreamsPerUser overrides the maximum number of concurrent raw HTTP
// file streams allowed per authenticated user tenant.
func WithMaxFileStreamsPerUser(limit int) Option {
	return func(h *Hub) {
		if limit > 0 {
			h.maxFileStreamsPerUser = limit
		}
	}
}

// WithMaxFileStreamBytes overrides the maximum byte size accepted on a single
// Hub raw binary file stream upload (`PUT /v1/nodes/{nodeId}/file-streams/{streamId}`).
func WithMaxFileStreamBytes(limit int64) Option {
	return func(h *Hub) {
		if limit > 0 {
			h.maxFileStreamBytes = limit
		}
	}
}

// WithDeviceLookup provides a live lookup callback for resolving DB-authoritative
// device metadata (such as a device's registered Ed25519 peerPublicKey and revocation
// state) without coupling internal/hub to internal/db.
//
// Lock ordering invariant: Hub may invoke fn while holding Hub.mu so registration,
// inventory updates, and key-rotation sync serialize without TOCTOU races. Callers
// MUST ensure fn is a leaf read lock (e.g. auth.Store.GetDevice) that never acquires Hub.mu.
func WithDeviceLookup(fn func(deviceID string) (auth.DeviceRecord, bool)) Option {
	return func(h *Hub) {
		if fn != nil {
			h.deviceLookup = fn
		}
	}
}

// Hub is the concurrent Milestone 1 C2C WebSocket router, Node presence registry,
// bounded pub/sub delta broker, single-winner approval arbitrator, and cross-device
// orchestration dispatcher.
type Hub struct {
	logger                     *slog.Logger
	observer                   Observer
	hookHandler                HookHandler
	deviceLookup               func(deviceID string) (auth.DeviceRecord, bool)
	now                        func() time.Time
	maxMessageBytes            int64
	writeTimeout               time.Duration
	keepaliveInterval          time.Duration
	keepaliveTimeout           time.Duration
	maxDelegationDepth         int
	devLatency                 time.Duration
	fileStreamHandshakeTimeout time.Duration
	maxFileStreamsPerUser      int
	maxFileStreamBytes         int64
	oversizeTripThreshold      int
	oversizeWindow             time.Duration
	oversizeStableRecovery     time.Duration
	peerSeq                    atomic.Uint64

	mu                    sync.RWMutex
	peers                 map[string]*Peer
	nodes                 map[string]*nodeEntry
	oversizeBreakers      map[string]*nodeOversizeBreaker
	subs                  map[sessionKey]map[string]*Peer
	peerSubs              map[string]map[sessionKey]struct{}
	approvals             map[string]*pendingApproval
	resolvedApprovals     *idempotencyWindow
	pendingRequests       map[string]pendingRequest
	pendingKnowledge      map[string]*pendingKnowledgeRequest
	pendingSnapshots      map[string]pendingRequest
	pendingHTTPRPC        map[string]*pendingHTTPRPCWaiter
	fileStreams           map[string]*pendingFileStream
	userActiveFileStreams map[string]int
	snapshotWaiters       map[sessionKey][]chan protocol.Envelope
	deltaCache            map[sessionKey]*deltaRing
	unsubscribedNodes     map[sessionKey]struct{}
	promptIdempotency     *idempotencyWindow
}

// New constructs a ready-to-serve Hub.
func New(opts ...Option) *Hub {
	h := &Hub{
		logger:                     slog.Default(),
		observer:                   noopObserver{},
		now:                        func() time.Time { return time.Now().UTC() },
		maxMessageBytes:            defaultMaxMessageSize,
		writeTimeout:               defaultWriteTimeout,
		keepaliveInterval:          defaultKeepaliveInterval,
		keepaliveTimeout:           defaultKeepaliveTimeout,
		maxDelegationDepth:         DefaultMaxDelegationDepth,
		fileStreamHandshakeTimeout: DefaultFileStreamHandshakeTimeout,
		maxFileStreamsPerUser:      DefaultMaxFileStreamsPerUser,
		maxFileStreamBytes:         MaxFileStreamBytes,
		oversizeTripThreshold:      defaultOversizeTripThreshold,
		oversizeWindow:             defaultOversizeWindow,
		oversizeStableRecovery:     defaultOversizeStableRecovery,
		peers:                      make(map[string]*Peer),
		nodes:                      make(map[string]*nodeEntry),
		oversizeBreakers:           make(map[string]*nodeOversizeBreaker),
		subs:                       make(map[sessionKey]map[string]*Peer),
		peerSubs:                   make(map[string]map[sessionKey]struct{}),
		approvals:                  make(map[string]*pendingApproval),
		resolvedApprovals:          newIdempotencyWindow(defaultIdempotencyCap),
		pendingRequests:            make(map[string]pendingRequest),
		pendingKnowledge:           make(map[string]*pendingKnowledgeRequest),
		pendingSnapshots:           make(map[string]pendingRequest),
		pendingHTTPRPC:             make(map[string]*pendingHTTPRPCWaiter),
		fileStreams:                make(map[string]*pendingFileStream),
		userActiveFileStreams:      make(map[string]int),
		snapshotWaiters:            make(map[sessionKey][]chan protocol.Envelope),
		deltaCache:                 make(map[sessionKey]*deltaRing),
		unsubscribedNodes:          make(map[sessionKey]struct{}),
		promptIdempotency:          newIdempotencyWindow(defaultIdempotencyCap),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// ServeWS upgrades an authenticated HTTP request to WebSocket and serves Hub Protocol v1 frames.
// It expects auth.RequireBearer middleware to have populated auth.DeviceRecord in r.Context().
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	device, ok := auth.DeviceFromContext(r.Context())
	if !ok {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":    false,
			"error": "Unauthorized",
		})
		return
	}

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		h.logger.Warn("websocket accept failed", "deviceId", device.ID, "err", err)
		return
	}

	h.ServeConn(r.Context(), ws, device)
}

// ServeConn runs the read/write lifecycle for an established WebSocket connection.
func (h *Hub) ServeConn(ctx context.Context, ws *websocket.Conn, device auth.DeviceRecord) {
	h.serveTransport(ctx, newWSTransport(ws, h.maxMessageBytes), device, "")
}

// ServeBoundNodeConn runs the read/write lifecycle for a server-dialed worker node WebSocket,
// authoritatively pinning all inbound registration and routing envelopes to boundNodeID.
func (h *Hub) ServeBoundNodeConn(ctx context.Context, ws *websocket.Conn, device auth.DeviceRecord, boundNodeID string) {
	h.serveTransport(ctx, newWSTransport(ws, h.maxMessageBytes), device, strings.TrimSpace(boundNodeID))
}

// TransportSessionOutcome reports how a transport session terminated so
// reconnecting callers (such as acpdsidecar.Bridge) can distinguish confirmed
// business progress from control-plane handshakes and detect local read-limit
// or peer-1009 oversize disconnects.
type TransportSessionOutcome struct {
	ReadLimitExceeded   bool
	HadBusinessProgress bool
	Err                 error
}

// ServeTransport runs the Hub read/write lifecycle over any FrameTransport
// (WebSocket for remote devices, AF_UNIX UDS or loopback WS for local polyglot-acpd).
func (h *Hub) ServeTransport(ctx context.Context, transport FrameTransport, device auth.DeviceRecord) {
	_ = h.serveTransport(ctx, transport, device, "")
}

// ServeTransportWithOutcome runs the Hub read/write lifecycle over any FrameTransport
// and returns a structured summary of whether business traffic succeeded or a
// frame read-limit / oversize disconnect occurred.
func (h *Hub) ServeTransportWithOutcome(ctx context.Context, transport FrameTransport, device auth.DeviceRecord) TransportSessionOutcome {
	return h.serveTransport(ctx, transport, device, "")
}

func (h *Hub) serveTransport(ctx context.Context, transport FrameTransport, device auth.DeviceRecord, boundNodeID string) TransportSessionOutcome {
	connCtx, cancel := context.WithCancel(ctx)
	peerID := fmt.Sprintf("peer_%d", h.peerSeq.Add(1))
	peer := newPeer(peerID, device, transport, cancel, h.writeTimeout, h.now())
	peer.onOutboundOversize = h.handleOutboundOversize
	if boundNodeID != "" {
		peer.setBoundNodeID(boundNodeID)
	}

	var initPresence *protocol.Envelope
	var initInventories []protocol.Envelope

	h.mu.Lock()
	if boundNodeID == "" && len(h.nodes) > 0 {
		pEnv := h.buildPresenceEnvelopeForDeviceLocked(peer.device)
		initPresence = &pEnv
		nodeIDs := make([]string, 0, len(h.nodes))
		for id := range h.nodes {
			nodeIDs = append(nodeIDs, id)
		}
		sort.Strings(nodeIDs)
		initInventories = make([]protocol.Envelope, 0, len(nodeIDs))
		for _, id := range nodeIDs {
			if inv, ok := h.buildInventoryEnvelopeForDeviceLocked(h.nodes[id], peer.device); ok {
				initInventories = append(initInventories, inv)
			}
		}
	}
	h.peers[peer.id] = peer
	h.mu.Unlock()
	h.notifyStats()
	h.logger.Info("hub peer connected", "peerId", peer.id, "deviceId", device.ID, "role", device.Role, "boundNodeId", boundNodeID)

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		peer.writeLoop(connCtx)
	}()

	keepaliveDone := make(chan struct{})
	go func() {
		defer close(keepaliveDone)
		// Server-dialed bound workers emit application-level node.heartbeat frames every 15s.
		// Keep RFC 6455 Ping disabled on bound workers while deployed AgentCore images roll
		// over to polyglot-acpd's explicit Ping->Pong bridge (see ADR 0005).
		if boundNodeID == "" {
			peer.keepaliveLoop(connCtx, h.keepaliveInterval, h.keepaliveTimeout, h.logger)
		} else {
			peer.boundLivenessLoop(connCtx, h.keepaliveInterval, h.keepaliveTimeout, h.now, h.logger)
		}
	}()

	// Enqueue the linearizable initial snapshot captured at peer registration time
	// so newly connected / reconnected clients recover missed updates with zero duplicates.
	if initPresence != nil {
		peer.SendDelta(*initPresence)
		for _, inv := range initInventories {
			peer.SendDelta(inv)
		}
	}

	var probeTracker *boundProbeTracker
	if boundNodeID != "" {
		probeTracker = newBoundProbeTracker()
		startBoundWorkerProber(connCtx, peer, boundNodeID, probeTracker)
	}

	oversizedDisconnect := false
	hadBusinessProgress := false
	defer func() {
		nodeID := peer.NodeID()
		h.unregisterPeer(peer, oversizedDisconnect)
		h.notifyStats()
		h.logger.Info("hub peer disconnected", "peerId", peer.id, "deviceId", device.ID, "nodeId", nodeID)
		peer.Close()
		<-writerDone
		<-keepaliveDone
	}()

	loggedFirstBoundFrame := false
	for {
		env, err := transport.ReadEnvelope(connCtx)
		if err != nil {
			if isMessageTooBigError(err) {
				oversizedDisconnect = true
				nodeID := firstNonEmpty(peer.NodeID(), boundNodeID)
				h.logger.Warn("hub peer exceeded max message size",
					"peerId", peer.id,
					"deviceId", device.ID,
					"nodeId", nodeID,
					"boundNodeId", boundNodeID,
					"maxMessageBytes", h.maxMessageBytes,
					"err", err,
				)
				if nodeID != "" {
					h.recordOversizedDisconnect(peer, nodeID)
				}
				return TransportSessionOutcome{
					ReadLimitExceeded:   true,
					HadBusinessProgress: false,
					Err:                 err,
				}
			}
			h.logger.Info("hub peer read ended", "peerId", peer.id, "deviceId", device.ID, "nodeId", peer.NodeID(), "boundNodeId", boundNodeID, "err", err)
			return TransportSessionOutcome{
				ReadLimitExceeded:   false,
				HadBusinessProgress: hadBusinessProgress,
				Err:                 err,
			}
		}
		peer.touchActivity(h.now())
		if err := env.Validate(); err != nil {
			h.logger.Warn("hub invalid envelope", "peerId", peer.id, "deviceId", device.ID, "type", env.Type, "err", err)
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_envelope", err.Error()))
			continue
		}
		if boundNodeID != "" {
			env = rewriteInboundBoundEnvelope(boundNodeID, env)
			if !loggedFirstBoundFrame {
				loggedFirstBoundFrame = true
				h.logger.Info("bound worker first frame", "peerId", peer.id, "boundNodeId", boundNodeID, "type", env.Type)
			}
			if peer.NodeID() == "" && env.Type != protocol.TypeNodeRegister {
				h.registerProvisionalBoundNode(peer, boundNodeID)
			}
			if env.Type == protocol.TypeSessionListResult && probeTracker != nil && probeTracker.Consume(env.CorrelationID) {
				continue
			}
		}
		if h.devLatency > 0 && env.Type != protocol.TypeNodeHeartbeat {
			hop := h.devLatency / 2
			if hop > 0 {
				timer := time.NewTimer(hop)
				select {
				case <-connCtx.Done():
					timer.Stop()
					return TransportSessionOutcome{
						ReadLimitExceeded:   false,
						HadBusinessProgress: hadBusinessProgress,
						Err:                 connCtx.Err(),
					}
				case <-timer.C:
				}
			}
		}
		confirmedProgress := h.isConfirmedBusinessProgress(peer, env)
		start := time.Now()
		_, finishDispatch := h.observer.StartDispatch(connCtx, env.Type, peer.id, firstNonEmpty(env.NodeID, peer.NodeID()))
		h.dispatch(peer, env)
		finishDispatch(time.Since(start))
		if confirmedProgress {
			hadBusinessProgress = true
		}
	}
}

// isConfirmedBusinessProgress strictly verifies whether an inbound envelope
// represents real client-driven business progress (never auto-resubscribe
// replies, never control/lifecycle chatter, and unknown types default false).
func (h *Hub) isConfirmedBusinessProgress(peer *Peer, env protocol.Envelope) bool {
	if peer.isAutoResubscribeReply(env) {
		return false
	}
	corr := strings.TrimSpace(env.CorrelationID)
	switch env.Type {
	case protocol.TypeAck:
		if corr == "" || !h.hasPendingBusinessRequest(peer, corr) {
			return false
		}
		ack, err := protocol.DecodePayload[protocol.AckPayload](env)
		if err != nil {
			return false
		}
		return ack.OK
	case protocol.TypeSessionSnapshot:
		return corr != "" && h.hasPendingSnapshotRequest(peer, corr)
	case protocol.TypeSessionDelta,
		protocol.TypeApprovalRequest,
		protocol.TypeApprovalRequested,
		protocol.TypeOrchestrationChildCompleted:
		return true
	case protocol.TypeError,
		protocol.TypeNodeRegister,
		protocol.TypeNodeInventory,
		protocol.TypeNodeHeartbeat:
		return false
	default:
		// Unknown or custom types NEVER refill by default; only a reply
		// explicitly correlated to a pending client request counts.
		return corr != "" && h.hasPendingBusinessRequest(peer, corr)
	}
}

func (h *Hub) hasPendingBusinessRequest(peer *Peer, corr string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if pending, ok := h.pendingRequests[corr]; ok && (pending.targetPeer == nil || pending.targetPeer == peer) {
		return true
	}
	if w := h.pendingHTTPRPC[corr]; w != nil && (w.targetPeer == nil || w.targetPeer == peer) {
		return true
	}
	if k := h.pendingKnowledge[corr]; k != nil && (k.targetPeer == nil || k.targetPeer == peer) {
		return true
	}
	return false
}

func (h *Hub) hasPendingSnapshotRequest(peer *Peer, corr string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if pending, ok := h.pendingSnapshots[corr]; ok && (pending.targetPeer == nil || pending.targetPeer == peer) {
		return true
	}
	if w := h.pendingHTTPRPC[corr]; w != nil && (w.targetPeer == nil || w.targetPeer == peer) {
		return true
	}
	return false
}

func (h *Hub) handleOutboundOversize(targetPeer *Peer, env protocol.Envelope, err error) {
	corr := firstNonEmpty(strings.TrimSpace(env.CorrelationID), strings.TrimSpace(env.ID))
	h.logger.Warn("hub dropped oversized outbound frame without closing connection",
		"peerId", targetPeer.id,
		"nodeId", firstNonEmpty(env.NodeID, targetPeer.NodeID()),
		"type", env.Type,
		"correlationId", corr,
		"err", err,
	)
	if corr == "" {
		return
	}

	var requester *Peer
	var httpWaiter *pendingHTTPRPCWaiter

	h.mu.Lock()
	if pending, ok := h.pendingRequests[corr]; ok && (pending.targetPeer == nil || pending.targetPeer == targetPeer) {
		delete(h.pendingRequests, corr)
		requester = pending.requester
	}
	if pending, ok := h.pendingSnapshots[corr]; ok && (pending.targetPeer == nil || pending.targetPeer == targetPeer) {
		delete(h.pendingSnapshots, corr)
		if requester == nil {
			requester = pending.requester
		}
	}
	if k := h.pendingKnowledge[corr]; k != nil && (k.targetPeer == nil || k.targetPeer == targetPeer) {
		delete(h.pendingKnowledge, corr)
		if requester == nil {
			requester = k.requester
		}
	}
	if w := h.pendingHTTPRPC[corr]; w != nil && (w.targetPeer == nil || w.targetPeer == targetPeer) {
		delete(h.pendingHTTPRPC, corr)
		httpWaiter = w
	}
	h.mu.Unlock()

	errEnv := protocol.NewErrorEnvelope(corr, "payload_too_large", err.Error())
	errEnv.NodeID = firstNonEmpty(env.NodeID, targetPeer.NodeID())
	if requester != nil {
		requester.SendPriority(errEnv)
	}
	if httpWaiter != nil {
		select {
		case httpWaiter.ch <- errEnv:
		default:
		}
	}
}

// Close disconnects all connected peers cleanly during graceful server shutdown.
func (h *Hub) Close() {
	h.mu.RLock()
	peers := make([]*Peer, 0, len(h.peers))
	for _, p := range h.peers {
		peers = append(peers, p)
	}
	h.mu.RUnlock()

	for _, p := range peers {
		p.closeWithStatus(websocket.StatusGoingAway, "hub shutting down")
	}
}

// ListNodes returns a sorted snapshot of all currently online Nodes.
func (h *Hub) ListNodes() []protocol.NodeInfo {
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]protocol.NodeInfo, 0, len(h.nodes))
	for _, entry := range h.nodes {
		info := entry.info
		info.Projects = cloneSlice(entry.info.Projects)
		info.Sessions = cloneSlice(entry.info.Sessions)
		info.Agents = cloneSlice(entry.info.Agents)
		info.DirectHints = cloneDirectHints(entry.info.DirectHints)
		info.PendingApprovalCount = h.countNodeApprovalsLocked(entry.info.NodeID)
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// ListNodesForDevice returns a sorted snapshot of all currently online Nodes,
// exposing peerPublicKey and directHints strictly within the viewer's tenant boundary.
func (h *Hub) ListNodesForDevice(viewer auth.DeviceRecord) []protocol.NodeInfo {
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]protocol.NodeInfo, 0, len(h.nodes))
	for _, entry := range h.nodes {
		info := entry.info
		info.Projects = cloneSlice(entry.info.Projects)
		info.Sessions = cloneSlice(entry.info.Sessions)
		info.Agents = cloneSlice(entry.info.Agents)
		if entry.peer != nil && samePeerTenant(viewer, entry.peer.device) {
			info.DirectHints = cloneDirectHints(entry.info.DirectHints)
		} else {
			info.PeerPublicKey = ""
			info.DirectHints = nil
		}
		info.PendingApprovalCount = h.countNodeApprovalsLocked(entry.info.NodeID)
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// FindNode returns the live NodeInfo for nodeID if currently registered and online.
func (h *Hub) FindNode(nodeID string) (protocol.NodeInfo, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	entry, ok := h.nodes[strings.TrimSpace(nodeID)]
	if !ok {
		return protocol.NodeInfo{}, false
	}
	info := entry.info
	info.Projects = cloneSlice(entry.info.Projects)
	info.Sessions = cloneSlice(entry.info.Sessions)
	info.Agents = cloneSlice(entry.info.Agents)
	info.DirectHints = cloneDirectHints(entry.info.DirectHints)
	info.PendingApprovalCount = h.countNodeApprovalsLocked(entry.info.NodeID)
	return info, true
}

// SyncDevicePeerPublicKey updates the authoritative peerPublicKey (and re-sanitizes
// directHints) on any currently online Node entries owned by deviceID, then fans out
// tenant-scoped node.presence updates so connected clients see key rotations immediately.
//
// To prevent concurrent K1 -> K2 rotation TOCTOU races where an earlier goroutine's
// stale argument could overwrite K2, this method re-reads the latest committed device
// state from deviceLookup under Hub.mu whenever deviceLookup is configured.
func (h *Hub) SyncDevicePeerPublicKey(deviceID, fallbackPeerPublicKey string) {
	cleanID := strings.TrimSpace(deviceID)
	if cleanID == "" {
		return
	}

	var presenceDeliveries []struct {
		target *Peer
		env    protocol.Envelope
	}

	h.mu.Lock()
	cleanKey := strings.TrimSpace(fallbackPeerPublicKey)
	revoked := false
	if h.deviceLookup != nil {
		if dev, ok := h.deviceLookup(cleanID); ok {
			if dev.IsRevoked() {
				cleanKey = ""
				revoked = true
			} else {
				cleanKey = strings.TrimSpace(dev.PeerPublicKey)
			}
		}
	}

	updated := false
	for _, entry := range h.nodes {
		if entry == nil || entry.peer == nil || entry.peer.device.ID != cleanID {
			continue
		}
		entry.info.PeerPublicKey = cleanKey
		if revoked {
			entry.info.DirectHints = nil
		} else {
			entry.info.DirectHints = sanitizeDirectHints(entry.info.DirectHints, cleanKey)
		}
		updated = true
	}
	if updated {
		presenceDeliveries = h.collectPresenceDeliveriesLocked(nil)
	}
	h.mu.Unlock()

	for _, d := range presenceDeliveries {
		d.target.SendDelta(d.env)
	}
}

// RevokeDeviceConnections immediately clears peerPublicKey and directHints on any
// online Node entries owned by deviceID, fans out updated tenant-scoped node.presence,
// and closes all active WebSocket connections belonging to the revoked device.
func (h *Hub) RevokeDeviceConnections(deviceID string) {
	cleanID := strings.TrimSpace(deviceID)
	if cleanID == "" {
		return
	}

	var presenceDeliveries []struct {
		target *Peer
		env    protocol.Envelope
	}
	var revokedPeers []*Peer

	h.mu.Lock()
	updated := false
	for _, entry := range h.nodes {
		if entry == nil || entry.peer == nil || entry.peer.device.ID != cleanID {
			continue
		}
		entry.info.PeerPublicKey = ""
		entry.info.DirectHints = nil
		updated = true
	}
	for _, p := range h.peers {
		if p != nil && p.device.ID == cleanID {
			revokedPeers = append(revokedPeers, p)
		}
	}
	if updated {
		presenceDeliveries = h.collectPresenceDeliveriesLocked(func(p *Peer) bool {
			return p.device.ID == cleanID
		})
	}
	h.mu.Unlock()

	for _, d := range presenceDeliveries {
		d.target.SendDelta(d.env)
	}
	for _, p := range revokedPeers {
		p.closeWithStatus(websocket.StatusPolicyViolation, "device revoked")
	}
}

func (h *Hub) collectPresenceDeliveriesLocked(skip func(*Peer) bool) []struct {
	target *Peer
	env    protocol.Envelope
} {
	var deliveries []struct {
		target *Peer
		env    protocol.Envelope
	}
	presenceByTenant := make(map[string]protocol.Envelope)
	for _, other := range h.peers {
		if other == nil || other.BoundNodeID() != "" {
			continue
		}
		if skip != nil && skip(other) {
			continue
		}
		tenantKey := strings.TrimSpace(other.device.UserID)
		env, cached := presenceByTenant[tenantKey]
		if !cached {
			env = h.buildPresenceEnvelopeForDeviceLocked(other.device)
			presenceByTenant[tenantKey] = env
		}
		deliveries = append(deliveries, struct {
			target *Peer
			env    protocol.Envelope
		}{target: other, env: env})
	}
	return deliveries
}

// SendToNode enqueues a priority Hub Protocol v1 envelope directly to an online Node.
// Returns false if nodeID is offline or its send queue is closed.
func (h *Hub) SendToNode(nodeID string, env protocol.Envelope) bool {
	h.mu.RLock()
	entry, ok := h.nodes[strings.TrimSpace(nodeID)]
	h.mu.RUnlock()
	if !ok || entry == nil || entry.peer == nil {
		return false
	}
	return entry.peer.SendPriority(env)
}

// PendingApprovalCount returns the number of currently active unresolved approvals.
func (h *Hub) PendingApprovalCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.approvals)
}

// Stats returns a point-in-time snapshot of live Hub connections, online nodes,
// and unresolved approvals.
func (h *Hub) Stats() Stats {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return Stats{
		OnlineNodes:      len(h.nodes),
		ConnectedPeers:   len(h.peers),
		PendingApprovals: len(h.approvals),
	}
}

func (h *Hub) notifyStats() {
	h.observer.OnStatsChanged(h.Stats())
}

func (h *Hub) dispatch(peer *Peer, env protocol.Envelope) {
	switch env.Type {
	case protocol.TypeNodeRegister:
		h.handleNodeRegister(peer, env)
	case protocol.TypeNodeHeartbeat:
		h.handleNodeHeartbeat(peer, env)
	case protocol.TypeNodeInventory:
		h.handleNodeInventory(peer, env)
	case protocol.TypeSessionCreate:
		h.handleSessionCreate(peer, env)
	case protocol.TypeSessionList:
		h.handleSessionList(peer, env)
	case protocol.TypeSessionUpdate:
		h.handleSessionUpdate(peer, env)
	case protocol.TypeSessionConfigSet:
		h.handleSessionConfigSet(peer, env)
	case protocol.TypeSessionSwitchProvider:
		h.handleSessionSwitchProvider(peer, env)
	case protocol.TypeSessionCompact:
		h.handleSessionCompact(peer, env)
	case protocol.TypeSessionBackgroundTaskCancel:
		h.handleSessionBackgroundTaskCancel(peer, env)
	case protocol.TypeSessionMainlineReset:
		h.handleSessionMainlineReset(peer, env)
	case protocol.TypeSessionMainlineUndoReset:
		h.handleSessionMainlineUndoReset(peer, env)
	case protocol.TypeSessionBranchDispose:
		h.handleSessionBranchDispose(peer, env)
	case protocol.TypeSessionBranchBroadcast:
		h.handleSessionBranchBroadcast(peer, env)
	case protocol.TypeSessionBranchFork:
		h.handleSessionBranchFork(peer, env)
	case protocol.TypeSessionBranchLand:
		h.handleSessionBranchLand(peer, env)
	case protocol.TypeSessionBranchLandBatch:
		h.handleSessionBranchLandBatch(peer, env)
	case protocol.TypeSessionBranchCancel:
		h.handleSessionBranchCancel(peer, env)
	case protocol.TypeSessionBranchPrune:
		h.handleSessionBranchPrune(peer, env)
	case protocol.TypeSessionBranchPeek:
		h.handleSessionBranchPeek(peer, env)
	case protocol.TypeSessionBranchSend:
		h.handleSessionBranchSend(peer, env)
	case protocol.TypeSessionBranchUpdate:
		h.handleSessionBranchUpdate(peer, env)
	case protocol.TypeSessionBranchRestore:
		h.handleSessionBranchRestore(peer, env)
	case protocol.TypeSessionSearch:
		h.handleSessionSearch(peer, env)
	case protocol.TypeSessionBranchDisposed:
		h.handleSessionBranchDisposed(peer, env)
	case protocol.TypeSessionShell:
		h.handleSessionShell(peer, env)
	case protocol.TypeShellHighlight:
		h.handleShellHighlight(peer, env)
	case protocol.TypeShellComplete:
		h.handleShellComplete(peer, env)
	case protocol.TypeNodeSkillsList:
		h.handleNodeSkillsList(peer, env)
	case protocol.TypeNodeSessionsList:
		h.handleNodeSessionsList(peer, env)
	case protocol.TypeNodeFileRead:
		h.handleNodeFileRead(peer, env)
	case protocol.TypeNodeFileWrite:
		h.handleNodeFileWrite(peer, env)
	case protocol.TypeNodeFileStreamError:
		h.handleNodeFileStreamError(peer, env)
	case protocol.TypeNodeFileTransferInit:
		h.handleNodeFileTransferInit(peer, env)
	case protocol.TypeNodeFileTransferChunk:
		h.handleNodeFileTransferChunk(peer, env)
	case protocol.TypeNodeFileTransferCommit:
		h.handleNodeFileTransferCommit(peer, env)
	case protocol.TypeNodeFileTransferAbort:
		h.handleNodeFileTransferAbort(peer, env)
	case protocol.TypeNodeMcpCall:
		h.handleNodeMcpCall(peer, env)
	case protocol.TypeSessionSubscribe:
		h.handleSessionSubscribe(peer, env)
	case protocol.TypeSessionUnsubscribe:
		h.handleSessionUnsubscribe(peer, env)
	case protocol.TypeSessionEntriesPage:
		h.handleSessionEntriesPage(peer, env)
	case protocol.TypeSessionEntryDetailGet:
		h.handleSessionEntryDetailGet(peer, env)
	case protocol.TypeSessionDiffsRead:
		h.handleSessionDiffsRead(peer, env)
	case protocol.TypeSessionEntriesPageResult,
		protocol.TypeSessionEntryDetailResult,
		protocol.TypeSessionDiffsResult:
		_ = h.tryRoutePendingCorrelatedReply(peer, env)
	case protocol.TypeSessionDelta:
		h.handleSessionDelta(peer, env)
	case protocol.TypeSessionSnapshot:
		h.handleSessionSnapshot(peer, env)
	case protocol.TypeSessionPrompt, protocol.TypePromptSend:
		h.handleSessionPrompt(peer, env)
	case protocol.TypePromptCancel:
		h.handlePromptCancel(peer, env)
	case protocol.TypePromptQueueControl:
		h.handlePromptQueueControl(peer, env)
	case protocol.TypeApprovalRequest, protocol.TypeApprovalRequested:
		h.handleApprovalRequest(peer, env)
	case protocol.TypeApprovalDecision, protocol.TypeApprovalDecide:
		h.handleApprovalDecision(peer, env)
	case protocol.TypeApprovalResolved:
		h.handleApprovalResolved(peer, env)
	case protocol.TypeSessionDispatch, protocol.TypeSendToSession:
		h.handleSessionDispatch(peer, env)
	case protocol.TypeSendToSessionResult:
		h.handleSessionDispatchResult(peer, env)
	case protocol.TypeOrchestrationChildCompleted:
		h.handleChildCompleted(peer, env)
	case protocol.TypeHostHookInvoke:
		h.handleHostHookInvoke(peer, env)
	case protocol.TypeHostHookResult:
		h.handleHostHookResult(peer, env)
	case protocol.TypeKnowledgeSnapshotReq,
		protocol.TypeKnowledgePatchesReq,
		protocol.TypeKnowledgePatchCommitReq:
		h.handleKnowledgeRequest(peer, env)
	case protocol.TypeKnowledgeSnapshotRes,
		protocol.TypeKnowledgePatchesRes,
		protocol.TypeKnowledgePatchCommitRes:
		h.handleKnowledgeResponse(peer, env)
	case protocol.TypeKnowledgeChanged:
		h.handleKnowledgeChanged(peer, env)
	case protocol.TypeAck, protocol.TypeError:
		h.handleCorrelatedReply(peer, env)
	default:
		if h.tryRoutePendingCorrelatedReply(peer, env) {
			return
		}
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "unsupported_type", fmt.Sprintf("unsupported message type %q", env.Type)))
	}
}

func isMessageTooBigError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrMessageTooLarge) {
		return true
	}
	if websocket.CloseStatus(err) == websocket.StatusMessageTooBig {
		return true
	}
	return strings.Contains(err.Error(), "read limited at")
}

func (h *Hub) recordOversizedDisconnect(peer *Peer, nodeID string) {
	now := h.now().UTC()
	autoAt := peer.autoResubscribedAt()
	if autoAt.IsZero() || now.Sub(autoAt) > h.oversizeWindow {
		return
	}

	h.mu.Lock()
	breaker := h.oversizeBreakers[nodeID]
	if breaker == nil {
		breaker = &nodeOversizeBreaker{}
		h.oversizeBreakers[nodeID] = breaker
	}
	if !breaker.lastHitAt.IsZero() && now.Sub(breaker.lastHitAt) > h.oversizeWindow {
		breaker.consecutiveHits = 0
	}
	breaker.consecutiveHits++
	breaker.lastHitAt = now
	newlyTripped := false
	if !breaker.tripped && breaker.consecutiveHits >= h.oversizeTripThreshold {
		breaker.tripped = true
		breaker.trippedAt = now
		newlyTripped = true
	}
	hits := breaker.consecutiveHits
	h.mu.Unlock()

	if newlyTripped {
		h.logger.Warn("hub node auto-resubscribe circuit breaker tripped",
			"nodeId", nodeID,
			"consecutiveHits", hits,
			"maxMessageBytes", h.maxMessageBytes,
		)
	}
}

func (h *Hub) maybeRecoverOversizeBreakerLocked(nodeID string, connectedAt, now time.Time) bool {
	breaker := h.oversizeBreakers[nodeID]
	if breaker == nil || !breaker.tripped {
		return false
	}
	if connectedAt.IsZero() || now.Sub(connectedAt) < h.oversizeStableRecovery {
		return false
	}
	delete(h.oversizeBreakers, nodeID)
	return true
}

func (h *Hub) unregisterPeer(peer *Peer, preserveSubsForOversize bool) {
	now := h.now().UTC()
	var (
		unsubNotifies []struct {
			node *Peer
			key  sessionKey
		}
		cancelBroadcasts []struct {
			env     protocol.Envelope
			targets []*Peer
		}
		knowledgeOfflineNotifies []struct {
			requester *Peer
			env       protocol.Envelope
		}
		presenceDeliveries []struct {
			target *Peer
			env    protocol.Envelope
		}
	)

	h.mu.Lock()
	delete(h.peers, peer.id)

	// Clean up any correlated request or snapshot waiters owned by or targeting this peer.
	for reqID, pending := range h.pendingRequests {
		if pending.requester == peer || pending.targetPeer == peer {
			delete(h.pendingRequests, reqID)
		}
	}
	for corrID, pending := range h.pendingKnowledge {
		if pending.requester == peer {
			delete(h.pendingKnowledge, corrID)
			continue
		}
		if pending.targetPeer == peer {
			delete(h.pendingKnowledge, corrID)
			errEnv := protocol.NewErrorEnvelope(pending.requesterReqID, "node_offline", fmt.Sprintf("node %q disconnected", pending.targetNodeID))
			errEnv.NodeID = pending.targetNodeID
			knowledgeOfflineNotifies = append(knowledgeOfflineNotifies, struct {
				requester *Peer
				env       protocol.Envelope
			}{requester: pending.requester, env: errEnv})
		}
	}
	for reqID, pending := range h.pendingSnapshots {
		if pending.requester == peer || pending.targetPeer == peer {
			delete(h.pendingSnapshots, reqID)
		}
	}
	for reqID, waiter := range h.pendingHTTPRPC {
		if waiter.targetPeer != peer {
			continue
		}
		delete(h.pendingHTTPRPC, reqID)
		nodeID := firstNonEmpty(waiter.nodeID, peer.NodeID())
		errEnv := protocol.NewErrorEnvelope(reqID, "node_offline", fmt.Sprintf("node %q disconnected", nodeID))
		errEnv.NodeID = nodeID
		select {
		case waiter.ch <- errEnv:
		default:
		}
	}

	// Clean up this peer's active subscriptions.
	if subscribedKeys := h.peerSubs[peer.id]; subscribedKeys != nil {
		for key := range subscribedKeys {
			if subs := h.subs[key]; subs != nil {
				delete(subs, peer.id)
				if len(subs) == 0 {
					delete(h.subs, key)
					delete(h.deltaCache, key)
					if entry, ok := h.nodes[key.nodeID]; ok && entry.peer != peer {
						h.unsubscribedNodes[key] = struct{}{}
						unsubNotifies = append(unsubNotifies, struct {
							node *Peer
							key  sessionKey
						}{node: entry.peer, key: key})
					}
				}
			}
		}
		delete(h.peerSubs, peer.id)
	}

	// Remove peer from any pending approval recipient sets.
	for _, pending := range h.approvals {
		delete(pending.recipients, peer.id)
	}

	// If this peer was an online Node, clean up its registry entry, subscriptions, and pending approvals.
	recoveredStableNodeID := ""
	if nodeID := peer.NodeID(); nodeID != "" {
		if entry, ok := h.nodes[nodeID]; ok && entry.peer == peer {
			if !preserveSubsForOversize && h.maybeRecoverOversizeBreakerLocked(nodeID, entry.info.ConnectedAt, now) {
				recoveredStableNodeID = nodeID
			}
			delete(h.nodes, nodeID)

			// Cancel all unresolved approvals belonging to this disconnected Node.
			for approvalID, pending := range h.approvals {
				if pending.nodeID != nodeID {
					continue
				}
				delete(h.approvals, approvalID)

				seen := make(map[string]*Peer)
				for id, p := range pending.recipients {
					if p != peer {
						seen[id] = p
					}
				}
				key := sessionKey{nodeID: nodeID, sessionID: pending.sessionID}
				for id, p := range h.subs[key] {
					if p != peer {
						seen[id] = p
					}
				}
				targets := make([]*Peer, 0, len(seen))
				for _, p := range seen {
					targets = append(targets, p)
				}
				resolvedEnv, err := protocol.NewEnvelope(protocol.TypeApprovalResolved, protocol.ApprovalResolvedPayload{
					ApprovalID: approvalID,
					NodeID:     nodeID,
					SessionID:  pending.sessionID,
					ResolvedAt: now,
					Outcome:    protocol.ApprovalOutcome{Kind: "permission_cancelled"},
				})
				if err == nil {
					resolvedEnv.NodeID = nodeID
					cancelBroadcasts = append(cancelBroadcasts, struct {
						env     protocol.Envelope
						targets []*Peer
					}{env: resolvedEnv, targets: targets})
				}
			}

			// Drop subscription maps targeting the disconnected Node, unless this
			// disconnect was triggered by an oversized inbound frame and subscribers
			// remain tracked for bounded auto-resubscribe / circuit-breaker handling.
			if !preserveSubsForOversize {
				for key, subs := range h.subs {
					if key.nodeID != nodeID {
						continue
					}
					for subPeerID := range subs {
						if set := h.peerSubs[subPeerID]; set != nil {
							delete(set, key)
							if len(set) == 0 {
								delete(h.peerSubs, subPeerID)
							}
						}
					}
					delete(h.subs, key)
				}
			}

			// Wake any legacy untargeted HTTP-bridged RPC waiters targeting the disconnected Node.
			for reqID, waiter := range h.pendingHTTPRPC {
				if waiter.targetPeer != nil || waiter.nodeID != nodeID {
					continue
				}
				delete(h.pendingHTTPRPC, reqID)
				errEnv := protocol.NewErrorEnvelope(reqID, "node_offline", fmt.Sprintf("node %q disconnected", nodeID))
				errEnv.NodeID = nodeID
				select {
				case waiter.ch <- errEnv:
				default:
				}
			}

			// Fail any pending HTTP file streams waiting for the disconnected Node.
			for _, stream := range h.fileStreams {
				if stream.nodeID != nodeID {
					continue
				}
				stream.failHandshake(
					http.StatusServiceUnavailable,
					"node_offline",
					fmt.Sprintf("node %q disconnected", nodeID),
				)
			}

			// Wake any internal snapshot waiters targeting the disconnected Node.
			for key, waiters := range h.snapshotWaiters {
				if key.nodeID != nodeID {
					continue
				}
				delete(h.snapshotWaiters, key)
				for _, ch := range waiters {
					close(ch)
				}
			}

			// Drop cached delta rings belonging to the disconnected Node.
			for key := range h.deltaCache {
				if key.nodeID == nodeID {
					delete(h.deltaCache, key)
				}
			}
			for key := range h.unsubscribedNodes {
				if key.nodeID == nodeID {
					delete(h.unsubscribedNodes, key)
				}
			}

			presenceByTenant := make(map[string]protocol.Envelope)
			for _, other := range h.peers {
				tenantKey := strings.TrimSpace(other.device.UserID)
				env, cached := presenceByTenant[tenantKey]
				if !cached {
					env = h.buildPresenceEnvelopeForDeviceLocked(other.device)
					presenceByTenant[tenantKey] = env
				}
				presenceDeliveries = append(presenceDeliveries, struct {
					target *Peer
					env    protocol.Envelope
				}{target: other, env: env})
			}
		}
	}
	h.mu.Unlock()

	if recoveredStableNodeID != "" {
		h.logger.Info("hub node auto-resubscribe circuit breaker recovered after stable uptime", "nodeId", recoveredStableNodeID)
	}

	for _, n := range unsubNotifies {
		fwd, err := protocol.NewEnvelope(protocol.TypeSessionUnsubscribe, protocol.SessionUnsubscribePayload{
			NodeID:    n.key.nodeID,
			SessionID: n.key.sessionID,
		})
		if err == nil {
			fwd.NodeID = n.key.nodeID
			n.node.SendPriority(fwd)
		}
	}

	for _, b := range cancelBroadcasts {
		for _, target := range b.targets {
			target.SendPriority(b.env)
		}
	}

	for _, n := range knowledgeOfflineNotifies {
		n.requester.SendPriority(n.env)
	}

	for _, d := range presenceDeliveries {
		d.target.SendDelta(d.env)
	}
}
