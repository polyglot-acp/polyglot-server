package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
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
)

type sessionKey struct {
	nodeID    string
	sessionID string
}

type nodeEntry struct {
	peer *Peer
	info protocol.NodeInfo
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

// Hub is the concurrent Milestone 1 C2C WebSocket router, Node presence registry,
// bounded pub/sub delta broker, single-winner approval arbitrator, and cross-device
// orchestration dispatcher.
type Hub struct {
	logger             *slog.Logger
	observer           Observer
	now                func() time.Time
	maxMessageBytes    int64
	writeTimeout       time.Duration
	keepaliveInterval  time.Duration
	keepaliveTimeout   time.Duration
	maxDelegationDepth int
	devLatency         time.Duration
	peerSeq            atomic.Uint64

	mu                sync.RWMutex
	peers             map[string]*Peer
	nodes             map[string]*nodeEntry
	subs              map[sessionKey]map[string]*Peer
	peerSubs          map[string]map[sessionKey]struct{}
	approvals         map[string]*pendingApproval
	resolvedApprovals *idempotencyWindow
	pendingRequests   map[string]*Peer
	pendingHTTPRPC    map[string]*pendingHTTPRPCWaiter
	deltaCache        map[sessionKey]*deltaRing
	unsubscribedNodes map[sessionKey]struct{}
	promptIdempotency *idempotencyWindow
}

// New constructs a ready-to-serve Hub.
func New(opts ...Option) *Hub {
	h := &Hub{
		logger:             slog.Default(),
		observer:           noopObserver{},
		now:                func() time.Time { return time.Now().UTC() },
		maxMessageBytes:    defaultMaxMessageSize,
		writeTimeout:       defaultWriteTimeout,
		keepaliveInterval:  defaultKeepaliveInterval,
		keepaliveTimeout:   defaultKeepaliveTimeout,
		maxDelegationDepth: DefaultMaxDelegationDepth,
		peers:              make(map[string]*Peer),
		nodes:              make(map[string]*nodeEntry),
		subs:               make(map[sessionKey]map[string]*Peer),
		peerSubs:           make(map[string]map[sessionKey]struct{}),
		approvals:          make(map[string]*pendingApproval),
		resolvedApprovals:  newIdempotencyWindow(defaultIdempotencyCap),
		pendingRequests:    make(map[string]*Peer),
		pendingHTTPRPC:     make(map[string]*pendingHTTPRPCWaiter),
		deltaCache:         make(map[sessionKey]*deltaRing),
		unsubscribedNodes:  make(map[sessionKey]struct{}),
		promptIdempotency:  newIdempotencyWindow(defaultIdempotencyCap),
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

// ServeTransport runs the Hub read/write lifecycle over any FrameTransport
// (WebSocket for remote devices, AF_UNIX UDS or loopback WS for local polyglot-acpd).
func (h *Hub) ServeTransport(ctx context.Context, transport FrameTransport, device auth.DeviceRecord) {
	h.serveTransport(ctx, transport, device, "")
}

func (h *Hub) serveTransport(ctx context.Context, transport FrameTransport, device auth.DeviceRecord, boundNodeID string) {
	connCtx, cancel := context.WithCancel(ctx)
	peerID := fmt.Sprintf("peer_%d", h.peerSeq.Add(1))
	peer := newPeer(peerID, device, transport, cancel, h.writeTimeout)
	if boundNodeID != "" {
		peer.setBoundNodeID(boundNodeID)
	}

	var initPresence *protocol.Envelope
	var initInventories []protocol.Envelope

	h.mu.Lock()
	if boundNodeID == "" && len(h.nodes) > 0 {
		pEnv := h.buildPresenceEnvelopeLocked()
		initPresence = &pEnv
		nodeIDs := make([]string, 0, len(h.nodes))
		for id := range h.nodes {
			nodeIDs = append(nodeIDs, id)
		}
		sort.Strings(nodeIDs)
		initInventories = make([]protocol.Envelope, 0, len(nodeIDs))
		for _, id := range nodeIDs {
			if inv, ok := h.buildInventoryEnvelopeLocked(h.nodes[id]); ok {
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
		// Server-dialed bound workers (e.g. AWS Bedrock AgentCore Runtime proxies) emit
		// application-level node.heartbeat text frames every 15s; skip RFC 6455 Ping frames
		// which proxies or split WebSocket sinks may not flush while idle between turns.
		if boundNodeID == "" {
			peer.keepaliveLoop(connCtx, h.keepaliveInterval, h.keepaliveTimeout, h.logger)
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

	// For server-dialed bound workers behind managed proxies (e.g. AWS Bedrock AgentCore),
	// the proxy may either drop server-pushed frames emitted at t=0ms during WebSocket upgrade
	// or defer opening the backend socket until the first client frame arrives. If node.register
	// has not arrived after 150ms, send a lightweight session.list probe to elicit a live reply.
	if boundNodeID != "" {
		go func() {
			delays := []time.Duration{
				150 * time.Millisecond,
				500 * time.Millisecond,
				1500 * time.Millisecond,
				3000 * time.Millisecond,
			}
			for _, d := range delays {
				timer := time.NewTimer(d)
				select {
				case <-connCtx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				if peer.NodeID() != "" {
					return
				}
				if probe, err := protocol.NewEnvelope("session.list", map[string]any{}); err == nil {
					probe.NodeID = boundNodeID
					peer.SendPriority(probe)
				}
			}
		}()
	}

	defer func() {
		nodeID := peer.NodeID()
		h.unregisterPeer(peer)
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
			h.logger.Info("hub peer read ended", "peerId", peer.id, "deviceId", device.ID, "nodeId", peer.NodeID(), "boundNodeId", boundNodeID, "err", err)
			return
		}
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
			if env.Type == "session.list.result" {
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
					return
				case <-timer.C:
				}
			}
		}
		start := time.Now()
		_, finishDispatch := h.observer.StartDispatch(connCtx, env.Type, peer.id, firstNonEmpty(env.NodeID, peer.NodeID()))
		h.dispatch(peer, env)
		finishDispatch(time.Since(start))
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
	info.PendingApprovalCount = h.countNodeApprovalsLocked(entry.info.NodeID)
	return info, true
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
	case protocol.TypeSessionConfigSet:
		h.handleSessionConfigSet(peer, env)
	case protocol.TypeSessionSwitchProvider:
		h.handleSessionSwitchProvider(peer, env)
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
	case protocol.TypeSessionMainlineResetResult,
		protocol.TypeSessionBranchBroadcastResult, protocol.TypeSessionBranchLandResult,
		protocol.TypeSessionBranchLandBatchResult, protocol.TypeSessionBranchPeekResult,
		protocol.TypeSessionSearchResult:
		h.handleCorrelatedReply(peer, env)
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
	case protocol.TypeAck, protocol.TypeError:
		h.handleCorrelatedReply(peer, env)
	default:
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "unsupported_type", fmt.Sprintf("unsupported message type %q", env.Type)))
	}
}

func (h *Hub) handleNodeRegister(peer *Peer, env protocol.Envelope) {
	if peer.device.Role == auth.RoleClient {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_role", "client-only devices cannot register as a node"))
		return
	}

	payload, err := protocol.DecodePayload[protocol.NodeRegisterPayload](env)
	if err != nil {
		h.logger.Warn("hub node.register invalid payload", "peerId", peer.id, "deviceId", peer.device.ID, "err", err)
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}

	nodeID := firstNonEmpty(peer.BoundNodeID(), payload.NodeID, env.NodeID, peer.device.ID)
	name := firstNonEmpty(payload.Name, peer.device.Name)
	kind := firstNonEmpty(payload.Kind, "desktop")
	now := h.now().UTC()

	sessions := stampSessionNodeID(nodeID, payload.Sessions)
	projects := nonNilSlice(payload.Projects)

	var replacedPeer *Peer
	var broadcastTargets []*Peer
	var presenceEnv protocol.Envelope
	var resubscribeSessions []string

	h.mu.Lock()
	if existing, ok := h.nodes[nodeID]; ok && existing.peer != peer {
		if existing.peer.device.ID != peer.device.ID {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_id_conflict", fmt.Sprintf("nodeId %q is already registered by another device", nodeID)))
			return
		}
		replacedPeer = existing.peer
	}

	totalCount := len(sessions)
	if payload.TotalSessionCount != nil && *payload.TotalSessionCount > totalCount {
		totalCount = *payload.TotalSessionCount
	}
	info := protocol.NodeInfo{
		NodeID:               nodeID,
		DeviceID:             peer.device.ID,
		Name:                 name,
		Kind:                 kind,
		Platform:             payload.Platform,
		Arch:                 payload.Arch,
		Hostname:             payload.Hostname,
		AppVersion:           payload.AppVersion,
		Capabilities:         payload.Capabilities,
		Agents:               cloneSlice(payload.Agents),
		Online:               true,
		Status:               "online",
		ConnectedAt:          now,
		LastSeenAt:           now,
		ActiveWorkspacePath:  payload.ActiveWorkspacePath,
		ActiveSessionID:      payload.ActiveSessionID,
		ActiveSessionCount:   totalCount,
		TotalSessionCount:    totalCount,
		HasMoreSessions:      payload.HasMoreSessions || totalCount > len(sessions),
		RunningSessionCount:  countRunningSessions(sessions),
		PendingApprovalCount: h.countNodeApprovalsLocked(nodeID),
		Projects:             projects,
		Sessions:             sessions,
	}
	registeredEntry := &nodeEntry{
		peer: peer,
		info: info,
	}
	h.nodes[nodeID] = registeredEntry
	peer.setNodeID(nodeID)

	// Invalidate any stale delta cache for this node and collect active session
	// subscriptions so a reconnected / replaced node resumes relay streaming.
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
	for key, subs := range h.subs {
		if key.nodeID == nodeID && len(subs) > 0 {
			resubscribeSessions = append(resubscribeSessions, key.sessionID)
		}
	}

	presenceEnv = h.buildPresenceEnvelopeLocked()
	inventoryEnv, hasInventory := h.buildInventoryEnvelopeLocked(registeredEntry)
	for _, other := range h.peers {
		if other != peer {
			broadcastTargets = append(broadcastTargets, other)
		}
	}
	h.mu.Unlock()

	if replacedPeer != nil {
		replacedPeer.closeWithStatus(websocket.StatusGoingAway, "replaced by newer connection")
	}

	peer.SendPriority(protocol.NewAckEnvelope(env.ID, nodeID, "registered"))
	for _, sessionID := range resubscribeSessions {
		includeThoughts := true
		resubEnv, err := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
			NodeID:          nodeID,
			SessionID:       sessionID,
			IncludeThoughts: &includeThoughts,
		})
		if err == nil {
			resubEnv.NodeID = nodeID
			peer.SendPriority(resubEnv)
		}
	}
	for _, target := range broadcastTargets {
		target.SendDelta(presenceEnv)
		if hasInventory {
			target.SendDelta(inventoryEnv)
		}
	}
	h.notifyStats()
	h.logger.Info("hub node registered", "nodeId", nodeID, "deviceId", peer.device.ID, "kind", kind)
}

func (h *Hub) handleNodeHeartbeat(peer *Peer, env protocol.Envelope) {
	payload, _ := protocol.DecodePayload[protocol.NodeHeartbeatPayload](env)
	nodeID := firstNonEmpty(peer.NodeID(), payload.NodeID, env.NodeID)
	if nodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_not_registered", "must send node.register before node.heartbeat"))
		return
	}

	now := h.now().UTC()

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_not_registered", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}
	entry.info.LastSeenAt = now
	if payload.Status != "" {
		entry.info.Status = payload.Status
	}
	if payload.ActiveSessionCount > 0 {
		entry.info.ActiveSessionCount = payload.ActiveSessionCount
	}
	if payload.RunningSessionCount > 0 {
		entry.info.RunningSessionCount = payload.RunningSessionCount
	}
	h.mu.Unlock()

	resp, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID:               nodeID,
		Status:               firstNonEmpty(payload.Status, "online"),
		ActiveSessionCount:   payload.ActiveSessionCount,
		RunningSessionCount:  payload.RunningSessionCount,
		PendingApprovalCount: payload.PendingApprovalCount,
	})
	resp.NodeID = nodeID
	resp.CorrelationID = env.ID
	peer.SendPriority(resp)
}

func (h *Hub) handleNodeInventory(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeInventoryPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	nodeID := firstNonEmpty(payload.NodeID, env.NodeID, peer.NodeID())
	if nodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "missing nodeId"))
		return
	}

	sessions := stampSessionNodeID(nodeID, payload.Sessions)
	projects := nonNilSlice(payload.Projects)
	now := h.now().UTC()

	var fanoutTargets []*Peer

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}
	entry.info.Projects = projects
	entry.info.Sessions = sessions
	if payload.Agents != nil {
		entry.info.Agents = cloneSlice(payload.Agents)
	}
	entry.info.ActiveWorkspacePath = payload.ActiveWorkspacePath
	entry.info.ActiveSessionID = payload.ActiveSessionID
	totalCount := len(sessions)
	if payload.TotalSessionCount != nil && *payload.TotalSessionCount > totalCount {
		totalCount = *payload.TotalSessionCount
	}
	entry.info.ActiveSessionCount = totalCount
	entry.info.TotalSessionCount = totalCount
	entry.info.HasMoreSessions = payload.HasMoreSessions || totalCount > len(sessions)
	entry.info.RunningSessionCount = countRunningSessions(sessions)
	entry.info.LastSeenAt = now

	for _, other := range h.peers {
		if other != peer {
			fanoutTargets = append(fanoutTargets, other)
		}
	}
	h.mu.Unlock()

	payload.NodeID = nodeID
	payload.Projects = projects
	payload.Sessions = sessions
	out, err := protocol.NewEnvelope(protocol.TypeNodeInventory, payload)
	if err != nil {
		return
	}
	out.NodeID = nodeID

	for _, target := range fanoutTargets {
		target.SendDelta(out)
	}
}

func (h *Hub) handleSessionCreate(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionCreatePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.create requires nodeId"))
		return
	}

	h.mu.Lock()
	entry, ok := h.nodes[targetNodeID]
	if !ok {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", targetNodeID)))
		return
	}
	if env.ID != "" {
		h.pendingRequests[env.ID] = peer
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	payload.NodeID = targetNodeID
	fwd, err := protocol.NewEnvelope(protocol.TypeSessionCreate, payload)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	fwd.NodeID = targetNodeID
	fwd.CorrelationID = env.ID
	nodePeer.SendPriority(fwd)
}

func (h *Hub) handleSessionConfigSet(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionConfigSetPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.ConfigID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.config.set requires nodeId, sessionId, and configId"))
		return
	}

	h.mu.Lock()
	entry, ok := h.nodes[targetNodeID]
	if !ok {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", targetNodeID)))
		return
	}
	if env.ID != "" {
		h.pendingRequests[env.ID] = peer
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	payload.NodeID = targetNodeID
	fwd, err := protocol.NewEnvelope(protocol.TypeSessionConfigSet, payload)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	fwd.NodeID = targetNodeID
	fwd.CorrelationID = env.ID
	nodePeer.SendPriority(fwd)
}

func (h *Hub) handleSessionSwitchProvider(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionSwitchProviderPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.TargetAgentID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.switch_provider requires nodeId, sessionId, and targetAgentId"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionSwitchProvider, payload)
}

func (h *Hub) handleSessionMainlineReset(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionMainlineResetPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.AnchorEntryID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.mainline.reset requires nodeId, sessionId, and anchorEntryId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionMainlineReset, payload)
}

func (h *Hub) handleSessionMainlineUndoReset(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionMainlineUndoResetPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.mainline.undo_reset requires nodeId and sessionId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionMainlineUndoReset, payload)
}

func (h *Hub) handleSessionBranchDispose(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchDisposePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.BranchID) == "" || strings.TrimSpace(payload.Reason) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.dispose requires nodeId, sessionId, branchId, and reason"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchDispose, payload)
}

func (h *Hub) handleSessionBranchBroadcast(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchBroadcastPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || len(payload.Targets) == 0 {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.broadcast requires nodeId, sessionId, and at least one target"))
		return
	}
	if len(payload.Targets) > MaxBroadcastTargets {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", fmt.Sprintf("session.branch.broadcast supports at most %d targets", MaxBroadcastTargets)))
		return
	}
	if strings.TrimSpace(payload.Prompt) == "" && len(payload.Blocks) == 0 && len(payload.Attachments) == 0 {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.broadcast requires a non-empty prompt"))
		return
	}
	for _, t := range payload.Targets {
		if strings.TrimSpace(t.AgentProfileID) == "" {
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.broadcast targets require agentProfileId"))
			return
		}
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchBroadcast, payload)
}

func (h *Hub) handleSessionBranchFork(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchForkPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.AnchorEntryID) == "" || strings.TrimSpace(payload.AgentProfileID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.fork requires nodeId, sessionId, anchorEntryId, and agentProfileId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchFork, payload)
}

func (h *Hub) handleSessionBranchLand(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchLandPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.BranchID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.land requires nodeId, sessionId, and branchId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchLand, payload)
}

func (h *Hub) handleSessionBranchLandBatch(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchLandBatchPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || len(payload.BranchIDs) == 0 {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.land_batch requires nodeId, sessionId, and at least one branchId"))
		return
	}
	for _, bid := range payload.BranchIDs {
		if strings.TrimSpace(bid) == "" {
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.land_batch branchIds must be non-empty"))
			return
		}
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchLandBatch, payload)
}

func (h *Hub) handleSessionBranchCancel(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchCancelPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.BranchID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.cancel requires nodeId, sessionId, and branchId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchCancel, payload)
}

func (h *Hub) handleSessionBranchPrune(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchPrunePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.BranchID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.prune requires nodeId, sessionId, and branchId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchPrune, payload)
}

func (h *Hub) handleSessionBranchPeek(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchPeekPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.peek requires nodeId and sessionId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchPeek, payload)
}

func (h *Hub) handleSessionBranchSend(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchSendPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.BranchID) == "" || strings.TrimSpace(payload.Prompt) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.send requires nodeId, sessionId, branchId, and prompt"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchSend, payload)
}

func (h *Hub) handleSessionBranchUpdate(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchUpdatePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.BranchID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.update requires nodeId, sessionId, and branchId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchUpdate, payload)
}

func (h *Hub) handleSessionBranchRestore(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchRestorePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.BranchID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.restore requires nodeId, sessionId, and branchId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBranchRestore, payload)
}

func (h *Hub) handleSessionSearch(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionSearchPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.Query) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.search requires nodeId and query"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionSearch, payload)
}

func (h *Hub) handleSessionBranchDisposed(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBranchDisposedPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	nodeID := firstNonEmpty(env.NodeID, peer.NodeID())
	sessionID := strings.TrimSpace(payload.SessionID)
	if nodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.branch.disposed requires nodeId and sessionId"))
		return
	}

	corr := strings.TrimSpace(env.CorrelationID)
	var (
		requester  *Peer
		httpWaiter *pendingHTTPRPCWaiter
		fanout     []*Peer
	)

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}
	entry.info.LastSeenAt = h.now().UTC()

	if corr != "" {
		if target, found := h.pendingRequests[corr]; found {
			delete(h.pendingRequests, corr)
			if target != nil && target != peer {
				requester = target
			}
		} else if w := h.pendingHTTPRPC[corr]; w != nil {
			delete(h.pendingHTTPRPC, corr)
			httpWaiter = w
		}
	}

	key := sessionKey{nodeID: nodeID, sessionID: sessionID}
	for _, sub := range h.subs[key] {
		if sub != nil && sub != peer && sub != requester {
			fanout = append(fanout, sub)
		}
	}
	h.mu.Unlock()

	base := env
	base.Version = protocol.ProtocolVersion
	base.NodeID = nodeID
	if base.ID == "" {
		base.ID = protocol.NewMessageID()
	}
	if base.Timestamp.IsZero() {
		base.Timestamp = h.now().UTC()
	}

	if httpWaiter != nil {
		select {
		case httpWaiter.ch <- base:
		default:
		}
	} else if requester != nil {
		requester.SendPriority(base)
	}

	if len(fanout) > 0 {
		broadcast := base
		broadcast.CorrelationID = ""
		for _, sub := range fanout {
			sub.SendPriority(broadcast)
		}
	}
}

func (h *Hub) forwardCorrelatedNodeRequest(peer *Peer, env protocol.Envelope, targetNodeID string, msgType string, payload any) {
	h.mu.Lock()
	entry, ok := h.nodes[targetNodeID]
	if !ok {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", targetNodeID)))
		return
	}
	if env.ID != "" {
		h.pendingRequests[env.ID] = peer
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	fwd, err := protocol.NewEnvelope(msgType, payload)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	fwd.NodeID = targetNodeID
	fwd.CorrelationID = env.ID
	nodePeer.SendPriority(fwd)
}

func (h *Hub) handleSessionShell(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionShellPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.Command) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.shell requires nodeId, sessionId, and command"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionShell, payload)
}

func (h *Hub) handleShellHighlight(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.ShellHighlightPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "shell.highlight requires nodeId"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeShellHighlight, payload)
}

func (h *Hub) handleShellComplete(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.ShellCompletePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "shell.complete requires nodeId"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeShellComplete, payload)
}

func (h *Hub) handleNodeSkillsList(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeSkillsListPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.skills.list requires nodeId"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeNodeSkillsList, payload)
}

func (h *Hub) handleNodeSessionsList(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeSessionsListPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.sessions.list requires nodeId"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeNodeSessionsList, payload)
}

func (h *Hub) handleSessionEntriesPage(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionEntriesPagePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	sessionID := strings.TrimSpace(payload.SessionID)
	if targetNodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.entries.page requires nodeId and sessionId"))
		return
	}
	payload.NodeID = targetNodeID
	payload.SessionID = sessionID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionEntriesPage, payload)
}

func (h *Hub) handleNodeFileRead(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeFileReadPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.Path) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.file.read requires nodeId and path"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeNodeFileRead, payload)
}

func (h *Hub) handleNodeFileWrite(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeFileWritePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.Path) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.file.write requires nodeId and path"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeNodeFileWrite, payload)
}

func (h *Hub) handleNodeMcpCall(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeMcpCallPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	toolName := strings.TrimSpace(payload.ToolName)
	if targetNodeID == "" || toolName == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.mcp.call requires nodeId and toolName"))
		return
	}
	if len(payload.DelegationChain) >= h.maxDelegationDepth {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "max_depth_exceeded", fmt.Sprintf("delegation depth exceeded limit (%d)", h.maxDelegationDepth)))
		return
	}
	payload.NodeID = targetNodeID
	payload.ToolName = toolName
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeNodeMcpCall, payload)
}

func (h *Hub) handleCorrelatedReply(peer *Peer, env protocol.Envelope) {
	corr := strings.TrimSpace(env.CorrelationID)
	if corr == "" {
		return
	}
	h.mu.Lock()
	target, ok := h.pendingRequests[corr]
	if ok {
		delete(h.pendingRequests, corr)
	}
	var httpWaiter *pendingHTTPRPCWaiter
	if !ok {
		httpWaiter = h.pendingHTTPRPC[corr]
		if httpWaiter != nil {
			delete(h.pendingHTTPRPC, corr)
		}
	}
	h.mu.Unlock()
	if httpWaiter != nil {
		out := env
		out.Version = protocol.ProtocolVersion
		if out.NodeID == "" {
			out.NodeID = peer.NodeID()
		}
		select {
		case httpWaiter.ch <- out:
		default:
		}
		return
	}
	if !ok || target == nil || target == peer {
		return
	}
	out := env
	out.Version = protocol.ProtocolVersion
	if out.NodeID == "" {
		out.NodeID = peer.NodeID()
	}
	target.SendPriority(out)
}

func (h *Hub) handleSessionSubscribe(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionSubscribePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}

	nodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	sessionID := strings.TrimSpace(payload.SessionID)
	if nodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.subscribe requires nodeId and sessionId"))
		return
	}

	key := sessionKey{nodeID: nodeID, sessionID: sessionID}

	var nodePeer *Peer
	var pendingToReplay []protocol.Envelope
	var cacheStatus replayStatus
	var cachedDeltas []protocol.Envelope

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", nodeID)))
		return
	}
	nodePeer = entry.peer

	if h.subs[key] == nil {
		h.subs[key] = make(map[string]*Peer)
	}
	h.subs[key][peer.id] = peer

	if h.peerSubs[peer.id] == nil {
		h.peerSubs[peer.id] = make(map[sessionKey]struct{})
	}
	h.peerSubs[peer.id][key] = struct{}{}

	_, nodeUnsubscribed := h.unsubscribedNodes[key]
	if payload.FromSeq != nil && !nodeUnsubscribed {
		cacheStatus, cachedDeltas = h.deltaCache[key].ReplaySince(*payload.FromSeq)
	}
	willServeFromCache := payload.FromSeq != nil && !nodeUnsubscribed && (cacheStatus == replayUpToDate || cacheStatus == replayDeltas)
	if !willServeFromCache {
		delete(h.unsubscribedNodes, key)
	}

	// Replay any active pending approvals for this session so late-joining clients can decide.
	for _, pending := range h.approvals {
		if pending.nodeID == nodeID && pending.sessionID == sessionID {
			pending.recipients[peer.id] = peer
			replayType := firstNonEmpty(pending.msgType, protocol.TypeApprovalRequest)
			if replayEnv, err := protocol.NewEnvelope(replayType, pending.request); err == nil {
				replayEnv.NodeID = nodeID
				pendingToReplay = append(pendingToReplay, replayEnv)
			}
		}
	}
	h.mu.Unlock()

	if willServeFromCache {
		detail := "up_to_date"
		if cacheStatus == replayDeltas {
			detail = "replayed"
		}
		peer.SendPriority(protocol.NewAckEnvelope(env.ID, nodeID, detail))
		for _, missed := range cachedDeltas {
			peer.SendPriority(missed)
		}
		for _, replay := range pendingToReplay {
			peer.SendPriority(replay)
		}
		return
	}

	peer.SendPriority(protocol.NewAckEnvelope(env.ID, nodeID, "subscribed"))

	// Notify the owning Node so it can start streaming deltas / send an initial snapshot.
	if nodePeer != nil && nodePeer != peer {
		payload.NodeID = nodeID
		fwd, err := protocol.NewEnvelope(protocol.TypeSessionSubscribe, payload)
		if err == nil {
			fwd.NodeID = nodeID
			fwd.CorrelationID = env.ID
			nodePeer.SendPriority(fwd)
		}
	}

	for _, replay := range pendingToReplay {
		peer.SendPriority(replay)
	}
}

func (h *Hub) handleSessionUnsubscribe(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionUnsubscribePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}

	nodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	sessionID := strings.TrimSpace(payload.SessionID)
	if nodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.unsubscribe requires nodeId and sessionId"))
		return
	}

	key := sessionKey{nodeID: nodeID, sessionID: sessionID}
	var notifyNode *Peer

	h.mu.Lock()
	if subscribers := h.subs[key]; subscribers != nil {
		delete(subscribers, peer.id)
		if len(subscribers) == 0 {
			delete(h.subs, key)
			delete(h.deltaCache, key)
			if entry, ok := h.nodes[nodeID]; ok && entry.peer != peer {
				h.unsubscribedNodes[key] = struct{}{}
				notifyNode = entry.peer
			}
		}
	}
	if set := h.peerSubs[peer.id]; set != nil {
		delete(set, key)
		if len(set) == 0 {
			delete(h.peerSubs, peer.id)
		}
	}
	h.mu.Unlock()

	peer.SendPriority(protocol.NewAckEnvelope(env.ID, nodeID, "unsubscribed"))

	if notifyNode != nil {
		payload.NodeID = nodeID
		fwd, err := protocol.NewEnvelope(protocol.TypeSessionUnsubscribe, payload)
		if err == nil {
			fwd.NodeID = nodeID
			notifyNode.SendPriority(fwd)
		}
	}
}

func (h *Hub) handleSessionDelta(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionDeltaPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	nodeID := firstNonEmpty(payload.NodeID, env.NodeID, peer.NodeID())
	sessionID := strings.TrimSpace(payload.SessionID)
	if nodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.delta requires nodeId and sessionId"))
		return
	}

	key := sessionKey{nodeID: nodeID, sessionID: sessionID}
	var targets []*Peer

	out := env
	out.Version = protocol.ProtocolVersion
	out.NodeID = nodeID
	if out.ID == "" {
		out.ID = protocol.NewMessageID()
	}
	if out.Timestamp.IsZero() {
		out.Timestamp = h.now().UTC()
	}

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}
	entry.info.LastSeenAt = h.now().UTC()
	h.applyDeltaStatusUpdateLocked(entry, sessionID, payload.Ops)

	_, nodeUnsubscribed := h.unsubscribedNodes[key]
	if payload.Seq > 0 && !nodeUnsubscribed {
		ring := h.deltaCache[key]
		if ring == nil {
			ring = newDeltaRing(defaultDeltaRingCap)
			h.deltaCache[key] = ring
		}
		ring.Record(payload.Seq, out)
	}

	for _, sub := range h.subs[key] {
		if sub != peer {
			targets = append(targets, sub)
		}
	}
	h.mu.Unlock()

	for _, sub := range targets {
		sub.SendDelta(out)
	}
}

func (h *Hub) handleSessionSnapshot(peer *Peer, env protocol.Envelope) {
	var snap struct {
		Header struct {
			ID     string `json:"id"`
			NodeID string `json:"nodeId"`
		} `json:"header"`
		SessionID        string                            `json:"sessionId"`
		PendingApproval  *protocol.ApprovalRequestPayload  `json:"pendingApproval,omitempty"`
		PendingApprovals []protocol.ApprovalRequestPayload `json:"pendingApprovals"`
	}
	if err := json.Unmarshal(env.Payload, &snap); err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}

	nodeID := firstNonEmpty(env.NodeID, snap.Header.NodeID, peer.NodeID())
	sessionID := firstNonEmpty(snap.Header.ID, snap.SessionID)
	if nodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.snapshot requires nodeId and session header id"))
		return
	}

	// Collect any pending approvals embedded in the authoritative session snapshot
	// so approvals created before a client subscribed (or across Hub restarts / Node
	// reconnects) are immediately hydrated into Hub arbitration state.
	incomingApprovals := make(map[string]protocol.ApprovalRequestPayload)
	if snap.PendingApproval != nil {
		if id := strings.TrimSpace(snap.PendingApproval.ApprovalID); id != "" {
			appr := *snap.PendingApproval
			appr.ApprovalID = id
			appr.NodeID = nodeID
			appr.SessionID = firstNonEmpty(appr.SessionID, sessionID)
			incomingApprovals[id] = appr
		}
	}
	for _, appr := range snap.PendingApprovals {
		if id := strings.TrimSpace(appr.ApprovalID); id != "" {
			appr.ApprovalID = id
			appr.NodeID = nodeID
			appr.SessionID = firstNonEmpty(appr.SessionID, sessionID)
			incomingApprovals[id] = appr
		}
	}

	key := sessionKey{nodeID: nodeID, sessionID: sessionID}
	now := h.now().UTC()
	var targets []*Peer
	approvalsChanged := false

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}
	for _, sub := range h.subs[key] {
		if sub != peer {
			targets = append(targets, sub)
		}
	}

	for id, appr := range incomingApprovals {
		if h.resolvedApprovals.Contains(id) {
			continue
		}
		if existing, exists := h.approvals[id]; exists {
			for _, sub := range targets {
				existing.recipients[sub.id] = sub
			}
			continue
		}
		if appr.ReceivedAt.IsZero() {
			appr.ReceivedAt = now
		}
		recipients := make(map[string]*Peer, len(targets))
		for _, sub := range targets {
			recipients[sub.id] = sub
		}
		h.approvals[id] = &pendingApproval{
			msgType:    protocol.TypeApprovalRequested,
			request:    appr,
			nodeID:     nodeID,
			sessionID:  appr.SessionID,
			createdAt:  now,
			recipients: recipients,
		}
		approvalsChanged = true
	}

	// When the snapshot explicitly includes the authoritative `pendingApprovals`
	// list (even when empty), prune any stale Hub approvals for this session that
	// the owning Node no longer reports as pending.
	if snap.PendingApprovals != nil {
		for id, pending := range h.approvals {
			if pending.nodeID == nodeID && pending.sessionID == sessionID {
				if _, stillPending := incomingApprovals[id]; !stillPending {
					delete(h.approvals, id)
					approvalsChanged = true
				}
			}
		}
	}
	if approvalsChanged {
		entry.info.PendingApprovalCount = h.countNodeApprovalsLocked(nodeID)
	}
	h.mu.Unlock()

	if approvalsChanged {
		h.notifyStats()
	}

	out := env
	out.Version = protocol.ProtocolVersion
	out.NodeID = nodeID
	for _, sub := range targets {
		sub.SendPriority(out)
	}
}

func (h *Hub) handleSessionPrompt(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionPromptPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	nodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	sessionID := strings.TrimSpace(payload.SessionID)
	if nodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.prompt requires nodeId and sessionId"))
		return
	}
	if strings.TrimSpace(payload.Prompt) == "" && len(payload.Attachments) == 0 && !payload.ForceInterrupt {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "prompt cannot be empty"))
		return
	}

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", nodeID)))
		return
	}
	if cmid := strings.TrimSpace(payload.ClientMessageID); cmid != "" {
		dedupKey := nodeID + ":" + sessionID + ":" + cmid
		if !h.promptIdempotency.CheckAndRecord(dedupKey) {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewAckEnvelope(env.ID, nodeID, "duplicate_ignored"))
			return
		}
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	// Stamp server-verified sender provenance.
	payload.NodeID = nodeID
	payload.SessionID = sessionID
	payload.SenderDeviceID = peer.device.ID
	payload.SenderDeviceName = peer.device.Name

	fwd, err := protocol.NewEnvelope(env.Type, payload)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	fwd.NodeID = nodeID
	fwd.CorrelationID = env.ID

	nodePeer.SendPriority(fwd)
}

func (h *Hub) handlePromptCancel(peer *Peer, env protocol.Envelope) {
	var body struct {
		NodeID    string `json:"nodeId"`
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(env.Payload, &body); err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	nodeID := firstNonEmpty(body.NodeID, env.NodeID)
	if nodeID == "" || strings.TrimSpace(body.SessionID) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "prompt.cancel requires nodeId and sessionId"))
		return
	}

	h.mu.RLock()
	entry, ok := h.nodes[nodeID]
	h.mu.RUnlock()
	if !ok {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", nodeID)))
		return
	}

	fwd := env
	fwd.Version = protocol.ProtocolVersion
	fwd.NodeID = nodeID
	entry.peer.SendPriority(fwd)
}

func (h *Hub) handlePromptQueueControl(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.PromptQueueControlPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	if targetNodeID == "" || strings.TrimSpace(payload.SessionID) == "" || strings.TrimSpace(payload.Action) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "prompt.queue.control requires nodeId, sessionId, and action"))
		return
	}
	payload.NodeID = targetNodeID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypePromptQueueControl, payload)
}

func (h *Hub) handleApprovalRequest(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.ApprovalRequestPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	nodeID := firstNonEmpty(payload.NodeID, env.NodeID, peer.NodeID())
	approvalID := strings.TrimSpace(payload.ApprovalID)
	sessionID := strings.TrimSpace(payload.SessionID)
	if nodeID == "" || approvalID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "approval.request requires nodeId, approvalId, and sessionId"))
		return
	}

	now := h.now().UTC()
	if payload.ReceivedAt.IsZero() {
		payload.ReceivedAt = now
	}
	payload.NodeID = nodeID
	payload.SessionID = sessionID

	key := sessionKey{nodeID: nodeID, sessionID: sessionID}
	var targets []*Peer

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}
	if h.resolvedApprovals.Contains(approvalID) {
		h.mu.Unlock()
		return
	}
	if existing, exists := h.approvals[approvalID]; exists {
		if existing.nodeID != nodeID || existing.sessionID != sessionID {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "duplicate_approval", fmt.Sprintf("approval %q is already pending", approvalID)))
			return
		}
		existing.request = payload
		for _, sub := range h.subs[key] {
			if sub != peer {
				if _, alreadySent := existing.recipients[sub.id]; !alreadySent {
					existing.recipients[sub.id] = sub
					targets = append(targets, sub)
				}
			}
		}
		h.mu.Unlock()
		if len(targets) > 0 {
			fwd, err := protocol.NewEnvelope(env.Type, payload)
			if err == nil {
				fwd.NodeID = nodeID
				for _, sub := range targets {
					sub.SendPriority(fwd)
				}
			}
		}
		return
	}

	recipients := make(map[string]*Peer)
	for _, sub := range h.subs[key] {
		if sub != peer {
			recipients[sub.id] = sub
			targets = append(targets, sub)
		}
	}

	h.approvals[approvalID] = &pendingApproval{
		msgType:    env.Type,
		request:    payload,
		nodeID:     nodeID,
		sessionID:  sessionID,
		createdAt:  now,
		recipients: recipients,
	}
	entry.info.PendingApprovalCount = h.countNodeApprovalsLocked(nodeID)
	h.mu.Unlock()
	h.notifyStats()

	fwd, err := protocol.NewEnvelope(env.Type, payload)
	if err != nil {
		return
	}
	fwd.NodeID = nodeID
	for _, sub := range targets {
		sub.SendPriority(fwd)
	}
}

func (h *Hub) handleApprovalDecision(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.ApprovalDecisionPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	approvalID := strings.TrimSpace(payload.ApprovalID)
	if approvalID == "" || strings.TrimSpace(payload.Outcome.Kind) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "approval.decision requires approvalId and outcome.kind"))
		return
	}

	now := h.now().UTC()
	var (
		nodePeer        *Peer
		nodeID          string
		sessionID       string
		broadcastPeers  []*Peer
		resolvedPayload protocol.ApprovalResolvedPayload
	)

	h.mu.Lock()
	pending, ok := h.approvals[approvalID]
	if !ok {
		if h.resolvedApprovals.Contains(approvalID) {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "approval_already_resolved", fmt.Sprintf("approval %q is already resolved or unknown", approvalID)))
			return
		}
		// Fallback pass-through: when Hub has no cached record (e.g. Hub restarted
		// or approval predated any client subscription) and the caller identifies an
		// online owning Node + session, delegate authoritative arbitration to that
		// Node's embedded engine so pending approvals remain resolvable.
		targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
		targetSessionID := strings.TrimSpace(payload.SessionID)
		if targetNodeID != "" && targetSessionID != "" {
			entry, nodeOnline := h.nodes[targetNodeID]
			if !nodeOnline {
				h.mu.Unlock()
				peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("owning node %q is offline", targetNodeID)))
				return
			}
			if env.ID != "" {
				h.pendingRequests[env.ID] = peer
			}
			nodePeer = entry.peer
			h.mu.Unlock()

			payload.NodeID = targetNodeID
			payload.SessionID = targetSessionID
			payload.DecidedByDeviceID = peer.device.ID
			decisionEnv, err := protocol.NewEnvelope(env.Type, payload)
			if err == nil {
				decisionEnv.NodeID = targetNodeID
				decisionEnv.CorrelationID = env.ID
				nodePeer.SendPriority(decisionEnv)
			}
			return
		}
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "approval_already_resolved", fmt.Sprintf("approval %q is already resolved or unknown", approvalID)))
		return
	}

	// Validate optionId when selecting a permission option.
	if payload.Outcome.Kind == "permission_selected" {
		if strings.TrimSpace(payload.Outcome.OptionID) == "" {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_approval_option", "permission_selected requires a non-empty optionId"))
			return
		}
		if pending.request.Permission != nil && len(pending.request.Permission.Options) > 0 {
			validOption := false
			for _, opt := range pending.request.Permission.Options {
				if opt.OptionID == payload.Outcome.OptionID {
					validOption = true
					break
				}
			}
			if !validOption {
				h.mu.Unlock()
				peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_approval_option", fmt.Sprintf("optionId %q is not offered for approval %q", payload.Outcome.OptionID, approvalID)))
				return
			}
		}
	}

	nodeID = pending.nodeID
	sessionID = pending.sessionID

	entry, nodeOnline := h.nodes[nodeID]
	if !nodeOnline {
		delete(h.approvals, approvalID)
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("owning node %q is offline", nodeID)))
		return
	}
	nodePeer = entry.peer

	// Atomic single-winner claim: delete from pending map while holding write lock.
	delete(h.approvals, approvalID)
	h.resolvedApprovals.CheckAndRecord(approvalID)
	entry.info.PendingApprovalCount = h.countNodeApprovalsLocked(nodeID)

	winnerID := peer.device.ID
	resolvedPayload = protocol.ApprovalResolvedPayload{
		ApprovalID:     approvalID,
		NodeID:         nodeID,
		SessionID:      sessionID,
		WinnerDeviceID: &winnerID,
		ResolvedAt:     now,
		Outcome:        payload.Outcome,
	}

	// Gather union of all recipients who saw the prompt, current session subscribers, and winner.
	seen := make(map[string]*Peer)
	for id, p := range pending.recipients {
		seen[id] = p
	}
	key := sessionKey{nodeID: nodeID, sessionID: sessionID}
	for id, p := range h.subs[key] {
		if p != nodePeer {
			seen[id] = p
		}
	}
	seen[peer.id] = peer
	for _, p := range seen {
		broadcastPeers = append(broadcastPeers, p)
	}
	h.mu.Unlock()
	h.notifyStats()

	// Forward winning decision exclusively to owning Node.
	payload.NodeID = nodeID
	payload.SessionID = sessionID
	payload.DecidedByDeviceID = winnerID
	decisionEnv, err := protocol.NewEnvelope(env.Type, payload)
	if err == nil {
		decisionEnv.NodeID = nodeID
		decisionEnv.CorrelationID = env.ID
		nodePeer.SendPriority(decisionEnv)
	}

	// Broadcast approval.resolved immediately to all attached Clients to clear prompts.
	resolvedEnv, err := protocol.NewEnvelope(protocol.TypeApprovalResolved, resolvedPayload)
	if err == nil {
		resolvedEnv.NodeID = nodeID
		for _, target := range broadcastPeers {
			target.SendPriority(resolvedEnv)
		}
	}
}

func (h *Hub) handleApprovalResolved(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.ApprovalResolvedPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	nodeID := firstNonEmpty(payload.NodeID, env.NodeID, peer.NodeID())
	approvalID := strings.TrimSpace(payload.ApprovalID)
	sessionID := strings.TrimSpace(payload.SessionID)
	if nodeID == "" || approvalID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "approval.resolved requires nodeId and approvalId"))
		return
	}

	now := h.now().UTC()
	var (
		broadcastPeers []*Peer
		statsChanged   bool
	)

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}

	var requester *Peer
	if corr := strings.TrimSpace(env.CorrelationID); corr != "" {
		if w, found := h.pendingRequests[corr]; found {
			delete(h.pendingRequests, corr)
			if w != nil && w != peer {
				requester = w
			}
		}
	}

	alreadyResolved := h.resolvedApprovals.Contains(approvalID)
	pending, wasPending := h.approvals[approvalID]
	if wasPending {
		if sessionID == "" {
			sessionID = pending.sessionID
		}
		delete(h.approvals, approvalID)
		entry.info.PendingApprovalCount = h.countNodeApprovalsLocked(nodeID)
		statsChanged = true
	}
	h.resolvedApprovals.CheckAndRecord(approvalID)

	// Broadcast to clients when the approval was resolved locally on the Node or
	// through a pass-through decision (avoid duplicate broadcast when Hub already
	// arbitrated and broadcast in handleApprovalDecision).
	if wasPending || !alreadyResolved || requester != nil {
		seen := make(map[string]*Peer)
		if wasPending {
			for id, p := range pending.recipients {
				if p != peer {
					seen[id] = p
				}
			}
		}
		if sessionID != "" {
			key := sessionKey{nodeID: nodeID, sessionID: sessionID}
			for id, p := range h.subs[key] {
				if p != peer {
					seen[id] = p
				}
			}
		}
		if requester != nil {
			seen[requester.id] = requester
		}
		for _, p := range seen {
			broadcastPeers = append(broadcastPeers, p)
		}
	}
	h.mu.Unlock()

	if statsChanged {
		h.notifyStats()
	}

	if len(broadcastPeers) == 0 {
		return
	}

	payload.ApprovalID = approvalID
	payload.NodeID = nodeID
	payload.SessionID = sessionID
	if payload.ResolvedAt.IsZero() {
		payload.ResolvedAt = now
	}
	resolvedEnv, err := protocol.NewEnvelope(protocol.TypeApprovalResolved, payload)
	if err == nil {
		resolvedEnv.NodeID = nodeID
		for _, target := range broadcastPeers {
			target.SendPriority(resolvedEnv)
		}
	}
}

func (h *Hub) handleSessionDispatch(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionDispatchPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}

	targetNodeID := firstNonEmpty(derefString(payload.TargetNodeID), env.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.dispatch requires targetNodeId"))
		return
	}
	if strings.TrimSpace(payload.Prompt) == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "prompt cannot be empty"))
		return
	}

	// Enforce cycle detection & max recursion depth aligned with PolyglotLocalApiService.sendToSession().
	if targetSession := strings.TrimSpace(derefString(payload.SessionID)); targetSession != "" {
		if slices.Contains(payload.DelegationChain, targetSession) {
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "cycle_detected", fmt.Sprintf("cross-session cycle detected for target session %q", targetSession)))
			return
		}
	}
	if len(payload.DelegationChain) >= h.maxDelegationDepth {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "max_depth_exceeded", fmt.Sprintf("maximum delegation depth (%d) exceeded", h.maxDelegationDepth)))
		return
	}

	h.mu.RLock()
	entry, ok := h.nodes[targetNodeID]
	h.mu.RUnlock()
	if !ok {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("target node %q is offline", targetNodeID)))
		return
	}

	if callerNode := peer.NodeID(); callerNode != "" && derefString(payload.CallerNodeID) == "" {
		payload.CallerNodeID = &callerNode
	}
	payload.TargetNodeID = &targetNodeID

	fwd, err := protocol.NewEnvelope(env.Type, payload)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	fwd.NodeID = targetNodeID
	fwd.CorrelationID = env.ID

	entry.peer.SendPriority(fwd)
}

func (h *Hub) handleSessionDispatchResult(peer *Peer, env protocol.Envelope) {
	targetNodeID := strings.TrimSpace(env.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "orchestration.send_to_session.result requires target nodeId"))
		return
	}
	h.mu.RLock()
	entry, ok := h.nodes[targetNodeID]
	h.mu.RUnlock()
	if !ok {
		return
	}
	out := env
	out.Version = protocol.ProtocolVersion
	entry.peer.SendPriority(out)
}

func (h *Hub) unregisterPeer(peer *Peer) {
	now := h.now().UTC()
	var (
		unsubNotifies    []struct{ node *Peer; key sessionKey }
		cancelBroadcasts []struct{ env protocol.Envelope; targets []*Peer }
		presenceEnv      *protocol.Envelope
		presenceTargets  []*Peer
	)

	h.mu.Lock()
	delete(h.peers, peer.id)

	// Clean up any correlated request waiters owned by this peer.
	for reqID, waiter := range h.pendingRequests {
		if waiter == peer {
			delete(h.pendingRequests, reqID)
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
	if nodeID := peer.NodeID(); nodeID != "" {
		if entry, ok := h.nodes[nodeID]; ok && entry.peer == peer {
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

			// Drop subscription maps targeting the disconnected Node.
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

			// Wake any HTTP-bridged RPC waiters targeting the disconnected Node so
			// in-flight chunk uploads fail fast instead of hanging until timeout.
			for reqID, waiter := range h.pendingHTTPRPC {
				if waiter.nodeID != nodeID {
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

			env := h.buildPresenceEnvelopeLocked()
			presenceEnv = &env
			for _, other := range h.peers {
				presenceTargets = append(presenceTargets, other)
			}
		}
	}
	h.mu.Unlock()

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

	if presenceEnv != nil {
		for _, target := range presenceTargets {
			target.SendDelta(*presenceEnv)
		}
	}
}

func (h *Hub) applyDeltaStatusUpdateLocked(entry *nodeEntry, sessionID string, ops []protocol.TranscriptDeltaOp) {
	for _, op := range ops {
		switch op.Op {
		case "status_update":
			for i := range entry.info.Sessions {
				if entry.info.Sessions[i].ID == sessionID {
					if op.Status != "" {
						entry.info.Sessions[i].Status = op.Status
					}
					if op.ActivityState != "" {
						entry.info.Sessions[i].ActivityState = op.ActivityState
					}
					break
				}
			}
			entry.info.RunningSessionCount = countRunningSessions(entry.info.Sessions)
		case "mainline_reset", "mainline_undo_reset":
			if op.MainlineEpoch != nil {
				for i := range entry.info.Sessions {
					if entry.info.Sessions[i].ID == sessionID {
						entry.info.Sessions[i].MainlineEpoch = *op.MainlineEpoch
						break
					}
				}
			}
		case "side_branches_replace":
			active := 0
			for _, b := range op.SideBranches {
				if b.Status == "active" {
					active++
				}
			}
			for i := range entry.info.Sessions {
				if entry.info.Sessions[i].ID == sessionID {
					entry.info.Sessions[i].ActiveBranchCount = active
					break
				}
			}
		}
	}
}

func (h *Hub) countNodeApprovalsLocked(nodeID string) int {
	n := 0
	for _, pending := range h.approvals {
		if pending.nodeID == nodeID {
			n++
		}
	}
	return n
}

func (h *Hub) buildPresenceEnvelopeLocked() protocol.Envelope {
	entries := make([]protocol.NodePresenceEntry, 0, len(h.nodes))
	for _, e := range h.nodes {
		entries = append(entries, protocol.NodePresenceEntry{
			NodeID:               e.info.NodeID,
			Name:                 e.info.Name,
			Kind:                 e.info.Kind,
			Platform:             e.info.Platform,
			Online:               e.info.Online,
			LastSeenAt:           e.info.LastSeenAt,
			ActiveSessionCount:   e.info.ActiveSessionCount,
			RunningSessionCount:  e.info.RunningSessionCount,
			PendingApprovalCount: h.countNodeApprovalsLocked(e.info.NodeID),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].NodeID < entries[j].NodeID
	})
	env, _ := protocol.NewEnvelope(protocol.TypeNodePresence, protocol.NodePresencePayload{
		Nodes: entries,
	})
	return env
}

func (h *Hub) buildInventoryEnvelopeLocked(entry *nodeEntry) (protocol.Envelope, bool) {
	if entry == nil {
		return protocol.Envelope{}, false
	}
	if len(entry.info.Projects) == 0 && len(entry.info.Sessions) == 0 && len(entry.info.Agents) == 0 {
		return protocol.Envelope{}, false
	}
	totalCount := entry.info.TotalSessionCount
	if totalCount < len(entry.info.Sessions) {
		totalCount = len(entry.info.Sessions)
	}
	payload := protocol.NodeInventoryPayload{
		NodeID:              entry.info.NodeID,
		ActiveWorkspacePath: entry.info.ActiveWorkspacePath,
		ActiveSessionID:     entry.info.ActiveSessionID,
		Projects:            nonNilSlice(entry.info.Projects),
		Sessions:            nonNilSlice(entry.info.Sessions),
		TotalSessionCount:   &totalCount,
		HasMoreSessions:     entry.info.HasMoreSessions,
		Agents:              cloneSlice(entry.info.Agents),
	}
	env, err := protocol.NewEnvelope(protocol.TypeNodeInventory, payload)
	if err != nil {
		return protocol.Envelope{}, false
	}
	env.NodeID = entry.info.NodeID
	return env, true
}

func stampSessionNodeID(nodeID string, in []protocol.SessionSummary) []protocol.SessionSummary {
	out := make([]protocol.SessionSummary, len(in))
	copy(out, in)
	for i := range out {
		out[i].NodeID = nodeID
	}
	return out
}

func countRunningSessions(sessions []protocol.SessionSummary) int {
	n := 0
	for _, s := range sessions {
		if s.Status == "running" || s.Status == "connecting" || s.Status == "needs_permission" || s.Status == "needsPermission" {
			n++
		}
	}
	return n
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nonNilSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	out := make([]T, len(in))
	copy(out, in)
	return out
}

func cloneSlice[T any](in []T) []T {
	if in == nil {
		return nil
	}
	out := make([]T, len(in))
	copy(out, in)
	return out
}

// registerProvisionalBoundNode registers a live server-dialed cloud worker peer in Hub
// when an upstream WebSocket proxy swallows the daemon's initial t=0 node.register frame
// but the worker proves liveness by answering a session.list probe (or sending inventory/heartbeat).
func (h *Hub) registerProvisionalBoundNode(peer *Peer, boundNodeID string) {
	now := h.now().UTC()
	var broadcastTargets []*Peer
	var presenceEnv protocol.Envelope

	h.mu.Lock()
	if existing, ok := h.nodes[boundNodeID]; ok && existing.peer == peer {
		h.mu.Unlock()
		return
	}
	info := protocol.NodeInfo{
		NodeID:      boundNodeID,
		DeviceID:    peer.device.ID,
		Name:        "Polyglot Cloud Sandbox",
		Kind:        "acpd_daemon",
		Platform:    "linux",
		Online:      true,
		Status:      "online",
		ConnectedAt: now,
		LastSeenAt:  now,
		Projects:    []protocol.ProjectSummary{},
		Sessions:    []protocol.SessionSummary{},
	}
	h.nodes[boundNodeID] = &nodeEntry{
		peer: peer,
		info: info,
	}
	peer.setNodeID(boundNodeID)
	presenceEnv = h.buildPresenceEnvelopeLocked()
	broadcastTargets = make([]*Peer, 0, len(h.peers))
	for _, p := range h.peers {
		if p != peer && p.BoundNodeID() == "" {
			broadcastTargets = append(broadcastTargets, p)
		}
	}
	h.mu.Unlock()

	h.notifyStats()
	h.logger.Info("hub bound worker provisionally registered after liveness reply", "peerId", peer.id, "nodeId", boundNodeID)
	for _, target := range broadcastTargets {
		target.SendDelta(presenceEnv)
	}
}

// rewriteInboundBoundEnvelope stamps an authoritative boundNodeID onto an inbound
// worker envelope (both top-level nodeId and any payload.nodeId / payload.header.nodeId),
// ensuring server-dialed cloud sandboxes always register and route under their leased
// runtimeSessionId regardless of the daemon's default local nodeId.
func rewriteInboundBoundEnvelope(boundNodeID string, env protocol.Envelope) protocol.Envelope {
	env.NodeID = boundNodeID
	if len(env.Payload) == 0 {
		return env
	}
	var obj map[string]any
	if err := json.Unmarshal(env.Payload, &obj); err != nil || obj == nil {
		return env
	}
	changed := false
	if _, hasNodeID := obj["nodeId"]; hasNodeID {
		obj["nodeId"] = boundNodeID
		changed = true
	}
	if header, ok := obj["header"].(map[string]any); ok {
		if _, hasHeaderNodeID := header["nodeId"]; hasHeaderNodeID {
			header["nodeId"] = boundNodeID
			changed = true
		}
	}
	if !changed {
		return env
	}
	if rewritten, err := json.Marshal(obj); err == nil {
		env.Payload = rewritten
	}
	return env
}
