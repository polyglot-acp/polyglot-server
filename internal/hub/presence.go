package hub

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode"

	"github.com/coder/websocket"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	// maxDirectHintLanAddrs bounds per-node LAN address hints relayed on presence/inventory
	// fanout frames to prevent broadcast amplification bloat.
	maxDirectHintLanAddrs = 16
	// maxDirectHintLanAddrLen caps a single host:port / IPv6 socket address hint.
	maxDirectHintLanAddrLen = 128
	// maxDirectHintIrohRelayURLLen caps an advertised self-hosted https:// iroh-relay URL.
	maxDirectHintIrohRelayURLLen = 256
)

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

	type registerDelivery struct {
		target    *Peer
		presence  protocol.Envelope
		inventory *protocol.Envelope
	}
	var replacedPeer *Peer
	var deliveries []registerDelivery
	var resubscribeSessions []string
	var suppressedSubscribers []*Peer
	recoveredStable := false

	h.mu.Lock()
	if existing, ok := h.nodes[nodeID]; ok && existing.peer != peer {
		if existing.peer.device.ID != peer.device.ID {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_id_conflict", fmt.Sprintf("nodeId %q is already registered by another device", nodeID)))
			return
		}
		if h.maybeRecoverOversizeBreakerLocked(nodeID, existing.info.ConnectedAt, now) {
			recoveredStable = true
		}
		replacedPeer = existing.peer
	}

	// Resolve authoritative peerPublicKey under Hub.mu so concurrent key rotations
	// serialized through SyncDevicePeerPublicKey cannot suffer TOCTOU clobbering.
	authPubKey := h.authoritativePeerPublicKey(peer)
	directHints := sanitizeDirectHints(payload.DirectHints, authPubKey)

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
		PeerPublicKey:        authPubKey,
		DirectHints:          directHints,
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
	breaker := h.oversizeBreakers[nodeID]
	suppressAutoResub := breaker != nil && breaker.tripped
	if suppressAutoResub {
		seenSubs := make(map[string]*Peer)
		for key, subs := range h.subs {
			if key.nodeID != nodeID || len(subs) == 0 {
				continue
			}
			for subID, subPeer := range subs {
				if subPeer != nil && subPeer != peer {
					seenSubs[subID] = subPeer
				}
			}
		}
		for _, subPeer := range seenSubs {
			suppressedSubscribers = append(suppressedSubscribers, subPeer)
		}
	} else {
		for key, subs := range h.subs {
			if key.nodeID == nodeID && len(subs) > 0 {
				resubscribeSessions = append(resubscribeSessions, key.sessionID)
			}
		}
		if len(resubscribeSessions) > 0 {
			peer.markAutoResubscribed(now)
		}
	}

	presenceByTenant := make(map[string]protocol.Envelope)
	sameTenantInv, hasSameInv := h.buildInventoryEnvelopeForDeviceLocked(registeredEntry, peer.device)
	var redactedInv protocol.Envelope
	hasRedactedInv := false
	builtRedactedInv := false

	for _, other := range h.peers {
		if other == peer {
			continue
		}
		tenantKey := strings.TrimSpace(other.device.UserID)
		pEnv, cached := presenceByTenant[tenantKey]
		if !cached {
			pEnv = h.buildPresenceEnvelopeForDeviceLocked(other.device)
			presenceByTenant[tenantKey] = pEnv
		}
		var invPtr *protocol.Envelope
		if samePeerTenant(peer.device, other.device) {
			if hasSameInv {
				invCopy := sameTenantInv
				invPtr = &invCopy
			}
		} else {
			if !builtRedactedInv {
				redactedInv, hasRedactedInv = h.buildInventoryEnvelopeForDeviceLocked(registeredEntry, other.device)
				builtRedactedInv = true
			}
			if hasRedactedInv {
				invCopy := redactedInv
				invPtr = &invCopy
			}
		}
		deliveries = append(deliveries, registerDelivery{
			target:    other,
			presence:  pEnv,
			inventory: invPtr,
		})
	}
	h.mu.Unlock()

	if recoveredStable {
		h.logger.Info("hub node auto-resubscribe circuit breaker recovered after stable uptime", "nodeId", nodeID)
	}
	if replacedPeer != nil {
		replacedPeer.closeWithStatus(websocket.StatusGoingAway, "replaced by newer connection")
	}

	peer.SendPriority(protocol.NewAckEnvelope(env.ID, nodeID, "registered"))
	if len(suppressedSubscribers) > 0 {
		errEnv := protocol.NewErrorEnvelope(
			"",
			"auto_resubscribe_paused",
			fmt.Sprintf(
				"auto-resubscribe paused for node %q after repeated disconnects exceeding max message size (%d bytes); resubscribe manually or wait for stable connection to resume",
				nodeID,
				h.maxMessageBytes,
			),
		)
		errEnv.NodeID = nodeID
		for _, sub := range suppressedSubscribers {
			sub.SendPriority(errEnv)
		}
		h.logger.Warn("hub suppressed auto-resubscribe for circuit-broken node",
			"nodeId", nodeID,
			"notifiedSubscribers", len(suppressedSubscribers),
			"maxMessageBytes", h.maxMessageBytes,
		)
	}
	for _, sessionID := range resubscribeSessions {
		includeThoughts := true
		resubEnv, err := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
			NodeID:          nodeID,
			SessionID:       sessionID,
			IncludeThoughts: &includeThoughts,
			Trigger:         protocol.SubscribeTriggerAuto,
		})
		if err == nil {
			resubEnv.NodeID = nodeID
			peer.recordAutoResubscribe(resubEnv.ID, sessionID)
			peer.SendPriority(resubEnv)
		}
	}
	for _, d := range deliveries {
		d.target.SendDelta(d.presence)
		if d.inventory != nil {
			d.target.SendDelta(*d.inventory)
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
	recoveredStable := h.maybeRecoverOversizeBreakerLocked(nodeID, entry.info.ConnectedAt, now)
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

	if recoveredStable {
		h.logger.Info("hub node auto-resubscribe circuit breaker recovered after stable uptime", "nodeId", nodeID)
	}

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

	var sameTenantTargets []*Peer
	var otherTenantTargets []*Peer
	var effectiveHints *protocol.DirectHints
	var authPubKey string

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", nodeID)))
		return
	}
	authPubKey = h.authoritativePeerPublicKey(peer)
	entry.info.Projects = projects
	entry.info.Sessions = sessions
	if payload.Agents != nil {
		entry.info.Agents = cloneSlice(payload.Agents)
	}
	entry.info.PeerPublicKey = authPubKey
	if payload.DirectHints != nil {
		entry.info.DirectHints = sanitizeDirectHints(payload.DirectHints, authPubKey)
	} else {
		entry.info.DirectHints = sanitizeDirectHints(entry.info.DirectHints, authPubKey)
	}
	effectiveHints = cloneDirectHints(entry.info.DirectHints)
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
		if other == peer {
			continue
		}
		if samePeerTenant(peer.device, other.device) {
			sameTenantTargets = append(sameTenantTargets, other)
		} else {
			otherTenantTargets = append(otherTenantTargets, other)
		}
	}
	h.mu.Unlock()

	payload.NodeID = nodeID
	payload.Projects = projects
	payload.Sessions = sessions

	if len(sameTenantTargets) > 0 {
		samePayload := payload
		samePayload.PeerPublicKey = authPubKey
		samePayload.DirectHints = effectiveHints
		if out, err := protocol.NewEnvelope(protocol.TypeNodeInventory, samePayload); err == nil {
			out.NodeID = nodeID
			for _, target := range sameTenantTargets {
				target.SendDelta(out)
			}
		}
	}
	if len(otherTenantTargets) > 0 {
		redactedPayload := payload
		redactedPayload.PeerPublicKey = ""
		redactedPayload.DirectHints = nil
		if out, err := protocol.NewEnvelope(protocol.TypeNodeInventory, redactedPayload); err == nil {
			out.NodeID = nodeID
			for _, target := range otherTenantTargets {
				target.SendDelta(out)
			}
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

func (h *Hub) buildPresenceEnvelopeForDeviceLocked(viewer auth.DeviceRecord) protocol.Envelope {
	entries := make([]protocol.NodePresenceEntry, 0, len(h.nodes))
	for _, e := range h.nodes {
		var pubKey string
		var hints *protocol.DirectHints
		if e.peer != nil && samePeerTenant(viewer, e.peer.device) {
			pubKey = e.info.PeerPublicKey
			hints = cloneDirectHints(e.info.DirectHints)
		}
		entries = append(entries, protocol.NodePresenceEntry{
			NodeID:               e.info.NodeID,
			Name:                 e.info.Name,
			Kind:                 e.info.Kind,
			Platform:             e.info.Platform,
			PeerPublicKey:        pubKey,
			DirectHints:          hints,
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

func (h *Hub) buildInventoryEnvelopeForDeviceLocked(entry *nodeEntry, viewer auth.DeviceRecord) (protocol.Envelope, bool) {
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
	var pubKey string
	var hints *protocol.DirectHints
	if entry.peer != nil && samePeerTenant(viewer, entry.peer.device) {
		pubKey = entry.info.PeerPublicKey
		hints = cloneDirectHints(entry.info.DirectHints)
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
		PeerPublicKey:       pubKey,
		DirectHints:         hints,
	}
	env, err := protocol.NewEnvelope(protocol.TypeNodeInventory, payload)
	if err != nil {
		return protocol.Envelope{}, false
	}
	env.NodeID = entry.info.NodeID
	return env, true
}

// samePeerTenant enforces fail-closed UserID tenant visibility for peerPublicKey
// and directHints metadata across GET /v1/nodes, node.presence, and node.inventory.
func samePeerTenant(a, b auth.DeviceRecord) bool {
	return strings.TrimSpace(a.UserID) == strings.TrimSpace(b.UserID)
}

func (h *Hub) authoritativePeerPublicKey(peer *Peer) string {
	if peer == nil {
		return ""
	}
	if h.deviceLookup != nil {
		if dev, ok := h.deviceLookup(peer.device.ID); ok {
			if dev.IsRevoked() {
				return ""
			}
			return strings.TrimSpace(dev.PeerPublicKey)
		}
	}
	if peer.device.IsRevoked() {
		return ""
	}
	return strings.TrimSpace(peer.device.PeerPublicKey)
}

func cloneDirectHints(in *protocol.DirectHints) *protocol.DirectHints {
	if in == nil {
		return nil
	}
	out := &protocol.DirectHints{
		IrohEndpointID:  in.IrohEndpointID,
		IrohRelayURL:    in.IrohRelayURL,
		CertFingerprint: in.CertFingerprint,
	}
	if len(in.LanAddrs) > 0 {
		out.LanAddrs = cloneSlice(in.LanAddrs)
	}
	return out
}

func sanitizeDirectHintIrohRelayURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxDirectHintIrohRelayURLLen {
		return ""
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ""
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	u.Scheme = "https"
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

func isValidDirectHintLanAddr(addr string) bool {
	if len(addr) == 0 || len(addr) > maxDirectHintLanAddrLen {
		return false
	}
	for _, r := range addr {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func sanitizeDirectHints(in *protocol.DirectHints, authPubKey string) *protocol.DirectHints {
	if in == nil {
		return nil
	}
	certFP, err := auth.ValidateCertFingerprint(in.CertFingerprint)
	if err != nil {
		certFP = ""
	}
	out := &protocol.DirectHints{
		IrohEndpointID:  strings.TrimSpace(in.IrohEndpointID),
		IrohRelayURL:    sanitizeDirectHintIrohRelayURL(in.IrohRelayURL),
		CertFingerprint: certFP,
	}
	if len(in.LanAddrs) > 0 {
		capLen := len(in.LanAddrs)
		if capLen > maxDirectHintLanAddrs {
			capLen = maxDirectHintLanAddrs
		}
		addrs := make([]string, 0, capLen)
		seen := make(map[string]struct{}, capLen)
		for _, a := range in.LanAddrs {
			trimmed := strings.TrimSpace(a)
			if !isValidDirectHintLanAddr(trimmed) {
				continue
			}
			if _, dup := seen[trimmed]; dup {
				continue
			}
			seen[trimmed] = struct{}{}
			addrs = append(addrs, trimmed)
			if len(addrs) >= maxDirectHintLanAddrs {
				break
			}
		}
		if len(addrs) > 0 {
			out.LanAddrs = addrs
		}
	}
	if out.IrohEndpointID != "" {
		// Pin advertised irohEndpointId strictly to the device's DB-authoritative Ed25519
		// key (clearing to "" when unkeyed) so no peer can bypass PoP or spoof another ID.
		out.IrohEndpointID = authPubKey
	}
	if out.IrohEndpointID == "" {
		out.IrohRelayURL = ""
	}
	if len(out.LanAddrs) == 0 && out.IrohEndpointID == "" && out.CertFingerprint == "" {
		return nil
	}
	return out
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
