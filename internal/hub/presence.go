package hub

import (
	"fmt"
	"sort"
	"strings"

	"github.com/coder/websocket"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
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

	var replacedPeer *Peer
	var broadcastTargets []*Peer
	var presenceEnv protocol.Envelope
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

	presenceEnv = h.buildPresenceEnvelopeLocked()
	inventoryEnv, hasInventory := h.buildInventoryEnvelopeLocked(registeredEntry)
	for _, other := range h.peers {
		if other != peer {
			broadcastTargets = append(broadcastTargets, other)
		}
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
