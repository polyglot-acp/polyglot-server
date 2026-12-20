package hub

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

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
	nodeID := firstNonEmpty(peer.BoundNodeID(), payload.NodeID, env.NodeID, peer.NodeID())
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

	nodeID := firstNonEmpty(peer.BoundNodeID(), env.NodeID, snap.Header.NodeID, peer.NodeID())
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
	var snapWaiters []chan protocol.Envelope
	if waiting := h.snapshotWaiters[key]; len(waiting) > 0 {
		snapWaiters = append([]chan protocol.Envelope(nil), waiting...)
		delete(h.snapshotWaiters, key)
	}
	h.mu.Unlock()

	if approvalsChanged {
		h.notifyStats()
	}

	out := env
	out.Version = protocol.ProtocolVersion
	out.NodeID = nodeID
	for _, ch := range snapWaiters {
		select {
		case ch <- out:
		default:
		}
	}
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
