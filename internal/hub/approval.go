package hub

import (
	"fmt"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func (h *Hub) handleApprovalRequest(peer *Peer, env protocol.Envelope) {
	if err := protocol.ValidatePayload(env.Type, env.Payload); err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	payload, err := protocol.DecodePayload[protocol.ApprovalRequestPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	nodeID := firstNonEmpty(peer.BoundNodeID(), payload.NodeID, env.NodeID, peer.NodeID())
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
				h.pendingRequests[env.ID] = pendingRequest{requester: peer, targetPeer: entry.peer}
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
	nodeID := firstNonEmpty(peer.BoundNodeID(), payload.NodeID, env.NodeID, peer.NodeID())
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
		if pending, found := h.pendingRequests[corr]; found && (pending.targetPeer == nil || pending.targetPeer == peer) {
			delete(h.pendingRequests, corr)
			if pending.requester != nil && pending.requester != peer {
				requester = pending.requester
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
