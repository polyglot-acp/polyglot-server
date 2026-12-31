package hub

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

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
		h.pendingRequests[env.ID] = pendingRequest{requester: peer, targetPeer: entry.peer}
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	payload.NodeID = targetNodeID
	stripSelfBoundNodeID(nodePeer, &payload.ParentNodeID)
	fwd, err := protocol.NewEnvelope(protocol.TypeSessionCreate, payload)
	if err != nil {
		h.clearPendingRequest(env.ID, peer)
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
		h.pendingRequests[env.ID] = pendingRequest{requester: peer, targetPeer: entry.peer}
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	payload.NodeID = targetNodeID
	fwd, err := protocol.NewEnvelope(protocol.TypeSessionConfigSet, payload)
	if err != nil {
		h.clearPendingRequest(env.ID, peer)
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

func (h *Hub) handleSessionUpdate(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionUpdatePayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	payload.SessionID = strings.TrimSpace(payload.SessionID)
	if targetNodeID == "" || payload.SessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.update requires nodeId and sessionId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionUpdate, payload)
}

func (h *Hub) handleSessionCompact(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionCompactPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	payload.SessionID = strings.TrimSpace(payload.SessionID)
	if targetNodeID == "" || payload.SessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.compact requires nodeId and sessionId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionCompact, payload)
}

func (h *Hub) handleSessionBackgroundTaskCancel(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.SessionBackgroundTaskCancelPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	payload.SessionID = strings.TrimSpace(payload.SessionID)
	payload.TaskID = strings.TrimSpace(payload.TaskID)
	if targetNodeID == "" || payload.SessionID == "" || payload.TaskID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.background_task.cancel requires nodeId, sessionId, and taskId"))
		return
	}
	payload.NodeID = ""
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionBackgroundTaskCancel, payload)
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
		if pending, found := h.pendingRequests[corr]; found {
			if pending.targetPeer == nil || pending.targetPeer == peer {
				delete(h.pendingRequests, corr)
				if pending.requester != nil && pending.requester != peer {
					requester = pending.requester
				}
			}
		} else if w := h.pendingHTTPRPC[corr]; w != nil && (w.targetPeer == nil || w.targetPeer == peer) {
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
		h.pendingRequests[env.ID] = pendingRequest{requester: peer, targetPeer: entry.peer}
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	fwd, err := protocol.NewEnvelope(msgType, payload)
	if err != nil {
		h.clearPendingRequest(env.ID, peer)
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	fwd.NodeID = targetNodeID
	fwd.CorrelationID = env.ID
	nodePeer.SendPriority(fwd)
}

func (h *Hub) handleSessionList(peer *Peer, env protocol.Envelope) {
	var body struct {
		protocol.SessionListPayload
		NodeID string `json:"nodeId,omitempty"`
	}
	if len(env.Payload) > 0 {
		if err := json.Unmarshal(env.Payload, &body); err != nil {
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", fmt.Sprintf("decode %s payload: %v", env.Type, err)))
			return
		}
	}
	targetNodeID := firstNonEmpty(body.NodeID, env.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.list requires nodeId"))
		return
	}
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionList, body.SessionListPayload)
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
	if err := protocol.ValidatePayload(protocol.TypeSessionEntriesPage, env.Payload); err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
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
	if !h.checkNodeTenantAccess(peer, env, targetNodeID) {
		return
	}
	payload.NodeID = targetNodeID
	payload.SessionID = sessionID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionEntriesPage, payload)
}

func (h *Hub) handleSessionEntryDetailGet(peer *Peer, env protocol.Envelope) {
	if err := protocol.ValidatePayload(protocol.TypeSessionEntryDetailGet, env.Payload); err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	payload, err := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	sessionID := strings.TrimSpace(payload.SessionID)
	if targetNodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.entry.detail.get requires nodeId and sessionId"))
		return
	}
	if err := payload.Target.Validate(); err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	if !h.checkNodeTenantAccess(peer, env, targetNodeID) {
		return
	}
	payload.NodeID = targetNodeID
	payload.SessionID = sessionID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionEntryDetailGet, payload)
}

func (h *Hub) handleSessionDiffsRead(peer *Peer, env protocol.Envelope) {
	var body struct {
		protocol.SessionDiffsReadPayload
		NodeID string `json:"nodeId,omitempty"`
	}
	if len(env.Payload) > 0 {
		if err := json.Unmarshal(env.Payload, &body); err != nil {
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", fmt.Sprintf("decode %s payload: %v", env.Type, err)))
			return
		}
	}
	targetNodeID := firstNonEmpty(body.NodeID, env.NodeID)
	sessionID := strings.TrimSpace(body.SessionID)
	if targetNodeID == "" || sessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "session.diffs.read requires nodeId and sessionId"))
		return
	}
	if !h.checkNodeTenantAccess(peer, env, targetNodeID) {
		return
	}
	body.SessionDiffsReadPayload.SessionID = sessionID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeSessionDiffsRead, body.SessionDiffsReadPayload)
}

func (h *Hub) checkNodeTenantAccess(peer *Peer, env protocol.Envelope, targetNodeID string) bool {
	h.mu.RLock()
	entry, ok := h.nodes[targetNodeID]
	h.mu.RUnlock()
	if !ok || entry == nil || entry.peer == nil {
		// Let forwardCorrelatedNodeRequest emit canonical node_offline.
		return true
	}
	if !sameFileStreamTenant(peer.device, entry.peer.device) {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", fmt.Sprintf("cross-tenant access to node %q is forbidden", targetNodeID)))
		return false
	}
	return true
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

	h.mu.Lock()
	entry, ok := h.nodes[targetNodeID]
	if !ok {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", targetNodeID)))
		return
	}
	if env.ID != "" {
		h.pendingRequests[env.ID] = pendingRequest{requester: peer, targetPeer: entry.peer}
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	payload.NodeID = targetNodeID
	payload.ToolName = toolName
	if boundCaller := peer.BoundNodeID(); boundCaller != "" {
		payload.CallerNodeID = &boundCaller
	} else if callerNode := peer.NodeID(); callerNode != "" && strings.TrimSpace(derefString(payload.CallerNodeID)) == "" {
		payload.CallerNodeID = &callerNode
	}
	stripSelfBoundNodeID(nodePeer, &payload.CallerNodeID)

	fwd, err := protocol.NewEnvelope(protocol.TypeNodeMcpCall, payload)
	if err != nil {
		h.clearPendingRequest(env.ID, peer)
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	fwd.NodeID = targetNodeID
	fwd.CorrelationID = env.ID
	nodePeer.SendPriority(fwd)
}

func isStrictCatalogReplyType(msgType string) bool {
	switch msgType {
	case protocol.TypeSessionEntriesPageResult,
		protocol.TypeSessionEntryDetailResult,
		protocol.TypeSessionBranchPeekResult:
		return true
	default:
		return false
	}
}

func (h *Hub) tryRoutePendingCorrelatedReply(peer *Peer, env protocol.Envelope) bool {
	corr := strings.TrimSpace(env.CorrelationID)
	if corr == "" {
		if isStrictCatalogReplyType(env.Type) {
			if err := protocol.ValidatePayload(env.Type, env.Payload); err != nil {
				peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
				return true
			}
		}
		return false
	}
	// Errors, acks, and session streaming events have dedicated routing semantics
	// and must never be routed through the generic pending RPC reply fallback.
	switch env.Type {
	case protocol.TypeError, protocol.TypeAck, protocol.TypeSessionDelta, protocol.TypeSessionSnapshot:
		return false
	}

	var validationErr error
	if isStrictCatalogReplyType(env.Type) {
		validationErr = protocol.ValidatePayload(env.Type, env.Payload)
	}

	h.mu.Lock()
	if pending, ok := h.pendingRequests[corr]; ok {
		if pending.targetPeer != nil && pending.targetPeer != peer {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", "unauthorized correlated reply is forbidden"))
			return true
		}
		delete(h.pendingRequests, corr)
		h.mu.Unlock()
		if validationErr != nil {
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", validationErr.Error()))
			if pending.requester != nil && pending.requester != peer {
				reqErr := protocol.NewErrorEnvelope(corr, "invalid_payload", validationErr.Error())
				reqErr.NodeID = firstNonEmpty(env.NodeID, peer.NodeID())
				pending.requester.SendPriority(reqErr)
			}
			return true
		}
		if pending.requester != nil && pending.requester != peer {
			out := env
			out.Version = protocol.ProtocolVersion
			if out.NodeID == "" {
				out.NodeID = peer.NodeID()
			}
			pending.requester.SendPriority(out)
		}
		return true
	}
	if httpWaiter := h.pendingHTTPRPC[corr]; httpWaiter != nil {
		if httpWaiter.targetPeer != nil && httpWaiter.targetPeer != peer {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", "unauthorized correlated reply is forbidden"))
			return true
		}
		delete(h.pendingHTTPRPC, corr)
		h.mu.Unlock()
		if validationErr != nil {
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", validationErr.Error()))
			reqErr := protocol.NewErrorEnvelope(corr, "invalid_payload", validationErr.Error())
			reqErr.NodeID = firstNonEmpty(env.NodeID, peer.NodeID())
			select {
			case httpWaiter.ch <- reqErr:
			default:
			}
			return true
		}
		out := env
		out.Version = protocol.ProtocolVersion
		if out.NodeID == "" {
			out.NodeID = peer.NodeID()
		}
		select {
		case httpWaiter.ch <- out:
		default:
		}
		return true
	}
	h.mu.Unlock()
	if validationErr != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", validationErr.Error()))
		return true
	}
	return false
}

func (h *Hub) handleCorrelatedReply(peer *Peer, env protocol.Envelope) {
	corr := strings.TrimSpace(env.CorrelationID)
	if corr == "" {
		return
	}
	h.mu.Lock()
	if kp, kOk := h.pendingKnowledge[corr]; kOk {
		if kp.targetPeer != peer || !sameKnowledgeTenant(peer.device, kp.requester.device) {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", "unauthorized knowledge reply is forbidden"))
			return
		}
		if env.Type == protocol.TypeError {
			delete(h.pendingKnowledge, corr)
			h.mu.Unlock()
			if kp.requester != nil && kp.requester != peer {
				out := env
				out.Version = protocol.ProtocolVersion
				out.CorrelationID = kp.requesterReqID
				out.NodeID = kp.targetNodeID
				kp.requester.SendPriority(out)
			}
			return
		}
		h.mu.Unlock()
		return
	}
	var (
		target     *Peer
		ok         bool
		httpWaiter *pendingHTTPRPCWaiter
	)
	if pending, found := h.pendingRequests[corr]; found {
		if pending.targetPeer != nil && pending.targetPeer != peer {
			h.mu.Unlock()
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", "unauthorized correlated reply is forbidden"))
			return
		}
		delete(h.pendingRequests, corr)
		target = pending.requester
		ok = true
	}
	if ok {
		if env.Type == protocol.TypeError {
			delete(h.pendingSnapshots, corr)
		} else if env.Type == protocol.TypeAck {
			if ack, err := protocol.DecodePayload[protocol.AckPayload](env); err == nil && ack.Detail == "up_to_date" {
				delete(h.pendingSnapshots, corr)
			}
		}
	}
	if !ok {
		if w := h.pendingHTTPRPC[corr]; w != nil {
			if w.targetPeer != nil && w.targetPeer != peer {
				h.mu.Unlock()
				peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", "unauthorized correlated reply is forbidden"))
				return
			}
			delete(h.pendingHTTPRPC, corr)
			httpWaiter = w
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

	if boundCaller := peer.BoundNodeID(); boundCaller != "" {
		payload.CallerNodeID = &boundCaller
	} else if callerNode := peer.NodeID(); callerNode != "" && derefString(payload.CallerNodeID) == "" {
		payload.CallerNodeID = &callerNode
	}
	stripSelfBoundNodeID(entry.peer, &payload.CallerNodeID)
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

// handleChildCompleted validates and fans out async `orchestration.child_completed` push events
// (`TD-002a`). Always forwards to connected client/dual UI peers for zero-polling fleet updates,
// and routes directly to the parent session's owning node when cross-node — with zero echo back
// to the originating node and zero duplicate delivery. Strictly separate from ADR 0008
// `host.hook.invoke` blocking gates.
func (h *Hub) handleChildCompleted(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.ChildCompletedPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	sourceNodeID := strings.TrimSpace(firstNonEmpty(peer.BoundNodeID(), payload.SourceNodeID, env.NodeID, peer.NodeID()))
	payload.SourceNodeID = sourceNodeID
	payload.ParentSessionID = strings.TrimSpace(payload.ParentSessionID)
	payload.ChildSessionID = strings.TrimSpace(payload.ChildSessionID)
	payload.SourceSessionID = strings.TrimSpace(firstNonEmpty(payload.SourceSessionID, payload.ChildSessionID))
	if sourceNodeID == "" || payload.ParentSessionID == "" || payload.ChildSessionID == "" || payload.SourceSessionID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "orchestration.child_completed requires sourceNodeId, parentSessionId, childSessionId, and sourceSessionId"))
		return
	}
	switch payload.Status {
	case protocol.ChildCompletionStatusCompleted,
		protocol.ChildCompletionStatusFailed,
		protocol.ChildCompletionStatusCancelled:
	default:
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", fmt.Sprintf("invalid orchestration.child_completed status %q", payload.Status)))
		return
	}
	if payload.CompletedAt.IsZero() {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "orchestration.child_completed requires completedAt"))
		return
	}

	var (
		parentNodeID    string
		parentNodePeer  *Peer
		boundParentPeer *Peer
		fanout          []*Peer
	)

	h.mu.Lock()
	entry, ok := h.nodes[sourceNodeID]
	if !ok || entry.peer != peer {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own node %q", sourceNodeID)))
		return
	}
	entry.info.LastSeenAt = h.now().UTC()

	parentNodeID = strings.TrimSpace(derefString(payload.ParentNodeID))
	if parentNodeID != "" {
		if parentEntry, found := h.nodes[parentNodeID]; found && parentEntry.peer != nil {
			parentNodePeer = parentEntry.peer
		}
	} else {
		for nid, candidate := range h.nodes {
			if candidate == nil || candidate.peer == nil {
				continue
			}
			for _, sess := range candidate.info.Sessions {
				if sess.ID == payload.ParentSessionID {
					parentNodeID = nid
					parentNodePeer = candidate.peer
					break
				}
			}
			if parentNodePeer != nil {
				break
			}
		}
	}

	if parentNodePeer != nil && parentNodePeer != peer {
		if parentNodePeer.BoundNodeID() != "" {
			// Bound workers may run `acpd-core` with an internal `node_id` (e.g. "acpd-local")
			// distinct from `boundNodeID`. Send them a unicast copy with `parentNodeId == nil`
			// because Hub already routed authoritatively to this exact bound worker.
			boundParentPeer = parentNodePeer
		} else {
			fanout = append(fanout, parentNodePeer)
		}
	}
	for _, other := range h.peers {
		if other == nil || other == peer || other == parentNodePeer ||
			other.BoundNodeID() != "" || other.device.Role == auth.RoleNode {
			continue
		}
		fanout = append(fanout, other)
	}
	h.mu.Unlock()

	if parentNodeID != "" {
		pid := parentNodeID
		payload.ParentNodeID = &pid
	} else {
		payload.ParentNodeID = nil
	}

	makeOut := func(p protocol.ChildCompletedPayload) (protocol.Envelope, error) {
		e, err := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, p)
		if err != nil {
			return protocol.Envelope{}, err
		}
		if env.ID != "" {
			e.ID = env.ID
		}
		if !env.Timestamp.IsZero() {
			e.Timestamp = env.Timestamp
		}
		e.NodeID = sourceNodeID
		e.CorrelationID = env.CorrelationID
		return e, nil
	}

	out, err := makeOut(payload)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	for _, target := range fanout {
		target.SendPriority(out)
	}
	if boundParentPeer != nil {
		boundPayload := payload
		boundPayload.ParentNodeID = nil
		if boundOut, err := makeOut(boundPayload); err == nil {
			boundParentPeer.SendPriority(boundOut)
		}
	}
}
