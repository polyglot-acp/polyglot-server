package hub

import (
	"fmt"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

// sameKnowledgeTenant enforces fail-closed UserID tenant isolation for ADR 0016
// knowledge.* C2C relay envelopes:
//   - Owned multi-user devices (UserID != "") may ONLY reach peers with the exact
//     same UserID.
//   - Unowned single-owner local devices (UserID == "") may ONLY reach other
//     unowned (UserID == "") peers and NEVER cross into an owned UserID tenant.
func sameKnowledgeTenant(a, b auth.DeviceRecord) bool {
	return strings.TrimSpace(a.UserID) == strings.TrimSpace(b.UserID)
}

func (h *Hub) handleKnowledgeRequest(peer *Peer, env protocol.Envelope) {
	var route protocol.KnowledgeRouteTargetPayload
	if len(env.Payload) > 0 {
		decoded, err := protocol.DecodePayload[protocol.KnowledgeRouteTargetPayload](env)
		if err != nil {
			peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
			return
		}
		route = decoded
	}

	targetNodeID := firstNonEmpty(env.NodeID, route.NodeID)
	if targetNodeID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", fmt.Sprintf("%s requires target nodeId", env.Type)))
		return
	}

	h.mu.Lock()
	entry, ok := h.nodes[targetNodeID]
	if !ok {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", targetNodeID)))
		return
	}
	if !sameKnowledgeTenant(peer.device, entry.peer.device) {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", fmt.Sprintf("cross-tenant knowledge relay to node %q is forbidden", targetNodeID)))
		return
	}
	if env.ID != "" {
		h.pendingRequests[env.ID] = peer
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	// Stateless opaque forwarding: zero bytes persisted, zero schema coupling to Stage 2 cards/edges.
	fwd := protocol.Envelope{
		Version:       protocol.ProtocolVersion,
		ID:            protocol.NewMessageID(),
		Type:          env.Type,
		Timestamp:     h.now().UTC(),
		NodeID:        targetNodeID,
		CorrelationID: env.ID,
		Payload:       env.Payload,
	}
	if len(fwd.Payload) == 0 {
		fwd.Payload = []byte(`{}`)
	}
	nodePeer.SendPriority(fwd)
}

func (h *Hub) handleKnowledgeResponse(peer *Peer, env protocol.Envelope) {
	corr := strings.TrimSpace(env.CorrelationID)
	if corr == "" {
		return
	}

	h.mu.Lock()
	target, ok := h.pendingRequests[corr]
	if !ok || target == nil {
		h.mu.Unlock()
		return
	}
	if !sameKnowledgeTenant(peer.device, target.device) {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden", "cross-tenant knowledge response is forbidden"))
		return
	}
	delete(h.pendingRequests, corr)
	h.mu.Unlock()

	if target == peer {
		return
	}

	out := env
	out.Version = protocol.ProtocolVersion
	if out.NodeID == "" {
		out.NodeID = peer.NodeID()
	}
	target.SendPriority(out)
}

func (h *Hub) handleKnowledgeChanged(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.KnowledgeChangedPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	authorityNodeID := strings.TrimSpace(payload.AuthorityNodeID)
	if authorityNodeID == "" || payload.Rev < 0 {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "knowledge.changed requires non-empty authorityNodeId and non-negative rev"))
		return
	}

	h.mu.RLock()
	entry, ok := h.nodes[authorityNodeID]
	if !ok || entry.peer != peer {
		h.mu.RUnlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "forbidden_node", fmt.Sprintf("peer does not own authority node %q", authorityNodeID)))
		return
	}
	targets := make([]*Peer, 0, len(h.peers))
	for _, other := range h.peers {
		if other == nil || other == peer {
			continue
		}
		if sameKnowledgeTenant(peer.device, other.device) {
			targets = append(targets, other)
		}
	}
	h.mu.RUnlock()

	out := protocol.Envelope{
		Version:   protocol.ProtocolVersion,
		ID:        firstNonEmpty(env.ID, protocol.NewMessageID()),
		Type:      protocol.TypeKnowledgeChanged,
		Timestamp: h.now().UTC(),
		NodeID:    authorityNodeID,
		Payload:   env.Payload,
	}
	for _, target := range targets {
		target.SendPriority(out)
	}
}
