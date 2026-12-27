package protocol

// KnowledgeRouteTargetPayload extracts minimal routing fields from knowledge.*
// request payloads while keeping the rest of the knowledge body opaque to the
// stateless Hub relay (ADR 0016).
type KnowledgeRouteTargetPayload struct {
	NodeID string `json:"nodeId,omitempty"`
}

// KnowledgeChangedPayload is the lightweight invalidation hint broadcast by a
// Primary Knowledge Authority to same-tenant peers after advancing rev (ADR 0016).
type KnowledgeChangedPayload struct {
	AuthorityNodeID string `json:"authorityNodeId"`
	Rev             *int64 `json:"rev"`
}
