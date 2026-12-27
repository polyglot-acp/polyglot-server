package protocol

import (
	"testing"
)

func TestKnowledgeEnvelopeTypesAndPayloads(t *testing.T) {
	t.Parallel()

	types := []string{
		TypeKnowledgeSnapshotReq,
		TypeKnowledgeSnapshotRes,
		TypeKnowledgePatchesReq,
		TypeKnowledgePatchesRes,
		TypeKnowledgePatchCommitReq,
		TypeKnowledgePatchCommitRes,
		TypeKnowledgeChanged,
	}
	seen := make(map[string]struct{}, len(types))
	for _, typ := range types {
		if typ == "" {
			t.Fatalf("empty knowledge message type")
		}
		if _, dup := seen[typ]; dup {
			t.Fatalf("duplicate knowledge message type %q", typ)
		}
		seen[typ] = struct{}{}
	}

	env, err := NewEnvelope(TypeKnowledgeChanged, KnowledgeChangedPayload{
		AuthorityNodeID: "dev_desktop_home",
		Rev:             42,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(knowledge.changed) error = %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("env.Validate() error = %v", err)
	}
	decoded, err := DecodePayload[KnowledgeChangedPayload](env)
	if err != nil {
		t.Fatalf("DecodePayload(knowledge.changed) error = %v", err)
	}
	if decoded.AuthorityNodeID != "dev_desktop_home" || decoded.Rev != 42 {
		t.Fatalf("unexpected decoded payload: %+v", decoded)
	}
}
