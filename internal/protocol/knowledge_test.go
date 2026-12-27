package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestPinnedKnowledgeSchemaAndFixturesMatchUpstreamSoT(t *testing.T) {
	t.Parallel()
	assertPinnedMatchesUpstream(t, filepath.Join("testdata", "knowledge-v1.schema.json"), "knowledge-v1.schema.json")
	assertPinnedMatchesUpstream(t, filepath.Join("testdata", "knowledge_v1_golden.json"), "fixtures", "knowledge_v1_golden.json")
}

func TestKnowledgeProtocolMatchesSoTSchemaAndGoldenFixtures(t *testing.T) {
	t.Parallel()

	schemaRaw, err := os.ReadFile(filepath.Join("testdata", "knowledge-v1.schema.json"))
	if err != nil {
		t.Fatalf("read pinned knowledge-v1.schema.json: %v", err)
	}
	assertNoDuplicateJSONKeys(t, schemaRaw, "testdata/knowledge-v1.schema.json")
	var schemaDoc struct {
		Defs struct {
			KnowledgeMessageType struct {
				Enum []string `json:"enum"`
			} `json:"KnowledgeMessageType"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(schemaRaw, &schemaDoc); err != nil {
		t.Fatalf("parse knowledge-v1.schema.json: %v", err)
	}

	gotTypes := []string{
		TypeKnowledgeSnapshotReq,
		TypeKnowledgeSnapshotRes,
		TypeKnowledgePatchesReq,
		TypeKnowledgePatchesRes,
		TypeKnowledgePatchCommitReq,
		TypeKnowledgePatchCommitRes,
		TypeKnowledgeChanged,
	}
	wantTypes := append([]string(nil), schemaDoc.Defs.KnowledgeMessageType.Enum...)
	sort.Strings(gotTypes)
	sort.Strings(wantTypes)
	if !reflect.DeepEqual(gotTypes, wantTypes) {
		t.Fatalf("knowledge message types = %v, want SoT enum %v", gotTypes, wantTypes)
	}

	fixtureRaw, err := os.ReadFile(filepath.Join("testdata", "knowledge_v1_golden.json"))
	if err != nil {
		t.Fatalf("read pinned knowledge_v1_golden.json: %v", err)
	}
	assertNoDuplicateJSONKeys(t, fixtureRaw, "testdata/knowledge_v1_golden.json")
	var bundle struct {
		Envelopes []Envelope `json:"envelopes"`
	}
	if err := json.Unmarshal(fixtureRaw, &bundle); err != nil {
		t.Fatalf("parse knowledge_v1_golden.json: %v", err)
	}
	if len(bundle.Envelopes) < len(gotTypes) {
		t.Fatalf("golden envelope count = %d, want at least %d", len(bundle.Envelopes), len(gotTypes))
	}

	seenTypes := make(map[string]bool, len(gotTypes))
	for _, env := range bundle.Envelopes {
		seenTypes[env.Type] = true
		if err := env.Validate(); err != nil {
			t.Fatalf("golden envelope %s (%s) Validate() error = %v", env.ID, env.Type, err)
		}
		switch env.Type {
		case TypeKnowledgeSnapshotReq, TypeKnowledgePatchesReq, TypeKnowledgePatchCommitReq:
			route, err := DecodePayload[KnowledgeRouteTargetPayload](env)
			if err != nil || route.NodeID != env.NodeID {
				t.Fatalf("%s KnowledgeRouteTargetPayload = %+v (err=%v), want nodeId=%q", env.Type, route, err, env.NodeID)
			}
		case TypeKnowledgeChanged:
			changed, err := DecodePayload[KnowledgeChangedPayload](env)
			if err != nil || changed.AuthorityNodeID != env.NodeID || changed.Rev == nil || *changed.Rev < 0 {
				t.Fatalf("knowledge.changed payload = %+v (err=%v), want authorityNodeId=%q and non-negative rev", changed, err, env.NodeID)
			}
		}
	}
	for _, wantType := range gotTypes {
		if !seenTypes[wantType] {
			t.Fatalf("golden envelopes missing message type %q", wantType)
		}
	}

	// Ensure omitted rev stays nil rather than silently defaulting to 0.
	var omitted KnowledgeChangedPayload
	if err := json.Unmarshal([]byte(`{"authorityNodeId":"node-a"}`), &omitted); err != nil {
		t.Fatalf("unmarshal omitted rev: %v", err)
	}
	if omitted.Rev != nil {
		t.Fatalf("omitted rev decoded as %d, want nil", *omitted.Rev)
	}
}
