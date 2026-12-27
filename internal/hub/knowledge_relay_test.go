package hub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func (th *testHarness) pairAndDialForUser(name, role, userID string) (auth.DeviceRecord, *websocket.Conn) {
	th.t.Helper()
	code, err := th.store.GeneratePairingCodeForUser(5*time.Minute, name, userID)
	if err != nil {
		th.t.Fatalf("GeneratePairingCodeForUser(%s, %s) error = %v", name, userID, err)
	}
	dev, token, err := th.store.RedeemPairingCode(code.Code, name, role)
	if err != nil {
		th.t.Fatalf("RedeemPairingCode(%s) error = %v", name, err)
	}

	wsURL := "ws" + strings.TrimPrefix(th.srv.URL, "http") + "/v1/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + token},
		},
	})
	if err != nil {
		th.t.Fatalf("websocket.Dial(%s) error = %v", name, err)
	}
	th.t.Cleanup(func() {
		_ = ws.CloseNow()
	})
	return dev, ws
}

func assertNoKnowledgeFrame(t *testing.T, ws *websocket.Conn, wait time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for {
		var env protocol.Envelope
		err := wsjson.Read(ctx, ws, &env)
		if err != nil {
			if ctx.Err() != nil {
				return // Timed out cleanly with zero leaked knowledge frames.
			}
			t.Fatalf("unexpected ws error while asserting silence: %v", err)
		}
		if env.Type == protocol.TypeNodePresence || env.Type == protocol.TypeNodeInventory {
			continue
		}
		if strings.HasPrefix(env.Type, "knowledge.") {
			t.Fatalf("cross-tenant knowledge frame leaked: type=%s payload=%s", env.Type, string(env.Payload))
		}
	}
}

func TestKnowledgeRelaySameTenantRPCRoundTrips(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, desktopA := th.pairAndDialForUser("Desktop A", auth.RoleDual, "user-alice")
	_, pdaA := th.pairAndDialForUser("PDA A", auth.RoleClient, "user-alice")

	registerNode(t, desktopA, "node-alice-desktop", "Desktop A", nil)

	// 1. Snapshot req/res round-trip with opaque Stage 2 cards preserved verbatim.
	snapReq, err := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{
		"nodeId":          "node-alice-desktop",
		"includePruned":   false,
		"includeArchived": false,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(snapshot.req) error = %v", err)
	}
	snapReq.NodeID = "node-alice-desktop"
	writeEnvelope(t, pdaA, snapReq)

	gotReq := readUntilType(t, desktopA, protocol.TypeKnowledgeSnapshotReq)
	if gotReq.CorrelationID != snapReq.ID {
		t.Fatalf("forwarded snapshot.req correlationId = %q, want %q", gotReq.CorrelationID, snapReq.ID)
	}

	snapRes, err := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotRes, map[string]any{
		"ok": true,
		"snapshot": map[string]any{
			"schemaVersion":   1,
			"rev":             7,
			"authorityNodeId": "node-alice-desktop",
			"folders":         []any{},
			"tags":            []any{},
			"aliases":         []any{},
			"overlays":        []any{},
			"cards":           []map[string]any{{"id": "card-1", "title": "Fan A Setup"}},
			"generatedAtMs":   1798344600000,
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(snapshot.res) error = %v", err)
	}
	snapRes.CorrelationID = gotReq.CorrelationID
	writeEnvelope(t, desktopA, snapRes)

	gotRes := readUntilType(t, pdaA, protocol.TypeKnowledgeSnapshotRes)
	if gotRes.CorrelationID != snapReq.ID {
		t.Fatalf("snapshot.res correlationId = %q, want %q", gotRes.CorrelationID, snapReq.ID)
	}
	if !strings.Contains(string(gotRes.Payload), "Fan A Setup") {
		t.Fatalf("opaque snapshot payload was mutated: %s", string(gotRes.Payload))
	}

	// 2. Patches req/res round-trip.
	patchesReq, err := protocol.NewEnvelope(protocol.TypeKnowledgePatchesReq, map[string]any{
		"nodeId":   "node-alice-desktop",
		"afterRev": 6,
		"limit":    50,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(patches.req) error = %v", err)
	}
	patchesReq.NodeID = "node-alice-desktop"
	writeEnvelope(t, pdaA, patchesReq)

	gotPatchesReq := readUntilType(t, desktopA, protocol.TypeKnowledgePatchesReq)
	patchesRes, err := protocol.NewEnvelope(protocol.TypeKnowledgePatchesRes, map[string]any{
		"ok":               true,
		"currentRev":       7,
		"requiresSnapshot": false,
		"patches":          []any{},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(patches.res) error = %v", err)
	}
	patchesRes.CorrelationID = gotPatchesReq.CorrelationID
	writeEnvelope(t, desktopA, patchesRes)

	gotPatchesRes := readUntilType(t, pdaA, protocol.TypeKnowledgePatchesRes)
	if gotPatchesRes.CorrelationID != patchesReq.ID {
		t.Fatalf("patches.res correlationId = %q, want %q", gotPatchesRes.CorrelationID, patchesReq.ID)
	}

	// 3. Patch commit req/res round-trip.
	commitReq, err := protocol.NewEnvelope(protocol.TypeKnowledgePatchCommitReq, map[string]any{
		"nodeId": "node-alice-desktop",
		"patch": map[string]any{
			"patchId":    "patch-8",
			"clientOpId": "op-pda-8",
			"baseRev":    7,
			"actor":      "user",
			"deviceId":   "pda-a",
			"ops":        []any{},
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(patch.commit.req) error = %v", err)
	}
	commitReq.NodeID = "node-alice-desktop"
	writeEnvelope(t, pdaA, commitReq)

	gotCommitReq := readUntilType(t, desktopA, protocol.TypeKnowledgePatchCommitReq)
	commitRes, err := protocol.NewEnvelope(protocol.TypeKnowledgePatchCommitRes, map[string]any{
		"ok":             true,
		"rev":            8,
		"duplicate":      false,
		"appliedOpCount": 1,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(patch.commit.res) error = %v", err)
	}
	commitRes.CorrelationID = gotCommitReq.CorrelationID
	writeEnvelope(t, desktopA, commitRes)

	gotCommitRes := readUntilType(t, pdaA, protocol.TypeKnowledgePatchCommitRes)
	if gotCommitRes.CorrelationID != commitReq.ID {
		t.Fatalf("patch.commit.res correlationId = %q, want %q", gotCommitRes.CorrelationID, commitReq.ID)
	}

	// 4. Offline target returns node_offline.
	offlineReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{
		"nodeId": "node-does-not-exist",
	})
	offlineReq.NodeID = "node-does-not-exist"
	writeEnvelope(t, pdaA, offlineReq)
	errEnv := readUntilType(t, pdaA, protocol.TypeError)
	errPayload, err := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
	if err != nil || errPayload.Code != "node_offline" {
		t.Fatalf("expected node_offline error, got %+v err=%v", errPayload, err)
	}
}

func TestKnowledgeRelayTenantIsolationAndFailClosedGates(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, desktopAlice := th.pairAndDialForUser("Alice Desktop", auth.RoleDual, "user-alice")
	_, pdaAlice := th.pairAndDialForUser("Alice PDA", auth.RoleClient, "user-alice")
	_, pdaBob := th.pairAndDialForUser("Bob PDA", auth.RoleClient, "user-bob")
	_, unownedDesktop := th.pairAndDialForUser("Local Unowned Desktop", auth.RoleDual, "")
	_, unownedClient := th.pairAndDialForUser("Local Unowned Client", auth.RoleClient, "")

	registerNode(t, desktopAlice, "node-alice", "Alice Desktop", nil)
	registerNode(t, unownedDesktop, "node-unowned", "Local Unowned Desktop", nil)

	// 1. Cross-tenant (Bob -> Alice) MUST fail closed with `forbidden`.
	crossReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{
		"nodeId": "node-alice",
	})
	crossReq.NodeID = "node-alice"
	writeEnvelope(t, pdaBob, crossReq)

	bobErrEnv := readUntilType(t, pdaBob, protocol.TypeError)
	bobErr, err := protocol.DecodePayload[protocol.ErrorPayload](bobErrEnv)
	if err != nil || bobErr.Code != "forbidden" {
		t.Fatalf("Bob->Alice expected forbidden, got %+v err=%v", bobErr, err)
	}

	// 2. Unowned (empty UserID) -> Owned (Alice) MUST fail closed with `forbidden`.
	unownedToOwned, _ := protocol.NewEnvelope(protocol.TypeKnowledgePatchesReq, map[string]any{
		"nodeId":   "node-alice",
		"afterRev": 0,
	})
	unownedToOwned.NodeID = "node-alice"
	writeEnvelope(t, unownedClient, unownedToOwned)

	unownedErrEnv := readUntilType(t, unownedClient, protocol.TypeError)
	unownedErr, err := protocol.DecodePayload[protocol.ErrorPayload](unownedErrEnv)
	if err != nil || unownedErr.Code != "forbidden" {
		t.Fatalf("Unowned->Owned expected forbidden, got %+v err=%v", unownedErr, err)
	}

	// 3. Owned (Alice) -> Unowned (empty UserID) MUST fail closed with `forbidden`.
	ownedToUnowned, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{
		"nodeId": "node-unowned",
	})
	ownedToUnowned.NodeID = "node-unowned"
	writeEnvelope(t, pdaAlice, ownedToUnowned)

	aliceErrEnv := readUntilType(t, pdaAlice, protocol.TypeError)
	aliceErr, err := protocol.DecodePayload[protocol.ErrorPayload](aliceErrEnv)
	if err != nil || aliceErr.Code != "forbidden" {
		t.Fatalf("Owned->Unowned expected forbidden, got %+v err=%v", aliceErr, err)
	}

	// 4. Unowned <-> Unowned (single-owner local mode) succeeds cleanly.
	localReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{
		"nodeId": "node-unowned",
	})
	localReq.NodeID = "node-unowned"
	writeEnvelope(t, unownedClient, localReq)
	gotLocalReq := readUntilType(t, unownedDesktop, protocol.TypeKnowledgeSnapshotReq)
	if gotLocalReq.CorrelationID != localReq.ID {
		t.Fatalf("unowned->unowned correlationId = %q, want %q", gotLocalReq.CorrelationID, localReq.ID)
	}

	// 5. Cross-tenant correlation hijack: Alice initiates a request, Bob tries to inject a response
	//    using Alice's correlationId -> Hub rejects Bob with `forbidden` and preserves Alice's pending slot.
	aliceReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{
		"nodeId": "node-alice",
	})
	aliceReq.NodeID = "node-alice"
	writeEnvelope(t, pdaAlice, aliceReq)
	gotAliceReq := readUntilType(t, desktopAlice, protocol.TypeKnowledgeSnapshotReq)

	spoofRes, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotRes, map[string]any{
		"ok":       true,
		"snapshot": map[string]any{"rev": 999},
	})
	spoofRes.CorrelationID = gotAliceReq.CorrelationID
	writeEnvelope(t, pdaBob, spoofRes)

	spoofErrEnv := readUntilType(t, pdaBob, protocol.TypeError)
	spoofErr, err := protocol.DecodePayload[protocol.ErrorPayload](spoofErrEnv)
	if err != nil || spoofErr.Code != "forbidden" {
		t.Fatalf("spoofed cross-tenant response expected forbidden, got %+v err=%v", spoofErr, err)
	}

	// Real Alice Desktop response still completes cleanly.
	realRes, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotRes, map[string]any{
		"ok":       true,
		"snapshot": map[string]any{"rev": 12},
	})
	realRes.CorrelationID = gotAliceReq.CorrelationID
	writeEnvelope(t, desktopAlice, realRes)

	gotAliceRes := readUntilType(t, pdaAlice, protocol.TypeKnowledgeSnapshotRes)
	var resMap map[string]any
	if err := json.Unmarshal(gotAliceRes.Payload, &resMap); err != nil {
		t.Fatalf("unmarshal Alice response: %v", err)
	}
	snapMap := resMap["snapshot"].(map[string]any)
	if int(snapMap["rev"].(float64)) != 12 {
		t.Fatalf("expected real rev=12, got %v", snapMap["rev"])
	}

	// 6. knowledge.changed broadcast fans out ONLY to same-tenant peers and rejects spoofed authority.
	spoofChanged, _ := protocol.NewEnvelope(protocol.TypeKnowledgeChanged, protocol.KnowledgeChangedPayload{
		AuthorityNodeID: "node-alice",
		Rev:             99,
	})
	writeEnvelope(t, pdaBob, spoofChanged)
	spoofChangedErrEnv := readUntilType(t, pdaBob, protocol.TypeError)
	spoofChangedErr, err := protocol.DecodePayload[protocol.ErrorPayload](spoofChangedErrEnv)
	if err != nil || spoofChangedErr.Code != "forbidden_node" {
		t.Fatalf("spoofed knowledge.changed expected forbidden_node, got %+v err=%v", spoofChangedErr, err)
	}

	changedEnv, _ := protocol.NewEnvelope(protocol.TypeKnowledgeChanged, protocol.KnowledgeChangedPayload{
		AuthorityNodeID: "node-alice",
		Rev:             13,
	})
	changedEnv.NodeID = "node-alice"
	writeEnvelope(t, desktopAlice, changedEnv)

	gotChanged := readUntilType(t, pdaAlice, protocol.TypeKnowledgeChanged)
	changedPayload, err := protocol.DecodePayload[protocol.KnowledgeChangedPayload](gotChanged)
	if err != nil || changedPayload.AuthorityNodeID != "node-alice" || changedPayload.Rev != 13 {
		t.Fatalf("unexpected knowledge.changed payload: %+v err=%v", changedPayload, err)
	}

	// Verify neither Bob nor unowned peers received Alice's knowledge.changed frame.
	assertNoKnowledgeFrame(t, pdaBob, 150*time.Millisecond)
	assertNoKnowledgeFrame(t, unownedClient, 150*time.Millisecond)
}
