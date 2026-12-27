package hub_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func int64Ptr(v int64) *int64 { return &v }

func expectErrorCode(t *testing.T, ws *websocket.Conn, wantCode string) protocol.Envelope {
	t.Helper()
	env := readUntilType(t, ws, protocol.TypeError)
	ep, err := protocol.DecodePayload[protocol.ErrorPayload](env)
	if err != nil || ep.Code != wantCode {
		t.Fatalf("expected error code %q, got %+v err=%v", wantCode, ep, err)
	}
	return env
}

// assertNoKnowledgeLeak proves zero cross-tenant knowledge.* frames were queued
// for observers without wall-clock sleeps:
//  1. A barrier error round-trip on authorityWS establishes a happens-before edge
//     that its preceding handleKnowledgeChanged fan-out loop finished enqueuing
//     to every target peer.
//  2. Each observer then sends an invalid sentinel request and reads until its
//     own FIFO error reply, failing immediately on any knowledge.* frame.
func assertNoKnowledgeLeak(t *testing.T, authorityWS *websocket.Conn, observers ...*websocket.Conn) {
	t.Helper()
	barrier, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{})
	writeEnvelope(t, authorityWS, barrier)
	barrierErr := expectErrorCode(t, authorityWS, "invalid_payload")
	if barrierErr.CorrelationID != barrier.ID {
		t.Fatalf("barrier error correlationId = %q, want %q", barrierErr.CorrelationID, barrier.ID)
	}

	for _, ws := range observers {
		probe, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{})
		writeEnvelope(t, ws, probe)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, ws, &env); err != nil {
				cancel()
				t.Fatalf("observer read before sentinel error: %v", err)
			}
			if strings.HasPrefix(env.Type, "knowledge.") {
				cancel()
				t.Fatalf("cross-tenant knowledge frame leaked: type=%s payload=%s", env.Type, string(env.Payload))
			}
			if env.Type == protocol.TypeError && env.CorrelationID == probe.ID {
				cancel()
				break
			}
		}
	}
}

func TestKnowledgeRelaySameTenantRPCRoundTrips(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, desktopA := th.pairAndDialForUser("Desktop A", auth.RoleDual, "user-alice")
	_, pdaA := th.pairAndDialForUser("PDA A", auth.RoleClient, "user-alice")
	registerNode(t, desktopA, "node-alice-desktop", "Desktop A", nil)

	rpcCases := []struct {
		name     string
		reqType  string
		resType  string
		envNode  string
		reqBody  map[string]any
		resBody  map[string]any
		wantText string
	}{
		{
			name:     "snapshot",
			reqType:  protocol.TypeKnowledgeSnapshotReq,
			resType:  protocol.TypeKnowledgeSnapshotRes,
			envNode:  "node-alice-desktop",
			reqBody:  map[string]any{"nodeId": "node-alice-desktop", "includePruned": false},
			resBody:  map[string]any{"ok": true, "opaque": "opaque-stage2-card"},
			wantText: "opaque-stage2-card",
		},
		{
			name:     "patches_payload_nodeId_fallback",
			reqType:  protocol.TypeKnowledgePatchesReq,
			resType:  protocol.TypeKnowledgePatchesRes,
			envNode:  "", // exercises payload.nodeId routing fallback
			reqBody:  map[string]any{"nodeId": "node-alice-desktop", "afterRev": 6},
			resBody:  map[string]any{"ok": true, "currentRev": 7},
			wantText: `"currentRev":7`,
		},
		{
			name:     "patch_commit",
			reqType:  protocol.TypeKnowledgePatchCommitReq,
			resType:  protocol.TypeKnowledgePatchCommitRes,
			envNode:  "node-alice-desktop",
			reqBody:  map[string]any{"nodeId": "node-alice-desktop", "patch": map[string]any{"patchId": "p-8"}},
			resBody:  map[string]any{"ok": true, "rev": 8},
			wantText: `"rev":8`,
		},
	}

	for _, tc := range rpcCases {
		req, err := protocol.NewEnvelope(tc.reqType, tc.reqBody)
		if err != nil {
			t.Fatalf("%s NewEnvelope(req): %v", tc.name, err)
		}
		req.NodeID = tc.envNode
		writeEnvelope(t, pdaA, req)

		gotReq := readUntilType(t, desktopA, tc.reqType)
		if gotReq.CorrelationID == "" || gotReq.CorrelationID == req.ID {
			t.Fatalf("%s expected Hub-rewritten relay correlationId, got %q (client %q)", tc.name, gotReq.CorrelationID, req.ID)
		}

		res, _ := protocol.NewEnvelope(tc.resType, tc.resBody)
		res.CorrelationID = gotReq.CorrelationID
		res.NodeID = "spoofed-ignored-node"
		writeEnvelope(t, desktopA, res)

		gotRes := readUntilType(t, pdaA, tc.resType)
		if gotRes.CorrelationID != req.ID || gotRes.NodeID != "node-alice-desktop" {
			t.Fatalf("%s res meta = (corr=%q, node=%q), want (%q, node-alice-desktop)", tc.name, gotRes.CorrelationID, gotRes.NodeID, req.ID)
		}
		if !strings.Contains(string(gotRes.Payload), tc.wantText) {
			t.Fatalf("%s opaque payload mutated: %s", tc.name, string(gotRes.Payload))
		}
	}

	// Empty/whitespace request id and offline target fail closed.
	blankIDReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{"nodeId": "node-alice-desktop"})
	blankIDReq.ID = "   "
	blankIDReq.NodeID = "node-alice-desktop"
	writeEnvelope(t, pdaA, blankIDReq)
	expectErrorCode(t, pdaA, "invalid_payload")

	offlineReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{"nodeId": "node-missing"})
	offlineReq.NodeID = "node-missing"
	writeEnvelope(t, pdaA, offlineReq)
	expectErrorCode(t, pdaA, "node_offline")

	// Authority TypeError reply rewrites back to client correlationId.
	errRPC, _ := protocol.NewEnvelope(protocol.TypeKnowledgePatchesReq, map[string]any{"afterRev": 1})
	errRPC.NodeID = "node-alice-desktop"
	writeEnvelope(t, pdaA, errRPC)
	gotErrRPC := readUntilType(t, desktopA, protocol.TypeKnowledgePatchesReq)
	nodeErr := protocol.NewErrorEnvelope(gotErrRPC.CorrelationID, "rev_conflict", "stale baseRev")
	writeEnvelope(t, desktopA, nodeErr)
	gotClientErr := expectErrorCode(t, pdaA, "rev_conflict")
	if gotClientErr.CorrelationID != errRPC.ID || gotClientErr.NodeID != "node-alice-desktop" {
		t.Fatalf("rewritten error meta = (corr=%q, node=%q), want (%q, node-alice-desktop)", gotClientErr.CorrelationID, gotClientErr.NodeID, errRPC.ID)
	}

	// Target node disconnect mid-RPC fails fast with node_offline.
	hangReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{})
	hangReq.NodeID = "node-alice-desktop"
	writeEnvelope(t, pdaA, hangReq)
	_ = readUntilType(t, desktopA, protocol.TypeKnowledgeSnapshotReq)
	_ = desktopA.Close(websocket.StatusNormalClosure, "bye")
	dcErr := expectErrorCode(t, pdaA, "node_offline")
	if dcErr.CorrelationID != hangReq.ID {
		t.Fatalf("disconnect node_offline correlationId = %q, want %q", dcErr.CorrelationID, hangReq.ID)
	}
}

func TestKnowledgeRelayTenantIsolationAndAntiHijack(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, desktopAlice := th.pairAndDialForUser("Alice Desktop", auth.RoleDual, "user-alice")
	_, pdaAlice := th.pairAndDialForUser("Alice PDA", auth.RoleClient, "user-alice")
	_, pdaAlice2 := th.pairAndDialForUser("Alice Tablet", auth.RoleClient, "user-alice")
	_, desktopBob := th.pairAndDialForUser("Bob Desktop", auth.RoleDual, "user-bob")
	_, pdaBob := th.pairAndDialForUser("Bob PDA", auth.RoleClient, "user-bob")
	_, unownedDesktop := th.pairAndDialForUser("Local Unowned Desktop", auth.RoleDual, "")
	_, unownedClient := th.pairAndDialForUser("Local Unowned Client", auth.RoleClient, "")

	registerNode(t, desktopAlice, "node-alice", "Alice Desktop", nil)
	registerNode(t, desktopBob, "node-bob", "Bob Desktop", nil)
	registerNode(t, unownedDesktop, "node-unowned", "Local Unowned Desktop", nil)

	// 1. Cross-tenant & owned<->unowned matrix MUST fail closed with forbidden.
	denied := []struct {
		sender *websocket.Conn
		target string
	}{
		{pdaBob, "node-alice"},
		{unownedClient, "node-alice"},
		{pdaAlice, "node-unowned"},
	}
	for _, tc := range denied {
		req, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{"nodeId": tc.target})
		req.NodeID = tc.target
		writeEnvelope(t, tc.sender, req)
		expectErrorCode(t, tc.sender, "forbidden")
	}

	// Unowned <-> Unowned (single-owner local mode) succeeds cleanly.
	localReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{})
	localReq.NodeID = "node-unowned"
	writeEnvelope(t, unownedClient, localReq)
	_ = readUntilType(t, unownedDesktop, protocol.TypeKnowledgeSnapshotReq)

	// 2. R1 + R2 anti-hijack: identical client env.ID across tenants, forged TypeError/TypeAck,
	//    same-tenant non-target spoof, and wrong response type must all fail without poisoning Alice's slot.
	aliceReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{})
	aliceReq.ID = "shared-client-id-1"
	aliceReq.NodeID = "node-alice"
	writeEnvelope(t, pdaAlice, aliceReq)
	gotAliceReq := readUntilType(t, desktopAlice, protocol.TypeKnowledgeSnapshotReq)

	// Cross-tenant colliding client ID to Bob's own node must NOT overwrite Alice's slot.
	bobReq, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotReq, map[string]any{})
	bobReq.ID = "shared-client-id-1"
	bobReq.NodeID = "node-bob"
	writeEnvelope(t, pdaBob, bobReq)
	gotBobReq := readUntilType(t, desktopBob, protocol.TypeKnowledgeSnapshotReq)

	// Bob tries cross-tenant TypeError on both client ID and relay correlationId -> rejected, slot preserved.
	writeEnvelope(t, pdaBob, protocol.NewErrorEnvelope(aliceReq.ID, "forged", "client id spoof"))
	writeEnvelope(t, pdaBob, protocol.NewErrorEnvelope(gotAliceReq.CorrelationID, "forged", "relay id spoof"))
	expectErrorCode(t, pdaBob, "forbidden")

	// Cross-tenant knowledge.snapshot.res spoof -> forbidden, slot preserved.
	bobSpoofRes, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotRes, map[string]any{"ok": true})
	bobSpoofRes.CorrelationID = gotAliceReq.CorrelationID
	writeEnvelope(t, pdaBob, bobSpoofRes)
	expectErrorCode(t, pdaBob, "forbidden")

	// Same-tenant non-target peer spoof -> forbidden, slot preserved.
	sameTenantSpoof, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotRes, map[string]any{"ok": true})
	sameTenantSpoof.CorrelationID = gotAliceReq.CorrelationID
	writeEnvelope(t, pdaAlice2, sameTenantSpoof)
	expectErrorCode(t, pdaAlice2, "forbidden")

	// Target authority sending mismatched response type -> invalid_payload, slot preserved.
	wrongTypeRes, _ := protocol.NewEnvelope(protocol.TypeKnowledgePatchesRes, map[string]any{"ok": true})
	wrongTypeRes.CorrelationID = gotAliceReq.CorrelationID
	writeEnvelope(t, desktopAlice, wrongTypeRes)
	expectErrorCode(t, desktopAlice, "invalid_payload")

	// Real responses for both Alice and Bob complete independently.
	realAliceRes, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotRes, map[string]any{"ok": true, "owner": "alice"})
	realAliceRes.CorrelationID = gotAliceReq.CorrelationID
	writeEnvelope(t, desktopAlice, realAliceRes)
	gotAliceRes := readUntilType(t, pdaAlice, protocol.TypeKnowledgeSnapshotRes)
	if gotAliceRes.CorrelationID != aliceReq.ID || !strings.Contains(string(gotAliceRes.Payload), `"alice"`) {
		t.Fatalf("unexpected Alice response: corr=%q payload=%s", gotAliceRes.CorrelationID, string(gotAliceRes.Payload))
	}

	realBobRes, _ := protocol.NewEnvelope(protocol.TypeKnowledgeSnapshotRes, map[string]any{"ok": true, "owner": "bob"})
	realBobRes.CorrelationID = gotBobReq.CorrelationID
	writeEnvelope(t, desktopBob, realBobRes)
	gotBobRes := readUntilType(t, pdaBob, protocol.TypeKnowledgeSnapshotRes)
	if gotBobRes.CorrelationID != bobReq.ID || !strings.Contains(string(gotBobRes.Payload), `"bob"`) {
		t.Fatalf("unexpected Bob response: corr=%q payload=%s", gotBobRes.CorrelationID, string(gotBobRes.Payload))
	}

	// 3. knowledge.changed: omitted rev rejected, spoofed authority rejected, valid broadcast isolated to tenant.
	missingRevEnv, _ := protocol.NewEnvelope(protocol.TypeKnowledgeChanged, map[string]any{"authorityNodeId": "node-alice"})
	writeEnvelope(t, desktopAlice, missingRevEnv)
	expectErrorCode(t, desktopAlice, "invalid_payload")

	spoofChanged, _ := protocol.NewEnvelope(protocol.TypeKnowledgeChanged, protocol.KnowledgeChangedPayload{
		AuthorityNodeID: "node-alice",
		Rev:             int64Ptr(99),
	})
	writeEnvelope(t, pdaBob, spoofChanged)
	expectErrorCode(t, pdaBob, "forbidden_node")

	changedEnv, _ := protocol.NewEnvelope(protocol.TypeKnowledgeChanged, protocol.KnowledgeChangedPayload{
		AuthorityNodeID: "node-alice",
		Rev:             int64Ptr(13),
	})
	writeEnvelope(t, desktopAlice, changedEnv)

	gotChanged := readUntilType(t, pdaAlice, protocol.TypeKnowledgeChanged)
	changedPayload, err := protocol.DecodePayload[protocol.KnowledgeChangedPayload](gotChanged)
	if err != nil || changedPayload.AuthorityNodeID != "node-alice" || changedPayload.Rev == nil || *changedPayload.Rev != 13 {
		t.Fatalf("unexpected knowledge.changed payload: %+v err=%v", changedPayload, err)
	}

	assertNoKnowledgeLeak(t, desktopAlice, pdaBob, unownedClient)
}
