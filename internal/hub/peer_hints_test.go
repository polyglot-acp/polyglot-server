package hub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func genHubTestKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return hex.EncodeToString(pub), priv
}

func TestHubPeerPublicKeyAuthorityDirectHintsAndTenantIsolation(t *testing.T) {
	t.Parallel()

	store, err := auth.Open("")
	if err != nil {
		t.Fatalf("auth.Open: %v", err)
	}
	h := hub.New(hub.WithDeviceLookup(store.GetDevice))
	t.Cleanup(h.Close)

	th := &testHarness{t: t, store: store, hub: h}
	// Mount /v1/ws on a test server using the hub wired with WithDeviceLookup.
	th = newTestHarnessWithStore(t, store, h)

	aliceKey, alicePriv := genHubTestKey(t)
	forgedKey, _ := genHubTestKey(t)

	// Pair Alice Desktop WITH registered Ed25519 key.
	codeAliceNode, err := store.GeneratePairingCodeForUser(5*time.Minute, "alice-node", "usr_alice")
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser: %v", err)
	}
	pairMsg := auth.BuildPairKeyProofMessage(codeAliceNode.Code, aliceKey)
	aliceSig := hex.EncodeToString(ed25519.Sign(alicePriv, []byte(pairMsg)))
	aliceNodeDev, aliceNodeTok, err := store.RedeemPairingCodeWithPeerKey(
		codeAliceNode.Code, "Alice Desktop", auth.RoleDual, auth.PeerKeyRegistration{
			PeerPublicKey:   aliceKey,
			PeerKeyProof:    aliceSig,
			CertFingerprint: "sha256:alice-cert-0001",
		},
	)
	if err != nil {
		t.Fatalf("RedeemPairingCodeWithPeerKey(aliceNode): %v", err)
	}
	aliceNodeWS := th.dialWithToken(aliceNodeTok)

	// Connect same-tenant Alice client, cross-tenant Bob client, and an unkeyed Alice node.
	aliceClientDev, aliceClientWS := th.pairAndDialForUser("Alice Phone", auth.RoleClient, "usr_alice")
	bobClientDev, bobClientWS := th.pairAndDialForUser("Bob Phone", auth.RoleClient, "usr_bob")
	_, unkeyedNodeWS := th.pairAndDialForUser("Unkeyed Node", auth.RoleDual, "usr_alice")

	// 1. Alice Node attempts to spoof forgedKey in node.register and directHints.irohEndpointId.
	regEnv, err := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:          "node-alice-1",
		Name:            "Alice Desktop",
		Kind:            "desktop",
		Platform:        "windows",
		AppVersion:      "0.5.0",
		ProtocolVersion: protocol.ProtocolVersion,
		PeerPublicKey:   forgedKey, // MUST be ignored in favor of DB-authoritative aliceKey
		DirectHints: &protocol.DirectHints{
			LanAddrs:        []string{"192.0.2.10:8443"},
			IrohEndpointID:  forgedKey, // MUST be pinned to authoritative aliceKey
			CertFingerprint: "sha256:alice-cert-0001",
		},
		Projects: []protocol.ProjectSummary{{
			ID: "proj-1", RootPath: "/repo", DisplayName: "demo", Exists: true, Workspaces: []protocol.WorktreeSummary{},
		}},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(node.register): %v", err)
	}
	writeEnvelope(t, aliceNodeWS, regEnv)
	_ = readUntilType(t, aliceNodeWS, protocol.TypeAck)

	// 2. Unkeyed Node tries to inject forgedKey in BOTH peerPublicKey and directHints.irohEndpointId ->
	//    Hub MUST strip PeerPublicKey to "" AND strip DirectHints to nil (zero PoP bypass).
	unkeyedReg, err := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:          "node-alice-unkeyed",
		Name:            "Unkeyed Node",
		Kind:            "desktop",
		Platform:        "linux",
		AppVersion:      "0.5.0",
		ProtocolVersion: protocol.ProtocolVersion,
		PeerPublicKey:   forgedKey,
		DirectHints: &protocol.DirectHints{
			IrohEndpointID: forgedKey,
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(unkeyed node.register): %v", err)
	}
	writeEnvelope(t, unkeyedNodeWS, unkeyedReg)
	_ = readUntilType(t, unkeyedNodeWS, protocol.TypeAck)

	// 3. Verify same-tenant Alice client received authoritative peerPublicKey + pinned directHints in node.presence & node.inventory.
	alicePresEnv := readUntilType(t, aliceClientWS, protocol.TypeNodePresence)
	alicePres, err := protocol.DecodePayload[protocol.NodePresencePayload](alicePresEnv)
	if err != nil {
		t.Fatalf("decode alice presence: %v", err)
	}
	var foundAlicePres *protocol.NodePresenceEntry
	for i := range alicePres.Nodes {
		if alicePres.Nodes[i].NodeID == "node-alice-1" {
			foundAlicePres = &alicePres.Nodes[i]
		}
	}
	if foundAlicePres == nil {
		t.Fatalf("alice presence missing node-alice-1: %+v", alicePres.Nodes)
	}
	if foundAlicePres.PeerPublicKey != aliceKey {
		t.Fatalf("alice presence peerPublicKey = %q, want authoritative %q", foundAlicePres.PeerPublicKey, aliceKey)
	}
	if foundAlicePres.DirectHints == nil || len(foundAlicePres.DirectHints.LanAddrs) != 1 ||
		foundAlicePres.DirectHints.LanAddrs[0] != "192.0.2.10:8443" ||
		foundAlicePres.DirectHints.IrohEndpointID != aliceKey ||
		foundAlicePres.DirectHints.CertFingerprint != "sha256:alice-cert-0001" {
		t.Fatalf("unexpected alice presence directHints: %+v", foundAlicePres.DirectHints)
	}

	aliceInvEnv := readUntilType(t, aliceClientWS, protocol.TypeNodeInventory)
	aliceInv, err := protocol.DecodePayload[protocol.NodeInventoryPayload](aliceInvEnv)
	if err != nil {
		t.Fatalf("decode alice inventory: %v", err)
	}
	if aliceInv.PeerPublicKey != aliceKey || aliceInv.DirectHints == nil || aliceInv.DirectHints.IrohEndpointID != aliceKey {
		t.Fatalf("unexpected alice inventory peer/hints: key=%q hints=%+v", aliceInv.PeerPublicKey, aliceInv.DirectHints)
	}

	// 4. Verify cross-tenant Bob client NEVER receives Alice's peerPublicKey or directHints.
	bobPresEnv := readUntilType(t, bobClientWS, protocol.TypeNodePresence)
	bobPres, err := protocol.DecodePayload[protocol.NodePresencePayload](bobPresEnv)
	if err != nil {
		t.Fatalf("decode bob presence: %v", err)
	}
	for _, n := range bobPres.Nodes {
		if n.NodeID == "node-alice-1" {
			if n.PeerPublicKey != "" || n.DirectHints != nil {
				t.Fatalf("cross-tenant leak in bob presence: key=%q hints=%+v", n.PeerPublicKey, n.DirectHints)
			}
		}
	}
	bobInvEnv := readUntilType(t, bobClientWS, protocol.TypeNodeInventory)
	bobInv, err := protocol.DecodePayload[protocol.NodeInventoryPayload](bobInvEnv)
	if err != nil {
		t.Fatalf("decode bob inventory: %v", err)
	}
	if bobInv.PeerPublicKey != "" || bobInv.DirectHints != nil {
		t.Fatalf("cross-tenant leak in bob inventory: key=%q hints=%+v", bobInv.PeerPublicKey, bobInv.DirectHints)
	}

	// 5. Verify ListNodesForDevice exposes authoritative peerPublicKey/directHints to Alice,
	//    strips unkeyed node's forged key, and redacts both for Bob.
	aliceNodes := h.ListNodesForDevice(aliceClientDev)
	for _, n := range aliceNodes {
		switch n.NodeID {
		case "node-alice-1":
			if n.PeerPublicKey != aliceKey || n.DirectHints == nil || n.DirectHints.IrohEndpointID != aliceKey {
				t.Fatalf("alice ListNodesForDevice(node-alice-1) = key:%q hints:%+v", n.PeerPublicKey, n.DirectHints)
			}
		case "node-alice-unkeyed":
			if n.PeerPublicKey != "" || n.DirectHints != nil {
				t.Fatalf("unkeyed node forged key/irohEndpointId leaked: key=%q hints=%+v", n.PeerPublicKey, n.DirectHints)
			}
		}
	}
	bobNodes := h.ListNodesForDevice(bobClientDev)
	for _, n := range bobNodes {
		if n.NodeID == "node-alice-1" && (n.PeerPublicKey != "" || n.DirectHints != nil) {
			t.Fatalf("cross-tenant leak in bob ListNodesForDevice: key=%q hints=%+v", n.PeerPublicKey, n.DirectHints)
		}
	}

	// 6. Verify explicit node.inventory update with new lanAddrs and spoofed peerPublicKey
	//    still emits authoritative aliceKey to Alice and redacts for Bob.
	invUpdate, err := protocol.NewEnvelope(protocol.TypeNodeInventory, protocol.NodeInventoryPayload{
		NodeID:        "node-alice-1",
		Projects:      []protocol.ProjectSummary{},
		Sessions:      []protocol.SessionSummary{},
		PeerPublicKey: forgedKey,
		DirectHints: &protocol.DirectHints{
			LanAddrs:        []string{"192.0.2.20:8443"},
			IrohEndpointID:  forgedKey,
			CertFingerprint: "sha256:alice-cert-0002",
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(node.inventory): %v", err)
	}
	writeEnvelope(t, aliceNodeWS, invUpdate)

	aliceInv2Env := readUntilType(t, aliceClientWS, protocol.TypeNodeInventory)
	aliceInv2, _ := protocol.DecodePayload[protocol.NodeInventoryPayload](aliceInv2Env)
	if aliceInv2.PeerPublicKey != aliceKey || aliceInv2.DirectHints == nil ||
		len(aliceInv2.DirectHints.LanAddrs) != 1 || aliceInv2.DirectHints.LanAddrs[0] != "192.0.2.20:8443" ||
		aliceInv2.DirectHints.IrohEndpointID != aliceKey {
		t.Fatalf("alice inventory update mismatch: key=%q hints=%+v", aliceInv2.PeerPublicKey, aliceInv2.DirectHints)
	}

	bobInv2Env := readUntilType(t, bobClientWS, protocol.TypeNodeInventory)
	bobInv2, _ := protocol.DecodePayload[protocol.NodeInventoryPayload](bobInv2Env)
	if bobInv2.PeerPublicKey != "" || bobInv2.DirectHints != nil {
		t.Fatalf("bob inventory update leaked peer/hints: key=%q hints=%+v", bobInv2.PeerPublicKey, bobInv2.DirectHints)
	}

	// 7. Key rotation on live node updates PeerPublicKey AND re-pins DirectHints.IrohEndpointID
	//    immediately via SyncDevicePeerPublicKey and when subsequent node.inventory omits directHints.
	rotatedKey, _ := genHubTestKey(t)
	if _, err := store.SetDevicePeerPublicKey(context.Background(), aliceNodeDev.ID, rotatedKey, "sha256:alice-cert-rot"); err != nil {
		t.Fatalf("SetDevicePeerPublicKey(rotate): %v", err)
	}
	h.SyncDevicePeerPublicKey(aliceNodeDev.ID, rotatedKey)

	afterRotNodes := h.ListNodesForDevice(aliceClientDev)
	for _, n := range afterRotNodes {
		if n.NodeID == "node-alice-1" {
			if n.PeerPublicKey != rotatedKey || n.DirectHints == nil || n.DirectHints.IrohEndpointID != rotatedKey {
				t.Fatalf("live node after SyncDevicePeerPublicKey = key:%q hints:%+v, want %q", n.PeerPublicKey, n.DirectHints, rotatedKey)
			}
		}
	}

	invNoHints, _ := protocol.NewEnvelope(protocol.TypeNodeInventory, protocol.NodeInventoryPayload{
		NodeID:   "node-alice-1",
		Projects: []protocol.ProjectSummary{},
		Sessions: []protocol.SessionSummary{},
	})
	writeEnvelope(t, aliceNodeWS, invNoHints)
	aliceInv3Env := readUntilType(t, aliceClientWS, protocol.TypeNodeInventory)
	aliceInv3, _ := protocol.DecodePayload[protocol.NodeInventoryPayload](aliceInv3Env)
	if aliceInv3.PeerPublicKey != rotatedKey || aliceInv3.DirectHints == nil || aliceInv3.DirectHints.IrohEndpointID != rotatedKey {
		t.Fatalf("inventory without directHints after rotation = key:%q hints:%+v, want %q", aliceInv3.PeerPublicKey, aliceInv3.DirectHints, rotatedKey)
	}

	// 8. TOCTOU guard: a delayed SyncDevicePeerPublicKey call carrying stale aliceKey
	//    MUST re-read rotatedKey from deviceLookup and NEVER regress node-alice-1 back to aliceKey.
	h.SyncDevicePeerPublicKey(aliceNodeDev.ID, aliceKey)
	afterStaleSync := h.ListNodesForDevice(aliceClientDev)
	for _, n := range afterStaleSync {
		if n.NodeID == "node-alice-1" && (n.PeerPublicKey != rotatedKey || n.DirectHints == nil || n.DirectHints.IrohEndpointID != rotatedKey) {
			t.Fatalf("stale SyncDevicePeerPublicKey regressed key: key=%q hints=%+v, want %q", n.PeerPublicKey, n.DirectHints, rotatedKey)
		}
	}

	// 9. DirectHints defense-in-depth: caps lanAddrs at 16, drops >128-byte/control-char addrs,
	//    and drops invalid certFingerprint (control/whitespace/>256 bytes).
	excessAddrs := make([]string, 0, 22)
	excessAddrs = append(excessAddrs,
		"192.0.2.1:8443",
		"192.0.2.1:8443",          // duplicate
		"192.0.2.2:8443\r\nX:bad", // control chars
		"192.0.2.3:8443 bad",      // whitespace
		strings.Repeat("a", 129),  // > 128 bytes
	)
	for i := 10; i < 30; i++ {
		excessAddrs = append(excessAddrs, fmt.Sprintf("192.0.2.%d:8443", i))
	}
	dirtyInv, _ := protocol.NewEnvelope(protocol.TypeNodeInventory, protocol.NodeInventoryPayload{
		NodeID:   "node-alice-1",
		Projects: []protocol.ProjectSummary{},
		Sessions: []protocol.SessionSummary{},
		DirectHints: &protocol.DirectHints{
			LanAddrs:        excessAddrs,
			IrohEndpointID:  rotatedKey,
			IrohRelayURL:    "http://insecure.example.com/",
			CertFingerprint: "sha256:bad\nfp",
		},
	})
	writeEnvelope(t, aliceNodeWS, dirtyInv)
	dirtyInvOutEnv := readUntilType(t, aliceClientWS, protocol.TypeNodeInventory)
	dirtyInvOut, _ := protocol.DecodePayload[protocol.NodeInventoryPayload](dirtyInvOutEnv)
	if dirtyInvOut.DirectHints == nil {
		t.Fatalf("expected sanitized DirectHints, got nil")
	}
	if len(dirtyInvOut.DirectHints.LanAddrs) != 16 {
		t.Fatalf("sanitized LanAddrs len = %d, want 16 (%+v)", len(dirtyInvOut.DirectHints.LanAddrs), dirtyInvOut.DirectHints.LanAddrs)
	}
	if dirtyInvOut.DirectHints.CertFingerprint != "" {
		t.Fatalf("expected invalid certFingerprint with control char to be dropped, got %q", dirtyInvOut.DirectHints.CertFingerprint)
	}
	if dirtyInvOut.DirectHints.IrohRelayURL != "" {
		t.Fatalf("expected non-https irohRelayUrl to be dropped, got %q", dirtyInvOut.DirectHints.IrohRelayURL)
	}

	// 9b. Valid https:// irohRelayUrl is normalized and relayed alongside pinned irohEndpointId.
	relayInv, _ := protocol.NewEnvelope(protocol.TypeNodeInventory, protocol.NodeInventoryPayload{
		NodeID:   "node-alice-1",
		Projects: []protocol.ProjectSummary{},
		Sessions: []protocol.SessionSummary{},
		DirectHints: &protocol.DirectHints{
			LanAddrs:       []string{"192.0.2.20:8443"},
			IrohEndpointID: rotatedKey,
			IrohRelayURL:   "https://relay.example.com/",
		},
	})
	writeEnvelope(t, aliceNodeWS, relayInv)
	relayInvOutEnv := readUntilType(t, aliceClientWS, protocol.TypeNodeInventory)
	relayInvOut, _ := protocol.DecodePayload[protocol.NodeInventoryPayload](relayInvOutEnv)
	if relayInvOut.DirectHints == nil || relayInvOut.DirectHints.IrohRelayURL != "https://relay.example.com" {
		t.Fatalf("expected normalized https://relay.example.com irohRelayUrl, got %+v", relayInvOut.DirectHints)
	}

	// 10. Online revocation: revoking aliceNodeDev + calling RevokeDeviceConnections
	//     clears peerPublicKey/directHints, broadcasts presence, and disconnects the revoked WS.
	if err := store.RevokeDevice(aliceNodeDev.ID); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	h.RevokeDeviceConnections(aliceNodeDev.ID)

	// Revoked WS must close promptly (drain any earlier buffered presence frames first).
	readCtx, cancelRead := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelRead()
	closed := false
	for {
		var closedEnv protocol.Envelope
		if err := wsjson.Read(readCtx, aliceNodeWS, &closedEnv); err != nil {
			if readCtx.Err() != nil {
				t.Fatalf("timed out waiting for revoked node WS to close: %v", err)
			}
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("expected revoked node WS to close")
	}

	// Alice client receives a node.presence where node-alice-1 has no peerPublicKey/directHints
	// (or is removed once unregisterPeer completes).
	presCtx, cancelPres := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelPres()
	for {
		var env protocol.Envelope
		if err := wsjson.Read(presCtx, aliceClientWS, &env); err != nil {
			t.Fatalf("waiting for post-revoke node.presence: %v", err)
		}
		if env.Type != protocol.TypeNodePresence {
			continue
		}
		pres, err := protocol.DecodePayload[protocol.NodePresencePayload](env)
		if err != nil {
			t.Fatalf("decode post-revoke presence: %v", err)
		}
		leaked := false
		for _, n := range pres.Nodes {
			if n.NodeID == "node-alice-1" && (n.PeerPublicKey != "" || n.DirectHints != nil) {
				leaked = true
			}
		}
		if !leaked {
			break
		}
	}
	for _, n := range h.ListNodesForDevice(aliceClientDev) {
		if n.NodeID == "node-alice-1" && (n.PeerPublicKey != "" || n.DirectHints != nil) {
			t.Fatalf("revoked node leaked peerPublicKey/directHints in ListNodesForDevice: %+v", n)
		}
	}
}

func newTestHarnessWithStore(t *testing.T, store *auth.Store, h *hub.Hub) *testHarness {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/v1/ws", auth.RequireBearer(store)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &testHarness{
		t:     t,
		store: store,
		hub:   h,
		srv:   srv,
	}
}

func (th *testHarness) dialWithToken(token string) *websocket.Conn {
	th.t.Helper()
	wsURL := "ws" + strings.TrimPrefix(th.srv.URL, "http") + "/v1/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: map[string][]string{
			"Authorization": {"Bearer " + token},
		},
	})
	if err != nil {
		th.t.Fatalf("websocket.Dial error = %v", err)
	}
	th.t.Cleanup(func() { _ = ws.CloseNow() })
	return ws
}
