package contract_test

import (
	"bytes"
	"context"
	"log/slog"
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

// Contract #21: repeated oversized-frame disconnects after auto-resubscribe
// must stop automatic resubscription for that node.
func TestOversizeDisconnectStopsAutoResubscribe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	fixedNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := hub.New(
		hub.WithClock(func() time.Time { return fixedNow }),
		hub.WithKeepalive(0, 0),
		hub.WithLogger(slog.New(slog.DiscardHandler)),
	)
	defer h.Close()

	nodeDisconnected := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := r.URL.Query().Get("role")
		dev := auth.DeviceRecord{
			ID:     "dev-" + role,
			UserID: "user-1",
			Name:   role,
			Role:   role,
		}
		if role == auth.RoleNode {
			defer func() { nodeDisconnected <- struct{}{} }()
		}
		h.ServeWS(w, r.WithContext(auth.WithDevice(r.Context(), dev)))
	}))
	defer srv.Close()

	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")
	dial := func(role string) *websocket.Conn {
		t.Helper()
		conn, _, err := websocket.Dial(ctx, wsBase+"?role="+role, nil)
		if err != nil {
			t.Fatalf("dial %s: %v", role, err)
		}
		conn.SetReadLimit(hub.DefaultMaxMessageSize)
		return conn
	}
	send := func(conn *websocket.Conn, msgType, nodeID string, payload any) {
		t.Helper()
		env, err := protocol.NewEnvelope(msgType, payload)
		if err != nil {
			t.Fatalf("new %s envelope: %v", msgType, err)
		}
		env.NodeID = nodeID
		if err := wsjson.Write(ctx, conn, env); err != nil {
			t.Fatalf("write %s: %v", msgType, err)
		}
	}
	readUntil := func(conn *websocket.Conn, wantType string) protocol.Envelope {
		t.Helper()
		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, conn, &env); err != nil {
				t.Fatalf("read waiting for %s: %v", wantType, err)
			}
			if env.Type == protocol.TypeNodePresence || env.Type == protocol.TypeNodeInventory {
				continue
			}
			if env.Type == wantType {
				return env
			}
			t.Fatalf("got unexpected envelope type %q while waiting for %q", env.Type, wantType)
		}
	}

	const (
		nodeID    = "node-1"
		sessionID = "sess-1"
	)

	client := dial(auth.RoleClient)
	defer client.CloseNow()

	node := dial(auth.RoleNode)
	send(node, protocol.TypeNodeRegister, nodeID, protocol.NodeRegisterPayload{
		NodeID: nodeID,
		Name:   "Node 1",
		Kind:   "desktop",
	})
	readUntil(node, protocol.TypeAck)

	send(client, protocol.TypeSessionSubscribe, nodeID, protocol.SessionSubscribePayload{
		NodeID:    nodeID,
		SessionID: sessionID,
		Trigger:   protocol.SubscribeTriggerManual,
	})
	readUntil(client, protocol.TypeAck)
	readUntil(node, protocol.TypeSessionSubscribe)

	oversized := bytes.Repeat([]byte("x"), hub.DefaultMaxMessageSize+64)
	disconnectOversized := func(conn *websocket.Conn) {
		t.Helper()
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			_, _, _ = conn.Read(ctx)
		}()
		_ = conn.Write(ctx, websocket.MessageText, oversized)
		select {
		case <-nodeDisconnected:
		case <-ctx.Done():
			t.Fatalf("timed out waiting for hub to disconnect oversized node: %v", ctx.Err())
		}
		_ = conn.CloseNow()
		<-readDone
	}

	// Initial oversized disconnect plus two auto-resubscribe oversized disconnects
	// trip the per-node circuit breaker.
	for attempt := 1; attempt <= 2; attempt++ {
		disconnectOversized(node)

		node = dial(auth.RoleNode)
		send(node, protocol.TypeNodeRegister, nodeID, protocol.NodeRegisterPayload{
			NodeID: nodeID,
			Name:   "Node 1",
			Kind:   "desktop",
		})
		readUntil(node, protocol.TypeAck)
		readUntil(node, protocol.TypeSessionSubscribe)
	}
	disconnectOversized(node)

	// Reconnect after breaker trips: registration succeeds, automatic
	// session.subscribe must stop, and the subscriber receives auto_resubscribe_paused.
	node = dial(auth.RoleNode)
	defer node.CloseNow()
	send(node, protocol.TypeNodeRegister, nodeID, protocol.NodeRegisterPayload{
		NodeID: nodeID,
		Name:   "Node 1",
		Kind:   "desktop",
	})
	readUntil(node, protocol.TypeAck)

	// Use a heartbeat round-trip as a FIFO barrier on the node's priority stream.
	send(node, protocol.TypeNodeHeartbeat, nodeID, protocol.NodeHeartbeatPayload{
		NodeID: nodeID,
		Status: "online",
	})
	for {
		var env protocol.Envelope
		if err := wsjson.Read(ctx, node, &env); err != nil {
			t.Fatalf("read node after breaker tripped: %v", err)
		}
		if env.Type == protocol.TypeSessionSubscribe {
			t.Fatalf("unexpected automatic session.subscribe after repeated oversized disconnects")
		}
		if env.Type == protocol.TypeNodeHeartbeat {
			break
		}
	}

	errEnv := readUntil(client, protocol.TypeError)
	errPayload, err := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
	if err != nil {
		t.Fatalf("decode client error payload: %v", err)
	}
	if errPayload.Code != "auto_resubscribe_paused" {
		t.Fatalf("expected error code auto_resubscribe_paused, got %q", errPayload.Code)
	}
}
