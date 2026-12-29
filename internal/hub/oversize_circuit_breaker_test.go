package hub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func dialBearerWS(t *testing.T, srvURL, token string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srvURL, "http") + "/v1/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
	})
	if err != nil {
		t.Fatalf("websocket.Dial error = %v", err)
	}
	t.Cleanup(func() { _ = ws.CloseNow() })
	return ws
}

func writeOversizedFrame(t *testing.T, ws *websocket.Conn) {
	t.Helper()
	// Exceeds defaultMaxMessageSize (16 MiB) without changing server limit.
	const oversizePayloadBytes = (16 << 20) + 1024
	payload := make([]byte, oversizePayloadBytes)
	copy(payload, `{"version":1,"id":"oversize","type":"session.snapshot","payload":{"blob":"`)
	const suffix = `"}}`
	for i := len(`{"version":1,"id":"oversize","type":"session.snapshot","payload":{"blob":"`); i < len(payload)-len(suffix); i++ {
		payload[i] = 'a'
	}
	copy(payload[len(payload)-len(suffix):], suffix)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = ws.Write(ctx, websocket.MessageText, payload)
}

// assertNoAutoResubscribe sends a priority node.heartbeat right after node.register.
// Because both auto-resubscribe frames and heartbeat acks share priorityCh in FIFO order,
// receiving the heartbeat reply first deterministically proves no session.subscribe was enqueued.
func assertNoAutoResubscribe(t *testing.T, ws *websocket.Conn, nodeID string) {
	t.Helper()
	hbEnv, err := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID: nodeID,
		Status: "online",
	})
	if err != nil {
		t.Fatalf("NewEnvelope(node.heartbeat) error = %v", err)
	}
	hbEnv.NodeID = nodeID
	writeEnvelope(t, ws, hbEnv)
	reply := readUntilType(t, ws, protocol.TypeNodeHeartbeat)
	if reply.CorrelationID != hbEnv.ID {
		t.Fatalf("heartbeat correlationId = %q, want %q", reply.CorrelationID, hbEnv.ID)
	}
}

func waitForPeerReadClose(t *testing.T, ws *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		var env protocol.Envelope
		if err := wsjson.Read(ctx, ws, &env); err != nil {
			return
		}
	}
}

func TestOversizeCircuitBreakerTripsNotifiesAndIsolatesNodes(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	logBuf := &syncLogBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	th := newTestHarness(t, hub.WithClock(getNow), hub.WithLogger(logger))

	codeA, err := th.store.GeneratePairingCode(5*time.Minute, "Desktop A")
	if err != nil {
		t.Fatalf("GeneratePairingCode(A) error = %v", err)
	}
	_, tokenA, err := th.store.RedeemPairingCode(codeA.Code, "Desktop A", auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode(A) error = %v", err)
	}

	codeB, err := th.store.GeneratePairingCode(5*time.Minute, "Desktop B")
	if err != nil {
		t.Fatalf("GeneratePairingCode(B) error = %v", err)
	}
	_, tokenB, err := th.store.RedeemPairingCode(codeB.Code, "Desktop B", auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode(B) error = %v", err)
	}

	sessionsA := []protocol.SessionSummary{
		{ID: "sess-a1", Title: "Session A1", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"},
		{ID: "sess-a2", Title: "Session A2", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"},
	}
	sessionsB := []protocol.SessionSummary{
		{ID: "sess-b1", Title: "Session B1", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"},
	}

	nodeA1 := dialBearerWS(t, th.srv.URL, tokenA)
	nodeB1 := dialBearerWS(t, th.srv.URL, tokenB)
	_, clientWS := th.pairAndDial("Mobile Client", auth.RoleClient)

	registerNode(t, nodeA1, "node-a", "Desktop A", sessionsA)
	registerNode(t, nodeB1, "node-b", "Desktop B", sessionsB)

	// Subscribe client to node-a/sess-a1 and node-b/sess-b1.
	for _, pair := range []struct{ node, sess string }{
		{"node-a", "sess-a1"},
		{"node-b", "sess-b1"},
	} {
		subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
			NodeID:    pair.node,
			SessionID: pair.sess,
		})
		writeEnvelope(t, clientWS, subEnv)
		_ = readUntilType(t, clientWS, protocol.TypeAck)
	}
	_ = readUntilType(t, nodeA1, protocol.TypeSessionSubscribe)
	_ = readUntilType(t, nodeB1, protocol.TypeSessionSubscribe)

	// Trigger initial oversized disconnect on nodeA1 (preserves active subscriber intent for reconnect).
	writeOversizedFrame(t, nodeA1)
	waitForPeerReadClose(t, nodeA1)

	// Auto-resubscribe hit #1: nodeA2 reconnects, receives auto session.subscribe, and blows 16 MiB limit.
	advance(3 * time.Second)
	nodeA2 := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, nodeA2, "node-a", "Desktop A", sessionsA)
	_ = readUntilType(t, nodeA2, protocol.TypeSessionSubscribe)
	writeOversizedFrame(t, nodeA2)
	waitForPeerReadClose(t, nodeA2)

	// Auto-resubscribe hit #2 within short window -> trips per-node circuit breaker.
	advance(3 * time.Second)
	nodeA3 := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, nodeA3, "node-a", "Desktop A", sessionsA)
	_ = readUntilType(t, nodeA3, protocol.TypeSessionSubscribe)
	writeOversizedFrame(t, nodeA3)
	waitForPeerReadClose(t, nodeA3)

	// Verify server logged nodeId and 16 MiB limit value on oversized disconnect.
	logs := logBuf.String()
	if !strings.Contains(logs, "node-a") || !strings.Contains(logs, "16777216") {
		t.Fatalf("expected oversized disconnect log to include nodeId and 16777216 limit, got:\n%s", logs)
	}

	// Next reconnect on node-a: node MUST still register cleanly, MUST NOT receive auto session.subscribe,
	// remains usable for heartbeats, and subscriber MUST receive an explicit error without fabricated session attribution.
	advance(3 * time.Second)
	nodeA4 := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, nodeA4, "node-a", "Desktop A", sessionsA)
	assertNoAutoResubscribe(t, nodeA4, "node-a")

	errEnv := readUntilType(t, clientWS, protocol.TypeError)
	if errEnv.NodeID != "node-a" {
		t.Fatalf("subscriber error nodeId = %q, want %q", errEnv.NodeID, "node-a")
	}
	var errPayload map[string]any
	if err := json.Unmarshal(errEnv.Payload, &errPayload); err != nil {
		t.Fatalf("unmarshal error payload: %v", err)
	}
	if _, fabricatedSession := errPayload["sessionId"]; fabricatedSession {
		t.Fatalf("error payload must not fabricate session attribution, got %+v", errPayload)
	}
	if code, _ := errPayload["code"].(string); code == "" {
		t.Fatalf("expected non-empty error code in %+v", errPayload)
	}

	if _, online := th.hub.FindNode("node-a"); !online {
		t.Fatalf("expected node-a to remain registered and online while breaker is open")
	}

	// Other nodes (node-b) are completely unaffected and still receive auto-resubscribe on reconnect.
	nodeB2 := dialBearerWS(t, th.srv.URL, tokenB)
	registerNode(t, nodeB2, "node-b", "Desktop B", sessionsB)
	resubB := readUntilType(t, nodeB2, protocol.TypeSessionSubscribe)
	var subB protocol.SessionSubscribePayload
	if err := json.Unmarshal(resubB.Payload, &subB); err != nil || subB.SessionID != "sess-b1" {
		t.Fatalf("expected node-b auto-resubscribe for sess-b1, got %+v err=%v", subB, err)
	}
}

func TestOversizeCircuitBreakerRecoversOnExplicitSubscribeAndStableUptime(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	th := newTestHarness(t, hub.WithClock(getNow))

	codeA, _ := th.store.GeneratePairingCode(5*time.Minute, "Desktop Recover")
	_, tokenA, _ := th.store.RedeemPairingCode(codeA.Code, "Desktop Recover", auth.RoleDual)
	sessions := []protocol.SessionSummary{
		{ID: "sess-r1", Title: "Recover", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"},
	}

	_, clientWS := th.pairAndDial("Mobile Recover", auth.RoleClient)

	tripBreaker := func() *websocket.Conn {
		t.Helper()
		n1 := dialBearerWS(t, th.srv.URL, tokenA)
		registerNode(t, n1, "node-r", "Desktop Recover", sessions)
		subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
			NodeID:    "node-r",
			SessionID: "sess-r1",
		})
		writeEnvelope(t, clientWS, subEnv)
		_ = readUntilType(t, clientWS, protocol.TypeAck)
		_ = readUntilType(t, n1, protocol.TypeSessionSubscribe)

		// Initial oversize disconnect + 2 consecutive auto-resubscribe oversize disconnects.
		writeOversizedFrame(t, n1)
		waitForPeerReadClose(t, n1)
		for i := 0; i < 2; i++ {
			advance(3 * time.Second)
			nx := dialBearerWS(t, th.srv.URL, tokenA)
			registerNode(t, nx, "node-r", "Desktop Recover", sessions)
			_ = readUntilType(t, nx, protocol.TypeSessionSubscribe)
			writeOversizedFrame(t, nx)
			waitForPeerReadClose(t, nx)
		}

		// Reconnect while tripped -> suppressed and subscriber receives error.
		advance(3 * time.Second)
		nTripped := dialBearerWS(t, th.srv.URL, tokenA)
		registerNode(t, nTripped, "node-r", "Desktop Recover", sessions)
		assertNoAutoResubscribe(t, nTripped, "node-r")
		_ = readUntilType(t, clientWS, protocol.TypeError)
		return nTripped
	}

	// Recovery path 1: Explicit user session.subscribe resets the breaker.
	nodeTripped1 := tripBreaker()
	manualSub, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-r",
		SessionID: "sess-r1",
	})
	writeEnvelope(t, clientWS, manualSub)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeTripped1, protocol.TypeSessionSubscribe)

	// Next replacement reconnect must resume auto-resubscribe.
	advance(2 * time.Second)
	nodeAfterManual := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, nodeAfterManual, "node-r", "Desktop Recover", sessions)
	resubAfterManual := readUntilType(t, nodeAfterManual, protocol.TypeSessionSubscribe)
	if resubAfterManual.Type != protocol.TypeSessionSubscribe {
		t.Fatalf("expected auto-resubscribe after explicit subscribe recovery")
	}
	_ = nodeAfterManual.CloseNow()
	waitForPeerReadClose(t, nodeAfterManual)

	// Recovery path 2: Node stays stably online past recovery window without manual resubscribe.
	advance(10 * time.Minute)
	nodeTripped2 := tripBreaker()
	advance(10 * time.Minute)

	// Send heartbeat to prove stable uptime, then replace node -> auto-resubscribe MUST resume.
	hbEnv, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID: "node-r",
		Status: "online",
	})
	hbEnv.NodeID = "node-r"
	writeEnvelope(t, nodeTripped2, hbEnv)
	_ = readUntilType(t, nodeTripped2, protocol.TypeNodeHeartbeat)

	nodeAfterStable := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, nodeAfterStable, "node-r", "Desktop Recover", sessions)
	resubAfterStable := readUntilType(t, nodeAfterStable, protocol.TypeSessionSubscribe)
	if resubAfterStable.Type != protocol.TypeSessionSubscribe {
		t.Fatalf("expected auto-resubscribe to resume after stable uptime")
	}
}
