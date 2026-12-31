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
			Trigger:   protocol.SubscribeTriggerManual,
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
			Trigger:   protocol.SubscribeTriggerManual,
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

	// Recovery path 1: Explicit manual user session.subscribe resets the breaker.
	nodeTripped1 := tripBreaker()
	manualSub, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-r",
		SessionID: "sess-r1",
		Trigger:   protocol.SubscribeTriggerManual,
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

func TestHubSnapshotWith9MiBHTMLTagsDeliveredIntactWithoutEscapeBloat(t *testing.T) {
	th := newTestHarness(t)

	_, nodeWS := th.pairAndDial("Desktop HTML", auth.RoleDual)
	_, clientWS := th.pairAndDial("Mobile HTML", auth.RoleClient)
	nodeWS.SetReadLimit(hub.DefaultMaxMessageSize)
	clientWS.SetReadLimit(hub.DefaultMaxMessageSize)

	sessions := []protocol.SessionSummary{
		{ID: "sess-html-9m", Title: "HTML 9MiB", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"},
	}
	registerNode(t, nodeWS, "node-html", "Desktop HTML", sessions)

	subEnv, err := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-html",
		SessionID: "sess-html-9m",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(subscribe) error = %v", err)
	}
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	// Build a ~9 MiB snapshot packed with <div> tags. With Go's default
	// json.Marshal HTML escaping, each "<div>" (5 bytes) expands to
	// "\u003cdiv\u003e" (15 bytes), bloating 9 MiB -> ~27 MiB (> 12 MiB cap).
	const htmlUnit = "<div>"
	const targetBytes = 9 << 20
	htmlText := strings.Repeat(htmlUnit, targetBytes/len(htmlUnit))

	snapPayloadMap := map[string]any{
		"header": map[string]any{
			"id":            "sess-html-9m",
			"nodeId":        "node-html",
			"title":         "HTML 9MiB",
			"workspacePath": "/repo",
			"hasWorkspace":  true,
			"agentId":       "agy",
			"pinned":        false,
			"status":        "idle",
			"entryCount":    1,
		},
		"seq":                1,
		"totalEntryCount":    1,
		"hasMoreBefore":      false,
		"nextBeforeCursor":   nil,
		"pendingApprovalIds": []string{},
		"entries": []map[string]any{
			{
				"type":      "assistant_message",
				"id":        "entry-html-1",
				"seq":       0,
				"timestamp": "2026-12-30T00:00:00Z",
				"text":      htmlText,
				"textSlice": map[string]any{
					"offsetBytes": 0,
					"lengthBytes": len(htmlText),
					"totalBytes":  len(htmlText),
					"isComplete":  true,
				},
				"isStreaming": false,
			},
		},
	}
	var payloadBuf bytes.Buffer
	payloadEnc := json.NewEncoder(&payloadBuf)
	payloadEnc.SetEscapeHTML(false)
	if err := payloadEnc.Encode(snapPayloadMap); err != nil {
		t.Fatalf("encode snapshot payload: %v", err)
	}
	rawPayload := json.RawMessage(bytes.TrimSuffix(payloadBuf.Bytes(), []byte("\n")))

	snapEnv := protocol.Envelope{
		Version:   protocol.ProtocolVersion,
		ID:        "snap_html_9m",
		Type:      protocol.TypeSessionSnapshot,
		NodeID:    "node-html",
		Timestamp: time.Now().UTC(),
		Payload:   rawPayload,
	}
	var frameBuf bytes.Buffer
	frameEnc := json.NewEncoder(&frameBuf)
	frameEnc.SetEscapeHTML(false)
	if err := frameEnc.Encode(snapEnv); err != nil {
		t.Fatalf("encode snapshot frame: %v", err)
	}
	frameBytes := bytes.TrimSuffix(frameBuf.Bytes(), []byte("\n"))
	if len(frameBytes) < (8<<20) || len(frameBytes) > (10<<20) {
		t.Fatalf("unexpected test snapshot frame size: %d bytes", len(frameBytes))
	}

	writeCtx, writeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer writeCancel()
	if err := nodeWS.Write(writeCtx, websocket.MessageText, frameBytes); err != nil {
		t.Fatalf("node write 9 MiB HTML snapshot error = %v", err)
	}

	// Subscriber MUST receive the full session.snapshot intact (never dropped as payload_too_large).
	readCtx, readCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer readCancel()
	for {
		var got protocol.Envelope
		if err := wsjson.Read(readCtx, clientWS, &got); err != nil {
			t.Fatalf("subscriber failed to receive 9 MiB HTML snapshot: %v", err)
		}
		if got.Type == protocol.TypeError {
			t.Fatalf("subscriber unexpectedly received error instead of snapshot: %s", string(got.Payload))
		}
		if got.Type != protocol.TypeSessionSnapshot {
			continue
		}
		var parsed struct {
			Entries []struct {
				Text string `json:"text"`
			} `json:"entries"`
		}
		if err := json.Unmarshal(got.Payload, &parsed); err != nil {
			t.Fatalf("unmarshal received snapshot: %v", err)
		}
		if len(parsed.Entries) != 1 || parsed.Entries[0].Text != htmlText {
			gotLen := 0
			if len(parsed.Entries) > 0 {
				gotLen = len(parsed.Entries[0].Text)
			}
			t.Fatalf("received snapshot text mismatch: entries=%d gotLen=%d wantLen=%d", len(parsed.Entries), gotLen, len(htmlText))
		}
		return
	}
}

func TestOversizeCircuitBreakerTriggerSemanticsAutoVsManual(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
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

	codeA, err := th.store.GeneratePairingCode(5*time.Minute, "Desktop Trigger")
	if err != nil {
		t.Fatalf("GeneratePairingCode error = %v", err)
	}
	_, tokenA, err := th.store.RedeemPairingCode(codeA.Code, "Desktop Trigger", auth.RoleDual)
	if err != nil {
		t.Fatalf("RedeemPairingCode error = %v", err)
	}

	sessions := []protocol.SessionSummary{
		{ID: "sess-t1", Title: "Trigger Test", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"},
	}

	_, client1WS := th.pairAndDial("Mobile Primary", auth.RoleClient)
	_, client2WS := th.pairAndDial("Mobile Secondary", auth.RoleClient)

	sendRawSubscribe := func(ws *websocket.Conn, payload map[string]any) protocol.Envelope {
		t.Helper()
		rawPayload, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal subscribe payload: %v", err)
		}
		env := protocol.Envelope{
			Version:   protocol.ProtocolVersion,
			ID:        "sub_" + time.Now().UTC().Format("150405.000000000"),
			Type:      protocol.TypeSessionSubscribe,
			NodeID:    "node-t",
			Timestamp: getNow(),
			Payload:   rawPayload,
		}
		writeEnvelope(t, ws, env)
		return env
	}

	// Register node and subscribe client1 before tripping breaker.
	n1 := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, n1, "node-t", "Desktop Trigger", sessions)
	_ = sendRawSubscribe(client1WS, map[string]any{
		"nodeId":    "node-t",
		"sessionId": "sess-t1",
		"trigger":   "manual",
	})
	_ = readUntilType(t, client1WS, protocol.TypeAck)
	_ = readUntilType(t, n1, protocol.TypeSessionSubscribe)

	// Trip the oversize circuit breaker for node-t.
	writeOversizedFrame(t, n1)
	waitForPeerReadClose(t, n1)
	for i := 0; i < 2; i++ {
		advance(3 * time.Second)
		nx := dialBearerWS(t, th.srv.URL, tokenA)
		registerNode(t, nx, "node-t", "Desktop Trigger", sessions)
		_ = readUntilType(t, nx, protocol.TypeSessionSubscribe)
		writeOversizedFrame(t, nx)
		waitForPeerReadClose(t, nx)
	}

	advance(3 * time.Second)
	nTripped := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, nTripped, "node-t", "Desktop Trigger", sessions)
	assertNoAutoResubscribe(t, nTripped, "node-t")
	_ = readUntilType(t, client1WS, protocol.TypeError)

	// Seed deltaCache (seq=1..2) on the live tripped connection so we can verify
	// cache replay is preserved while auto-resubscribe stays paused.
	for _, seq := range []int64{1, 2} {
		deltaEnv, err := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
			SessionID: "sess-t1",
			Seq:       seq,
			Ops: []protocol.TranscriptDeltaOp{
				{Op: "text_append", EntryID: "e-1", Field: "text", Delta: "x"},
			},
		})
		if err != nil {
			t.Fatalf("NewEnvelope(delta) error = %v", err)
		}
		deltaEnv.NodeID = "node-t"
		writeEnvelope(t, nTripped, deltaEnv)
		_ = readUntilType(t, client1WS, protocol.TypeSessionDelta)
	}

	// 1. Missing and unknown triggers MUST be rejected with invalid_payload (no default),
	//    without clearing the breaker or forwarding to the node.
	for _, tc := range []struct {
		name    string
		payload map[string]any
	}{
		{
			name: "missing_trigger_returns_invalid_payload",
			payload: map[string]any{
				"nodeId":    "node-t",
				"sessionId": "sess-t1",
			},
		},
		{
			name: "unknown_trigger_returns_invalid_payload",
			payload: map[string]any{
				"nodeId":    "node-t",
				"sessionId": "sess-t1",
				"trigger":   "unexpected_value",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := sendRawSubscribe(client2WS, tc.payload)
			errEnv := readUntilType(t, client2WS, protocol.TypeError)
			if errEnv.CorrelationID != req.ID {
				t.Fatalf("error correlationId = %q, want %q", errEnv.CorrelationID, req.ID)
			}
			var ep protocol.ErrorPayload
			if err := json.Unmarshal(errEnv.Payload, &ep); err != nil {
				t.Fatalf("unmarshal error payload: %v", err)
			}
			if ep.Code != "invalid_payload" {
				t.Fatalf("error code = %q, want invalid_payload", ep.Code)
			}
			assertNoAutoResubscribe(t, nTripped, "node-t")
		})
	}

	// 2. Explicit trigger="auto" while tripped MUST NOT clear breaker and MUST NOT forward
	//    to node, while preserving subscription + deltaCache replay and returning auto_resubscribe_paused.
	t.Run("explicit_auto_with_cache_replay", func(t *testing.T) {
		req := sendRawSubscribe(client2WS, map[string]any{
			"nodeId":    "node-t",
			"sessionId": "sess-t1",
			"fromSeq":   1,
			"trigger":   "auto",
		})
		var gotErr bool
		var gotCachedSeq int64
		deadline := time.Now().Add(3 * time.Second)
		for !gotErr || gotCachedSeq != 2 {
			ctx, cancel := context.WithDeadline(context.Background(), deadline)
			var env protocol.Envelope
			err := wsjson.Read(ctx, client2WS, &env)
			cancel()
			if err != nil {
				t.Fatalf("reading auto subscribe response: gotErr=%v gotCachedSeq=%d err=%v", gotErr, gotCachedSeq, err)
			}
			switch env.Type {
			case protocol.TypeError:
				var ep protocol.ErrorPayload
				if err := json.Unmarshal(env.Payload, &ep); err != nil {
					t.Fatalf("unmarshal error payload: %v", err)
				}
				if env.CorrelationID != req.ID {
					t.Fatalf("error correlationId = %q, want %q", env.CorrelationID, req.ID)
				}
				if ep.Code != "auto_resubscribe_paused" {
					t.Fatalf("error code = %q, want auto_resubscribe_paused", ep.Code)
				}
				gotErr = true
			case protocol.TypeSessionDelta:
				var dp protocol.SessionDeltaPayload
				if err := json.Unmarshal(env.Payload, &dp); err == nil && dp.SessionID == "sess-t1" {
					gotCachedSeq = dp.Seq
				}
			case protocol.TypeAck:
				if env.CorrelationID == req.ID {
					t.Fatalf("auto subscribe while tripped must return auto_resubscribe_paused, got ack %s", string(env.Payload))
				}
			}
		}
		assertNoAutoResubscribe(t, nTripped, "node-t")
	})

	// Prove subscription for client2 was retained while paused: live delta seq=3 reaches client2.
	liveDelta, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		SessionID: "sess-t1",
		Seq:       3,
		Ops: []protocol.TranscriptDeltaOp{
			{Op: "text_append", EntryID: "e-1", Field: "text", Delta: "y"},
		},
	})
	liveDelta.NodeID = "node-t"
	writeEnvelope(t, nTripped, liveDelta)
	_ = readUntilType(t, client1WS, protocol.TypeSessionDelta)
	gotLive := readUntilType(t, client2WS, protocol.TypeSessionDelta)
	var livePayload protocol.SessionDeltaPayload
	if err := json.Unmarshal(gotLive.Payload, &livePayload); err != nil || livePayload.Seq != 3 {
		t.Fatalf("expected retained subscription to receive live delta seq=3, got %+v err=%v", livePayload, err)
	}

	// Prove breaker is STILL tripped on node reconnect.
	advance(3 * time.Second)
	nStillTripped := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, nStillTripped, "node-t", "Desktop Trigger", sessions)
	assertNoAutoResubscribe(t, nStillTripped, "node-t")
	_ = readUntilType(t, client1WS, protocol.TypeError)
	_ = readUntilType(t, client2WS, protocol.TypeError)

	// 2. Explicit trigger="manual" clears the breaker and forwards to the node.
	manualReq := sendRawSubscribe(client2WS, map[string]any{
		"nodeId":    "node-t",
		"sessionId": "sess-t1",
		"trigger":   "manual",
	})
	ack := readUntilType(t, client2WS, protocol.TypeAck)
	if ack.CorrelationID != manualReq.ID {
		t.Fatalf("manual subscribe ack correlationId = %q, want %q", ack.CorrelationID, manualReq.ID)
	}
	fwdSub := readUntilType(t, nStillTripped, protocol.TypeSessionSubscribe)
	var fwdMap map[string]any
	if err := json.Unmarshal(fwdSub.Payload, &fwdMap); err != nil {
		t.Fatalf("unmarshal forwarded subscribe: %v", err)
	}
	if fwdMap["trigger"] != "manual" {
		t.Fatalf("forwarded manual subscribe trigger = %v, want manual", fwdMap["trigger"])
	}

	// Next reconnect MUST resume Hub auto-resubscribe with trigger="auto".
	advance(3 * time.Second)
	nRecovered := dialBearerWS(t, th.srv.URL, tokenA)
	registerNode(t, nRecovered, "node-t", "Desktop Trigger", sessions)
	resub := readUntilType(t, nRecovered, protocol.TypeSessionSubscribe)
	var resubMap map[string]any
	if err := json.Unmarshal(resub.Payload, &resubMap); err != nil {
		t.Fatalf("unmarshal auto-resubscribe payload: %v", err)
	}
	if resubMap["trigger"] != "auto" {
		t.Fatalf("Hub auto-resubscribe trigger = %v, want auto", resubMap["trigger"])
	}
}
