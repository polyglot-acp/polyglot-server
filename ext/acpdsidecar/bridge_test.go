package acpdsidecar_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/ext/acpdsidecar"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func shortSockPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pguds-*")
	if err != nil {
		t.Fatalf("os.MkdirTemp() error = %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func TestBridgeExternalUDSRegistersNodeAndRoutesSessionCreate(t *testing.T) {
	t.Parallel()

	sockPath := shortSockPath(t, "mock.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(unix, %q) error = %v", sockPath, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	// Mock acpd UDS daemon responding to session.create with correlated ack.
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		writeLine := func(env protocol.Envelope) {
			b, _ := json.Marshal(env)
			b = append(b, '\n')
			_, _ = conn.Write(b)
		}

		reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID:          "acpd-mock-uds",
			Name:            "Mock UDS Daemon",
			Kind:            "acpd_daemon",
			Platform:        runtime.GOOS,
			AppVersion:      "0.1.0",
			ProtocolVersion: protocol.ProtocolVersion,
		})
		reg.NodeID = "acpd-mock-uds"
		writeLine(reg)

		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
		for scanner.Scan() {
			var env protocol.Envelope
			if err := json.Unmarshal(scanner.Bytes(), &env); err != nil {
				continue
			}
			if env.Type == protocol.TypeSessionCreate {
				ack, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{
					OK:     true,
					Detail: "session_created",
					Session: &protocol.SessionSummary{
						ID:            "sess-uds-99",
						NodeID:        "acpd-mock-uds",
						Title:         "From UDS",
						WorkspacePath: "/repo",
						AgentID:       "agy",
						Status:        "idle",
					},
				})
				ack.NodeID = "acpd-mock-uds"
				ack.CorrelationID = env.CorrelationID
				writeLine(ack)
			}
		}
	}()

	h := hub.New()
	t.Cleanup(h.Close)

	bridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		UDSPath:  sockPath,
		NodeID:   "acpd-mock-uds",
		NodeName: "Mock UDS Daemon",
	}, h)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		bridge.Close()
	})
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("bridge.Start() error = %v", err)
	}

	// Wait for node registration in Hub.
	waitForNode(t, h, "acpd-mock-uds", 5*time.Second)

	// Connect an authenticated WebSocket client to Hub and issue session.create to the UDS node!
	store, err := auth.Open("")
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/ws", auth.RequireBearer(store)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ws := dialAuthenticatedClient(t, store, srv.URL)
	createEnv, _ := protocol.NewEnvelope(protocol.TypeSessionCreate, protocol.SessionCreatePayload{
		NodeID: "acpd-mock-uds",
	})
	createEnv.NodeID = "acpd-mock-uds"
	writeWS(t, ws, createEnv)

	ack := readWSUntil(t, ws, protocol.TypeAck)
	if ack.CorrelationID != createEnv.ID {
		t.Fatalf("ack correlationId = %q, want %q", ack.CorrelationID, createEnv.ID)
	}
	payload, err := protocol.DecodePayload[protocol.AckPayload](ack)
	if err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	if payload.Session == nil || payload.Session.ID != "sess-uds-99" {
		t.Fatalf("unexpected session in ack: %+v", payload.Session)
	}
}

func TestBridgeManagedRealRustAcpdOverUDS(t *testing.T) {
	acpdBin := findCompiledAcpdBinary()
	if acpdBin == "" {
		t.Skip("compiled polyglot-acpd binary not found; set POLYGLOT_ACPD_BIN to enable cross-language test")
	}
	providersDir := findProvidersDir(acpdBin)

	h := hub.New()
	t.Cleanup(h.Close)

	dataDir := t.TempDir()
	sockPath := shortSockPath(t, "real.sock")
	bridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		BinaryPath:   acpdBin,
		UDSPath:      sockPath,
		ProvidersDir: providersDir,
		DataDir:      dataDir,
		NodeID:       "rust-acpd-e2e",
		NodeName:     "Rust ACPd E2E",
	}, h)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		bridge.Close()
	})
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("bridge.Start() error = %v", err)
	}

	node := waitForNode(t, h, "rust-acpd-e2e", 10*time.Second)
	if node.Kind != "acpd_daemon" {
		t.Fatalf("node.Kind = %q, want acpd_daemon", node.Kind)
	}
	if providersDir != "" && len(node.Agents) != 3 {
		t.Fatalf("len(node.Agents) = %d, want 3 built-in providers", len(node.Agents))
	}

	// Connect a WebSocket client to the Go Hub and create + subscribe to a session on the real Rust acpd!
	store, err := auth.Open("")
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/ws", auth.RequireBearer(store)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ws := dialAuthenticatedClient(t, store, srv.URL)
	title := "Cross-Language Go↔Rust UDS Session"
	workspace := dataDir
	agentID := "agy"
	createEnv, _ := protocol.NewEnvelope(protocol.TypeSessionCreate, protocol.SessionCreatePayload{
		NodeID:        "rust-acpd-e2e",
		WorkspacePath: &workspace,
		AgentID:       &agentID,
		Title:         &title,
	})
	createEnv.NodeID = "rust-acpd-e2e"
	writeWS(t, ws, createEnv)

	ack := readWSUntil(t, ws, protocol.TypeAck)
	if ack.CorrelationID != createEnv.ID {
		t.Fatalf("ack correlationId = %q, want %q", ack.CorrelationID, createEnv.ID)
	}
	ackPayload, err := protocol.DecodePayload[protocol.AckPayload](ack)
	if err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	if ackPayload.Session == nil || ackPayload.Session.ID == "" {
		t.Fatalf("expected created session in ack, got %+v", ackPayload)
	}
	if ackPayload.Session.Title != title {
		t.Fatalf("session title = %q, want %q", ackPayload.Session.Title, title)
	}

	// Subscribe to the created session and verify Rust acpd emits session.snapshot over UDS -> Go Hub -> WS client!
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "rust-acpd-e2e",
		SessionID: ackPayload.Session.ID,
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = "rust-acpd-e2e"
	writeWS(t, ws, subEnv)

	subAck := readWSUntil(t, ws, protocol.TypeAck)
	if subAck.CorrelationID != subEnv.ID {
		t.Fatalf("sub ack correlationId = %q, want %q", subAck.CorrelationID, subEnv.ID)
	}
	snap := readWSUntil(t, ws, protocol.TypeSessionSnapshot)
	if snap.NodeID != "rust-acpd-e2e" {
		t.Fatalf("snapshot nodeId = %q, want rust-acpd-e2e", snap.NodeID)
	}
}

func TestBridgeExternalWSFallbackRegistersNode(t *testing.T) {
	t.Parallel()

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID:          "acpd-mock-ws",
			Name:            "Mock WS Daemon",
			Kind:            "acpd_daemon",
			Platform:        runtime.GOOS,
			AppVersion:      "0.1.0",
			ProtocolVersion: protocol.ProtocolVersion,
		})
		reg.NodeID = "acpd-mock-ws"
		_ = wsjson.Write(r.Context(), ws, reg)
		for {
			var env protocol.Envelope
			if err := wsjson.Read(r.Context(), ws, &env); err != nil {
				return
			}
		}
	}))
	t.Cleanup(wsSrv.Close)

	h := hub.New()
	t.Cleanup(h.Close)

	bridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		WSURL:    "ws" + strings.TrimPrefix(wsSrv.URL, "http"),
		NodeID:   "acpd-mock-ws",
		NodeName: "Mock WS Daemon",
	}, h)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		bridge.Close()
	})
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("bridge.Start() error = %v", err)
	}

	node := waitForNode(t, h, "acpd-mock-ws", 5*time.Second)
	if node.Kind != "acpd_daemon" {
		t.Fatalf("node.Kind = %q, want acpd_daemon", node.Kind)
	}
}

func waitForNode(t *testing.T, h *hub.Hub, nodeID string, timeout time.Duration) protocol.NodeInfo {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, n := range h.ListNodes() {
			if n.NodeID == nodeID && n.Online {
				return n
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for node %q to register (online=%+v)", nodeID, h.ListNodes())
	return protocol.NodeInfo{}
}

func dialAuthenticatedClient(t *testing.T, store *auth.Store, httpURL string) *websocket.Conn {
	t.Helper()
	code, err := store.GeneratePairingCode(5*time.Minute, "test-client")
	if err != nil {
		t.Fatalf("GeneratePairingCode error = %v", err)
	}
	_, token, err := store.RedeemPairingCode(code.Code, "Test Client", auth.RoleClient)
	if err != nil {
		t.Fatalf("RedeemPairingCode error = %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(httpURL, "http") + "/v1/ws"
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

func writeWS(t *testing.T, ws *websocket.Conn, env protocol.Envelope) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, ws, env); err != nil {
		t.Fatalf("wsjson.Write(%s) error = %v", env.Type, err)
	}
}

func readWSUntil(t *testing.T, ws *websocket.Conn, wantType string) protocol.Envelope {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		var env protocol.Envelope
		if err := wsjson.Read(ctx, ws, &env); err != nil {
			t.Fatalf("wsjson.Read(want=%s) error = %v", wantType, err)
		}
		if env.Type == wantType {
			return env
		}
		if env.Type == protocol.TypeNodePresence || env.Type == protocol.TypeNodeInventory {
			continue
		}
		t.Fatalf("unexpected envelope %q while waiting for %q (payload=%s)", env.Type, wantType, string(env.Payload))
	}
}

func findCompiledAcpdBinary() string {
	if envBin := strings.TrimSpace(os.Getenv("POLYGLOT_ACPD_BIN")); envBin != "" {
		if _, err := os.Stat(envBin); err == nil {
			return envBin
		}
	}
	binName := "polyglot-acpd"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	candidates := []string{
		filepath.Join("..", "..", "..", "polyglot-acpd-impl", "target", "release", binName),
		filepath.Join("..", "..", "..", "polyglot-acpd-impl", "target", "debug", binName),
		filepath.Join("..", "..", "..", "polyglot-acpd", "target", "release", binName),
		filepath.Join("..", "..", "..", "polyglot-acpd", "target", "debug", binName),
	}
	for _, cand := range candidates {
		if abs, err := filepath.Abs(cand); err == nil {
			if _, err := os.Stat(abs); err == nil {
				return abs
			}
		}
	}
	return ""
}

func findProvidersDir(acpdBin string) string {
	// Walk upward from target/{debug,release}/polyglot-acpd to find spec/providers.
	dir := filepath.Dir(acpdBin)
	for i := 0; i < 4; i++ {
		cand := filepath.Join(dir, "spec", "providers")
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return cand
		}
		dir = filepath.Dir(dir)
	}
	return ""
}
