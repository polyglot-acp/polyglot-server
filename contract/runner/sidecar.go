package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/ext/acpdsidecar"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const sidecarStepTimeout = 5 * time.Second

// SidecarTransport selects the real local transport spoken between acpdsidecar.Bridge and the fake daemon.
type SidecarTransport string

const (
	SidecarTransportWS  SidecarTransport = "ws"
	SidecarTransportUDS SidecarTransport = "uds"
)

// SidecarStepKind enumerates minimal sidecar-boundary actions inside a single accepted connection.
type SidecarStepKind string

const (
	SidecarRegister      SidecarStepKind = "register"
	SidecarHeartbeat     SidecarStepKind = "heartbeat"
	SidecarDelta         SidecarStepKind = "delta"
	SidecarAdvanceClock  SidecarStepKind = "advance_clock"
	SidecarSendOversized SidecarStepKind = "send_oversized"
	SidecarClientPrompt  SidecarStepKind = "client_prompt"
	SidecarClose         SidecarStepKind = "close"
)

// SidecarStep is one typed action executed by the scripted local daemon peer during a bridge connection.
type SidecarStep struct {
	Kind SidecarStepKind

	// SidecarDelta: sessionId and sequence number for a schema-valid business delta.
	SessionID string
	Seq       int64

	// SidecarAdvanceClock: synthetic clock advance.
	Advance time.Duration

	// SidecarSendOversized: raw inbound frame size exceeding MaxFrameBytes.
	SizeBytes int

	// SidecarClientPrompt: Hub client sends prompt.send of PromptBytes length to the sidecar node.
	PromptBytes     int
	ExpectErrorCode string
}

// SidecarSession scripts one accepted bridge connection in order.
type SidecarSession struct {
	Steps []SidecarStep
}

// SidecarContract defines one real-defect contract for ext/acpdsidecar.Bridge.
type SidecarContract struct {
	ID                    string
	IncidentRef           string
	Invariant             string
	Transport             SidecarTransport
	NodeID                string
	MaxFrameBytes         int64
	BackoffResetDelay     time.Duration
	Sessions              []SidecarSession
	ExpectedBackoffs      []time.Duration
	ExpectedLastErrorPart string
}

type sidecarConn interface {
	readEnv(ctx context.Context) (protocol.Envelope, error)
	writeEnv(ctx context.Context, env protocol.Envelope) error
	writeRaw(ctx context.Context, raw []byte) error
	close()
}

type wsSidecarConn struct{ ws *websocket.Conn }

func (c wsSidecarConn) readEnv(ctx context.Context) (protocol.Envelope, error) {
	var env protocol.Envelope
	return env, wsjson.Read(ctx, c.ws, &env)
}
func (c wsSidecarConn) writeEnv(ctx context.Context, env protocol.Envelope) error {
	return wsjson.Write(ctx, c.ws, env)
}
func (c wsSidecarConn) writeRaw(ctx context.Context, raw []byte) error {
	return c.ws.Write(ctx, websocket.MessageText, raw)
}
func (c wsSidecarConn) close() { _ = c.ws.CloseNow() }

type udsSidecarConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func (c udsSidecarConn) readEnv(ctx context.Context) (protocol.Envelope, error) {
	if d, ok := ctx.Deadline(); ok {
		_ = c.conn.SetReadDeadline(d)
		defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	}
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		return protocol.Envelope{}, err
	}
	var env protocol.Envelope
	return env, json.Unmarshal(bytes.TrimSpace(line), &env)
}
func (c udsSidecarConn) writeEnv(ctx context.Context, env protocol.Envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	return c.writeRaw(ctx, raw)
}
func (c udsSidecarConn) writeRaw(ctx context.Context, raw []byte) error {
	if d, ok := ctx.Deadline(); ok {
		_ = c.conn.SetWriteDeadline(d)
		defer func() { _ = c.conn.SetWriteDeadline(time.Time{}) }()
	}
	_, err := c.conn.Write(append(append([]byte(nil), raw...), '\n'))
	return err
}
func (c udsSidecarConn) close() { _ = c.conn.Close() }

// RunSidecar executes a SidecarContract against a real Hub and real acpdsidecar.Bridge.
func RunSidecar(t *testing.T, c SidecarContract) {
	t.Helper()
	if c.ID == "" || c.IncidentRef == "" || c.Invariant == "" {
		t.Fatalf("contract must declare ID, IncidentRef, and Invariant")
	}
	nodeID := c.NodeID
	if nodeID == "" {
		nodeID = "acpd-contract"
	}

	clock := NewFakeClock()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(hub.WithClock(clock.Now), hub.WithKeepalive(0, 0), hub.WithLogger(logger))
	defer h.Close()

	// Optional real WS client endpoint attached to the same Hub for client_prompt steps.
	clientSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		h.ServeConn(r.Context(), ws, auth.DeviceRecord{ID: "dev_client", Name: "Contract Client", Role: auth.RoleClient})
	}))
	defer clientSrv.Close()

	connCh := make(chan sidecarConn, len(c.Sessions)+2)
	cfg := acpdsidecar.Config{
		NodeID:            nodeID,
		NodeName:          "Contract ACPD",
		Logger:            logger,
		MaxFrameBytes:     c.MaxFrameBytes,
		BackoffResetDelay: c.BackoffResetDelay,
		NowFunc:           clock.Now,
	}

	switch c.Transport {
	case SidecarTransportWS:
		wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			connCh <- wsSidecarConn{ws: ws}
		}))
		defer wsSrv.Close()
		cfg.WSURL = "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	case SidecarTransportUDS:
		// Keep AF_UNIX sun_path well under the 108-byte OS limit (t.TempDir embeds the full test name).
		sockDir, err := os.MkdirTemp("", "pg-")
		if err != nil {
			t.Fatalf("[%s] create unix socket dir: %v", c.ID, err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath := filepath.Join(sockDir, "a.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("[%s] listen unix %q: %v", c.ID, sockPath, err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				connCh <- udsSidecarConn{conn: c, r: bufio.NewReaderSize(c, 64*1024)}
			}
		}()
		cfg.UDSPath = sockPath
	default:
		t.Fatalf("[%s] unknown transport %q", c.ID, c.Transport)
	}

	var (
		mu             sync.Mutex
		observed       []time.Duration
		lastErrAtSleep string
		bridge         *acpdsidecar.Bridge
	)
	sleepDone := make(chan struct{})
	var closeSleepDone sync.Once
	cfg.SleepFunc = func(_ context.Context, d time.Duration) bool {
		mu.Lock()
		observed = append(observed, d)
		if bridge != nil {
			lastErrAtSleep = bridge.Status().LastError
		}
		done := len(observed) >= len(c.ExpectedBackoffs)
		mu.Unlock()
		if done {
			closeSleepDone.Do(func() { close(sleepDone) })
			return false
		}
		return true
	}

	bridge = acpdsidecar.NewBridge(cfg, h)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		bridge.Close()
	}()
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("[%s] bridge.Start: %v", c.ID, err)
	}

	var clientWS *websocket.Conn
	defer func() {
		if clientWS != nil {
			_ = clientWS.CloseNow()
		}
	}()
	ensureClient := func() *websocket.Conn {
		if clientWS != nil {
			return clientWS
		}
		dCtx, dCancel := context.WithTimeout(ctx, sidecarStepTimeout)
		defer dCancel()
		ws, _, err := websocket.Dial(dCtx, "ws"+strings.TrimPrefix(clientSrv.URL, "http"), nil)
		if err != nil {
			t.Fatalf("[%s] dial hub client: %v", c.ID, err)
		}
		ws.SetReadLimit(hub.DefaultMaxMessageSize)
		clientWS = ws
		return clientWS
	}

	for sIdx, sess := range c.Sessions {
		var conn sidecarConn
		select {
		case conn = <-connCh:
		case <-time.After(sidecarStepTimeout):
			t.Fatalf("[%s session %d] timed out waiting for bridge connection", c.ID, sIdx)
		}

		for stIdx, step := range sess.Steps {
			tag := fmt.Sprintf("[%s session %d step %d %s]", c.ID, sIdx, stIdx, step.Kind)
			switch step.Kind {
			case SidecarRegister:
				reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
					NodeID: nodeID,
					Name:   "Contract ACPD",
					Kind:   "acpd_daemon",
				})
				reg.NodeID = nodeID
				mustSidecarWrite(t, tag, ctx, conn, reg)
				env := mustSidecarRead(t, tag, ctx, conn)
				if env.Type != protocol.TypeAck {
					t.Fatalf("%s expected registration ack, got %q", tag, env.Type)
				}

			case SidecarHeartbeat:
				sendSidecarHeartbeatFence(t, tag, ctx, conn, nodeID, "")

			case SidecarDelta:
				delta, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
					SessionID: step.SessionID,
					Seq:       step.Seq,
					Ops:       []protocol.TranscriptDeltaOp{{Op: "status_update", Status: "running"}},
				})
				delta.NodeID = nodeID
				mustSidecarWrite(t, tag, ctx, conn, delta)
				// Barrier: wait for heartbeat reply so Hub finishes setting hadBusinessProgress before next step.
				sendSidecarHeartbeatFence(t, tag, ctx, conn, nodeID, "")

			case SidecarAdvanceClock:
				clock.Advance(step.Advance)

			case SidecarSendOversized:
				wCtx, wCancel := context.WithTimeout(ctx, sidecarStepTimeout)
				_ = conn.writeRaw(wCtx, buildOversizedFrame(step.SizeBytes))
				wCancel()

			case SidecarClientPrompt:
				cli := ensureClient()
				req, _ := protocol.NewEnvelope(protocol.TypePromptSend, protocol.SessionPromptPayload{
					NodeID:    nodeID,
					SessionID: "sess-prompt",
					Prompt:    strings.Repeat("x", step.PromptBytes),
				})
				req.NodeID = nodeID
				wCtx, wCancel := context.WithTimeout(ctx, sidecarStepTimeout)
				if err := wsjson.Write(wCtx, cli, req); err != nil {
					wCancel()
					t.Fatalf("%s client write prompt.send: %v", tag, err)
				}
				wCancel()

				if step.ExpectErrorCode != "" {
					reply := readNextMatching(t, tag, ctx, cli, protocol.TypeError)
					if reply.CorrelationID != req.ID {
						t.Fatalf("%s expected correlationId=%q, got %q", tag, req.ID, reply.CorrelationID)
					}
					ep, err := protocol.DecodePayload[protocol.ErrorPayload](reply)
					if err != nil || ep.Code != step.ExpectErrorCode {
						t.Fatalf("%s expected error code=%q, got %q (err=%v)", tag, step.ExpectErrorCode, ep.Code, err)
					}
					// Connection must remain alive and never receive the dropped oversized prompt.
					if !bridge.Status().Connected {
						t.Fatalf("%s bridge disconnected after dropping oversized outbound frame", tag)
					}
					sendSidecarHeartbeatFence(t, tag, ctx, conn, nodeID, protocol.TypePromptSend)
				} else {
					fwd := mustSidecarRead(t, tag, ctx, conn)
					if fwd.Type != protocol.TypePromptSend {
						t.Fatalf("%s expected forwarded prompt.send, got %q", tag, fwd.Type)
					}
					ack := protocol.NewAckEnvelope(fwd.CorrelationID, nodeID, "accepted")
					mustSidecarWrite(t, tag, ctx, conn, ack)
					reply := readNextMatching(t, tag, ctx, cli, protocol.TypeAck)
					if reply.CorrelationID != req.ID {
						t.Fatalf("%s expected ack correlationId=%q, got %q", tag, req.ID, reply.CorrelationID)
					}
				}

			case SidecarClose:
				conn.close()

			default:
				t.Fatalf("%s unknown sidecar step kind %q", tag, step.Kind)
			}
		}
		conn.close()
	}

	if len(c.ExpectedBackoffs) > 0 {
		select {
		case <-sleepDone:
		case <-time.After(sidecarStepTimeout):
			mu.Lock()
			got := append([]time.Duration(nil), observed...)
			mu.Unlock()
			t.Fatalf("[%s] timed out waiting for %d backoffs, observed %v", c.ID, len(c.ExpectedBackoffs), got)
		}
	}

	mu.Lock()
	gotBackoffs := append([]time.Duration(nil), observed...)
	gotLastErr := lastErrAtSleep
	mu.Unlock()

	if len(gotBackoffs) != len(c.ExpectedBackoffs) {
		t.Fatalf("[%s] expected backoffs %v, got %v", c.ID, c.ExpectedBackoffs, gotBackoffs)
	}
	for i := range c.ExpectedBackoffs {
		if gotBackoffs[i] != c.ExpectedBackoffs[i] {
			t.Fatalf("[%s] backoff[%d]: expected %v, got %v (all=%v)", c.ID, i, c.ExpectedBackoffs[i], gotBackoffs[i], gotBackoffs)
		}
	}
	if c.ExpectedLastErrorPart != "" && !strings.Contains(strings.ToLower(gotLastErr), strings.ToLower(c.ExpectedLastErrorPart)) {
		t.Fatalf("[%s] expected bridge Status().LastError to contain %q, got %q", c.ID, c.ExpectedLastErrorPart, gotLastErr)
	}
}

func mustSidecarWrite(t *testing.T, tag string, ctx context.Context, conn sidecarConn, env protocol.Envelope) {
	t.Helper()
	wCtx, cancel := context.WithTimeout(ctx, sidecarStepTimeout)
	defer cancel()
	if err := conn.writeEnv(wCtx, env); err != nil {
		t.Fatalf("%s write %q: %v", tag, env.Type, err)
	}
}

func mustSidecarRead(t *testing.T, tag string, ctx context.Context, conn sidecarConn) protocol.Envelope {
	t.Helper()
	rCtx, cancel := context.WithTimeout(ctx, sidecarStepTimeout)
	defer cancel()
	env, err := conn.readEnv(rCtx)
	if err != nil {
		t.Fatalf("%s read envelope: %v", tag, err)
	}
	return env
}

func sendSidecarHeartbeatFence(t *testing.T, tag string, ctx context.Context, conn sidecarConn, nodeID, forbiddenType string) {
	t.Helper()
	hb, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID: nodeID,
		Status: "online",
	})
	hb.NodeID = nodeID
	mustSidecarWrite(t, tag, ctx, conn, hb)
	for {
		env := mustSidecarRead(t, tag, ctx, conn)
		if forbiddenType != "" && env.Type == forbiddenType {
			t.Fatalf("%s received forbidden envelope %q before heartbeat fence", tag, forbiddenType)
		}
		if env.Type == protocol.TypeNodeHeartbeat && env.CorrelationID == hb.ID {
			return
		}
	}
}
