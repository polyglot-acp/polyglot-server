package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
	"github.com/polyglot-acp/polyglot-server/server"
)

const gatewayStepTimeout = 5 * time.Second

// GatewayStepKind enumerates the minimal protocol-level operations on the HTTP/WS front door.
type GatewayStepKind string

const (
	StepConnect          GatewayStepKind = "connect"
	StepSend             GatewayStepKind = "send"
	StepSendOversized    GatewayStepKind = "send_oversized"
	StepExpect           GatewayStepKind = "expect"
	StepAssertNoEnvelope GatewayStepKind = "assert_no_envelope"
	StepAdvanceClock     GatewayStepKind = "advance_clock"
)

// GatewayStep is one typed protocol interaction in a GatewayContract.
type GatewayStep struct {
	Kind GatewayStepKind
	Peer string

	// StepConnect: device role ("node" | "client" | "dual").
	Role string

	// StepSend: protocol envelope to write (ID is auto-filled if empty).
	MsgType string
	NodeID  string
	Payload any

	// StepSendOversized: raw WS text frame byte size exceeding Hub read limit.
	SizeBytes int

	// StepExpect / StepAssertNoEnvelope: assertions on received envelopes.
	ExpectType    string
	ExpectNodeID  string
	ExpectCode    string
	ExpectTrigger string
	ExpectDetail  string
	ForbiddenType string

	// StepAdvanceClock: duration to advance FakeClock.
	Advance time.Duration
}

// GatewayContract defines one real-defect contract exercised through the real server HTTP/WS front door.
type GatewayContract struct {
	ID          string
	IncidentRef string
	Invariant   string
	Steps       []GatewayStep
}

type statsSignalObserver struct {
	ch chan struct{}
}

func (o statsSignalObserver) OnStatsChanged(hub.Stats) {
	select {
	case o.ch <- struct{}{}:
	default:
	}
}

func (o statsSignalObserver) StartDispatch(ctx context.Context, _, _, _ string) (context.Context, func(time.Duration)) {
	return ctx, func(time.Duration) {}
}

type gatewayPeer struct {
	role  string
	token string
	ws    *websocket.Conn
}

// RunGateway executes a GatewayContract against a fresh assembled server.Assembly + httptest.Server.
func RunGateway(t *testing.T, c GatewayContract) {
	t.Helper()
	if c.ID == "" || c.IncidentRef == "" || c.Invariant == "" {
		t.Fatalf("contract must declare ID, IncidentRef, and Invariant")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clock := NewFakeClock()
	statsCh := make(chan struct{}, 32)
	asm, err := server.New(ctx, server.Config{
		Version:   "contract-test",
		DataDir:   t.TempDir(),
		LogOutput: io.Discard,
		HubOptions: []hub.Option{
			hub.WithClock(clock.Now),
			hub.WithKeepalive(0, 0),
			hub.WithObserver(statsSignalObserver{ch: statsCh}),
		},
	})
	if err != nil {
		t.Fatalf("[%s] server.New failed: %v", c.ID, err)
	}
	ts := httptest.NewServer(asm.Handler)
	defer func() {
		ts.Close()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = asm.Close(shutCtx)
	}()

	peers := make(map[string]*gatewayPeer)
	var staleConns []*websocket.Conn
	defer func() {
		for _, ws := range staleConns {
			_ = ws.CloseNow()
		}
		for _, p := range peers {
			if p.ws != nil {
				_ = p.ws.CloseNow()
			}
		}
	}()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	for i, step := range c.Steps {
		stepTag := fmt.Sprintf("[%s step %d %s peer=%s]", c.ID, i, step.Kind, step.Peer)
		switch step.Kind {
		case StepConnect:
			p := peers[step.Peer]
			if p == nil {
				token := pairDevice(t, ts.URL, asm, step.Peer, step.Role)
				p = &gatewayPeer{role: step.Role, token: token}
				peers[step.Peer] = p
			} else if p.ws != nil {
				// Keep the previous socket open until the server replaces it on node.register.
				staleConns = append(staleConns, p.ws)
				p.ws = nil
			}
			dialCtx, dialCancel := context.WithTimeout(ctx, gatewayStepTimeout)
			ws, _, dialErr := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
				HTTPHeader: http.Header{"Authorization": []string{"Bearer " + p.token}},
			})
			dialCancel()
			if dialErr != nil {
				t.Fatalf("%s dial /v1/ws: %v", stepTag, dialErr)
			}
			ws.SetReadLimit(hub.DefaultMaxMessageSize)
			p.ws = ws

		case StepSend:
			p := mustGatewayPeer(t, stepTag, peers, step.Peer)
			env, envErr := protocol.NewEnvelope(step.MsgType, step.Payload)
			if envErr != nil {
				t.Fatalf("%s build envelope %q: %v", stepTag, step.MsgType, envErr)
			}
			env.NodeID = step.NodeID
			wCtx, wCancel := context.WithTimeout(ctx, gatewayStepTimeout)
			err := wsjson.Write(wCtx, p.ws, env)
			wCancel()
			if err != nil {
				t.Fatalf("%s write %q: %v", stepTag, step.MsgType, err)
			}

		case StepSendOversized:
			p := mustGatewayPeer(t, stepTag, peers, step.Peer)
			frame := buildOversizedFrame(step.SizeBytes)
			wCtx, wCancel := context.WithTimeout(ctx, gatewayStepTimeout)
			_ = p.ws.Write(wCtx, websocket.MessageText, frame)
			wCancel()
			// Wait for the server to close the WS peer and unregister the node.
			rCtx, rCancel := context.WithTimeout(ctx, gatewayStepTimeout)
			for {
				var sink protocol.Envelope
				if err := wsjson.Read(rCtx, p.ws, &sink); err != nil {
					break
				}
			}
			rCancel()
			_ = p.ws.CloseNow()
			p.ws = nil
			if step.NodeID != "" {
				waitNodeOffline(t, stepTag, asm.Hub, step.NodeID, statsCh)
			}

		case StepExpect:
			p := mustGatewayPeer(t, stepTag, peers, step.Peer)
			env := readNextMatching(t, stepTag, ctx, p.ws, step.ExpectType)
			if step.ExpectNodeID != "" && env.NodeID != step.ExpectNodeID {
				t.Fatalf("%s expected nodeId=%q, got %q (env=%+v)", stepTag, step.ExpectNodeID, env.NodeID, env)
			}
			if step.ExpectCode != "" {
				ep, err := protocol.DecodePayload[protocol.ErrorPayload](env)
				if err != nil {
					t.Fatalf("%s decode error payload: %v", stepTag, err)
				}
				if ep.Code != step.ExpectCode {
					t.Fatalf("%s expected error code=%q, got %q (msg=%q)", stepTag, step.ExpectCode, ep.Code, ep.Message)
				}
			}
			if step.ExpectDetail != "" {
				ack, err := protocol.DecodePayload[protocol.AckPayload](env)
				if err != nil {
					t.Fatalf("%s decode ack payload: %v", stepTag, err)
				}
				if ack.Detail != step.ExpectDetail {
					t.Fatalf("%s expected ack detail=%q, got %q", stepTag, step.ExpectDetail, ack.Detail)
				}
			}
			if step.ExpectTrigger != "" {
				sub, err := protocol.DecodePayload[protocol.SessionSubscribePayload](env)
				if err != nil {
					t.Fatalf("%s decode session.subscribe payload: %v", stepTag, err)
				}
				if sub.Trigger != step.ExpectTrigger {
					t.Fatalf("%s expected trigger=%q, got %q", stepTag, step.ExpectTrigger, sub.Trigger)
				}
			}

		case StepAssertNoEnvelope:
			p := mustGatewayPeer(t, stepTag, peers, step.Peer)
			// Priority frames are FIFO-ordered: a node.heartbeat round-trip fences all earlier dispatches.
			hb, err := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
				NodeID: step.NodeID,
				Status: "online",
			})
			if err != nil {
				t.Fatalf("%s build fence heartbeat: %v", stepTag, err)
			}
			hb.NodeID = step.NodeID
			wCtx, wCancel := context.WithTimeout(ctx, gatewayStepTimeout)
			if err := wsjson.Write(wCtx, p.ws, hb); err != nil {
				wCancel()
				t.Fatalf("%s write fence heartbeat: %v", stepTag, err)
			}
			wCancel()
			rCtx, rCancel := context.WithTimeout(ctx, gatewayStepTimeout)
			for {
				var env protocol.Envelope
				if err := wsjson.Read(rCtx, p.ws, &env); err != nil {
					rCancel()
					t.Fatalf("%s read until fence heartbeat: %v", stepTag, err)
				}
				if env.Type == step.ForbiddenType {
					rCancel()
					t.Fatalf("%s received forbidden envelope type %q before heartbeat fence (env=%+v)", stepTag, step.ForbiddenType, env)
				}
				if env.Type == protocol.TypeNodeHeartbeat && env.CorrelationID == hb.ID {
					break
				}
			}
			rCancel()

		case StepAdvanceClock:
			clock.Advance(step.Advance)

		default:
			t.Fatalf("%s unknown gateway step kind %q", stepTag, step.Kind)
		}
	}
}

func mustGatewayPeer(t *testing.T, tag string, peers map[string]*gatewayPeer, name string) *gatewayPeer {
	t.Helper()
	p := peers[name]
	if p == nil || p.ws == nil {
		t.Fatalf("%s peer %q is not connected", tag, name)
	}
	return p
}

func pairDevice(t *testing.T, baseURL string, asm *server.Assembly, name, role string) string {
	t.Helper()
	code, err := asm.AuthStore.GeneratePairingCode(time.Minute, "contract-"+name)
	if err != nil {
		t.Fatalf("GeneratePairingCode(%s): %v", name, err)
	}
	body, _ := json.Marshal(map[string]string{
		"pairingCode": code.Code,
		"deviceName":  name,
		"role":        role,
	})
	resp, err := http.Post(baseURL+"/v1/pair", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /v1/pair (%s): %v", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST /v1/pair (%s) status=%d body=%s", name, resp.StatusCode, string(raw))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Token == "" {
		t.Fatalf("decode /v1/pair token (%s): err=%v", name, err)
	}
	return out.Token
}

func readNextMatching(t *testing.T, tag string, ctx context.Context, ws *websocket.Conn, wantType string) protocol.Envelope {
	t.Helper()
	rCtx, cancel := context.WithTimeout(ctx, gatewayStepTimeout)
	defer cancel()
	for {
		var env protocol.Envelope
		if err := wsjson.Read(rCtx, ws, &env); err != nil {
			t.Fatalf("%s timed out/errored waiting for %q: %v", tag, wantType, err)
		}
		if env.Type == wantType {
			return env
		}
		if env.Type == protocol.TypeNodePresence || env.Type == protocol.TypeNodeInventory {
			continue
		}
		t.Fatalf("%s expected %q, got %q (payload=%s)", tag, wantType, env.Type, string(env.Payload))
	}
}

func waitNodeOffline(t *testing.T, tag string, h *hub.Hub, nodeID string, statsCh <-chan struct{}) {
	t.Helper()
	deadline := time.NewTimer(gatewayStepTimeout)
	defer deadline.Stop()
	for {
		if _, online := h.FindNode(nodeID); !online {
			return
		}
		select {
		case <-statsCh:
		case <-deadline.C:
			t.Fatalf("%s timed out waiting for node %q to unregister", tag, nodeID)
		}
	}
}

func buildOversizedFrame(sizeBytes int) []byte {
	const prefix = `{"v":1,"type":"session.snapshot","payload":{"pad":"`
	const suffix = `"}}`
	padLen := sizeBytes - len(prefix) - len(suffix)
	if padLen < 1 {
		padLen = 1
	}
	buf := make([]byte, 0, len(prefix)+padLen+len(suffix))
	buf = append(buf, prefix...)
	buf = append(buf, bytes.Repeat([]byte("a"), padLen)...)
	buf = append(buf, suffix...)
	return buf
}
