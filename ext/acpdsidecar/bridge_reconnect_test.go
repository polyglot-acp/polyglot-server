package acpdsidecar_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/ext/acpdsidecar"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestTransportOutboundFrameLimitRejectsOversizedFrames(t *testing.T) {
	t.Parallel()

	const limit = 512
	bigPayload := protocol.AckPayload{
		OK:     true,
		Detail: strings.Repeat("测", 300), // 900 UTF-8 bytes > 512
	}
	bigEnv, err := protocol.NewEnvelope(protocol.TypeAck, bigPayload)
	if err != nil {
		t.Fatalf("NewEnvelope error = %v", err)
	}

	t.Run("UDS", func(t *testing.T) {
		sockPath := shortSockPath(t, "outbound-limit.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("net.Listen error = %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		var receivedBytes atomic.Int64
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 4096)
			for {
				n, rerr := conn.Read(buf)
				if n > 0 {
					receivedBytes.Add(int64(n))
				}
				if rerr != nil {
					return
				}
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tr, err := acpdsidecar.DialUDS(ctx, sockPath, limit)
		if err != nil {
			t.Fatalf("DialUDS error = %v", err)
		}

		if err := tr.WriteEnvelope(ctx, bigEnv); err == nil {
			t.Fatalf("UDS WriteEnvelope accepted oversized frame (> %d bytes); want error", limit)
		}
		_ = tr.Close("done")
		<-done
		if got := receivedBytes.Load(); got != 0 {
			t.Fatalf("peer received %d bytes for blocked oversized UDS frame, want 0", got)
		}
	})

	t.Run("WS", func(t *testing.T) {
		var receivedFrames atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer ws.CloseNow()
			for {
				if _, _, err := ws.Read(r.Context()); err != nil {
					return
				}
				receivedFrames.Add(1)
			}
		}))
		t.Cleanup(srv.Close)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tr, err := acpdsidecar.DialWS(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), limit)
		if err != nil {
			t.Fatalf("DialWS error = %v", err)
		}
		defer tr.Close("done")

		if err := tr.WriteEnvelope(ctx, bigEnv); err == nil {
			t.Fatalf("WS WriteEnvelope accepted oversized frame (> %d bytes); want error", limit)
		}
		if got := receivedFrames.Load(); got != 0 {
			t.Fatalf("peer received %d WS frames for blocked oversized payload, want 0", got)
		}
	})
}

func TestBridgeConnectLoopBacksOffOnRepeatedRegisterAndDropWithoutProgress(t *testing.T) {
	t.Parallel()

	// Mock WS daemon that accepts every connection, sends node.register + node.inventory
	// (control-plane only, zero business progress), and immediately closes.
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer ws.CloseNow()

		reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID:          "acpd-flapping",
			Name:            "Flapping Sidecar",
			Kind:            "acpd_daemon",
			Platform:        runtime.GOOS,
			AppVersion:      "0.1.0",
			ProtocolVersion: protocol.ProtocolVersion,
		})
		reg.NodeID = "acpd-flapping"
		_ = wsjson.Write(r.Context(), ws, reg)
		_ = ws.Close(websocket.StatusGoingAway, "no progress drop")
	}))
	t.Cleanup(wsSrv.Close)

	h := hub.New()
	t.Cleanup(h.Close)

	var mu sync.Mutex
	var sleeps []time.Duration
	done := make(chan struct{})
	var closeOnce sync.Once

	bridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		WSURL:    "ws" + strings.TrimPrefix(wsSrv.URL, "http"),
		NodeID:   "acpd-flapping",
		NodeName: "Flapping Sidecar",
		SleepFunc: func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			sleeps = append(sleeps, d)
			n := len(sleeps)
			mu.Unlock()
			if n >= 4 {
				closeOnce.Do(func() { close(done) })
				return false
			}
			return ctx.Err() == nil
		},
	}, h)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		bridge.Close()
	})
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("bridge.Start() error = %v", err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for 4 backoff intervals")
	}

	mu.Lock()
	got := append([]time.Duration(nil), sleeps...)
	mu.Unlock()

	want := []time.Duration{
		100 * time.Millisecond,
		200 * time.Millisecond,
		400 * time.Millisecond,
		800 * time.Millisecond,
	}
	if len(got) != len(want) {
		t.Fatalf("sleeps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sleeps[%d] = %v, want %v (full=%v)", i, got[i], want[i], got)
		}
	}
}

func TestBridgeConnectLoopBacksOffOnLocalReadLimitExceededEvenAfterBusinessTraffic(t *testing.T) {
	t.Parallel()

	const frameLimit = 1024
	oversizedEnv, err := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{
		OK:     true,
		Detail: strings.Repeat("x", frameLimit*2),
	})
	if err != nil {
		t.Fatalf("NewEnvelope error = %v", err)
	}

	t.Run("UDS", func(t *testing.T) {
		t.Parallel()

		sockPath := shortSockPath(t, "oversize-uds.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("net.Listen error = %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					writeEnv := func(env protocol.Envelope) {
						b, _ := json.Marshal(env)
						b = append(b, '\n')
						_, _ = c.Write(b)
					}
					reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
						NodeID:          "acpd-oversize-uds",
						Name:            "Oversize UDS",
						Kind:            "acpd_daemon",
						Platform:        runtime.GOOS,
						AppVersion:      "0.1.0",
						ProtocolVersion: protocol.ProtocolVersion,
					})
					reg.NodeID = "acpd-oversize-uds"
					writeEnv(reg)

					// Valid business frame first, followed by an oversized frame that trips local readLineBounded.
					okAck, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{OK: true})
					okAck.NodeID = "acpd-oversize-uds"
					writeEnv(okAck)

					big := oversizedEnv
					big.NodeID = "acpd-oversize-uds"
					writeEnv(big)

					// Keep connection open until Hub closes it on read-limit violation.
					buf := make([]byte, 64)
					for {
						if _, rerr := c.Read(buf); rerr != nil {
							return
						}
					}
				}(conn)
			}
		}()

		h := hub.New()
		t.Cleanup(h.Close)

		var mu sync.Mutex
		var sleeps []time.Duration
		var lastErr string
		done := make(chan struct{})
		var closeOnce sync.Once

		var bridge *acpdsidecar.Bridge
		bridge = acpdsidecar.NewBridge(acpdsidecar.Config{
			UDSPath:       sockPath,
			NodeID:        "acpd-oversize-uds",
			NodeName:      "Oversize UDS",
			MaxFrameBytes: frameLimit,
			SleepFunc: func(ctx context.Context, d time.Duration) bool {
				mu.Lock()
				sleeps = append(sleeps, d)
				lastErr = bridge.Status().LastError
				n := len(sleeps)
				mu.Unlock()
				if n >= 4 {
					closeOnce.Do(func() { close(done) })
					return false
				}
				return ctx.Err() == nil
			},
		}, h)

		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(func() {
			cancel()
			bridge.Close()
		})
		if err := bridge.Start(ctx); err != nil {
			t.Fatalf("bridge.Start() error = %v", err)
		}

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for UDS read-limit backoff sequence")
		}

		mu.Lock()
		got := append([]time.Duration(nil), sleeps...)
		gotErr := lastErr
		mu.Unlock()

		want := []time.Duration{
			100 * time.Millisecond,
			200 * time.Millisecond,
			400 * time.Millisecond,
			800 * time.Millisecond,
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("UDS read-limit sleeps[%d] = %v, want %v (full=%v)", i, got[i], want[i], got)
			}
		}
		if !strings.Contains(gotErr, "frame size limit exceeded") {
			t.Fatalf("Status().LastError = %q, want substring %q", gotErr, "frame size limit exceeded")
		}
	})

	t.Run("WS", func(t *testing.T) {
		t.Parallel()

		wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer ws.CloseNow()

			reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
				NodeID:          "acpd-oversize-ws",
				Name:            "Oversize WS",
				Kind:            "acpd_daemon",
				Platform:        runtime.GOOS,
				AppVersion:      "0.1.0",
				ProtocolVersion: protocol.ProtocolVersion,
			})
			reg.NodeID = "acpd-oversize-ws"
			_ = wsjson.Write(r.Context(), ws, reg)

			okAck, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{OK: true})
			okAck.NodeID = "acpd-oversize-ws"
			_ = wsjson.Write(r.Context(), ws, okAck)

			big := oversizedEnv
			big.NodeID = "acpd-oversize-ws"
			_ = wsjson.Write(r.Context(), ws, big)

			for {
				if _, _, err := ws.Read(r.Context()); err != nil {
					return
				}
			}
		}))
		t.Cleanup(wsSrv.Close)

		h := hub.New()
		t.Cleanup(h.Close)

		var mu sync.Mutex
		var sleeps []time.Duration
		var lastErr string
		done := make(chan struct{})
		var closeOnce sync.Once

		var bridge *acpdsidecar.Bridge
		bridge = acpdsidecar.NewBridge(acpdsidecar.Config{
			WSURL:         "ws" + strings.TrimPrefix(wsSrv.URL, "http"),
			NodeID:        "acpd-oversize-ws",
			NodeName:      "Oversize WS",
			MaxFrameBytes: frameLimit,
			SleepFunc: func(ctx context.Context, d time.Duration) bool {
				mu.Lock()
				sleeps = append(sleeps, d)
				lastErr = bridge.Status().LastError
				n := len(sleeps)
				mu.Unlock()
				if n >= 4 {
					closeOnce.Do(func() { close(done) })
					return false
				}
				return ctx.Err() == nil
			},
		}, h)

		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(func() {
			cancel()
			bridge.Close()
		})
		if err := bridge.Start(ctx); err != nil {
			t.Fatalf("bridge.Start() error = %v", err)
		}

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for WS read-limit backoff sequence")
		}

		mu.Lock()
		got := append([]time.Duration(nil), sleeps...)
		gotErr := lastErr
		mu.Unlock()

		want := []time.Duration{
			100 * time.Millisecond,
			200 * time.Millisecond,
			400 * time.Millisecond,
			800 * time.Millisecond,
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("WS read-limit sleeps[%d] = %v, want %v (full=%v)", i, got[i], want[i], got)
			}
		}
		if !strings.Contains(gotErr, "frame size limit exceeded") {
			t.Fatalf("Status().LastError = %q, want substring %q", gotErr, "frame size limit exceeded")
		}
	})
}

func TestBridgeConnectLoopRefillsBackoffAfterConfirmedBusinessProgress(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		fakeNow = fakeNow.Add(d)
		clockMu.Unlock()
	}

	var attempt atomic.Int32
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer ws.CloseNow()

		n := attempt.Add(1)
		reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID:          "acpd-recover",
			Name:            "Recovering Sidecar",
			Kind:            "acpd_daemon",
			Platform:        runtime.GOOS,
			AppVersion:      "0.1.0",
			ProtocolVersion: protocol.ProtocolVersion,
		})
		reg.NodeID = "acpd-recover"
		_ = wsjson.Write(r.Context(), ws, reg)

		// Wait for the Hub's "registered" ack before advancing the controllable clock
		// so connectLoop has deterministically captured connectedAt before advance().
		for {
			var ack protocol.Envelope
			if err := wsjson.Read(r.Context(), ws, &ack); err != nil {
				return
			}
			if ack.Type == protocol.TypeAck && ack.CorrelationID == reg.ID {
				break
			}
		}

		// Attempt 1: drop without business progress (< 60s) -> 100ms.
		// Attempt 2: real business progress (session.delta), but stays open only 30s (< 60s) -> 200ms (no refill!).
		// Attempt 3: stays open 65s (>= 60s) with ONLY an unknown type -> 400ms (unknown types default false!).
		// Attempt 4: real business progress (session.delta) AND stays open 65s (>= 60s) -> refills to 100ms!
		switch n {
		case 2:
			delta, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
				SessionID: "sess-1",
				Seq:       1,
				Ops:       []protocol.TranscriptDeltaOp{{Op: "text_append", EntryID: "e1", Field: "text", Delta: "a"}},
			})
			delta.NodeID = "acpd-recover"
			_ = wsjson.Write(r.Context(), ws, delta)
			advance(30 * time.Second)
		case 3:
			unk := protocol.Envelope{
				Version: protocol.ProtocolVersion,
				ID:      "unk-stable",
				Type:    "custom.unknown.event",
				NodeID:  "acpd-recover",
				Payload: json.RawMessage(`{}`),
			}
			_ = wsjson.Write(r.Context(), ws, unk)
			advance(65 * time.Second)
		case 4:
			delta, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
				SessionID: "sess-1",
				Seq:       2,
				Ops:       []protocol.TranscriptDeltaOp{{Op: "text_append", EntryID: "e1", Field: "text", Delta: "b"}},
			})
			delta.NodeID = "acpd-recover"
			_ = wsjson.Write(r.Context(), ws, delta)
			advance(65 * time.Second)
		}
		_ = ws.Close(websocket.StatusGoingAway, "restart")
	}))
	t.Cleanup(wsSrv.Close)

	h := hub.New(hub.WithClock(getNow))
	t.Cleanup(h.Close)

	var mu sync.Mutex
	var sleeps []time.Duration
	done := make(chan struct{})
	var closeOnce sync.Once

	bridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		WSURL:    "ws" + strings.TrimPrefix(wsSrv.URL, "http"),
		NodeID:   "acpd-recover",
		NodeName: "Recovering Sidecar",
		NowFunc:  getNow,
		SleepFunc: func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			sleeps = append(sleeps, d)
			n := len(sleeps)
			mu.Unlock()
			if n >= 4 {
				closeOnce.Do(func() { close(done) })
				return false
			}
			return ctx.Err() == nil
		},
	}, h)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		bridge.Close()
	})
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("bridge.Start() error = %v", err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for backoff refill sequence")
	}

	mu.Lock()
	got := append([]time.Duration(nil), sleeps...)
	mu.Unlock()

	want := []time.Duration{
		100 * time.Millisecond,
		200 * time.Millisecond,
		400 * time.Millisecond,
		100 * time.Millisecond,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sleeps[%d] = %v, want %v (full=%v)", i, got[i], want[i], got)
		}
	}
}

func TestBridgeConnectLoopBackoffGrowsWhenShortLivedOrAutoResubscribeOnly(t *testing.T) {
	t.Parallel()

	// Every turn: sidecar registers, sends a business-shaped reply + unknown frame type,
	// and disconnects immediately (< 60s stability window). Backoff MUST grow monotonically.
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer ws.CloseNow()

		reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID:          "acpd-short-turn",
			Name:            "Short Turn Sidecar",
			Kind:            "acpd_daemon",
			Platform:        runtime.GOOS,
			AppVersion:      "0.1.0",
			ProtocolVersion: protocol.ProtocolVersion,
		})
		reg.NodeID = "acpd-short-turn"
		_ = wsjson.Write(r.Context(), ws, reg)

		okAck, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{OK: true})
		okAck.NodeID = "acpd-short-turn"
		_ = wsjson.Write(r.Context(), ws, okAck)

		unk := protocol.Envelope{
			Version: protocol.ProtocolVersion,
			ID:      "unk-1",
			Type:    "custom.unknown.noop",
			NodeID:  "acpd-short-turn",
			Payload: json.RawMessage(`{}`),
		}
		_ = wsjson.Write(r.Context(), ws, unk)

		_ = ws.Close(websocket.StatusGoingAway, "short lived drop")
	}))
	t.Cleanup(wsSrv.Close)

	h := hub.New()
	t.Cleanup(h.Close)

	var mu sync.Mutex
	var sleeps []time.Duration
	done := make(chan struct{})
	var closeOnce sync.Once

	bridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		WSURL:    "ws" + strings.TrimPrefix(wsSrv.URL, "http"),
		NodeID:   "acpd-short-turn",
		NodeName: "Short Turn Sidecar",
		SleepFunc: func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			sleeps = append(sleeps, d)
			n := len(sleeps)
			mu.Unlock()
			if n >= 4 {
				closeOnce.Do(func() { close(done) })
				return false
			}
			return ctx.Err() == nil
		},
	}, h)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		bridge.Close()
	})
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("bridge.Start() error = %v", err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for short-turn backoff sequence")
	}

	mu.Lock()
	got := append([]time.Duration(nil), sleeps...)
	mu.Unlock()

	want := []time.Duration{
		100 * time.Millisecond,
		200 * time.Millisecond,
		400 * time.Millisecond,
		800 * time.Millisecond,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("short-lived turn sleeps[%d] = %v, want %v (full=%v)", i, got[i], want[i], got)
		}
	}
}

func TestBridgeOutbound13MiBPromptReturnsPayloadTooLargeWithoutClosingConnection(t *testing.T) {
	t.Parallel()

	sockPath := shortSockPath(t, "oversize-prompt.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen error = %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var acceptCount atomic.Int32
	var receivedPrompts []string
	var promptsMu sync.Mutex

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			acceptCount.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				writeLine := func(env protocol.Envelope) {
					b, _ := json.Marshal(env)
					b = append(b, '\n')
					_, _ = c.Write(b)
				}
				reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
					NodeID:          "acpd-13m-prompt",
					Name:            "13MiB Prompt Sidecar",
					Kind:            "acpd_daemon",
					Platform:        runtime.GOOS,
					AppVersion:      "0.1.0",
					ProtocolVersion: protocol.ProtocolVersion,
				})
				reg.NodeID = "acpd-13m-prompt"
				writeLine(reg)

				buf := make([]byte, 0, 64*1024)
				tmp := make([]byte, 64*1024)
				for {
					n, rerr := c.Read(tmp)
					if n > 0 {
						buf = append(buf, tmp[:n]...)
						for {
							idx := strings.IndexByte(string(buf), '\n')
							if idx < 0 {
								break
							}
							line := string(buf[:idx])
							buf = buf[idx+1:]
							var env protocol.Envelope
							if uerr := json.Unmarshal([]byte(line), &env); uerr != nil {
								continue
							}
							if env.Type == protocol.TypePromptSend || env.Type == protocol.TypeSessionPrompt {
								var p protocol.SessionPromptPayload
								_ = json.Unmarshal(env.Payload, &p)
								promptsMu.Lock()
								receivedPrompts = append(receivedPrompts, p.Prompt)
								promptsMu.Unlock()

								ack, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{
									OK:     true,
									Detail: "prompt_delivered",
								})
								ack.NodeID = "acpd-13m-prompt"
								ack.CorrelationID = env.CorrelationID
								writeLine(ack)
							}
						}
					}
					if rerr != nil {
						return
					}
				}
			}(conn)
		}
	}()

	h := hub.New()
	t.Cleanup(h.Close)

	bridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		UDSPath:  sockPath,
		NodeID:   "acpd-13m-prompt",
		NodeName: "13MiB Prompt Sidecar",
	}, h)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		bridge.Close()
	})
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("bridge.Start() error = %v", err)
	}
	waitForNode(t, h, "acpd-13m-prompt", 5*time.Second)

	store, err := auth.Open("")
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/ws", auth.RequireBearer(store)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ws := dialAuthenticatedClient(t, store, srv.URL)

	// 1. Send a 13 MiB prompt (passes Hub's 16 MiB inbound limit, exceeds 12 MiB outbound limit).
	bigPrompt, _ := protocol.NewEnvelope(protocol.TypePromptSend, protocol.SessionPromptPayload{
		NodeID:    "acpd-13m-prompt",
		SessionID: "sess-1",
		Prompt:    strings.Repeat("p", 13<<20),
	})
	bigPrompt.NodeID = "acpd-13m-prompt"
	writeWS(t, ws, bigPrompt)

	// Requester MUST receive correlated payload_too_large error.
	errEnv := readWSUntil(t, ws, protocol.TypeError)
	if errEnv.CorrelationID != bigPrompt.ID {
		t.Fatalf("error correlationId = %q, want %q", errEnv.CorrelationID, bigPrompt.ID)
	}
	errPayload, err := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
	if err != nil {
		t.Fatalf("decode error payload: %v", err)
	}
	if errPayload.Code != "payload_too_large" {
		t.Fatalf("error code = %q, want payload_too_large", errPayload.Code)
	}

	// 2. Immediately send a small prompt on the SAME connection -> must succeed with zero reconnect!
	smallPrompt, _ := protocol.NewEnvelope(protocol.TypePromptSend, protocol.SessionPromptPayload{
		NodeID:    "acpd-13m-prompt",
		SessionID: "sess-1",
		Prompt:    "hello after 13 MiB",
	})
	smallPrompt.NodeID = "acpd-13m-prompt"
	writeWS(t, ws, smallPrompt)

	ackEnv := readWSUntil(t, ws, protocol.TypeAck)
	if ackEnv.CorrelationID != smallPrompt.ID {
		t.Fatalf("ack correlationId = %q, want %q", ackEnv.CorrelationID, smallPrompt.ID)
	}
	if got := acceptCount.Load(); got != 1 {
		t.Fatalf("sidecar connection was closed and reconnected %d times; want 1 (connection must stay open)", got)
	}
	promptsMu.Lock()
	gotPrompts := append([]string(nil), receivedPrompts...)
	promptsMu.Unlock()
	if len(gotPrompts) != 1 || gotPrompts[0] != "hello after 13 MiB" {
		t.Fatalf("receivedPrompts = %v, want [\"hello after 13 MiB\"]", gotPrompts)
	}
}
