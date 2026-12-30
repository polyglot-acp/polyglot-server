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

		// Attempt 1 & 2: drop without business progress (backoff 100ms -> 200ms).
		// Attempt 3: deliver real business progress (ack) then drop -> refills to 100ms!
		if n == 3 {
			okAck, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{OK: true})
			okAck.NodeID = "acpd-recover"
			_ = wsjson.Write(r.Context(), ws, okAck)
		}
		_ = ws.Close(websocket.StatusGoingAway, "restart")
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
		NodeID:   "acpd-recover",
		NodeName: "Recovering Sidecar",
		SleepFunc: func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			sleeps = append(sleeps, d)
			n := len(sleeps)
			mu.Unlock()
			if n >= 3 {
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
		100 * time.Millisecond,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sleeps[%d] = %v, want %v (full=%v)", i, got[i], want[i], got)
		}
	}
}
