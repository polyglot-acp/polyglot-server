package contract_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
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

// Contract #22: reconnecting and registering without confirmed business progress
// must keep backing off and must not refill the reconnect backoff budget.
func TestBridgeBackoffWithoutBusinessProgress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	const nodeID = "node-sidecar"
	var sessions atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer ws.CloseNow()

		regEnv, err := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: nodeID,
			Name:   "Local Sidecar",
			Kind:   "server",
		})
		if err != nil {
			return
		}
		regEnv.NodeID = nodeID
		if err := wsjson.Write(r.Context(), ws, regEnv); err != nil {
			return
		}
		for {
			var env protocol.Envelope
			if err := wsjson.Read(r.Context(), ws, &env); err != nil {
				return
			}
			if env.Type == protocol.TypeAck {
				break
			}
		}

		// Stay connected past BackoffResetDelay with registration only (no business traffic).
		advance(65 * time.Second)
		sessions.Add(1)
		_ = ws.Close(websocket.StatusNormalClosure, "drop without business progress")
	}))
	defer srv.Close()

	h := hub.New(
		hub.WithClock(nowFn),
		hub.WithKeepalive(0, 0),
		hub.WithLogger(slog.New(slog.DiscardHandler)),
	)
	defer h.Close()

	var (
		backoffMu sync.Mutex
		backoffs  []time.Duration
	)
	done := make(chan struct{})

	bridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		WSURL:             "ws" + strings.TrimPrefix(srv.URL, "http"),
		NodeID:            nodeID,
		Logger:            slog.New(slog.DiscardHandler),
		BackoffResetDelay: 60 * time.Second,
		NowFunc:           nowFn,
		SleepFunc: func(_ context.Context, d time.Duration) bool {
			backoffMu.Lock()
			backoffs = append(backoffs, d)
			n := len(backoffs)
			backoffMu.Unlock()
			if n >= 3 {
				close(done)
				return false
			}
			return true
		},
	}, h)
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("start bridge: %v", err)
	}
	defer bridge.Close()

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for reconnect backoffs: %v", ctx.Err())
	}
	bridge.Close()

	if got := sessions.Load(); got != 3 {
		t.Fatalf("expected 3 registered reconnect sessions, got %d", got)
	}

	want := []time.Duration{
		100 * time.Millisecond,
		200 * time.Millisecond,
		400 * time.Millisecond,
	}
	backoffMu.Lock()
	got := slices.Clone(backoffs)
	backoffMu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("expected escalating backoffs %v without business progress, got %v", want, got)
	}
}
