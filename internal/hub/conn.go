package hub

import (
	"context"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	defaultPriorityBuffer = 64
	defaultDeltaBuffer    = 256
	defaultWriteTimeout   = 10 * time.Second
	defaultMaxMessageSize = 16 << 20 // 16 MiB (supports remote image/artifact previews)
)

// Peer represents one authenticated WebSocket connection to the Hub.
// It maintains separate bounded priority and delta channels so high-volume
// transcript delta bursts can never stall approvals, prompts, or heartbeats.
type Peer struct {
	id           string
	device       auth.DeviceRecord
	ws           *websocket.Conn
	priorityCh   chan protocol.Envelope
	deltaCh      chan protocol.Envelope
	done         chan struct{}
	closeOnce    sync.Once
	cancel       context.CancelFunc
	writeTimeout time.Duration

	mu     sync.RWMutex
	nodeID string
}

func newPeer(id string, device auth.DeviceRecord, ws *websocket.Conn, cancel context.CancelFunc, writeTimeout time.Duration) *Peer {
	if writeTimeout <= 0 {
		writeTimeout = defaultWriteTimeout
	}
	return &Peer{
		id:           id,
		device:       device,
		ws:           ws,
		priorityCh:   make(chan protocol.Envelope, defaultPriorityBuffer),
		deltaCh:      make(chan protocol.Envelope, defaultDeltaBuffer),
		done:         make(chan struct{}),
		cancel:       cancel,
		writeTimeout: writeTimeout,
	}
}

// ID returns the unique connection identifier assigned by the Hub.
func (p *Peer) ID() string {
	return p.id
}

// Device returns the authenticated DeviceRecord associated with this connection.
func (p *Peer) Device() auth.DeviceRecord {
	return p.device
}

// NodeID returns the registered Node ID if this peer registered as a Node.
func (p *Peer) NodeID() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.nodeID
}

func (p *Peer) setNodeID(nodeID string) {
	p.mu.Lock()
	p.nodeID = nodeID
	p.mu.Unlock()
}

// SendPriority enqueues a control-plane or approval frame ahead of delta traffic.
// If the peer's priority buffer is saturated, the peer is evicted to protect the Hub.
func (p *Peer) SendPriority(env protocol.Envelope) bool {
	select {
	case <-p.done:
		return false
	default:
	}
	select {
	case p.priorityCh <- env:
		return true
	case <-p.done:
		return false
	default:
		p.Close()
		return false
	}
}

// SendDelta enqueues a streaming delta or inventory frame with non-blocking bounded backpressure.
// Returns false if the subscriber's delta buffer is full, dropping the excess delta without
// blocking the owning Node or other subscribers.
func (p *Peer) SendDelta(env protocol.Envelope) bool {
	select {
	case <-p.done:
		return false
	default:
	}
	select {
	case p.deltaCh <- env:
		return true
	case <-p.done:
		return false
	default:
		return false
	}
}

// Close terminates the peer's loops and underlying WebSocket connection.
func (p *Peer) Close() {
	p.closeWithStatus(websocket.StatusNormalClosure, "closing")
}

func (p *Peer) closeWithStatus(code websocket.StatusCode, reason string) {
	p.closeOnce.Do(func() {
		close(p.done)
		if p.cancel != nil {
			p.cancel()
		}
		if p.ws != nil {
			_ = p.ws.Close(code, reason)
			_ = p.ws.CloseNow()
		}
	})
}

func (p *Peer) writeLoop(ctx context.Context) {
	for {
		// Always drain high-priority control/approval frames before bulk deltas.
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case env := <-p.priorityCh:
			if !p.writeFrame(ctx, env) {
				return
			}
			continue
		default:
		}

		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case env := <-p.priorityCh:
			if !p.writeFrame(ctx, env) {
				return
			}
		case env := <-p.deltaCh:
			if !p.writeFrame(ctx, env) {
				return
			}
		}
	}
}

func (p *Peer) writeFrame(ctx context.Context, env protocol.Envelope) bool {
	wctx, cancel := context.WithTimeout(ctx, p.writeTimeout)
	defer cancel()

	if err := wsjson.Write(wctx, p.ws, env); err != nil {
		p.Close()
		return false
	}
	return true
}
