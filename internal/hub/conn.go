package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	defaultPriorityBuffer    = 64
	defaultDeltaBuffer       = 256
	defaultTransferBuffer    = 16
	defaultWriteTimeout      = 10 * time.Second
	defaultKeepaliveInterval = 25 * time.Second
	defaultKeepaliveTimeout  = 10 * time.Second
	// DefaultMaxMessageSize is the Hub's hard inbound frame limit (16 MiB).
	DefaultMaxMessageSize = 16 << 20 // 16 MiB (supports remote image/artifact previews)
	// DefaultMaxOutboundMessageSize is the Hub's outbound frame ceiling (12 MiB),
	// strictly below DefaultMaxMessageSize and shared across WS and sidecar transports.
	DefaultMaxOutboundMessageSize = 12 << 20
	defaultMaxMessageSize         = DefaultMaxMessageSize
)

func resolveOutboundMessageLimit(maxMessageBytes int64) int64 {
	if maxMessageBytes > 0 && maxMessageBytes < DefaultMaxOutboundMessageSize {
		return maxMessageBytes
	}
	return DefaultMaxOutboundMessageSize
}

// ErrPeerClosed is returned when attempting to enqueue a backpressured transfer
// frame onto a peer connection that has already closed.
var ErrPeerClosed = errors.New("peer connection closed")

// ErrMessageTooLarge indicates a transport read failed because an inbound frame
// exceeded the Hub's configured maximum message size.
var ErrMessageTooLarge = errors.New("message exceeds max size")

// KeepalivePinger is optionally implemented by FrameTransport implementations
// (such as WebSocket) that support transport-level Ping/Pong keepalives.
type KeepalivePinger interface {
	Ping(ctx context.Context) error
}

// FrameTransport abstracts the bidirectional Envelope wire stream underlying a Hub Peer.
// Remote clients/nodes use WebSocket (`wsTransport`), while a local `polyglot-acpd`
// daemon connects over UDS (NDJSON over AF_UNIX) or loopback WebSocket via the exact
// same Node/Hub Protocol v1 interface.
type FrameTransport interface {
	ReadEnvelope(ctx context.Context) (protocol.Envelope, error)
	WriteEnvelope(ctx context.Context, env protocol.Envelope) error
	Close(reason string) error
}

type wsTransport struct {
	ws               *websocket.Conn
	maxOutboundBytes int64
}

func newWSTransport(ws *websocket.Conn, maxMessageBytes int64) *wsTransport {
	ws.SetReadLimit(maxMessageBytes)
	return &wsTransport{
		ws:               ws,
		maxOutboundBytes: resolveOutboundMessageLimit(maxMessageBytes),
	}
}

func (t *wsTransport) ReadEnvelope(ctx context.Context) (protocol.Envelope, error) {
	var env protocol.Envelope
	err := wsjson.Read(ctx, t.ws, &env)
	return env, err
}

// MarshalEnvelopeNoEscapeHTML encodes a protocol Envelope as compact UTF-8 JSON
// without HTML escaping (<, >, &), preventing 3x size bloat on HTML/code-heavy
// snapshots and deltas when enforcing DefaultMaxOutboundMessageSize.
func MarshalEnvelopeNoEscapeHTML(env protocol.Envelope) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (t *wsTransport) WriteEnvelope(ctx context.Context, env protocol.Envelope) error {
	payload, err := MarshalEnvelopeNoEscapeHTML(env)
	if err != nil {
		return fmt.Errorf("encode hub WS envelope: %w", err)
	}
	if t.maxOutboundBytes > 0 && int64(len(payload)) > t.maxOutboundBytes {
		return fmt.Errorf("%w: outbound WS %s frame (%d bytes) exceeds limit (%d bytes)", ErrMessageTooLarge, env.Type, len(payload), t.maxOutboundBytes)
	}
	return t.ws.Write(ctx, websocket.MessageText, payload)
}

func (t *wsTransport) Ping(ctx context.Context) error {
	if t.ws == nil {
		return context.Canceled
	}
	return t.ws.Ping(ctx)
}

func (t *wsTransport) Close(reason string) error {
	return t.closeWithStatus(websocket.StatusNormalClosure, reason)
}

func (t *wsTransport) closeWithStatus(code websocket.StatusCode, reason string) error {
	if t.ws == nil {
		return nil
	}
	_ = t.ws.Close(code, reason)
	return t.ws.CloseNow()
}

// Peer represents one authenticated Node or Client connection to the Hub.
// It maintains separate bounded priority and delta channels so high-volume
// transcript delta bursts can never stall approvals, prompts, or heartbeats.
type Peer struct {
	id                   string
	device               auth.DeviceRecord
	transport            FrameTransport
	priorityCh           chan protocol.Envelope
	deltaCh              chan protocol.Envelope
	transferCh           chan protocol.Envelope
	done                 chan struct{}
	closeOnce            sync.Once
	cancel               context.CancelFunc
	writeTimeout         time.Duration
	lastActivityUnixNano atomic.Int64
	autoResubUnixNano    atomic.Int64
	onOutboundOversize   func(peer *Peer, env protocol.Envelope, err error)

	mu                sync.RWMutex
	nodeID            string
	boundNodeID       string
	autoResubCorrIDs  map[string]struct{}
	autoResubSessions map[string]struct{}
}

func newPeer(id string, device auth.DeviceRecord, transport FrameTransport, cancel context.CancelFunc, writeTimeout time.Duration, now time.Time) *Peer {
	if writeTimeout <= 0 {
		writeTimeout = defaultWriteTimeout
	}
	p := &Peer{
		id:           id,
		device:       device,
		transport:    transport,
		priorityCh:   make(chan protocol.Envelope, defaultPriorityBuffer),
		deltaCh:      make(chan protocol.Envelope, defaultDeltaBuffer),
		transferCh:   make(chan protocol.Envelope, defaultTransferBuffer),
		done:         make(chan struct{}),
		cancel:       cancel,
		writeTimeout: writeTimeout,
	}
	p.touchActivity(now)
	return p
}

func (p *Peer) touchActivity(now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	p.lastActivityUnixNano.Store(now.UnixNano())
}

func (p *Peer) lastActivity() time.Time {
	return time.Unix(0, p.lastActivityUnixNano.Load()).UTC()
}

func (p *Peer) markAutoResubscribed(now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	p.autoResubUnixNano.Store(now.UnixNano())
}

func (p *Peer) autoResubscribedAt() time.Time {
	ns := p.autoResubUnixNano.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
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

// BoundNodeID returns the authoritative NodeID pinned to this peer by the server, if any.
func (p *Peer) BoundNodeID() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.boundNodeID
}

func (p *Peer) setBoundNodeID(nodeID string) {
	p.mu.Lock()
	p.boundNodeID = nodeID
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

// SendTransfer enqueues a bulk file-transfer chunk on the lowest-priority bounded
// transfer lane, applying blocking backpressure until space opens, ctx expires,
// or the peer closes. Control frames (priorityCh) and deltas (deltaCh) always
// preempt transferCh in writeLoop.
func (p *Peer) SendTransfer(ctx context.Context, env protocol.Envelope) error {
	select {
	case <-p.done:
		return ErrPeerClosed
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	select {
	case p.transferCh <- env:
		return nil
	case <-p.done:
		return ErrPeerClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close terminates the peer's loops and underlying transport connection.
func (p *Peer) Close() {
	p.closeWithStatus(websocket.StatusNormalClosure, "closing")
}

func (p *Peer) closeWithStatus(code websocket.StatusCode, reason string) {
	p.closeOnce.Do(func() {
		close(p.done)
		if p.cancel != nil {
			p.cancel()
		}
		if p.transport != nil {
			if wst, ok := p.transport.(*wsTransport); ok {
				_ = wst.closeWithStatus(code, reason)
			} else {
				_ = p.transport.Close(reason)
			}
		}
	})
}

func (p *Peer) writeLoop(ctx context.Context) {
	for {
		// Tier 1: Always drain high-priority control/approval frames first.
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

		// Tier 2: Drain streaming deltas ahead of bulk file-transfer chunks.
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
		case env := <-p.deltaCh:
			if !p.writeFrame(ctx, env) {
				return
			}
			continue
		default:
		}

		// Tier 3: Wait for any lane when priority and delta queues are idle.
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
		case env := <-p.transferCh:
			if !p.writeFrame(ctx, env) {
				return
			}
		}
	}
}

func (p *Peer) keepaliveLoop(ctx context.Context, interval, timeout time.Duration, logger interface {
	Warn(msg string, args ...any)
}) {
	if interval <= 0 {
		return
	}
	pinger, ok := p.transport.(KeepalivePinger)
	if !ok {
		return
	}
	if timeout <= 0 {
		timeout = defaultKeepaliveTimeout
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case <-ticker.C:
			pctx, cancel := context.WithTimeout(ctx, timeout)
			err := pinger.Ping(pctx)
			cancel()
			if err != nil {
				if logger != nil {
					logger.Warn("hub peer keepalive ping timeout", "peerId", p.id, "nodeId", p.NodeID(), "err", err)
				}
				p.closeWithStatus(websocket.StatusGoingAway, "keepalive ping timeout")
				return
			}
		}
	}
}

// boundLivenessLoop evicts silently dead server-dialed bound workers when no inbound
// protocol frames (including application-level node.heartbeat) arrive within interval+timeout,
// without emitting RFC 6455 Ping control frames that managed proxies may drop.
func (p *Peer) boundLivenessLoop(
	ctx context.Context,
	interval, timeout time.Duration,
	nowFn func() time.Time,
	logger interface {
		Warn(msg string, args ...any)
	},
) {
	if interval <= 0 {
		return
	}
	if timeout <= 0 {
		timeout = defaultKeepaliveTimeout
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	idleLimit := interval + timeout
	checkEvery := interval
	if timeout < checkEvery {
		checkEvery = timeout
	}
	if checkEvery < 5*time.Millisecond {
		checkEvery = 5 * time.Millisecond
	}

	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case <-ticker.C:
			if nowFn().Sub(p.lastActivity()) >= idleLimit {
				if logger != nil {
					logger.Warn("hub bound worker liveness timeout", "peerId", p.id, "nodeId", p.NodeID(), "boundNodeId", p.BoundNodeID())
				}
				p.closeWithStatus(websocket.StatusGoingAway, "bound worker liveness timeout")
				return
			}
		}
	}
}

func (p *Peer) writeFrame(ctx context.Context, env protocol.Envelope) bool {
	wctx, cancel := context.WithTimeout(ctx, p.writeTimeout)
	defer cancel()

	if err := p.transport.WriteEnvelope(wctx, env); err != nil {
		if errors.Is(err, ErrMessageTooLarge) {
			if p.onOutboundOversize != nil {
				p.onOutboundOversize(p, env, err)
			}
			return true
		}
		p.Close()
		return false
	}
	return true
}

func (p *Peer) recordAutoResubscribe(corrID, sessionID string) {
	p.mu.Lock()
	if corrID != "" {
		if p.autoResubCorrIDs == nil {
			p.autoResubCorrIDs = make(map[string]struct{})
		}
		p.autoResubCorrIDs[corrID] = struct{}{}
	}
	if sessionID != "" {
		if p.autoResubSessions == nil {
			p.autoResubSessions = make(map[string]struct{})
		}
		p.autoResubSessions[sessionID] = struct{}{}
	}
	p.mu.Unlock()
}

func (p *Peer) clearAutoResubscribeSession(sessionID string) {
	if sessionID == "" {
		return
	}
	p.mu.Lock()
	delete(p.autoResubSessions, sessionID)
	p.mu.Unlock()
}

func (p *Peer) isAutoResubscribeReply(env protocol.Envelope) bool {
	corr := strings.TrimSpace(env.CorrelationID)
	p.mu.RLock()
	defer p.mu.RUnlock()
	if corr != "" {
		if _, ok := p.autoResubCorrIDs[corr]; ok {
			return true
		}
	}
	if env.Type == protocol.TypeSessionSnapshot && corr == "" && len(p.autoResubSessions) > 0 {
		if snap, err := protocol.DecodePayload[protocol.SessionSnapshotPayload](env); err == nil {
			sid := strings.TrimSpace(snap.Header.ID)
			if sid == "" {
				sid = strings.TrimSpace(snap.SessionID)
			}
			if _, ok := p.autoResubSessions[sid]; ok {
				return true
			}
		}
	}
	return false
}
