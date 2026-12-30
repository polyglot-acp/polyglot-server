package acpdsidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	defaultMaxFrameBytes = hub.DefaultMaxMessageSize // 16 MiB aligned with internal/hub/conn.go
	// DefaultMaxOutboundFrameBytes caps outbound sidecar frames strictly below
	// the 16 MiB inbound limit, aligned with hub.DefaultMaxOutboundMessageSize.
	DefaultMaxOutboundFrameBytes = hub.DefaultMaxOutboundMessageSize
)

func resolveOutboundLimit(maxMessageBytes int64) int64 {
	if maxMessageBytes > 0 && maxMessageBytes < DefaultMaxOutboundFrameBytes {
		return maxMessageBytes
	}
	return DefaultMaxOutboundFrameBytes
}

// udsTransport speaks newline-delimited JSON (NDJSON) Polyglot Node/Hub Protocol v1
// frames over an AF_UNIX Unix domain socket (supported on Linux, macOS, and Windows 10/11).
type udsTransport struct {
	conn             net.Conn
	reader           *bufio.Reader
	maxBytes         int64
	maxOutboundBytes int64
	writeMu          sync.Mutex
	closeMu          sync.Once
}

// DialUDS opens an AF_UNIX connection to a running polyglot-acpd daemon.
func DialUDS(ctx context.Context, socketPath string, maxMessageBytes int64) (hub.FrameTransport, error) {
	if maxMessageBytes <= 0 {
		maxMessageBytes = defaultMaxFrameBytes
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("dial acpd UDS %q: %w", socketPath, err)
	}
	return &udsTransport{
		conn:             conn,
		reader:           bufio.NewReaderSize(conn, 64*1024),
		maxBytes:         maxMessageBytes,
		maxOutboundBytes: resolveOutboundLimit(maxMessageBytes),
	}, nil
}

func (t *udsTransport) ReadEnvelope(ctx context.Context) (protocol.Envelope, error) {
	// Cancel any blocked Read if ctx is cancelled.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = t.conn.SetReadDeadline(time.Now())
		case <-stopWatch:
		}
	}()

	for {
		line, err := readLineBounded(t.reader, t.maxBytes)
		if err != nil {
			if ctx.Err() != nil {
				return protocol.Envelope{}, ctx.Err()
			}
			return protocol.Envelope{}, err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var env protocol.Envelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return protocol.Envelope{}, fmt.Errorf("decode acpd UDS envelope: %w", err)
		}
		return env, nil
	}
}

func (t *udsTransport) WriteEnvelope(ctx context.Context, env protocol.Envelope) error {
	payload, err := hub.MarshalEnvelopeNoEscapeHTML(env)
	if err != nil {
		return fmt.Errorf("encode acpd UDS envelope: %w", err)
	}
	if int64(len(payload)) > t.maxOutboundBytes {
		return fmt.Errorf("%w: outbound UDS %s frame (%d bytes) exceeds limit (%d bytes)", hub.ErrMessageTooLarge, env.Type, len(payload), t.maxOutboundBytes)
	}
	payload = append(payload, '\n')

	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	if deadline, ok := ctx.Deadline(); ok {
		_ = t.conn.SetWriteDeadline(deadline)
		defer func() { _ = t.conn.SetWriteDeadline(time.Time{}) }()
	}
	_, err = t.conn.Write(payload)
	return err
}

func (t *udsTransport) Close(_ string) error {
	var err error
	t.closeMu.Do(func() {
		err = t.conn.Close()
	})
	return err
}

func readLineBounded(r *bufio.Reader, maxBytes int64) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return buf, nil
			}
			return nil, err
		}
		if int64(len(buf)+len(frag)) > maxBytes {
			return nil, fmt.Errorf("%w: UDS frame exceeded max size (%d bytes)", hub.ErrMessageTooLarge, maxBytes)
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return buf, nil
		}
	}
}

type wsClientTransport struct {
	ws               *websocket.Conn
	maxOutboundBytes int64
}

// DialWS opens a loopback WebSocket fallback connection to polyglot-acpd.
func DialWS(ctx context.Context, wsURL string, maxMessageBytes int64) (hub.FrameTransport, error) {
	if maxMessageBytes <= 0 {
		maxMessageBytes = defaultMaxFrameBytes
	}
	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("dial acpd WS %q: %w", wsURL, err)
	}
	ws.SetReadLimit(maxMessageBytes)
	return &wsClientTransport{
		ws:               ws,
		maxOutboundBytes: resolveOutboundLimit(maxMessageBytes),
	}, nil
}

func (t *wsClientTransport) ReadEnvelope(ctx context.Context) (protocol.Envelope, error) {
	var env protocol.Envelope
	err := wsjson.Read(ctx, t.ws, &env)
	return env, err
}

func (t *wsClientTransport) WriteEnvelope(ctx context.Context, env protocol.Envelope) error {
	payload, err := hub.MarshalEnvelopeNoEscapeHTML(env)
	if err != nil {
		return fmt.Errorf("encode acpd WS envelope: %w", err)
	}
	if int64(len(payload)) > t.maxOutboundBytes {
		return fmt.Errorf("%w: outbound WS %s frame (%d bytes) exceeds limit (%d bytes)", hub.ErrMessageTooLarge, env.Type, len(payload), t.maxOutboundBytes)
	}
	return t.ws.Write(ctx, websocket.MessageText, payload)
}

func (t *wsClientTransport) Close(reason string) error {
	if t.ws == nil {
		return nil
	}
	_ = t.ws.Close(websocket.StatusNormalClosure, reason)
	return t.ws.CloseNow()
}
