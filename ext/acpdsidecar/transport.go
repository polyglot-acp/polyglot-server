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
	defaultMaxFrameBytes = 16 << 20 // 16 MiB matching hub defaultMaxMessageSize
)

// udsTransport speaks newline-delimited JSON (NDJSON) Polyglot Node/Hub Protocol v1
// frames over an AF_UNIX Unix domain socket (supported on Linux, macOS, and Windows 10/11).
type udsTransport struct {
	conn     net.Conn
	reader   *bufio.Reader
	maxBytes int64
	writeMu  sync.Mutex
	closeMu  sync.Once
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
		conn:     conn,
		reader:   bufio.NewReaderSize(conn, 64*1024),
		maxBytes: maxMessageBytes,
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
	payload, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("encode acpd UDS envelope: %w", err)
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
			return nil, fmt.Errorf("UDS frame exceeded max size (%d bytes)", maxBytes)
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return buf, nil
		}
	}
}

type wsClientTransport struct {
	ws *websocket.Conn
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
	return &wsClientTransport{ws: ws}, nil
}

func (t *wsClientTransport) ReadEnvelope(ctx context.Context) (protocol.Envelope, error) {
	var env protocol.Envelope
	err := wsjson.Read(ctx, t.ws, &env)
	return env, err
}

func (t *wsClientTransport) WriteEnvelope(ctx context.Context, env protocol.Envelope) error {
	return wsjson.Write(ctx, t.ws, env)
}

func (t *wsClientTransport) Close(reason string) error {
	if t.ws == nil {
		return nil
	}
	_ = t.ws.Close(websocket.StatusNormalClosure, reason)
	return t.ws.CloseNow()
}
