package relay

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/polyglot-acp/polyglot-server-yingzao/internal/protocol"
	"github.com/polyglot-acp/polyglot-server-yingzao/internal/registry"
)

const (
	// authHandshakeTimeout enforces the 5s auth deadline in docs/lan-transport-v1.md.
	authHandshakeTimeout = 5 * time.Second

	// writeTimeout bounds each outbound WebSocket frame write so a wedged TCP peer
	// is evicted cleanly by its own writer goroutine.
	writeTimeout = 10 * time.Second

	// Bounded per-peer outbound capacities: reliable control/durable frames are
	// separated from droppable live_event frames to protect host read loops.
	reliableQueueCapacity = 256
	liveQueueCapacity     = 64
)

// Config holds immutable runtime settings for the pure-memory LAN relay.
type Config struct {
	HostToken       string
	MirrorToken     string
	AllowedSessions []string
	Logger          *log.Logger
}

// Server serves the /ws WebSocket endpoint and routes validated frames between
// authenticated Host and Mirror peers strictly in memory.
type Server struct {
	hostToken   []byte
	mirrorToken []byte
	reg         *registry.Registry
	logger      *log.Logger
}

// NewServer constructs a validated LAN relay HTTP handler.
func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.HostToken) == "" || strings.TrimSpace(cfg.MirrorToken) == "" {
		return nil, errors.New("host token and mirror token must both be non-empty")
	}
	if subtle.ConstantTimeCompare([]byte(cfg.HostToken), []byte(cfg.MirrorToken)) == 1 {
		return nil, errors.New("host token and mirror token must be distinct")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}
	return &Server{
		hostToken:   []byte(cfg.HostToken),
		mirrorToken: []byte(cfg.MirrorToken),
		reg:         registry.New(cfg.AllowedSessions),
		logger:      logger,
	}, nil
}

// CloseAll disconnects all active WebSocket peers during graceful server shutdown.
func (s *Server) CloseAll() {
	s.reg.CloseAll("server_shutdown")
}

// Handler returns the HTTP mux exposing /ws and /healthz.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/ws", s.handleWS)
	return mux
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	// Reject credentials smuggled in URL query parameters.
	q := r.URL.Query()
	if q.Has("token") || q.Has("auth") || q.Has("access_token") {
		http.Error(w, "bearer token must be sent in Authorization header", http.StatusBadRequest)
		return
	}

	role, ok := s.authenticateUpgrade(r.Header.Get("Authorization"))
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	// coder/websocket defaults to 32 KiB; raise to the unified 1 MiB message cap.
	conn.SetReadLimit(protocol.MaxWebSocketMessageBytes)

	connID := s.reg.NextConnID()
	nodeID, err := s.performAuthHandshake(r.Context(), conn, role)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, err.Error())
		return
	}

	peerCtx, cancel := context.WithCancel(r.Context())
	peer := newPeerConn(connID, nodeID, role, conn, cancel)

	if err := s.reg.RegisterPeer(peer); err != nil {
		cancel()
		_ = conn.Close(websocket.StatusInternalError, "registration failed")
		return
	}
	go peer.writeLoop(peerCtx)

	s.logger.Printf("peer connected conn_id=%d role=%s node_id=%s", connID, role, nodeID)

	defer func() {
		cancel()
		_ = conn.CloseNow()
		s.reg.UnregisterPeer(connID)
		s.logger.Printf("peer disconnected conn_id=%d role=%s node_id=%s", connID, role, nodeID)
	}()

	s.readLoop(peerCtx, peer)
}

func (s *Server) authenticateUpgrade(authHeader string) (protocol.Role, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return "", false
	}
	token := []byte(strings.TrimSpace(authHeader[len(prefix):]))
	if len(token) == 0 {
		return "", false
	}
	if subtle.ConstantTimeCompare(token, s.hostToken) == 1 {
		return protocol.RoleHost, true
	}
	if subtle.ConstantTimeCompare(token, s.mirrorToken) == 1 {
		return protocol.RoleMirror, true
	}
	return "", false
}

func (s *Server) performAuthHandshake(parent context.Context, conn *websocket.Conn, role protocol.Role) (string, error) {
	ctx, cancel := context.WithTimeout(parent, authHandshakeTimeout)
	defer cancel()

	msgType, raw, err := conn.Read(ctx)
	if err != nil {
		return "", errors.New("auth handshake failed")
	}
	if msgType != websocket.MessageText {
		return "", errors.New("first frame must be auth text message")
	}
	env, err := protocol.ParseControlEnvelope(raw)
	if err != nil || env.Type != protocol.TypeAuth {
		return "", errors.New("first frame must be v1 auth message")
	}
	var auth protocol.AuthMsg
	if err := json.Unmarshal(raw, &auth); err != nil || strings.TrimSpace(auth.NodeID) == "" {
		return "", errors.New("auth requires non-empty node_id")
	}

	ackBytes, err := protocol.EncodeControl(protocol.AuthOKMsg{
		V:            protocol.ProtocolVersion,
		Type:         protocol.TypeAuthOK,
		NodeID:       auth.NodeID,
		Role:         role,
		ServerTimeMs: time.Now().UnixMilli(),
	})
	if err != nil {
		return "", err
	}
	if err := conn.Write(ctx, websocket.MessageText, ackBytes); err != nil {
		return "", errors.New("failed to write auth.ok")
	}
	return auth.NodeID, nil
}

func (s *Server) readLoop(ctx context.Context, peer *peerConn) {
	for {
		msgType, raw, err := peer.conn.Read(ctx)
		if err != nil {
			return
		}
		switch msgType {
		case websocket.MessageText:
			if !s.handleTextMessage(peer, raw) {
				return
			}
		case websocket.MessageBinary:
			if !s.handleBinaryMessage(peer, raw) {
				return
			}
		default:
			return
		}
	}
}

func (s *Server) handleTextMessage(peer *peerConn, raw []byte) bool {
	env, err := protocol.ParseControlEnvelope(raw)
	if err != nil {
		s.sendError(peer, "invalid_control", err.Error(), "", "")
		return false
	}

	if peer.Role() == protocol.RoleMirror {
		return s.handleMirrorControl(peer, env.Type, raw)
	}
	return s.handleHostControl(peer, env.Type, raw)
}

func (s *Server) handleMirrorControl(peer *peerConn, msgType string, raw []byte) bool {
	switch msgType {
	case protocol.TypeSubscribe:
		var msg protocol.SubscribeMsg
		if err := json.Unmarshal(raw, &msg); err != nil || msg.SessionID == "" || msg.AfterLedgerSeq < 0 || (msg.KnownLedgerGen == "" && msg.AfterLedgerSeq != 0) {
			s.sendError(peer, "invalid_subscribe", "subscribe requires session_id, after_ledger_seq >= 0, and after_ledger_seq == 0 when known_ledger_gen is empty", "", msg.SessionID)
			return false
		}
		if _, err := s.reg.Subscribe(peer.ConnID(), msg); err != nil {
			s.sendError(peer, "subscribe_rejected", err.Error(), "", msg.SessionID)
			return true
		}
		return true

	case protocol.TypeUnsubscribe:
		var msg protocol.UnsubscribeMsg
		if err := json.Unmarshal(raw, &msg); err != nil || msg.SubID == "" || msg.SessionID == "" {
			s.sendError(peer, "invalid_unsubscribe", "unsubscribe requires sub_id and session_id", msg.SubID, msg.SessionID)
			return false
		}
		if err := s.reg.UnsubscribeByMirror(peer.ConnID(), msg.SubID, msg.SessionID); err != nil {
			s.sendError(peer, "subscription_denied", err.Error(), msg.SubID, msg.SessionID)
			return true
		}
		return true

	case protocol.TypeSyncPull:
		var msg protocol.SyncPullMsg
		if err := json.Unmarshal(raw, &msg); err != nil || msg.SubID == "" || msg.SessionID == "" || msg.AfterLedgerSeq < 0 || msg.Limit <= 0 {
			s.sendError(peer, "invalid_sync_pull", "sync.pull requires valid sub_id, session_id, after_ledger_seq >= 0, limit > 0", msg.SubID, msg.SessionID)
			return false
		}
		hostSink, err := s.reg.LookupHostForMirror(peer.ConnID(), msg.SubID, msg.SessionID)
		if err != nil {
			s.sendError(peer, "subscription_denied", err.Error(), msg.SubID, msg.SessionID)
			return true
		}
		fwd := protocol.SyncPullMsg{
			V:              protocol.ProtocolVersion,
			Type:           protocol.TypeSyncPull,
			SubID:          msg.SubID,
			SessionID:      msg.SessionID,
			LedgerGen:      msg.LedgerGen,
			AfterLedgerSeq: msg.AfterLedgerSeq,
			Limit:          msg.Limit,
		}
		if !s.sendControlOrKick(hostSink, fwd) {
			s.sendError(peer, "encode_error", "failed to forward sync.pull", msg.SubID, msg.SessionID)
			return false
		}
		return true

	case protocol.TypeLedgerAck:
		var msg protocol.LedgerAckMsg
		if err := json.Unmarshal(raw, &msg); err != nil || msg.SubID == "" || msg.SessionID == "" || msg.AckLedgerSeq < 0 {
			s.sendError(peer, "invalid_ledger_ack", "ledger.ack requires valid sub_id, session_id, ack_ledger_seq >= 0", msg.SubID, msg.SessionID)
			return false
		}
		hostSink, err := s.reg.LookupHostForMirror(peer.ConnID(), msg.SubID, msg.SessionID)
		if err != nil {
			s.sendError(peer, "subscription_denied", err.Error(), msg.SubID, msg.SessionID)
			return true
		}
		fwd := protocol.LedgerAckMsg{
			V:            protocol.ProtocolVersion,
			Type:         protocol.TypeLedgerAck,
			SubID:        msg.SubID,
			SessionID:    msg.SessionID,
			LedgerGen:    msg.LedgerGen,
			AckLedgerSeq: msg.AckLedgerSeq,
		}
		if !s.sendControlOrKick(hostSink, fwd) {
			s.sendError(peer, "encode_error", "failed to forward ledger.ack", msg.SubID, msg.SessionID)
			return false
		}
		return true

	default:
		// Strict Batch 2A read-only enforcement: mirrors cannot send host-only control messages.
		s.sendError(peer, "forbidden_for_mirror", fmt.Sprintf("mirror role cannot send %q", msgType), "", "")
		return false
	}
}

func (s *Server) handleHostControl(peer *peerConn, msgType string, raw []byte) bool {
	switch msgType {
	case protocol.TypeHostRegister:
		var msg protocol.HostRegisterMsg
		if err := json.Unmarshal(raw, &msg); err != nil {
			s.sendError(peer, "invalid_host_register", err.Error(), "", "")
			return false
		}
		if err := s.reg.UpdateHostSessions(peer.ConnID(), msg.Sessions); err != nil {
			code := "host_register_rejected"
			if errors.Is(err, registry.ErrRosterTooLarge) {
				code = "roster_too_large"
			}
			s.sendError(peer, code, err.Error(), "", "")
			// Keep connection alive on roster_too_large so host can trim/paginate,
			// preserving the previous valid roster in registry.
			return errors.Is(err, registry.ErrRosterTooLarge)
		}
		return true

	case protocol.TypeSessionMeta:
		var msg protocol.SessionMetaMsg
		if err := json.Unmarshal(raw, &msg); err != nil {
			s.sendError(peer, "invalid_session_meta", err.Error(), "", "")
			return false
		}
		if err := s.reg.ApplyHostSessionMeta(peer.ConnID(), msg); err != nil {
			code := "session_meta_rejected"
			if errors.Is(err, registry.ErrRosterTooLarge) {
				code = "roster_too_large"
			}
			s.sendError(peer, code, err.Error(), "", msg.SessionID)
			return errors.Is(err, registry.ErrRosterTooLarge)
		}
		return true

	case protocol.TypeSyncPage:
		var msg protocol.SyncPageMsg
		if err := json.Unmarshal(raw, &msg); err != nil || msg.SubID == "" || msg.SessionID == "" {
			s.sendError(peer, "invalid_sync_page", "sync.page requires non-empty sub_id and session_id", msg.SubID, msg.SessionID)
			return false
		}
		mirrorSink, status := s.reg.LookupMirrorForHost(peer.ConnID(), msg.SubID, msg.SessionID)
		switch status {
		case registry.LookupFound:
			fwd := protocol.SyncPageMsg{
				V:                    protocol.ProtocolVersion,
				Type:                 protocol.TypeSyncPage,
				SubID:                msg.SubID,
				SessionID:            msg.SessionID,
				AuthorityNodeID:      msg.AuthorityNodeID,
				LedgerGen:            msg.LedgerGen,
				HaveFromSeq:          msg.HaveFromSeq,
				AsOfLedgerSeq:        msg.AsOfLedgerSeq,
				EventCount:           msg.EventCount,
				HasMore:              msg.HasMore,
				WorkspaceDisplayName: msg.WorkspaceDisplayName,
				Title:                msg.Title,
				Status:               msg.Status,
				LastActiveMs:         msg.LastActiveMs,
				DeletedAtMs:          msg.DeletedAtMs,
			}
			if !s.sendControlOrKick(mirrorSink, fwd) {
				s.sendError(peer, "encode_error", "sync.page exceeds 64 KiB control cap", msg.SubID, msg.SessionID)
				return false
			}
			return true
		case registry.LookupRevoked:
			// Late in-flight frame after mirror disconnect; drop quietly without disrupting host.
			return true
		default:
			s.sendError(peer, "subscription_mismatch", "sync.page sub_id/session_id mismatch", msg.SubID, msg.SessionID)
			return false
		}

	case protocol.TypeError:
		var msg protocol.ErrorMsg
		if err := json.Unmarshal(raw, &msg); err != nil || strings.TrimSpace(msg.Code) == "" {
			s.sendError(peer, "invalid_error", "error message requires non-empty code", "", "")
			return false
		}
		if msg.SubID != "" {
			if msg.SessionID == "" {
				s.sendError(peer, "invalid_error", "subscription-scoped error requires session_id", msg.SubID, "")
				return false
			}
			mirrorSink, status := s.reg.LookupMirrorForHost(peer.ConnID(), msg.SubID, msg.SessionID)
			switch status {
			case registry.LookupFound:
				fwd := protocol.ErrorMsg{
					V:         protocol.ProtocolVersion,
					Type:      protocol.TypeError,
					Code:      msg.Code,
					Message:   msg.Message,
					SubID:     msg.SubID,
					SessionID: msg.SessionID,
				}
				if !s.sendControlOrKick(mirrorSink, fwd) {
					s.sendError(peer, "encode_error", "error message exceeds 64 KiB control cap", msg.SubID, msg.SessionID)
					return false
				}
				return true
			case registry.LookupRevoked:
				return true
			default:
				s.sendError(peer, "subscription_mismatch", "error sub_id/session_id mismatch", msg.SubID, msg.SessionID)
				return false
			}
		}
		s.logger.Printf("host reported error conn_id=%d code=%s session_id=%s", peer.ConnID(), msg.Code, msg.SessionID)
		return true

	default:
		s.sendError(peer, "unsupported_host_control", fmt.Sprintf("host cannot send %q", msgType), "", "")
		return false
	}
}

func (s *Server) handleBinaryMessage(peer *peerConn, raw []byte) bool {
	if peer.Role() != protocol.RoleHost {
		s.sendError(peer, "forbidden_for_mirror", "mirror role cannot send binary data frames", "", "")
		return false
	}
	hdr, _, err := protocol.ParseBinaryFrame(raw)
	if err != nil {
		s.sendError(peer, "invalid_binary_frame", err.Error(), "", "")
		return false
	}

	mirrorSink, status := s.reg.LookupMirrorForHost(peer.ConnID(), hdr.SubID, hdr.SessionID)
	switch status {
	case registry.LookupFound:
		droppable := hdr.FrameType == protocol.FrameTypeLive
		if !mirrorSink.SendBinary(copyBytes(raw), droppable) && !droppable {
			// Slow subscriber overflowed durable queue: evict mirror asynchronously,
			// never blocking host read loop.
			mirrorSink.Kick("slow_subscriber_durable_overflow")
		}
		return true
	case registry.LookupRevoked:
		// Mirror already disconnected or session unregistered; drop late in-flight frame.
		return true
	default:
		s.sendError(peer, "subscription_mismatch", "binary frame sub_id/session_id mismatch", hdr.SubID, hdr.SessionID)
		return false
	}
}

func (s *Server) sendControlOrKick(target registry.PeerSink, msg any) bool {
	raw, err := protocol.EncodeControl(msg)
	if err != nil {
		s.logger.Printf("control encode failed target_conn_id=%d err=%v", target.ConnID(), err)
		return false
	}
	if !target.SendControl(raw) {
		target.Kick("slow_peer_control_overflow")
	}
	return true
}

func (s *Server) sendError(target registry.PeerSink, code, message, subID, sessionID string) {
	_ = s.sendControlOrKick(target, protocol.ErrorMsg{
		V:         protocol.ProtocolVersion,
		Type:      protocol.TypeError,
		Code:      code,
		Message:   message,
		SubID:     subID,
		SessionID: sessionID,
	})
}

type outboundFrame struct {
	msgType websocket.MessageType
	payload []byte
}

type peerConn struct {
	connID     uint64
	nodeID     string
	role       protocol.Role
	conn       *websocket.Conn
	cancel     context.CancelFunc
	reliableCh chan outboundFrame
	liveCh     chan []byte
	kickOnce   sync.Once
}

func newPeerConn(connID uint64, nodeID string, role protocol.Role, conn *websocket.Conn, cancel context.CancelFunc) *peerConn {
	return &peerConn{
		connID:     connID,
		nodeID:     nodeID,
		role:       role,
		conn:       conn,
		cancel:     cancel,
		reliableCh: make(chan outboundFrame, reliableQueueCapacity),
		liveCh:     make(chan []byte, liveQueueCapacity),
	}
}

func (p *peerConn) ConnID() uint64      { return p.connID }
func (p *peerConn) NodeID() string      { return p.nodeID }
func (p *peerConn) Role() protocol.Role { return p.role }

func (p *peerConn) SendControl(payload []byte) bool {
	select {
	case p.reliableCh <- outboundFrame{msgType: websocket.MessageText, payload: payload}:
		return true
	default:
		return false
	}
}

func (p *peerConn) SendBinary(payload []byte, droppable bool) bool {
	if droppable {
		select {
		case p.liveCh <- payload:
		default:
			// Ephemeral live_event drops immediately under backpressure.
		}
		return true
	}
	select {
	case p.reliableCh <- outboundFrame{msgType: websocket.MessageBinary, payload: payload}:
		return true
	default:
		return false
	}
}

// Kick tears down a stalled or superseded peer without ever blocking the caller.
func (p *peerConn) Kick(_ string) {
	p.kickOnce.Do(func() {
		p.cancel()
		go func() {
			_ = p.conn.CloseNow()
		}()
	})
}

func (p *peerConn) writeLoop(ctx context.Context) {
	defer func() {
		p.Kick("write_loop_exit")
	}()
	for {
		// Prioritize reliable control/durable frames over droppable live_event frames.
		select {
		case <-ctx.Done():
			return
		case frame := <-p.reliableCh:
			if !p.writeOne(ctx, frame.msgType, frame.payload) {
				return
			}
			continue
		default:
		}

		select {
		case <-ctx.Done():
			return
		case frame := <-p.reliableCh:
			if !p.writeOne(ctx, frame.msgType, frame.payload) {
				return
			}
		case live := <-p.liveCh:
			if !p.writeOne(ctx, websocket.MessageBinary, live) {
				return
			}
		}
	}
}

func (p *peerConn) writeOne(parent context.Context, msgType websocket.MessageType, payload []byte) bool {
	wctx, cancel := context.WithTimeout(parent, writeTimeout)
	defer cancel()
	return p.conn.Write(wctx, msgType, payload) == nil
}

func copyBytes(src []byte) []byte {
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}
