package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// ProtocolVersion is the LAN Transport v1 wire version.
	ProtocolVersion = 1

	// MaxControlMessageBytes bounds UTF-8 JSON control messages per docs/lan-transport-v1.md.
	MaxControlMessageBytes = 64 * 1024

	// MaxWebSocketMessageBytes matches the unified 1 MiB v2.1 envelope budget.
	MaxWebSocketMessageBytes = 1 << 20

	// MaxChunkPayloadBytes caps a single outer-framed chunk so a full 1 MiB
	// v2.1 envelope splits cleanly into at most 2 binary WebSocket messages.
	MaxChunkPayloadBytes = 960 * 1024

	// MaxChunkTotal is the hard protocol upper bound on chunks per envelope.
	MaxChunkTotal = 4

	// BinaryMagic identifies Yingzao LAN outer binary frames ('Y').
	BinaryMagic byte = 0x59

	// BinaryHeaderFixedBytes is the fixed 16-byte prefix before sub_id/session_id.
	BinaryHeaderFixedBytes = 16

	FrameTypeDurable byte = 1
	FrameTypeLive    byte = 2
)

// Role represents the token-derived immutable role bound to a WebSocket connection.
type Role string

const (
	RoleHost   Role = "host"
	RoleMirror Role = "mirror"
)

// ControlType enumerates LAN Transport v1 control message types.
const (
	TypeAuth         = "auth"
	TypeAuthOK       = "auth.ok"
	TypeHostRegister = "host.register"
	TypePeerStatus   = "peer.status"
	TypeSubscribe    = "subscribe"
	TypeSubscribeOK  = "subscribe.ok"
	TypeUnsubscribe  = "unsubscribe"
	TypeSubClosed    = "sub.closed"
	TypeSyncPull     = "sync.pull"
	TypeSyncPage     = "sync.page"
	TypeSessionMeta  = "session.meta"
	TypeLedgerAck    = "ledger.ack"
	TypeError        = "error"
)

// ControlEnvelope peeks at the version and type of any JSON control message.
type ControlEnvelope struct {
	V    int    `json:"v"`
	Type string `json:"type"`
}

// ParseControlEnvelope validates size, version, and non-empty message type.
func ParseControlEnvelope(raw []byte) (ControlEnvelope, error) {
	if len(raw) == 0 {
		return ControlEnvelope{}, errors.New("empty control message")
	}
	if len(raw) > MaxControlMessageBytes {
		return ControlEnvelope{}, fmt.Errorf("control message exceeds %d bytes", MaxControlMessageBytes)
	}
	var env ControlEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return ControlEnvelope{}, fmt.Errorf("invalid control JSON: %w", err)
	}
	if env.V != ProtocolVersion {
		return ControlEnvelope{}, fmt.Errorf("unsupported protocol version %d", env.V)
	}
	if env.Type == "" {
		return ControlEnvelope{}, errors.New("missing control message type")
	}
	return env, nil
}

// EncodeControl marshals a control message and enforces the 64 KiB control cap.
func EncodeControl(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxControlMessageBytes {
		return nil, fmt.Errorf("encoded control message exceeds %d bytes", MaxControlMessageBytes)
	}
	return raw, nil
}

// AuthMsg is sent as the first control frame by any client.
// Role is NEVER taken from this message; it is derived strictly from the HTTP bearer token.
type AuthMsg struct {
	V      int    `json:"v"`
	Type   string `json:"type"`
	NodeID string `json:"node_id"`
}

// AuthOKMsg confirms connection identity and token-derived role.
type AuthOKMsg struct {
	V            int    `json:"v"`
	Type         string `json:"type"`
	NodeID       string `json:"node_id"`
	Role         Role   `json:"role"`
	ServerTimeMs int64  `json:"server_time_ms"`
}

// SessionSummary carries sanitized session metadata announced by a Host.
// WorkspaceDisplayName MUST NEVER contain raw host absolute paths.
type SessionSummary struct {
	SessionID            string `json:"session_id"`
	AuthorityNodeID      string `json:"authority_node_id"`
	LedgerGen            string `json:"ledger_gen"`
	AsOfLedgerSeq        int64  `json:"as_of_ledger_seq"`
	WorkspaceDisplayName string `json:"workspace_display_name"`
	Title                string `json:"title"`
	ProviderID           string `json:"provider_id"`
	Status               string `json:"status"`
	CreatedAtMs          int64  `json:"created_at_ms"`
	LastActiveMs         int64  `json:"last_active_ms"`
	DeletedAtMs          *int64 `json:"deleted_at_ms"`
}

// HostRegisterMsg publishes the active Host's sanitized session roster.
type HostRegisterMsg struct {
	V        int              `json:"v"`
	Type     string           `json:"type"`
	Sessions []SessionSummary `json:"sessions"`
}

// PeerStatusMsg broadcasts Host online/offline state and authorized sessions to Mirrors.
type PeerStatusMsg struct {
	V          int              `json:"v"`
	Type       string           `json:"type"`
	HostNodeID string           `json:"host_node_id"`
	Online     bool             `json:"online"`
	Sessions   []SessionSummary `json:"sessions"`
}

// SubscribeMsg initiates a Mirror subscription. Relay mints SubID before forwarding to Host.
type SubscribeMsg struct {
	V              int    `json:"v"`
	Type           string `json:"type"`
	SubID          string `json:"sub_id,omitempty"`
	SessionID      string `json:"session_id"`
	AfterLedgerSeq int64  `json:"after_ledger_seq"`
	KnownLedgerGen string `json:"known_ledger_gen"`
}

// SubscribeOKMsg returns the Relay-minted monotonically unique SubID to the subscribing Mirror.
type SubscribeOKMsg struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	SubID     string `json:"sub_id"`
	SessionID string `json:"session_id"`
}

// UnsubscribeMsg cancels an active subscription.
type UnsubscribeMsg struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	SubID     string `json:"sub_id"`
	SessionID string `json:"session_id"`
}

// SubClosedMsg notifies a Mirror that its subscription was revoked (Host offline or session dropped).
type SubClosedMsg struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	SubID     string `json:"sub_id"`
	SessionID string `json:"session_id"`
	Reason    string `json:"reason"`
}

// SyncPullMsg requests the next ordered catch-up slice from Host.
type SyncPullMsg struct {
	V              int    `json:"v"`
	Type           string `json:"type"`
	SubID          string `json:"sub_id"`
	SessionID      string `json:"session_id"`
	LedgerGen      string `json:"ledger_gen"`
	AfterLedgerSeq int64  `json:"after_ledger_seq"`
	Limit          int    `json:"limit"`
}

// SyncPageMsg is the authoritative page header sent strictly before EventCount logical envelopes.
type SyncPageMsg struct {
	V                    int    `json:"v"`
	Type                 string `json:"type"`
	SubID                string `json:"sub_id"`
	SessionID            string `json:"session_id"`
	AuthorityNodeID      string `json:"authority_node_id"`
	LedgerGen            string `json:"ledger_gen"`
	HaveFromSeq          int64  `json:"have_from_seq"`
	AsOfLedgerSeq        int64  `json:"as_of_ledger_seq"`
	EventCount           int    `json:"event_count"`
	HasMore              bool   `json:"has_more"`
	WorkspaceDisplayName string `json:"workspace_display_name"`
	Title                string `json:"title"`
	Status               string `json:"status"`
	LastActiveMs         int64  `json:"last_active_ms"`
	DeletedAtMs          *int64 `json:"deleted_at_ms"`
}

// SessionMetaMsg broadcasts non-seq metadata mutations (rename, soft-delete, crash reconcile).
type SessionMetaMsg struct {
	V                    int    `json:"v"`
	Type                 string `json:"type"`
	SessionID            string `json:"session_id"`
	AuthorityNodeID      string `json:"authority_node_id"`
	LedgerGen            string `json:"ledger_gen"`
	AsOfLedgerSeq        int64  `json:"as_of_ledger_seq"`
	WorkspaceDisplayName string `json:"workspace_display_name"`
	Title                string `json:"title"`
	Status               string `json:"status"`
	LastActiveMs         int64  `json:"last_active_ms"`
	DeletedAtMs          *int64 `json:"deleted_at_ms"`
}

// LedgerAckMsg confirms SQLite mirror persistence up to AckLedgerSeq.
type LedgerAckMsg struct {
	V            int    `json:"v"`
	Type         string `json:"type"`
	SubID        string `json:"sub_id"`
	SessionID    string `json:"session_id"`
	LedgerGen    string `json:"ledger_gen"`
	AckLedgerSeq int64  `json:"ack_ledger_seq"`
}

// ErrorMsg conveys a structured non-sensitive protocol rejection.
// When sent by Host for a specific subscription failure, SubID and SessionID
// route the termination notice exclusively to that bound Mirror.
type ErrorMsg struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	SubID     string `json:"sub_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
}

// BinaryFrameHeader models the outer LAN binary transport header defined in docs/lan-transport-v1.md.
type BinaryFrameHeader struct {
	FrameType  byte
	Flags      byte
	ChunkIdx   uint16
	ChunkTotal uint16
	TransferID uint32
	SubID      string
	SessionID  string
}

// ParseBinaryFrame validates an outer binary transport message without decoding
// or mutating the opaque inner v2.1 envelope bytes.
func ParseBinaryFrame(raw []byte) (BinaryFrameHeader, []byte, error) {
	if len(raw) < BinaryHeaderFixedBytes {
		return BinaryFrameHeader{}, nil, errors.New("binary frame shorter than 16-byte header")
	}
	if len(raw) > MaxWebSocketMessageBytes {
		return BinaryFrameHeader{}, nil, fmt.Errorf("binary frame exceeds %d bytes", MaxWebSocketMessageBytes)
	}
	if raw[0] != BinaryMagic {
		return BinaryFrameHeader{}, nil, fmt.Errorf("invalid binary magic 0x%02x", raw[0])
	}
	if raw[1] != ProtocolVersion {
		return BinaryFrameHeader{}, nil, fmt.Errorf("unsupported binary version %d", raw[1])
	}
	frameType := raw[2]
	if frameType != FrameTypeDurable && frameType != FrameTypeLive {
		return BinaryFrameHeader{}, nil, fmt.Errorf("invalid binary frame_type %d", frameType)
	}
	flags := raw[3]
	if flags != 0 {
		return BinaryFrameHeader{}, nil, fmt.Errorf("unsupported binary flags 0x%02x", flags)
	}
	chunkIdx := binary.BigEndian.Uint16(raw[4:6])
	chunkTotal := binary.BigEndian.Uint16(raw[6:8])
	transferID := binary.BigEndian.Uint32(raw[8:12])
	subIDLen := int(binary.BigEndian.Uint16(raw[12:14]))
	sidLen := int(binary.BigEndian.Uint16(raw[14:16]))

	if chunkTotal < 1 || chunkTotal > MaxChunkTotal {
		return BinaryFrameHeader{}, nil, fmt.Errorf("chunk_total %d out of bounds [1..%d]", chunkTotal, MaxChunkTotal)
	}
	if chunkIdx >= chunkTotal {
		return BinaryFrameHeader{}, nil, fmt.Errorf("chunk_idx %d >= chunk_total %d", chunkIdx, chunkTotal)
	}
	if frameType == FrameTypeLive && (chunkTotal != 1 || chunkIdx != 0) {
		return BinaryFrameHeader{}, nil, errors.New("live_event must be unchunked (chunk_total == 1, chunk_idx == 0)")
	}
	if subIDLen == 0 || sidLen == 0 {
		return BinaryFrameHeader{}, nil, errors.New("binary frame requires non-empty sub_id and session_id")
	}

	payloadStart := BinaryHeaderFixedBytes + subIDLen + sidLen
	if payloadStart > len(raw) {
		return BinaryFrameHeader{}, nil, errors.New("binary frame truncated before payload")
	}
	chunkBytes := raw[payloadStart:]
	if len(chunkBytes) == 0 {
		return BinaryFrameHeader{}, nil, errors.New("binary frame chunk payload cannot be empty")
	}
	if len(chunkBytes) > MaxChunkPayloadBytes {
		return BinaryFrameHeader{}, nil, fmt.Errorf("chunk payload %d exceeds %d bytes", len(chunkBytes), MaxChunkPayloadBytes)
	}

	hdr := BinaryFrameHeader{
		FrameType:  frameType,
		Flags:      flags,
		ChunkIdx:   chunkIdx,
		ChunkTotal: chunkTotal,
		TransferID: transferID,
		SubID:      string(raw[BinaryHeaderFixedBytes : BinaryHeaderFixedBytes+subIDLen]),
		SessionID:  string(raw[BinaryHeaderFixedBytes+subIDLen : payloadStart]),
	}
	return hdr, chunkBytes, nil
}

// EncodeBinaryFrame builds a validated outer binary transport message.
func EncodeBinaryFrame(hdr BinaryFrameHeader, chunkBytes []byte) ([]byte, error) {
	if hdr.FrameType != FrameTypeDurable && hdr.FrameType != FrameTypeLive {
		return nil, fmt.Errorf("invalid frame_type %d", hdr.FrameType)
	}
	if hdr.Flags != 0 {
		return nil, fmt.Errorf("unsupported flags 0x%02x", hdr.Flags)
	}
	if hdr.ChunkTotal < 1 || hdr.ChunkTotal > MaxChunkTotal {
		return nil, fmt.Errorf("chunk_total %d out of bounds [1..%d]", hdr.ChunkTotal, MaxChunkTotal)
	}
	if hdr.ChunkIdx >= hdr.ChunkTotal {
		return nil, fmt.Errorf("chunk_idx %d >= chunk_total %d", hdr.ChunkIdx, hdr.ChunkTotal)
	}
	if hdr.FrameType == FrameTypeLive && (hdr.ChunkTotal != 1 || hdr.ChunkIdx != 0) {
		return nil, errors.New("live_event must be unchunked")
	}
	if hdr.SubID == "" || hdr.SessionID == "" {
		return nil, errors.New("sub_id and session_id must be non-empty")
	}
	if len(hdr.SubID) > 0xFFFF || len(hdr.SessionID) > 0xFFFF {
		return nil, errors.New("sub_id or session_id exceeds uint16 length")
	}
	if len(chunkBytes) == 0 || len(chunkBytes) > MaxChunkPayloadBytes {
		return nil, fmt.Errorf("chunk payload length %d out of bounds [1..%d]", len(chunkBytes), MaxChunkPayloadBytes)
	}
	totalLen := BinaryHeaderFixedBytes + len(hdr.SubID) + len(hdr.SessionID) + len(chunkBytes)
	if totalLen > MaxWebSocketMessageBytes {
		return nil, fmt.Errorf("encoded binary frame %d exceeds %d bytes", totalLen, MaxWebSocketMessageBytes)
	}

	out := make([]byte, totalLen)
	out[0] = BinaryMagic
	out[1] = ProtocolVersion
	out[2] = hdr.FrameType
	out[3] = hdr.Flags
	binary.BigEndian.PutUint16(out[4:6], hdr.ChunkIdx)
	binary.BigEndian.PutUint16(out[6:8], hdr.ChunkTotal)
	binary.BigEndian.PutUint32(out[8:12], hdr.TransferID)
	binary.BigEndian.PutUint16(out[12:14], uint16(len(hdr.SubID)))
	binary.BigEndian.PutUint16(out[14:16], uint16(len(hdr.SessionID)))
	copy(out[BinaryHeaderFixedBytes:], hdr.SubID)
	copy(out[BinaryHeaderFixedBytes+len(hdr.SubID):], hdr.SessionID)
	copy(out[BinaryHeaderFixedBytes+len(hdr.SubID)+len(hdr.SessionID):], chunkBytes)
	return out, nil
}
