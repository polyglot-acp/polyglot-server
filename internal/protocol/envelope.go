package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ProtocolVersion is the current wire version of Polyglot Node/Hub Protocol v1.
// Matches `polyglot-acpd/spec/hub-protocol-v1.schema.json`.
const ProtocolVersion = 1

// Canonical Hub Protocol v1 message types aligned with `polyglot-acpd/spec/hub-protocol-v1.schema.json`,
// plus short C2C Milestone 1 aliases accepted identically by the Hub router.
const (
	TypeAck   = "ack"
	TypeError = "error"

	TypeNodeRegister     = "node.register"
	TypeNodeHeartbeat    = "node.heartbeat"
	TypeNodeInventory    = "node.inventory"
	TypeNodePresence     = "node.presence"
	TypeNodeSessionsList = "node.sessions.list"
	TypeNodeSkillsList   = "node.skills.list"
	TypeNodeFileRead     = "node.file.read"
	TypeNodeFileWrite    = "node.file.write"
	// TypeNodeFileStreamPull instructs a target Node to upload raw file bytes to the Hub's HTTP file-stream endpoint.
	TypeNodeFileStreamPull = "node.file.stream.pull"
	// TypeNodeFileStreamError reports a Node-side error for a pending HTTP file stream before streaming starts.
	TypeNodeFileStreamError    = "node.file.stream.error"
	TypeNodeFileTransferInit   = "node.file.transfer.init"
	TypeNodeFileTransferChunk  = "node.file.transfer.chunk"
	TypeNodeFileTransferCommit = "node.file.transfer.commit"
	TypeNodeFileTransferAbort  = "node.file.transfer.abort"
	TypeNodeMcpCall            = "node.mcp.call"

	TypeSessionCreate                = "session.create"
	TypeSessionHydrate               = "session.hydrate"
	TypeSessionList                  = "session.list"
	TypeSessionListResult            = "session.list.result"
	TypeSessionUpdate                = "session.update"
	TypeSessionConfigSet             = "session.config.set"
	TypeSessionSwitchProvider        = "session.switch_provider"
	TypeSessionCompact               = "session.compact"
	TypeSessionBackgroundTaskCancel  = "session.background_task.cancel"
	TypeSessionShell                 = "session.shell"
	TypeShellHighlight               = "shell.highlight"
	TypeShellComplete                = "shell.complete"
	TypeSessionSubscribe             = "session.subscribe"
	TypeSessionUnsubscribe           = "session.unsubscribe"
	TypeSessionEntriesPage           = "session.entries.page"
	TypeSessionEntriesPageResult     = "session.entries.page.result"
	TypeSessionEntryDetailGet        = "session.entry.detail.get"
	TypeSessionEntryDetailResult     = "session.entry.detail.result"
	TypeSessionDiffsRead             = "session.diffs.read"
	TypeSessionDiffsResult           = "session.diffs.result"
	TypeSessionSnapshot              = "session.snapshot"
	TypeSessionDelta                 = "session.delta"
	TypeSessionSearch                = "session.search"
	TypeSessionSearchResult          = "session.search.result"
	TypeSessionMainlineReset         = "session.mainline.reset"
	TypeSessionMainlineResetResult   = "session.mainline.reset.result"
	TypeSessionMainlineUndoReset     = "session.mainline.undo_reset"
	TypeSessionBranchDispose         = "session.branch.dispose"
	TypeSessionBranchDisposed        = "session.branch.disposed"
	TypeSessionBranchBroadcast       = "session.branch.broadcast"
	TypeSessionBranchBroadcastResult = "session.branch.broadcast.result"
	TypeSessionBranchFork            = "session.branch.fork"
	TypeSessionBranchLand            = "session.branch.land"
	TypeSessionBranchLandResult      = "session.branch.land.result"
	TypeSessionBranchLandBatch       = "session.branch.land_batch"
	TypeSessionBranchLandBatchResult = "session.branch.land_batch.result"
	TypeSessionBranchCancel          = "session.branch.cancel"
	TypeSessionBranchPrune           = "session.branch.prune"
	TypeSessionBranchPeek            = "session.branch.peek"
	TypeSessionBranchPeekResult      = "session.branch.peek.result"
	TypeSessionBranchSend            = "session.branch.send"
	TypeSessionBranchUpdate          = "session.branch.update"
	TypeSessionBranchRestore         = "session.branch.restore"

	// Prompt delivery: canonical `prompt.send` and M1 alias `session.prompt`.
	TypePromptSend         = "prompt.send"
	TypePromptCancel       = "prompt.cancel"
	TypePromptQueueControl = "prompt.queue.control"
	TypeSessionPrompt      = "session.prompt"

	// Approval arbitration: canonical `approval.requested`/`approval.decide`/`approval.resolved`
	// and M1 aliases `approval.request`/`approval.decision`.
	TypeApprovalRequested = "approval.requested"
	TypeApprovalRequest   = "approval.request"
	TypeApprovalDecide    = "approval.decide"
	TypeApprovalDecision  = "approval.decision"
	TypeApprovalResolved  = "approval.resolved"

	// Cross-device orchestration: canonical `orchestration.send_to_session` and M1 alias `session.dispatch`.
	TypeSendToSession               = "orchestration.send_to_session"
	TypeSendToSessionResult         = "orchestration.send_to_session.result"
	TypeOrchestrationChildCompleted = "orchestration.child_completed"
	TypeSessionDispatch             = "session.dispatch"

	// Lifecycle hook Host RPC (ADR 0008): blocking protocol-boundary callbacks between acpd-core and Host.
	TypeHostHookInvoke = "host.hook.invoke"
	TypeHostHookResult = "host.hook.result"

	// Unified Knowledge & Session Taxonomy C2C Relay (ADR 0016): stateless tenant-isolated forwarding.
	TypeKnowledgeSnapshotReq    = "knowledge.snapshot.req"
	TypeKnowledgeSnapshotRes    = "knowledge.snapshot.res"
	TypeKnowledgePatchesReq     = "knowledge.patches.req"
	TypeKnowledgePatchesRes     = "knowledge.patches.res"
	TypeKnowledgePatchCommitReq = "knowledge.patch.commit.req"
	TypeKnowledgePatchCommitRes = "knowledge.patch.commit.res"
	TypeKnowledgeChanged        = "knowledge.changed"
)

var (
	// ErrUnsupportedVersion is returned when an incoming envelope declares an unsupported protocol version.
	ErrUnsupportedVersion = errors.New("unsupported protocol version")
	// ErrEmptyType is returned when an incoming envelope omits its message type.
	ErrEmptyType = errors.New("missing envelope type")
)

// Envelope is the versioned outer wire frame exchanged over WebSocket between
// Nodes, polyglot-server (Hub), and Clients.
// Mirrors the root schema in `polyglot-acpd/spec/hub-protocol-v1.schema.json`.
type Envelope struct {
	Version       int             `json:"version"`
	ID            string          `json:"id"`
	Type          string          `json:"type"`
	Timestamp     time.Time       `json:"timestamp"`
	NodeID        string          `json:"nodeId,omitempty"`
	CorrelationID string          `json:"correlationId,omitempty"`
	Payload       json.RawMessage `json:"payload"`
}

// Validate verifies structural invariants on an incoming Envelope.
func (e Envelope) Validate() error {
	if e.Version != 0 && e.Version != ProtocolVersion {
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, e.Version)
	}
	if e.Type == "" {
		return ErrEmptyType
	}
	return nil
}

// NewEnvelope marshals payload into a versioned Envelope stamped with a generated ID
// and current UTC timestamp.
func NewEnvelope(msgType string, payload any) (Envelope, error) {
	raw := json.RawMessage(`{}`)
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return Envelope{}, fmt.Errorf("marshal payload for %s: %w", msgType, err)
		}
		raw = b
	}
	return Envelope{
		Version:   ProtocolVersion,
		ID:        NewMessageID(),
		Type:      msgType,
		Timestamp: time.Now().UTC(),
		Payload:   raw,
	}, nil
}

// DecodePayload unmarshals an Envelope's JSON payload into T.
func DecodePayload[T any](env Envelope) (T, error) {
	var zero T
	if len(env.Payload) == 0 {
		return zero, fmt.Errorf("missing payload for %s", env.Type)
	}
	var out T
	if err := json.Unmarshal(env.Payload, &out); err != nil {
		return zero, fmt.Errorf("decode %s payload: %w", env.Type, err)
	}
	return out, nil
}

// NewAckEnvelope constructs a protocol ack Envelope correlated to correlationID.
func NewAckEnvelope(correlationID, nodeID, detail string) Envelope {
	env, _ := NewEnvelope(TypeAck, AckPayload{
		OK:     true,
		Detail: detail,
	})
	env.CorrelationID = correlationID
	env.NodeID = nodeID
	return env
}

// NewErrorEnvelope constructs a protocol error Envelope correlated to correlationID.
func NewErrorEnvelope(correlationID, code, message string) Envelope {
	env, _ := NewEnvelope(TypeError, ErrorPayload{
		Code:    code,
		Message: message,
	})
	env.CorrelationID = correlationID
	return env
}

// NewMessageID generates a short random message ID for envelopes.
func NewMessageID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("msg_%d", time.Now().UTC().UnixNano())
	}
	return "msg_" + hex.EncodeToString(b[:])
}
