package protocol

import (
	"encoding/json"
	"time"
)

// AckPayload confirms receipt/processing of a correlated request envelope.
type AckPayload struct {
	OK      bool            `json:"ok"`
	Detail  string          `json:"detail,omitempty"`
	Session *SessionSummary `json:"session,omitempty"`
}

// ErrorPayload conveys a structured protocol error over the WebSocket stream.
type ErrorPayload struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	Retryable bool           `json:"retryable,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// NodeRegisterPayload mirrors NodeRegister in hub-protocol-v1.schema.json.
// Nodes may optionally include initial Projects/Sessions in registration or publish them via node.inventory.
type NodeRegisterPayload struct {
	NodeID              string            `json:"nodeId"`
	Name                string            `json:"name"`
	Kind                string            `json:"kind,omitempty"` // "desktop" | "acpd_daemon"
	Platform            string            `json:"platform,omitempty"`
	Arch                string            `json:"arch,omitempty"`
	Hostname            string            `json:"hostname,omitempty"`
	AppVersion          string            `json:"appVersion,omitempty"`
	ProtocolVersion     int               `json:"protocolVersion,omitempty"`
	Capabilities        *NodeCapabilities `json:"capabilities,omitempty"`
	Agents              []AgentDescriptor `json:"agents,omitempty"`
	ActiveWorkspacePath *string           `json:"activeWorkspacePath,omitempty"`
	ActiveSessionID     *string           `json:"activeSessionId,omitempty"`
	Projects            []ProjectSummary  `json:"projects,omitempty"`
	Sessions            []SessionSummary  `json:"sessions,omitempty"`
	TotalSessionCount   *int              `json:"totalSessionCount,omitempty"`
	HasMoreSessions     bool              `json:"hasMoreSessions,omitempty"`
}

// NodeHeartbeatPayload mirrors NodeHeartbeat in hub-protocol-v1.schema.json.
type NodeHeartbeatPayload struct {
	NodeID               string `json:"nodeId,omitempty"`
	Status               string `json:"status,omitempty"` // "online" | "degraded" | "draining"
	UptimeSeconds        int64  `json:"uptimeSeconds,omitempty"`
	ActiveSessionCount   int    `json:"activeSessionCount,omitempty"`
	RunningSessionCount  int    `json:"runningSessionCount,omitempty"`
	PendingApprovalCount int    `json:"pendingApprovalCount,omitempty"`
	RSSBytes             uint64 `json:"rssBytes,omitempty"`
}

// NodeInventoryPayload mirrors NodeInventory in hub-protocol-v1.schema.json.
type NodeInventoryPayload struct {
	NodeID              string            `json:"nodeId"`
	ActiveWorkspacePath *string           `json:"activeWorkspacePath,omitempty"`
	ActiveSessionID     *string           `json:"activeSessionId,omitempty"`
	Projects            []ProjectSummary  `json:"projects"`
	Sessions            []SessionSummary  `json:"sessions"`
	TotalSessionCount   *int              `json:"totalSessionCount,omitempty"`
	HasMoreSessions     bool              `json:"hasMoreSessions,omitempty"`
	Agents              []AgentDescriptor `json:"agents,omitempty"`
}

// NodePresenceEntry mirrors NodePresenceEntry in hub-protocol-v1.schema.json.
type NodePresenceEntry struct {
	NodeID               string    `json:"nodeId"`
	Name                 string    `json:"name"`
	Kind                 string    `json:"kind"`
	Platform             string    `json:"platform,omitempty"`
	Online               bool      `json:"online"`
	LastSeenAt           time.Time `json:"lastSeenAt"`
	ActiveSessionCount   int       `json:"activeSessionCount"`
	RunningSessionCount  int       `json:"runningSessionCount"`
	PendingApprovalCount int       `json:"pendingApprovalCount"`
}

// NodePresencePayload mirrors NodePresenceEvent in hub-protocol-v1.schema.json.
type NodePresencePayload struct {
	Nodes []NodePresenceEntry `json:"nodes"`
}

// SessionSubscribePayload attaches a Client connection to a Node's live session stream.
type SessionSubscribePayload struct {
	NodeID          string `json:"nodeId,omitempty"`
	SessionID       string `json:"sessionId"`
	FromSeq         *int64 `json:"fromSeq,omitempty"`
	TailLimit       *int   `json:"tailLimit,omitempty"`
	IncludeThoughts *bool  `json:"includeThoughts,omitempty"`
}

// SessionEntriesPagePayload requests an older page of transcript entries before a cursor seq.
type SessionEntriesPagePayload struct {
	NodeID    string `json:"nodeId,omitempty"`
	SessionID string `json:"sessionId"`
	BeforeSeq *int   `json:"beforeSeq,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

// NodeSessionsListPayload requests a paginated slice of historical sessions from a Node's SQLite store.
type NodeSessionsListPayload struct {
	NodeID    string  `json:"nodeId,omitempty"`
	Limit     int     `json:"limit,omitempty"`
	Offset    int     `json:"offset,omitempty"`
	ProjectID *string `json:"projectId,omitempty"`
	Query     *string `json:"query,omitempty"`
}

// SessionUnsubscribePayload detaches a Client connection from a Node's session stream.
type SessionUnsubscribePayload struct {
	NodeID    string `json:"nodeId,omitempty"`
	SessionID string `json:"sessionId"`
}

// SessionCreatePayload mirrors SessionCreateRequest in hub-protocol-v1.schema.json.
type SessionCreatePayload struct {
	NodeID                string             `json:"nodeId,omitempty"`
	ProjectID             *string            `json:"projectId,omitempty"`
	WorkspacePath         *string            `json:"workspacePath,omitempty"`
	AgentID               *string            `json:"agentId,omitempty"`
	Title                 *string            `json:"title,omitempty"`
	ModelID               *string            `json:"modelId,omitempty"`
	ThoughtLevel          *string            `json:"thoughtLevel,omitempty"`
	ModeID                *string            `json:"modeId,omitempty"`
	Select                bool               `json:"select,omitempty"`
	CreateFolderIfMissing bool               `json:"createFolderIfMissing,omitempty"`
	CompactionPolicy      *CompactionPolicy  `json:"compactionPolicy,omitempty"`
	HookSubscriptions     []HookSubscription `json:"hookSubscriptions,omitempty"`
}

// SessionUpdatePayload mirrors SessionUpdateRequest in hub-protocol-v1.schema.json.
// HookSubscriptions is a pointer to a slice so explicit empty `hookSubscriptions: []`
// clears subscriptions on acpd-core instead of being stripped by omitempty.
type SessionUpdatePayload struct {
	NodeID            string              `json:"nodeId,omitempty"`
	SessionID         string              `json:"sessionId"`
	Title             *string             `json:"title,omitempty"`
	Pinned            *bool               `json:"pinned,omitempty"`
	WorkspacePath     *string             `json:"workspacePath,omitempty"`
	Select            *bool               `json:"select,omitempty"`
	CompactionPolicy  *CompactionPolicy   `json:"compactionPolicy,omitempty"`
	HookSubscriptions *[]HookSubscription `json:"hookSubscriptions,omitempty"`
}

// SessionConfigSetPayload mirrors SessionConfigSetRequest in hub-protocol-v1.schema.json.
type SessionConfigSetPayload struct {
	NodeID    string `json:"nodeId,omitempty"`
	SessionID string `json:"sessionId"`
	ConfigID  string `json:"configId"`
	Value     string `json:"value"`
}

// SessionSwitchProviderPayload requests an in-thread ACP provider handoff on a remote Node.
type SessionSwitchProviderPayload struct {
	NodeID             string  `json:"nodeId,omitempty"`
	SessionID          string  `json:"sessionId"`
	TargetAgentID      string  `json:"targetAgentId"`
	TargetModelID      *string `json:"targetModelId,omitempty"`
	TargetThoughtLevel *string `json:"targetThoughtLevel,omitempty"`
	TargetModeID       *string `json:"targetModeId,omitempty"`
	SummaryNote        *string           `json:"summaryNote,omitempty"`
	CompactionPolicy   *CompactionPolicy `json:"compactionPolicy,omitempty"`
}

// SessionCompactPayload mirrors SessionCompactRequest in hub-protocol-v1.schema.json (ADR 0004).
type SessionCompactPayload struct {
	NodeID       string  `json:"nodeId,omitempty"`
	SessionID    string  `json:"sessionId"`
	Instructions *string `json:"instructions,omitempty"`
	Trigger      *string `json:"trigger,omitempty"`
}

// TranscriptDeltaOp mirrors TranscriptDeltaOp variants in hub-protocol-v1.schema.json.
// Additional fields are preserved cleanly via json.RawMessage / typed properties without raw ACP coupling.
type TranscriptDeltaOp struct {
	Op                  string           `json:"op"` // "entry_append" | "text_append" | "entry_finalize" | "tool_call_patch" | "plan_replace" | "status_update" | ...
	Entry               *TranscriptEntry `json:"entry,omitempty"`
	EntryID             string           `json:"entryId,omitempty"`
	Field               string           `json:"field,omitempty"`
	Delta               string           `json:"delta,omitempty"`
	IsStreaming         *bool            `json:"isStreaming,omitempty"`
	ToolCallID          string           `json:"toolCallId,omitempty"`
	Title               string           `json:"title,omitempty"`
	Kind                string           `json:"kind,omitempty"`
	Status              string           `json:"status,omitempty"`
	ActivityState       string           `json:"activityState,omitempty"`
	Entries             []PlanEntry      `json:"entries,omitempty"`
	Usage               *SessionUsage    `json:"usage,omitempty"`
	TerminalOutputDelta string           `json:"terminalOutputDelta,omitempty"`
	Phase               string               `json:"phase,omitempty"`
	BufferedPrompts     json.RawMessage      `json:"bufferedPrompts,omitempty"`
	Tasks               json.RawMessage      `json:"tasks,omitempty"`
	AnchorEntryID       string               `json:"anchorEntryId,omitempty"`
	PreviousEpoch       *int64               `json:"previousEpoch,omitempty"`
	MainlineEpoch       *int64               `json:"mainlineEpoch,omitempty"`
	RestoredEpoch       *int64               `json:"restoredEpoch,omitempty"`
	DetachedEntryIDs    []string             `json:"detachedEntryIds,omitzero"`
	DetachedBranchIDs   []string             `json:"detachedBranchIds,omitzero"`
	UnlandedBranchIDs   []string             `json:"unlandedBranchIds,omitempty"`
	RestoredEntryIDs    []string             `json:"restoredEntryIds,omitzero"`
	RestoredBranchIDs   []string             `json:"restoredBranchIds,omitzero"`
	SideBranches        []SideBranchRecord   `json:"sideBranches,omitzero"`
	BranchHandles       []BranchHandleRecord `json:"branchHandles,omitzero"`
	BranchID            *string              `json:"branchId,omitempty"`
	Raw                 json.RawMessage      `json:"-"`
}

// SessionMainlineResetPayload mirrors SessionMainlineResetRequest in hub-protocol-v1.schema.json.
type SessionMainlineResetPayload struct {
	NodeID        string  `json:"nodeId,omitempty"`
	SessionID     string  `json:"sessionId"`
	AnchorEntryID string  `json:"anchorEntryId"`
	IncludeAnchor bool    `json:"includeAnchor,omitempty"`
	Reason        *string `json:"reason,omitempty"`
}

// SessionMainlineResetResultPayload mirrors SessionMainlineResetResult in hub-protocol-v1.schema.json.
type SessionMainlineResetResultPayload struct {
	SessionID             string   `json:"sessionId"`
	AnchorEntryID         string   `json:"anchorEntryId"`
	PreviousEpoch         int64    `json:"previousEpoch"`
	MainlineEpoch         int64    `json:"mainlineEpoch"`
	DetachedEntryIDs      []string `json:"detachedEntryIds"`
	DetachedBranchIDs     []string `json:"detachedBranchIds"`
	UnlandedBranchIDs     []string `json:"unlandedBranchIds,omitempty"`
	InvalidatedHandleKeys []string `json:"invalidatedHandleKeys"`
	NoOp                  bool     `json:"noOp,omitempty"`
}

// SessionMainlineUndoResetPayload mirrors SessionMainlineUndoResetRequest in hub-protocol-v1.schema.json.
type SessionMainlineUndoResetPayload struct {
	NodeID    string `json:"nodeId,omitempty"`
	SessionID string `json:"sessionId"`
}

// SessionBranchDisposePayload mirrors SessionBranchDisposeRequest in hub-protocol-v1.schema.json.
type SessionBranchDisposePayload struct {
	NodeID         string  `json:"nodeId,omitempty"`
	SessionID      string  `json:"sessionId"`
	BranchID       string  `json:"branchId"`
	AgentProfileID *string `json:"agentProfileId,omitempty"`
	Reason         string  `json:"reason"` // "landed" | "pruned" | "detached" | "summary_complete"
}

// SessionBranchDisposedPayload mirrors SessionBranchDisposedEvent in hub-protocol-v1.schema.json.
type SessionBranchDisposedPayload struct {
	SessionID      string  `json:"sessionId"`
	BranchID       string  `json:"branchId"`
	AgentProfileID string  `json:"agentProfileId"`
	AcpSessionID   *string `json:"acpSessionId,omitempty"`
	Reason         string  `json:"reason"`
	ClosedUpstream bool    `json:"closedUpstream"`
	DeleteOutcome  string  `json:"deleteOutcome"` // "deleted" | "closed_only" | "skipped_unsupported" | "failed"
}

// BranchTargetSpec mirrors BranchTargetSpec in hub-protocol-v1.schema.json (ADR 0007 M2).
type BranchTargetSpec struct {
	AgentProfileID    string            `json:"agentProfileId"`
	Title             *string           `json:"title,omitempty"`
	WorktreePath      *string           `json:"worktreePath,omitempty"`
	BypassPermissions bool              `json:"bypassPermissions,omitempty"`
	ConfigOverrides   map[string]string `json:"configOverrides,omitempty"`
}

// SessionBranchBroadcastPayload mirrors SessionBranchBroadcastRequest in hub-protocol-v1.schema.json.
type SessionBranchBroadcastPayload struct {
	NodeID               string             `json:"nodeId,omitempty"`
	SessionID            string             `json:"sessionId"`
	Prompt               string             `json:"prompt"`
	AnchorEntryID        *string            `json:"anchorEntryId,omitempty"`
	Targets              []BranchTargetSpec `json:"targets"`
	AutoLand             bool               `json:"autoLand,omitempty"`
	ReturnPolicy         string             `json:"returnPolicy,omitempty"` // "direct" | "manual" | "agent_decided"
	MaxRounds            *int               `json:"maxRounds,omitempty"`
	Blocks               []json.RawMessage  `json:"blocks,omitempty"`
	Attachments          []json.RawMessage  `json:"attachments,omitempty"`
	FanoutDepth          int                `json:"fanoutDepth,omitempty"`
	DirectInsertMaxChars *int               `json:"directInsertMaxChars,omitempty"`
	McpServers           []json.RawMessage  `json:"mcpServers,omitempty"`
	SystemPrompt         json.RawMessage    `json:"systemPrompt,omitempty"`
	EnvOverrides         map[string]string  `json:"envOverrides,omitempty"`
}

// SessionBranchBroadcastResultPayload mirrors SessionBranchBroadcastResult in hub-protocol-v1.schema.json.
type SessionBranchBroadcastResultPayload struct {
	SessionID     string             `json:"sessionId"`
	AnchorEntryID string             `json:"anchorEntryId"`
	MainlineEpoch int                `json:"mainlineEpoch"`
	Branches      []SideBranchRecord `json:"branches"`
}

// SessionBranchForkPayload mirrors SessionBranchForkRequest in hub-protocol-v1.schema.json.
type SessionBranchForkPayload struct {
	NodeID            string            `json:"nodeId,omitempty"`
	SessionID         string            `json:"sessionId"`
	AnchorEntryID     string            `json:"anchorEntryId"`
	AgentProfileID    string            `json:"agentProfileId"`
	Prompt            *string           `json:"prompt,omitempty"`
	Title             *string           `json:"title,omitempty"`
	WorktreePath      *string           `json:"worktreePath,omitempty"`
	BypassPermissions bool              `json:"bypassPermissions,omitempty"`
	AutoLand          bool              `json:"autoLand,omitempty"`
	ReturnPolicy      string            `json:"returnPolicy,omitempty"` // "direct" | "manual" | "agent_decided"
	ConfigOverrides   map[string]string `json:"configOverrides,omitempty"`
	FanoutDepth       int               `json:"fanoutDepth,omitempty"`
	McpServers        []json.RawMessage `json:"mcpServers,omitempty"`
	SystemPrompt      json.RawMessage   `json:"systemPrompt,omitempty"`
	EnvOverrides      map[string]string `json:"envOverrides,omitempty"`
}

// SessionBranchLandPayload mirrors SessionBranchLandRequest in hub-protocol-v1.schema.json.
type SessionBranchLandPayload struct {
	NodeID                string  `json:"nodeId,omitempty"`
	SessionID             string  `json:"sessionId"`
	BranchID              string  `json:"branchId"`
	SummaryText           *string `json:"summaryText,omitempty"`
	DirectInsertMaxChars  *int    `json:"directInsertMaxChars,omitempty"`
	DisposeUpstream       *bool   `json:"disposeUpstream,omitempty"`
	SwitchAdopted         bool    `json:"switchAdopted,omitempty"`
	ReplaceSummaryEntryID *string `json:"replaceSummaryEntryId,omitempty"`
	LandedBy              string  `json:"landedBy,omitempty"` // "user" | "agent" | "auto"
	MergeGroupID          string  `json:"mergeGroupId,omitempty"`
	SkipSummarization     bool    `json:"skipSummarization,omitempty"`
}

// SessionBranchLandResultPayload mirrors SessionBranchLandResult in hub-protocol-v1.schema.json.
type SessionBranchLandResultPayload struct {
	SessionID        string `json:"sessionId"`
	BranchID         string `json:"branchId"`
	SummaryEntryID   string `json:"summaryEntryId"`
	DirectInserted   bool   `json:"directInserted"`
	DisposedUpstream bool   `json:"disposedUpstream"`
	DisposalDeferred bool   `json:"disposalDeferred,omitempty"`
	ReplacedExisting bool   `json:"replacedExisting,omitempty"`
	MainlineEpoch    *int64 `json:"mainlineEpoch,omitempty"`
	MergeGroupID     string `json:"mergeGroupId,omitempty"`
	Summarized       bool   `json:"summarized,omitempty"`
}

// SessionBranchLandBatchPayload mirrors SessionBranchLandBatchRequest in hub-protocol-v1.schema.json.
type SessionBranchLandBatchPayload struct {
	NodeID               string            `json:"nodeId,omitempty"`
	SessionID            string            `json:"sessionId"`
	BranchIDs            []string          `json:"branchIds"`
	SwitchAdopted        bool              `json:"switchAdopted,omitempty"`
	SummaryTexts         map[string]string `json:"summaryTexts,omitempty"`
	DirectInsertMaxChars *int              `json:"directInsertMaxChars,omitempty"`
	DisposeUpstream      *bool             `json:"disposeUpstream,omitempty"`
	LandedBy             string            `json:"landedBy,omitempty"` // "user" | "agent" | "auto"
	MergeGroupID         string            `json:"mergeGroupId,omitempty"`
	SkipSummarization    bool              `json:"skipSummarization,omitempty"`
}

// SessionBranchLandBatchItem mirrors SessionBranchLandBatchItem in hub-protocol-v1.schema.json.
type SessionBranchLandBatchItem struct {
	BranchID         string `json:"branchId"`
	SummaryEntryID   string `json:"summaryEntryId"`
	DirectInserted   bool   `json:"directInserted"`
	DisposedUpstream bool   `json:"disposedUpstream"`
	DisposalDeferred bool   `json:"disposalDeferred,omitempty"`
	ReplacedExisting bool   `json:"replacedExisting,omitempty"`
	Summarized       bool   `json:"summarized,omitempty"`
}

// SessionBranchLandBatchResultPayload mirrors SessionBranchLandBatchResult in hub-protocol-v1.schema.json.
type SessionBranchLandBatchResultPayload struct {
	SessionID     string                       `json:"sessionId"`
	MainlineEpoch int64                        `json:"mainlineEpoch"`
	MergeGroupID  string                       `json:"mergeGroupId,omitempty"`
	Items         []SessionBranchLandBatchItem `json:"items"`
}

// SessionBranchCancelPayload mirrors SessionBranchCancelRequest in hub-protocol-v1.schema.json.
type SessionBranchCancelPayload struct {
	NodeID    string `json:"nodeId,omitempty"`
	SessionID string `json:"sessionId"`
	BranchID  string `json:"branchId"`
}

// SessionBranchPrunePayload mirrors SessionBranchPruneRequest in hub-protocol-v1.schema.json.
type SessionBranchPrunePayload struct {
	NodeID    string  `json:"nodeId,omitempty"`
	SessionID string  `json:"sessionId"`
	BranchID  string  `json:"branchId"`
	Reason    *string `json:"reason,omitempty"`
}

// SideBranchSummaryIndex mirrors SideBranchSummaryIndex in hub-protocol-v1.schema.json.
type SideBranchSummaryIndex struct {
	BranchID       string  `json:"branchId"`
	AgentProfileID string  `json:"agentProfileId"`
	Status         string  `json:"status"`
	AnchorEntryID  string  `json:"anchorEntryId"`
	SummaryEntryID *string `json:"summaryEntryId,omitempty"`
	SummaryPreview *string `json:"summaryPreview,omitempty"`
	TurnStatus     string  `json:"turnStatus,omitempty"` // "idle" | "running" | "error"
	MessageCount   *int    `json:"messageCount,omitempty"`
}

// SessionBranchPeekPayload mirrors SessionBranchPeekRequest in hub-protocol-v1.schema.json.
type SessionBranchPeekPayload struct {
	NodeID                  string  `json:"nodeId,omitempty"`
	SessionID               string  `json:"sessionId"`
	BranchID                *string `json:"branchId,omitempty"`
	SinceEntryID            *string `json:"sinceEntryId,omitempty"`
	IncludeSiblingSummaries *bool   `json:"includeSiblingSummaries,omitempty"`
	ReadBranchID            *string `json:"readBranchId,omitempty"`
}

// SessionBranchPeekResultPayload mirrors SessionBranchPeekResult in hub-protocol-v1.schema.json.
type SessionBranchPeekResultPayload struct {
	SessionID        string                   `json:"sessionId"`
	MainlineEpoch    int                      `json:"mainlineEpoch"`
	MainlineDelta    []TranscriptEntry        `json:"mainlineDelta"`
	SiblingSummaries []SideBranchSummaryIndex `json:"siblingSummaries"`
	PeerEntries      []TranscriptEntry        `json:"peerEntries,omitempty"`
}

// SessionBranchSendPayload mirrors SessionBranchSendRequest in hub-protocol-v1.schema.json (ADR 0007 M3).
type SessionBranchSendPayload struct {
	NodeID            string            `json:"nodeId,omitempty"`
	SessionID         string            `json:"sessionId"`
	BranchID          string            `json:"branchId"`
	Prompt            string            `json:"prompt"`
	BypassPermissions bool              `json:"bypassPermissions,omitempty"`
	McpServers        []json.RawMessage `json:"mcpServers,omitempty"`
	SystemPrompt      json.RawMessage   `json:"systemPrompt,omitempty"`
	EnvOverrides      map[string]string `json:"envOverrides,omitempty"`
}

// SessionBranchUpdatePayload mirrors SessionBranchUpdateRequest in hub-protocol-v1.schema.json (ADR 0007 M3).
// Tags is a pointer to a slice so explicit empty `tags: []` clears tags rather than being dropped by omitempty.
type SessionBranchUpdatePayload struct {
	NodeID    string    `json:"nodeId,omitempty"`
	SessionID string    `json:"sessionId"`
	BranchID  string    `json:"branchId"`
	Title     *string   `json:"title,omitempty"`
	Pinned    *bool     `json:"pinned,omitempty"`
	Tags      *[]string `json:"tags,omitempty"`
}

// SessionBranchRestorePayload mirrors SessionBranchRestoreRequest in hub-protocol-v1.schema.json (ADR 0007 M3).
type SessionBranchRestorePayload struct {
	NodeID    string `json:"nodeId,omitempty"`
	SessionID string `json:"sessionId"`
	BranchID  string `json:"branchId"`
}

// SessionSearchPayload mirrors SessionSearchRequest in hub-protocol-v1.schema.json.
type SessionSearchPayload struct {
	NodeID          string `json:"nodeId,omitempty"`
	Query           string `json:"query"`
	ProjectID       string `json:"projectId,omitempty"`
	IncludeDetached bool   `json:"includeDetached,omitempty"`
	Scope           string `json:"scope,omitempty"` // "mainline" | "branch" | "all_active"
	BranchID        string `json:"branchId,omitempty"`
	Limit           int    `json:"limit,omitempty"`
}

// SessionSearchHit mirrors SessionSearchHit in hub-protocol-v1.schema.json.
type SessionSearchHit struct {
	SessionID     string     `json:"sessionId"`
	NodeID        string     `json:"nodeId,omitempty"`
	SessionTitle  string     `json:"sessionTitle"`
	ProjectID     *string    `json:"projectId,omitempty"`
	ProjectName   *string    `json:"projectName,omitempty"`
	WorkspacePath string     `json:"workspacePath"`
	ActiveAgentID string     `json:"activeAgentId"`
	EntryID       *string    `json:"entryId,omitempty"`
	BranchID      *string    `json:"branchId,omitempty"`
	Snippet       string     `json:"snippet"`
	MatchCount    int        `json:"matchCount"`
	UpdatedAt     *time.Time `json:"updatedAt,omitempty"`
}

// SessionSearchResultPayload mirrors SessionSearchResult in hub-protocol-v1.schema.json.
type SessionSearchResultPayload struct {
	Query     string             `json:"query"`
	ProjectID *string            `json:"projectId,omitempty"`
	TotalHits int                `json:"totalHits"`
	Hits      []SessionSearchHit `json:"hits"`
}

// SessionDeltaPayload mirrors SessionDelta in hub-protocol-v1.schema.json.
type SessionDeltaPayload struct {
	NodeID           string              `json:"nodeId,omitempty"`
	SessionID        string              `json:"sessionId"`
	Seq              int64               `json:"seq"`
	CoalesceWindowMs int                 `json:"coalesceWindowMs,omitempty"`
	Ops              []TranscriptDeltaOp `json:"ops"`
}

// SessionPromptPayload mirrors PromptSendRequest in hub-protocol-v1.schema.json
// (accepted on both `prompt.send` and `session.prompt`).
type SessionPromptPayload struct {
	NodeID           string               `json:"nodeId,omitempty"`
	SessionID        string               `json:"sessionId"`
	Prompt           string               `json:"prompt"`
	Attachments      []ComposerAttachment `json:"attachments,omitempty"`
	WorkflowModeName *string              `json:"workflowModeName,omitempty"`
	DispatchMode           string               `json:"dispatchMode,omitempty"` // "normal" | "steer" | "enqueue"
	ClientMessageID        string               `json:"clientMessageId,omitempty"`
	SenderDeviceID         string               `json:"senderDeviceId,omitempty"`
	SenderDeviceName       string               `json:"senderDeviceName,omitempty"`
	ConfigOverrides        map[string]string    `json:"configOverrides,omitempty"`
	RestoreConfigAfterTurn map[string]string    `json:"restoreConfigAfterTurn,omitempty"`
	ForceInterrupt         bool                 `json:"forceInterrupt,omitempty"`
}

// PromptQueueControlPayload mirrors PromptQueueControlRequest in acpd-core (`prompt.queue.control`).
type PromptQueueControlPayload struct {
	NodeID           string            `json:"nodeId,omitempty"`
	SessionID        string            `json:"sessionId"`
	Action           string            `json:"action"` // "update" | "remove" | "clear" | "pause" | "resume"
	ItemID           *string           `json:"itemId,omitempty"`
	Text             *string           `json:"text,omitempty"`
	Blocks           []json.RawMessage `json:"blocks,omitempty"`
	WorkflowModeName *string           `json:"workflowModeName,omitempty"`
	PauseReason      *string           `json:"pauseReason,omitempty"`
}

// ApprovalRequestPayload mirrors ApprovalRequestedEvent in hub-protocol-v1.schema.json
// (accepted on both `approval.requested` and `approval.request`).
type ApprovalRequestPayload struct {
	ApprovalID           string                       `json:"approvalId"`
	NodeID               string                       `json:"nodeId,omitempty"`
	SessionID            string                       `json:"sessionId"`
	BranchID             string                       `json:"branchId,omitempty"`
	Kind                 string                       `json:"kind"` // "permission" | "question" | "cross_session_dispatch"
	ReceivedAt           time.Time                    `json:"receivedAt"`
	ExpiresAt            *time.Time                   `json:"expiresAt,omitempty"`
	Permission           *PendingPermissionPayload    `json:"permission,omitempty"`
	Question             json.RawMessage              `json:"question,omitempty"`
	CrossSessionDispatch *PendingCrossSessionDispatch `json:"crossSessionDispatch,omitempty"`
}

// ApprovalOutcome mirrors ApprovalOutcome in hub-protocol-v1.schema.json.
type ApprovalOutcome struct {
	Kind     string         `json:"kind"` // "permission_selected" | "permission_cancelled" | "elicitation_accept" | "elicitation_decline" | "elicitation_cancel" | "cross_session_decision"
	OptionID string         `json:"optionId,omitempty"`
	Decision string         `json:"decision,omitempty"` // "allow_once" | "allow_same_project" | "allow_all" | "deny"
	Content  map[string]any `json:"content,omitempty"`
}

// ApprovalDecisionPayload mirrors ApprovalDecideRequest in hub-protocol-v1.schema.json
// (accepted on both `approval.decide` and `approval.decision`).
type ApprovalDecisionPayload struct {
	ApprovalID        string          `json:"approvalId"`
	NodeID            string          `json:"nodeId,omitempty"`
	SessionID         string          `json:"sessionId,omitempty"`
	DecidedByDeviceID string          `json:"decidedByDeviceId,omitempty"`
	Outcome           ApprovalOutcome `json:"outcome"`
}

// ApprovalResolvedPayload mirrors ApprovalResolvedEvent in hub-protocol-v1.schema.json.
type ApprovalResolvedPayload struct {
	ApprovalID      string          `json:"approvalId"`
	NodeID          string          `json:"nodeId,omitempty"`
	SessionID       string          `json:"sessionId"`
	WinnerDeviceID  *string         `json:"winnerDeviceId,omitempty"`
	ResolvedAt      time.Time       `json:"resolvedAt"`
	Outcome         ApprovalOutcome `json:"outcome"`
	AlreadyResolved bool            `json:"alreadyResolved,omitempty"`
}

// SessionDispatchPayload mirrors SendToSessionRequest in hub-protocol-v1.schema.json
// (accepted on both `orchestration.send_to_session` and `session.dispatch`).
type SessionDispatchPayload struct {
	CallerNodeID    *string  `json:"callerNodeId,omitempty"`
	CallerSessionID *string  `json:"callerSessionId,omitempty"`
	TargetNodeID    *string  `json:"targetNodeId,omitempty"`
	SessionID       *string  `json:"sessionId,omitempty"`
	ProjectID       *string  `json:"projectId,omitempty"`
	WorkspacePath   *string  `json:"workspacePath,omitempty"`
	AgentID         *string  `json:"agentId,omitempty"`
	Title           *string  `json:"title,omitempty"`
	Prompt          string   `json:"prompt"`
	WaitForTurn     bool     `json:"waitForTurn,omitempty"`
	TimeoutSec      int      `json:"timeoutSec,omitempty"`
	QueueIfBusy     *bool    `json:"queueIfBusy,omitempty"`
	Select          bool     `json:"select,omitempty"`
	DelegationChain []string `json:"delegationChain,omitempty"`
}

// SessionShellPayload mirrors SessionShellRequest in hub-protocol-v1.schema.json.
type SessionShellPayload struct {
	NodeID          string  `json:"nodeId,omitempty"`
	SessionID       string  `json:"sessionId"`
	Command         string  `json:"command"`
	SharedWithAgent bool    `json:"sharedWithAgent"`
	WorkspacePath   *string `json:"workspacePath,omitempty"`
}

// ShellHighlightPayload mirrors ShellHighlightRequest in hub-protocol-v1.schema.json.
type ShellHighlightPayload struct {
	NodeID        string  `json:"nodeId,omitempty"`
	Command       string  `json:"command"`
	WorkspacePath *string `json:"workspacePath,omitempty"`
}

// ShellCompletePayload mirrors ShellCompleteRequest in hub-protocol-v1.schema.json.
type ShellCompletePayload struct {
	NodeID        string  `json:"nodeId,omitempty"`
	Command       string  `json:"command"`
	CursorOffset  int     `json:"cursorOffset"`
	WorkspacePath *string `json:"workspacePath,omitempty"`
}

// NodeSkillsListPayload mirrors NodeSkillsListRequest in hub-protocol-v1.schema.json.
type NodeSkillsListPayload struct {
	NodeID        string  `json:"nodeId,omitempty"`
	WorkspacePath *string `json:"workspacePath,omitempty"`
	AgentID       *string `json:"agentId,omitempty"`
}

// NodeFileReadPayload mirrors NodeFileReadRequest in hub-protocol-v1.schema.json.
type NodeFileReadPayload struct {
	NodeID        string  `json:"nodeId,omitempty"`
	Path          string  `json:"path"`
	WorkspacePath *string `json:"workspacePath,omitempty"`
	MaxBytes      int     `json:"maxBytes,omitempty"`
}

// NodeFileWritePayload mirrors NodeFileWriteRequest in hub-protocol-v1.schema.json.
type NodeFileWritePayload struct {
	NodeID        string  `json:"nodeId,omitempty"`
	Path          string  `json:"path"`
	WorkspacePath *string `json:"workspacePath,omitempty"`
	Text          string  `json:"text"`
}

// NodeFileTransferInitPayload mirrors NodeFileTransferInitRequest in hub-protocol-v1.schema.json.
type NodeFileTransferInitPayload struct {
	NodeID             string  `json:"nodeId,omitempty"`
	TransferID         string  `json:"transferId"`
	Direction          string  `json:"direction,omitempty"`
	SessionID          *string `json:"sessionId,omitempty"`
	WorkspacePath      *string `json:"workspacePath,omitempty"`
	Filename           string  `json:"filename"`
	MimeType           *string `json:"mimeType,omitempty"`
	ByteSize           uint64  `json:"byteSize"`
	SHA256             *string `json:"sha256,omitempty"`
	TargetScope        string  `json:"targetScope,omitempty"`
	PreferredTransport string  `json:"preferredTransport,omitempty"`
}

// NodeFileTransferChunkPayload mirrors NodeFileTransferChunkRequest in hub-protocol-v1.schema.json.
type NodeFileTransferChunkPayload struct {
	NodeID     string `json:"nodeId,omitempty"`
	TransferID string `json:"transferId"`
	Offset     uint64 `json:"offset"`
	DataBase64 string `json:"dataBase64"`
	IsLast     *bool  `json:"isLast,omitempty"`
}

// NodeFileTransferCommitPayload mirrors NodeFileTransferCommitRequest in hub-protocol-v1.schema.json.
type NodeFileTransferCommitPayload struct {
	NodeID     string  `json:"nodeId,omitempty"`
	TransferID string  `json:"transferId"`
	SHA256     *string `json:"sha256,omitempty"`
}

// NodeFileTransferAbortPayload mirrors NodeFileTransferAbortRequest in hub-protocol-v1.schema.json.
type NodeFileTransferAbortPayload struct {
	NodeID     string  `json:"nodeId,omitempty"`
	TransferID string  `json:"transferId"`
	Reason     *string `json:"reason,omitempty"`
}

// NodeMcpCallPayload mirrors NodeMcpCallRequest in hub-protocol-v1.schema.json.
type NodeMcpCallPayload struct {
	NodeID          string         `json:"nodeId,omitempty"`
	ToolName        string         `json:"toolName"`
	Args            map[string]any `json:"args,omitempty"`
	CallerNodeID    *string        `json:"callerNodeId,omitempty"`
	CallerSessionID *string        `json:"callerSessionId,omitempty"`
	DelegationChain []string       `json:"delegationChain,omitempty"`
}
