package protocol

import (
	"encoding/json"
	"time"
)

// Canonical TranscriptEntry type discriminators aligned with hub-protocol-v1.schema.json.
const (
	EntryTypeUserPrompt       = "user_prompt"
	EntryTypeAssistantMessage = "assistant_message"
	EntryTypeThought          = "thought"
	EntryTypeToolCall         = "tool_call"
	EntryTypeLocalShell       = "local_shell"
	EntryTypeProviderHandoff  = "provider_handoff"
	EntryTypeCompaction       = "compaction"
)

// ADR 0007 branch return policy, landing provenance, turn status, and search scope enums.
const (
	BranchReturnPolicyDirect       = "direct"
	BranchReturnPolicyManual       = "manual"
	BranchReturnPolicyAgentDecided = "agent_decided"

	BranchLandedByUser  = "user"
	BranchLandedByAgent = "agent"
	BranchLandedByAuto  = "auto"

	BranchTurnStatusIdle    = "idle"
	BranchTurnStatusRunning = "running"
	BranchTurnStatusError   = "error"

	SessionSearchScopeMainline  = "mainline"
	SessionSearchScopeBranch    = "branch"
	SessionSearchScopeAllActive = "all_active"
)

// BoolPtr returns a pointer to v (used for required boolean fields such as
// AssistantMessageEntry.isStreaming under additionalProperties:false schemas).
func BoolPtr(v bool) *bool { return &v }

// Int64Ptr returns a pointer to v.
func Int64Ptr(v int64) *int64 { return &v }

// TokenUsage mirrors TokenUsage in hub-protocol-v1.schema.json.
type TokenUsage struct {
	InputTokens       *int64 `json:"inputTokens,omitempty"`
	OutputTokens      *int64 `json:"outputTokens,omitempty"`
	CachedReadTokens  *int64 `json:"cachedReadTokens,omitempty"`
	CachedWriteTokens *int64 `json:"cachedWriteTokens,omitempty"`
	ThoughtTokens     *int64 `json:"thoughtTokens,omitempty"`
	TotalTokens       *int64 `json:"totalTokens,omitempty"`
}

// CompactionPolicy mirrors CompactionPolicy in hub-protocol-v1.schema.json (ADR 0004).
type CompactionPolicy struct {
	PostTurnAutoCompact bool   `json:"postTurnAutoCompact,omitempty"`
	BudgetTokens        *int64 `json:"budgetTokens,omitempty"`
	BudgetPercent       *int   `json:"budgetPercent,omitempty"`
	ForwardNativeEnv    *bool  `json:"forwardNativeEnv,omitempty"`
}

// SessionUsage mirrors SessionUsage in hub-protocol-v1.schema.json (ADR 0004).
type SessionUsage struct {
	ContextUsed                int64       `json:"contextUsed"`
	ContextSize                int64       `json:"contextSize"`
	EffectiveCompactLimit      *int64      `json:"effectiveCompactLimit,omitempty"`
	CostAmount                 *float64    `json:"costAmount,omitempty"`
	CostCurrency               *string     `json:"costCurrency,omitempty"`
	CompactionInProgress       bool        `json:"compactionInProgress,omitempty"`
	ContextUsagePendingRefresh bool        `json:"contextUsagePendingRefresh,omitempty"`
	LastTurnUsage              *TokenUsage `json:"lastTurnUsage,omitempty"`
	LastTurnTtftMs             *int64      `json:"lastTurnTtftMs,omitempty"`
	LastTurnGenerationMs       *int64      `json:"lastTurnGenerationMs,omitempty"`
	LiveTps                    *float64    `json:"liveTps,omitempty"`
	LastTurnTps                *float64    `json:"lastTurnTps,omitempty"`
	LastTurnCacheHitRatio      *float64    `json:"lastTurnCacheHitRatio,omitempty"`
	SessionCacheReadTokens     int64       `json:"sessionCacheReadTokens,omitempty"`
	SessionPromptTokens        int64       `json:"sessionPromptTokens,omitempty"`
	SessionCacheHitRatio       *float64    `json:"sessionCacheHitRatio,omitempty"`
}

// ToolCallLocation mirrors ToolCallLocation in hub-protocol-v1.schema.json.
type ToolCallLocation struct {
	Path string `json:"path"`
	Line *int   `json:"line,omitempty"`
}

// WorktreeSummary mirrors GitWorktreeEntry in hub-protocol-v1.schema.json and polyglot-client.
type WorktreeSummary struct {
	Path         string  `json:"path"`
	Kind         string  `json:"kind"` // "main" | "worktree" | "linked_folder"
	Branch       *string `json:"branch,omitempty"`
	DisplayLabel string  `json:"displayLabel"`
	HeadCommit   *string `json:"headCommit,omitempty"`
	IsDetached   bool    `json:"isDetached"`
	Exists       bool    `json:"exists"`
	SessionCount int     `json:"sessionCount,omitempty"`
}

// ProjectSummary mirrors ProjectRecord in hub-protocol-v1.schema.json and _serializeProject() in polyglot-client.
type ProjectSummary struct {
	ID           string            `json:"id"`
	RootPath     string            `json:"rootPath"`
	Path         string            `json:"path,omitempty"`
	Name         *string           `json:"name,omitempty"`
	DisplayName  string            `json:"displayName"`
	GitCommonDir *string           `json:"gitCommonDir,omitempty"`
	IsGitRepo    bool              `json:"isGitRepo"`
	Pinned       bool              `json:"pinned"`
	Exists       bool              `json:"exists"`
	SessionCount int               `json:"sessionCount"`
	Workspaces   []WorktreeSummary `json:"workspaces"`
	CreatedAtMs  int64             `json:"createdAtMs,omitempty"`
}

// SessionSummary mirrors SessionHeader in hub-protocol-v1.schema.json and _serializeSession() in polyglot-client.
type SessionSummary struct {
	ID                       string     `json:"id"`
	NodeID                   string     `json:"nodeId,omitempty"`
	Title                    string     `json:"title"`
	CustomTitle              *string    `json:"customTitle,omitempty"`
	ProjectID                *string    `json:"projectId,omitempty"`
	WorkspacePath            string     `json:"workspacePath"`
	WorktreeBranch           *string    `json:"worktreeBranch,omitempty"`
	HasWorkspace             bool       `json:"hasWorkspace"`
	AgentID                  string     `json:"agentId"`
	Pinned                   bool       `json:"pinned"`
	Status                   string     `json:"status"` // "idle" | "connecting" | "running" | "needs_permission" | "needsPermission" | "error"
	ActivityState            string     `json:"activityState,omitempty"`
	IsActive                 bool       `json:"isActive"`
	IsConnected              bool       `json:"isConnected,omitempty"`
	IsColdRestored           bool       `json:"isColdRestored,omitempty"`
	EntryCount               int        `json:"entryCount"`
	QueuedPromptCount        int        `json:"queuedPromptCount,omitempty"`
	HasPendingPermission     bool       `json:"hasPendingPermission,omitempty"`
	HasPendingQuestion       bool       `json:"hasPendingQuestion,omitempty"`
	ActiveTierLabel          *string    `json:"activeTierLabel,omitempty"`
	ParticipatingAgentIDs    []string   `json:"participatingAgentIds,omitempty"`
	ParentSessionID          *string    `json:"parentSessionId,omitempty"`
	CurrentModelID           *string    `json:"currentModelId,omitempty"`
	CurrentModelLabel        *string    `json:"currentModelLabel,omitempty"`
	CurrentModeID            *string    `json:"currentModeId,omitempty"`
	CurrentThoughtLevelLabel *string    `json:"currentThoughtLevelLabel,omitempty"`
	MainlineEpoch            int64      `json:"mainlineEpoch,omitempty"`
	ActiveBranchCount        int        `json:"activeBranchCount,omitempty"`
	CreatedAt                *time.Time `json:"createdAt,omitempty"`
	UpdatedAt                *time.Time `json:"updatedAt,omitempty"`
}

// PromptAttachmentSummary mirrors PromptAttachmentSummary in hub-protocol-v1.schema.json and polyglot-client.
type PromptAttachmentSummary struct {
	Kind            string   `json:"kind"` // "file" | "folder" | "image" | "session" | "quote"
	DisplayName     string   `json:"displayName"`
	Path            string   `json:"path,omitempty"`
	SizeLabel       string   `json:"sizeLabel,omitempty"`
	SourceSessionID string   `json:"sourceSessionId,omitempty"`
	SourceEntryID   string   `json:"sourceEntryId,omitempty"`
	SourceEntryIDs  []string `json:"sourceEntryIds,omitempty"`
	TurnIndex       *int     `json:"turnIndex,omitempty"`
	EndTurnIndex    *int     `json:"endTurnIndex,omitempty"`
	QuotedText      string   `json:"quotedText,omitempty"`
	Comment         string   `json:"comment,omitempty"`
	ProjectName     string   `json:"projectName,omitempty"`
	WorkspacePath   string   `json:"workspacePath,omitempty"`
}

// ComposerAttachment mirrors ComposerAttachment in hub-protocol-v1.schema.json.
type ComposerAttachment struct {
	ID              string   `json:"id"`
	Kind            string   `json:"kind"`
	DisplayName     string   `json:"displayName"`
	Path            *string  `json:"path,omitempty"`
	RelativePath    *string  `json:"relativePath,omitempty"`
	MimeType        *string  `json:"mimeType,omitempty"`
	ByteSize        *int64   `json:"byteSize,omitempty"`
	BytesBase64     *string  `json:"bytesBase64,omitempty"`
	SourceSessionID *string  `json:"sourceSessionId,omitempty"`
	SourceEntryID   *string  `json:"sourceEntryId,omitempty"`
	SourceEntryIDs  []string `json:"sourceEntryIds,omitempty"`
	TurnIndex       *int     `json:"turnIndex,omitempty"`
	EndTurnIndex    *int     `json:"endTurnIndex,omitempty"`
	AgentID         *string  `json:"agentId,omitempty"`
	QuotedText      *string  `json:"quotedText,omitempty"`
	Comment         *string  `json:"comment,omitempty"`
	ProjectName     *string  `json:"projectName,omitempty"`
	WorkspacePath   *string  `json:"workspacePath,omitempty"`
}

// TranscriptEntry mirrors TranscriptEntry variants in hub-protocol-v1.schema.json and polyglot-client.
type TranscriptEntry struct {
	Index              int                       `json:"index,omitempty"`
	TurnIndex          int                       `json:"turnIndex,omitempty"`
	ID                 string                    `json:"id"`
	Timestamp          time.Time                 `json:"timestamp"`
	Type               string                    `json:"type"` // "user_prompt" | "assistant_message" | "thought" | "provider_handoff" | "local_shell" | "tool_call"
	Text               string                    `json:"text,omitempty"`
	Truncated          bool                      `json:"truncated,omitempty"`
	IsStreaming        *bool                     `json:"isStreaming,omitempty"`
	IsSteered          bool                      `json:"isSteered,omitempty"`
	MessageID          string                    `json:"messageId,omitempty"`
	AgentID            string                    `json:"agentId,omitempty"`
	ModelID            string                    `json:"modelId,omitempty"`
	ModelLabel         string                    `json:"modelLabel,omitempty"`
	TurnUsage          *TokenUsage               `json:"turnUsage,omitempty"`
	TurnDurationMs     *int64                    `json:"turnDurationMs,omitempty"`
	Attachments        []PromptAttachmentSummary `json:"attachments,omitempty"`
	InvokedSkillLabel  *string                   `json:"invokedSkillLabel,omitempty"`
	CompatNotice       *string                   `json:"compatNotice,omitempty"`
	SourceSessionID    string                    `json:"sourceSessionId,omitempty"`
	SourceSessionTitle string                    `json:"sourceSessionTitle,omitempty"`
	DelegationDepth    *int                      `json:"delegationDepth,omitempty"`
	StartedAt          *time.Time                `json:"startedAt,omitempty"`
	CompletedAt        *time.Time                `json:"completedAt,omitempty"`
	FromAgentID        string                    `json:"fromAgentId,omitempty"`
	ToAgentID          string                    `json:"toAgentId,omitempty"`
	ToAgentName        string                    `json:"toAgentName,omitempty"`
	ToModelLabel       string                    `json:"toModelLabel,omitempty"`
	SummaryNote        string                    `json:"summaryNote,omitempty"`
	Command            string                    `json:"command,omitempty"`
	WorkingDirectory   string                    `json:"workingDirectory,omitempty"`
	Stdout             string                    `json:"stdout,omitempty"`
	Stderr             string                    `json:"stderr,omitempty"`
	ExitCode           *int                      `json:"exitCode,omitempty"`
	IsRunning          *bool                     `json:"isRunning,omitempty"`
	SharedWithAgent    *bool                     `json:"sharedWithAgent,omitempty"`
	ContextDelivered   *bool                     `json:"contextDelivered,omitempty"`
	DurationMs         *int64                    `json:"durationMs,omitempty"`
	ToolCallID         string                    `json:"toolCallId,omitempty"`
	Title              string                    `json:"title,omitempty"`
	Status             string                    `json:"status,omitempty"`
	Trigger            string                    `json:"trigger,omitempty"`
	Summary            *string                   `json:"summary,omitempty"`
	TokensBefore       *int64                    `json:"tokensBefore,omitempty"`
	TokensAfter        *int64                    `json:"tokensAfter,omitempty"`
	Error              *string                   `json:"error,omitempty"`
	Kind               string                    `json:"kind,omitempty"`
	Locations          []ToolCallLocation        `json:"locations,omitempty"`
	Content            []json.RawMessage         `json:"content,omitempty"`
	RawInput           json.RawMessage           `json:"rawInput,omitempty"`
	RawOutput          json.RawMessage           `json:"rawOutput,omitempty"`
	DiffFiles          []string                  `json:"diffFiles,omitempty"`
	Output             string                    `json:"output,omitempty"`
	OutputTruncated    bool                      `json:"outputTruncated,omitempty"`
	BranchID                *string             `json:"branchId,omitempty"`
	SubagentID              *string             `json:"subagentId,omitempty"`
	Detached                bool                `json:"detached,omitempty"`
	DetachedAtEpoch    *int64                    `json:"detachedAtEpoch,omitempty"`
	SummaryOfBranchID  *string                   `json:"summaryOfBranchId,omitempty"`
	LandedBy                string              `json:"landedBy,omitempty"`
	MergeGroupID            string              `json:"mergeGroupId,omitempty"`
	LandedTrace             []TranscriptEntry   `json:"landedTrace,omitempty"`
	Details                 []DetailPartSummary `json:"details,omitempty"`
	DetailTag               string              `json:"detailTag,omitempty"`
	ArchiveIncomplete       bool                `json:"archiveIncomplete,omitempty"`
	ArchiveIncompleteReason string              `json:"archiveIncompleteReason,omitempty"`
}

// MarshalJSON preserves the schema-required `"text": ""` field for text-bearing entry
// variants (e.g. tool-only landed `assistant_message` with `landedTrace`, ADR 0003 §2.3)
// without emitting `"text"` on non-text variants (`tool_call`, `local_shell`, `provider_handoff`).
func (e TranscriptEntry) MarshalJSON() ([]byte, error) {
	type transcriptEntryAlias TranscriptEntry
	if e.Text == "" && (e.Type == "assistant_message" || e.Type == "user_prompt" || e.Type == "thought") {
		raw, err := json.Marshal(transcriptEntryAlias(e))
		if err != nil {
			return nil, err
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		m["text"] = json.RawMessage(`""`)
		return json.Marshal(m)
	}
	return json.Marshal(transcriptEntryAlias(e))
}

// SideBranchRecord mirrors SideBranchRecord in hub-protocol-v1.schema.json (ADR 0007).
type SideBranchRecord struct {
	BranchID                 string     `json:"branchId"`
	AnchorEntryID            string     `json:"anchorEntryId"`
	AgentProfileID           string     `json:"agentProfileId"`
	Status                   string     `json:"status"` // "active" | "landed" | "detached"
	MainlineEpoch            int64      `json:"mainlineEpoch"`
	Title                    *string    `json:"title,omitempty"`
	WorktreePath             *string    `json:"worktreePath,omitempty"`
	SummaryEntryID           *string    `json:"summaryEntryId,omitempty"`
	DetachedAtEpoch          *int64     `json:"detachedAtEpoch,omitempty"`
	Pinned                   bool       `json:"pinned,omitempty"`
	Tags                     []string   `json:"tags,omitempty"`
	ReturnPolicy             string     `json:"returnPolicy,omitempty"` // "direct" | "manual" | "agent_decided"
	LandedBy                 string     `json:"landedBy,omitempty"`     // "user" | "agent" | "auto"
	MergeGroupID             string     `json:"mergeGroupId,omitempty"`
	TurnStatus               string     `json:"turnStatus,omitempty"` // "idle" | "running" | "error"
	SuppressedQuestionsCount int        `json:"suppressedQuestionsCount,omitempty"`
	HasUnlandedUpdates       bool       `json:"hasUnlandedUpdates,omitempty"`
	CreatedAt                time.Time  `json:"createdAt"`
	UpdatedAt                *time.Time `json:"updatedAt,omitempty"`
}

// BranchHandleRecord mirrors BranchHandleRecord in hub-protocol-v1.schema.json (ADR 0007).
type BranchHandleRecord struct {
	BranchID          string  `json:"branchId"`
	AgentProfileID    string  `json:"agentProfileId"`
	MainlineEpoch     int64   `json:"mainlineEpoch"`
	AcpSessionID      string  `json:"acpSessionId"`
	SyncedEntryCount  int64   `json:"syncedEntryCount"`
	SyncedUpToEntryID *string `json:"syncedUpToEntryId,omitempty"`
	Status            string  `json:"status"` // "active" | "invalidated" | "disposed"
}

// NewUserPromptEntry constructs a canonical UserPromptEntry conforming to hub-protocol-v1.schema.json.
func NewUserPromptEntry(id, text string, ts time.Time) TranscriptEntry {
	return TranscriptEntry{
		ID:        id,
		Timestamp: ts.UTC(),
		Type:      EntryTypeUserPrompt,
		Text:      text,
	}
}

// NewAssistantMessageEntry constructs a canonical AssistantMessageEntry conforming to hub-protocol-v1.schema.json.
func NewAssistantMessageEntry(
	id string,
	text string,
	ts time.Time,
	agentID string,
	modelID string,
	usage *TokenUsage,
	durationMs *int64,
) TranscriptEntry {
	return TranscriptEntry{
		ID:             id,
		Timestamp:      ts.UTC(),
		Type:           EntryTypeAssistantMessage,
		Text:           text,
		IsStreaming:    BoolPtr(false),
		AgentID:        agentID,
		ModelID:        modelID,
		TurnUsage:      usage,
		TurnDurationMs: durationMs,
	}
}

// PlanEntry mirrors PlanEntry in hub-protocol-v1.schema.json and polyglot-client.
type PlanEntry struct {
	Content  string  `json:"content"`
	Status   string  `json:"status"`
	Priority *string `json:"priority,omitempty"`
}

// DiffSummary mirrors SessionDiffEntry in hub-protocol-v1.schema.json and polyglot-client.
type DiffSummary struct {
	ID           string  `json:"id"`
	ToolCallID   string  `json:"toolCallId,omitempty"`
	Path         string  `json:"path"`
	DisplayPath  string  `json:"displayPath"`
	OldText      *string `json:"oldText,omitempty"`
	NewText      string  `json:"newText,omitempty"`
	Status       string  `json:"status"`
	AddedLines   int     `json:"addedLines"`
	RemovedLines int     `json:"removedLines"`
	IsDeleted    bool    `json:"isDeleted,omitempty"`
	EditCount    int     `json:"editCount,omitempty"`
	Truncated    bool    `json:"truncated,omitempty"`
}

// PermissionOption mirrors PermissionOption in hub-protocol-v1.schema.json and packages/acp.
type PermissionOption struct {
	OptionID string `json:"optionId"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // "allow_once" | "allow_always" | "reject_once" | "reject_always"
}

// PendingPermissionPayload mirrors PaginatedPendingPermissionPayload in hub-protocol-v1.schema.json.
type PendingPermissionPayload struct {
	ToolCallID       *string            `json:"toolCallId,omitempty"`
	ToolName         *string            `json:"toolName,omitempty"`
	Title            *string            `json:"title,omitempty"`
	Kind             *string            `json:"kind,omitempty"`
	CommandPreview   *string            `json:"commandPreview,omitempty"`
	Options          []PermissionOption `json:"options"`
	ChangedFiles     json.RawMessage    `json:"changedFiles"`
	Details          json.RawMessage    `json:"details"`
	InlineDetail     json.RawMessage    `json:"inlineDetail"`
	HasMoreDetail    bool               `json:"hasMoreDetail"`
	NextDetailCursor *DetailPageCursor  `json:"nextDetailCursor"`
	TotalDetailBytes int64              `json:"totalDetailBytes"`
}

// PendingCrossSessionDispatch mirrors PaginatedPendingCrossSessionDispatch in hub-protocol-v1.schema.json.
type PendingCrossSessionDispatch struct {
	ID                  string            `json:"id"`
	CallerSessionID     *string           `json:"callerSessionId,omitempty"`
	CallerSessionTitle  *string           `json:"callerSessionTitle,omitempty"`
	TargetSessionID     *string           `json:"targetSessionId,omitempty"`
	TargetSessionTitle  string            `json:"targetSessionTitle"`
	TargetWorkspacePath *string           `json:"targetWorkspacePath,omitempty"`
	TargetProjectName   *string           `json:"targetProjectName,omitempty"`
	Prompt              string            `json:"prompt"`
	PromptSlice         json.RawMessage   `json:"promptSlice"`
	DelegationChain     []string          `json:"delegationChain"`
	DelegationDepth     int               `json:"delegationDepth"`
	MaxDelegationDepth  int               `json:"maxDelegationDepth"`
	IsSameProject       bool              `json:"isSameProject"`
	WillCreateSession   bool              `json:"willCreateSession"`
	HasMoreDetail       bool              `json:"hasMoreDetail"`
	NextDetailCursor    *DetailPageCursor `json:"nextDetailCursor"`
	TotalDetailBytes    int64             `json:"totalDetailBytes"`
}

// SubagentRecord mirrors SubagentRecord in hub-protocol-v1.schema.json (PLG-24 / PLG-25).
type SubagentRecord struct {
	ID               string  `json:"id"`
	Title            *string `json:"title,omitempty"`
	Description      *string `json:"description,omitempty"`
	Status           string  `json:"status,omitempty"` // "running" | "idle" | "completed" | "failed" | "cancelled"
	ParentToolCallID *string `json:"parentToolCallId,omitempty"`
	Cwd              *string `json:"cwd,omitempty"`
	StartedAt        *string `json:"startedAt,omitempty"`
	CompletedAt      *string `json:"completedAt,omitempty"`
	EntryCount       int     `json:"entryCount"`
}

// NodeCapabilities mirrors NodeCapabilities in hub-protocol-v1.schema.json.
type NodeCapabilities struct {
	SupportsWorktrees     bool `json:"supportsWorktrees,omitempty"`
	SupportsLocalShell    bool `json:"supportsLocalShell,omitempty"`
	SupportsCrossSession  bool `json:"supportsCrossSession,omitempty"`
	SupportsFtsSearch     bool `json:"supportsFtsSearch,omitempty"`
	MaxConcurrentSessions int  `json:"maxConcurrentSessions,omitempty"`
}

// AgentDescriptor mirrors AgentDescriptor in hub-protocol-v1.schema.json.
type AgentDescriptor struct {
	ID                               string                       `json:"id"`
	Name                             string                       `json:"name"`
	ProviderKind                     string                       `json:"providerKind"`
	IsBuiltIn                        bool                         `json:"isBuiltIn,omitempty"`
	Installed                        bool                         `json:"installed"`
	Version                          *string                      `json:"version,omitempty"`
	AuthStatus                       string                       `json:"authStatus"`
	TierLabel                        *string                      `json:"tierLabel,omitempty"`
	SupportsSubscriptionQuota        bool                         `json:"supportsSubscriptionQuota,omitempty"`
	SupportsNativeSteer              bool                         `json:"supportsNativeSteer,omitempty"`
	NativeAutoCompactEnvVar          *string                      `json:"nativeAutoCompactEnvVar,omitempty"`
	NativeAutoCompactSupportsPercent bool                         `json:"nativeAutoCompactSupportsPercent,omitempty"`
	ConfigOptions                    []json.RawMessage            `json:"configOptions,omitempty"`
	AvailableCommands                []json.RawMessage            `json:"availableCommands,omitempty"`
	ModelConfigOptions               map[string][]json.RawMessage `json:"modelConfigOptions,omitempty"`
}

// DirectHints advertises optional LAN/P2P direct-transport coordinates for a Node.
type DirectHints struct {
	LanAddrs        []string `json:"lanAddrs,omitempty"`
	IrohEndpointID  string   `json:"irohEndpointId,omitempty"`
	IrohRelayURL    string   `json:"irohRelayUrl,omitempty"`
	CertFingerprint string   `json:"certFingerprint,omitempty"`
}

// NodeInfo is the live presence snapshot exposed by GET /v1/nodes.
type NodeInfo struct {
	NodeID               string            `json:"nodeId"`
	DeviceID             string            `json:"deviceId"`
	Name                 string            `json:"name"`
	Kind                 string            `json:"kind"` // "desktop" | "acpd_daemon"
	Platform             string            `json:"platform,omitempty"`
	Arch                 string            `json:"arch,omitempty"`
	Hostname             string            `json:"hostname,omitempty"`
	AppVersion           string            `json:"appVersion,omitempty"`
	Capabilities         *NodeCapabilities `json:"capabilities,omitempty"`
	Agents               []AgentDescriptor `json:"agents,omitempty"`
	PeerPublicKey        string            `json:"peerPublicKey,omitempty"`
	DirectHints          *DirectHints      `json:"directHints,omitempty"`
	Online               bool              `json:"online"`
	Status               string            `json:"status"` // "online" | "degraded" | "draining"
	ConnectedAt          time.Time         `json:"connectedAt"`
	LastSeenAt           time.Time         `json:"lastSeenAt"`
	ActiveWorkspacePath  *string           `json:"activeWorkspacePath,omitempty"`
	ActiveSessionID      *string           `json:"activeSessionId,omitempty"`
	ActiveSessionCount   int               `json:"activeSessionCount"`
	TotalSessionCount    int               `json:"totalSessionCount,omitempty"`
	HasMoreSessions      bool              `json:"hasMoreSessions,omitempty"`
	RunningSessionCount  int               `json:"runningSessionCount"`
	PendingApprovalCount int               `json:"pendingApprovalCount"`
	Projects             []ProjectSummary  `json:"projects"`
	Sessions             []SessionSummary  `json:"sessions"`
}
