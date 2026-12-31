package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ADR 0007 closed enum constants for catalog/detail separation and file streams.
const (
	DetailTargetKindEntry    = "entry"
	DetailTargetKindApproval = "approval"

	DetailKindToolInput   = "tool_input"
	DetailKindToolOutput  = "tool_output"
	DetailKindDiff        = "diff"
	DetailKindTerminal    = "terminal"
	DetailKindThought     = "thought"
	DetailKindShellStdout = "shell_stdout"
	DetailKindShellStderr = "shell_stderr"
	DetailKindImage       = "image"

	ToolOutputOriginRawOutput   = "raw_output"
	ToolOutputOriginContentText = "content_text"

	FileStreamSourceKindPath       = "path"
	FileStreamSourceKindEntryAsset = "entry_asset"

	ArchiveIncompleteReasonPageLimitExceeded    = "page_limit_exceeded"
	ArchiveIncompleteReasonDeadlineExceeded     = "deadline_exceeded"
	ArchiveIncompleteReasonWorkerDisconnected   = "worker_disconnected"
	ArchiveIncompleteReasonProseSliceIncomplete = "prose_slice_incomplete"
	ArchiveIncompleteReasonMissingPageCursor    = "missing_page_cursor"
	ArchiveIncompleteReasonMalformedEntry       = "malformed_entry"
	ArchiveIncompleteReasonImageFetchFailed     = "image_fetch_failed"
	ArchiveIncompleteReasonImageBudgetExceeded  = "image_budget_exceeded"
)

// CatalogPageCursor identifies a reverse-pagination position across session entries
// and multi-page UTF-8 prose slices (`ADR 0007 §4.3`).
type CatalogPageCursor struct {
	EntrySeq    int64  `json:"entrySeq"`
	TextEndByte *int64 `json:"textEndByte"`
}

// DetailPageCursor identifies a forward-pagination position inside an entry or
// approval's deterministic detail part list (`ADR 0007 §4.4`).
type DetailPageCursor struct {
	PartIndex      int    `json:"partIndex"`
	PartGeneration string `json:"partGeneration"`
	ByteOffset     int64  `json:"byteOffset"`
}

// DetailTarget selects either a transcript entry (top-level or nested landedTrace)
// or an active pending approval for `session.entry.detail.get`.
type DetailTarget struct {
	Kind         string  `json:"kind"` // "entry" | "approval"
	EntryID      string  `json:"entryId,omitempty"`
	TraceEntryID *string `json:"traceEntryId,omitempty"`
	ApprovalID   string  `json:"approvalId,omitempty"`
}

// MarshalJSON emits the strict closed union shape required by `hub-protocol-v1.schema.json`:
// `kind == "entry"` always includes nullable `traceEntryId`; `kind == "approval"` omits entry fields.
func (t DetailTarget) MarshalJSON() ([]byte, error) {
	switch strings.TrimSpace(t.Kind) {
	case DetailTargetKindEntry:
		return json.Marshal(struct {
			Kind         string  `json:"kind"`
			EntryID      string  `json:"entryId"`
			TraceEntryID *string `json:"traceEntryId"`
		}{
			Kind:         DetailTargetKindEntry,
			EntryID:      t.EntryID,
			TraceEntryID: t.TraceEntryID,
		})
	case DetailTargetKindApproval:
		return json.Marshal(struct {
			Kind       string `json:"kind"`
			ApprovalID string `json:"approvalId"`
		}{
			Kind:       DetailTargetKindApproval,
			ApprovalID: t.ApprovalID,
		})
	default:
		type rawAlias DetailTarget
		return json.Marshal(rawAlias(t))
	}
}

// Validate enforces the closed DetailTarget discriminator contract.
func (t DetailTarget) Validate() error {
	switch strings.TrimSpace(t.Kind) {
	case DetailTargetKindEntry:
		if strings.TrimSpace(t.EntryID) == "" {
			return fmt.Errorf("detail target kind %q requires entryId", DetailTargetKindEntry)
		}
		if strings.TrimSpace(t.ApprovalID) != "" {
			return fmt.Errorf("detail target kind %q must not specify approvalId", DetailTargetKindEntry)
		}
		return nil
	case DetailTargetKindApproval:
		if strings.TrimSpace(t.ApprovalID) == "" {
			return fmt.Errorf("detail target kind %q requires approvalId", DetailTargetKindApproval)
		}
		if strings.TrimSpace(t.EntryID) != "" {
			return fmt.Errorf("detail target kind %q must not specify entryId", DetailTargetKindApproval)
		}
		return nil
	default:
		return fmt.Errorf("unsupported detail target kind %q", t.Kind)
	}
}

// TextByteSlice describes a UTF-8 scalar-boundary byte slice within a full string.
type TextByteSlice struct {
	OffsetBytes int64 `json:"offsetBytes"`
	LengthBytes int64 `json:"lengthBytes"`
	TotalBytes  int64 `json:"totalBytes"`
	IsComplete  bool  `json:"isComplete"`
}

// DiffTextSlice describes a UTF-8 scalar-boundary byte slice across oldText/newText of a diff.
type DiffTextSlice struct {
	Section       string `json:"section"` // "old" | "new"
	OffsetBytes   int64  `json:"offsetBytes"`
	LengthBytes   int64  `json:"lengthBytes"`
	TotalOldBytes int64  `json:"totalOldBytes"`
	TotalNewBytes int64  `json:"totalNewBytes"`
	IsComplete    bool   `json:"isComplete"`
}

// DetailPartSummary summarizes one on-demand detail part inside a catalog entry.
type DetailPartSummary struct {
	Kind     string `json:"kind"`
	ByteSize int64  `json:"byteSize"`
	Count    int    `json:"count"`
}

// ToolFileChangeSummary summarizes one modified file in a catalog tool_call entry.
type ToolFileChangeSummary struct {
	Path         string `json:"path"`
	AddedLines   int    `json:"addedLines"`
	RemovedLines int    `json:"removedLines"`
	IsDeleted    bool   `json:"isDeleted"`
}

// EntryAssetSource locates an image binary asset on its owning node for HTTP streaming.
type EntryAssetSource struct {
	Kind         string  `json:"kind"` // "entry_asset"
	SessionID    string  `json:"sessionId"`
	EntryID      string  `json:"entryId"`
	TraceEntryID *string `json:"traceEntryId"`
	AssetID      string  `json:"assetId"`
}

// NodeFileStreamSource is the typed source discriminator carried on `node.file.stream.pull`.
type NodeFileStreamSource struct {
	Kind          string  `json:"kind"` // "path" | "entry_asset"
	Path          string  `json:"path,omitempty"`
	WorkspacePath *string `json:"workspacePath,omitempty"`
	SessionID     string  `json:"sessionId,omitempty"`
	EntryID       string  `json:"entryId,omitempty"`
	TraceEntryID  *string `json:"traceEntryId,omitempty"`
	AssetID       string  `json:"assetId,omitempty"`
}

// MarshalJSON emits the strict closed union shape required by `hub-protocol-v1.schema.json`.
func (s NodeFileStreamSource) MarshalJSON() ([]byte, error) {
	switch strings.TrimSpace(s.Kind) {
	case FileStreamSourceKindEntryAsset:
		return json.Marshal(struct {
			Kind         string  `json:"kind"`
			SessionID    string  `json:"sessionId"`
			EntryID      string  `json:"entryId"`
			TraceEntryID *string `json:"traceEntryId"`
			AssetID      string  `json:"assetId"`
		}{
			Kind:         FileStreamSourceKindEntryAsset,
			SessionID:    s.SessionID,
			EntryID:      s.EntryID,
			TraceEntryID: s.TraceEntryID,
			AssetID:      s.AssetID,
		})
	case FileStreamSourceKindPath:
		return json.Marshal(struct {
			Kind          string  `json:"kind"`
			Path          string  `json:"path"`
			WorkspacePath *string `json:"workspacePath,omitempty"`
		}{
			Kind:          FileStreamSourceKindPath,
			Path:          s.Path,
			WorkspacePath: s.WorkspacePath,
		})
	default:
		type rawAlias NodeFileStreamSource
		return json.Marshal(rawAlias(s))
	}
}

// SessionEntryDetailGetPayload is the `session.entry.detail.get` request payload.
type SessionEntryDetailGetPayload struct {
	NodeID         string            `json:"nodeId,omitempty"`
	SessionID      string            `json:"sessionId"`
	Target         DetailTarget      `json:"target"`
	Kinds          []string          `json:"kinds,omitempty"`
	Cursor         *DetailPageCursor `json:"cursor"`
	IfNoneMatchTag string            `json:"ifNoneMatchTag,omitempty"`
}

// DetailPageItem mirrors one paginated item in `session.entry.detail.result.items`.
type DetailPageItem struct {
	Kind           string            `json:"kind"`
	PartIndex      int               `json:"partIndex"`
	PartGeneration string            `json:"partGeneration"`
	Replaced       bool              `json:"replaced"`
	Origin         string            `json:"origin,omitempty"`
	Encoding       string            `json:"encoding,omitempty"`
	Data           string            `json:"data,omitempty"`
	Text           string            `json:"text,omitempty"`
	Output         string            `json:"output,omitempty"`
	TerminalID     string            `json:"terminalId,omitempty"`
	Command        *string           `json:"command,omitempty"`
	ExitCode       *int              `json:"exitCode,omitempty"`
	Path           string            `json:"path,omitempty"`
	IsDeleted      bool              `json:"isDeleted,omitempty"`
	AddedLines     int               `json:"addedLines,omitempty"`
	RemovedLines   int               `json:"removedLines,omitempty"`
	OldText        *string           `json:"oldText,omitempty"`
	NewText        string            `json:"newText,omitempty"`
	AssetID        string            `json:"assetId,omitempty"`
	MimeType       string            `json:"mimeType,omitempty"`
	ByteSize       int64             `json:"byteSize,omitempty"`
	Width          *int              `json:"width,omitempty"`
	Height         *int              `json:"height,omitempty"`
	SHA256         string            `json:"sha256,omitempty"`
	Source         *EntryAssetSource `json:"source,omitempty"`
	Slice          json.RawMessage   `json:"slice,omitempty"`
}

// MarshalJSON emits the closed per-kind shape required by `DetailPageItem` in
// `hub-protocol-v1.schema.json` so required zero values (such as `isDeleted: false`,
// `addedLines: 0`, `newText: ""`, or `exitCode: null`) are preserved without leaking
// fields belonging to other variants.
func (d DetailPageItem) MarshalJSON() ([]byte, error) {
	switch strings.TrimSpace(d.Kind) {
	case DetailKindToolInput:
		return json.Marshal(struct {
			Kind           string          `json:"kind"`
			PartIndex      int             `json:"partIndex"`
			PartGeneration string          `json:"partGeneration"`
			Replaced       bool            `json:"replaced"`
			Encoding       string          `json:"encoding"`
			Data           string          `json:"data"`
			Slice          json.RawMessage `json:"slice"`
		}{
			Kind:           d.Kind,
			PartIndex:      d.PartIndex,
			PartGeneration: d.PartGeneration,
			Replaced:       d.Replaced,
			Encoding:       d.Encoding,
			Data:           d.Data,
			Slice:          d.Slice,
		})
	case DetailKindToolOutput:
		return json.Marshal(struct {
			Kind           string          `json:"kind"`
			PartIndex      int             `json:"partIndex"`
			PartGeneration string          `json:"partGeneration"`
			Replaced       bool            `json:"replaced"`
			Origin         string          `json:"origin"`
			Encoding       string          `json:"encoding"`
			Data           string          `json:"data"`
			Slice          json.RawMessage `json:"slice"`
		}{
			Kind:           d.Kind,
			PartIndex:      d.PartIndex,
			PartGeneration: d.PartGeneration,
			Replaced:       d.Replaced,
			Origin:         d.Origin,
			Encoding:       d.Encoding,
			Data:           d.Data,
			Slice:          d.Slice,
		})
	case DetailKindDiff:
		return json.Marshal(struct {
			Kind           string          `json:"kind"`
			PartIndex      int             `json:"partIndex"`
			PartGeneration string          `json:"partGeneration"`
			Replaced       bool            `json:"replaced"`
			Path           string          `json:"path"`
			IsDeleted      bool            `json:"isDeleted"`
			AddedLines     int             `json:"addedLines"`
			RemovedLines   int             `json:"removedLines"`
			OldText        *string         `json:"oldText"`
			NewText        string          `json:"newText"`
			Slice          json.RawMessage `json:"slice"`
		}{
			Kind:           d.Kind,
			PartIndex:      d.PartIndex,
			PartGeneration: d.PartGeneration,
			Replaced:       d.Replaced,
			Path:           d.Path,
			IsDeleted:      d.IsDeleted,
			AddedLines:     d.AddedLines,
			RemovedLines:   d.RemovedLines,
			OldText:        d.OldText,
			NewText:        d.NewText,
			Slice:          d.Slice,
		})
	case DetailKindTerminal:
		return json.Marshal(struct {
			Kind           string          `json:"kind"`
			PartIndex      int             `json:"partIndex"`
			PartGeneration string          `json:"partGeneration"`
			Replaced       bool            `json:"replaced"`
			TerminalID     string          `json:"terminalId"`
			Command        *string         `json:"command"`
			ExitCode       *int            `json:"exitCode"`
			Output         string          `json:"output"`
			Slice          json.RawMessage `json:"slice"`
		}{
			Kind:           d.Kind,
			PartIndex:      d.PartIndex,
			PartGeneration: d.PartGeneration,
			Replaced:       d.Replaced,
			TerminalID:     d.TerminalID,
			Command:        d.Command,
			ExitCode:       d.ExitCode,
			Output:         d.Output,
			Slice:          d.Slice,
		})
	case DetailKindThought:
		return json.Marshal(struct {
			Kind           string          `json:"kind"`
			PartIndex      int             `json:"partIndex"`
			PartGeneration string          `json:"partGeneration"`
			Replaced       bool            `json:"replaced"`
			Text           string          `json:"text"`
			Slice          json.RawMessage `json:"slice"`
		}{
			Kind:           d.Kind,
			PartIndex:      d.PartIndex,
			PartGeneration: d.PartGeneration,
			Replaced:       d.Replaced,
			Text:           d.Text,
			Slice:          d.Slice,
		})
	case DetailKindShellStdout, DetailKindShellStderr:
		return json.Marshal(struct {
			Kind           string          `json:"kind"`
			PartIndex      int             `json:"partIndex"`
			PartGeneration string          `json:"partGeneration"`
			Replaced       bool            `json:"replaced"`
			Data           string          `json:"data"`
			Slice          json.RawMessage `json:"slice"`
		}{
			Kind:           d.Kind,
			PartIndex:      d.PartIndex,
			PartGeneration: d.PartGeneration,
			Replaced:       d.Replaced,
			Data:           d.Data,
			Slice:          d.Slice,
		})
	case DetailKindImage:
		return json.Marshal(struct {
			Kind           string            `json:"kind"`
			PartIndex      int               `json:"partIndex"`
			PartGeneration string            `json:"partGeneration"`
			Replaced       bool              `json:"replaced"`
			AssetID        string            `json:"assetId"`
			MimeType       string            `json:"mimeType"`
			ByteSize       int64             `json:"byteSize"`
			Width          *int              `json:"width,omitempty"`
			Height         *int              `json:"height,omitempty"`
			SHA256         string            `json:"sha256,omitempty"`
			Source         *EntryAssetSource `json:"source"`
		}{
			Kind:           d.Kind,
			PartIndex:      d.PartIndex,
			PartGeneration: d.PartGeneration,
			Replaced:       d.Replaced,
			AssetID:        d.AssetID,
			MimeType:       d.MimeType,
			ByteSize:       d.ByteSize,
			Width:          d.Width,
			Height:         d.Height,
			SHA256:         d.SHA256,
			Source:         d.Source,
		})
	default:
		type rawAlias DetailPageItem
		return json.Marshal(rawAlias(d))
	}
}

// DecodeTextSlice decodes Slice as a TextByteSlice.
func (d DetailPageItem) DecodeTextSlice() (TextByteSlice, error) {
	var out TextByteSlice
	if len(d.Slice) == 0 {
		return out, fmt.Errorf("detail item missing text slice")
	}
	if err := json.Unmarshal(d.Slice, &out); err != nil {
		return out, err
	}
	return out, nil
}

// DecodeDiffSlice decodes Slice as a DiffTextSlice.
func (d DetailPageItem) DecodeDiffSlice() (DiffTextSlice, error) {
	var out DiffTextSlice
	if len(d.Slice) == 0 {
		return out, fmt.Errorf("diff detail item missing diff slice")
	}
	if err := json.Unmarshal(d.Slice, &out); err != nil {
		return out, err
	}
	return out, nil
}

// SessionEntryDetailResultPayload is the `session.entry.detail.result` response payload.
type SessionEntryDetailResultPayload struct {
	SessionID    string            `json:"sessionId"`
	Target       DetailTarget      `json:"target"`
	DetailTag    string            `json:"detailTag"`
	NotModified  bool              `json:"notModified"`
	ResetToStart bool              `json:"resetToStart"`
	Items        []DetailPageItem  `json:"items"`
	HasMore      bool              `json:"hasMore"`
	NextCursor   *DetailPageCursor `json:"nextCursor"`
}

// SessionEntriesPageResultPayload is the `session.entries.page.result` response payload.
type SessionEntriesPageResultPayload struct {
	SessionID        string             `json:"sessionId"`
	Entries          []json.RawMessage  `json:"entries"`
	TotalEntryCount  int64              `json:"totalEntryCount"`
	HasMoreBefore    bool               `json:"hasMoreBefore"`
	NextBeforeCursor *CatalogPageCursor `json:"nextBeforeCursor"`
}

// SessionDiffsReadPayload is the `session.diffs.read` request payload (`ADR 0007 §4.8`).
type SessionDiffsReadPayload struct {
	SessionID       string `json:"sessionId"`
	IncludeContent  *bool  `json:"includeContent,omitempty"`
	MaxCharsPerDiff *int   `json:"maxCharsPerDiff,omitempty"`
}

// SessionDiffsResultPayload is the `session.diffs.result` response payload (`ADR 0007 §4.8`).
type SessionDiffsResultPayload struct {
	SessionID     string            `json:"sessionId"`
	SessionTitle  string            `json:"sessionTitle"`
	WorkspacePath string            `json:"workspacePath"`
	DiffCount     int               `json:"diffCount"`
	Diffs         []json.RawMessage `json:"diffs"`
}
