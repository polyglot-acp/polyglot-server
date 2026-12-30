package chat

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"

	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	// DefaultMaxArchiveDetailPagesPerEntry caps detail pages fetched per entry during
	// worker teardown archival (`ADR 0007 §4.8`: 32 pages ≈ 8 MiB per entry).
	DefaultMaxArchiveDetailPagesPerEntry = 32
	// DefaultMaxArchiveTotalPages caps total catalog + detail pages fetched across an
	// entire worker teardown archival drain (`ADR 0007 §4.8`: 256 pages ≈ 64 MiB).
	DefaultMaxArchiveTotalPages = 256
	// DefaultArchiveDrainDeadline caps wall-clock time spent archiving a worker before
	// teardown proceeds (`ADR 0007 §4.8`: 30 seconds).
	DefaultArchiveDrainDeadline = 30 * time.Second
	// DefaultMaxArchiveInlineImageBytes caps per-image binary size inlined during archival
	// before retaining the lightweight ImageAssetRef metadata (`ADR 0007 §4.8`).
	DefaultMaxArchiveInlineImageBytes int64 = 4 << 20
)

// ArchiveLimits configures the hard bounds enforced by worker teardown archival (`ADR 0007 §4.8`).
type ArchiveLimits struct {
	MaxDetailPagesPerEntry int
	MaxTotalPages          int
	DrainDeadline          time.Duration
	MaxInlineImageBytes    int64
}

func resolveArchiveLimits(in *ArchiveLimits) ArchiveLimits {
	out := ArchiveLimits{
		MaxDetailPagesPerEntry: DefaultMaxArchiveDetailPagesPerEntry,
		MaxTotalPages:          DefaultMaxArchiveTotalPages,
		DrainDeadline:          DefaultArchiveDrainDeadline,
		MaxInlineImageBytes:    DefaultMaxArchiveInlineImageBytes,
	}
	if in == nil {
		return out
	}
	if in.MaxDetailPagesPerEntry > 0 {
		out.MaxDetailPagesPerEntry = in.MaxDetailPagesPerEntry
	}
	if in.MaxTotalPages > 0 {
		out.MaxTotalPages = in.MaxTotalPages
	}
	if in.DrainDeadline > 0 {
		out.DrainDeadline = in.DrainDeadline
	}
	if in.MaxInlineImageBytes > 0 {
		out.MaxInlineImageBytes = in.MaxInlineImageBytes
	}
	return out
}

type rawSnapshotEnvelope struct {
	Entries          []json.RawMessage           `json:"entries"`
	TotalEntryCount  *int64                      `json:"totalEntryCount,omitempty"`
	HasMoreBefore    *bool                       `json:"hasMoreBefore,omitempty"`
	NextBeforeCursor *protocol.CatalogPageCursor `json:"nextBeforeCursor,omitempty"`
}

type catalogWireEntry struct {
	protocol.TranscriptEntry
	Seq          *int64                           `json:"seq,omitempty"`
	TextSlice    *protocol.TextByteSlice          `json:"textSlice,omitempty"`
	SummarySlice *protocol.TextByteSlice          `json:"summarySlice,omitempty"`
	ChangedFiles []protocol.ToolFileChangeSummary `json:"changedFiles,omitempty"`
	ToolName     string                           `json:"toolName,omitempty"`
	Portal       json.RawMessage                  `json:"portal,omitempty"`
	LandedTrace  []json.RawMessage                `json:"landedTrace,omitempty"`
}

func isCatalogSnapshotPayload(raw rawSnapshotEnvelope) bool {
	return raw.TotalEntryCount != nil || raw.HasMoreBefore != nil || raw.NextBeforeCursor != nil
}

type textChunk struct {
	offset int64
	text   string
}

type assembledCatalogEntry struct {
	seq          int64
	order        int
	base         catalogWireEntry
	textChunks   []textChunk
	hasTextSlice bool
	textTotal    int64
	sumChunks    []textChunk
	hasSumSlice  bool
	sumTotal     int64
	traceEntries []catalogWireEntry
}

func (a *assembledCatalogEntry) finalizeProse(incompleteReason string) {
	if a.hasTextSlice && len(a.textChunks) > 0 {
		sort.Slice(a.textChunks, func(i, j int) bool {
			return a.textChunks[i].offset < a.textChunks[j].offset
		})
		var b strings.Builder
		var expected int64
		complete := true
		for _, c := range a.textChunks {
			if c.offset != expected {
				complete = false
			}
			b.WriteString(c.text)
			expected = c.offset + int64(len(c.text))
		}
		if expected < a.textTotal {
			complete = false
		}
		a.base.Text = b.String()
		if !complete && incompleteReason != "" {
			a.base.ArchiveIncomplete = true
			a.base.ArchiveIncompleteReason = incompleteReason
		}
	}
	if a.hasSumSlice && len(a.sumChunks) > 0 {
		sort.Slice(a.sumChunks, func(i, j int) bool {
			return a.sumChunks[i].offset < a.sumChunks[j].offset
		})
		var b strings.Builder
		var expected int64
		complete := true
		for _, c := range a.sumChunks {
			if c.offset != expected {
				complete = false
			}
			b.WriteString(c.text)
			expected = c.offset + int64(len(c.text))
		}
		if expected < a.sumTotal {
			complete = false
		}
		s := b.String()
		a.base.Summary = &s
		if !complete && incompleteReason != "" {
			a.base.ArchiveIncomplete = true
			a.base.ArchiveIncompleteReason = incompleteReason
		}
	}
}

type detailPartAccumulator struct {
	kind         string
	encoding     string
	textBuf      strings.Builder
	path         string
	isDeleted    bool
	addedLines   int
	removedLines int
	oldBuf       strings.Builder
	hasOldText   bool
	newBuf       strings.Builder
	terminalID   string
	command      *string
	exitCode     *int
	imageItem    *protocol.DetailPageItem
}

func classifyArchiveError(ctx context.Context, err error) string {
	if errors.Is(err, hub.ErrWorkerDisconnected) {
		return protocol.ArchiveIncompleteReasonWorkerDisconnected
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return protocol.ArchiveIncompleteReasonDeadlineExceeded
	}
	return ""
}

// fetchWorkerEntriesBeforeStop drains canonical transcript entries from an online
// cloud worker node prior to teardown or re-hydration (`ADR 0007 §4.8`).
//
// In catalog mode, it reverse-paginates `session.entries.page` and forward-paginates
// `session.entry.detail.get` within strict per-entry (32), total-page (256), and wall-clock
// (30s) caps. On partial drain, everything retrieved so far is returned with explicit
// `archiveIncomplete` annotations and a structured `slog.Warn` so teardown never hangs or drops data.
//
// TRANSITIONAL(ADR-0007-S1): Prior to PR S2 (`acpd-daemon.lock.json` bump + strict validation),
// legacy pre-ADR daemons return full inline entries without catalog `details`/`detailTag` fields;
// those entries are persisted verbatim without setting `archiveIncomplete`. Delete this branch in PR S2.
func (m *Manager) fetchWorkerEntriesBeforeStop(
	ctx context.Context,
	nodeID string,
	sessionID string,
) ([]protocol.TranscriptEntry, bool) {
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.pull_worker_entries")
	defer span.End()
	span.SetAttributes(
		attribute.String("hub.node_id", nodeID),
		attribute.String("chat.session_id", sessionID),
	)

	if m.hub == nil || strings.TrimSpace(nodeID) == "" {
		return nil, false
	}

	limits := m.archiveLimits
	drainCtx, cancel := context.WithTimeout(ctx, limits.DrainDeadline)
	defer cancel()

	rawPayload, err := m.hub.FetchSessionSnapshotRaw(drainCtx, nodeID, sessionID)
	if err != nil {
		span.SetAttributes(attribute.String("chat.worker_sync_error", err.Error()))
		slog.Warn(
			"failed to pull worker transcript snapshot before teardown; proceeding with teardown",
			"nodeId", nodeID,
			"sessionId", sessionID,
			"err", err,
		)
		return nil, false
	}

	var rawSnap rawSnapshotEnvelope
	if err := json.Unmarshal(rawPayload, &rawSnap); err != nil {
		span.SetAttributes(attribute.String("chat.worker_sync_error", err.Error()))
		slog.Warn(
			"failed to decode worker transcript snapshot before teardown; proceeding with teardown",
			"nodeId", nodeID,
			"sessionId", sessionID,
			"err", err,
		)
		return nil, false
	}

	// TRANSITIONAL(ADR-0007-S1): Legacy pre-ADR-0007 daemon returns complete inline entries.
	// Persist verbatim without dropping fields and without setting archiveIncomplete.
	// Delete this transitional branch in PR S2 when acpd-daemon.lock.json is bumped.
	if !isCatalogSnapshotPayload(rawSnap) {
		legacyEntries := make([]protocol.TranscriptEntry, 0, len(rawSnap.Entries))
		for _, rawEntry := range rawSnap.Entries {
			var e protocol.TranscriptEntry
			if err := json.Unmarshal(rawEntry, &e); err != nil {
				slog.Warn("skipping malformed legacy worker entry during archival",
					"nodeId", nodeID, "sessionId", sessionID, "err", err)
				continue
			}
			e.ArchiveIncomplete = false
			e.ArchiveIncompleteReason = ""
			legacyEntries = append(legacyEntries, e)
		}
		span.SetAttributes(
			attribute.Int("chat.worker_remote_entries", len(legacyEntries)),
			attribute.Bool("chat.worker_legacy_passthrough", true),
		)
		return legacyEntries, true
	}

	// ADR 0007 Catalog Mode: Step 1 — collect snapshot tail + reverse catalog pages.
	byID := make(map[string]*assembledCatalogEntry, len(rawSnap.Entries))
	orderedKeys := make([]string, 0, len(rawSnap.Entries))
	orderCounter := 0

	ingestCatalogEntries := func(rawList []json.RawMessage) {
		for _, rawItem := range rawList {
			var wire catalogWireEntry
			if err := json.Unmarshal(rawItem, &wire); err != nil {
				slog.Warn("skipping malformed catalog worker entry during archival",
					"nodeId", nodeID, "sessionId", sessionID, "err", err)
				continue
			}
			key := strings.TrimSpace(wire.ID)
			if key == "" {
				continue
			}
			acc, exists := byID[key]
			if !exists {
				seq := int64(orderCounter)
				if wire.Seq != nil {
					seq = *wire.Seq
				}
				acc = &assembledCatalogEntry{
					seq:   seq,
					order: orderCounter,
					base:  wire,
				}
				orderCounter++
				for _, traceRaw := range wire.LandedTrace {
					var tw catalogWireEntry
					if err := json.Unmarshal(traceRaw, &tw); err == nil && strings.TrimSpace(tw.ID) != "" {
						acc.traceEntries = append(acc.traceEntries, tw)
					}
				}
				byID[key] = acc
				orderedKeys = append(orderedKeys, key)
			} else if wire.Seq != nil && *wire.Seq < acc.seq {
				acc.seq = *wire.Seq
			}

			if wire.TextSlice != nil {
				acc.hasTextSlice = true
				if wire.TextSlice.TotalBytes > acc.textTotal {
					acc.textTotal = wire.TextSlice.TotalBytes
				}
				acc.textChunks = append(acc.textChunks, textChunk{
					offset: wire.TextSlice.OffsetBytes,
					text:   wire.Text,
				})
			}
			if wire.SummarySlice != nil && wire.Summary != nil {
				acc.hasSumSlice = true
				if wire.SummarySlice.TotalBytes > acc.sumTotal {
					acc.sumTotal = wire.SummarySlice.TotalBytes
				}
				acc.sumChunks = append(acc.sumChunks, textChunk{
					offset: wire.SummarySlice.OffsetBytes,
					text:   *wire.Summary,
				})
			}
		}
	}

	ingestCatalogEntries(rawSnap.Entries)

	totalPagesUsed := 0
	abortReason := ""

	hasMoreBefore := rawSnap.HasMoreBefore != nil && *rawSnap.HasMoreBefore
	beforeCursor := rawSnap.NextBeforeCursor

	for hasMoreBefore && beforeCursor != nil {
		if totalPagesUsed >= limits.MaxTotalPages {
			abortReason = protocol.ArchiveIncompleteReasonPageLimitExceeded
			break
		}
		if drainCtx.Err() != nil {
			abortReason = protocol.ArchiveIncompleteReasonDeadlineExceeded
			break
		}
		totalPagesUsed++
		pageRes, err := m.hub.FetchSessionEntriesPage(drainCtx, nodeID, protocol.SessionEntriesPagePayload{
			NodeID:       nodeID,
			SessionID:    sessionID,
			BeforeCursor: beforeCursor,
		})
		if err != nil {
			if reason := classifyArchiveError(drainCtx, err); reason != "" {
				abortReason = reason
			} else {
				abortReason = protocol.ArchiveIncompleteReasonWorkerDisconnected
			}
			break
		}
		ingestCatalogEntries(pageRes.Entries)
		hasMoreBefore = pageRes.HasMoreBefore
		beforeCursor = pageRes.NextBeforeCursor
	}

	// Sort assembled catalog entries in deterministic ascending seq order.
	assembled := make([]*assembledCatalogEntry, 0, len(orderedKeys))
	for _, k := range orderedKeys {
		item := byID[k]
		item.finalizeProse(abortReason)
		assembled = append(assembled, item)
	}
	sort.SliceStable(assembled, func(i, j int) bool {
		if assembled[i].seq != assembled[j].seq {
			return assembled[i].seq < assembled[j].seq
		}
		return assembled[i].order < assembled[j].order
	})
	// If Step 1 reverse catalog pagination aborted before reaching the start of history,
	// annotate the oldest retrieved entry so omitted older entries are never silently unmarked.
	if abortReason != "" && len(assembled) > 0 && !assembled[0].base.ArchiveIncomplete {
		assembled[0].base.ArchiveIncomplete = true
		assembled[0].base.ArchiveIncompleteReason = abortReason
	}

	// Step 2 — forward-paginate details for every entry (and nested landedTrace item)
	// declaring non-empty `details`, strictly bounded by per-entry, total-page, and deadline caps.
	incompleteCount := 0
	firstReason := abortReason
	outEntries := make([]protocol.TranscriptEntry, 0, len(assembled))

	for _, item := range assembled {
		entry, entryIncomplete, entryReason := m.reconstructCatalogEntry(
			drainCtx,
			nodeID,
			sessionID,
			item.base,
			nil,
			&totalPagesUsed,
			&abortReason,
			limits,
		)
		if entryIncomplete {
			incompleteCount++
			if firstReason == "" {
				firstReason = entryReason
			}
		}

		// Reconstruct nested landedTrace entries on assistant_message.
		if len(item.traceEntries) > 0 {
			traceOut := make([]protocol.TranscriptEntry, 0, len(item.traceEntries))
			for _, tw := range item.traceEntries {
				parentID := item.base.ID
				trEntry, trIncomplete, trReason := m.reconstructCatalogEntry(
					drainCtx,
					nodeID,
					sessionID,
					tw,
					&parentID,
					&totalPagesUsed,
					&abortReason,
					limits,
				)
				if trIncomplete {
					incompleteCount++
					if firstReason == "" {
						firstReason = trReason
					}
					entry.ArchiveIncomplete = true
					if entry.ArchiveIncompleteReason == "" {
						entry.ArchiveIncompleteReason = trReason
					}
				}
				traceOut = append(traceOut, trEntry)
			}
			entry.LandedTrace = traceOut
		}

		if item.base.ArchiveIncomplete {
			entry.ArchiveIncomplete = true
			if entry.ArchiveIncompleteReason == "" {
				entry.ArchiveIncompleteReason = item.base.ArchiveIncompleteReason
			}
			if !entryIncomplete {
				incompleteCount++
				if firstReason == "" {
					firstReason = entry.ArchiveIncompleteReason
				}
			}
		}
		outEntries = append(outEntries, entry)
	}

	if incompleteCount > 0 || abortReason != "" {
		if firstReason == "" {
			firstReason = abortReason
		}
		span.SetAttributes(
			attribute.Int("chat.archive_incomplete_entries", incompleteCount),
			attribute.String("chat.archive_incomplete_reason", firstReason),
			attribute.Int("chat.archive_pages_used", totalPagesUsed),
		)
		slog.Warn(
			"cloud worker archival completed with incomplete entries; committing retrieved data before stop",
			"nodeId", nodeID,
			"sessionId", sessionID,
			"totalEntries", len(outEntries),
			"incompleteEntries", incompleteCount,
			"pagesUsed", totalPagesUsed,
			"reason", firstReason,
		)
	}
	span.SetAttributes(
		attribute.Int("chat.worker_remote_entries", len(outEntries)),
		attribute.Int("chat.archive_pages_used", totalPagesUsed),
	)
	return outEntries, true
}

func (m *Manager) reconstructCatalogEntry(
	drainCtx context.Context,
	nodeID string,
	sessionID string,
	wire catalogWireEntry,
	parentEntryID *string,
	totalPagesUsed *int,
	abortReason *string,
	limits ArchiveLimits,
) (protocol.TranscriptEntry, bool, string) {
	entry := wire.TranscriptEntry
	// Populate diffFiles from catalog changedFiles when present.
	if len(wire.ChangedFiles) > 0 && len(entry.DiffFiles) == 0 {
		diffFiles := make([]string, 0, len(wire.ChangedFiles))
		for _, cf := range wire.ChangedFiles {
			if p := strings.TrimSpace(cf.Path); p != "" {
				diffFiles = append(diffFiles, p)
			}
		}
		entry.DiffFiles = diffFiles
	}

	if len(wire.Details) == 0 {
		// Entry requires no on-demand detail fetch; clear catalog-only marker fields.
		entry.Details = nil
		entry.DetailTag = ""
		return entry, false, ""
	}

	if *abortReason != "" {
		entry.Details = wire.Details
		entry.DetailTag = wire.DetailTag
		entry.ArchiveIncomplete = true
		entry.ArchiveIncompleteReason = *abortReason
		return entry, true, *abortReason
	}

	target := protocol.DetailTarget{
		Kind:    protocol.DetailTargetKindEntry,
		EntryID: wire.ID,
	}
	if parentEntryID != nil {
		traceID := wire.ID
		target.EntryID = *parentEntryID
		target.TraceEntryID = &traceID
	}

	parts := make(map[int]*detailPartAccumulator)
	var cursor *protocol.DetailPageCursor
	entryPages := 0
	incompleteReason := ""

	for {
		if *totalPagesUsed >= limits.MaxTotalPages {
			*abortReason = protocol.ArchiveIncompleteReasonPageLimitExceeded
			incompleteReason = protocol.ArchiveIncompleteReasonPageLimitExceeded
			break
		}
		if entryPages >= limits.MaxDetailPagesPerEntry {
			incompleteReason = protocol.ArchiveIncompleteReasonPageLimitExceeded
			break
		}
		if drainCtx.Err() != nil {
			*abortReason = protocol.ArchiveIncompleteReasonDeadlineExceeded
			incompleteReason = protocol.ArchiveIncompleteReasonDeadlineExceeded
			break
		}

		entryPages++
		*totalPagesUsed++

		res, err := m.hub.FetchSessionEntryDetail(drainCtx, nodeID, protocol.SessionEntryDetailGetPayload{
			NodeID:    nodeID,
			SessionID: sessionID,
			Target:    target,
			Cursor:    cursor,
		})
		if err != nil {
			if reason := classifyArchiveError(drainCtx, err); reason != "" {
				*abortReason = reason
				incompleteReason = reason
			} else {
				incompleteReason = protocol.ArchiveIncompleteReasonWorkerDisconnected
			}
			break
		}

		if res.ResetToStart {
			parts = make(map[int]*detailPartAccumulator)
		}
		for i := range res.Items {
			item := res.Items[i]
			acc, exists := parts[item.PartIndex]
			if !exists || item.Replaced {
				acc = &detailPartAccumulator{kind: item.Kind}
				parts[item.PartIndex] = acc
			}
			applyDetailItemToAccumulator(acc, item)
		}

		if !res.HasMore || res.NextCursor == nil {
			break
		}
		cursor = res.NextCursor
	}

	m.applyAccumulatedPartsToEntry(drainCtx, nodeID, &entry, parts, limits)

	if incompleteReason != "" {
		entry.Details = wire.Details
		entry.DetailTag = wire.DetailTag
		entry.ArchiveIncomplete = true
		entry.ArchiveIncompleteReason = incompleteReason
		return entry, true, incompleteReason
	}

	// Complete reconstruction succeeded: clear catalog-only summary markers.
	entry.Details = nil
	entry.DetailTag = ""
	entry.ArchiveIncomplete = false
	entry.ArchiveIncompleteReason = ""
	return entry, false, ""
}

func applyDetailItemToAccumulator(acc *detailPartAccumulator, item protocol.DetailPageItem) {
	acc.kind = item.Kind
	switch item.Kind {
	case protocol.DetailKindToolInput, protocol.DetailKindToolOutput, protocol.DetailKindShellStdout, protocol.DetailKindShellStderr:
		if item.Encoding != "" {
			acc.encoding = item.Encoding
		}
		acc.textBuf.WriteString(item.Data)
	case protocol.DetailKindThought:
		acc.textBuf.WriteString(item.Text)
	case protocol.DetailKindTerminal:
		if item.TerminalID != "" {
			acc.terminalID = item.TerminalID
		}
		if item.Command != nil {
			acc.command = item.Command
		}
		if item.ExitCode != nil {
			acc.exitCode = item.ExitCode
		}
		acc.textBuf.WriteString(item.Output)
	case protocol.DetailKindDiff:
		if item.Path != "" {
			acc.path = item.Path
		}
		acc.isDeleted = item.IsDeleted
		if item.AddedLines > 0 {
			acc.addedLines = item.AddedLines
		}
		if item.RemovedLines > 0 {
			acc.removedLines = item.RemovedLines
		}
		if diffSlice, err := item.DecodeDiffSlice(); err == nil {
			if diffSlice.Section == "old" {
				if item.OldText != nil {
					acc.hasOldText = true
					acc.oldBuf.WriteString(*item.OldText)
				}
			} else {
				if item.OldText != nil {
					acc.hasOldText = true
					acc.oldBuf.WriteString(*item.OldText)
				}
				acc.newBuf.WriteString(item.NewText)
			}
		} else {
			if item.OldText != nil {
				acc.hasOldText = true
				acc.oldBuf.WriteString(*item.OldText)
			}
			acc.newBuf.WriteString(item.NewText)
		}
	case protocol.DetailKindImage:
		copied := item
		acc.imageItem = &copied
	}
}

func (m *Manager) applyAccumulatedPartsToEntry(
	drainCtx context.Context,
	nodeID string,
	entry *protocol.TranscriptEntry,
	parts map[int]*detailPartAccumulator,
	limits ArchiveLimits,
) {
	if len(parts) == 0 {
		return
	}
	indices := make([]int, 0, len(parts))
	for idx := range parts {
		indices = append(indices, idx)
	}
	sort.Ints(indices)

	var contentBlocks []json.RawMessage
	var toolOutputs []*detailPartAccumulator
	for _, idx := range indices {
		acc := parts[idx]
		switch acc.kind {
		case protocol.DetailKindToolInput:
			entry.RawInput = encodeToolPayload(acc.encoding, acc.textBuf.String())
		case protocol.DetailKindToolOutput:
			toolOutputs = append(toolOutputs, acc)
		case protocol.DetailKindThought:
			entry.Text = acc.textBuf.String()
		case protocol.DetailKindShellStdout:
			entry.Stdout = acc.textBuf.String()
		case protocol.DetailKindShellStderr:
			entry.Stderr = acc.textBuf.String()
		case protocol.DetailKindDiff:
			diffObj := map[string]any{
				"type":    "diff",
				"path":    acc.path,
				"newText": acc.newBuf.String(),
			}
			if acc.hasOldText {
				diffObj["oldText"] = acc.oldBuf.String()
			}
			if raw, err := json.Marshal(diffObj); err == nil {
				contentBlocks = append(contentBlocks, raw)
			}
		case protocol.DetailKindTerminal:
			termObj := map[string]any{
				"type":       "terminal",
				"terminalId": acc.terminalID,
				"output":     acc.textBuf.String(),
			}
			if acc.command != nil {
				termObj["command"] = *acc.command
			}
			if acc.exitCode != nil {
				termObj["exitCode"] = *acc.exitCode
			}
			if raw, err := json.Marshal(termObj); err == nil {
				contentBlocks = append(contentBlocks, raw)
			}
		case protocol.DetailKindImage:
			if acc.imageItem == nil {
				continue
			}
			img := acc.imageItem
			inlined := false
			if img.Source != nil && img.ByteSize > 0 && img.ByteSize <= limits.MaxInlineImageBytes && drainCtx.Err() == nil {
				if mime, rawBytes, err := m.hub.StreamEntryAsset(drainCtx, nodeID, *img.Source, limits.MaxInlineImageBytes); err == nil {
					if img.MimeType != "" {
						mime = img.MimeType
					}
					imgBlock := map[string]any{
						"type": "content",
						"content": map[string]any{
							"type":     "image",
							"mimeType": mime,
							"data":     base64.StdEncoding.EncodeToString(rawBytes),
						},
					}
					if raw, err := json.Marshal(imgBlock); err == nil {
						contentBlocks = append(contentBlocks, raw)
						inlined = true
					}
				}
			}
			if !inlined {
				refBlock := map[string]any{
					"type": "content",
					"content": map[string]any{
						"type":     "image_asset_ref",
						"assetId":  img.AssetID,
						"mimeType": img.MimeType,
						"byteSize": img.ByteSize,
						"sha256":   img.SHA256,
						"source":   img.Source,
					},
				}
				if raw, err := json.Marshal(refBlock); err == nil {
					contentBlocks = append(contentBlocks, raw)
				}
			}
		}
	}

	// Preserve every tool_output part losslessly: earlier parts originate from content[]
	// text/resource blocks and are restored into contentBlocks, while the final part populates RawOutput.
	if len(toolOutputs) > 0 {
		for _, extra := range toolOutputs[:len(toolOutputs)-1] {
			textBlock := map[string]any{
				"type": "content",
				"content": map[string]any{
					"type": "text",
					"text": extra.textBuf.String(),
				},
			}
			if raw, err := json.Marshal(textBlock); err == nil {
				contentBlocks = append(contentBlocks, raw)
			}
		}
		lastOut := toolOutputs[len(toolOutputs)-1]
		entry.RawOutput = encodeToolPayload(lastOut.encoding, lastOut.textBuf.String())
	}

	if len(contentBlocks) > 0 {
		entry.Content = contentBlocks
	}
}

func encodeToolPayload(encoding, rawText string) json.RawMessage {
	if encoding == "json" && json.Valid([]byte(rawText)) {
		return json.RawMessage(rawText)
	}
	b, _ := json.Marshal(rawText)
	return json.RawMessage(b)
}
