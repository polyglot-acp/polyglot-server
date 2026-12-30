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
	// DefaultArchiveInitialSnapshotTimeout caps the initial `session.subscribe` ->
	// `session.snapshot` handshake so an unresponsive or legacy daemon fails fast
	// (`4s`, matching pre-ADR session-switch responsiveness) rather than stalling for
	// the full pagination drain deadline (`ADR 0007 §4.8`).
	DefaultArchiveInitialSnapshotTimeout = 4 * time.Second
	// DefaultMaxArchiveDetailPagesPerEntry caps detail pages fetched per entry during
	// worker teardown archival (`ADR 0007 §4.8`: 32 pages ≈ 8 MiB per entry).
	DefaultMaxArchiveDetailPagesPerEntry = 32
	// DefaultMaxArchiveTotalPages caps total catalog + detail pages fetched across an
	// entire worker teardown archival drain (`ADR 0007 §4.8`: 256 pages ≈ 64 MiB).
	DefaultMaxArchiveTotalPages = 256
	// DefaultArchiveDrainDeadline caps wall-clock time spent paginating catalog pages
	// and entry details after the initial snapshot arrives (`ADR 0007 §4.8`: 30 seconds).
	DefaultArchiveDrainDeadline = 30 * time.Second
	// DefaultMaxArchiveInlineImageBytes caps per-image binary size inlined during archival
	// before retaining the lightweight ImageAssetRef metadata (`ADR 0007 §4.8`: 4 MiB).
	DefaultMaxArchiveInlineImageBytes int64 = 4 << 20
	// DefaultMaxArchiveTotalImageBytes caps cumulative raw image bytes inlined across a
	// single archival drain (`ADR 0007 §4.8`: 16 MiB raw ≈ 21.3 MiB base64 in Hub memory,
	// bounding peak RAM on small-memory Hub hosts alongside the ~64 MiB page budget).
	DefaultMaxArchiveTotalImageBytes int64 = 16 << 20
)

// ArchiveLimits configures the hard bounds enforced by worker teardown archival (`ADR 0007 §4.8`).
type ArchiveLimits struct {
	InitialSnapshotTimeout time.Duration
	MaxDetailPagesPerEntry int
	MaxTotalPages          int
	DrainDeadline          time.Duration
	MaxInlineImageBytes    int64
	MaxTotalImageBytes     int64
}

func resolveArchiveLimits(in *ArchiveLimits) ArchiveLimits {
	out := ArchiveLimits{
		InitialSnapshotTimeout: DefaultArchiveInitialSnapshotTimeout,
		MaxDetailPagesPerEntry: DefaultMaxArchiveDetailPagesPerEntry,
		MaxTotalPages:          DefaultMaxArchiveTotalPages,
		DrainDeadline:          DefaultArchiveDrainDeadline,
		MaxInlineImageBytes:    DefaultMaxArchiveInlineImageBytes,
		MaxTotalImageBytes:     DefaultMaxArchiveTotalImageBytes,
	}
	if in == nil {
		return out
	}
	if in.InitialSnapshotTimeout > 0 {
		out.InitialSnapshotTimeout = in.InitialSnapshotTimeout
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
	if in.MaxTotalImageBytes > 0 {
		out.MaxTotalImageBytes = in.MaxTotalImageBytes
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

func (a *assembledCatalogEntry) markIncomplete(reason string) {
	a.base.ArchiveIncomplete = true
	if a.base.ArchiveIncompleteReason == "" && reason != "" {
		a.base.ArchiveIncompleteReason = reason
	}
}

func (a *assembledCatalogEntry) finalizeProse(abortReason string) {
	fallbackReason := abortReason
	if fallbackReason == "" {
		fallbackReason = protocol.ArchiveIncompleteReasonProseSliceIncomplete
	}
	if a.hasTextSlice && len(a.textChunks) > 0 {
		sort.Slice(a.textChunks, func(i, j int) bool {
			return a.textChunks[i].offset < a.textChunks[j].offset
		})
		var b strings.Builder
		var expected int64
		complete := a.textTotal >= 0
		for _, c := range a.textChunks {
			if c.offset != expected {
				complete = false
			}
			b.WriteString(c.text)
			expected = c.offset + int64(len(c.text))
		}
		if expected != a.textTotal {
			complete = false
		}
		a.base.Text = b.String()
		if !complete {
			a.markIncomplete(fallbackReason)
		}
	}
	if a.hasSumSlice && len(a.sumChunks) > 0 {
		sort.Slice(a.sumChunks, func(i, j int) bool {
			return a.sumChunks[i].offset < a.sumChunks[j].offset
		})
		var b strings.Builder
		var expected int64
		complete := a.sumTotal >= 0
		for _, c := range a.sumChunks {
			if c.offset != expected {
				complete = false
			}
			b.WriteString(c.text)
			expected = c.offset + int64(len(c.text))
		}
		if expected != a.sumTotal {
			complete = false
		}
		s := b.String()
		a.base.Summary = &s
		if !complete {
			a.markIncomplete(fallbackReason)
		}
	}
}

type detailPartAccumulator struct {
	kind          string
	origin        string
	encoding      string
	textBuf       strings.Builder
	path          string
	isDeleted     bool
	addedLines    int
	removedLines  int
	oldBuf        strings.Builder
	hasOldText    bool
	newBuf        strings.Builder
	terminalID    string
	command       *string
	exitCode      *int
	imageItem     *protocol.DetailPageItem
	hasSlice      bool
	sliceGap      bool
	sliceComplete bool
	expectedOff   int64
	totalBytes    int64
	oldExpected   int64
	newExpected   int64
	totalOldBytes int64
	totalNewBytes int64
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
// Step 0 fetches the initial `session.snapshot` under the shorter `InitialSnapshotTimeout`
// (default 4s) so unresponsive daemons fail fast. Once the initial snapshot arrives,
// catalog mode reverse-paginates `session.entries.page` and forward-paginates
// `session.entry.detail.get` within strict per-entry (32), total-page (256), total-image
// (16 MiB raw), and wall-clock (30s) caps. Any prose slice gap, missing cursor, skipped
// malformed entry, or in-cap image failure/budget overflow explicitly sets
// `archiveIncomplete` with a structured `slog.Warn` so teardown never hangs or silently drops data.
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

	// Step 0: Fetch initial snapshot under the shorter InitialSnapshotTimeout (4s default).
	snapCtx, snapCancel := context.WithTimeout(ctx, limits.InitialSnapshotTimeout)
	rawPayload, err := m.hub.FetchSessionSnapshotRaw(snapCtx, nodeID, sessionID)
	snapCancel()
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
		malformedLegacy := 0
		for _, rawEntry := range rawSnap.Entries {
			var e protocol.TranscriptEntry
			if err := json.Unmarshal(rawEntry, &e); err != nil {
				malformedLegacy++
				slog.Warn("skipping malformed legacy worker entry during archival",
					"nodeId", nodeID, "sessionId", sessionID, "err", err)
				continue
			}
			e.ArchiveIncomplete = false
			e.ArchiveIncompleteReason = ""
			legacyEntries = append(legacyEntries, e)
		}
		if malformedLegacy > 0 {
			if len(legacyEntries) == 0 {
				slog.Warn("all legacy worker entries failed decode during archival; failing closed",
					"nodeId", nodeID, "sessionId", sessionID, "malformedEntries", malformedLegacy)
				return nil, false
			}
			legacyEntries[0].ArchiveIncomplete = true
			legacyEntries[0].ArchiveIncompleteReason = protocol.ArchiveIncompleteReasonMalformedEntry
		}
		span.SetAttributes(
			attribute.Int("chat.worker_remote_entries", len(legacyEntries)),
			attribute.Bool("chat.worker_legacy_passthrough", true),
		)
		return legacyEntries, true
	}

	// Start the 30s pagination drain deadline only after the initial snapshot succeeds.
	drainCtx, cancel := context.WithTimeout(ctx, limits.DrainDeadline)
	defer cancel()

	// ADR 0007 Catalog Mode: Step 1 — collect snapshot tail + reverse catalog pages.
	byID := make(map[string]*assembledCatalogEntry, len(rawSnap.Entries))
	orderedKeys := make([]string, 0, len(rawSnap.Entries))
	orderCounter := 0
	topLevelMalformedCount := 0
	traceMalformedCount := 0

	ingestCatalogEntries := func(rawList []json.RawMessage) {
		for _, rawItem := range rawList {
			var wire catalogWireEntry
			if err := json.Unmarshal(rawItem, &wire); err != nil {
				topLevelMalformedCount++
				slog.Warn("skipping malformed catalog worker entry during archival",
					"nodeId", nodeID, "sessionId", sessionID, "err", err)
				continue
			}
			key := strings.TrimSpace(wire.ID)
			if key == "" {
				topLevelMalformedCount++
				slog.Warn("skipping catalog worker entry with empty id during archival",
					"nodeId", nodeID, "sessionId", sessionID)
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
					if err := json.Unmarshal(traceRaw, &tw); err != nil || strings.TrimSpace(tw.ID) == "" {
						traceMalformedCount++
						acc.markIncomplete(protocol.ArchiveIncompleteReasonMalformedEntry)
						slog.Warn("skipping malformed landedTrace entry during archival",
							"nodeId", nodeID, "sessionId", sessionID, "entryId", key, "err", err)
						continue
					}
					acc.traceEntries = append(acc.traceEntries, tw)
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
			if wire.SummarySlice != nil {
				if wire.Summary == nil {
					if wire.SummarySlice.TotalBytes > 0 {
						acc.markIncomplete(protocol.ArchiveIncompleteReasonProseSliceIncomplete)
					}
				} else {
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
	if abortReason == "" && hasMoreBefore && beforeCursor == nil {
		abortReason = protocol.ArchiveIncompleteReasonMissingPageCursor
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
	malformedEntryCount := topLevelMalformedCount + traceMalformedCount

	// If Step 1 reverse catalog pagination aborted before reaching the start of history,
	// annotate the oldest retrieved entry so omitted older entries are never silently unmarked.
	if abortReason != "" && len(assembled) > 0 {
		assembled[0].markIncomplete(abortReason)
	}
	// If any top-level entry failed decode or had an empty ID, ensure the persisted transcript
	// explicitly flags malformed_entry even when no abort occurred.
	if topLevelMalformedCount > 0 && len(assembled) > 0 {
		assembled[0].markIncomplete(protocol.ArchiveIncompleteReasonMalformedEntry)
	}
	// Fail closed when zero entries survived a failed or malformed archival drain so callers
	// never treat an empty aborted drain as `workerSyncedOK = true`.
	if len(assembled) == 0 && (abortReason != "" || malformedEntryCount > 0) {
		reason := abortReason
		if reason == "" {
			reason = protocol.ArchiveIncompleteReasonMalformedEntry
		}
		slog.Warn(
			"cloud worker archival yielded zero entries after failure; failing closed",
			"nodeId", nodeID,
			"sessionId", sessionID,
			"malformedEntries", malformedEntryCount,
			"pagesUsed", totalPagesUsed,
			"reason", reason,
		)
		return nil, false
	}

	// Step 2 — forward-paginate details for every entry (and nested landedTrace item)
	// declaring non-empty `details`, strictly bounded by per-entry, total-page,
	// total-inline-image-bytes, and deadline caps.
	incompleteCount := 0
	firstReason := abortReason
	if firstReason == "" && malformedEntryCount > 0 {
		firstReason = protocol.ArchiveIncompleteReasonMalformedEntry
	}
	var archivedImageBytes int64
	outEntries := make([]protocol.TranscriptEntry, 0, len(assembled))

	for _, item := range assembled {
		entry, entryIncomplete, entryReason := m.reconstructCatalogEntry(
			drainCtx,
			nodeID,
			sessionID,
			item.base,
			nil,
			&totalPagesUsed,
			&archivedImageBytes,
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
					&archivedImageBytes,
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

	if incompleteCount > 0 || abortReason != "" || malformedEntryCount > 0 {
		if firstReason == "" {
			firstReason = abortReason
		}
		span.SetAttributes(
			attribute.Int("chat.archive_incomplete_entries", incompleteCount),
			attribute.String("chat.archive_incomplete_reason", firstReason),
			attribute.Int("chat.archive_pages_used", totalPagesUsed),
			attribute.Int64("chat.archive_image_bytes", archivedImageBytes),
			attribute.Int("chat.archive_malformed_entries", malformedEntryCount),
		)
		slog.Warn(
			"cloud worker archival completed with incomplete entries; committing retrieved data before stop",
			"nodeId", nodeID,
			"sessionId", sessionID,
			"totalEntries", len(outEntries),
			"incompleteEntries", incompleteCount,
			"malformedEntries", malformedEntryCount,
			"pagesUsed", totalPagesUsed,
			"imageBytes", archivedImageBytes,
			"reason", firstReason,
		)
	}
	span.SetAttributes(
		attribute.Int("chat.worker_remote_entries", len(outEntries)),
		attribute.Int("chat.archive_pages_used", totalPagesUsed),
		attribute.Int64("chat.archive_image_bytes", archivedImageBytes),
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
	archivedImageBytes *int64,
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

		if !res.HasMore {
			break
		}
		if res.NextCursor == nil {
			incompleteReason = protocol.ArchiveIncompleteReasonMissingPageCursor
			break
		}
		cursor = res.NextCursor
	}

	partIncompleteReason := m.applyAccumulatedPartsToEntry(
		drainCtx,
		nodeID,
		sessionID,
		&entry,
		parts,
		archivedImageBytes,
		abortReason,
		limits,
	)
	if incompleteReason == "" && partIncompleteReason != "" {
		incompleteReason = partIncompleteReason
	}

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

func applyTextSliceToAccumulator(acc *detailPartAccumulator, item protocol.DetailPageItem, chunk string) {
	ts, err := item.DecodeTextSlice()
	if err != nil {
		acc.sliceGap = true
		return
	}
	acc.hasSlice = true
	if ts.TotalBytes < 0 || ts.OffsetBytes < 0 || ts.LengthBytes < 0 ||
		ts.OffsetBytes != acc.expectedOff || int64(len(chunk)) != ts.LengthBytes {
		acc.sliceGap = true
	}
	acc.expectedOff = ts.OffsetBytes + int64(len(chunk))
	acc.totalBytes = ts.TotalBytes
	acc.sliceComplete = ts.IsComplete
}

func applyDetailItemToAccumulator(acc *detailPartAccumulator, item protocol.DetailPageItem) {
	acc.kind = item.Kind
	switch item.Kind {
	case protocol.DetailKindToolInput, protocol.DetailKindToolOutput, protocol.DetailKindShellStdout, protocol.DetailKindShellStderr:
		if item.Kind == protocol.DetailKindToolOutput && item.Origin != "" {
			acc.origin = item.Origin
		}
		if item.Encoding != "" {
			acc.encoding = item.Encoding
		}
		applyTextSliceToAccumulator(acc, item, item.Data)
		acc.textBuf.WriteString(item.Data)
	case protocol.DetailKindThought:
		applyTextSliceToAccumulator(acc, item, item.Text)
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
		applyTextSliceToAccumulator(acc, item, item.Output)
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
		diffSlice, err := item.DecodeDiffSlice()
		if err != nil {
			acc.sliceGap = true
			if item.OldText != nil {
				acc.hasOldText = true
				acc.oldBuf.WriteString(*item.OldText)
			}
			acc.newBuf.WriteString(item.NewText)
			return
		}
		acc.hasSlice = true
		acc.totalOldBytes = diffSlice.TotalOldBytes
		acc.totalNewBytes = diffSlice.TotalNewBytes
		acc.sliceComplete = diffSlice.IsComplete
		if diffSlice.TotalOldBytes < 0 || diffSlice.TotalNewBytes < 0 || diffSlice.OffsetBytes < 0 || diffSlice.LengthBytes < 0 {
			acc.sliceGap = true
		}
		switch diffSlice.Section {
		case "old":
			chunkLen := int64(0)
			if item.OldText != nil {
				acc.hasOldText = true
				acc.oldBuf.WriteString(*item.OldText)
				chunkLen = int64(len(*item.OldText))
			}
			if diffSlice.OffsetBytes != acc.oldExpected || chunkLen != diffSlice.LengthBytes {
				acc.sliceGap = true
			}
			acc.oldExpected = diffSlice.OffsetBytes + chunkLen
		case "new":
			if item.OldText != nil {
				if acc.oldExpected == 0 && diffSlice.OffsetBytes == 0 {
					acc.hasOldText = true
					acc.oldBuf.WriteString(*item.OldText)
					acc.oldExpected = int64(len(*item.OldText))
				} else {
					acc.sliceGap = true
				}
			}
			chunkLen := int64(len(item.NewText))
			acc.newBuf.WriteString(item.NewText)
			if diffSlice.OffsetBytes != acc.newExpected || chunkLen != diffSlice.LengthBytes {
				acc.sliceGap = true
			}
			acc.newExpected = diffSlice.OffsetBytes + chunkLen
		default:
			acc.sliceGap = true
		}
	case protocol.DetailKindImage:
		copied := item
		acc.imageItem = &copied
	}
}

func (m *Manager) applyAccumulatedPartsToEntry(
	drainCtx context.Context,
	nodeID string,
	sessionID string,
	entry *protocol.TranscriptEntry,
	parts map[int]*detailPartAccumulator,
	archivedImageBytes *int64,
	abortReason *string,
	limits ArchiveLimits,
) string {
	if len(parts) == 0 {
		// Entry declared non-empty `details` yet detail pull yielded zero parts;
		// mark malformed_entry rather than silently clearing catalog metadata.
		return protocol.ArchiveIncompleteReasonMalformedEntry
	}
	indices := make([]int, 0, len(parts))
	for idx := range parts {
		indices = append(indices, idx)
	}
	sort.Ints(indices)

	var contentBlocks []json.RawMessage
	partIncompleteReason := ""
	setPartIncomplete := func(reason string) {
		if partIncompleteReason == "" && reason != "" {
			partIncompleteReason = reason
		}
	}

	verifyTextPartSlice := func(acc *detailPartAccumulator) {
		if !acc.hasSlice || acc.sliceGap || !acc.sliceComplete || acc.expectedOff != acc.totalBytes {
			setPartIncomplete(protocol.ArchiveIncompleteReasonProseSliceIncomplete)
		}
	}

	for _, idx := range indices {
		acc := parts[idx]
		switch acc.kind {
		case protocol.DetailKindToolInput:
			verifyTextPartSlice(acc)
			entry.RawInput = encodeToolPayload(acc.encoding, acc.textBuf.String())
		case protocol.DetailKindToolOutput:
			verifyTextPartSlice(acc)
			switch acc.origin {
			case protocol.ToolOutputOriginContentText:
				textBlock := map[string]any{
					"type": "content",
					"content": map[string]any{
						"type": "text",
						"text": acc.textBuf.String(),
					},
				}
				if raw, err := json.Marshal(textBlock); err == nil {
					contentBlocks = append(contentBlocks, raw)
				}
			case protocol.ToolOutputOriginRawOutput:
				entry.RawOutput = encodeToolPayload(acc.encoding, acc.textBuf.String())
			default:
				if acc.textBuf.Len() > 0 {
					textBlock := map[string]any{
						"type": "content",
						"content": map[string]any{
							"type": "text",
							"text": acc.textBuf.String(),
						},
					}
					if raw, err := json.Marshal(textBlock); err == nil {
						contentBlocks = append(contentBlocks, raw)
					}
				}
				setPartIncomplete(protocol.ArchiveIncompleteReasonMalformedEntry)
			}
		case protocol.DetailKindThought:
			verifyTextPartSlice(acc)
			entry.Text = acc.textBuf.String()
		case protocol.DetailKindShellStdout:
			verifyTextPartSlice(acc)
			entry.Stdout = acc.textBuf.String()
		case protocol.DetailKindShellStderr:
			verifyTextPartSlice(acc)
			entry.Stderr = acc.textBuf.String()
		case protocol.DetailKindDiff:
			if !acc.hasSlice || acc.sliceGap || !acc.sliceComplete ||
				acc.oldExpected != acc.totalOldBytes || acc.newExpected != acc.totalNewBytes {
				setPartIncomplete(protocol.ArchiveIncompleteReasonProseSliceIncomplete)
			}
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
			verifyTextPartSlice(acc)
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
			switch {
			case img.ByteSize > limits.MaxInlineImageBytes:
				// Strictly above the single-image inline cap (> 4 MiB): intentionally retain
				// lightweight image_asset_ref without marking archiveIncomplete (`ADR 0007 §4.8`).
			case img.Source == nil || img.ByteSize <= 0:
				setPartIncomplete(protocol.ArchiveIncompleteReasonImageFetchFailed)
			case *archivedImageBytes+img.ByteSize > limits.MaxTotalImageBytes:
				// Shared per-drain total image byte budget exhausted (`ADR 0007 §4.8`).
				setPartIncomplete(protocol.ArchiveIncompleteReasonImageBudgetExceeded)
			case *abortReason != "":
				setPartIncomplete(*abortReason)
			case drainCtx.Err() != nil:
				*abortReason = protocol.ArchiveIncompleteReasonDeadlineExceeded
				setPartIncomplete(protocol.ArchiveIncompleteReasonDeadlineExceeded)
			default:
				remaining := limits.MaxTotalImageBytes - *archivedImageBytes
				maxRead := limits.MaxInlineImageBytes
				if remaining < maxRead {
					maxRead = remaining
				}
				mime, rawBytes, err := m.hub.StreamEntryAsset(drainCtx, nodeID, *img.Source, maxRead)
				if err == nil {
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
					if raw, mErr := json.Marshal(imgBlock); mErr == nil {
						*archivedImageBytes += int64(len(rawBytes))
						contentBlocks = append(contentBlocks, raw)
						inlined = true
					} else {
						setPartIncomplete(protocol.ArchiveIncompleteReasonImageFetchFailed)
					}
				} else {
					reason := classifyArchiveError(drainCtx, err)
					if reason != "" {
						*abortReason = reason
					} else {
						reason = protocol.ArchiveIncompleteReasonImageFetchFailed
					}
					setPartIncomplete(reason)
					slog.Warn(
						"failed to fetch in-cap image asset during archival; retaining image_asset_ref and marking archiveIncomplete",
						"nodeId", nodeID,
						"sessionId", sessionID,
						"entryId", entry.ID,
						"assetId", img.AssetID,
						"byteSize", img.ByteSize,
						"reason", reason,
						"err", err,
					)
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
		default:
			setPartIncomplete(protocol.ArchiveIncompleteReasonMalformedEntry)
		}
	}

	if len(contentBlocks) > 0 {
		entry.Content = contentBlocks
	}
	return partIncompleteReason
}

func encodeToolPayload(encoding, rawText string) json.RawMessage {
	if encoding == "json" && json.Valid([]byte(rawText)) {
		return json.RawMessage(rawText)
	}
	b, _ := json.Marshal(rawText)
	return json.RawMessage(b)
}
