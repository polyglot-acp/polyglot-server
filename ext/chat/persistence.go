package chat

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const cloudChatSchemaSQL = `
CREATE TABLE IF NOT EXISTS cloud_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  profile_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  track TEXT NOT NULL,
  mode_preference TEXT NOT NULL,
  routing_reason TEXT NOT NULL DEFAULT '',
  provider_id TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT '',
  system_prompt TEXT NOT NULL DEFAULT '',
  enable_google_search INTEGER NOT NULL DEFAULT 0,
  worker_id TEXT NOT NULL DEFAULT '',
  node_id TEXT NOT NULL DEFAULT '',
  upgraded_from TEXT NOT NULL DEFAULT '',
  hydrated INTEGER NOT NULL DEFAULT 0,
  mainline_epoch INTEGER NOT NULL DEFAULT 0,
  side_branches_json TEXT NOT NULL DEFAULT '[]',
  branch_handles_json TEXT NOT NULL DEFAULT '[]',
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cloud_sessions_user_updated
  ON cloud_sessions(user_id, updated_at_ms DESC);

-- 1:1 isomorphic with Desktop polyglot_db.dart transcript_entries;
-- payload_json stores canonical hub-protocol-v1.schema.json TranscriptEntry objects.
CREATE TABLE IF NOT EXISTS cloud_entries (
  id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  kind TEXT NOT NULL,
  agent_id TEXT,
  model_id TEXT,
  model_label TEXT,
  branch_id TEXT,
  detached INTEGER NOT NULL DEFAULT 0,
  summary_of_branch_id TEXT,
  payload_json TEXT NOT NULL,
  timestamp_ms INTEGER NOT NULL,
  PRIMARY KEY (session_id, seq),
  FOREIGN KEY (session_id) REFERENCES cloud_sessions(id) ON DELETE CASCADE
);
`

// sessionStore manages ext/chat's vertical SQLite tables (cloud_sessions + cloud_entries)
// directly over an injected *sql.DB handle without modifying internal/db.
type sessionStore struct {
	db *sql.DB
}

func openSessionStore(ctx context.Context, sqlDB *sql.DB) (*sessionStore, error) {
	if sqlDB == nil {
		return nil, nil
	}
	if _, err := sqlDB.ExecContext(ctx, cloudChatSchemaSQL); err != nil {
		return nil, fmt.Errorf("migrate ext/chat sqlite schema: %w", err)
	}
	if err := ensureADR0007ChatColumns(ctx, sqlDB); err != nil {
		return nil, fmt.Errorf("migrate ext/chat ADR 0007 columns: %w", err)
	}
	return &sessionStore{db: sqlDB}, nil
}

// ensureADR0007ChatColumns applies additive, idempotent column migrations so pre-ADR-0007
// cloud_sessions / cloud_entries tables upgrade cleanly without losing existing rows.
func ensureADR0007ChatColumns(ctx context.Context, sqlDB *sql.DB) error {
	type colSpec struct {
		table string
		name  string
		ddl   string
	}
	specs := []colSpec{
		{table: "cloud_sessions", name: "mainline_epoch", ddl: "ALTER TABLE cloud_sessions ADD COLUMN mainline_epoch INTEGER NOT NULL DEFAULT 0"},
		{table: "cloud_sessions", name: "side_branches_json", ddl: "ALTER TABLE cloud_sessions ADD COLUMN side_branches_json TEXT NOT NULL DEFAULT '[]'"},
		{table: "cloud_sessions", name: "branch_handles_json", ddl: "ALTER TABLE cloud_sessions ADD COLUMN branch_handles_json TEXT NOT NULL DEFAULT '[]'"},
		{table: "cloud_entries", name: "branch_id", ddl: "ALTER TABLE cloud_entries ADD COLUMN branch_id TEXT"},
		{table: "cloud_entries", name: "detached", ddl: "ALTER TABLE cloud_entries ADD COLUMN detached INTEGER NOT NULL DEFAULT 0"},
		{table: "cloud_entries", name: "summary_of_branch_id", ddl: "ALTER TABLE cloud_entries ADD COLUMN summary_of_branch_id TEXT"},
	}

	existing := make(map[string]map[string]bool)
	for _, table := range []string{"cloud_sessions", "cloud_entries"} {
		cols, err := tableColumns(ctx, sqlDB, table)
		if err != nil {
			return err
		}
		existing[table] = cols
	}
	for _, spec := range specs {
		if existing[spec.table][spec.name] {
			continue
		}
		if _, err := sqlDB.ExecContext(ctx, spec.ddl); err != nil {
			return fmt.Errorf("add column %s.%s: %w", spec.table, spec.name, err)
		}
	}
	if _, err := sqlDB.ExecContext(ctx, `
CREATE INDEX IF NOT EXISTS idx_cloud_entries_session_branch
  ON cloud_entries(session_id, branch_id, detached, seq);`); err != nil {
		return fmt.Errorf("create idx_cloud_entries_session_branch: %w", err)
	}
	return nil
}

func tableColumns(ctx context.Context, sqlDB *sql.DB, table string) (map[string]bool, error) {
	rows, err := sqlDB.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return nil, fmt.Errorf("inspect %s columns: %w", table, err)
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return nil, fmt.Errorf("scan %s table_info: %w", table, err)
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s table_info: %w", table, err)
	}
	return cols, nil
}

// loadSessionHeaders restores lightweight session metadata and entry counts at startup
// WITHOUT reading or decoding historical cloud_entries JSON rows into memory.
func (s *sessionStore) loadSessionHeaders(ctx context.Context) (map[string]*SessionRecord, error) {
	out := make(map[string]*SessionRecord)
	if s == nil {
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT s.id, s.user_id, s.profile_id, s.title, s.track, s.mode_preference, s.routing_reason,
       s.provider_id, s.model, s.system_prompt, s.enable_google_search,
       s.worker_id, s.node_id, s.upgraded_from, s.hydrated, s.created_at_ms, s.updated_at_ms,
       COALESCE(c.cnt, 0) AS entry_count
FROM cloud_sessions s
LEFT JOIN (
  SELECT session_id, COUNT(*) AS cnt
  FROM cloud_entries
  WHERE branch_id IS NULL AND detached = 0
  GROUP BY session_id
) c ON c.session_id = s.id
ORDER BY s.updated_at_ms DESC`)
	if err != nil {
		return nil, fmt.Errorf("load cloud_sessions headers: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var rec SessionRecord
		var enableSearch, hydrated, entryCount int
		var createdMs, updatedMs int64
		if err := rows.Scan(
			&rec.ID, &rec.UserID, &rec.ProfileID, &rec.Title, &rec.Track,
			&rec.ModePreference, &rec.RoutingReason, &rec.ProviderID, &rec.Model,
			&rec.SystemPrompt, &enableSearch, &rec.WorkerID, &rec.NodeID,
			&rec.UpgradedFrom, &hydrated, &createdMs, &updatedMs, &entryCount,
		); err != nil {
			return nil, fmt.Errorf("scan cloud_sessions: %w", err)
		}
		rec.EnableGoogleSearch = enableSearch != 0
		rec.Hydrated = hydrated != 0
		rec.CreatedAt = time.UnixMilli(createdMs).UTC()
		rec.UpdatedAt = time.UnixMilli(updatedMs).UTC()
		rec.EntryCount = entryCount
		rec.Entries = []protocol.TranscriptEntry{}
		rec.Transcript = []direct.Message{}
		rec.entriesLoaded = entryCount == 0
		out[rec.ID] = &rec
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cloud_sessions: %w", err)
	}
	return out, nil
}

// loadEntriesPage reads a single reverse-chronological page of canonical TranscriptEntry rows
// using the PRIMARY KEY (session_id, seq) index, then reverses it back to ascending seq order.
func (s *sessionStore) loadEntriesPage(
	ctx context.Context,
	sessionID string,
	limit int,
	beforeSeq *int,
) (entries []protocol.TranscriptEntry, hasMoreBefore bool, oldestSeq *int, err error) {
	if s == nil {
		return []protocol.TranscriptEntry{}, false, nil, nil
	}
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.sqlite.load_entries_page")
	span.SetAttributes(
		attribute.String("db.system", "sqlite"),
		attribute.String("db.operation", "SELECT"),
		attribute.String("db.sql.table", "cloud_entries"),
		attribute.Int("db.page_limit", limit),
	)
	defer func() {
		span.SetAttributes(attribute.Int("db.rows_returned", len(entries)))
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()
	if limit <= 0 {
		limit = DefaultEntryPageLimit
	}
	fetchLimit := limit + 1

	var rows *sql.Rows
	if beforeSeq != nil {
		rows, err = s.db.QueryContext(ctx, `
SELECT seq, payload_json
FROM cloud_entries
WHERE session_id = ? AND seq < ?
ORDER BY seq DESC
LIMIT ?`, sessionID, *beforeSeq, fetchLimit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT seq, payload_json
FROM cloud_entries
WHERE session_id = ?
ORDER BY seq DESC
LIMIT ?`, sessionID, fetchLimit)
	}
	if err != nil {
		return nil, false, nil, fmt.Errorf("load cloud_entries page for %q: %w", sessionID, err)
	}
	defer rows.Close()

	type seqEntry struct {
		seq   int
		entry protocol.TranscriptEntry
	}
	desc := make([]seqEntry, 0, fetchLimit)
	for rows.Next() {
		var seq int
		var payload string
		if err := rows.Scan(&seq, &payload); err != nil {
			return nil, false, nil, fmt.Errorf("scan cloud_entries page for %q: %w", sessionID, err)
		}
		var entry protocol.TranscriptEntry
		if err := json.Unmarshal([]byte(payload), &entry); err != nil {
			return nil, false, nil, fmt.Errorf("decode cloud_entries payload for %q seq=%d: %w", sessionID, seq, err)
		}
		entry.Index = seq
		desc = append(desc, seqEntry{seq: seq, entry: entry})
	}
	if err := rows.Err(); err != nil {
		return nil, false, nil, fmt.Errorf("iterate cloud_entries page for %q: %w", sessionID, err)
	}

	if len(desc) > limit {
		hasMoreBefore = true
		desc = desc[:limit]
	}

	entries = make([]protocol.TranscriptEntry, len(desc))
	for i := range desc {
		entries[i] = desc[len(desc)-1-i].entry
	}
	if len(desc) > 0 {
		firstSeq := desc[len(desc)-1].seq
		oldestSeq = &firstSeq
	}
	return entries, hasMoreBefore, oldestSeq, nil
}

func (s *sessionStore) loadAllEntries(ctx context.Context, sessionID string) (out []protocol.TranscriptEntry, err error) {
	if s == nil {
		return []protocol.TranscriptEntry{}, nil
	}
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.sqlite.load_all_entries")
	span.SetAttributes(
		attribute.String("db.system", "sqlite"),
		attribute.String("db.operation", "SELECT"),
		attribute.String("db.sql.table", "cloud_entries"),
	)
	defer func() {
		span.SetAttributes(attribute.Int("db.rows_returned", len(out)))
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()
	rows, err := s.db.QueryContext(ctx, `
SELECT seq, payload_json
FROM cloud_entries
WHERE session_id = ?
ORDER BY seq ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("load all cloud_entries for %q: %w", sessionID, err)
	}
	defer rows.Close()

	out = make([]protocol.TranscriptEntry, 0)
	for rows.Next() {
		var seq int
		var payload string
		if err := rows.Scan(&seq, &payload); err != nil {
			return nil, fmt.Errorf("scan cloud_entries for %q: %w", sessionID, err)
		}
		var entry protocol.TranscriptEntry
		if err := json.Unmarshal([]byte(payload), &entry); err != nil {
			return nil, fmt.Errorf("decode cloud_entries payload for %q seq=%d: %w", sessionID, seq, err)
		}
		entry.Index = seq
		out = append(out, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cloud_entries for %q: %w", sessionID, err)
	}
	return out, nil
}

func (s *sessionStore) insertSession(ctx context.Context, rec *SessionRecord) (err error) {
	if s == nil {
		return nil
	}
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.sqlite.insert_session")
	span.SetAttributes(
		attribute.String("db.system", "sqlite"),
		attribute.String("db.operation", "INSERT"),
		attribute.String("db.sql.table", "cloud_sessions"),
	)
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()
	_, err = s.db.ExecContext(ctx, `
INSERT INTO cloud_sessions (
  id, user_id, profile_id, title, track, mode_preference, routing_reason,
  provider_id, model, system_prompt, enable_google_search,
  worker_id, node_id, upgraded_from, hydrated, created_at_ms, updated_at_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.UserID, rec.ProfileID, rec.Title, rec.Track, rec.ModePreference,
		rec.RoutingReason, rec.ProviderID, rec.Model, rec.SystemPrompt,
		boolToInt(rec.EnableGoogleSearch), rec.WorkerID, rec.NodeID,
		rec.UpgradedFrom, boolToInt(rec.Hydrated),
		rec.CreatedAt.UTC().UnixMilli(), rec.UpdatedAt.UTC().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("insert cloud_sessions %q: %w", rec.ID, err)
	}
	return nil
}

// appendEntries performs an O(1) incremental transaction inserting only the newly completed
// canonical TranscriptEntry rows starting at startSeq and updating session metadata.
func (s *sessionStore) appendEntries(
	ctx context.Context,
	sessionID string,
	startSeq int,
	entries []protocol.TranscriptEntry,
	model string,
	updatedAt time.Time,
) (err error) {
	if s == nil {
		return nil
	}
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.sqlite.append_entries")
	span.SetAttributes(
		attribute.String("db.system", "sqlite"),
		attribute.String("db.operation", "INSERT"),
		attribute.String("db.sql.table", "cloud_entries"),
		attribute.Int("db.rows_inserted", len(entries)),
	)
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin append cloud_entries tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO cloud_entries (
  id, session_id, seq, kind, agent_id, model_id, model_label,
  branch_id, detached, summary_of_branch_id, payload_json, timestamp_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare insert cloud_entries: %w", err)
	}
	defer stmt.Close()

	for i, entry := range entries {
		payload, err := json.Marshal(entry)
		if err != nil {
			return fmt.Errorf("marshal cloud_entry %q: %w", entry.ID, err)
		}
		tsMs := entry.Timestamp.UTC().UnixMilli()
		if _, err := stmt.ExecContext(ctx,
			entry.ID,
			sessionID,
			startSeq+i,
			entry.Type,
			nullableString(entry.AgentID),
			nullableString(entry.ModelID),
			nullableString(entry.ModelLabel),
			nullableStringPtr(entry.BranchID),
			boolToInt(entry.Detached),
			nullableStringPtr(entry.SummaryOfBranchID),
			string(payload),
			tsMs,
		); err != nil {
			return fmt.Errorf("insert cloud_entry seq=%d for %q: %w", startSeq+i, sessionID, err)
		}
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE cloud_sessions
SET model = ?, updated_at_ms = ?
WHERE id = ?`,
		model, updatedAt.UTC().UnixMilli(), sessionID,
	); err != nil {
		return fmt.Errorf("update cloud_sessions timestamp for %q: %w", sessionID, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit append cloud_entries tx: %w", err)
	}
	return nil
}

func (s *sessionStore) updateSessionRouting(ctx context.Context, rec *SessionRecord) (err error) {
	if s == nil {
		return nil
	}
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.sqlite.update_routing")
	span.SetAttributes(
		attribute.String("db.system", "sqlite"),
		attribute.String("db.operation", "UPDATE"),
		attribute.String("db.sql.table", "cloud_sessions"),
	)
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()
	_, err = s.db.ExecContext(ctx, `
UPDATE cloud_sessions
SET track = ?, mode_preference = ?, routing_reason = ?, provider_id = ?, model = ?,
    worker_id = ?, node_id = ?, upgraded_from = ?, hydrated = ?, updated_at_ms = ?
WHERE id = ?`,
		rec.Track, rec.ModePreference, rec.RoutingReason, rec.ProviderID, rec.Model,
		rec.WorkerID, rec.NodeID, rec.UpgradedFrom, boolToInt(rec.Hydrated),
		rec.UpdatedAt.UTC().UnixMilli(), rec.ID,
	)
	if err != nil {
		return fmt.Errorf("update cloud_sessions routing %q: %w", rec.ID, err)
	}
	return nil
}

func (s *sessionStore) renameSession(ctx context.Context, sessionID, title string, updatedAt time.Time) (err error) {
	if s == nil {
		return nil
	}
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.sqlite.rename_session")
	span.SetAttributes(
		attribute.String("db.system", "sqlite"),
		attribute.String("db.operation", "UPDATE"),
		attribute.String("db.sql.table", "cloud_sessions"),
	)
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()
	_, err = s.db.ExecContext(ctx, `
UPDATE cloud_sessions
SET title = ?, updated_at_ms = ?
WHERE id = ?`,
		title, updatedAt.UTC().UnixMilli(), sessionID,
	)
	if err != nil {
		return fmt.Errorf("rename cloud_sessions %q: %w", sessionID, err)
	}
	return nil
}

func (s *sessionStore) deleteSession(ctx context.Context, sessionID string) (err error) {
	if s == nil {
		return nil
	}
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.sqlite.delete_session")
	span.SetAttributes(
		attribute.String("db.system", "sqlite"),
		attribute.String("db.operation", "DELETE"),
		attribute.String("db.sql.table", "cloud_sessions"),
	)
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()
	_, err = s.db.ExecContext(ctx, `DELETE FROM cloud_sessions WHERE id = ?`, sessionID)
	if err != nil {
		return fmt.Errorf("delete cloud_sessions %q: %w", sessionID, err)
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullableString(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func nullableStringPtr(s *string) any {
	if s == nil {
		return nil
	}
	return nullableString(*s)
}
