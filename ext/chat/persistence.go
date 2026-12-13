package chat

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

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
	return &sessionStore{db: sqlDB}, nil
}

func (s *sessionStore) loadAll(ctx context.Context) (map[string]*SessionRecord, error) {
	out := make(map[string]*SessionRecord)
	if s == nil {
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, user_id, profile_id, title, track, mode_preference, routing_reason,
       provider_id, model, system_prompt, enable_google_search,
       worker_id, node_id, upgraded_from, hydrated, created_at_ms, updated_at_ms
FROM cloud_sessions
ORDER BY updated_at_ms DESC`)
	if err != nil {
		return nil, fmt.Errorf("load cloud_sessions: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var rec SessionRecord
		var enableSearch, hydrated int
		var createdMs, updatedMs int64
		if err := rows.Scan(
			&rec.ID, &rec.UserID, &rec.ProfileID, &rec.Title, &rec.Track,
			&rec.ModePreference, &rec.RoutingReason, &rec.ProviderID, &rec.Model,
			&rec.SystemPrompt, &enableSearch, &rec.WorkerID, &rec.NodeID,
			&rec.UpgradedFrom, &hydrated, &createdMs, &updatedMs,
		); err != nil {
			return nil, fmt.Errorf("scan cloud_sessions: %w", err)
		}
		rec.EnableGoogleSearch = enableSearch != 0
		rec.Hydrated = hydrated != 0
		rec.CreatedAt = time.UnixMilli(createdMs).UTC()
		rec.UpdatedAt = time.UnixMilli(updatedMs).UTC()
		rec.Entries = []protocol.TranscriptEntry{}
		out[rec.ID] = &rec
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cloud_sessions: %w", err)
	}

	entryRows, err := s.db.QueryContext(ctx, `
SELECT session_id, payload_json
FROM cloud_entries
ORDER BY session_id ASC, seq ASC`)
	if err != nil {
		return nil, fmt.Errorf("load cloud_entries: %w", err)
	}
	defer entryRows.Close()

	for entryRows.Next() {
		var sessID, payload string
		if err := entryRows.Scan(&sessID, &payload); err != nil {
			return nil, fmt.Errorf("scan cloud_entries: %w", err)
		}
		rec, ok := out[sessID]
		if !ok {
			continue
		}
		var entry protocol.TranscriptEntry
		if err := json.Unmarshal([]byte(payload), &entry); err != nil {
			return nil, fmt.Errorf("decode cloud_entries payload for session %q: %w", sessID, err)
		}
		rec.Entries = append(rec.Entries, entry)
	}
	if err := entryRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cloud_entries: %w", err)
	}

	for _, rec := range out {
		rec.Transcript = deriveMessagesFromEntries(rec.Entries)
	}
	return out, nil
}

func (s *sessionStore) insertSession(ctx context.Context, rec *SessionRecord) error {
	if s == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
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
) error {
	if s == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin append cloud_entries tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO cloud_entries (
  id, session_id, seq, kind, agent_id, model_id, model_label, payload_json, timestamp_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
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

func (s *sessionStore) updateSessionRouting(ctx context.Context, rec *SessionRecord) error {
	if s == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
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

func (s *sessionStore) renameSession(ctx context.Context, sessionID, title string, updatedAt time.Time) error {
	if s == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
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

func (s *sessionStore) deleteSession(ctx context.Context, sessionID string) error {
	if s == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM cloud_sessions WHERE id = ?`, sessionID)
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
