package db

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var embeddedMigrations embed.FS

// SQLiteStore implements Store backed by pure-Go modernc.org/sqlite (zero CGO).
type SQLiteStore struct {
	db *sql.DB
}

// SQLiteOptions configures SQLiteStore initialization.
type SQLiteOptions struct {
	// LegacyDevicesJSONPath, if non-empty and present on disk when the devices table is empty,
	// is automatically imported into the default SA account on first boot for zero-re-pair upgrades.
	LegacyDevicesJSONPath string
}

// OpenSQLite opens (or creates) a SQLite database at dbPath, applies embedded SQL migrations,
// seeds built-in SA/A/M role presets and the default SA user, and optionally imports legacy devices.json.
func OpenSQLite(ctx context.Context, dbPath string, opts SQLiteOptions) (*SQLiteStore, error) {
	cleanPath := strings.TrimSpace(dbPath)
	if cleanPath == "" {
		return nil, fmt.Errorf("sqlite dbPath must not be empty")
	}
	if cleanPath != ":memory:" && !strings.HasPrefix(cleanPath, "file:") {
		if dir := filepath.Dir(cleanPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create sqlite parent dir: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", cleanPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", cleanPath, err)
	}
	// Single writer connection eliminates SQLITE_BUSY write-lock contention under concurrent requests.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA temp_store = MEMORY;",
	}
	if cleanPath != ":memory:" {
		pragmas = append([]string{"PRAGMA journal_mode = WAL;"}, pragmas...)
	}
	for _, pragma := range pragmas {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply sqlite pragma %q: %w", pragma, err)
		}
	}

	s := &SQLiteStore{db: db}
	if err := s.applyMigrations(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.seedBaseline(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if strings.TrimSpace(opts.LegacyDevicesJSONPath) != "" {
		if err := s.importLegacyDevicesIfEmpty(ctx, opts.LegacyDevicesJSONPath); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *SQLiteStore) Driver() string { return DriverSQLite }
func (s *SQLiteStore) Close() error   { return s.db.Close() }

// SQLDB returns the underlying single-writer WAL *sql.DB handle so independent
// vertical extensions (e.g. ext/chat) can manage their own tables and queries
// without coupling their domain schemas back into internal/db.
func (s *SQLiteStore) SQLDB() *sql.DB { return s.db }

func (s *SQLiteStore) applyMigrations(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(embeddedMigrations, "migrations")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		var already string
		err := s.db.QueryRowContext(ctx, `SELECT version FROM schema_migrations WHERE version = ?`, name).Scan(&already)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check migration %q: %w", name, err)
		}

		sqlBytes, err := embeddedMigrations.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %q: %w", name, err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %q: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("execute migration %q: %w", name, err)
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			name,
			formatTime(time.Now().UTC()),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %q: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %q: %w", name, err)
		}
	}
	return nil
}

func (s *SQLiteStore) seedBaseline(ctx context.Context) error {
	presets, err := LoadPresets()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, role := range presets.Presets {
		if role.CreatedAt.IsZero() {
			role.CreatedAt = now
		}
		if role.UpdatedAt.IsZero() {
			role.UpdatedAt = now
		}
		if _, err := s.GetRole(ctx, role.ID); err != nil {
			if !errors.Is(err, ErrNotFound) {
				return fmt.Errorf("check preset role %q: %w", role.ID, err)
			}
			if err := s.UpsertRole(ctx, role); err != nil {
				return fmt.Errorf("seed preset role %q: %w", role.ID, err)
			}
		}
	}

	var saCount int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM users u
		JOIN roles r ON u.role_id = r.id
		WHERE r.base_tier = ? AND u.disabled_at IS NULL
	`, TierSA).Scan(&saCount); err != nil {
		return fmt.Errorf("count active SA users: %w", err)
	}
	if saCount == 0 {
		admin := UserRecord{
			ID:          DefaultAdminUserID,
			Username:    DefaultAdminUsername,
			DisplayName: "Super Admin",
			RoleID:      PresetRoleSA,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := s.UpsertUser(ctx, admin); err != nil {
			return fmt.Errorf("seed default SA user: %w", err)
		}
	}
	return nil
}

func (s *SQLiteStore) importLegacyDevicesIfEmpty(ctx context.Context, path string) error {
	var existing int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices`).Scan(&existing); err != nil {
		return fmt.Errorf("count existing devices: %w", err)
	}
	if existing > 0 {
		return nil
	}

	legacy, legacyEpoch, err := ReadLegacyDevicesState(path)
	if err != nil {
		return fmt.Errorf("read legacy devices.json for sqlite import: %w", err)
	}
	for _, dev := range legacy {
		if dev.ID == "" {
			continue
		}
		if dev.UserID == "" {
			dev.UserID = DefaultAdminUserID
		}
		if err := s.UpsertDevice(ctx, dev); err != nil {
			return fmt.Errorf("import legacy device %q: %w", dev.ID, err)
		}
	}
	if legacyEpoch > 0 {
		if err := s.EnsureRevocationEpochAtLeast(ctx, legacyEpoch); err != nil {
			return fmt.Errorf("import legacy revocation epoch: %w", err)
		}
	}
	return nil
}

// --- Devices ---

func (s *SQLiteStore) ListDevices(ctx context.Context) ([]DeviceRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, name, role, token_hash, peer_public_key, peer_cert_fingerprint, created_at, last_seen_at, revoked_at
		FROM devices
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer rows.Close()

	out := make([]DeviceRecord, 0)
	for rows.Next() {
		rec, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetDevice(ctx context.Context, id string) (DeviceRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, name, role, token_hash, peer_public_key, peer_cert_fingerprint, created_at, last_seen_at, revoked_at
		FROM devices
		WHERE id = ?
	`, id)
	rec, err := scanDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceRecord{}, ErrNotFound
	}
	return rec, err
}

func (s *SQLiteStore) UpsertDevice(ctx context.Context, rec DeviceRecord) error {
	if strings.TrimSpace(rec.ID) == "" {
		return fmt.Errorf("device id is required")
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO devices (id, user_id, name, role, token_hash, peer_public_key, peer_cert_fingerprint, created_at, last_seen_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			user_id = excluded.user_id,
			name = excluded.name,
			role = excluded.role,
			token_hash = excluded.token_hash,
			peer_public_key = excluded.peer_public_key,
			peer_cert_fingerprint = excluded.peer_cert_fingerprint,
			last_seen_at = excluded.last_seen_at,
			revoked_at = excluded.revoked_at
	`,
		rec.ID,
		nullableString(rec.UserID),
		rec.Name,
		rec.Role,
		rec.TokenHash,
		nullableString(rec.PeerPublicKey),
		nullableString(rec.PeerCertFingerprint),
		formatTime(rec.CreatedAt),
		formatNullableTime(rec.LastSeenAt),
		formatNullableTime(rec.RevokedAt),
	)
	if err != nil {
		return classifySQLiteError("upsert device", err)
	}
	return nil
}

func (s *SQLiteStore) RevokeDevice(ctx context.Context, id string, revokedAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin revoke device %q: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()

	var existingRevoked sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT revoked_at FROM devices WHERE id = ?`, id).Scan(&existingRevoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("check device %q revocation: %w", id, err)
	}
	if existingRevoked.Valid && strings.TrimSpace(existingRevoked.String) != "" {
		return nil
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE devices
		SET revoked_at = ?
		WHERE id = ? AND revoked_at IS NULL
	`, formatTime(revokedAt.UTC()), id); err != nil {
		return fmt.Errorf("revoke device %q: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO revocation_state (id, epoch) VALUES (1, 1)
		ON CONFLICT(id) DO UPDATE SET epoch = epoch + 1
	`); err != nil {
		return fmt.Errorf("increment revocation epoch for %q: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit revoke device %q: %w", id, err)
	}
	return nil
}

func (s *SQLiteStore) SetDevicePeerPublicKey(ctx context.Context, deviceID, peerPublicKey, certFingerprint string) error {
	cleanID := strings.TrimSpace(deviceID)
	if cleanID == "" {
		return ErrNotFound
	}
	cleanKey := strings.TrimSpace(peerPublicKey)
	cleanFP := strings.TrimSpace(certFingerprint)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin set peer public key %q: %w", cleanID, err)
	}
	defer func() { _ = tx.Rollback() }()

	var revokedAt sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT revoked_at FROM devices WHERE id = ?`, cleanID).Scan(&revokedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("lookup device %q: %w", cleanID, err)
	}
	if revokedAt.Valid && strings.TrimSpace(revokedAt.String) != "" {
		return fmt.Errorf("%w: cannot set peer public key on revoked device %q", ErrConflict, cleanID)
	}

	if cleanKey != "" {
		var ownerID string
		err := tx.QueryRowContext(ctx, `
			SELECT id
			FROM devices
			WHERE peer_public_key = ? AND revoked_at IS NULL AND id != ?
			LIMIT 1
		`, cleanKey, cleanID).Scan(&ownerID)
		if err == nil {
			return fmt.Errorf("%w: peer public key is already registered to another active device", ErrConflict)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check peer public key conflict: %w", err)
		}
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE devices
		SET peer_public_key = ?, peer_cert_fingerprint = ?
		WHERE id = ? AND revoked_at IS NULL
	`, nullableString(cleanKey), nullableString(cleanFP), cleanID); err != nil {
		return classifySQLiteError("set device peer public key", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit set peer public key %q: %w", cleanID, err)
	}
	return nil
}

func (s *SQLiteStore) FindActiveDeviceByPeerPublicKey(ctx context.Context, peerPublicKey string) (DeviceRecord, error) {
	cleanKey := strings.TrimSpace(peerPublicKey)
	if cleanKey == "" {
		return DeviceRecord{}, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT d.id, d.user_id, d.name, d.role, d.token_hash, d.peer_public_key, d.peer_cert_fingerprint, d.created_at, d.last_seen_at, d.revoked_at
		FROM devices d
		LEFT JOIN users u ON COALESCE(NULLIF(d.user_id, ''), ?) = u.id
		WHERE d.peer_public_key = ?
		  AND d.revoked_at IS NULL
		  AND (u.id IS NOT NULL AND u.disabled_at IS NULL)
		LIMIT 1
	`, DefaultAdminUserID, cleanKey)
	rec, err := scanDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceRecord{}, ErrNotFound
	}
	return rec, err
}

func (s *SQLiteStore) ListTrustedPeerDevices(ctx context.Context, userID string) ([]DeviceRecord, error) {
	// Normalize empty userID to DefaultAdminUserID symmetrically with FileStore so
	// single-operator devices (NULL/"" user_id) and DefaultAdminUserID resolve identically,
	// while distinct named users remain strictly isolated.
	targetUserID := normalizeTenantUserID(userID)
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.user_id, d.name, d.role, d.token_hash, d.peer_public_key, d.peer_cert_fingerprint, d.created_at, d.last_seen_at, d.revoked_at
		FROM devices d
		JOIN users u ON COALESCE(NULLIF(d.user_id, ''), ?) = u.id
		WHERE u.id = ?
		  AND d.revoked_at IS NULL
		  AND u.disabled_at IS NULL
		  AND d.peer_public_key IS NOT NULL
		  AND d.peer_public_key != ''
		ORDER BY d.id ASC
	`, DefaultAdminUserID, targetUserID)
	if err != nil {
		return nil, fmt.Errorf("list trusted peer devices: %w", err)
	}
	defer rows.Close()

	out := make([]DeviceRecord, 0)
	for rows.Next() {
		rec, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetRevocationEpoch(ctx context.Context) (int64, error) {
	var epoch int64
	err := s.db.QueryRowContext(ctx, `SELECT epoch FROM revocation_state WHERE id = 1`).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("get revocation epoch: %w", err)
	}
	return epoch, nil
}

func (s *SQLiteStore) EnsureRevocationEpochAtLeast(ctx context.Context, minEpoch int64) error {
	if minEpoch <= 0 {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO revocation_state (id, epoch) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET epoch = MAX(revocation_state.epoch, excluded.epoch)
	`, minEpoch); err != nil {
		return fmt.Errorf("ensure revocation epoch >= %d: %w", minEpoch, err)
	}
	return nil
}

func (s *SQLiteStore) TouchDeviceLastSeen(ctx context.Context, id string, seenAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE devices
		SET last_seen_at = ?
		WHERE id = ?
	`, formatTime(seenAt.UTC()), id)
	if err != nil {
		return fmt.Errorf("touch device %q: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Roles ---

func (s *SQLiteStore) ListRoles(ctx context.Context) ([]RoleRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, base_tier, is_preset, created_by_user_id, permissions_json, capability_policy_json, created_at, updated_at
		FROM roles
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	defer rows.Close()

	out := make([]RoleRecord, 0)
	for rows.Next() {
		rec, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetRole(ctx context.Context, id string) (RoleRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, base_tier, is_preset, created_by_user_id, permissions_json, capability_policy_json, created_at, updated_at
		FROM roles
		WHERE id = ?
	`, id)
	rec, err := scanRole(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RoleRecord{}, ErrNotFound
	}
	return rec, err
}

func (s *SQLiteStore) UpsertRole(ctx context.Context, rec RoleRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Name) == "" {
		return fmt.Errorf("role id and name are required")
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	perms := rec.Permissions
	if perms == nil {
		perms = []string{}
	}
	permsJSON, err := json.Marshal(perms)
	if err != nil {
		return fmt.Errorf("marshal role permissions: %w", err)
	}
	policyJSON, err := json.Marshal(rec.CapabilityPolicy)
	if err != nil {
		return fmt.Errorf("marshal role policy: %w", err)
	}
	isPresetInt := 0
	if rec.IsPreset {
		isPresetInt = 1
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO roles (id, name, base_tier, is_preset, created_by_user_id, permissions_json, capability_policy_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			base_tier = excluded.base_tier,
			is_preset = excluded.is_preset,
			created_by_user_id = excluded.created_by_user_id,
			permissions_json = excluded.permissions_json,
			capability_policy_json = excluded.capability_policy_json,
			updated_at = excluded.updated_at
	`,
		rec.ID,
		rec.Name,
		rec.BaseTier,
		isPresetInt,
		nullableString(rec.CreatedByUserID),
		string(permsJSON),
		string(policyJSON),
		formatTime(rec.CreatedAt),
		formatTime(rec.UpdatedAt),
	)
	if err != nil {
		return classifySQLiteError("upsert role", err)
	}
	return nil
}

func (s *SQLiteStore) DeleteRole(ctx context.Context, id string) error {
	role, err := s.GetRole(ctx, id)
	if err != nil {
		return err
	}
	if role.IsPreset {
		return fmt.Errorf("%w: cannot delete built-in preset role %q", ErrConflict, id)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, id)
	if err != nil {
		if strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
			return fmt.Errorf("%w: %s", ErrRoleInUse, id)
		}
		return fmt.Errorf("delete role %q: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) CountCustomMRoles(ctx context.Context, createdByUserID string) (CustomRoleCounts, error) {
	var counts CustomRoleCounts
	if strings.TrimSpace(createdByUserID) != "" {
		if err := s.db.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM roles
			WHERE base_tier = ? AND is_preset = 0 AND created_by_user_id = ?
		`, TierM, createdByUserID).Scan(&counts.ByCreator); err != nil {
			return CustomRoleCounts{}, fmt.Errorf("count custom M roles by creator: %w", err)
		}
	}
	// OrgTotal counts custom M roles created by A-tier organization admins (excluding SA-created roles).
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM roles r
		JOIN users u ON r.created_by_user_id = u.id
		JOIN roles creator_role ON u.role_id = creator_role.id
		WHERE r.base_tier = ? AND r.is_preset = 0 AND creator_role.base_tier = ?
	`, TierM, TierA).Scan(&counts.OrgTotal); err != nil {
		return CustomRoleCounts{}, fmt.Errorf("count org custom M roles: %w", err)
	}
	return counts, nil
}

// --- Users ---

func (s *SQLiteStore) ListUsers(ctx context.Context) ([]UserRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, username, display_name, role_id, disabled_at, created_at, updated_at
		FROM users
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	out := make([]UserRecord, 0)
	for rows.Next() {
		rec, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetUser(ctx context.Context, id string) (UserRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, display_name, role_id, disabled_at, created_at, updated_at
		FROM users
		WHERE id = ?
	`, id)
	rec, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, ErrNotFound
	}
	return rec, err
}

func (s *SQLiteStore) GetUserByUsername(ctx context.Context, username string) (UserRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, username, display_name, role_id, disabled_at, created_at, updated_at
		FROM users
		WHERE lower(username) = lower(?)
	`, strings.TrimSpace(username))
	rec, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, ErrNotFound
	}
	return rec, err
}

func (s *SQLiteStore) UpsertUser(ctx context.Context, rec UserRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Username) == "" || strings.TrimSpace(rec.RoleID) == "" {
		return fmt.Errorf("user id, username, and roleId are required")
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin upsert user %q: %w", rec.ID, err)
	}
	defer func() { _ = tx.Rollback() }()

	bumpRevocation := false
	if rec.DisabledAt != nil {
		var prevDisabled sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT disabled_at FROM users WHERE id = ?`, rec.ID).Scan(&prevDisabled)
		if err == nil && (!prevDisabled.Valid || strings.TrimSpace(prevDisabled.String) == "") {
			bumpRevocation = true
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check user %q disabled state: %w", rec.ID, err)
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO users (id, username, display_name, role_id, disabled_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			username = excluded.username,
			display_name = excluded.display_name,
			role_id = excluded.role_id,
			disabled_at = excluded.disabled_at,
			updated_at = excluded.updated_at
	`,
		rec.ID,
		strings.TrimSpace(rec.Username),
		strings.TrimSpace(rec.DisplayName),
		rec.RoleID,
		formatNullableTime(rec.DisabledAt),
		formatTime(rec.CreatedAt),
		formatTime(rec.UpdatedAt),
	); err != nil {
		return classifySQLiteError("upsert user", err)
	}

	if bumpRevocation {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO revocation_state (id, epoch) VALUES (1, 1)
			ON CONFLICT(id) DO UPDATE SET epoch = epoch + 1
		`); err != nil {
			return fmt.Errorf("increment revocation epoch for disabled user %q: %w", rec.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit upsert user %q: %w", rec.ID, err)
	}
	return nil
}

// --- Profiles ---

func (s *SQLiteStore) ListProfiles(ctx context.Context, userID string) ([]ProfileRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(userID) == "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, user_id, name, is_default, capability_policy_json, created_at, updated_at
			FROM profiles
			ORDER BY id ASC
		`)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, user_id, name, is_default, capability_policy_json, created_at, updated_at
			FROM profiles
			WHERE user_id = ?
			ORDER BY id ASC
		`, userID)
	}
	if err != nil {
		return nil, fmt.Errorf("list profiles: %w", err)
	}
	defer rows.Close()

	out := make([]ProfileRecord, 0)
	for rows.Next() {
		rec, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetProfile(ctx context.Context, id string) (ProfileRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, name, is_default, capability_policy_json, created_at, updated_at
		FROM profiles
		WHERE id = ?
	`, id)
	rec, err := scanProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ProfileRecord{}, ErrNotFound
	}
	return rec, err
}

func (s *SQLiteStore) UpsertProfile(ctx context.Context, rec ProfileRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.UserID) == "" || strings.TrimSpace(rec.Name) == "" {
		return fmt.Errorf("profile id, userId, and name are required")
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	policyJSON, err := json.Marshal(rec.CapabilityPolicy)
	if err != nil {
		return fmt.Errorf("marshal profile policy: %w", err)
	}
	isDefaultInt := 0
	if rec.IsDefault {
		isDefaultInt = 1
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO profiles (id, user_id, name, is_default, capability_policy_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			user_id = excluded.user_id,
			name = excluded.name,
			is_default = excluded.is_default,
			capability_policy_json = excluded.capability_policy_json,
			updated_at = excluded.updated_at
	`,
		rec.ID,
		rec.UserID,
		strings.TrimSpace(rec.Name),
		isDefaultInt,
		string(policyJSON),
		formatTime(rec.CreatedAt),
		formatTime(rec.UpdatedAt),
	)
	if err != nil {
		return classifySQLiteError("upsert profile", err)
	}
	return nil
}

func (s *SQLiteStore) DeleteProfile(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM profiles WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete profile %q: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Credential Bindings ---

func (s *SQLiteStore) ListCredentialBindings(ctx context.Context, profileID string) ([]CredentialBindingRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(profileID) == "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, profile_id, provider_id, mode, encrypted_blob, nonce, key_version, meta_json, created_at, updated_at
			FROM credential_bindings
			ORDER BY id ASC
		`)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, profile_id, provider_id, mode, encrypted_blob, nonce, key_version, meta_json, created_at, updated_at
			FROM credential_bindings
			WHERE profile_id = ?
			ORDER BY id ASC
		`, profileID)
	}
	if err != nil {
		return nil, fmt.Errorf("list credential bindings: %w", err)
	}
	defer rows.Close()

	out := make([]CredentialBindingRecord, 0)
	for rows.Next() {
		rec, err := scanCredentialBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertCredentialBinding(ctx context.Context, rec CredentialBindingRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.ProfileID) == "" || strings.TrimSpace(rec.ProviderID) == "" {
		return fmt.Errorf("credential binding id, profileId, and providerId are required")
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	if rec.KeyVersion <= 0 {
		rec.KeyVersion = 1
	}
	metaStr := "{}"
	if len(rec.MetaJSON) > 0 {
		metaStr = string(rec.MetaJSON)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO credential_bindings (id, profile_id, provider_id, mode, encrypted_blob, nonce, key_version, meta_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			profile_id = excluded.profile_id,
			provider_id = excluded.provider_id,
			mode = excluded.mode,
			encrypted_blob = excluded.encrypted_blob,
			nonce = excluded.nonce,
			key_version = excluded.key_version,
			meta_json = excluded.meta_json,
			updated_at = excluded.updated_at
	`,
		rec.ID,
		rec.ProfileID,
		strings.TrimSpace(rec.ProviderID),
		rec.Mode,
		rec.EncryptedBlob,
		rec.Nonce,
		rec.KeyVersion,
		metaStr,
		formatTime(rec.CreatedAt),
		formatTime(rec.UpdatedAt),
	)
	if err != nil {
		return classifySQLiteError("upsert credential binding", err)
	}
	return nil
}

func (s *SQLiteStore) DeleteCredentialBinding(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM credential_bindings WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete credential binding %q: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// --- Row scanning & helpers ---

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDevice(row rowScanner) (DeviceRecord, error) {
	var (
		rec             DeviceRecord
		userID          sql.NullString
		peerPublicKey   sql.NullString
		certFingerprint sql.NullString
		createdStr      string
		lastSeen        sql.NullString
		revoked         sql.NullString
	)
	if err := row.Scan(&rec.ID, &userID, &rec.Name, &rec.Role, &rec.TokenHash, &peerPublicKey, &certFingerprint, &createdStr, &lastSeen, &revoked); err != nil {
		return DeviceRecord{}, err
	}
	rec.UserID = userID.String
	rec.PeerPublicKey = peerPublicKey.String
	rec.PeerCertFingerprint = certFingerprint.String
	var err error
	if rec.CreatedAt, err = parseTime(createdStr); err != nil {
		return DeviceRecord{}, err
	}
	if rec.LastSeenAt, err = parseNullableTime(lastSeen); err != nil {
		return DeviceRecord{}, err
	}
	if rec.RevokedAt, err = parseNullableTime(revoked); err != nil {
		return DeviceRecord{}, err
	}
	return rec, nil
}

func scanRole(row rowScanner) (RoleRecord, error) {
	var (
		rec        RoleRecord
		isPreset   int
		createdBy  sql.NullString
		permsStr   string
		policyStr  string
		createdStr string
		updatedStr string
	)
	if err := row.Scan(&rec.ID, &rec.Name, &rec.BaseTier, &isPreset, &createdBy, &permsStr, &policyStr, &createdStr, &updatedStr); err != nil {
		return RoleRecord{}, err
	}
	rec.IsPreset = isPreset == 1
	rec.CreatedByUserID = createdBy.String
	if err := json.Unmarshal([]byte(permsStr), &rec.Permissions); err != nil {
		return RoleRecord{}, fmt.Errorf("parse role permissions_json: %w", err)
	}
	if rec.Permissions == nil {
		rec.Permissions = []string{}
	}
	if err := json.Unmarshal([]byte(policyStr), &rec.CapabilityPolicy); err != nil {
		return RoleRecord{}, fmt.Errorf("parse role capability_policy_json: %w", err)
	}
	var err error
	if rec.CreatedAt, err = parseTime(createdStr); err != nil {
		return RoleRecord{}, err
	}
	if rec.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return RoleRecord{}, err
	}
	return rec, nil
}

func scanUser(row rowScanner) (UserRecord, error) {
	var (
		rec         UserRecord
		disabledStr sql.NullString
		createdStr  string
		updatedStr  string
	)
	if err := row.Scan(&rec.ID, &rec.Username, &rec.DisplayName, &rec.RoleID, &disabledStr, &createdStr, &updatedStr); err != nil {
		return UserRecord{}, err
	}
	var err error
	if rec.DisabledAt, err = parseNullableTime(disabledStr); err != nil {
		return UserRecord{}, err
	}
	if rec.CreatedAt, err = parseTime(createdStr); err != nil {
		return UserRecord{}, err
	}
	if rec.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return UserRecord{}, err
	}
	return rec, nil
}

func scanProfile(row rowScanner) (ProfileRecord, error) {
	var (
		rec        ProfileRecord
		isDefault  int
		policyStr  string
		createdStr string
		updatedStr string
	)
	if err := row.Scan(&rec.ID, &rec.UserID, &rec.Name, &isDefault, &policyStr, &createdStr, &updatedStr); err != nil {
		return ProfileRecord{}, err
	}
	rec.IsDefault = isDefault == 1
	if err := json.Unmarshal([]byte(policyStr), &rec.CapabilityPolicy); err != nil {
		return ProfileRecord{}, fmt.Errorf("parse profile capability_policy_json: %w", err)
	}
	var err error
	if rec.CreatedAt, err = parseTime(createdStr); err != nil {
		return ProfileRecord{}, err
	}
	if rec.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return ProfileRecord{}, err
	}
	return rec, nil
}

func scanCredentialBinding(row rowScanner) (CredentialBindingRecord, error) {
	var (
		rec        CredentialBindingRecord
		metaStr    string
		createdStr string
		updatedStr string
	)
	if err := row.Scan(&rec.ID, &rec.ProfileID, &rec.ProviderID, &rec.Mode, &rec.EncryptedBlob, &rec.Nonce, &rec.KeyVersion, &metaStr, &createdStr, &updatedStr); err != nil {
		return CredentialBindingRecord{}, err
	}
	rec.MetaJSON = json.RawMessage(metaStr)
	var err error
	if rec.CreatedAt, err = parseTime(createdStr); err != nil {
		return CredentialBindingRecord{}, err
	}
	if rec.UpdatedAt, err = parseTime(updatedStr); err != nil {
		return CredentialBindingRecord{}, err
	}
	return rec, nil
}

func nullableString(v string) sql.NullString {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: trimmed, Valid: true}
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func formatNullableTime(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

func parseTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse timestamp %q: %w", s, err)
	}
	return t.UTC(), nil
}

func parseNullableTime(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || strings.TrimSpace(ns.String) == "" {
		return nil, nil
	}
	t, err := parseTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func classifySQLiteError(op string, err error) error {
	if strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("%s: %w (%v)", op, ErrConflict, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}
