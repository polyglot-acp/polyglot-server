# `internal/db` (Core)

Pluggable persistence engine, embedded schema migrations, static RBAC presets, and database-agnostic `CanonicalSnapshot` export/import.

## Ownership

- **`Store` interface** with two built-in pure-Go (`CGO_ENABLED=0`) drivers:
  - **`file`** (`--storage-driver=file`, default): lightweight `devices.json` file store for zero-DB C2C relay deployments.
  - **`sqlite`** (`--storage-driver=sqlite`): pure-Go `modernc.org/sqlite` configured with `WAL` mode, `SetMaxOpenConns(1)`, `synchronous = NORMAL`, `foreign_keys = ON`, and `busy_timeout = 5000`.
- **Direct SQL Handle (`(*SQLiteStore).SQLDB() *sql.DB`):** Allows vertical `ext/*` packages to own and migrate their own SQLite tables autonomously without expanding `internal/db` with feature-specific models.
- **Embedded Migrations & Static Presets:** `migrations/0001_initial.sql`, `migrations/0002_device_peer_public_keys.sql` (device Ed25519 peer public keys, partial active unique index, cert fingerprints, and persistent `revocation_state` epoch), and `presets.json` (`SA`/`A`/`M` role presets and `CapabilityPolicy` subset enforcement).
- **Star-Topology Migrations:** `CanonicalSnapshot` export/import (`--export-snapshot` / `--import-snapshot`) for lossless driver switching (`file` <-> `sqlite` <-> future cloud DBs).

## Coupling

- **Zero internal or extension dependencies** (`modernc.org/sqlite` is the only external database dependency).
