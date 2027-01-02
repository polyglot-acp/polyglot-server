# Polyglot Yingzao Relay Server (`yingzao/main`)

Pure-memory, stateless-transcript LAN WebSocket relay and live identity registry for **Polyglot Yingzao (*营造*)**.

> **Branch & Isolation Notice (`yingzao/main`)**: This branch is a clean orphan mainline strictly separated from legacy `main`. It carries **no** legacy `container.yml`, **no** `v*` tag release triggers, and **no** production GHCR/OIDC/Lightsail deployment pipelines. Legacy production stays untouched.

## Ecosystem Panorama

```mermaid
flowchart LR
    Desk["Desktop (Sole Ledger Authority)\nSQLite Ledger + yingzao-acpd"]
    Srv["polyglot-server (yingzao/main · THIS REPO · Go)\nLive Identity Registry · Dumb Binary Envelope Relay\n(0 DB, 0 Transcript Persistence)"]
    Mob["Mobile (Read-Only Mirror in Batch 2A)\npolyglot-core SQLite Mirror + yingzao_ui"]

    Desk <-->|"WSS · Control JSON + Outer-Framed v2.1 Envelopes"| Srv
    Srv <-->|"WSS · Subscribed Session Stream & Sync Pull/Page"| Mob
```

## Ownership & Hard Boundaries

- **Owns**:
  - Live in-memory connection registry (`node_id`, bound role `host` / `mirror`, and explicitly authorized session IDs).
  - Live in-memory session roster announced by connected hosts (cleared immediately on host disconnect).
  - Dumb opaque routing of outer-framed `v2.1` binary envelopes and LAN control frames (`auth`, `host.register`, `session.meta`, `subscribe`, `sync.pull`, `sync.page`, `ledger.ack`, `peer.status`) between authorized peers.
  - Transport-level backpressure isolation: bounded per-subscriber send queues drop ephemeral `evt.live` frames first and disconnect stalled subscribers rather than ever back-pressuring a host.
- **Explicitly Excluded**:
  - **Zero transcript persistence & zero database**: The relay NEVER writes chat content, credentials, or SQLite/Postgres/Redis state to disk. Desktop owns the authoritative ledger; Mobile owns its local SQLite mirror.
  - **Zero `v2.1` envelope mutation**: The relay NEVER injects `src_node` / `dst_node` into inner `v2.1` envelope headers (protecting the unified `1 MiB` ledger frame budget). Routing metadata and chunk reassembly live strictly in the thin outer LAN transport header (see [docs/lan-transport-v1.md](docs/lan-transport-v1.md)).
  - **Zero legacy compatibility / zero cloud deploy**: No v1 protocol shims, no legacy `v*-relay` tags, and no AWS/Lightsail/Caddy touches.

## Architecture Guardrails (CI-Enforced)

To prevent the relay from growing back into a stateful monolith, [`tool/check_arch/main.go`](tool/check_arch/main.go) parses `go.mod` and every Go AST across `cmd/` and `internal/` in [`.github/workflows/yingzao-ci.yml`](.github/workflows/yingzao-ci.yml):

1. **Strict One-Way Package DAG (`internal/protocol` ← `internal/registry` ← `internal/relay` ← `cmd/yingzao-relay`)**:
   - **Purpose**: Keeps wire framing/types pure (`internal/protocol`, stdlib-only), in-memory membership/routing pure (`internal/registry`, zero WebSocket I/O), and WebSocket/TLS transport isolated in `internal/relay`.
2. **Zero Database / Storage / Cloud SDK Coupling**:
   - **Purpose**: Structurally forbids `database/sql`, SQLite drivers, ORMs, or cloud SDK imports so the relay stays a pure-memory dumb pipe.
3. **Closed External Dependency Budget (`go.mod`)**:
   - **Purpose**: Only the Go standard library and a single WebSocket library (`github.com/coder/websocket`) are allowed; any additional third-party dependency requires a standalone gate PR with independent review.
4. **Zero `v*` Tag Triggers**:
   - **Purpose**: CI workflows on `yingzao/**` run exclusively on `yingzao/**` branch pushes and PRs targeting `yingzao/**`, never colliding with legacy production release webhooks.

> **Who guards the guard?** Any PR modifying `tool/check_arch/main.go` or `.github/workflows/yingzao-ci.yml` to relax a boundary or add a dependency must be an independent PR with independent review — never bundled with a feature or fix PR.

## Verification

```bash
go run ./tool/check_arch
go vet ./...
go build ./...
```
