# Agent Guidelines (`polyglot-server` · `yingzao/main`)

Mandatory engineering charter and static guardrails for contributors and coding agents working on the Polyglot Yingzao Go relay server.

## 1. Architectural Red Lines

- **Pure-Memory Dumb Pipe**: Never persist transcripts, envelopes, credentials, or session history to disk or any database. Desktop owns the authoritative ledger; Mobile owns its local SQLite mirror.
- **Never Mutate Inner `v2.1` Envelopes**: Route outer LAN transport frames opaquely without decoding or modifying the inner `v2.1` JSON header. Local stamped records can legally reach `1,048,576 B`; injecting routing keys into the inner envelope breaks the `1 MiB` frame budget.
- **Bound Identity & Role on Connection**: Authenticate every WebSocket connection via TLS (`wss://`) + distinct Host/Mirror bearer tokens in the `Authorization` header (never in URL query parameters or logs). Derive `role` (`host` or `mirror`) strictly from the authenticated token, bind `node_id` on `auth`, and restrict mirror subscriptions to sessions announced by the authenticated Host; never trust self-declared role or session-grant claims from a mirror.
- **Read-Only Mirror Enforcement (Batch 2A)**: Connections authenticated with `role=mirror` may ONLY send `subscribe`, `unsubscribe`, `sync.pull`, and `ledger.ack`. Reject any host-only frame (`host.register`, `session.meta`, `sync.page`, durable/live data frames) from a mirror connection.
- **Slow Subscriber Isolation**: Every subscriber uses a bounded send queue. Drop ephemeral `evt.live` frames under pressure and disconnect stalled subscribers rather than blocking a host read loop.
- **Zero Legacy Coupling & Zero Cloud Release Triggers**: Never merge across legacy `main`, never add `v*` tag triggers, and never touch live AWS/OIDC/Lightsail/Caddy infrastructure.

## 2. Architecture Gate (`tool/check_arch/main.go`)

CI enforces four verifiable static invariants on every PR:

1. **One-Way Layer DAG**:
   - `internal/protocol`: pure control/data framing & validation (Go stdlib only, zero `net/http`, zero WebSocket packages).
   - `internal/registry`: in-memory authenticated node/session roster & subscription table (may import `internal/protocol` + stdlib only; zero `net/http`, zero WebSocket packages).
   - `internal/relay`: TLS/WSS listener, auth handshake, bounded fan-out pumps (may import `internal/protocol`, `internal/registry`, stdlib, and `github.com/coder/websocket`).
   - `cmd/yingzao-relay`: CLI entrypoint wiring config, TLS cert, and server lifecycle.
2. **Closed `go.mod` Budget**: Only Go stdlib + `github.com/coder/websocket` allowed.
3. **Zero Persistence / DB Imports**: Blocks `database/sql` and any SQLite/DB driver packages across the entire module.
4. **Zero Legacy Release Triggers**: `.github/workflows/` must remain isolated to `yingzao/**`.

## 3. Seek Truth Workflow & Hygiene

- **Who Guards the Guard**: Modifying `tool/check_arch/main.go` or `.github/workflows/yingzao-ci.yml` to relax a boundary or add a dependency MUST be an independent PR with explicit independent review.
- **Tests Are Complexity Too**: Do not add speculative unit tests by default. Prove changes with `go run ./tool/check_arch`, `go vet ./...`, `go build ./...`, and real end-to-end probes (Desktop ↔ Go Relay ↔ Mobile / synthetic peer). Add a permanent contract test only after a real defect draws blood.
- **Public Repo Hygiene**: Never commit tokens, LAN IPs, local user paths, or real TLS private keys.
