# polyglot-server Architecture

## Core Principles
1. **Zero Raw ACP Inside the Hub:** `polyglot-server` speaks **only** the versioned **Polyglot Node/Hub Protocol v1** defined in [`polyglot-acpd/spec/`](https://github.com/polyglot-acp/polyglot-acpd/tree/main/spec). It never parses raw ACP or provider-specific quirks (`agy`, `codex`, `grok`); every Desktop client and every headless `polyglot-acpd` daemon registers uniformly as a **Node**.
2. **Control Plane Owns Storage, `acpd` Owns Compute:** Headless `polyglot-acpd` workers are pure stateless-disk ACP runtimes (zero embedded SQLite). Durable server-side persistence belongs behind a pluggable Go `Store` interface in `polyglot-server` so operators can run database-free in C2C relay mode, use single-binary pure-Go SQLite (`modernc.org/sqlite`, `CGO_ENABLED=0`) for self-hosted servers, or plug in PostgreSQL / cloud databases for multi-node cloud scaling without changing `polyglot-acpd` or any client.
3. **Cloud-Agnostic Control Plane & Dual-Track Execution:** `polyglot-server` embeds zero cloud vendor SDKs. Pure-chat workloads requiring no OS capabilities route through a sandbox-free pure-Go stateless HTTP/SSE path (`ext/chat/direct`), preserving `FROM scratch` and sub-second latency; OS-backed coding agents and `oauth_home` workloads run `polyglot-acpd` inside disposable isolated workers orchestrated via `$WORKER_BRIDGE_URL` (`POST /v1/workers/ensure`, `POST /v1/workers/stop`). See [ADR 0001](adr/0001-control-plane-and-cloud-execution-decoupling.md), [ADR 0002](adr/0002-pluggable-storage-and-hierarchical-rbac.md), [ADR 0003](adr/0003-dual-track-execution-and-sandbox-free-routing.md), and [ADR 0004](adr/0004-canonical-session-persistence-realtime-ws-and-artifacts.md).
4. **Loose Federation & Application-Layer Sync:** `polyglot-server` splits visibly at the repository root into minimal frozen Core (`internal/protocol`, `internal/db`, `internal/auth`, `internal/hub` — including `deltaRing` `fromSeq` replay with snapshot fallback and single-use `/v1/ws-ticket` browser upgrades) and independent vertical capabilities (`ext/credentials`, `ext/chat`, `ext/workers`, `ext/docs`, `ext/o11y`, `ext/acpdsidecar`) with zero sibling `ext/*` cross-imports, wired solely via plain Go `Deps` constructor DI in `cmd/polyglot-server/main.go`. Layer boundaries, zero vendor SDKs, package `README.md` presence, and the `1,500` LOC production file-size ratchet are enforced automatically by `internal/architecture_boundary_test.go` (see [AGENTS.md](../AGENTS.md), [ADR 0004](adr/0004-canonical-session-persistence-realtime-ws-and-artifacts.md), and [ADR 0005](adr/0005-bound-worker-handshake-symmetric-sync-and-hub-decomposition.md)).

```mermaid
flowchart LR
    D1["Desktop Polyglot A\n(Node + Client · Local polyglot.db)"] <-->|Outbound WSS| HUB["polyglot-server (Go)\nAuth · Presence · Relay · Sync · Pluggable Store · Web · Push"]
    D2["Desktop Polyglot B\n(Node + Client · Local polyglot.db)"] <-->|Outbound WSS| HUB
    ACPD["Headless polyglot-acpd (Rust)\n(Stateless-Disk ACP Compute Worker)"] <-->|AF_UNIX UDS / WS| HUB
    DB[("Optional Server / Cloud Store\n(None for C2C · SQLite · Postgres)")] <--> HUB
    W["Embedded Web / PWA (M3)"] <-->|WSS + REST| HUB
    M["Flutter Phone App (M4)"] <-->|WSS + REST + Push| HUB
```

## Milestone 1 (C2C — Database-Free Relay)
1. **Pairing:** Operator generates a short-lived pairing code on `polyglot-server`; each device exchanges it for a revocable device token stored as a SHA-256 hash (`devices.json`).
2. **Node Registration:** Desktop A opens an outbound authenticated WSS connection and advertises its `nodeId`, device name, online projects/worktrees, and active session headers. Desktop A's local `polyglot.db` remains the authoritative store; `polyglot-server` stores zero transcripts on disk.
3. **Relay & Sync Streaming:** Desktop B subscribes to a session on Desktop A; `polyglot-server` caches recent sequenced deltas in memory for `fromSeq` catch-up, forwards 16 ms coalesced deltas with bounded per-subscriber backpressure, and deduplicates retried `prompt.send` frames by `clientMessageId`.
4. **Single-Winner Approvals & Host RPCs:** Permission requests fan out to attached clients with single-winner arbitration; remote shell, skills, file preview, and `node.mcp.call` RPCs route cleanly to the owning Desktop Node.

## Milestone 2 (C2S — Managed `polyglot-acpd` + Pluggable Server Store)
- `polyglot-server` connects to an external (`--acpd-uds` / `--acpd-ws`) or managed sidecar (`--acpd-bin`) Rust `polyglot-acpd` daemon over cross-platform `AF_UNIX` UDS (with `--exit-on-stdin-eof` orphan prevention).
- Because `polyglot-acpd` speaks the identical **Node Protocol v1** and stays stateless-disk, `polyglot-server` persists server-hosted session history/affinities behind its pluggable `Store` interface (pure-Go SQLite by default, swappable to PostgreSQL/cloud DB) and hydrates cold sessions into `polyglot-acpd` via `session.hydrate`.

## Security Defaults
- Bind loopback/private interface or Tailscale `tsnet` by default; no unauthenticated endpoints.
- Constant-time token checks, per-device revocation, and bounded 16 MiB frame caps.
