# ADR 0004: Loose Federation Architecture (Minimal Core + Independent Vertical Capabilities), Cross-Repo SoT, and Browser WebSocket C2C

- **Status:** Accepted
- **Date:** 2026-12-13
- **Repositories:** `polyglot-acpd` (Protocol Schema SoT & Stateless Compute), `polyglot-server` (Hub Core & Vertical Capabilities), `polyglot-client` (Desktop App & C2C Node), `polyglot-web` (Unified Browser Client)
- **Related:** [ADR 0001](./0001-control-plane-and-cloud-execution-decoupling.md), [ADR 0002](./0002-pluggable-storage-and-hierarchical-rbac.md), [ADR 0003](./0003-dual-track-execution-and-sandbox-free-routing.md)

## Context

As `polyglot-server` evolved from a pure C2C relay into a multi-user self-hosted hub, stacking new features horizontally across a shared monolithic `store` layer and a sprawling `main.go` risked turning a crisp, generic ~1 MB hub into a tightly coupled business monolith.

At the same time, real-world usage revealed two immediate priorities:

1. **Preserve Generality Without Microservice Overhead:** `polyglot-server` should feel like a **loose federation of independent functions** (Function-as-a-Service mindset inside a single lean Go monorepo/binary) rather than a glue-heavy enterprise business system. Any capability outside the minimal core should be removable or independently deployable without rewriting core code.
2. **Make `polyglot-web` Immediately Useful Even on a Pure Zero-Plugin C2C Hub:** A browser connected to a pure C2C relay (no BYOK keys, no cloud chat, no cloud workers) should still be able to discover online personal Desktop Nodes, open/create remote sessions on a chosen Desktop, stream live replies/tool output, and approve permissions over a single quiet WebSocket—replacing temporary 15-second HTTP `GET /v1/nodes` polling.

## Decisions

### 1. Loose Federation Split: `internal/` (Frozen Core) + Top-Level `ext/` (Independent Vertical Capabilities)

Instead of horizontal layers glued together through a god-object `store` package (or heavy reflection/plugin-registry frameworks), `polyglot-server` splits visibly at the repository root into **`internal/`** (minimal Core) and **`ext/`** (self-contained Vertical Capabilities). Each `ext/*` package owns its own SQLite tables, SQL queries, domain types, and HTTP routes.

#### `internal/` — Minimal Frozen Core (Runs Complete Pure C2C Alone)
1. **`internal/protocol`:** Pure Hub Protocol v1 wire types (zero internal dependencies, aligned with `polyglot-acpd/spec`).
2. **`internal/db`:** Opens the configured database handle (pure-Go SQLite WAL with `SetMaxOpenConns(1)`, `synchronous = NORMAL`, `busy_timeout = 5000`; swappable to PostgreSQL per ADR 0002) and runs migrations. Owns zero feature-specific business models.
3. **`internal/auth` (RBAC/ABAC Scope Frozen):** Identity and access (`devices`, `users`, `roles`, existing 3-tier `SA`/`A`/`M` RBAC presets + `CapabilityPolicy` ABAC ceilings, pairing codes, Bearer auth, IP rate limiting, single-use `/v1/ws-ticket`, and `/v1/me`, `/v1/admin/users|roles|devices`). Exposes `Caller(ctx)` to all handlers. Scope is explicitly frozen to prevent IAM bloat.
4. **`internal/hub`:** Real-time WebSocket plane (`/v1/ws`), Node presence/inventory fanout, 25-second Ping/Pong keepalive, 256-slot `deltaRing` short-disconnect replay with snapshot fallback, C2C RPC forwarding, and single-winner approval arbitration.

#### `ext/` — Loose Federation Capabilities (Function-as-a-Service Style)
1. **`ext/credentials` (BYOK):** Owns AES-256-GCM encryption + `profiles` and `credential_bindings` tables + `/v1/profiles*` routes. Provides narrow key resolution for execution capabilities.
2. **`ext/chat` (Cloud Sessions + Direct LLM + Session Storage):** Owns `cloud_sessions` and `cloud_entries` tables, stateless pure-Go official API adapters (`gemini`, `openai`, `anthropic`), and `/v1/cloud-sessions*` routes.
3. **`ext/workers` (Sandboxed Long-Running Compute):** Parallel execution engine to Direct LLM providing OS/shell/file/CLI superset capabilities via `$WORKER_BRIDGE_URL`, sharing `ext/chat`'s session storage contract and `/v1/ws` Node protocol.
4. **`ext/docs`:** Embedded OpenAPI 3.1 YAML + Swagger UI (`/openapi.yaml`, `/docs`).
5. **`ext/acpdsidecar`:** Optional single-user local `polyglot-acpd` bridge (C2S mode only).

#### Strict Coupling & Go DI/IoC Rules
- **Zero Cross-Imports Between `ext/*` Packages:** Sibling extensions MUST NOT import one another directly.
- **Explicit Constructor DI + Go Implicit Interfaces:** Where collaboration is genuinely required (for example, `ext/chat` needing BYOK resolution from `ext/credentials` or optional sandbox provisioning from `ext/workers`), the consumer declares a small narrow interface in its own package and receives the implementation via plain Go `Deps` constructor injection in `cmd/polyglot-server/main.go` (zero reflection DI containers or runtime magic).

#### Mandatory Package Documentation Standard (`README.md`)
- **`internal/*/README.md`:** Concise, flexible documentation explaining what the core primitive owns and how it works.
- **`ext/*/README.md` (Mandatory 5-Section Standard):** Every directory under `ext/` MUST maintain a `README.md` covering:
  1. **Core Coupling (`internal/` Dependencies):** Exact `internal/*` packages/interfaces consumed.
  2. **Exposed APIs:** Whether external HTTP/WS endpoints are mounted, and the exact `METHOD /path` list.
  3. **Business Responsibility & Mechanism:** Core user problem solved and how it works internally.
  4. **Infrastructure & Configuration Footprint:** Added DB tables, env vars, flags, or external infra prerequisites.
  5. **Cross-Extension Dependencies (DI/IoC Only):** Default `None`. Any cross-extension dependency MUST explain why it is unavoidable and list the exact DI/IoC interface wired in `cmd/polyglot-server/main.go`.

### 2. Single Source of Truth (SoT) for Session & Transcript Models

`polyglot-acpd/spec/hub-protocol-v1.schema.json` is the **sole language-agnostic schema SoT** shared across Rust (`polyglot-acpd`), Go (`polyglot-server`), Dart (`polyglot-client`), and TypeScript (`polyglot-web`):

- Both Desktop local SQLite (`polyglot.db`: `sessions` + `transcript_entries`) and Cloud SQLite (`cloud_sessions` + `cloud_entries`) converge on the same **2-table model** storing canonical `TranscriptEntry` JSON items (`user_prompt`, `assistant_message`, `thought`, `tool_call`, `local_shell`, `provider_handoff`) keyed by `(session_id, seq)`.
- **Why 2 tables (no premature 3-table event store, Redis, or MQ):**
  - Token-by-token streaming remains ephemeral in RAM (zero per-token disk I/O).
  - Completed semantic blocks checkpoint as `O(1)` append rows to `entries` mid-turn, protecting 30+ minute autonomous tasks without rewriting monolithic session blobs.
  - Short disconnects (`<= 256` frames) catch up in 0 ms via `hub`'s in-memory `deltaRing`; longer absences automatically fall back to a fresh `SessionSnapshot` from SQLite or the owning C2C Desktop Node.

### 3. Real-Time Browser WebSocket Sync (`POST /v1/ws-ticket`) & Zero-Plugin Web C2C

Browsers cannot attach `Authorization: Bearer` headers to `new WebSocket(url)`, and long-lived device tokens (`pgt_*`) must never appear in URL query strings or reverse-proxy logs.

1. **Single-Use WS Ticket (`POST /v1/ws-ticket`):**
   - Protected by `auth.RequireBearer` (unconditionally rejects ephemeral `pgw_*` worker tokens).
   - Mints a cryptographically random, single-use, **30-second TTL** ticket (`pgtkt_*`) stored strictly in memory as a SHA-256 hash mapped to the caller's `DeviceRecord`.
2. **Atomic Upgrade Consumption (`GET /v1/ws?ticket=pgtkt_*`):**
   - Accepted exclusively on `/v1/ws` when `Authorization` header is absent; atomically consumed and deleted on first upgrade attempt. Reused or expired tickets fail with `401`.
3. **Browser C2C Remote Workbench (`polyglot-web`):**
   - Replaces 15-second `GET /v1/nodes` polling with one reconnecting WebSocket receiving live `node.presence` and `node.inventory` pushes.
   - Allows selecting any online Desktop Node in the sidebar to inspect its remote sessions, create a new remote session (`session.create`), subscribe (`session.subscribe` with `fromSeq`), send prompts (`prompt.send` with `clientMessageId`), cancel turns (`prompt.cancel`), and resolve permission prompts (`approval.decide`) directly in the browser—working even when `polyglot-server` runs in pure C2C relay mode with zero cloud extensions enabled.

### 4. Deferred Backlog: User-Isolated Artifact Storage (`files`)

File/artifact persistence for tool-generated outputs (charts, PDFs, archives, multimodal uploads) is intentionally **deferred** until daily workflows require it, keeping current scope focused strictly on core stability. When needed, it will land as a standalone vertical capability (`files`) with:

- Metadata table `cloud_artifacts` in SQLite (no large binary blobs inside SQLite rows).
- Pluggable 4-method `BlobStore` (`Put`, `Get`, `Delete`, `Presign`) supporting S3-compatible object storage (Cloudflare R2 / AWS S3 via pure-Go SigV4) plus a zero-config local disk fallback.
- Server-generated user-isolated keys (`users/{userId}/sessions/{sessionId}/{artifactId}`), RBAC-gated 60-second Presigned URLs (for bandwidth offload and origin XSS isolation), and per-user quotas.

## Delivery Order

1. **Now — Web C2C & Realtime WS Sync:** Add `POST /v1/ws-ticket` + `/v1/ws?ticket=...` in `polyglot-server` Core (`auth`) and implement WebSocket C2C node/session control + approval UI in `polyglot-web` (eliminating `nodes` polling).
2. **Next — Cloud Session Persistence & Web Stability:** Persist `chat` sessions via vertical 2-table SQLite (`cloud_sessions` + `cloud_entries`) aligned with `polyglot-acpd/spec/` `TranscriptEntry`, plus session rename/delete and live UX polish.
3. **Backlog (On Demand):** `files` artifact storage (S3/R2 + Local) and cloud `workers` bridges.
