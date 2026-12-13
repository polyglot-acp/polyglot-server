# `ext/chat` (Cloud Sessions & Sandbox-Free Direct LLM)

Self-contained dual-track cloud chat extension providing pure-Go stateless direct LLM streaming (`ext/chat/direct`) and policy-verified track switching/upgrade across `direct`, `worker`, and `c2c`.

## 1. Core Coupling (`internal/` Dependencies)

- **`internal/auth`**: `Store`, `ResolveCaller`, `RequireBearer` middleware.
- **`internal/db`**: `CapabilityPolicy`, `CredentialMode*`, `ProfileRecord` lookup via `authStore.Backend()`, `ErrNotFound`.
- **`internal/hub`**: `*hub.Hub` (`FindNode`, `SendToNode`) for dispatching `session.hydrate` envelopes during `direct` -> `worker` / `c2c` handoffs.
- **`internal/protocol`**: `NewEnvelope`, `TypeSessionHydrate`, `TranscriptEntry`, `TokenUsage`, `NewUserPromptEntry`, `NewAssistantMessageEntry`.
- **Internal Subpackage:** `ext/chat/direct` (pure-Go stdlib HTTP/SSE adapters for `gemini`, `openai`, and `anthropic`).
- **Database Handle (via DI):** Optional `*sql.DB` injected from `(*db.SQLiteStore).SQLDB()` in `cmd/polyglot-server/main.go`.

## 2. Exposed APIs

Yes — mounted behind `auth.RequireBearer` via `(*Handler).RegisterRoutes(mux, requireAuth)`:

- `GET /v1/cloud-sessions` — List cloud sessions visible to the caller plus supported direct LLM providers.
- `POST /v1/cloud-sessions` — Evaluate `DecideTrack` against RBAC `CapabilityPolicy` & ADR 0003 guardrails and create a routed session (`auto` | `direct` | `worker` | `c2c`).
- `GET /v1/cloud-sessions/{id}` — Retrieve a single cloud session with canonical SoT `entries` (`TranscriptEntry[]`) and derived `transcript`.
- `PATCH /v1/cloud-sessions/{id}` — Rename a cloud session (`{"title": "..."}`), persisted durably in SQLite (owner or `SA` only).
- `DELETE /v1/cloud-sessions/{id}` — Delete a cloud session, cascade-delete its `cloud_entries`, and stop any attached compute worker (owner or `SA` only).
- `POST /v1/cloud-sessions/{id}/turns` — Execute a sandbox-free direct LLM turn (returns JSON or `text/event-stream` SSE deltas) and atomically append `user_prompt` + `assistant_message` entries to `cloud_entries`.
- `POST /v1/cloud-sessions/{id}/switch` — Seamlessly upgrade/downgrade/handoff between `direct`, `worker`, and `c2c` while preserving transcript context and enforcing policy ceilings.

## 3. Business Responsibility & Mechanism

Provides instant, zero-sandbox cloud chat (`gemini-4-hydrogen` / OpenAI / Anthropic) with sub-second TTFT while enabling seamless promotion to full OS-capable compute (`ext/workers`) or a personal Desktop Node (`c2c`).

- **Deterministic Policy & Compliance Router (`DecideTrack`):** Enforces `CapabilityPolicy` (`allowedProviders`, `allowedModels`, `allowShell`, `allowFileWrite`, `allowComputerUse`) and ADR 0003 compliance (unconditionally rejecting `oauth_home` credentials on the stateless `direct` track).
- **Pure-Go Direct Streaming (`ext/chat/direct`):** Calls documented public provider REST/SSE endpoints directly using Go `net/http` with zero vendor SDK bloat and zero OS/shell escape surface.
- **Session Hydration on Track Switch:** When upgrading `direct` -> `worker` or handing off `direct` -> `c2c`, emits a canonical `session.hydrate` envelope carrying conversation history and in-memory `envOverrides`; downgrading `worker` -> `direct` stops the worker immediately to halt compute billing.

## 4. Infrastructure & Configuration Footprint

- **Database Tables (Vertically Owned by `ext/chat`):**
  - `cloud_sessions`: Stores routing metadata, provider/model, title, track, and timestamps (`idx_cloud_sessions_user_updated` on `(user_id, updated_at_ms DESC)`).
  - `cloud_entries`: 1:1 isomorphic with Desktop `polyglot_db.dart`'s `transcript_entries` (`(id, session_id, seq, kind, agent_id, model_id, model_label, payload_json, timestamp_ms)`, `PRIMARY KEY (session_id, seq)`, `ON DELETE CASCADE`), storing canonical `hub-protocol-v1.schema.json` `TranscriptEntry` JSON payloads via `O(1)` incremental append transactions.
  - Automatically created and hydrated on startup when `--storage-driver=sqlite` (via injected `*sql.DB`); gracefully falls back to in-memory operation on `--storage-driver=file`.
- **Environment Variables / Flags:** None directly (outbound HTTPS calls use the container's standard CA bundle).
- **External Infrastructure:** Outbound HTTPS access to official provider APIs (`generativelanguage.googleapis.com`, `api.openai.com`, `api.anthropic.com`, or profile-configured `baseUrl`).

## 5. Cross-Extension Dependencies (DI/IoC Only)

Zero direct imports of any sibling `ext/*` package. Two optional cross-extension capabilities are consumed strictly through narrow interfaces defined in `ext/chat/deps.go` and wired in `cmd/polyglot-server/main.go` (`cmd/polyglot-server/adapters.go`):

1. **`CredentialResolver` (backed by `ext/credentials`):**
   - **Necessity:** Direct turns and `session.hydrate` require resolving the caller profile's binding mode and decrypting official `api_key` secrets strictly in memory without exposing AES-256-GCM vault internals to `ext/chat`.
   - **Wired Adapter:** `chatCredentialsAdapter` wrapping `*credentials.Service`.
2. **`WorkerRunner` (backed by `ext/workers`, optional):**
   - **Necessity:** Sessions requiring OS capabilities (`needShell`, `needFileWrite`, `needComputerUse`) or upgrading from `direct` -> `worker` must ensure/stop isolated compute leases without coupling `ext/chat` to worker bridge HTTP mechanics.
   - **Wired Adapter:** `chatWorkersAdapter` wrapping `*workers.Manager`.
