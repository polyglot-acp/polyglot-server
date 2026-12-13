# `ext/workers` (Isolated Sandbox Compute Workers)

Self-contained worker orchestration extension managing disposable isolated `polyglot-acpd` compute containers/MicroVMs behind a cloud-agnostic HTTP bridge.

## 1. Core Coupling (`internal/` Dependencies)

- **`internal/auth`**: `Store`, `ResolveCaller`, `MintWorkerToken`, `RevokeWorkerToken`, `RequireBearer` middleware.
- **`internal/db`**: `CapabilityPolicy`, `ProfileRecord`, `CredentialBindingRecord`, `TierSA`, `ErrNotFound` (via `authStore.Backend()`).
- **`internal/hub`**: `*hub.Hub` (`AttachTransport`, `NewWebSocketTransport`) for bridging `inbound_ws` workers onto the Hub data plane.

## 2. Exposed APIs

Yes — mounted behind `auth.RequireBearer` (explicitly excluding ephemeral worker tokens) via `(*Handler).RegisterRoutes(mux, requireAuth)`:

- `GET /v1/workers` — List active worker leases visible to the caller (or all users when caller is `SA`) and report bridge availability (`enabled`).
- `POST /v1/workers/ensure` — Validate profile & `CapabilityPolicy` ceiling, mint a single-session ephemeral worker token (`pgw_*`), and ensure an isolated worker via the configured bridge.
- `POST /v1/workers/{workerId}/stop` — Terminate a worker lease via the bridge and immediately revoke its ephemeral worker token.

## 3. Business Responsibility & Mechanism

Provides an isolated OS-capable execution plane (`allowShell`, `allowFileWrite`, `allowComputerUse`, ACP CLI tools, and personal `oauth_home` devboxes) parallel to sandbox-free direct chat without embedding cloud vendor SDKs in `polyglot-server`.

- **Cloud-Agnostic Bridge Protocol (`client.go`):** Calls `POST <bridge>/v1/workers/ensure` and `POST <bridge>/v1/workers/stop` over standard HTTP, supporting single-host Podman sandboxes, AWS ECS/Fargate, Fly Machines, or Cloud Run interchangeably.
- **Dual Transport Modes (`manager.go`):**
  - `outbound_ws`: Worker receives a scoped ephemeral `pgw_*` token and dials back to `POLYGLOT_HUB_WS_URL` (`/v1/ws`).
  - `inbound_ws`: Hub dials the worker's WebSocket URL and attaches it to `internal/hub` via `AttachTransport`.
- **Automatic Cleanup:** Background reaper terminates idle workers after `--worker-idle-ttl` and revokes orphaned worker tokens if provisioning fails.

## 4. Infrastructure & Configuration Footprint

- **Database Tables:** None (worker leases are ephemeral runtime state held in memory).
- **CLI Flags & Environment Variables:**
  - `--worker-bridge-url` / `WORKER_BRIDGE_URL` (or `POLYGLOT_WORKER_BRIDGE_URL`): Base URL of the external worker bridge service. When unset, worker routes return `503 Service Unavailable` and the rest of the server operates normally.
  - `--worker-bridge-token` / `WORKER_BRIDGE_TOKEN` (or `POLYGLOT_WORKER_BRIDGE_TOKEN`): Optional Bearer token sent to the bridge.
  - `--hub-ws-url` / `POLYGLOT_HUB_WS_URL`: Public WSS endpoint passed to `outbound_ws` workers (defaults to deriving `wss://<api-base-url>/v1/ws`).
  - `--worker-idle-ttl`: Idle lease expiration duration (default `15m`).
- **External Infrastructure:** An external worker bridge implementing `POST /v1/workers/ensure` and `POST /v1/workers/stop` (optional; disabled by default).

## 5. Cross-Extension Dependencies (DI/IoC Only)

- **None.** `ext/workers` imports zero sibling `ext/*` packages.
- When `ext/chat` upgrades a session to the `worker` track, `cmd/polyglot-server/adapters.go` injects `*workers.Manager` into `ext/chat` through the narrow `chat.WorkerRunner` DI interface.
