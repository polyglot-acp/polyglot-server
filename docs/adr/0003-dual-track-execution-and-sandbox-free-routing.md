# ADR 0003: Dual-Track Cloud Execution (`sandbox-free` Direct LLM vs. Isolated `polyglot-acpd` Worker), Routing, Switching, and Session Upgrade

- **Status:** Accepted
- **Date:** 2026-12-13
- **Repositories:** `polyglot-server` (Control Plane), `polyglot-acpd` (Stateless Compute Worker), private IaC repository (Cloud Bridges & Optimizations)
- **Related:** [ADR 0001](./0001-control-plane-and-cloud-execution-decoupling.md), [ADR 0002](./0002-pluggable-storage-and-hierarchical-rbac.md)

## Context

`polyglot-server` runs as an ultra-minimal `FROM scratch` Control Plane (`relay` flavor, zero shell, ~12 MB static Go binary) owning authentication, single-org `SA`/`A`/`M` RBAC, pluggable persistence (`file`/`sqlite`), AES-256-GCM encrypted credentials (`POLYGLOT_VAULT_KEY`), and Hub Protocol v1 WebSocket sync.

Cloud execution serves two fundamentally different workload classes:

1. **OS-Free Workloads (Pure Chat / Q&A / Translation / Vision):** Profiles with `allowShell=false`, `allowFileWrite=false`, and `allowComputerUse=false` backed by official metered API keys (`api_key`). Running `polyglot-acpd` + Node/CLI binaries inside the Control Plane would destroy the `FROM scratch` footprint and colocate untrusted CLI processes with `polyglot.db` and `POLYGLOT_VAULT_KEY`; conversely, cold-starting a MicroVM or container just to relay a plain HTTPS chat completion adds unnecessary latency and compute cost.
2. **OS-Backed Workloads (Coding Agents / Shell / Workspace / OAuth Subscriptions):** Sessions requiring shell execution, file mutation, git/toolchains, MCP tools, or `oauth_home` CLI state MUST run `polyglot-acpd` and its child CLIs inside an isolated, disposable Worker sandbox (`worker-bridge` → container / MicroVM) so the blast radius is strictly isolated from the Control Plane and other users.

Users also naturally start a conversation in lightweight pure-chat mode and later decide to enable tools, attach a workspace, or switch to a personal Desktop C2C node without losing their conversation history.

## Decisions

### 1. Three-Track Execution Model

Every Polyglot session executes on one of three clean tracks:

| Track | Identifier | Runtime Location | Requirements | Blast Radius & Footprint |
| :--- | :--- | :--- | :--- | :--- |
| **Track 0: C2C Personal Node** | `c2c` | User's paired Desktop (`polyglot-client` + embedded `acpd-ffi`) or personal headless `polyglot-acpd --connect-ws` host | Online personal Node (residential IP affinity) | Zero cloud compute cost; preferred path for consumer `oauth_home` subscriptions |
| **Track 1: Sandbox-Free Direct LLM** | `direct` | Pure-Go stdlib stateless HTTP/SSE inside `polyglot-server` (`internal/directllm`) | `allowShell=false && allowFileWrite=false && allowComputerUse=false`, official metered `api_key` binding ONLY, documented public REST provider (`gemini` e.g. `gemini-4-hydrogen`, `openai`, `anthropic`) | Sub-second TTFT, zero Worker cost, preserves `FROM scratch` Control Plane, zero OS/shell escape surface |
| **Track 2: Isolated Compute Worker** | `worker` | Disposable isolated container/MicroVM running `polyglot-acpd --connect-ws` + AI CLIs, provisioned via `$WORKER_BRIDGE_URL` (`internal/launcher`) — including zero-extra-cost single-host Podman isolated containers or cloud Fargate/MicroVMs | Any OS capability (`allowShell`, `allowFileWrite`, `allowComputerUse`), ACP-only CLI provider, or strictly single-user isolated `oauth_home` personal devbox | Hard kernel/container/MicroVM isolation per session/user (no `polyglot.db`, no `POLYGLOT_VAULT_KEY`, no cross-user volume access); burn-after-use |

### Compliance & Isolation Guardrails (Non-Negotiable Invariants)

1. **Track 1 (`direct`) Strictly Accepts Official Metered `api_key` Only:** `internal/directllm` and `internal/router` MUST unconditionally reject `oauth_home` bindings on Track 1 and MUST only call documented public provider REST APIs (never reverse-proxying private consumer endpoints or spoofing official CLI headers).
2. **No Multi-User `acpd` Inside the Control Plane Container:** Even when application-layer guardrails disable shell or file tools, running third-party CLIs inside a multi-user Control Plane container exposes `POLYGLOT_VAULT_KEY`, `/data/polyglot.db`, and cross-user `$HOME` state to process-level bugs. Operators wanting zero-extra-cloud-cost isolation on a single VM MUST isolate `polyglot-acpd` in separate per-user containers (e.g., Podman via `$WORKER_BRIDGE_URL`) with zero access to the Control Plane DB or vault master key.
3. **No Shared/Pooled Consumer Subscriptions:** Consumer `oauth_home` subscriptions MUST remain strictly single-user (`remote_node` C2C strongly preferred for residential IP affinity); multi-user and family cloud access MUST use official metered `api_key` bindings governed by `CapabilityPolicy` (`allowedModels`, `monthlyBudgetCents`).

> Note: The bundled `c2s` container image target in `Dockerfile` remains available exclusively for single-operator self-hosting where multi-user isolation is not required. Multi-user deployments MUST use `relay` (`FROM scratch`) + Track 1 (`direct`) and/or Track 2 (`worker`).

### 2. Cloud-Agnostic Worker Launcher & Scoped Ephemeral Worker Tokens (Slice 2C)

- `polyglot-server` adds `internal/launcher`, a vendor-neutral HTTP client targeting `$WORKER_BRIDGE_URL` (with optional `$WORKER_BRIDGE_TOKEN` bearer authentication):
  - `POST $WORKER_BRIDGE_URL/v1/workers/ensure`: provisions or reuses an isolated worker for `(userId, profileId, sessionId)`, passing `hubWsUrl`, an `ephemeralNodeToken`, resolved `credentialRef` / mode metadata, and the effective `capabilityProfile`. Supports both:
    - `outbound_ws`: worker dials back to `polyglot-server`'s `/v1/ws` using `ephemeralNodeToken`.
    - `inbound_ws`: bridge returns a pre-signed `wsUrl` + `headers` for `polyglot-server` to dial directly.
  - `POST $WORKER_BRIDGE_URL/v1/workers/stop`: tears down an active worker on explicit user stop, track downgrade (`worker` → `direct`), or idle TTL expiration.
- **Strict Ephemeral Worker Token Isolation:**
  - Worker tokens (`pgw_*`, stored only in memory as SHA-256 hashes with short TTL and immediate revocation on stop) are strictly bound to `(workerId, userId, profileId, sessionId, nodeId)`.
  - Worker tokens are accepted **only** on `/v1/ws` (via `auth.RequireBearerOrWorker`) and are **unconditionally rejected (`401`)** on all REST control endpoints (`/v1/me`, `/v1/admin/*`, `/v1/profiles/*`, `/v1/pairing-codes`, `/v1/workers/*`).

### 3. Headless `polyglot-acpd` Outbound Worker Mode & Credential Injection (Slice 2D)

- Extend `acpd-core` in `polyglot-acpd` so `provider.auth`, `provider.logout`, and `provider.query` accept in-memory `envOverrides` (matching `provider.probe` and `session.create` / `session.hydrate`) without ever writing user secrets to persistent disk.
- Extend `acpd-daemon` (`polyglot-acpd`) with outbound worker mode:
  - `--connect-ws <hubWsUrl>` (fallback env `POLYGLOT_HUB_WS_URL`)
  - `--worker-token-env <ENV_NAME>` (default `POLYGLOT_WORKER_TOKEN`; reads token from environment or `--token-file`, keeping secrets off `/proc/<pid>/cmdline` in production while supporting `--token` for local dev tests)
  - Automatic backoff reconnect loop reusing the existing `serve_hub_peer` Hub Protocol v1 engine loop, plus clean shutdown on `SIGTERM`/`SIGINT` or `401`/`403` token revocation.

### 4. Sandbox-Free Direct Path, Automatic Routing, Switching & Session Upgrade (Slice 2E)

- **Pure-Go Stateless Adapters (`internal/directllm`):**
  - Zero third-party SDK dependencies (pure `net/http` + SSE streaming), preserving `CGO_ENABLED=0` and `FROM scratch`.
  - Built-in adapters for `openai` (and OpenAI-compatible `baseUrl`), `anthropic`, and `gemini`, normalizing streaming text chunks and usage/finish metadata into canonical Hub-compatible session events and transcript turns.
  - Enforces the effective `CapabilityPolicy` (`allowedProviders`, `allowedModels`) on every turn before decrypting credentials from `internal/vault`.
- **Execution Track Router (`internal/router`):**
  - Evaluates `(profile.effectivePolicy, requestedMode, credentialBinding.mode, requestedCapabilities, onlineNodes, workerBridgeConfigured)` deterministically:
    - `requestedMode == "direct"`: requires `sandbox-free` eligibility; rejects with `403` if OS capabilities are requested or `422` if the credential/provider requires a worker.
    - `requestedMode == "worker"`: verifies `workerBridgeConfigured` and policy eligibility, launches via `internal/launcher`.
    - `requestedMode == "c2c"`: routes to a specified online Desktop Node owned by the user.
    - `requestedMode == "auto"` (default): selects `direct` whenever the request requires no OS tools and has a supported `api_key` binding; selects `worker` when OS capabilities or `oauth_home` are needed (or falls back cleanly to an online `c2c` node when specified).
- **Seamless Switching & Session Upgrade (`direct` ↔ `worker` / `c2c`):**
  - **Upgrade (`direct` → `worker`):**
    1. Re-validate the caller's effective `CapabilityPolicy` (an `M` profile with `allowShell=false && allowFileWrite=false && allowComputerUse=false` cannot bypass RBAC to obtain shell/file access; policy bounds are forwarded verbatim to `worker-bridge`).
    2. Ensure a worker via `internal/launcher` and resolve decrypted in-memory `envOverrides` for the session's provider binding (strictly scoped to `(userId, profileId)`).
    3. Handoff the accumulated canonical conversation transcript (`user`/`assistant` turns) to the target worker (or C2C node) via Hub Protocol v1 `session.hydrate`, preserving continuity without re-explaining context.
    4. Atomically switch the session's active track from `direct` to `worker` (recording `upgradedFrom: "direct"` and `workerId`).
  - **Downgrade (`worker` → `direct`):**
    1. Verify the target provider/binding is eligible for `direct` mode.
    2. Switch the session's active track to `direct` (retaining the canonical transcript) and call `POST /v1/workers/stop` to immediately stop billing and revoke the worker's ephemeral token.
  - **C2C Handoff (`direct` → `c2c`):**
    - Allows handing an active `direct` transcript over to an online personal Desktop Node via `session.hydrate`.

### 5. Cloud-Specific Low-Level Optimizations Deferred to Phase 3

Cloud-provider-specific optimizations—such as Firecracker MicroVM snapshot pre-warming, AWS Bedrock AgentCore V2 SigV4 streaming, ECS Fargate ENI/image warm pools, S3/EFS workspace volume attachment, and VPC endpoint routing—are explicitly deferred to **Phase 3B** inside the operator's private IaC repository (`polyglot-infra-selfhosted`). Phase 2 keeps `polyglot-server` and `polyglot-acpd` 100% cloud-agnostic and locally testable end-to-end.

## Phase 2 Delivery Sequence

1. **Slice 2A (Merged):** Pluggable `internal/store` (`file` + pure-Go `sqlite`), static `presets.json`, `CanonicalSnapshot`, `/v1/pair` IP rate limiter.
2. **Slice 2B (Merged):** AES-256-GCM `internal/vault`, `internal/admin` RBAC REST APIs, embedded OpenAPI 3.1 + Swagger UI, CORS allowlist.
3. **Slice 2C (Current):** `internal/launcher` (`$WORKER_BRIDGE_URL` client, `outbound_ws` + `inbound_ws` bridging, idle worker reaper), scoped ephemeral worker tokens in `internal/auth`, and `/v1/workers/*` orchestration endpoints.
4. **Slice 2D (`polyglot-acpd`):** `envOverrides` on `provider.auth` / `provider.logout` / `provider.query` in `acpd-core`, and outbound `--connect-ws` worker mode in `acpd-daemon`.
5. **Slice 2E (`polyglot-server`):** `internal/directllm` sandbox-free pure-Go adapters (`openai`, `anthropic`, `gemini`), `internal/router` track routing, seamless `direct` ↔ `worker`/`c2c` switching, and transcript-preserving session upgrade via `session.hydrate`.
