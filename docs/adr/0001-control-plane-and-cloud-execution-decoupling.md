# ADR 0001: Control Plane Architecture, BYOS/BYOK Multi-User Isolation, and Cloud-Agnostic Execution Decoupling

- **Status:** Accepted (Amended 2026-12-13 — see [ADR 0002](./0002-pluggable-storage-and-hierarchical-rbac.md) and [ADR 0003](./0003-dual-track-execution-and-sandbox-free-routing.md))
- **Date:** 2026-12-12
- **Repositories:** `polyglot-server` (Control Plane), `polyglot-acpd` (Stateless Compute Worker), private IaC repository (Infrastructure Provisioning & Cloud Bridges)

## Context

`polyglot-server` is evolving from a single-operator C2C (Client <-> Server <-> Client) relay into a self-hostable Hub that supports:

1. **C2C Relay Mode (Immediate):** Lightweight, database-free WebSocket relay bridging personal Desktop Nodes and remote Clients across NATs, deployed first on a single low-cost cloud host (e.g., AWS Lightsail).
2. **C2S Cloud Execution Mode (Phase 2–3):** Server-backed ACP sessions for web and mobile users—including family/elderly users who do not keep a personal computer online—without turning `polyglot-server` into a pooled reverse-proxy for consumer subscriptions.
3. **Storage & Access Control (Phase 2):** Pluggable persistence (none for C2C, SQLite for single-node self-hosting, PostgreSQL/SaaS DB for cloud deployments), per-user profiles supporting both API keys (BYOK) and individual OAuth subscriptions (BYOS), and single-organization Admin + RBAC/ABAC governance (without multi-tenant SaaS sub-accounts).
4. **Zero Cloud Vendor Lock-In:** Operators may deploy initially on AWS (Lightsail + Bedrock AgentCore Runtime / Lambda / Fargate) and later migrate to Alibaba Cloud (FC 3.0 / AgentRun), GCP (Cloud Run), Fly.io, or on-premise Linux without rewriting `polyglot-server`, `polyglot-acpd`, or any client.

## Decisions

### 1. Strict Control Plane vs. Execution Plane Separation

`polyglot-server` is strictly a **cloud-agnostic Control Plane**:

- **Owns:** Authentication, single-org User/Profile registry, RBAC/ABAC policy enforcement, Admin Console APIs, pluggable `Store` persistence (SQLite/PostgreSQL), encrypted credential vault (AES-256-GCM at rest), WebSocket Hub & application-layer sync (`fromSeq` replay + `clientMessageId` idempotency), and embedded/companion Web/Mobile delivery.
- **Does NOT own:** Cloud provider SDKs (`aws-sdk`, `aliyun-sdk`, etc.), infrastructure provisioning, or direct multi-tenant untrusted shell execution inside the Control Plane OS kernel.

`polyglot-acpd` remains a **stateless-disk Compute Worker** packaged as a standard OCI container speaking only Polyglot Node/Hub Protocol v1 (no cloud SDKs, no embedded SQLite).

### 2. Cloud Vendor Adaptation Belongs in the IaC Repository

All vendor-specific logic lives outside `polyglot-server` inside the operator's IaC repository (organized by provider, e.g., `aws/`, `aliyun/`, `selfhost/`):

1. **Static Provisioning:** OpenTofu/Terraform/Compose provisions hosts, databases, S3-compatible buckets, serverless MicroVM runtimes, TLS/DNS, and IAM roles, injecting only vendor-neutral configuration into `polyglot-server` (`DATABASE_URL`, `S3_ENDPOINT`, `WORKER_BRIDGE_URL`).
2. **Dynamic Runtime Bridge (Worker Provider HTTP Contract):** When a cloud execution backend requires vendor-specific invocation or request signing (e.g., AWS SigV4 for Bedrock AgentCore Runtime, ECS `RunTask`, Lambda Tenant Isolation, Alibaba Cloud FC 3.0 / AgentRun, or local Docker/gVisor), the IaC repository deploys a thin vendor bridge (~100 lines) alongside the Control Plane exposing a minimal two-endpoint HTTP contract:

```text
POST $WORKER_BRIDGE_URL/v1/workers/ensure
  Request:  { userId, sessionId, hubWsUrl, ephemeralNodeToken, credentialRef, capabilityProfile }
  Response: { workerId, mode: "outbound_ws" | "inbound_ws", wsUrl?, headers? }

POST $WORKER_BRIDGE_URL/v1/workers/stop
  Request:  { workerId, reason? }
  Response: { ok: true }
```

- **`outbound_ws` mode** (Fargate `RunTask`, Lambda, Docker/gVisor): the woken `polyglot-acpd` worker dials back to `hubWsUrl` (`/v1/ws`) using a short-lived `ephemeralNodeToken` scoped strictly to `userId`.
- **`inbound_ws` mode** (AWS Bedrock AgentCore Runtime V2, Alibaba Cloud FC 3.0 / AgentRun, Cloud Run): the bridge signs/provisions a session-scoped MicroVM endpoint and returns `wsUrl` + auth `headers` for `polyglot-server` to dial directly.
- When `WORKER_BRIDGE_URL` is unset, `polyglot-server` runs purely in C2C relay or local-sidecar mode with zero cloud dependencies.

### 3. Multi-User BYOK / BYOS Isolation & Security Boundaries

To respect provider Terms of Service and prevent horizontal privilege escalation across users:

- **Per-User `CredentialBinding` Model:** Every user Profile binds providers independently via one of three modes:
  - `remote_node`: C2C execution on the user's own personal hardware (best for developer consumer subscriptions and residential IP affinity).
  - `oauth_home`: User's own subscription OAuth state isolated per user (encrypted at rest in server DB / S3-compatible store and materialized only inside that user's isolated execution sandbox).
  - `api_key`: Metered official API key encrypted with AES-256-GCM and bounded by per-profile budget/rate policies (recommended for low-friction `family` chat-only profiles).
- **Hard Isolation Guarantee:** Environment-variable `$HOME` separation inside a shared Linux UID is insufficient when CLI tools can execute shell commands or read files. Multi-user C2S execution MUST enforce kernel/hardware isolation per session or per user:
  - **Cloud C2S (Preferred):** Per-session Firecracker / RunD MicroVM with snapshot restore and burn-after-use sanitization (e.g., AWS Bedrock AgentCore Runtime V2, Alibaba Cloud FC 3.0 / AgentRun) or AWS Lambda Tenant Isolation Mode for short pure-chat turns.
  - **Single-Host Self-Hosted C2S:** Linux `bubblewrap` (`bwrap` mount + PID namespaces), gVisor (`runsc`), or per-user Linux UID (`chmod 700` + `hidepid=2`).
- **Single-Org RBAC + Capability Policies (ABAC-lite):**
  - Roles: `admin`, `member`, `family` (single-org, no SaaS sub-account hierarchy).
  - Policies control allowed providers/models, tool execution permissions (`allowShell`, `allowFileWrite`, `allowNetwork`, `allowComputerUse`), daily/monthly spend limits, and workspace scope.
  - Pure-chat `family` profiles can optionally route through direct stateless HTTP provider adapters (sub-second TTFT, zero shell escape surface) while coding agents run in isolated MicroVM/C2C sandboxes.

### 4. Dual Container Images Published to GHCR (Zero Private Deployment Coupling)

`polyglot-server` publishes two container targets to `ghcr.io/polyglot-acp/polyglot-server`:

| Flavor | Dockerfile Target | Base Image | Platforms | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **`relay`** | `relay` (default) | `scratch` | `linux/amd64`, `linux/arm64` | Minimal C2C Hub / pure Control Plane (zero shell, zero `acpd` binary, minimal attack surface). |
| **`c2s`** | `c2s` | `ubuntu:24.04` | `linux/amd64` | Single-container self-hosted C2S bundle pinning SHA256-verified `polyglot-acpd` via `acpd-daemon.lock.json`. |

**Zero Downstream Coupling:** The public `polyglot-server` repository contains **no** downstream deployment jobs, private repository references, or deployment credentials—ensuring neither public YAML nor public GitHub Actions logs ever leak private infrastructure details. Private IaC repositories subscribe to GHCR publishes externally (e.g., via a GitHub `package` webhook routed through an IaC-owned AWS Lambda Function URL into `repository_dispatch`).

## Phased Delivery Roadmap

### Phase 1 — CI/CD, GHCR Dual Images & Pure-AWS Lightsail C2C Auto-Deploy (Current)
- Publish `relay` and `c2s` multi-stage images to GHCR from `polyglot-server` (`acpd-daemon.lock.json` pinned & SHA256-verified) with zero private infra references.
- Add `--pair-if-empty` bootstrap convenience flag for zero-touch first container startup.
- Deploy `relay` + Caddy auto-HTTPS on AWS Lightsail (`ap-northeast-1a`, direct Route 53 DNS without Cloudflare Free proxy detours for low-latency China Mainland access) via the private IaC repository:
  - GitHub `package` webhook → OpenTofu-managed AWS Lambda Function URL (HMAC-SHA256 verified) → `repository_dispatch` into private IaC.
  - Zero permanently exposed public SSH port `22`; CI uses AWS OIDC to open `22` strictly for the runner's `/32` IP, mint an ephemeral Lightsail SSH certificate, harden host & roll out with healthcheck/rollback, and always close the `/32` rule on exit.

### Phase 2 — Server Core: Pluggable Storage, RBAC, Vault, Worker Launcher & Sandbox-Free Direct Path
- **Slice 2A (Done):** Pluggable `internal/store` (`file` + pure-Go `sqlite`), static `presets.json` (`SA`/`A`/`M`), star-topology `CanonicalSnapshot`, proxy-aware `/v1/pair` IP rate limiter ([ADR 0002](./0002-pluggable-storage-and-hierarchical-rbac.md)).
- **Slice 2B (Done):** AES-256-GCM credential vault (`POLYGLOT_VAULT_KEY`), User/Role/Profile/CredentialBinding Admin REST APIs with strict subset & quota enforcement, embedded OpenAPI 3.1 + Swagger UI, and CORS origin allowlist.
- **Slice 2C:** Cloud-agnostic `internal/launcher` HTTP client targeting `$WORKER_BRIDGE_URL` (`outbound_ws` + `inbound_ws`, idle reaping) and single-user/single-session ephemeral worker tokens ([ADR 0003](./0003-dual-track-execution-and-sandbox-free-routing.md)).
- **Slice 2D (`polyglot-acpd`):** `envOverrides` on `provider.auth` / `provider.logout` / `provider.query` and outbound `--connect-ws` worker mode.
- **Slice 2E:** Sandbox-free direct stateless HTTP/SSE adapters (`internal/directllm`) inside `polyglot-server`, automatic execution track routing, seamless switching (`direct` ↔ `worker` / `c2c`), and transcript-preserving session upgrade via `session.hydrate` ([ADR 0003](./0003-dual-track-execution-and-sandbox-free-routing.md)).

### Phase 3 — Web Frontend (React) & Cloud-Specific Execution Bridges/Optimizations
- **Phase 3A:** Build responsive React + TypeScript Web client & Admin Console aligned with `hub-protocol-v1.schema.json` and `fromSeq` sync replay (including simplified high-readability mode for `family` users).
- **Phase 3B:** Implement provider-specific `worker-bridge` and low-level cloud runtime optimizations (e.g., AWS Bedrock AgentCore Runtime V2 Firecracker snapshot warm pools / SigV4, ECS Fargate `RunTask`, S3/EFS workspace mounts, or single-host Podman/bubblewrap) inside the private IaC repository.

### Phase 4 — Flutter Mobile Companion & Push Gateway
- Evolve Flutter mobile client inside `polyglot-client` alongside server Push Gateway (WebPush / APNs / FCM) for remote approvals and finished turns.
