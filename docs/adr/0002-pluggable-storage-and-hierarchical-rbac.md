# ADR 0002: Pluggable Storage (`file` / Pure-Go `sqlite`), Canonical Snapshots, and Hierarchical `SA`/`A`/`M` RBAC

- **Status:** Accepted
- **Date:** 2026-12-13
- **Repository:** `polyglot-server` (Cloud-Agnostic Control Plane)
- **Related:** [ADR 0001](./0001-control-plane-and-cloud-execution-decoupling.md)

## Context

Phase 1 delivered the lightweight C2C relay using a single `devices.json` file. Moving into Phase 2 (multi-user single-organization governance, per-user Profiles, encrypted BYOK/BYOS credentials, and hardened public `/v1/pair`) introduces three design requirements:

1. **Pluggable Storage Without `O(N^2)` Migration Permutations:** Operators need a zero-dependency `file` backend for minimal C2C relays, a zero-CGO single-file `sqlite` backend for self-hosted multi-user deployments, and an extension seam for future `postgres` deployments — without maintaining pairwise migration scripts across every backend pair.
2. **Lightweight Yet Expressive Single-Org RBAC:** Rather than hardcoding fixed roles (`admin`/`member`/`family`) or adopting a heavy external policy DSL (e.g., Casbin/Rego), the server needs a clean three-tier preset hierarchy (`SA` / `A` / `M`) that supports bounded custom roles while strictly preventing privilege escalation.
3. **Minimal Toolchain & Binary Footprint:** Keep `CGO_ENABLED=0` static builds working across `linux/{amd64,arm64}`, `darwin/arm64`, and `windows/amd64` (preserving the `FROM scratch` `relay` container) with zero external code-generation or migration CLIs (`sqlc`/`atlas` deferred until schema complexity warrants them).

## Decisions

### 1. Unified `internal/store.Store` Interface & Star-Topology `CanonicalSnapshot`

- Define a backend-agnostic `store.Store` interface covering `roles`, `users`, `devices`, `profiles`, and `credential_bindings`.
- Provide a single backend-independent `ExportSnapshot` / `ImportSnapshot` implementation over `CanonicalSnapshot` (versioned JSON), turning backend-to-backend migration from `O(N^2)` pairwise converters into `O(N)` star-topology transfers (`Source -> Snapshot -> Target`).
- Implement two concrete drivers in Slice 2A (keeping `postgres` deferred behind the same interface until multi-instance cloud DB deployment is needed):
  1. **`file` (`--storage-driver=file`, default):** Preserves 100% backward compatibility with existing `devices.json` C2C deployments (zero runtime SQLite overhead when unused).
  2. **`sqlite` (`--storage-driver=sqlite`, `--sqlite-path`):** Uses pure-Go `modernc.org/sqlite` (`CGO_ENABLED=0`, compatible with `FROM scratch`), configures `WAL` journal mode, `foreign_keys = ON`, and `busy_timeout = 5000`, runs idempotent embedded SQL migrations (`//go:embed migrations/*.sql` tracked in `schema_migrations`), seeds the 3 built-in role presets and default `SA` account, and automatically imports any legacy `devices.json` into the default `SA` account on first boot.

### 2. Three-Tier Hierarchical RBAC (`SA` / `A` / `M`) Backed by Static `presets.json`

- Separate **authority ceiling (`baseTier`)** from **role entities (`roles`)**:
  - **`SA` (Super Account, preset `role_sa`):** Highest authority; at least one active `SA` user must always exist. Can manage all users, devices, global config, and unlimited custom `A` and `M` roles.
  - **`A` (Organization Admin, preset `role_admin`):** Can manage `M`-tier users/devices/pairing invites and create/manage custom `M` roles subject to strict quotas (default: max `5` custom `M` roles per `A` user, max `20` org-wide created by `A` users) and ownership (`created_by_user_id == self`). Cannot mutate `SA` or peer `A` accounts/roles.
  - **`M` (Organization Member, preset `role_member`):** Zero admin permissions; executes AI workloads bounded by `CapabilityPolicy` (`allowedProviders`, `allowedModels`, `allowShell`, `allowFileWrite`, `allowNetwork`, `allowComputerUse`, `monthlyBudgetCents`). Family/chat-only personas are modeled as custom `M` roles rather than hardcoded enum values.
- **Static JSON Truth Source:** The canonical 7-item flat `adminPermissions` catalog, the 3 built-in presets, and default quota caps live in an embedded static JSON file (`internal/store/presets.json`), sharing the exact JSON schema stored in `roles.permissions_json` and `roles.capability_policy_json`.
- **No Privilege Escalation Invariant:** Creating or modifying any custom role or user Profile MUST satisfy strict subset validation (`child.IsSubsetOf(creator)`): neither admin permissions nor capability flags/budgets may ever exceed the creator's own authority.

### 3. Proxy-Aware IP Rate Limiting on `/v1/pair`

- Protect unauthenticated `POST /v1/pair` with an in-memory per-IP token bucket limiter (with bounded map eviction to prevent memory exhaustion under spoofed-IP floods).
- Resolve the client IP safely behind reverse proxies (e.g., Podman Caddy on RFC1918 bridge or loopback): only trust `X-Forwarded-For` (right-most non-private hop) when `r.RemoteAddr` is loopback or private RFC1918/ULA; direct public connections always key strictly on `r.RemoteAddr`.

## Delivery Split

- **Slice 2A (Done):** `presets.json`, `internal/store` (`file` + `sqlite` + `embed` migrations + `CanonicalSnapshot` export/import + subset validation helpers), `internal/auth` decoupled onto `store.Store`, proxy-aware `/v1/pair` IP rate limiter, and server CLI flags (`--storage-driver`, `--sqlite-path`, `export-snapshot`, `import-snapshot`).
- **Slice 2B (Done):** AES-256-GCM credential vault (`POLYGLOT_VAULT_KEY`), User/Role/Profile/CredentialBinding Admin REST APIs with subset & quota enforcement, user-scoped pairing invitations, embedded OpenAPI 3.1 + Swagger UI, and CORS allowlist.
- **Slice 2C–2E (See [ADR 0003](./0003-dual-track-execution-and-sandbox-free-routing.md)):** `internal/launcher` (`$WORKER_BRIDGE_URL` + ephemeral worker tokens), `polyglot-acpd` outbound `--connect-ws` + `envOverrides`, and sandbox-free direct stateless HTTP/SSE routing, switching, and session upgrade.
