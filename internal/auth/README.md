# `internal/auth` (Core — Frozen RBAC/ABAC Scope)

Identity, device pairing, Bearer authentication, single-use WebSocket tickets, IP rate limiting, and the frozen 3-tier `SA`/`A`/`M` RBAC/ABAC administrative API.

## Ownership

- **Device Pairing & Tokens:** Short-lived single-use pairing codes (`XXXX-XXXX-XXXX`), revocable per-device Bearer tokens (`pgt_*`, SHA-256 hashed at rest, constant-time lookup), and scoped ephemeral worker tokens (`pgw_*`, strictly restricted to `/v1/ws`).
- **Browser WebSocket Tickets (`POST /v1/ws-ticket`):** Single-use, 30-second TTL, in-memory SHA-256 hashed tickets (`pgtkt_*`) atomically consumed on `GET /v1/ws?ticket=...` so long-lived Bearer tokens never appear in URL query strings.
- **Middleware & Caller Resolution:** `RequireBearer`, `RequireBearerOrWorker`, proxy-aware `/v1/pair` token-bucket `IPRateLimiter`, and exported `ResolveCaller(ctx, store)` + `CanManageUser(...)` helpers shared by Core and `ext/*` handlers.
- **Core Identity & Frozen RBAC API (`AdminHandler`):**
  - `GET /v1/me`
  - `PUT /v1/devices/me/peer-key` and `GET /v1/devices/trusted-peers` (`peer_key.go`: Ed25519 PoP verification, key registration/rotation, and tenant-scoped trusted peers + `revocationEpoch`)
  - `POST /internal/iroh-access` (`iroh_access.go`: `NewIrohAccessHandler`, optional `POLYGLOT_IROH_ACCESS_TOKEN` webhook gate matching upstream `iroh-relay` 1.x `[access.http]`)
  - `GET /v1/admin/presets`
  - `GET/POST/PUT/DELETE /v1/admin/roles*`
  - `GET/POST/PATCH /v1/admin/users*` and `POST /v1/admin/users/{id}/invitations`
  - `GET /v1/admin/devices` and `POST /v1/admin/devices/{id}/revoke`
- **Scope Freeze (ADR 0004):** The `SA`/`A`/`M` role hierarchy and `CapabilityPolicy` ABAC ceiling are intentionally frozen to prevent IAM bloat. BYOK profile and secret storage live outside Core in `ext/credentials`.

## Coupling

- **`internal/db`** only (zero `ext/*` imports; receives an optional `vaultConfigured func() bool` DI callback from `cmd/polyglot-server/main.go`).
