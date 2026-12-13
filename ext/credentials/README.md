# `ext/credentials` (BYOK Profiles & AES-256-GCM Credential Vault)

Self-contained Bring-Your-Own-Key (BYOK) extension managing per-user Profiles and encrypted provider credential bindings.

## 1. Core Coupling (`internal/` Dependencies)

- **`internal/auth`**: `Store`, `ResolveCaller`, `CanManageUser`, `RequireBearer` middleware.
- **`internal/db`**: `Store` (`ProfileRecord`, `CredentialBindingRecord`, `CapabilityPolicy`, `CredentialMode*`, `DriverFile`, `ErrNotFound`).

## 2. Exposed APIs

Yes — mounted behind `auth.RequireBearer` via `(*Service).RegisterRoutes(mux, requireAuth)`:

- `GET /v1/profiles` — List profiles owned by the caller (or any user when caller is `SA` or `A` managing `M`).
- `POST /v1/profiles` — Create a workspace profile with an optional `CapabilityPolicy` ceiling (subset-checked against caller's role).
- `PATCH /v1/profiles/{id}` — Rename a profile, toggle default flag, or narrow its `CapabilityPolicy`.
- `DELETE /v1/profiles/{id}` — Delete a profile and cascade-delete its credential bindings.
- `GET /v1/profiles/{id}/credentials` — List masked metadata for bound providers (never returns plaintext secrets).
- `PUT /v1/profiles/{id}/credentials/{provider}` — Encrypt and upsert an `api_key`, `oauth_home`, or `remote_node` binding.
- `DELETE /v1/profiles/{id}/credentials/{provider}` — Delete a provider credential binding.

## 3. Business Responsibility & Mechanism

Solves multi-user BYOK key management without leaking plaintext keys to databases, logs, or API responses.

- **Envelope Encryption at Rest:** `Vault` encrypts every secret with AES-256-GCM using a fresh 12-byte random nonce and binds Additional Authenticated Data (AAD) to `(profileID, providerID)` so ciphertexts cannot be transplanted across profiles or providers.
- **Zero-Secret API Contract:** Read endpoints return only masked hints (`MaskSecret`, e.g., `sk-a...9f2e`), `mode`, `keyVersion`, and non-secret `meta` (`baseUrl`, `nodeId`).
- **Narrow In-Memory Resolution:** Exposes `FindBinding` and `DecryptDirectAPIKey` for execution extensions wired via constructor DI in `cmd/polyglot-server/main.go`. `DecryptDirectAPIKey` unconditionally rejects `oauth_home` and `remote_node` bindings per ADR 0003.

## 4. Infrastructure & Configuration Footprint

- **Database Tables:** Uses `profiles` and `credential_bindings` tables (requires `--storage-driver=sqlite`; returns `501 Not Implemented` on `--storage-driver=file`).
- **Environment Variables:**
  - `POLYGLOT_VAULT_KEY` (optional): 32-byte AES-256 master key encoded as 64-char hex or base64. When unset, pure `remote_node` / C2C deployments still boot cleanly while secret-sealing endpoints return `503 Service Unavailable`.
- **External Infrastructure:** None (zero cloud KMS/SDK dependencies).

## 5. Cross-Extension Dependencies (DI/IoC Only)

- **None.** `ext/credentials` imports zero sibling `ext/*` packages.
- Downstream consumers (`ext/chat`) never import `ext/credentials` directly; `cmd/polyglot-server/adapters.go` injects `*credentials.Service` into `ext/chat` via the narrow `chat.CredentialResolver` interface, and passes `credsSvc.VaultConfigured` as a `func() bool` callback into Core `auth.NewAdminHandler`.
