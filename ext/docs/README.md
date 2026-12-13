# `ext/docs` (Embedded OpenAPI 3.1 Spec & Interactive Docs Shell)

Self-contained API documentation extension serving the embedded OpenAPI 3.1 contract and Swagger UI shell directly from the `polyglot-server` binary.

## 1. Core Coupling (`internal/` Dependencies)

- **None.** Zero `internal/*` imports (Go standard library + `//go:embed` only).

## 2. Exposed APIs

Yes — public (unauthenticated) routes mounted via `RegisterDocsRoutes(mux, apiBaseURL)` when `--enable-docs=true`:

- `GET /openapi.yaml` — Embedded OpenAPI 3.1 YAML specification (with optional `servers[0].url` rewritten to `--api-base-url`).
- `GET /v1/openapi.yaml` — Versioned alias for `/openapi.yaml`.
- `GET /docs` and `GET /docs/` — Lightweight interactive Swagger UI HTML shell referencing `/openapi.yaml`.

## 3. Business Responsibility & Mechanism

Maintains a single embedded API contract (`openapi-v1.yaml`) compiled straight into the static binary (`//go:embed`) so self-hosted deployments and external docs hosts (`docs.*`) always serve an up-to-date machine-readable specification alongside a zero-dependency interactive explorer.

## 4. Infrastructure & Configuration Footprint

- **Database Tables:** None.
- **CLI Flags & Environment Variables:**
  - `--enable-docs` (default `true`): Enables or disables mounting `/openapi.yaml`, `/v1/openapi.yaml`, and `/docs`.
  - `--api-base-url` / `POLYGLOT_API_BASE_URL`: Optional public Hub URL injected into the served OpenAPI YAML `servers` block.
- **External Infrastructure:** None (Swagger UI static assets are loaded client-side by the browser when visiting `/docs`).

## 5. Cross-Extension Dependencies (DI/IoC Only)

- **None.** `ext/docs` imports zero sibling `ext/*` packages and requires no runtime DI adapters.
