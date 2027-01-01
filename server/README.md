# `server` (Composition Root)

Minimal importable assembly package wiring frozen Core (`internal/*`) and independent vertical capabilities (`ext/*`) into the real HTTP/WebSocket front door (`http.Handler`).

## Ownership

- **Composition & DI (`server.go`, `adapters.go`):** Wires `internal/db`, `internal/auth`, `internal/hub`, and `ext/*` via explicit `Deps` constructors and narrow cross-extension adapters (`chatCredentialsAdapter`, `chatWorkersAdapter`).
- **HTTP/WS Front Door (`server.go`, `cors.go`):** Mounts `/v1/health`, `/v1/pair`, `/v1/pairing-codes`, `/v1/nodes`, `/v1/ws-ticket`, `/v1/ws`, transfer/file-stream endpoints, `/internal/iroh-access`, and extension route groups behind CORS and observability middleware.

## Coupling

- Lives outside `internal/*` and `ext/*` so `internal/*` stays strictly free of `ext/*` imports and sibling `ext/*` packages stay decoupled from one another.
- Imported by `cmd/polyglot-server` (thin CLI entrypoint) and `contract/` (front-door contract verification).
