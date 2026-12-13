# polyglot-server

A self-hostable **Go** Hub, Relay, and Sync server for the Polyglot ecosystem — designed for single-static-binary deployment (`CGO_ENABLED=0` across `linux/amd64`, `linux/arm64`, `darwin`, `windows`), private-network security (optional Tailscale `tsnet` + TLS/ACME), pluggable server/cloud storage, and zero raw ACP coupling.

> See [docs/architecture.md](docs/architecture.md), [ADR 0001](docs/adr/0001-control-plane-and-cloud-execution-decoupling.md), [ADR 0002](docs/adr/0002-pluggable-storage-and-hierarchical-rbac.md), [`polyglot-client` ADR 0005](https://github.com/polyglot-acp/polyglot-client/blob/main/docs/adr/0005-polyglot-server-and-rust-acpd.md), and [`polyglot-acpd`](https://github.com/polyglot-acp/polyglot-acpd).

## Milestones

- [x] **Milestone 1 — C2C (Client ↔ Server ↔ Client) Bootstrap:**
  - Outbound NAT-friendly WebSocket Hub so Desktop Polyglot clients register as **Nodes** and attach to each other as **Clients** across devices without opening home-router ports.
  - Device pairing codes, per-device revocable tokens (SHA-256 hashed at rest, constant-time Bearer auth), presence & project/worktree discovery, 16 ms delta streaming, single-winner approval arbitration, remote shell/skills/file-preview/MCP RPC routing, and cross-device `orchestration.send_to_session`.
- [x] **Milestone 2 (Core) — C2S Bridge & Sync Protocol (`polyglot-acpd` UDS/WS):**
  - Cross-platform `AF_UNIX` UDS + loopback WebSocket bridge (`--acpd-uds`, `--acpd-ws`) and managed sidecar supervisor (`--acpd-bin`, `--exit-on-stdin-eof` watchdog) connecting stateless-disk [`polyglot-acpd`](https://github.com/polyglot-acp/polyglot-acpd) Rust workers over **Polyglot Node/Hub Protocol v1**.
  - Application-layer Sync Protocol (`internal/hub/sync.go`): per-session delta ring buffer for `fromSeq` catch-up / `up_to_date` and `clientMessageId` prompt idempotency.
  - Pluggable server-side `Store` interface (database-free in C2C relay mode; pure-Go SQLite `modernc.org/sqlite` for self-hosted C2S history; swappable to PostgreSQL / cloud DB for cloud scale).
- [ ] **Milestone 3 — Embedded Web Client (PWA):**
  - Ship a responsive Web/PWA companion embedded directly inside the `polyglot-server` binary via `//go:embed`, talking the exact same REST + WebSocket API + Sync Protocol.
- [ ] **Milestone 4 — Phone App Support & Push Gateway:**
  - Push notifications (WebPush / APNs / FCM / UnifiedPush) for approval prompts and finished turns backing the native Flutter mobile app in [`polyglot-client`](https://github.com/polyglot-acp/polyglot-client).

## Quickstart

```bash
# Run locally on loopback (default 127.0.0.1:8787) and print a one-time pairing code
go run ./cmd/polyglot-server --addr 127.0.0.1:8787 --data-dir ./data --pair

# Run with a managed local Rust polyglot-acpd sidecar over AF_UNIX UDS
go run ./cmd/polyglot-server --addr 127.0.0.1:8787 --data-dir ./data --pair \
  --acpd-bin ../polyglot-acpd/target/release/polyglot-acpd \
  --acpd-providers-dir ../polyglot-acpd/spec/providers

# Build a static CGO_ENABLED=0 binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/polyglot-server ./cmd/polyglot-server

# Run tests
go vet ./... && go test -count=1 ./...
```

### Container Images (GHCR)

Two flavors are published to `ghcr.io/polyglot-acp/polyglot-server`:

- **`relay`** (`FROM scratch`, `linux/amd64` + `linux/arm64`): ultra-minimal C2C Relay & pure Control Plane (`ghcr.io/polyglot-acp/polyglot-server:relay`).
- **`c2s`** (`FROM ubuntu:24.04`, `linux/amd64`): includes SHA256-verified `polyglot-acpd` pinned in [`acpd-daemon.lock.json`](acpd-daemon.lock.json) (`ghcr.io/polyglot-acp/polyglot-server:c2s`).

```bash
# Run C2C relay with automatic first-boot bootstrap pairing code
docker run -d --name polyglot-server \
  -p 127.0.0.1:8787:8787 \
  -v polyglot-data:/data \
  ghcr.io/polyglot-acp/polyglot-server:relay \
  --addr 0.0.0.0:8787 --data-dir /data --pair-if-empty

# Build locally (relay by default, or --target c2s)
docker build -t polyglot-server:relay .
docker build --target c2s -t polyglot-server:c2s .
```

### HTTP & WebSocket Endpoints (v1)

| Endpoint | Auth | Description |
| :--- | :--- | :--- |
| `GET /v1/health` | Public | Liveness, protocol version, `storageDriver`, and `acpdBackend` status |
| `GET /openapi.yaml` / `GET /docs` | Public (`--enable-docs`) | Embedded OpenAPI 3.1 spec and Swagger UI interactive docs shell |
| `POST /v1/pair` | Pairing code (IP rate-limited) | Exchange a short-lived pairing code for a revocable device Bearer token |
| `POST /v1/pairing-codes` | Bearer token | Mint an additional single-use pairing code without restarting the Hub |
| `GET /v1/nodes` | Bearer token | List currently online Desktop / `acpd_daemon` Nodes, projects, and sessions |
| `GET /v1/ws` | Bearer token | Polyglot Node/Hub Protocol v1 WebSocket stream |
| `GET /v1/me` / `/v1/admin/*` | Bearer token (SA/A/M RBAC) | Single-org Users, hierarchical `SA`/`A`/`M` Roles, user-scoped invitations, and Device revocation |
| `/v1/profiles/*` | Bearer token | User workspace Profiles and AES-256-GCM encrypted provider Credential Bindings |

## Repository Layout

```text
polyglot-server/
├── api/                    # Embedded OpenAPI 3.1 spec (openapi-v1.yaml) & interactive /docs shell
├── cmd/polyglot-server/    # CLI entrypoint, config flags, CORS middleware, sidecar lifecycle
├── internal/
│   ├── protocol/           # Node & Hub Protocol v1 envelope and payload models
│   ├── auth/               # Pairing codes, device tokens, Bearer middleware, proxy-aware IP rate limiter
│   ├── admin/              # Single-org SA/A/M RBAC, User/Role/Profile/Credential REST APIs
│   ├── vault/              # AES-256-GCM credential encryption with per-binding AAD authentication
│   ├── hub/                # FrameTransport, WebSocket router, C2C pub/sub, sync ring, approval arbitration
│   ├── backend/            # Cross-platform AF_UNIX UDS / WS bridge & managed polyglot-acpd supervisor
│   ├── store/              # Pluggable Store (file C2C · pure-Go SQLite + embedded migrations · presets.json · CanonicalSnapshot)
│   └── push/               # Mobile & WebPush notification dispatcher (Milestone 4)
├── web/                    # Embedded Web/PWA frontend assets (Milestone 3, //go:embed)
└── docs/
    └── architecture.md
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
