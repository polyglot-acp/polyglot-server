# polyglot-server

A self-hostable **Go** Hub, Relay, and Sync server for the Polyglot ecosystem — designed for single-static-binary deployment (`linux/amd64`, `linux/arm64`, `darwin`, `windows`), private-network security (optional Tailscale `tsnet` + TLS/ACME), and zero raw ACP coupling.

> See [docs/architecture.md](docs/architecture.md), [`polyglot-client` ADR 0005](https://github.com/polyglot-acp/polyglot-client/blob/main/docs/adr/0005-polyglot-server-and-rust-acpd.md), and [`polyglot-acpd`](https://github.com/polyglot-acp/polyglot-acpd).

## Milestones

- [x] **Milestone 1 — C2C (Client ↔ Server ↔ Client) Bootstrap:**
  - Outbound NAT-friendly WebSocket Hub so Desktop Polyglot clients register as **Nodes** and attach to each other as **Clients** across devices without opening home-router ports.
  - Device pairing codes, per-device revocable tokens (SHA-256 hashed at rest, constant-time Bearer auth), presence & project/worktree discovery, delta transcript streaming, single-winner approval arbitration, prompt forwarding, and cross-device `session.dispatch` / `orchestration.send_to_session`.
- [ ] **Milestone 2 — C2S (Client ↔ Server with `polyglot-acpd`):**
  - Manage a local headless [`polyglot-acpd`](https://github.com/polyglot-acp/polyglot-acpd) (Rust) daemon over UDS / loopback WebSocket using the exact same **Polyglot Node/Hub Protocol v1** as desktop Nodes.
  - Persistent server-side SQLite sync/history store (`modernc.org/sqlite`, `CGO_ENABLED=0`) for offline browsing, catch-up deltas, and 24/7 headless server agents.
- [ ] **Milestone 3 — Embedded Web Client (PWA):**
  - Ship a responsive Web/PWA companion embedded directly inside the `polyglot-server` binary via `//go:embed`, talking the exact same REST + WebSocket API.
- [ ] **Milestone 4 — Phone App Support & Push Gateway:**
  - Push notifications (WebPush / APNs / FCM / UnifiedPush) for approval prompts and finished turns backing the native Flutter mobile app in [`polyglot-client`](https://github.com/polyglot-acp/polyglot-client).

## Quickstart

```bash
# Run locally on loopback (default 127.0.0.1:8787) and print a one-time pairing code
go run ./cmd/polyglot-server --addr 127.0.0.1:8787 --data-dir ./data --pair

# Build a static CGO_ENABLED=0 binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/polyglot-server ./cmd/polyglot-server

# Run tests with the race detector
go vet ./... && go test -race ./...
```

### HTTP & WebSocket Endpoints (v1)

| Endpoint | Auth | Description |
| :--- | :--- | :--- |
| `GET /v1/health` | Public | Liveness & protocol version check |
| `POST /v1/pair` | Pairing code | Exchange a short-lived pairing code for a revocable device Bearer token |
| `GET /v1/nodes` | Bearer token | List currently online Desktop / `acpd_daemon` Nodes, projects, and sessions |
| `GET /v1/ws` | Bearer token | Polyglot Node/Hub Protocol v1 WebSocket stream |

## Planned Repository Layout

```text
polyglot-server/
├── cmd/polyglot-server/    # CLI entrypoint, config flags, systemd/Docker lifecycle
├── internal/
│   ├── protocol/           # Generated / validated Node & Hub Protocol v1 types
│   ├── auth/               # Pairing codes, device tokens, TLS/tsnet middleware
│   ├── hub/                # WebSocket router, Node registry, C2C pub/sub, approval arbitration
│   ├── store/              # Pure-Go WAL SQLite sync/metadata store
│   ├── backend/            # Local polyglot-acpd sidecar bridge (Milestone 2)
│   └── push/               # Mobile & WebPush notification dispatcher (Milestone 4)
├── web/                    # Embedded Web/PWA frontend assets (Milestone 3, //go:embed)
└── docs/
    └── architecture.md
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
