# `ext/acpdsidecar` (Single-User Local `polyglot-acpd` C2S Bridge)

Self-contained optional sidecar extension that bridges a local headless Rust `polyglot-acpd` daemon into `internal/hub` as a first-class Node (C2S flavor only).

## 1. Core Coupling (`internal/` Dependencies)

- **`internal/auth`**: `DeviceRecord`, `RoleNode` (synthetic local sidecar node identity attached to Hub).
- **`internal/hub`**: `*hub.Hub` (`AttachTransport`, `FrameTransport`, `NewWebSocketTransport`).
- **`internal/protocol`**: `Envelope`, `TypeNodeRegister`, `NodeRegisterPayload`.

## 2. Exposed APIs

- **None.** Mounts zero HTTP or WebSocket routes (it reports runtime connection metadata to `GET /v1/health` under `acpdBackend` via `(*Bridge).Status()`).

## 3. Business Responsibility & Mechanism

Enables single-operator Client-to-Server (C2S) deployments where `polyglot-server` runs alongside a local headless `polyglot-acpd` process instead of (or in addition to) remote Desktop C2C nodes.

- **Cross-Platform Transport (`transport.go`):** Supports `AF_UNIX` Unix Domain Sockets (`--acpd-uds`, preferred) and loopback WebSockets (`--acpd-ws`).
- **Managed Sidecar Supervisor (`bridge.go`):** When `--acpd-bin` is provided, spawns `polyglot-acpd` over a managed UDS socket with `--exit-on-stdin-eof` orphan protection, supervises restarts with exponential backoff, and injects it into `internal/hub` using `AttachTransport` so clients see it identically to any other Node.

## 4. Infrastructure & Configuration Footprint

- **Database Tables:** None (`polyglot-acpd` is strictly stateless-disk).
- **CLI Flags:**
  - `--acpd-uds`: Existing `AF_UNIX` socket path for a local `polyglot-acpd` daemon.
  - `--acpd-ws`: Fallback loopback WebSocket URL (e.g., `ws://127.0.0.1:4789`).
  - `--acpd-bin`: Path to a `polyglot-acpd` binary to auto-spawn and supervise (used by the `c2s` container image flavor).
  - `--acpd-providers-dir`: Optional provider specs directory forwarded to managed `polyglot-acpd`.
  - `--acpd-node-id` (default `acpd-server`) and `--acpd-node-name` (default `Server ACP Daemon`).
- **External Infrastructure:** Only active when one of `--acpd-bin`, `--acpd-uds`, or `--acpd-ws` is set; completely dormant in the default `FROM scratch` `relay` image.

## 5. Cross-Extension Dependencies (DI/IoC Only)

- **None.** `ext/acpdsidecar` imports zero sibling `ext/*` packages and requires no cross-extension DI.
