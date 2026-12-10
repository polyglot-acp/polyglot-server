# polyglot-server Architecture

## Core Principle: Zero Raw ACP Inside the Hub

`polyglot-server` speaks **only** the versioned **Polyglot Node/Hub Protocol v1** defined in [`polyglot-acpd/spec/`](https://github.com/polyglot-acp/polyglot-acpd/tree/main/spec). It never parses raw ACP or provider-specific quirks (`agy`, `codex`, `grok`); every Desktop client and every headless `polyglot-acpd` daemon registers uniformly as a **Node**.

```mermaid
flowchart LR
    D1["Desktop Polyglot A\n(Node + Client)"] <-->|Outbound WSS| HUB["polyglot-server (Go)\nAuth · Presence · Relay · Sync · Web · Push"]
    D2["Desktop Polyglot B\n(Node + Client)"] <-->|Outbound WSS| HUB
    ACPD["Headless polyglot-acpd (Rust)\n(Local Server Node — M2)"] <-->|UDS / WS| HUB
    W["Embedded Web / PWA (M3)"] <-->|WSS + REST| HUB
    M["Flutter Phone App (M4)"] <-->|WSS + REST + Push| HUB
```

## Milestone 1 (C2C) Flow
1. **Pairing:** Operator generates a short-lived pairing code on `polyglot-server`; each device exchanges it for a revocable device token.
2. **Node Registration:** Desktop A opens an outbound authenticated WSS connection and advertises its `node_id`, device name, online projects/worktrees, and active session headers.
3. **Relay & Streaming:** Desktop B subscribes to a session on Desktop A; `polyglot-server` forwards delta chunks (16 ms coalesced) and tool/diff updates with bounded per-subscriber backpressure.
4. **Single-Winner Approvals:** When Desktop A emits a permission request, `polyglot-server` fans it out to attached clients and forwards only the first valid decision back to Desktop A, immediately clearing the prompt on all other devices.

## Milestone 2 (C2S) Flow
- `polyglot-server` optionally spawns or connects to a local Rust `polyglot-acpd` daemon over UDS / loopback WS.
- Because `polyglot-acpd` speaks the identical **Node Protocol v1**, all clients (Desktop, Web, Phone) interact with 24/7 server-hosted agents identically to remote Desktop Nodes.
- Server-side pure-Go SQLite (`modernc.org/sqlite`) caches session headers and deltas for instant cold load and offline catch-up.

## Security Defaults
- Bind loopback/private interface or Tailscale `tsnet` by default; no unauthenticated endpoints.
- Constant-time token checks, per-device revocation, and bounded message sizes.
