# `internal/hub` (Core)

Real-time WebSocket data plane (`/v1/ws`) powering pure C2C Desktop relay, Node presence/inventory fanout, short-disconnect catch-up, and approval arbitration.

## Ownership

- **Transport & Keepalive:** `FrameTransport` abstraction over WebSocket and in-process bridges, with a 25-second WebSocket Ping / 10-second Pong timeout keepalive loop that evicts stale peers promptly.
- **Node Registry & Fanout:** Tracks online `node`/`dual` peers (`FindNode`, `ListNodes`, `SendToNode`), broadcasts live `node.presence` and `node.inventory` updates to connected clients, and supports both outbound worker connections and inbound WebSocket node bridging (`ServeTransport`, `ServeBoundNodeConn`).
- **Sync Ring (`sync.go`):** Per-session 256-frame `deltaRing` enabling 0 ms `fromSeq` catch-up on brief disconnects (falling back to a full `session.snapshot` when the gap exceeds ring capacity) plus `clientMessageId` prompt idempotency.
- **C2C Routing & Arbitration:** Forwards session RPCs (`session.create`, `prompt.send`, `prompt.cancel`, `session.hydrate`, shell/skills/file-preview/MCP) between clients and Nodes and enforces single-winner `approval.decide` arbitration.

## Coupling

- **`internal/auth`** (`DeviceRecord`, `DeviceFromContext`, `RoleClient`; bound node-ID pinning is supplied via `ServeBoundNodeConn`) and **`internal/protocol`** (wire envelopes). Zero `ext/*` or `internal/db` imports.

## File Index

- `hub.go`: `Hub` struct, functional `Option`s, transport/WS lifecycle (`ServeWS`, `ServeConn`, `ServeBoundNodeConn`, `ServeTransport`, `Close`), public queries (`ListNodes`, `FindNode`, `SendToNode`, `Stats`), top-level `dispatch`, and `unregisterPeer`.
- `presence.go`: Node registration, heartbeat, inventory fanout, delta status updates, and presence/inventory envelope builders.
- `rpc_routing.go`: Correlated session/branch/host RPC forwarding (`session.*`, `branch.*`, `node.*`, `shell.*`, `session.dispatch`) and correlated reply routing.
- `session_relay.go`: Session subscription/unsubscription, `session.snapshot` / `session.delta` streaming relay, and prompt send/cancel/queue forwarding.
- `knowledge_relay.go`: Stateless, tenant-isolated C2C forwarding for `knowledge.*` RPCs and `knowledge.changed` invalidation fan-out (ADR 0016).
- `approval.go`: Single-winner `approval.request` / `approval.decide` / `approval.resolved` arbitration.
- `bound_worker.go`: Inbound bound-worker handshake, liveness probing, provisional registration, and `FetchSessionSnapshot` (ADR 0005).
- `conn.go`: `FrameTransport`, WebSocket transport (`wsTransport`), `Peer`, and keepalive loop.
- `sync.go`: Per-session `deltaRing` (`fromSeq` catch-up) and `clientMessageId` idempotency cache.
- `transfer.go`: Large-payload chunked transfer relay.
- `hooks.go`: Lifecycle `HookHandler` / `HookRunner` / `HookPipeline` and Hub interception of Node `host.hook.invoke` ↔ `host.hook.result` RPCs (ADR 0008).
- `hooks_config.go`: Declarative `hooks.json` loader, matcher, and SSRF-hardened HMAC-SHA256 `HTTPWebhookHookRunner` refusing server-side `command` execution (ADR 0008 M3).
- `observer.go`: Optional observability hooks (`Observer`, `Stats`).
