# `internal/hub` (Core)

Real-time WebSocket data plane (`/v1/ws`) powering pure C2C Desktop relay, Node presence/inventory fanout, short-disconnect catch-up, and approval arbitration.

## Ownership

- **Transport & Keepalive:** `FrameTransport` abstraction over WebSocket and in-process bridges, with a 25-second WebSocket Ping / 10-second Pong timeout keepalive loop that evicts stale peers promptly.
- **Node Registry & Fanout:** Tracks online `node`/`dual` peers (`FindNode`, `ListNodes`, `SendToNode`), broadcasts live `node.presence` and `node.inventory` updates to connected clients, and supports both outbound worker connections and inbound WebSocket node bridging (`AttachTransport`).
- **Sync Ring (`sync.go`):** Per-session 256-frame `deltaRing` enabling 0 ms `fromSeq` catch-up on brief disconnects (falling back to a full `session.snapshot` when the gap exceeds ring capacity) plus `clientMessageId` prompt idempotency.
- **C2C Routing & Arbitration:** Forwards session RPCs (`session.create`, `prompt.send`, `prompt.cancel`, `session.hydrate`, shell/skills/file-preview/MCP) between clients and Nodes and enforces single-winner `approval.decide` arbitration.

## Coupling

- **`internal/auth`** (connection authentication and `WorkerClaim` node-ID pinning) and **`internal/protocol`** (wire envelopes). Zero `ext/*` imports.
