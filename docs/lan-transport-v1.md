# Yingzao LAN Transport Contract (`v1` · Batch 2A Read-Only Mirror)

One-page wire specification for local-network relay between **Desktop (Sole Authority)**, **Yingzao Relay (Go, Pure-Memory Dumb Pipe)**, and **Mobile (Read-Only Mirror)**.

## 1. Transport Security & Authentication

- **Transport**: WebSocket over TLS (`wss://<lan-host>:<port>/ws`). For LAN self-signed certificates, the relay generates or loads a local TLS cert and prints its SHA-256 certificate fingerprint on startup; clients pin that fingerprint instead of disabling TLS verification globally.
- **Authentication**: Separate bearer tokens for Host (`--host-token`) and Mirror (`--mirror-token`) passed strictly via the HTTP `Authorization: Bearer <token>` header during WebSocket upgrade (NEVER in URL query strings, NEVER written to logs or persisted error facts). The relay derives the socket's immutable `role` (`host` or `mirror`) directly from the validated token — a mirror credential can never self-declare `role: "host"`.
- **Connection Handshake (`auth` / `auth.ok`)**:
  - First Text frame from client MUST be `auth` within 5 seconds:
    ```json
    {"v":1,"type":"auth","node_id":"<uuid>"}
    ```
  - Relay binds `(node_id, role)` to the socket for its entire lifetime (where `role` comes from the HTTP upgrade token, not client self-claim) and responds with `auth.ok`. In Batch 2A, `mirror` connections are strictly read-only and may only subscribe to sessions actively announced by the authenticated `host` in `host.register` (intersected with any operator-configured session allowlist on the relay). Any later frame claiming a conflicting `node_id` or sending a host-only frame on a `mirror` socket is rejected and closes the connection.

## 2. Control Frames (WebSocket Text Frames · UTF-8 JSON, `<= 64 KiB`)

| `type` | Sender → Receiver | Fields | Semantics |
|---|---|---|---|
| `auth` | Client → Relay | `v`, `node_id` | Declares client `node_id`; relay pairs it with token-derived `role`. |
| `auth.ok` | Relay → Client | `v`, `node_id`, `role`, `server_time_ms` | Confirms authenticated session. |
| `host.register` | Host → Relay | `v`, `sessions: [{session_id, authority_node_id, ledger_gen, as_of_ledger_seq, workspace_display_name, title, provider_id, status, created_at_ms, last_active_ms, deleted_at_ms}]` | Announces host online and publishes sanitized session metadata (display workspace name only; never host absolute path). |
| `peer.status` | Relay → Mirror | `v`, `host_node_id`, `online`, `sessions` | Broadcasts host online/offline state and current authorized session list. |
| `subscribe` | Mirror → Relay → Host | `v`, `sub_id`, `session_id`, `after_ledger_seq`, `known_ledger_gen` | Subscribes mirror to one authorized session and initiates ordered catch-up from `after_ledger_seq`. |
| `unsubscribe` | Mirror → Relay → Host | `v`, `sub_id`, `session_id` | Cancels subscription and releases host cursor. |
| `sync.pull` | Mirror → Relay → Host | `v`, `sub_id`, `session_id`, `ledger_gen`, `after_ledger_seq`, `limit` | Requests next bounded ordered slice from host's single per-subscription sender cursor. |
| `sync.page` | Host → Relay → Mirror | `v`, `sub_id`, `session_id`, `authority_node_id`, `ledger_gen`, `have_from_seq`, `as_of_ledger_seq`, `event_count`, `has_more`, `workspace_display_name`, `title`, `status`, `last_active_ms`, `deleted_at_ms` | Authoritative snapshot header preceding or closing a catch-up slice. If `ledger_gen` differs from mirror's active gen on an active subscription handshake, triggers CAS `resetMirrorForNewLedgerGen`. When mirror reaches `last_seq == as_of_ledger_seq` (including `event_count == 0`), reconciles authoritative `status`. |
| `session.meta` | Host → Relay → Mirror | `v`, `session_id`, `authority_node_id`, `ledger_gen`, `as_of_ledger_seq`, `workspace_display_name`, `title`, `status`, `last_active_ms`, `deleted_at_ms` | Broadcast on non-seq metadata mutations (rename, soft-delete, startup crash reconciliation). Never rotates `ledger_gen`. |
| `ledger.ack` | Mirror → Relay → Host | `v`, `sub_id`, `session_id`, `ledger_gen`, `ack_ledger_seq` | Sent ONLY after SQLite mirror commit succeeds. |
| `error` | Relay / Host → Peer | `v`, `code`, `message`, `session_id?` | Structured non-sensitive protocol rejection. |

## 3. Data Frames (WebSocket Binary Frames · Opaque `v2.1` Envelope Carrier)

To preserve the inner `v2.1` envelope byte-for-byte without violating its `1,048,576 B` (`1 MiB`) limit (e.g., a legal `1,048,576 B` local stamped record cannot accept extra routing headers), binary data frames carry a compact outer transport header:

```text
Offset  Size  Field
0       1     magic       = 0x59 ('Y')
1       1     version     = 1
2       1     frame_type  = 1 (durable_event) | 2 (live_event)
3       1     flags       = 0 (reserved)
4       2     chunk_idx   (u16 BE, 0-based)
6       2     chunk_total (u16 BE, >= 1, <= 4)
8       4     transfer_id (u32 BE, monotonic per sender connection)
12      2     sub_id_len  (u16 BE)
14      2     sid_len     (u16 BE)
16      N     sub_id      (UTF-8 bytes)
16+N    M     session_id  (UTF-8 bytes)
16+N+M  K     chunk_bytes (slice of raw v2.1 binary-framed envelope)
```

### Size & Chunking Invariants
- **Per-WebSocket-frame cap**: `<= 1,048,576 B` (`1 MiB`), enforced before send and on read.
- **Max single chunk payload**: `<= 983,040 B` (`960 KiB`), so even a maximum-size `1,048,576 B` `v2.1` stamped envelope splits cleanly into at most 2 chunks (`chunk_total <= 2`, hard protocol cap `<= 4`).
- **Max reassembled `v2.1` envelope**: strictly `<= 1,048,576 B`. Any reassembly exceeding `1 MiB` or arriving with invalid `chunk_idx` / interleaved missing chunks immediately fails and closes the transport link.
- **Ephemeral `live_event` (`frame_type = 2`)**: MUST be unchunked (`chunk_total == 1`), strictly droppable under backpressure by both Host and Relay, and ignored by Mirror while catch-up is pending or on generation mismatch / disconnect / terminal status.
- **Sanitization before export**: Host MUST export durable rows through `polyglot_core.sanitizeEventForMirror()` so `session.open` launch args/cwd, `session.ready` `providerSessionId`/`childPid`, and `resume.updated` opaque blobs never cross the LAN.
