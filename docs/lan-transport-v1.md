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
  - Relay binds `(conn_id, node_id, role)` to the socket for its entire lifetime (where `role` comes from the HTTP upgrade token, not client self-claim) and responds with `auth.ok`. In Batch 2A, `mirror` connections are strictly read-only and may only subscribe to sessions actively announced by the authenticated `host` in `host.register` (intersected with any operator-configured session allowlist on the relay). Any later frame claiming a conflicting `node_id` or sending a host-only frame on a `mirror` socket is rejected and closes the connection.

## 2. Subscription Ownership (`sub_id` Binding)

- **Relay-owned monotonically unique `sub_id`**: Mirrors do NOT invent shared subscription IDs. When a Mirror sends `subscribe`, the Relay allocates a strictly monotonic `sub_id` that is **never reused for the entire lifetime of the Relay process**, binds it strictly to `(sub_id -> mirror_conn_id, host_conn_id, session_id)`, replies `subscribe.ok` to that Mirror, and forwards `subscribe` (with the Relay-minted `sub_id`) to the owning Host.
- **Strict verification on every routed frame**:
  - Mirror → Host (`sync.pull`, `ledger.ack`, `unsubscribe`): Relay verifies `sub_id` exists, belongs to the sender's `mirror_conn_id`, and matches `session_id`; otherwise rejects and drops/closes.
  - Host → Mirror (`sync.page`, durable/live binary messages): Relay verifies `sub_id` exists, belongs to the sender's `host_conn_id`, and matches `session_id`, and routes exclusively to the bound `mirror_conn_id`.
- **Automatic cleanup**: When a Mirror disconnects, a Host disconnects, or a Host drops a session from `host.register`, the Relay immediately revokes all matching `sub_id` bindings and sends `unsubscribe` to the surviving Host (or `sub.closed` to the surviving Mirror). Because revoked `sub_id`s are never reused across the Relay process lifetime, late in-flight Host frames addressed to a disconnected Mirror can never be misrouted to a subsequent Mirror subscribing to the same session.

## 3. Control Messages (WebSocket Text Messages · UTF-8 JSON, `<= 64 KiB`)

| `type` | Sender → Receiver | Fields | Semantics |
|---|---|---|---|
| `auth` | Client → Relay | `v`, `node_id` | Declares client `node_id`; relay pairs it with token-derived `role`. |
| `auth.ok` | Relay → Client | `v`, `node_id`, `role`, `server_time_ms` | Confirms authenticated session. |
| `host.register` | Host → Relay | `v`, `sessions: [{session_id, authority_node_id, ledger_gen, as_of_ledger_seq, workspace_display_name, title, provider_id, status, created_at_ms, last_active_ms, deleted_at_ms}]` | Announces host online and publishes sanitized session metadata (display workspace name only; never host absolute path). Sessions omitted from a subsequent `host.register` have their active subscriptions revoked. |
| `peer.status` | Relay → Mirror | `v`, `host_node_id`, `online`, `sessions` | Broadcasts host online/offline state and current authorized session list. |
| `subscribe` | Mirror → Relay (no `sub_id`) → Host (Relay-minted `sub_id`) | `v`, `sub_id?`, `session_id`, `after_ledger_seq`, `known_ledger_gen` | Subscribes mirror to one authorized session and initiates ordered catch-up. |
| `subscribe.ok` | Relay → Mirror | `v`, `sub_id`, `session_id` | Returns the Relay-minted unique `sub_id` bound to this Mirror socket. |
| `unsubscribe` | Mirror → Relay → Host | `v`, `sub_id`, `session_id` | Cancels subscription and releases Relay binding + Host cursor. |
| `sub.closed` | Relay → Mirror | `v`, `sub_id`, `session_id`, `reason` | Sent by Relay when Host disconnects or unregisters a subscribed session. |
| `sync.pull` | Mirror → Relay → Host | `v`, `sub_id`, `session_id`, `ledger_gen`, `after_ledger_seq`, `limit` | Requests next bounded ordered slice from Host's single per-subscription sender cursor. |
| `sync.page` | Host → Relay → Mirror | `v`, `sub_id`, `session_id`, `authority_node_id`, `ledger_gen`, `have_from_seq`, `as_of_ledger_seq`, `event_count`, `has_more`, `workspace_display_name`, `title`, `status`, `last_active_ms`, `deleted_at_ms` | Authoritative page header ALWAYS sent strictly **before** the `event_count` complete reassembled durable `v2.1` envelopes of that slice (`event_count` counts complete logical envelopes, NOT raw WebSocket chunk messages). See Section 4 for generation-rotation cursor rules. |
| `session.meta` | Host → Relay → Mirror | `v`, `session_id`, `authority_node_id`, `ledger_gen`, `as_of_ledger_seq`, `workspace_display_name`, `title`, `status`, `last_active_ms`, `deleted_at_ms` | Broadcast on non-seq metadata mutations (rename, soft-delete, startup crash reconciliation). Never rotates `ledger_gen`. |
| `ledger.ack` | Mirror → Relay → Host | `v`, `sub_id`, `session_id`, `ledger_gen`, `ack_ledger_seq` | Sent ONLY after SQLite mirror commit succeeds. |
| `error` | Relay / Host → Peer | `v`, `code`, `message`, `sub_id?`, `session_id?` | Structured non-sensitive protocol rejection. When sent by Host with `sub_id` + `session_id`, Relay verifies the active `(sub_id, host_conn_id, session_id)` binding and forwards exclusively to that bound Mirror to terminate a failed pull/catch-up cleanly. |

## 4. Generation-Mismatch & Catch-Up Ordering

- **Page header strictly precedes data**: For every `subscribe` or `sync.pull` response, Host ALWAYS transmits `sync.page` **before** transmitting the `event_count` complete durable `v2.1` envelopes of that slice (never after). Because a single large envelope (`<= 1 MiB`) may span multiple chunked WebSocket binary messages, `event_count` counts complete reassembled envelopes (e.g., a 2-event page containing one 1 MiB 2-chunk envelope and one short 1-chunk envelope sends 3 WebSocket binary messages with `event_count = 2`).
- **Stale cursor discard on `ledger_gen` mismatch**: If a Mirror sends `subscribe` with a non-empty `known_ledger_gen != session.ledgerGen` (e.g., Mirror holds `G1` seq `500`, Host rebuilt `G2` with seq `1..3`), or sends `sync.pull` with `ledger_gen != session.ledgerGen`:
  1. Host MUST discard the obsolete `after_ledger_seq` cursor and emit **0** durable envelopes for that request.
  2. Host sends an authoritative `sync.page` header with `ledger_gen = G2`, `as_of_ledger_seq = current_last_seq`, `event_count = 0`, `has_more = (current_last_seq > 0)`.
  3. Mirror verifies active `sub_id` + `authority_node_id`, executes CAS `resetMirrorForNewLedgerGen(expectedOldLedgerGen: G1, newLedgerGen: G2)`, and then issues `sync.pull(sub_id, session_id, ledger_gen: G2, after_ledger_seq: 0, limit: N)` to fetch all `G2` events from sequence `1`.
- **Fresh empty mirror (`known_ledger_gen == ""`)**: Mirror MUST send `after_ledger_seq == 0`; Host sends `sync.page` followed immediately by `G2` slice `1..N`.
- **Status reconciliation**: Mirror reconciles authoritative `status` from `sync.page` / `session.meta` ONLY once local `session.lastSeq == as_of_ledger_seq` (including `event_count == 0` pages).

## 5. Data Messages (WebSocket Binary Messages · Opaque `v2.1` Envelope Carrier)

To preserve the inner `v2.1` envelope byte-for-byte without violating its `1,048,576 B` (`1 MiB`) limit (a legal `1,048,576 B` local stamped record cannot accept extra routing headers), binary data messages carry a compact outer transport header:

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
- **Per-WebSocket-message cap**: `<= 1,048,576 B` (`1 MiB`), enforced before send and explicitly configured on read (e.g., `github.com/coder/websocket` defaults to `32 KiB` and MUST call `Conn.SetReadLimit(1 << 20)`).
- **Max single chunk payload**: `<= 983,040 B` (`960 KiB`), so even a maximum-size `1,048,576 B` `v2.1` stamped envelope splits cleanly into at most 2 binary messages (`chunk_total <= 2`, hard protocol cap `<= 4`).
- **Max reassembled `v2.1` envelope**: strictly `<= 1,048,576 B`. Any reassembly exceeding `1 MiB` or arriving with invalid `chunk_idx` / interleaved missing chunks immediately fails and closes the transport link.
- **Ephemeral `live_event` (`frame_type = 2`)**: MUST be unchunked (`chunk_total == 1`), strictly droppable under backpressure by both Host and Relay, and ignored by Mirror while catch-up is pending or on generation mismatch / disconnect / terminal status.
- **Sanitization before export**: Host MUST export durable rows through `polyglot_core.sanitizeEventForMirror()` so `session.open` launch args/cwd, `session.ready` `providerSessionId`/`childPid`, `session.open_failed`/`cmd.rejected` raw errors, `hook.opened` raw ACP params, and `resume.updated` opaque blobs never cross the LAN.
