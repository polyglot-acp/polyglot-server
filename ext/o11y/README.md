# `ext/o11y` (OpenTelemetry Metrics, Tempo Traces & Correlated Structured Logs)

Self-contained observability extension exporting `polyglot-server` business metrics, Go runtime stats, distributed traces, and trace-correlated structured JSON logs over standard OTLP/HTTP.

## 1. Core Coupling (`internal/` Dependencies)

- **`internal/hub`:** Implements the narrow `hub.Observer` interface (`OnStatsChanged`, `StartDispatch`) injected via `hub.WithObserver(...)` in `cmd/polyglot-server/main.go`.
- **`internal/protocol`:** References `protocol.TypeNodeHeartbeat` and `protocol.TypeSessionDelta` solely to skip creating noisy Tempo trace spans for high-frequency frames while still counting them in metrics.

## 2. Exposed APIs

- **None.** `ext/o11y` mounts no external HTTP endpoints. It provides `HTTPMiddleware(next http.Handler)` to instrument existing routes, pushes telemetry outbound over OTLP/HTTP, and reports non-sensitive status under `GET /v1/health` (`observability`).

## 3. Business Responsibility & Mechanism

Provides full three-pillar telemetry aligned with `polyglot-o11y` and Grafana Cloud without coupling `internal/hub` or sibling `ext/*` packages to OpenTelemetry:

- **Metrics (OTLP/HTTP → Prometheus/Mimir):** Exports `polyglot_hub_online_nodes`, `polyglot_hub_connected_peers`, `polyglot_hub_pending_approvals`, `polyglot_hub_dispatch` (`_total`), `polyglot_hub_dispatch_duration` (`_seconds` explicit histogram), `polyglot_http_requests` (`_total`), `polyglot_http_request_duration` (`_seconds`), `go_memstats_heap_inuse_bytes`, and `go_goroutines`.
- **Traces (OTLP/HTTP → Tempo):** Emits W3C `traceparent`-aware spans for REST API requests (excluding healthy `/v1/health` probes and `/v1/ws` long-lived streams) and Hub RPC frames (`hub.dispatch.<msg_type>`), normalizing dynamic path IDs to prevent cardinality explosion. Core auth (`internal/auth`) and vertical extensions (`ext/chat`, `ext/chat/direct`, `ext/credentials`, `ext/workers`) emit lightweight OTel API child spans and inject outbound W3C `traceparent` headers without importing `ext/o11y` or the OTel SDK.
- **Structured Logs (stdout/stderr → journald → Fluent Bit → Loki):** Wraps `log/slog` to emit JSON (or text) logs automatically enriched with `trace_id` and `span_id` whenever an active span exists in `context.Context`.

## 4. Infrastructure & Configuration Footprint

- **Database Tables:** None.
- **CLI Flags & Environment Variables:**
  - `--otlp-endpoint` / `OTEL_EXPORTER_OTLP_ENDPOINT`: Optional OTLP/HTTP collector base URL (e.g., `http://polyglot-fluent-bit:4318`). When empty, all OTel providers run as zero-overhead no-ops.
  - `--log-format` / `POLYGLOT_LOG_FORMAT`: Log encoding (`json` or `text`; defaults to `json` when `--otlp-endpoint` is set, otherwise `text`).
- **External Infrastructure:** Optional internal OTLP/HTTP receiver (such as `polyglot-fluent-bit:4318` forwarding to Grafana Cloud). Telemetry export failures are non-fatal and never block request or WebSocket handling.

## 5. Cross-Extension Dependencies (DI/IoC Only)

- **None.** `ext/o11y` imports zero sibling `ext/*` packages.
