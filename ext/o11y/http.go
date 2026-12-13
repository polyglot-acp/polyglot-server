package o11y

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// HTTPMiddleware instruments REST endpoints with OTel traces, low-cardinality
// Prometheus-compatible request counters & latency histograms, and trace-correlated
// structured logs. WebSocket upgrades (/v1/ws) bypass response buffering so
// http.Hijacker works transparently, and healthy /v1/health probes avoid span/log noise.
func (t *Telemetry) HTTPMiddleware(next http.Handler) http.Handler {
	if t == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := normalizeRoute(r.URL.Path)

		// WebSocket connections manage their own long-lived framing and hijack the
		// underlying net.Conn; per-frame Hub telemetry is emitted via HubObserver.
		if route == "/v1/ws" {
			next.ServeHTTP(w, r)
			return
		}

		start := time.Now()
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))

		var span trace.Span
		if route != "/v1/health" {
			ctx, span = t.tracer.Start(
				ctx,
				fmt.Sprintf("%s %s", r.Method, route),
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(
					attribute.String("http.request.method", r.Method),
					attribute.String("http.route", route),
				),
			)
			defer span.End()
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(ctx))

		duration := time.Since(start)
		statusClass := fmt.Sprintf("%dxx", rec.status/100)

		if span != nil {
			span.SetAttributes(attribute.Int("http.response.status_code", rec.status))
			if rec.status >= http.StatusInternalServerError {
				span.SetStatus(codes.Error, http.StatusText(rec.status))
			}
		}

		t.httpRequests.Add(ctx, 1, metric.WithAttributes(
			attribute.String("method", r.Method),
			attribute.String("route", route),
			attribute.String("status_class", statusClass),
		))
		t.httpDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(
			attribute.String("method", r.Method),
			attribute.String("route", route),
		))

		if route == "/v1/health" && rec.status < http.StatusBadRequest {
			return
		}

		attrs := []any{
			"method", r.Method,
			"route", route,
			"status", rec.status,
			"duration_ms", duration.Milliseconds(),
		}
		switch {
		case rec.status >= http.StatusInternalServerError:
			t.logger.ErrorContext(ctx, "http request failed", attrs...)
		case rec.status >= http.StatusBadRequest:
			t.logger.WarnContext(ctx, "http request rejected", attrs...)
		default:
			t.logger.InfoContext(ctx, "http request", attrs...)
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.wroteHeader = true
	}
	return r.ResponseWriter.Write(p)
}

// Flush preserves SSE streaming compatibility (e.g., ext/chat direct LLM streams).
func (r *statusRecorder) Flush() {
	if !r.wroteHeader {
		r.wroteHeader = true
	}
	if flusher, ok := r.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Hijack preserves WebSocket upgrade compatibility if invoked through wrapped routes.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support hijacking")
	}
	return hijacker.Hijack()
}

// Unwrap supports http.ResponseController.
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// normalizeRoute collapses dynamic resource identifiers into static route templates
// to prevent high-cardinality metric explosion in Grafana Cloud Prometheus.
func normalizeRoute(rawPath string) string {
	path := strings.TrimSpace(rawPath)
	if path == "" {
		return "/"
	}
	if path != "/" {
		path = strings.TrimRight(path, "/")
	}

	switch path {
	case "/", "/docs", "/openapi.yaml", "/v1/openapi.yaml",
		"/v1/health", "/v1/ws", "/v1/ws-ticket", "/v1/pair",
		"/v1/pairing-codes", "/v1/nodes", "/v1/me",
		"/v1/profiles", "/v1/cloud-sessions", "/v1/workers",
		"/v1/admin/users", "/v1/admin/roles", "/v1/admin/devices":
		return path
	}

	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 3 || parts[0] != "v1" {
		return "/other"
	}

	switch parts[1] {
	case "cloud-sessions":
		if len(parts) == 3 {
			return "/v1/cloud-sessions/:id"
		}
		return "/v1/cloud-sessions/:id/" + sanitizeSegment(parts[3])
	case "profiles":
		if len(parts) == 3 {
			return "/v1/profiles/:id"
		}
		return "/v1/profiles/:id/" + sanitizeSegment(parts[3])
	case "workers":
		if len(parts) == 3 {
			return "/v1/workers/:id"
		}
		return "/v1/workers/:id/" + sanitizeSegment(parts[3])
	case "admin":
		if len(parts) == 3 {
			return "/v1/admin/" + sanitizeSegment(parts[2])
		}
		if len(parts) == 4 {
			return "/v1/admin/" + sanitizeSegment(parts[2]) + "/:id"
		}
		return "/v1/admin/" + sanitizeSegment(parts[2]) + "/:id/" + sanitizeSegment(parts[4])
	default:
		return "/v1/other"
	}
}

func sanitizeSegment(seg string) string {
	switch seg {
	case "messages", "turns", "switch", "entries", "stream", "upgrade", "rename", "cancel",
		"bindings", "rotate", "revoke", "ensure", "stop",
		"users", "roles", "devices", "credentials", "presets", "invitations":
		return seg
	default:
		return ":sub"
	}
}
