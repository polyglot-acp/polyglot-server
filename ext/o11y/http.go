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
	mux, _ := next.(*http.ServeMux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pattern := r.Pattern
		if pattern == "" && mux != nil {
			_, pattern = mux.Handler(r)
		}
		route := routeFromPattern(pattern, r.URL.Path)

		// WebSocket connections manage their own long-lived framing and hijack the
		// underlying net.Conn; per-frame Hub telemetry is emitted via HubObserver.
		if route == "/v1/ws" || r.URL.Path == "/v1/ws" {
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
		reqWithCtx := r.WithContext(ctx)
		next.ServeHTTP(rec, reqWithCtx)

		if reqWithCtx.Pattern != "" {
			if resolved := routeFromPattern(reqWithCtx.Pattern, r.URL.Path); resolved != route {
				route = resolved
				if span != nil {
					span.SetName(fmt.Sprintf("%s %s", r.Method, route))
					span.SetAttributes(attribute.String("http.route", route))
				}
			}
		}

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

// routeFromPattern converts a Go http.ServeMux matched pattern (from mux.Handler or
// r.Pattern, syntax `[METHOD ][HOST]/[PATH]`) into a low-cardinality route template.
// Unmatched requests and catch-all "/" matches for non-root paths collapse to "/other"
// so arbitrary URL paths can never cause Prometheus metric cardinality explosion.
func routeFromPattern(pattern, rawPath string) string {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return "/other"
	}
	if idx := strings.IndexByte(p, ' '); idx >= 0 {
		p = strings.TrimSpace(p[idx+1:])
	}
	if slash := strings.IndexByte(p, '/'); slash > 0 {
		p = p[slash:]
	}
	if strings.HasSuffix(p, "{$}") {
		p = strings.TrimSuffix(p, "{$}")
		if p == "" {
			p = "/"
		}
	}
	if p == "" || !strings.HasPrefix(p, "/") {
		return "/other"
	}
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	if p == "/" {
		trimmed := strings.TrimSpace(rawPath)
		if trimmed != "" && trimmed != "/" {
			return "/other"
		}
	}
	return p
}
