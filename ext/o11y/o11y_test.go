package o11y

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestInitNoopModeAndLoggerFormat(t *testing.T) {
	var buf bytes.Buffer
	tel, err := Init(context.Background(), Config{
		ServiceVersion: "test-1",
		LogFormat:      "json",
		LogOutput:      &buf,
	})
	if err != nil {
		t.Fatalf("Init no-op mode failed: %v", err)
	}
	defer func() {
		if err := tel.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown failed: %v", err)
		}
	}()

	if tel.Status().Enabled {
		t.Fatalf("expected Status().Enabled == false when OTLPEndpoint is empty")
	}
	if tel.Status().LogFormat != "json" {
		t.Fatalf("expected json log format, got %q", tel.Status().LogFormat)
	}

	tel.Logger().Info("booted", "k", "v")
	var parsed map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &parsed); err != nil {
		t.Fatalf("expected JSON log line, got %q: %v", buf.String(), err)
	}
	if parsed["msg"] != "booted" {
		t.Fatalf("unexpected msg field: %v", parsed["msg"])
	}
}

func TestExportsOTLPMetricsTracesAndTraceCorrelatedLogs(t *testing.T) {
	var metricHits atomic.Int32
	var traceHits atomic.Int32

	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/metrics":
			metricHits.Add(1)
		case "/v1/traces":
			traceHits.Add(1)
		default:
			t.Errorf("unexpected OTLP path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	var logBuf bytes.Buffer
	tel, err := Init(context.Background(), Config{
		ServiceName:    "polyglot-server-test",
		ServiceVersion: "0.9.0",
		OTLPEndpoint:   collector.URL,
		LogFormat:      "json",
		MetricInterval: 50 * time.Millisecond,
		LogOutput:      &logBuf,
	})
	if err != nil {
		t.Fatalf("Init with OTLP endpoint failed: %v", err)
	}

	if !tel.Status().Enabled {
		t.Fatalf("expected Status().Enabled == true")
	}

	// Exercise HubObserver (both traced RPC and skipped heartbeat).
	obs := tel.HubObserver()
	obs.OnStatsChanged(hub.Stats{OnlineNodes: 2, ConnectedPeers: 3, PendingApprovals: 1})

	_, finishRPC := obs.StartDispatch(context.Background(), protocol.TypeSessionCreate, "peer_1", "node_a")
	finishRPC(12 * time.Millisecond)

	_, finishHB := obs.StartDispatch(context.Background(), protocol.TypeNodeHeartbeat, "peer_1", "node_a")
	finishHB(1 * time.Millisecond)

	// Exercise HTTPMiddleware including SSE Flusher preservation and trace_id log enrichment.
	flushed := false
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/cloud-sessions/{id}/turns", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
			flushed = true
		}
	})
	wrapped := tel.HTTPMiddleware(mux)

	req := httptest.NewRequest(http.MethodPost, "/v1/cloud-sessions/sess_123456/turns", nil)
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rr.Code)
	}
	if !flushed {
		t.Fatalf("expected http.Flusher to be preserved through HTTPMiddleware")
	}

	// Verify structured JSON log carries trace_id, span_id, and ServeMux route pattern.
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) == 0 {
		t.Fatalf("expected HTTP request log line")
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
		t.Fatalf("failed to parse JSON log %q: %v", lines[len(lines)-1], err)
	}
	if entry["route"] != "/v1/cloud-sessions/{id}/turns" {
		t.Fatalf("expected ServeMux route pattern, got %v", entry["route"])
	}
	traceID, _ := entry["trace_id"].(string)
	if len(traceID) != 32 {
		t.Fatalf("expected 32-hex trace_id in log entry, got %q", traceID)
	}

	// Flush telemetry cleanly and verify both OTLP endpoints received payloads.
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tel.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if metricHits.Load() == 0 {
		t.Fatalf("expected at least one OTLP /v1/metrics export")
	}
	if traceHits.Load() == 0 {
		t.Fatalf("expected at least one OTLP /v1/traces export")
	}
}

func TestHTTPMiddlewareUsesServeMuxPatternAndPreventsCardinalityExplosion(t *testing.T) {
	var logBuf bytes.Buffer
	tel, err := Init(context.Background(), Config{
		ServiceVersion: "test-routes",
		LogFormat:      "json",
		LogOutput:      &logBuf,
	})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer func() { _ = tel.Shutdown(context.Background()) }()

	okHandler := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", okHandler)
	mux.HandleFunc("/v1/ws", okHandler)
	mux.HandleFunc("/v1/ws-ticket", okHandler)
	mux.HandleFunc("/v1/nodes", okHandler)
	mux.HandleFunc("/v1/nodes/{nodeId}/transfers/{transferId}/chunks", okHandler)
	mux.HandleFunc("/v1/nodes/{nodeId}/files/raw", okHandler)
	mux.HandleFunc("/v1/nodes/{nodeId}/file-streams/{streamId}", okHandler)
	mux.HandleFunc("POST /v1/workers/ensure", okHandler)
	mux.HandleFunc("POST /v1/workers/{workerId}/stop", okHandler)
	mux.HandleFunc("POST /v1/admin/users/{id}/pairing-codes", okHandler)
	mux.HandleFunc("POST /v1/cloud-sessions/{id}/turns", okHandler)
	mux.HandleFunc("PUT /v1/profiles/{id}/credentials/{providerId}", okHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	wrapped := tel.HTTPMiddleware(mux)
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodPost, "/v1/ws-ticket", "/v1/ws-ticket"},
		{http.MethodGet, "/v1/nodes", "/v1/nodes"},
		{http.MethodPost, "/v1/workers/ensure", "/v1/workers/ensure"},
		{http.MethodPost, "/v1/workers/wrk_abc123/stop", "/v1/workers/{workerId}/stop"},
		{http.MethodPut, "/v1/nodes/node-1/transfers/tr_99/chunks?offset=0", "/v1/nodes/{nodeId}/transfers/{transferId}/chunks"},
		{http.MethodGet, "/v1/nodes/node-1/files/raw?path=README.md", "/v1/nodes/{nodeId}/files/raw"},
		{http.MethodPut, "/v1/nodes/node-1/file-streams/fs_abc", "/v1/nodes/{nodeId}/file-streams/{streamId}"},
		{http.MethodPost, "/v1/admin/users/usr_42/pairing-codes", "/v1/admin/users/{id}/pairing-codes"},
		{http.MethodPost, "/v1/cloud-sessions/sess_123/turns", "/v1/cloud-sessions/{id}/turns"},
		{http.MethodPut, "/v1/profiles/prof_1/credentials/gemini", "/v1/profiles/{id}/credentials/{providerId}"},
		{http.MethodGet, "/random/unmatched/404", "/other"},
	}

	for _, tc := range cases {
		logBuf.Reset()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rr := httptest.NewRecorder()
		wrapped.ServeHTTP(rr, req)

		var entry map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entry); err != nil {
			t.Fatalf("%s %s: parse log %q: %v", tc.method, tc.path, logBuf.String(), err)
		}
		if got, _ := entry["route"].(string); got != tc.want {
			t.Errorf("%s %s: route = %q, want %q", tc.method, tc.path, got, tc.want)
		}
	}

	// Healthy /v1/health probes and /v1/ws upgrades intentionally suppress request log noise.
	for _, silentPath := range []string{"/v1/health", "/v1/ws"} {
		logBuf.Reset()
		wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, silentPath, nil))
		if strings.TrimSpace(logBuf.String()) != "" {
			t.Errorf("expected no log noise for healthy %s, got %q", silentPath, logBuf.String())
		}
	}
	if got := routeFromPattern("GET /v1/health", "/v1/health"); got != "/v1/health" {
		t.Errorf("routeFromPattern(/v1/health) = %q, want /v1/health", got)
	}
	if got := routeFromPattern("/v1/ws", "/v1/ws"); got != "/v1/ws" {
		t.Errorf("routeFromPattern(/v1/ws) = %q, want /v1/ws", got)
	}

	// Verify wrapped (non-*http.ServeMux) handlers still benefit from Go's r.Pattern.
	logBuf.Reset()
	indirect := tel.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r)
	}))
	indirect.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/workers/ensure", nil))
	var indirectEntry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &indirectEntry); err != nil {
		t.Fatalf("parse indirect log: %v", err)
	}
	if got, _ := indirectEntry["route"].(string); got != "/v1/workers/ensure" {
		t.Fatalf("indirect wrapped ServeMux route = %q, want /v1/workers/ensure", got)
	}
}

func TestParseOTLPEndpoint(t *testing.T) {
	p, err := parseOTLPEndpoint("http://polyglot-fluent-bit:4318")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !p.insecure || p.hostPort != "polyglot-fluent-bit:4318" || p.basePath != "" {
		t.Fatalf("unexpected parsed endpoint: %+v", p)
	}

	p2, err := parseOTLPEndpoint("https://otlp-gateway-prod-ap-northeast-0.grafana.net/otlp/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p2.insecure || p2.hostPort != "otlp-gateway-prod-ap-northeast-0.grafana.net" || p2.basePath != "/otlp" {
		t.Fatalf("unexpected parsed https endpoint: %+v", p2)
	}

	if _, err := parseOTLPEndpoint("ftp://invalid"); err == nil {
		t.Fatalf("expected error for unsupported scheme")
	}
}

func TestHTTPMiddlewareExtractsInboundTraceparent(t *testing.T) {
	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	})

	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	var logBuf bytes.Buffer
	tel, err := Init(context.Background(), Config{
		ServiceName:  "polyglot-server-test",
		OTLPEndpoint: collector.URL,
		LogFormat:    "json",
		LogOutput:    &logBuf,
	})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer func() { _ = tel.Shutdown(context.Background()) }()

	recorder := tracetest.NewSpanRecorder()
	tel.tracerProvider.RegisterSpanProcessor(recorder)

	const (
		inboundTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
		inboundSpanID  = "00f067aa0ba902b7"
	)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/me", func(w http.ResponseWriter, r *http.Request) {
		_, child := otel.Tracer("polyglot-server/test-child").Start(r.Context(), "test.child")
		child.End()
		w.WriteHeader(http.StatusOK)
	})
	wrapped := tel.HTTPMiddleware(mux)

	req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	req.Header.Set("traceparent", "00-"+inboundTraceID+"-"+inboundSpanID+"-01")
	rr := httptest.NewRecorder()
	wrapped.ServeHTTP(rr, req)

	spans := recorder.Ended()
	if len(spans) < 2 {
		t.Fatalf("expected at least 2 recorded spans (server + child), got %d", len(spans))
	}
	var serverSpanID string
	var childParentSpanID string
	for _, sp := range spans {
		if got := sp.SpanContext().TraceID().String(); got != inboundTraceID {
			t.Errorf("span %q traceID = %q, want %q", sp.Name(), got, inboundTraceID)
		}
		if sp.Name() == "GET /v1/me" {
			serverSpanID = sp.SpanContext().SpanID().String()
			if got := sp.Parent().SpanID().String(); got != inboundSpanID {
				t.Errorf("server span parent = %q, want %q", got, inboundSpanID)
			}
		}
		if sp.Name() == "test.child" {
			childParentSpanID = sp.Parent().SpanID().String()
		}
	}
	if serverSpanID == "" || childParentSpanID != serverSpanID {
		t.Fatalf("expected child span parent %q to match server span %q", childParentSpanID, serverSpanID)
	}
}
