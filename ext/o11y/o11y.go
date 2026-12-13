package o11y

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	defaultServiceName    = "polyglot-server"
	defaultMetricInterval = 30 * time.Second
)

var latencyBuckets = []float64{
	0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
}

// Config configures the standalone ext/o11y OpenTelemetry extension.
type Config struct {
	ServiceName    string
	ServiceVersion string
	OTLPEndpoint   string
	LogFormat      string
	MetricInterval time.Duration
	LogOutput      io.Writer
}

// Status exposes non-sensitive observability metadata for /v1/health.
type Status struct {
	Enabled      bool   `json:"enabled"`
	OTLPEndpoint string `json:"otlpEndpoint,omitempty"`
	LogFormat    string `json:"logFormat"`
}

// Telemetry owns OpenTelemetry meter/tracer providers, structured logging,
// HTTP instrumentation middleware, and the internal/hub.Observer implementation.
type Telemetry struct {
	enabled        bool
	otlpEndpoint   string
	logFormat      string
	logger         *slog.Logger
	tracerProvider *sdktrace.TracerProvider
	meterProvider  *sdkmetric.MeterProvider
	tracer         trace.Tracer

	hubDispatchCount    metric.Int64Counter
	hubDispatchDuration metric.Float64Histogram
	httpRequests        metric.Int64Counter
	httpDuration        metric.Float64Histogram

	onlineNodes      atomic.Int64
	connectedPeers   atomic.Int64
	pendingApprovals atomic.Int64
}

// Init initializes OpenTelemetry OTLP/HTTP exporters when OTLPEndpoint is set,
// or falls back to zero-overhead no-op providers when unconfigured.
func Init(ctx context.Context, cfg Config) (*Telemetry, error) {
	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = defaultServiceName
	}
	serviceVersion := strings.TrimSpace(cfg.ServiceVersion)
	if serviceVersion == "" {
		serviceVersion = "dev"
	}
	endpoint := strings.TrimSpace(cfg.OTLPEndpoint)
	logFormat := strings.ToLower(strings.TrimSpace(cfg.LogFormat))
	if logFormat == "" {
		if endpoint != "" {
			logFormat = "json"
		} else {
			logFormat = "text"
		}
	}
	logOut := cfg.LogOutput
	if logOut == nil {
		logOut = os.Stderr
	}
	interval := cfg.MetricInterval
	if interval <= 0 {
		interval = defaultMetricInterval
	}

	logger := NewLogger(logOut, logFormat)
	t := &Telemetry{
		enabled:      endpoint != "",
		otlpEndpoint: endpoint,
		logFormat:    logFormat,
		logger:       logger,
	}

	var meter metric.Meter
	if endpoint == "" {
		t.tracer = tracenoop.NewTracerProvider().Tracer(serviceName)
		meter = noop.NewMeterProvider().Meter(serviceName)
	} else {
		parsed, err := parseOTLPEndpoint(endpoint)
		if err != nil {
			return nil, fmt.Errorf("invalid OTLP endpoint %q: %w", endpoint, err)
		}

		res, err := resource.New(ctx,
			resource.WithAttributes(
				semconv.ServiceName(serviceName),
				semconv.ServiceVersion(serviceVersion),
			),
		)
		if err != nil {
			return nil, fmt.Errorf("build OTel resource: %w", err)
		}

		traceOpts := []otlptracehttp.Option{
			otlptracehttp.WithEndpoint(parsed.hostPort),
			otlptracehttp.WithTimeout(5 * time.Second),
		}
		metricOpts := []otlpmetrichttp.Option{
			otlpmetrichttp.WithEndpoint(parsed.hostPort),
			otlpmetrichttp.WithTimeout(5 * time.Second),
		}
		if parsed.insecure {
			traceOpts = append(traceOpts,
				otlptracehttp.WithInsecure(),
				otlptracehttp.WithCompression(otlptracehttp.NoCompression),
			)
			metricOpts = append(metricOpts,
				otlpmetrichttp.WithInsecure(),
				otlpmetrichttp.WithCompression(otlpmetrichttp.NoCompression),
			)
		}
		if parsed.basePath != "" {
			traceOpts = append(traceOpts, otlptracehttp.WithURLPath(parsed.basePath+"/v1/traces"))
			metricOpts = append(metricOpts, otlpmetrichttp.WithURLPath(parsed.basePath+"/v1/metrics"))
		}

		traceExp, err := otlptracehttp.New(ctx, traceOpts...)
		if err != nil {
			return nil, fmt.Errorf("create OTLP trace exporter: %w", err)
		}
		metricExp, err := otlpmetrichttp.New(ctx, metricOpts...)
		if err != nil {
			_ = traceExp.Shutdown(ctx)
			return nil, fmt.Errorf("create OTLP metric exporter: %w", err)
		}

		tp := sdktrace.NewTracerProvider(
			sdktrace.WithResource(res),
			sdktrace.WithBatcher(traceExp, sdktrace.WithBatchTimeout(5*time.Second)),
		)
		mp := sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp, sdkmetric.WithInterval(interval))),
			sdkmetric.WithView(sdkmetric.NewView(
				sdkmetric.Instrument{Kind: sdkmetric.InstrumentKindHistogram},
				sdkmetric.Stream{
					Aggregation: sdkmetric.AggregationExplicitBucketHistogram{
						Boundaries: latencyBuckets,
					},
				},
			)),
		)

		otel.SetTracerProvider(tp)
		otel.SetMeterProvider(mp)
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
			propagation.TraceContext{},
			propagation.Baggage{},
		))

		t.tracerProvider = tp
		t.meterProvider = mp
		t.tracer = tp.Tracer(serviceName)
		meter = mp.Meter(serviceName)
	}

	if err := t.registerMetrics(meter); err != nil {
		_ = t.Shutdown(ctx)
		return nil, err
	}
	return t, nil
}

func (t *Telemetry) registerMetrics(meter metric.Meter) error {
	var err error
	if t.hubDispatchCount, err = meter.Int64Counter(
		"polyglot_hub_dispatch",
		metric.WithUnit("1"),
		metric.WithDescription("Total Hub Protocol v1 frames dispatched by message type"),
	); err != nil {
		return err
	}
	if t.hubDispatchDuration, err = meter.Float64Histogram(
		"polyglot_hub_dispatch_duration",
		metric.WithUnit("s"),
		metric.WithDescription("Hub Protocol v1 frame dispatch duration in seconds"),
	); err != nil {
		return err
	}
	if t.httpRequests, err = meter.Int64Counter(
		"polyglot_http_requests",
		metric.WithUnit("1"),
		metric.WithDescription("Total HTTP API requests handled by route and status class"),
	); err != nil {
		return err
	}
	if t.httpDuration, err = meter.Float64Histogram(
		"polyglot_http_request_duration",
		metric.WithUnit("s"),
		metric.WithDescription("HTTP API request latency in seconds"),
	); err != nil {
		return err
	}

	onlineGauge, err := meter.Int64ObservableGauge(
		"polyglot_hub_online_nodes",
		metric.WithDescription("Currently registered and online Polyglot nodes"),
	)
	if err != nil {
		return err
	}
	peersGauge, err := meter.Int64ObservableGauge(
		"polyglot_hub_connected_peers",
		metric.WithDescription("Currently connected WebSocket/UDS Hub peers"),
	)
	if err != nil {
		return err
	}
	approvalsGauge, err := meter.Int64ObservableGauge(
		"polyglot_hub_pending_approvals",
		metric.WithDescription("Currently unresolved tool approval requests"),
	)
	if err != nil {
		return err
	}
	heapGauge, err := meter.Int64ObservableGauge(
		"go_memstats_heap_inuse_bytes",
		metric.WithDescription("Go runtime heap in-use bytes"),
	)
	if err != nil {
		return err
	}
	goroutinesGauge, err := meter.Int64ObservableGauge(
		"go_goroutines",
		metric.WithDescription("Current number of live Go goroutines"),
	)
	if err != nil {
		return err
	}

	_, err = meter.RegisterCallback(
		func(_ context.Context, obs metric.Observer) error {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			obs.ObserveInt64(onlineGauge, t.onlineNodes.Load())
			obs.ObserveInt64(peersGauge, t.connectedPeers.Load())
			obs.ObserveInt64(approvalsGauge, t.pendingApprovals.Load())
			obs.ObserveInt64(heapGauge, int64(ms.HeapInuse))
			obs.ObserveInt64(goroutinesGauge, int64(runtime.NumGoroutine()))
			return nil
		},
		onlineGauge,
		peersGauge,
		approvalsGauge,
		heapGauge,
		goroutinesGauge,
	)
	return err
}

// Logger returns the trace-aware structured logger.
func (t *Telemetry) Logger() *slog.Logger {
	return t.logger
}

// Status returns non-sensitive observability status for /v1/health.
func (t *Telemetry) Status() Status {
	return Status{
		Enabled:      t.enabled,
		OTLPEndpoint: t.otlpEndpoint,
		LogFormat:    t.logFormat,
	}
}

// HubObserver returns a hub.Observer wired into this Telemetry instance.
func (t *Telemetry) HubObserver() hub.Observer {
	return &hubObserver{t: t}
}

// Shutdown flushes queued traces and metrics cleanly.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	var errs []error
	if t.tracerProvider != nil {
		if err := t.tracerProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if t.meterProvider != nil {
		if err := t.meterProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type hubObserver struct {
	t *Telemetry
}

func (o *hubObserver) OnStatsChanged(stats hub.Stats) {
	o.t.onlineNodes.Store(int64(stats.OnlineNodes))
	o.t.connectedPeers.Store(int64(stats.ConnectedPeers))
	o.t.pendingApprovals.Store(int64(stats.PendingApprovals))
}

func (o *hubObserver) StartDispatch(
	ctx context.Context,
	msgType, peerID, nodeID string,
) (context.Context, func(duration time.Duration)) {
	var span trace.Span
	// Skip creating Tempo spans for high-frequency heartbeats and token deltas
	// while still tracking all frames in Prometheus throughput & latency metrics.
	if shouldTraceHubFrame(msgType) {
		ctx, span = o.t.tracer.Start(
			ctx,
			"hub.dispatch."+msgType,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("hub.msg_type", msgType),
				attribute.String("hub.peer_id", peerID),
				attribute.String("hub.node_id", nodeID),
			),
		)
	}

	return ctx, func(duration time.Duration) {
		attrs := metric.WithAttributes(attribute.String("msg_type", msgType))
		o.t.hubDispatchCount.Add(ctx, 1, attrs)
		o.t.hubDispatchDuration.Record(ctx, duration.Seconds(), attrs)
		if span != nil {
			span.End()
		}
	}
}

func shouldTraceHubFrame(msgType string) bool {
	switch msgType {
	case protocol.TypeNodeHeartbeat, protocol.TypeSessionDelta:
		return false
	default:
		return true
	}
}

type parsedEndpoint struct {
	hostPort string
	basePath string
	insecure bool
}

func parseOTLPEndpoint(raw string) (parsedEndpoint, error) {
	candidate := strings.TrimSpace(raw)
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return parsedEndpoint{}, err
	}
	if u.Host == "" {
		return parsedEndpoint{}, errors.New("missing host")
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return parsedEndpoint{
			hostPort: u.Host,
			basePath: strings.TrimRight(u.Path, "/"),
			insecure: true,
		}, nil
	case "https":
		return parsedEndpoint{
			hostPort: u.Host,
			basePath: strings.TrimRight(u.Path, "/"),
			insecure: false,
		}, nil
	default:
		return parsedEndpoint{}, fmt.Errorf("unsupported scheme %q (expected http or https)", u.Scheme)
	}
}
