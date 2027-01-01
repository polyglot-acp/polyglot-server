package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/polyglot-acp/polyglot-server/ext/workers"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
	"github.com/polyglot-acp/polyglot-server/server"
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "0.1.0-dev"

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "TCP listen address (loopback by default)")
	dataDir := flag.String("data-dir", defaultDataDir(), "Directory for persisted device tokens and server state")
	storageDriver := flag.String("storage-driver", envOrDefault("POLYGLOT_STORAGE_DRIVER", db.DriverFile), "Storage driver: file (C2C devices.json) or sqlite (pure-Go multi-user DB)")
	sqlitePath := flag.String("sqlite-path", os.Getenv("POLYGLOT_SQLITE_PATH"), "SQLite database path when --storage-driver=sqlite (defaults to <data-dir>/polyglot.db)")
	trustProxy := flag.Bool("trust-proxy", true, "Trust right-most non-private X-Forwarded-For IP when requests arrive from loopback/private reverse proxies")
	enableDocs := flag.Bool("enable-docs", true, "Serve embedded OpenAPI YAML (/openapi.yaml, /v1/openapi.yaml) and interactive docs UI (/docs)")
	apiBaseURL := flag.String("api-base-url", os.Getenv("POLYGLOT_API_BASE_URL"), "Optional public Hub base URL injected into served OpenAPI YAML (e.g. https://hub.example.com)")
	corsAllowedOrigins := flag.String("cors-allowed-origins", os.Getenv("POLYGLOT_CORS_ALLOWED_ORIGINS"), "Comma-separated Origin allowlist for browser CORS (e.g. https://docs.example.com,https://app.example.com)")
	exportSnapshotPath := flag.String("export-snapshot", "", "Export CanonicalSnapshot JSON to the given file path (or '-' for stdout) and exit")
	importSnapshotPath := flag.String("import-snapshot", "", "Import CanonicalSnapshot JSON from the given file path into the configured storage driver and exit")
	pair := flag.Bool("pair", false, "Mint and print a short-lived single-use pairing code on startup")
	pairIfEmpty := flag.Bool("pair-if-empty", false, "Mint and print a startup pairing code only when no active paired devices exist")
	pairTTL := flag.Duration("pair-ttl", auth.DefaultPairingTTL, "Lifetime of the startup pairing code when --pair or --pair-if-empty triggers")
	devLatency := flag.Duration("dev-latency", 0, "Optional synthetic RTT delay (e.g. 500ms) for local weak-network testing")
	acpdUDS := flag.String("acpd-uds", "", "AF_UNIX socket path for local polyglot-acpd daemon (preferred)")
	acpdWS := flag.String("acpd-ws", "", "Fallback loopback WebSocket URL for local polyglot-acpd daemon (e.g. ws://127.0.0.1:4789)")
	acpdBin := flag.String("acpd-bin", "", "Optional path to polyglot-acpd binary to auto-spawn and supervise as a managed UDS sidecar")
	acpdProvidersDir := flag.String("acpd-providers-dir", "", "Optional providers directory forwarded to managed polyglot-acpd (--providers-dir)")
	acpdNodeID := flag.String("acpd-node-id", "acpd-server", "Node ID for local polyglot-acpd backend")
	acpdNodeName := flag.String("acpd-node-name", "Server ACP Daemon", "Display name for local polyglot-acpd backend")
	workerBridgeURL := flag.String("worker-bridge-url", firstEnv("WORKER_BRIDGE_URL", "POLYGLOT_WORKER_BRIDGE_URL"), "Optional cloud-agnostic worker bridge base URL (POST /v1/workers/ensure, /v1/workers/stop)")
	workerBridgeToken := flag.String("worker-bridge-token", firstEnv("WORKER_BRIDGE_TOKEN", "POLYGLOT_WORKER_BRIDGE_TOKEN"), "Optional Bearer token sent when calling --worker-bridge-url")
	hubWSURL := flag.String("hub-ws-url", os.Getenv("POLYGLOT_HUB_WS_URL"), "Public WebSocket URL passed to outbound workers (defaults to deriving wss://<api-base-url>/v1/ws)")
	workerIdleTTL := flag.Duration("worker-idle-ttl", workers.DefaultIdleTTL, "Idle timeout before reaping inactive worker leases")
	otlpEndpoint := flag.String("otlp-endpoint", firstEnv("OTEL_EXPORTER_OTLP_ENDPOINT", "POLYGLOT_OTLP_ENDPOINT"), "Optional OTLP/HTTP collector endpoint for metrics and traces (e.g. http://polyglot-fluent-bit:4318)")
	logFormat := flag.String("log-format", os.Getenv("POLYGLOT_LOG_FORMAT"), "Log format: json or text (defaults to json when --otlp-endpoint is configured)")
	hooksConfigPath := flag.String("hooks-config", os.Getenv("POLYGLOT_HOOKS_CONFIG"), "Optional path to declarative hooks.json (ADR 0008 M3; HTTP webhooks only on server)")
	hooksHTTPAllowlist := flag.String("hooks-http-allowlist", os.Getenv("POLYGLOT_HOOKS_HTTP_ALLOWLIST"), "Optional comma-separated host allowlist for HTTP hooks (e.g. hooks.example.com,*.internal.example)")
	irohAccessToken := flag.String("iroh-access-token", os.Getenv(auth.IrohAccessTokenEnvVar), "Optional bearer token enabling internal /internal/iroh-access webhook for iroh-relay [access.http] (404 when empty)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if strings.TrimSpace(*exportSnapshotPath) != "" || strings.TrimSpace(*importSnapshotPath) != "" {
		backendStore, err := server.OpenStorageBackend(ctx, *storageDriver, *dataDir, *sqlitePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to initialize storage backend: %v\n", err)
			os.Exit(1)
		}
		defer func() { _ = backendStore.Close() }()
		if strings.TrimSpace(*exportSnapshotPath) != "" {
			if err := server.ExportSnapshot(ctx, backendStore, *exportSnapshotPath); err != nil {
				fmt.Fprintf(os.Stderr, "snapshot export failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
		if err := server.ImportSnapshot(ctx, backendStore, *importSnapshotPath); err != nil {
			fmt.Fprintf(os.Stderr, "snapshot import failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("snapshot imported successfully (driver=%s file=%s)\n", backendStore.Driver(), *importSnapshotPath)
		return
	}

	asm, err := server.New(ctx, server.Config{
		Version:            version,
		DataDir:            *dataDir,
		StorageDriver:      *storageDriver,
		SQLitePath:         *sqlitePath,
		TrustProxy:         *trustProxy,
		EnableDocs:         *enableDocs,
		APIBaseURL:         *apiBaseURL,
		CORSAllowedOrigins: *corsAllowedOrigins,
		DevLatency:         *devLatency,
		ACPDUDS:            *acpdUDS,
		ACPDWS:             *acpdWS,
		ACPDBin:            *acpdBin,
		ACPDProvidersDir:   *acpdProvidersDir,
		ACPDNodeID:         *acpdNodeID,
		ACPDNodeName:       *acpdNodeName,
		WorkerBridgeURL:    *workerBridgeURL,
		WorkerBridgeToken:  *workerBridgeToken,
		HubWSURL:           *hubWSURL,
		WorkerIdleTTL:      *workerIdleTTL,
		OTLPEndpoint:       *otlpEndpoint,
		LogFormat:          *logFormat,
		HooksConfigPath:    *hooksConfigPath,
		HooksHTTPAllowlist: *hooksHTTPAllowlist,
		IrohAccessToken:    *irohAccessToken,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize server: %v\n", err)
		os.Exit(1)
	}
	logger := asm.Telemetry.Logger()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if closeErr := asm.Close(shutCtx); closeErr != nil {
			logger.Warn("server shutdown cleanup error", "err", closeErr)
		}
	}()

	if server.ShouldMintStartupPairingCode(asm.AuthStore, *pair, *pairIfEmpty) {
		label := "startup"
		if !*pair && *pairIfEmpty {
			label = "bootstrap"
		}
		code, err := asm.AuthStore.GeneratePairingCode(*pairTTL, label)
		if err != nil {
			logger.Error("failed to generate pairing code", "err", err)
			os.Exit(1)
		}
		fmt.Printf("Polyglot pairing code: %s (expires %s)\n", code.Code, code.ExpiresAt.Format(time.RFC3339))
		fmt.Printf("Redeem via: POST http://%s/v1/pair {\"pairingCode\":%q,\"deviceName\":\"My Device\",\"role\":\"dual\"}\n", *addr, code.Code)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           asm.Handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		logger.Error("failed to listen", "addr", *addr, "err", err)
		os.Exit(1)
	}

	if err := asm.ACPDBridge.Start(ctx); err != nil {
		logger.Error("failed to start polyglot-acpd sidecar bridge", "err", err)
		os.Exit(1)
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("polyglot-server listening",
			"addr", ln.Addr().String(),
			"dataDir", *dataDir,
			"storageDriver", asm.BackendStore.Driver(),
			"vaultConfigured", asm.VaultConfigured,
			"docsEnabled", *enableDocs,
			"version", version,
			"protocolVersion", protocol.ProtocolVersion,
		)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("http server error", "err", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutting down polyglot-server")
		asm.Hub.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown error", "err", err)
			os.Exit(1)
		}
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func firstEnv(keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return ""
}

func defaultDataDir() string {
	if cfg, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfg) != "" {
		return filepath.Join(cfg, "polyglot-server")
	}
	return "polyglot-server-data"
}
