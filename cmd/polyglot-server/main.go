package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/polyglot-acp/polyglot-server/ext/acpdsidecar"
	"github.com/polyglot-acp/polyglot-server/ext/chat"
	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/ext/credentials"
	"github.com/polyglot-acp/polyglot-server/ext/docs"
	"github.com/polyglot-acp/polyglot-server/ext/o11y"
	"github.com/polyglot-acp/polyglot-server/ext/workers"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "0.1.0-dev"

type pairRequest struct {
	Code            string `json:"code"`
	PairingCode     string `json:"pairingCode"`
	DeviceName      string `json:"deviceName"`
	Name            string `json:"name"`
	Role            string `json:"role"`
	PeerPublicKey   string `json:"peerPublicKey,omitempty"`
	PeerKeyProof    string `json:"peerKeyProof,omitempty"`
	CertFingerprint string `json:"certFingerprint,omitempty"`
}

type mintPairingCodeRequest struct {
	TTLSeconds int    `json:"ttlSeconds"`
	Label      string `json:"label"`
}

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

	tel, err := o11y.Init(ctx, o11y.Config{
		ServiceName:    "polyglot-server",
		ServiceVersion: version,
		OTLPEndpoint:   *otlpEndpoint,
		LogFormat:      *logFormat,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize observability extension: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if shutErr := tel.Shutdown(shutCtx); shutErr != nil {
			tel.Logger().Warn("observability shutdown error", "err", shutErr)
		}
	}()
	logger := tel.Logger()

	// ── Core (internal/*): Minimal C2C Hub, DB, Identity & Frozen RBAC ──────────
	backendStore, err := openStorageBackend(ctx, *storageDriver, *dataDir, *sqlitePath)
	if err != nil {
		logger.Error("failed to initialize storage backend", "driver", *storageDriver, "err", err)
		os.Exit(1)
	}
	defer func() {
		if closeErr := backendStore.Close(); closeErr != nil {
			logger.Warn("failed to close storage backend cleanly", "err", closeErr)
		}
	}()

	if strings.TrimSpace(*exportSnapshotPath) != "" {
		if err := runExportSnapshot(ctx, backendStore, *exportSnapshotPath); err != nil {
			logger.Error("snapshot export failed", "err", err)
			os.Exit(1)
		}
		return
	}

	if strings.TrimSpace(*importSnapshotPath) != "" {
		if err := runImportSnapshot(ctx, backendStore, *importSnapshotPath); err != nil {
			logger.Error("snapshot import failed", "err", err)
			os.Exit(1)
		}
		logger.Info("snapshot imported successfully", "driver", backendStore.Driver(), "file", *importSnapshotPath)
		return
	}

	authStore, err := auth.OpenWithBackend(backendStore)
	if err != nil {
		logger.Error("failed to initialize auth store", "driver", backendStore.Driver(), "err", err)
		os.Exit(1)
	}

	if shouldMintStartupPairingCode(authStore, *pair, *pairIfEmpty) {
		label := "startup"
		if !*pair && *pairIfEmpty {
			label = "bootstrap"
		}
		code, err := authStore.GeneratePairingCode(*pairTTL, label)
		if err != nil {
			logger.Error("failed to generate pairing code", "err", err)
			os.Exit(1)
		}
		fmt.Printf("Polyglot pairing code: %s (expires %s)\n", code.Code, code.ExpiresAt.Format(time.RFC3339))
		fmt.Printf("Redeem via: POST http://%s/v1/pair {\"pairingCode\":%q,\"deviceName\":\"My Device\",\"role\":\"dual\"}\n", *addr, code.Code)
	}

	hookPipeline := hub.NewHookPipeline()
	if cfgPath := strings.TrimSpace(*hooksConfigPath); cfgPath != "" {
		runners, hookErr := hub.LoadHookRunnersFromFile(cfgPath, hub.HookLoaderOptions{
			AllowedHosts: hub.ParseHookAllowedHosts(*hooksHTTPAllowlist),
			Logger:       logger,
		})
		if hookErr != nil {
			logger.Error("failed to load declarative hooks config", "path", cfgPath, "err", hookErr)
			os.Exit(1)
		}
		for _, r := range runners {
			hookPipeline.Register(r)
		}
		logger.Info("loaded declarative server hooks", "path", cfgPath, "count", len(runners))
	}
	opts := []hub.Option{
		hub.WithLogger(logger),
		hub.WithObserver(tel.HubObserver()),
		hub.WithHookHandler(hookPipeline),
		hub.WithDeviceLookup(authStore.GetDevice),
	}
	if *devLatency > 0 {
		logger.Warn("dev latency injection enabled", "rtt", devLatency.String())
		opts = append(opts, hub.WithDevLatency(*devLatency))
	}
	h := hub.New(opts...)

	// ── Extensions (ext/*): Independent Vertical Capabilities Wired via DI ──────

	// 1. ext/credentials: BYOK Profiles + AES-256-GCM Vault
	credVault, err := credentials.OpenVaultFromEnv()
	if err != nil {
		logger.Error("failed to initialize credential vault", "env", credentials.KeyEnvVar, "err", err)
		os.Exit(1)
	}
	credsSvc, err := credentials.New(credentials.Deps{
		AuthStore: authStore,
		Vault:     credVault,
	})
	if err != nil {
		logger.Error("failed to initialize credentials extension", "err", err)
		os.Exit(1)
	}

	adminHandler, err := auth.NewAdminHandler(authStore, credsSvc.VaultConfigured)
	if err != nil {
		logger.Error("failed to initialize core admin API handler", "err", err)
		os.Exit(1)
	}
	adminHandler.SetOnPeerKeyUpdated(h.SyncDevicePeerPublicKey)
	adminHandler.SetOnDeviceRevoked(h.RevokeDeviceConnections)

	// 2. ext/acpdsidecar: Optional single-user local polyglot-acpd C2S bridge
	acpdBridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		UDSPath:      *acpdUDS,
		WSURL:        *acpdWS,
		BinaryPath:   *acpdBin,
		ProvidersDir: *acpdProvidersDir,
		DataDir:      *dataDir,
		NodeID:       *acpdNodeID,
		NodeName:     *acpdNodeName,
		Logger:       logger,
	}, h)

	// 3. ext/workers: Isolated sandbox compute worker lifecycle
	resolvedHubWSURL := strings.TrimSpace(*hubWSURL)
	if resolvedHubWSURL == "" {
		resolvedHubWSURL = workers.DeriveHubWSURL(*apiBaseURL)
	}
	workerMgr := workers.NewManager(workers.ManagerConfig{
		BridgeURL:   *workerBridgeURL,
		BridgeToken: *workerBridgeToken,
		HubWSURL:    resolvedHubWSURL,
		IdleTTL:     *workerIdleTTL,
		Logger:      logger,
	}, authStore, h)
	workerMgr.Start(ctx)
	defer workerMgr.Close()
	workerHandler := workers.NewHandler(workerMgr, authStore)

	// 4. ext/chat: Dual-track cloud sessions + vertical SQLite persistence + direct LLM streaming
	var chatSQLDB *sql.DB
	if sq, ok := backendStore.(*db.SQLiteStore); ok {
		chatSQLDB = sq.SQLDB()
	}
	directRegistry := direct.NewDefaultRegistry(nil)
	chatMgr, err := chat.NewManager(chat.Deps{
		SQLDB:   chatSQLDB,
		Creds:   chatCredentialsAdapter{svc: credsSvc},
		Direct:  directRegistry,
		Workers: chatWorkersAdapter{mgr: workerMgr},
		Hub:     h,
		Hooks:   hookPipeline,
	})
	if err != nil {
		logger.Error("failed to initialize chat extension", "err", err)
		os.Exit(1)
	}
	chatHandler := chat.NewHandler(chatMgr, authStore)

	limiterCfg := auth.DefaultPairRateLimiterConfig()
	limiterCfg.TrustPrivateProxy = *trustProxy
	pairLimiter := auth.NewIPRateLimiter(limiterCfg)

	handler := newHTTPHandler(authStore, h, version, acpdBridge, pairLimiter, httpHandlerOptions{
		adminHandler:    adminHandler,
		credentialsSvc:  credsSvc,
		workerManager:   workerMgr,
		workerHandler:   workerHandler,
		directRegistry:  directRegistry,
		chatManager:     chatMgr,
		chatHandler:     chatHandler,
		telemetry:       tel,
		enableDocs:      *enableDocs,
		apiBaseURL:      *apiBaseURL,
		vaultConfigured: credsSvc.VaultConfigured(),
		allowedOrigins:  parseOriginAllowlist(*corsAllowedOrigins),
		irohAccessToken: *irohAccessToken,
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		logger.Error("failed to listen", "addr", *addr, "err", err)
		os.Exit(1)
	}

	if err := acpdBridge.Start(ctx); err != nil {
		logger.Error("failed to start polyglot-acpd sidecar bridge", "err", err)
		os.Exit(1)
	}
	defer acpdBridge.Close()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("polyglot-server listening",
			"addr", ln.Addr().String(),
			"dataDir", *dataDir,
			"storageDriver", backendStore.Driver(),
			"vaultConfigured", credsSvc.VaultConfigured(),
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
		h.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown error", "err", err)
			os.Exit(1)
		}
	}
}

func openStorageBackend(ctx context.Context, driver, dataDir, sqlitePath string) (db.Store, error) {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "", db.DriverFile:
		return db.OpenFile(dataDir)
	case db.DriverSQLite:
		dbPath := strings.TrimSpace(sqlitePath)
		if dbPath == "" {
			if strings.TrimSpace(dataDir) == "" {
				dbPath = ":memory:"
			} else {
				dbPath = filepath.Join(dataDir, "polyglot.db")
			}
		}
		legacyPath := ""
		if strings.TrimSpace(dataDir) != "" {
			legacyPath = filepath.Join(dataDir, db.DevicesFileName)
		}
		return db.OpenSQLite(ctx, dbPath, db.SQLiteOptions{
			LegacyDevicesJSONPath: legacyPath,
		})
	default:
		return nil, fmt.Errorf("unsupported --storage-driver %q (expected %q or %q)", driver, db.DriverFile, db.DriverSQLite)
	}
}

func runExportSnapshot(ctx context.Context, src db.Store, outputPath string) error {
	snap, err := db.ExportSnapshot(ctx, src)
	if err != nil {
		return err
	}
	payload, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if strings.TrimSpace(outputPath) == "-" {
		_, err = os.Stdout.Write(payload)
		return err
	}
	if dir := filepath.Dir(outputPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(outputPath, payload, 0o600)
}

func runImportSnapshot(ctx context.Context, dst db.Store, inputPath string) error {
	raw, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read snapshot %q: %w", inputPath, err)
	}
	var snap db.CanonicalSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("parse snapshot %q: %w", inputPath, err)
	}
	return db.ImportSnapshot(ctx, dst, snap)
}

type httpHandlerOptions struct {
	adminHandler    *auth.AdminHandler
	credentialsSvc  *credentials.Service
	workerManager   *workers.Manager
	workerHandler   *workers.Handler
	directRegistry  *direct.Registry
	chatManager     *chat.Manager
	chatHandler     *chat.Handler
	telemetry       *o11y.Telemetry
	enableDocs      bool
	apiBaseURL      string
	vaultConfigured bool
	allowedOrigins  map[string]struct{}
	irohAccessToken string
}

type routeMux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

func newHTTPHandler(
	authStore *auth.Store,
	h *hub.Hub,
	serverVersion string,
	acpdBridge *acpdsidecar.Bridge,
	pairLimiter *auth.IPRateLimiter,
	opts ...httpHandlerOptions,
) http.Handler {
	var cfg httpHandlerOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}
	mux := http.NewServeMux()
	registerHTTPRoutes(mux, authStore, h, serverVersion, acpdBridge, pairLimiter, cfg)

	var root http.Handler = mux
	if cfg.telemetry != nil {
		root = cfg.telemetry.HTTPMiddleware(root)
	}
	return withCORS(root, cfg.allowedOrigins)
}

func registerHTTPRoutes(
	mux routeMux,
	authStore *auth.Store,
	h *hub.Hub,
	serverVersion string,
	acpdBridge *acpdsidecar.Bridge,
	pairLimiter *auth.IPRateLimiter,
	cfg httpHandlerOptions,
) {
	requireAuth := auth.RequireBearer(authStore)
	if pairLimiter == nil {
		pairLimiter = auth.NewIPRateLimiter(auth.DefaultPairRateLimiterConfig())
	}

	if cfg.enableDocs {
		docs.RegisterDocsRoutes(mux, cfg.apiBaseURL)
	}
	if cfg.adminHandler != nil {
		cfg.adminHandler.RegisterRoutes(mux, requireAuth)
	}
	if cfg.credentialsSvc != nil {
		cfg.credentialsSvc.RegisterRoutes(mux, requireAuth)
	}
	if cfg.workerHandler != nil {
		cfg.workerHandler.RegisterRoutes(mux, requireAuth)
	}
	if cfg.chatHandler != nil {
		cfg.chatHandler.RegisterRoutes(mux, requireAuth)
	}

	mux.Handle("/internal/iroh-access", auth.NewIrohAccessHandler(authStore.Backend(), cfg.irohAccessToken))

	mux.HandleFunc("/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"ok":    false,
				"error": "Method not allowed",
			})
			return
		}
		resp := map[string]any{
			"ok":              true,
			"service":         "polyglot-server",
			"version":         serverVersion,
			"protocolVersion": protocol.ProtocolVersion,
			"onlineNodes":     len(h.ListNodes()),
		}
		if authStore != nil && authStore.Backend() != nil {
			resp["storageDriver"] = authStore.Backend().Driver()
		}
		resp["vaultConfigured"] = cfg.vaultConfigured
		if cfg.workerManager != nil {
			resp["workerLauncher"] = cfg.workerManager.Status()
		}
		if cfg.directRegistry != nil {
			directStatus := map[string]any{
				"providers":          cfg.directRegistry.SupportedProviders(),
				"defaultGeminiModel": direct.DefaultGeminiModel,
			}
			if cfg.chatManager != nil {
				directStatus["persistent"] = cfg.chatManager.Persistent()
			}
			resp["directLLM"] = directStatus
		}
		if acpdBridge != nil {
			resp["acpdBackend"] = acpdBridge.Status()
		}
		if cfg.telemetry != nil {
			resp["observability"] = cfg.telemetry.Status()
		}
		writeJSON(w, http.StatusOK, resp)
	})

	pairHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"ok":    false,
				"error": "Method not allowed",
			})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var req pairRequest
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "Expected JSON object body",
			})
			return
		}

		code := strings.TrimSpace(req.PairingCode)
		if code == "" {
			code = strings.TrimSpace(req.Code)
		}
		deviceName := strings.TrimSpace(req.DeviceName)
		if deviceName == "" {
			deviceName = strings.TrimSpace(req.Name)
		}

		device, token, err := authStore.RedeemPairingCodeWithPeerKey(code, deviceName, req.Role, auth.PeerKeyRegistration{
			PeerPublicKey:   req.PeerPublicKey,
			PeerKeyProof:    req.PeerKeyProof,
			CertFingerprint: req.CertFingerprint,
		})
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrInvalidPairingCode):
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"ok":    false,
					"error": err.Error(),
				})
			case errors.Is(err, auth.ErrInvalidRole),
				errors.Is(err, auth.ErrInvalidPeerPublicKey),
				errors.Is(err, auth.ErrInvalidPeerKeyProof),
				errors.Is(err, auth.ErrInvalidCertFingerprint):
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"ok":    false,
					"error": err.Error(),
				})
			case errors.Is(err, db.ErrConflict):
				writeJSON(w, http.StatusConflict, map[string]any{
					"ok":    false,
					"error": err.Error(),
				})
			default:
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"ok":    false,
					"error": "Failed to complete pairing",
				})
			}
			return
		}

		resp := map[string]any{
			"ok":         true,
			"deviceId":   device.ID,
			"deviceName": device.Name,
			"role":       device.Role,
			"token":      token,
			"issuedAt":   device.CreatedAt.UTC().Format(time.RFC3339),
		}
		if device.PeerPublicKey != "" {
			resp["peerPublicKey"] = device.PeerPublicKey
		}
		if device.PeerCertFingerprint != "" {
			resp["certFingerprint"] = device.PeerCertFingerprint
		}
		writeJSON(w, http.StatusCreated, resp)
	})
	mux.Handle("/v1/pair", pairLimiter.Middleware(pairHandler))

	mux.Handle("/v1/pairing-codes", requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"ok":    false,
				"error": "Method not allowed",
			})
			return
		}
		var req mintPairingCodeRequest
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"ok":    false,
					"error": "Expected JSON object body",
				})
				return
			}
		}
		ttl := auth.DefaultPairingTTL
		if req.TTLSeconds > 0 {
			ttl = time.Duration(req.TTLSeconds) * time.Second
			if ttl < 30*time.Second {
				ttl = 30 * time.Second
			}
			if ttl > 24*time.Hour {
				ttl = 24 * time.Hour
			}
		}
		label := strings.TrimSpace(req.Label)
		userID := ""
		if device, ok := auth.DeviceFromContext(r.Context()); ok {
			userID = device.UserID
			if label == "" && strings.TrimSpace(device.Name) != "" {
				label = "issued-by:" + device.Name
			}
		}
		code, err := authStore.GeneratePairingCodeForUser(ttl, label, userID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"ok":    false,
				"error": "Failed to generate pairing code",
			})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"ok":          true,
			"pairingCode": code.Code,
			"expiresAt":   code.ExpiresAt.UTC().Format(time.RFC3339),
			"label":       code.Label,
		})
	})))

	mux.Handle("/v1/nodes", requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"ok":    false,
				"error": "Method not allowed",
			})
			return
		}
		device, _ := auth.DeviceFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"protocolVersion": protocol.ProtocolVersion,
			"nodes":           h.ListNodesForDevice(device),
		})
	})))

	mux.Handle("/v1/nodes/{nodeId}/transfers/{transferId}/chunks", requireAuth(http.HandlerFunc(h.ServeNodeTransferChunkUpload)))
	mux.Handle("/v1/nodes/{nodeId}/files/raw", requireAuth(http.HandlerFunc(h.ServeNodeFileRawDownload)))
	mux.Handle("/v1/nodes/{nodeId}/file-streams/{streamId}", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeNodeFileStreamUpload)))

	mux.Handle("/v1/ws-ticket", requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"ok":    false,
				"error": "Method not allowed",
			})
			return
		}
		device, ok := auth.DeviceFromContext(r.Context())
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"ok":    false,
				"error": "Unauthorized",
			})
			return
		}
		ticket, expiresAt, err := authStore.IssueWSTicket(device.ID, auth.DefaultWSTicketTTL)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"ok":    false,
				"error": "Unable to issue WebSocket ticket",
			})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"ok":         true,
			"ticket":     ticket,
			"expiresAt":  expiresAt.UTC().Format(time.RFC3339),
			"ttlSeconds": int(auth.DefaultWSTicketTTL / time.Second),
		})
	})))

	mux.Handle("/v1/ws", auth.RequireBearerOrWorker(authStore)(http.HandlerFunc(h.ServeWS)))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("Unknown route: %s", r.URL.Path),
		})
	})
}

func shouldMintStartupPairingCode(authStore *auth.Store, pair, pairIfEmpty bool) bool {
	if pair {
		return true
	}
	if !pairIfEmpty || authStore == nil {
		return false
	}
	for _, dev := range authStore.ListDevices() {
		if !dev.IsRevoked() {
			return false
		}
	}
	return true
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

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
