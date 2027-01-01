package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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

// Config holds the runtime configuration for assembling a complete polyglot-server instance.
type Config struct {
	Version            string
	DataDir            string
	StorageDriver      string
	SQLitePath         string
	TrustProxy         bool
	EnableDocs         bool
	APIBaseURL         string
	CORSAllowedOrigins string
	DevLatency         time.Duration
	ACPDUDS            string
	ACPDWS             string
	ACPDBin            string
	ACPDProvidersDir   string
	ACPDNodeID         string
	ACPDNodeName       string
	WorkerBridgeURL    string
	WorkerBridgeToken  string
	HubWSURL           string
	WorkerIdleTTL      time.Duration
	OTLPEndpoint       string
	LogFormat          string
	LogOutput          io.Writer
	HooksConfigPath    string
	HooksHTTPAllowlist string
	IrohAccessToken    string
	// HubOptions appends caller-supplied Hub options (e.g. hub.WithClock).
	HubOptions []hub.Option
}

// Assembly holds the wired production server components and root HTTP/WS handler.
type Assembly struct {
	Handler         http.Handler
	AuthStore       *auth.Store
	Hub             *hub.Hub
	ACPDBridge      *acpdsidecar.Bridge
	Telemetry       *o11y.Telemetry
	BackendStore    db.Store
	WorkerManager   *workers.Manager
	VaultConfigured bool
}

// New wires Core (internal/*) and Extensions (ext/*) into an importable Assembly
// serving the real HTTP/WebSocket front door. Call Close when finished.
func New(ctx context.Context, cfg Config) (*Assembly, error) {
	tel, err := o11y.Init(ctx, o11y.Config{
		ServiceName:    "polyglot-server",
		ServiceVersion: cfg.Version,
		OTLPEndpoint:   cfg.OTLPEndpoint,
		LogFormat:      cfg.LogFormat,
		LogOutput:      cfg.LogOutput,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize observability extension: %w", err)
	}
	logger := tel.Logger()

	backendStore, err := OpenStorageBackend(ctx, cfg.StorageDriver, cfg.DataDir, cfg.SQLitePath)
	if err != nil {
		_ = tel.Shutdown(context.Background())
		return nil, fmt.Errorf("initialize storage backend: %w", err)
	}

	cleanupOnErr := func() {
		_ = backendStore.Close()
		_ = tel.Shutdown(context.Background())
	}

	authStore, err := auth.OpenWithBackend(backendStore)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("initialize auth store: %w", err)
	}

	hookPipeline := hub.NewHookPipeline()
	if cfgPath := strings.TrimSpace(cfg.HooksConfigPath); cfgPath != "" {
		runners, hookErr := hub.LoadHookRunnersFromFile(cfgPath, hub.HookLoaderOptions{
			AllowedHosts: hub.ParseHookAllowedHosts(cfg.HooksHTTPAllowlist),
			Logger:       logger,
		})
		if hookErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("load declarative hooks config %q: %w", cfgPath, hookErr)
		}
		for _, r := range runners {
			hookPipeline.Register(r)
		}
		logger.Info("loaded declarative server hooks", "path", cfgPath, "count", len(runners))
	}

	hubOpts := []hub.Option{
		hub.WithLogger(logger),
		hub.WithObserver(tel.HubObserver()),
		hub.WithHookHandler(hookPipeline),
		hub.WithDeviceLookup(authStore.GetDevice),
	}
	if cfg.DevLatency > 0 {
		logger.Warn("dev latency injection enabled", "rtt", cfg.DevLatency.String())
		hubOpts = append(hubOpts, hub.WithDevLatency(cfg.DevLatency))
	}
	hubOpts = append(hubOpts, cfg.HubOptions...)
	h := hub.New(hubOpts...)

	credVault, err := credentials.OpenVaultFromEnv()
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("initialize credential vault (%s): %w", credentials.KeyEnvVar, err)
	}
	credsSvc, err := credentials.New(credentials.Deps{
		AuthStore: authStore,
		Vault:     credVault,
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("initialize credentials extension: %w", err)
	}

	adminHandler, err := auth.NewAdminHandler(authStore, credsSvc.VaultConfigured)
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("initialize core admin API handler: %w", err)
	}
	adminHandler.SetOnPeerKeyUpdated(h.SyncDevicePeerPublicKey)
	adminHandler.SetOnDeviceRevoked(h.RevokeDeviceConnections)

	acpdBridge := acpdsidecar.NewBridge(acpdsidecar.Config{
		UDSPath:      cfg.ACPDUDS,
		WSURL:        cfg.ACPDWS,
		BinaryPath:   cfg.ACPDBin,
		ProvidersDir: cfg.ACPDProvidersDir,
		DataDir:      cfg.DataDir,
		NodeID:       cfg.ACPDNodeID,
		NodeName:     cfg.ACPDNodeName,
		Logger:       logger,
	}, h)

	resolvedHubWSURL := strings.TrimSpace(cfg.HubWSURL)
	if resolvedHubWSURL == "" {
		resolvedHubWSURL = workers.DeriveHubWSURL(cfg.APIBaseURL)
	}
	workerIdleTTL := cfg.WorkerIdleTTL
	if workerIdleTTL <= 0 {
		workerIdleTTL = workers.DefaultIdleTTL
	}
	workerMgr := workers.NewManager(workers.ManagerConfig{
		BridgeURL:   cfg.WorkerBridgeURL,
		BridgeToken: cfg.WorkerBridgeToken,
		HubWSURL:    resolvedHubWSURL,
		IdleTTL:     workerIdleTTL,
		Logger:      logger,
	}, authStore, h)
	workerMgr.Start(ctx)
	workerHandler := workers.NewHandler(workerMgr, authStore)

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
		workerMgr.Close()
		cleanupOnErr()
		return nil, fmt.Errorf("initialize chat extension: %w", err)
	}
	chatHandler := chat.NewHandler(chatMgr, authStore)

	limiterCfg := auth.DefaultPairRateLimiterConfig()
	limiterCfg.TrustPrivateProxy = cfg.TrustProxy
	pairLimiter := auth.NewIPRateLimiter(limiterCfg)

	handler := NewHTTPHandler(authStore, h, cfg.Version, acpdBridge, pairLimiter, HTTPHandlerOptions{
		AdminHandler:    adminHandler,
		CredentialsSvc:  credsSvc,
		WorkerManager:   workerMgr,
		WorkerHandler:   workerHandler,
		DirectRegistry:  directRegistry,
		ChatManager:     chatMgr,
		ChatHandler:     chatHandler,
		Telemetry:       tel,
		EnableDocs:      cfg.EnableDocs,
		APIBaseURL:      cfg.APIBaseURL,
		VaultConfigured: credsSvc.VaultConfigured(),
		AllowedOrigins:  ParseOriginAllowlist(cfg.CORSAllowedOrigins),
		IrohAccessToken: cfg.IrohAccessToken,
	})

	return &Assembly{
		Handler:         handler,
		AuthStore:       authStore,
		Hub:             h,
		ACPDBridge:      acpdBridge,
		Telemetry:       tel,
		BackendStore:    backendStore,
		WorkerManager:   workerMgr,
		VaultConfigured: credsSvc.VaultConfigured(),
	}, nil
}

// Close tears down all assembled server resources cleanly.
func (a *Assembly) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	if a.ACPDBridge != nil {
		a.ACPDBridge.Close()
	}
	if a.Hub != nil {
		a.Hub.Close()
	}
	if a.WorkerManager != nil {
		a.WorkerManager.Close()
	}
	var errs []error
	if a.BackendStore != nil {
		if err := a.BackendStore.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if a.Telemetry != nil {
		if err := a.Telemetry.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// OpenStorageBackend opens the configured db.Store implementation (file or sqlite).
func OpenStorageBackend(ctx context.Context, driver, dataDir, sqlitePath string) (db.Store, error) {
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

// ExportSnapshot exports CanonicalSnapshot JSON to outputPath (or '-' for stdout).
func ExportSnapshot(ctx context.Context, src db.Store, outputPath string) error {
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

// ImportSnapshot imports CanonicalSnapshot JSON from inputPath into dst.
func ImportSnapshot(ctx context.Context, dst db.Store, inputPath string) error {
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

// ShouldMintStartupPairingCode reports whether startup should mint a pairing code.
func ShouldMintStartupPairingCode(authStore *auth.Store, pair, pairIfEmpty bool) bool {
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

// HTTPHandlerOptions configures optional extension route handlers and middleware on the HTTP front door.
type HTTPHandlerOptions struct {
	AdminHandler    *auth.AdminHandler
	CredentialsSvc  *credentials.Service
	WorkerManager   *workers.Manager
	WorkerHandler   *workers.Handler
	DirectRegistry  *direct.Registry
	ChatManager     *chat.Manager
	ChatHandler     *chat.Handler
	Telemetry       *o11y.Telemetry
	EnableDocs      bool
	APIBaseURL      string
	VaultConfigured bool
	AllowedOrigins  map[string]struct{}
	IrohAccessToken string
}

type routeMux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// NewHTTPHandler mounts all Core and Extension HTTP/WebSocket routes onto a root http.Handler.
func NewHTTPHandler(
	authStore *auth.Store,
	h *hub.Hub,
	serverVersion string,
	acpdBridge *acpdsidecar.Bridge,
	pairLimiter *auth.IPRateLimiter,
	opts ...HTTPHandlerOptions,
) http.Handler {
	var cfg HTTPHandlerOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}
	mux := http.NewServeMux()
	registerHTTPRoutes(mux, authStore, h, serverVersion, acpdBridge, pairLimiter, cfg)

	var root http.Handler = mux
	if cfg.Telemetry != nil {
		root = cfg.Telemetry.HTTPMiddleware(root)
	}
	return withCORS(root, cfg.AllowedOrigins)
}

func registerHTTPRoutes(
	mux routeMux,
	authStore *auth.Store,
	h *hub.Hub,
	serverVersion string,
	acpdBridge *acpdsidecar.Bridge,
	pairLimiter *auth.IPRateLimiter,
	cfg HTTPHandlerOptions,
) {
	requireAuth := auth.RequireBearer(authStore)
	if pairLimiter == nil {
		pairLimiter = auth.NewIPRateLimiter(auth.DefaultPairRateLimiterConfig())
	}

	if cfg.EnableDocs {
		docs.RegisterDocsRoutes(mux, cfg.APIBaseURL)
	}
	if cfg.AdminHandler != nil {
		cfg.AdminHandler.RegisterRoutes(mux, requireAuth)
	}
	if cfg.CredentialsSvc != nil {
		cfg.CredentialsSvc.RegisterRoutes(mux, requireAuth)
	}
	if cfg.WorkerHandler != nil {
		cfg.WorkerHandler.RegisterRoutes(mux, requireAuth)
	}
	if cfg.ChatHandler != nil {
		cfg.ChatHandler.RegisterRoutes(mux, requireAuth)
	}

	mux.Handle("/internal/iroh-access", auth.NewIrohAccessHandler(authStore.Backend(), cfg.IrohAccessToken))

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
		resp["vaultConfigured"] = cfg.VaultConfigured
		if cfg.WorkerManager != nil {
			resp["workerLauncher"] = cfg.WorkerManager.Status()
		}
		if cfg.DirectRegistry != nil {
			directStatus := map[string]any{
				"providers":          cfg.DirectRegistry.SupportedProviders(),
				"defaultGeminiModel": direct.DefaultGeminiModel,
			}
			if cfg.ChatManager != nil {
				directStatus["persistent"] = cfg.ChatManager.Persistent()
			}
			resp["directLLM"] = directStatus
		}
		if acpdBridge != nil {
			resp["acpdBackend"] = acpdBridge.Status()
		}
		if cfg.Telemetry != nil {
			resp["observability"] = cfg.Telemetry.Status()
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

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
