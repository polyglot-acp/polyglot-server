package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/backend"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "0.1.0-dev"

type pairRequest struct {
	Code        string `json:"code"`
	PairingCode string `json:"pairingCode"`
	DeviceName  string `json:"deviceName"`
	Name        string `json:"name"`
	Role        string `json:"role"`
}

type mintPairingCodeRequest struct {
	TTLSeconds int    `json:"ttlSeconds"`
	Label      string `json:"label"`
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "TCP listen address (loopback by default)")
	dataDir := flag.String("data-dir", defaultDataDir(), "Directory for persisted device tokens and server state")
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
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	store, err := auth.Open(*dataDir)
	if err != nil {
		logger.Error("failed to initialize auth store", "dataDir", *dataDir, "err", err)
		os.Exit(1)
	}

	if shouldMintStartupPairingCode(store, *pair, *pairIfEmpty) {
		label := "startup"
		if !*pair && *pairIfEmpty {
			label = "bootstrap"
		}
		code, err := store.GeneratePairingCode(*pairTTL, label)
		if err != nil {
			logger.Error("failed to generate pairing code", "err", err)
			os.Exit(1)
		}
		fmt.Printf("Polyglot pairing code: %s (expires %s)\n", code.Code, code.ExpiresAt.Format(time.RFC3339))
		fmt.Printf("Redeem via: POST http://%s/v1/pair {\"pairingCode\":%q,\"deviceName\":\"My Device\",\"role\":\"dual\"}\n", *addr, code.Code)
	}

	opts := []hub.Option{hub.WithLogger(logger)}
	if *devLatency > 0 {
		logger.Warn("dev latency injection enabled", "rtt", devLatency.String())
		opts = append(opts, hub.WithDevLatency(*devLatency))
	}
	h := hub.New(opts...)
	acpdBridge := backend.NewBridge(backend.Config{
		UDSPath:      *acpdUDS,
		WSURL:        *acpdWS,
		BinaryPath:   *acpdBin,
		ProvidersDir: *acpdProvidersDir,
		DataDir:      *dataDir,
		NodeID:       *acpdNodeID,
		NodeName:     *acpdNodeName,
		Logger:       logger,
	}, h)
	handler := newHTTPHandler(store, h, version, acpdBridge)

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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := acpdBridge.Start(ctx); err != nil {
		logger.Error("failed to start polyglot-acpd backend bridge", "err", err)
		os.Exit(1)
	}
	defer acpdBridge.Close()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("polyglot-server listening",
			"addr", ln.Addr().String(),
			"dataDir", *dataDir,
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

func newHTTPHandler(store *auth.Store, h *hub.Hub, serverVersion string, acpdBridge *backend.Bridge) http.Handler {
	mux := http.NewServeMux()
	requireAuth := auth.RequireBearer(store)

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
		if acpdBridge != nil {
			resp["acpdBackend"] = acpdBridge.Status()
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/v1/pair", func(w http.ResponseWriter, r *http.Request) {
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

		device, token, err := store.RedeemPairingCode(code, deviceName, req.Role)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrInvalidPairingCode):
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"ok":    false,
					"error": err.Error(),
				})
			case errors.Is(err, auth.ErrInvalidRole):
				writeJSON(w, http.StatusBadRequest, map[string]any{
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

		writeJSON(w, http.StatusCreated, map[string]any{
			"ok":         true,
			"deviceId":   device.ID,
			"deviceName": device.Name,
			"role":       device.Role,
			"token":      token,
			"issuedAt":   device.CreatedAt.UTC().Format(time.RFC3339),
		})
	})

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
		if label == "" {
			if device, ok := auth.DeviceFromContext(r.Context()); ok && strings.TrimSpace(device.Name) != "" {
				label = "issued-by:" + device.Name
			}
		}
		code, err := store.GeneratePairingCode(ttl, label)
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
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"protocolVersion": protocol.ProtocolVersion,
			"nodes":           h.ListNodes(),
		})
	})))

	mux.Handle("/v1/ws", requireAuth(http.HandlerFunc(h.ServeWS)))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("Unknown route: %s", r.URL.Path),
		})
	})

	return mux
}

func shouldMintStartupPairingCode(store *auth.Store, pair, pairIfEmpty bool) bool {
	if pair {
		return true
	}
	if !pairIfEmpty || store == nil {
		return false
	}
	for _, dev := range store.ListDevices() {
		if !dev.IsRevoked() {
			return false
		}
	}
	return true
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
