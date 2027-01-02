package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/polyglot-acp/polyglot-server-yingzao/internal/relay"
)

func main() {
	// Never pass secret environment values as flag defaults (flag.PrintDefaults
	// prints defaults on --help or flag parse errors). Read env fallbacks only
	// after flag.Parse().
	listenFlag := flag.String("listen", "", "TLS listen address, default :8443 (env: YINGZAO_RELAY_LISTEN)")
	hostTokenFlag := flag.String("host-token", "", "Bearer token for Desktop Host (env: YINGZAO_RELAY_HOST_TOKEN)")
	mirrorTokenFlag := flag.String("mirror-token", "", "Bearer token for Mobile Mirror (env: YINGZAO_RELAY_MIRROR_TOKEN)")
	certFlag := flag.String("cert", "", "Optional TLS certificate PEM path (env: YINGZAO_RELAY_CERT)")
	keyFlag := flag.String("key", "", "Optional TLS private key PEM path (env: YINGZAO_RELAY_KEY)")
	allowedFlag := flag.String("allowed-sessions", "", "Optional comma-separated session ID allowlist (env: YINGZAO_RELAY_ALLOWED_SESSIONS)")
	flag.Parse()

	logger := log.New(os.Stderr, "[yingzao-relay] ", log.LstdFlags)

	listenAddr := firstNonEmpty(*listenFlag, os.Getenv("YINGZAO_RELAY_LISTEN"), ":8443")
	hostToken := firstNonEmpty(*hostTokenFlag, os.Getenv("YINGZAO_RELAY_HOST_TOKEN"))
	mirrorToken := firstNonEmpty(*mirrorTokenFlag, os.Getenv("YINGZAO_RELAY_MIRROR_TOKEN"))
	certPath := firstNonEmpty(*certFlag, os.Getenv("YINGZAO_RELAY_CERT"))
	keyPath := firstNonEmpty(*keyFlag, os.Getenv("YINGZAO_RELAY_KEY"))
	allowedCSV := firstNonEmpty(*allowedFlag, os.Getenv("YINGZAO_RELAY_ALLOWED_SESSIONS"))

	if hostToken == "" || mirrorToken == "" {
		logger.Fatalf("missing required tokens: set YINGZAO_RELAY_HOST_TOKEN and YINGZAO_RELAY_MIRROR_TOKEN (or pass --host-token and --mirror-token)")
	}

	tlsCfg, fingerprint, lanIPs, err := relay.LoadOrGenerateTLSConfig(certPath, keyPath)
	if err != nil {
		logger.Fatalf("TLS setup failed: %v", err)
	}

	var allowed []string
	for _, raw := range strings.Split(allowedCSV, ",") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			allowed = append(allowed, trimmed)
		}
	}

	srv, err := relay.NewServer(relay.Config{
		HostToken:       hostToken,
		MirrorToken:     mirrorToken,
		AllowedSessions: allowed,
		Logger:          logger,
	})
	if err != nil {
		logger.Fatalf("relay init failed: %v", err)
	}

	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := tls.Listen("tcp", listenAddr, tlsCfg)
	if err != nil {
		logger.Fatalf("listen %s: %v", listenAddr, err)
	}

	fmt.Printf("Yingzao LAN Relay listening on %s\n", ln.Addr().String())
	fmt.Printf("  Cert SHA-256 : %s\n", fingerprint)
	if len(lanIPs) > 0 {
		for _, ip := range lanIPs {
			fmt.Printf("  LAN WSS URL  : wss://%s%s/ws\n", ip, portSuffix(listenAddr))
		}
	}
	fmt.Printf("  Local WSS URL: wss://127.0.0.1%s/ws\n", portSuffix(listenAddr))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		// Close hijacked WebSocket peers explicitly alongside HTTP shutdown.
		srv.CloseAll()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Fatalf("serve error: %v", serveErr)
		}
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func portSuffix(listenAddr string) string {
	if idx := strings.LastIndex(listenAddr, ":"); idx >= 0 {
		return listenAddr[idx:]
	}
	return ":8443"
}
