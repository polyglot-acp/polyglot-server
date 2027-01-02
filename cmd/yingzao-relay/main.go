package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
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
	listenAddr := flag.String("listen", envOrDefault("YINGZAO_RELAY_LISTEN", ":8443"), "TLS listen address (e.g. :8443)")
	hostToken := flag.String("host-token", os.Getenv("YINGZAO_RELAY_HOST_TOKEN"), "Bearer token for Desktop Host (auto-generated if empty)")
	mirrorToken := flag.String("mirror-token", os.Getenv("YINGZAO_RELAY_MIRROR_TOKEN"), "Bearer token for Mobile Mirror (auto-generated if empty)")
	certPath := flag.String("cert", os.Getenv("YINGZAO_RELAY_CERT"), "Optional TLS certificate PEM path")
	keyPath := flag.String("key", os.Getenv("YINGZAO_RELAY_KEY"), "Optional TLS private key PEM path")
	allowedCSV := flag.String("allowed-sessions", os.Getenv("YINGZAO_RELAY_ALLOWED_SESSIONS"), "Optional comma-separated session ID allowlist")
	flag.Parse()

	logger := log.New(os.Stderr, "[yingzao-relay] ", log.LstdFlags)

	generatedHost := false
	if strings.TrimSpace(*hostToken) == "" {
		tok, err := randomHexToken(24)
		if err != nil {
			logger.Fatalf("generate host token: %v", err)
		}
		*hostToken = tok
		generatedHost = true
	}
	generatedMirror := false
	if strings.TrimSpace(*mirrorToken) == "" {
		tok, err := randomHexToken(24)
		if err != nil {
			logger.Fatalf("generate mirror token: %v", err)
		}
		*mirrorToken = tok
		generatedMirror = true
	}

	tlsCfg, fingerprint, lanIPs, err := relay.LoadOrGenerateTLSConfig(*certPath, *keyPath)
	if err != nil {
		logger.Fatalf("TLS setup failed: %v", err)
	}

	var allowed []string
	for _, raw := range strings.Split(*allowedCSV, ",") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			allowed = append(allowed, trimmed)
		}
	}

	srv, err := relay.NewServer(relay.Config{
		HostToken:       *hostToken,
		MirrorToken:     *mirrorToken,
		AllowedSessions: allowed,
		Logger:          logger,
	})
	if err != nil {
		logger.Fatalf("relay init failed: %v", err)
	}

	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := tls.Listen("tcp", *listenAddr, tlsCfg)
	if err != nil {
		logger.Fatalf("listen %s: %v", *listenAddr, err)
	}

	fmt.Printf("Yingzao LAN Relay listening on %s\n", ln.Addr().String())
	fmt.Printf("  Cert SHA-256 : %s\n", fingerprint)
	if len(lanIPs) > 0 {
		for _, ip := range lanIPs {
			fmt.Printf("  LAN WSS URL  : wss://%s%s/ws\n", ip, portSuffix(*listenAddr))
		}
	}
	fmt.Printf("  Local WSS URL: wss://127.0.0.1%s/ws\n", portSuffix(*listenAddr))
	if generatedHost {
		fmt.Printf("  Host Token   : %s (ephemeral)\n", *hostToken)
	}
	if generatedMirror {
		fmt.Printf("  Mirror Token : %s (ephemeral)\n", *mirrorToken)
	}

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
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Fatalf("serve error: %v", serveErr)
		}
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func randomHexToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func portSuffix(listenAddr string) string {
	if idx := strings.LastIndex(listenAddr, ":"); idx >= 0 {
		return listenAddr[idx:]
	}
	return ":8443"
}
