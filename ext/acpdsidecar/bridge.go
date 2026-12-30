package acpdsidecar

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
)

// Config configures how polyglot-server connects to (and optionally supervises)
// a local Rust polyglot-acpd acpdsidecar.
type Config struct {
	// UDSPath is the AF_UNIX socket path spoken by polyglot-acpd.
	// Preferred over WSURL when set (or auto-derived under DataDir when BinaryPath is set).
	UDSPath string
	// WSURL is an optional loopback WebSocket fallback URL (e.g. ws://127.0.0.1:4789).
	WSURL string
	// BinaryPath, when non-empty, enables managed sidecar mode where polyglot-server
	// automatically spawns, supervises, and tears down polyglot-acpd over UDS.
	BinaryPath string
	// ProvidersDir is forwarded as --providers-dir when BinaryPath is set.
	ProvidersDir string
	// DataDir stores SQLite WAL state and default acpd.sock when BinaryPath is set.
	DataDir string
	// NodeID announced by a managed polyglot-acpd process (default "acpd-server").
	NodeID string
	// NodeName announced by a managed polyglot-acpd process.
	NodeName string
	// Logger for bridge and sidecar lifecycle diagnostics.
	Logger *slog.Logger
	// MaxFrameBytes optionally overrides the per-frame read limit (default 16 MiB).
	MaxFrameBytes int64
	// BackoffResetDelay optionally overrides the minimum stable connection duration
	// required alongside confirmed business progress before refilling backoff (default 60s).
	BackoffResetDelay time.Duration
	// NowFunc optionally overrides the clock used for stability checks (for tests).
	NowFunc func() time.Time
	// SleepFunc optionally overrides reconnect backoff sleeping (primarily for deterministic tests).
	SleepFunc func(ctx context.Context, d time.Duration) bool
}

// Enabled reports whether either external UDS/WS or managed sidecar mode is configured.
func (c Config) Enabled() bool {
	return strings.TrimSpace(c.UDSPath) != "" ||
		strings.TrimSpace(c.WSURL) != "" ||
		strings.TrimSpace(c.BinaryPath) != ""
}

// Status captures the live state of the local polyglot-acpd backend bridge for /v1/health.
type Status struct {
	Enabled    bool   `json:"enabled"`
	Mode       string `json:"mode,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Connected  bool   `json:"connected"`
	ManagedPID int    `json:"managedPid,omitempty"`
	LastError  string `json:"lastError,omitempty"`
}

// Bridge connects a local polyglot-acpd daemon into the Hub as a trusted Node peer
// (using UDS by default or loopback WS fallback) and optionally supervises the child process.
type Bridge struct {
	cfg    Config
	hub    *hub.Hub
	logger *slog.Logger
	device auth.DeviceRecord

	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.RWMutex
	status Status
}

// NewBridge constructs an idle Bridge bound to h. Call Start(ctx) to launch loops.
func NewBridge(cfg Config, h *hub.Hub) *Bridge {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if strings.TrimSpace(cfg.NodeID) == "" {
		cfg.NodeID = "acpd-server"
	}
	if strings.TrimSpace(cfg.NodeName) == "" {
		cfg.NodeName = "Server ACP Daemon"
	}
	// Derive a default UDS socket path in DataDir (falling back to TempDir if too long for AF_UNIX sun_path).
	if strings.TrimSpace(cfg.BinaryPath) != "" &&
		strings.TrimSpace(cfg.UDSPath) == "" &&
		strings.TrimSpace(cfg.WSURL) == "" {
		baseDir := strings.TrimSpace(cfg.DataDir)
		if baseDir == "" {
			baseDir = os.TempDir()
		}
		candidate := filepath.Join(baseDir, "acpd.sock")
		if len(candidate) >= 100 {
			candidate = filepath.Join(os.TempDir(), fmt.Sprintf("acpd-%d.sock", os.Getpid()))
		}
		cfg.UDSPath = candidate
	}

	mode, endpoint := resolveModeAndEndpoint(cfg)
	dev := auth.DeviceRecord{
		ID:        "acpd_" + cfg.NodeID,
		Name:      cfg.NodeName,
		Role:      auth.RoleNode,
		CreatedAt: time.Now().UTC(),
	}

	return &Bridge{
		cfg:    cfg,
		hub:    h,
		logger: logger,
		device: dev,
		status: Status{
			Enabled:  cfg.Enabled(),
			Mode:     mode,
			Endpoint: endpoint,
		},
	}
}

// Status returns a snapshot of the bridge's current connectivity and sidecar state.
func (b *Bridge) Status() Status {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.status
}

// Start launches the optional sidecar supervisor and the reconnecting UDS/WS client loop.
func (b *Bridge) Start(parentCtx context.Context) error {
	if !b.cfg.Enabled() {
		return nil
	}
	ctx, cancel := context.WithCancel(parentCtx)
	b.cancel = cancel

	if strings.TrimSpace(b.cfg.BinaryPath) != "" {
		if b.cfg.UDSPath != "" {
			if err := os.MkdirAll(filepath.Dir(b.cfg.UDSPath), 0o755); err != nil {
				cancel()
				return fmt.Errorf("create UDS directory: %w", err)
			}
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			b.superviseProcessLoop(ctx)
		}()
	}

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.connectLoop(ctx)
	}()

	return nil
}

// Close stops the bridge, disconnects any active UDS/WS session, and terminates any managed child.
func (b *Bridge) Close() {
	if b.cancel != nil {
		b.cancel()
	}
	b.wg.Wait()
}

func (b *Bridge) superviseProcessLoop(ctx context.Context) {
	backoff := 200 * time.Millisecond
	const maxBackoff = 5 * time.Second

	for ctx.Err() == nil {
		args := b.buildDaemonArgs()
		cmd := exec.CommandContext(ctx, b.cfg.BinaryPath, args...)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		// Hold an open stdin pipe while polyglot-server lives. Paired with --exit-on-stdin-eof,
		// even an abrupt crash (SIGKILL / TerminateProcess) closes the pipe and terminates acpd cleanly.
		stdinPipe, pipeErr := cmd.StdinPipe()
		if pipeErr != nil {
			b.setError(fmt.Sprintf("stdin pipe for polyglot-acpd: %v", pipeErr))
			if !sleepWithContext(ctx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, maxBackoff)
			continue
		}

		if err := cmd.Start(); err != nil {
			_ = stdinPipe.Close()
			b.setError(fmt.Sprintf("start polyglot-acpd: %v", err))
			b.logger.Warn("failed to spawn managed polyglot-acpd", "bin", b.cfg.BinaryPath, "err", err)
			if !sleepWithContext(ctx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, maxBackoff)
			continue
		}

		pid := cmd.Process.Pid
		b.setManagedPID(pid)
		b.logger.Info("spawned managed polyglot-acpd sidecar", "pid", pid, "args", args)
		startedAt := time.Now()

		// Close stdinPipe immediately when ctx cancels so acpd performs graceful WAL checkpoint & exit.
		stopStdin := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				_ = stdinPipe.Close()
			case <-stopStdin:
			}
		}()

		err := cmd.Wait()
		close(stopStdin)
		_ = stdinPipe.Close()
		b.setManagedPID(0)
		if ctx.Err() != nil {
			return
		}
		if time.Since(startedAt) > 10*time.Second {
			backoff = 200 * time.Millisecond
		}
		if err != nil {
			b.setError(fmt.Sprintf("polyglot-acpd exited: %v", err))
			b.logger.Warn("managed polyglot-acpd exited; restarting", "pid", pid, "err", err, "backoff", backoff)
		} else {
			b.logger.Info("managed polyglot-acpd exited cleanly; restarting", "pid", pid, "backoff", backoff)
		}
		if !sleepWithContext(ctx, backoff) {
			return
		}
		backoff = minDuration(backoff*2, maxBackoff)
	}
}

func (b *Bridge) buildDaemonArgs() []string {
	args := []string{
		"--node-id", b.cfg.NodeID,
		"--node-name", b.cfg.NodeName,
		"--exit-on-stdin-eof",
	}
	if uds := strings.TrimSpace(b.cfg.UDSPath); uds != "" {
		args = append(args, "--listen-uds", uds)
	} else if ws := strings.TrimSpace(b.cfg.WSURL); ws != "" {
		addr := strings.TrimPrefix(strings.TrimPrefix(ws, "ws://"), "wss://")
		if idx := strings.IndexByte(addr, '/'); idx >= 0 {
			addr = addr[:idx]
		}
		args = append(args, "--listen-ws", addr)
	}
	if dir := strings.TrimSpace(b.cfg.ProvidersDir); dir != "" {
		args = append(args, "--providers-dir", dir)
	}
	if dataDir := strings.TrimSpace(b.cfg.DataDir); dataDir != "" {
		args = append(args, "--data-dir", dataDir)
	}
	return args
}

const defaultReconnectBackoffResetDelay = 60 * time.Second

func (b *Bridge) now() time.Time {
	if b.cfg.NowFunc != nil {
		return b.cfg.NowFunc()
	}
	return time.Now()
}

func (b *Bridge) backoffResetDelay() time.Duration {
	if b.cfg.BackoffResetDelay > 0 {
		return b.cfg.BackoffResetDelay
	}
	return defaultReconnectBackoffResetDelay
}

func (b *Bridge) sleep(ctx context.Context, d time.Duration) bool {
	if b.cfg.SleepFunc != nil {
		return b.cfg.SleepFunc(ctx, d)
	}
	return sleepWithContext(ctx, d)
}

func (b *Bridge) connectLoop(ctx context.Context) {
	const initialBackoff = 100 * time.Millisecond
	const maxBackoff = 5 * time.Second
	// Long-lived sidecar bridge keeps reconnecting to the local acpd process,
	// with exponential backoff that only refills when confirmed business progress
	// occurred AND the connection stayed stably open >= 60s without read-limit errors.
	backoff := initialBackoff

	for ctx.Err() == nil {
		dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		transport, endpoint, err := b.dialOnce(dialCtx)
		cancel()

		if err != nil {
			b.setDisconnected(err.Error())
			if !errors.Is(err, context.Canceled) {
				b.logger.Debug("acpd backend dial attempt failed", "endpoint", endpoint, "err", err)
			}
			if !b.sleep(ctx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, maxBackoff)
			continue
		}

		connectedAt := b.now()
		b.setConnected(endpoint)
		b.logger.Info("connected to polyglot-acpd backend", "endpoint", endpoint, "nodeId", b.cfg.NodeID)

		// ServeTransportWithOutcome blocks until the connection drops or ctx cancels.
		outcome := b.hub.ServeTransportWithOutcome(ctx, transport, b.device)
		if ctx.Err() != nil {
			b.setDisconnected("disconnected")
			return
		}
		stableFor := b.now().Sub(connectedAt)

		if outcome.ReadLimitExceeded {
			// Local read limit exceeded (UDS or WS SetReadLimit) or peer 1009:
			// never reset backoff even if earlier business traffic succeeded.
			reason := "frame size limit exceeded"
			if outcome.Err != nil {
				reason = fmt.Sprintf("frame size limit exceeded: %v", outcome.Err)
			}
			b.setDisconnected(reason)
			b.logger.Warn("polyglot-acpd backend exceeded frame size limit; backing off before reconnect",
				"endpoint", endpoint,
				"nodeId", b.cfg.NodeID,
				"backoff", backoff,
				"err", outcome.Err,
			)
		} else if outcome.HadBusinessProgress && stableFor >= b.backoffResetDelay() {
			// Refill backoff only after confirmed non-auto-resubscribe business progress
			// AND >= 60s stable connection uptime (matching polyglot_core).
			backoff = initialBackoff
			b.setDisconnected("disconnected")
			b.logger.Warn("lost connection to polyglot-acpd backend; reconnecting", "endpoint", endpoint, "backoff", backoff)
		} else {
			b.setDisconnected("disconnected without stable business progress")
			b.logger.Warn("lost connection to polyglot-acpd backend without stable business progress; backing off",
				"endpoint", endpoint,
				"nodeId", b.cfg.NodeID,
				"hadBusinessProgress", outcome.HadBusinessProgress,
				"stableFor", stableFor,
				"backoff", backoff,
				"err", outcome.Err,
			)
		}

		if !b.sleep(ctx, backoff) {
			return
		}
		backoff = minDuration(backoff*2, maxBackoff)
	}
}

func (b *Bridge) dialOnce(ctx context.Context) (hub.FrameTransport, string, error) {
	maxBytes := b.cfg.MaxFrameBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxFrameBytes
	}
	if uds := strings.TrimSpace(b.cfg.UDSPath); uds != "" {
		tr, err := DialUDS(ctx, uds, maxBytes)
		if err == nil {
			return tr, "unix://" + uds, nil
		}
		if ws := strings.TrimSpace(b.cfg.WSURL); ws != "" {
			if wsTr, wsErr := DialWS(ctx, ws, maxBytes); wsErr == nil {
				return wsTr, ws, nil
			}
		}
		return nil, "unix://" + uds, err
	}
	ws := strings.TrimSpace(b.cfg.WSURL)
	tr, err := DialWS(ctx, ws, maxBytes)
	return tr, ws, err
}

func (b *Bridge) setConnected(endpoint string) {
	b.mu.Lock()
	b.status.Connected = true
	b.status.Endpoint = endpoint
	b.status.LastError = ""
	b.mu.Unlock()
}

func (b *Bridge) setDisconnected(errMsg string) {
	b.mu.Lock()
	b.status.Connected = false
	if errMsg != "" {
		b.status.LastError = errMsg
	}
	b.mu.Unlock()
}

func (b *Bridge) setError(errMsg string) {
	b.mu.Lock()
	b.status.LastError = errMsg
	b.mu.Unlock()
}

func (b *Bridge) setManagedPID(pid int) {
	b.mu.Lock()
	b.status.ManagedPID = pid
	b.mu.Unlock()
}

func resolveModeAndEndpoint(cfg Config) (string, string) {
	managed := strings.TrimSpace(cfg.BinaryPath) != ""
	if uds := strings.TrimSpace(cfg.UDSPath); uds != "" {
		if managed {
			return "managed_uds", "unix://" + uds
		}
		return "uds", "unix://" + uds
	}
	if ws := strings.TrimSpace(cfg.WSURL); ws != "" {
		if managed {
			return "managed_ws", ws
		}
		return "ws", ws
	}
	return "disabled", ""
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
