package auth

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultPairRateLimitBurst allows brief human retries while throttling brute-force probes.
	DefaultPairRateLimitBurst = 10
	// DefaultPairRateLimitWindow refills DefaultPairRateLimitBurst tokens over this window (10/min).
	DefaultPairRateLimitWindow = time.Minute
	defaultMaxTrackedClients   = 10000
	defaultBucketIdleTTL       = 15 * time.Minute
)

// RateLimiterConfig tunes per-IP token-bucket rate limiting.
type RateLimiterConfig struct {
	Burst             int
	RefillPerSecond   float64
	MaxTrackedClients int
	IdleTTL           time.Duration
	TrustPrivateProxy bool
	Now               func() time.Time
}

// DefaultPairRateLimiterConfig returns pragmatic defaults for POST /v1/pair behind Caddy.
func DefaultPairRateLimiterConfig() RateLimiterConfig {
	return RateLimiterConfig{
		Burst:             DefaultPairRateLimitBurst,
		RefillPerSecond:   float64(DefaultPairRateLimitBurst) / DefaultPairRateLimitWindow.Seconds(),
		MaxTrackedClients: defaultMaxTrackedClients,
		IdleTTL:           defaultBucketIdleTTL,
		TrustPrivateProxy: true,
		Now:               func() time.Time { return time.Now().UTC() },
	}
}

type tokenBucket struct {
	tokens   float64
	lastTick time.Time
}

// IPRateLimiter enforces bounded-memory per-IP token-bucket rate limiting.
type IPRateLimiter struct {
	mu                sync.Mutex
	burst             float64
	refillPerSecond   float64
	maxTrackedClients int
	idleTTL           time.Duration
	trustPrivateProxy bool
	now               func() time.Time
	buckets           map[string]*tokenBucket
}

// NewIPRateLimiter constructs a new IPRateLimiter from cfg (filling zero fields with safe defaults).
func NewIPRateLimiter(cfg RateLimiterConfig) *IPRateLimiter {
	def := DefaultPairRateLimiterConfig()
	if cfg.Burst <= 0 {
		cfg.Burst = def.Burst
	}
	if cfg.RefillPerSecond <= 0 {
		cfg.RefillPerSecond = def.RefillPerSecond
	}
	if cfg.MaxTrackedClients <= 0 {
		cfg.MaxTrackedClients = def.MaxTrackedClients
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = def.IdleTTL
	}
	if cfg.Now == nil {
		cfg.Now = def.Now
	}
	return &IPRateLimiter{
		burst:             float64(cfg.Burst),
		refillPerSecond:   cfg.RefillPerSecond,
		maxTrackedClients: cfg.MaxTrackedClients,
		idleTTL:           cfg.IdleTTL,
		trustPrivateProxy: cfg.TrustPrivateProxy,
		now:               cfg.Now,
		buckets:           make(map[string]*tokenBucket),
	}
}

// Allow consumes one token for key, returning (true, 0) when allowed or (false, retryAfter) when throttled.
func (l *IPRateLimiter) Allow(key string) (bool, time.Duration) {
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxTrackedClients {
			l.evictStaleLocked(now)
		}
		if len(l.buckets) >= l.maxTrackedClients {
			l.evictOldestLocked()
		}
		b = &tokenBucket{
			tokens:   l.burst,
			lastTick: now,
		}
		l.buckets[key] = b
	} else {
		elapsed := now.Sub(b.lastTick).Seconds()
		if elapsed > 0 {
			b.tokens = math.Min(l.burst, b.tokens+elapsed*l.refillPerSecond)
			b.lastTick = now
		}
	}

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	missing := 1.0 - b.tokens
	waitSeconds := missing / l.refillPerSecond
	retryAfter := time.Duration(math.Ceil(waitSeconds)) * time.Second
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

// Middleware wraps next with per-client-IP token-bucket rate limiting.
func (l *IPRateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := ClientIP(r, l.trustPrivateProxy)
		if allowed, retryAfter := l.Allow(ip); !allowed {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    false,
				"error": "Too many pairing attempts; try again later",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (l *IPRateLimiter) evictStaleLocked(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.lastTick) >= l.idleTTL {
			delete(l.buckets, k)
		}
	}
}

func (l *IPRateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range l.buckets {
		if first || b.lastTick.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastTick
			first = false
		}
	}
	if !first {
		delete(l.buckets, oldestKey)
	}
}

// ClientIP resolves the caller IP safely behind trusted reverse proxies.
// X-Forwarded-For is honored (right-most non-private hop) ONLY when RemoteAddr
// originates from loopback or RFC1918/ULA private networks; direct public connections
// always use RemoteAddr so callers cannot spoof X-Forwarded-For to bypass rate limits.
func ClientIP(r *http.Request, trustPrivateProxy bool) string {
	remoteHost := extractHost(r.RemoteAddr)
	remoteAddr, err := netip.ParseAddr(remoteHost)
	if err != nil {
		return remoteHost
	}
	remoteAddr = remoteAddr.Unmap()

	if !trustPrivateProxy || !isTrustedProxyAddr(remoteAddr) {
		return remoteAddr.String()
	}

	xff := r.Header.Get("X-Forwarded-For")
	if strings.TrimSpace(xff) == "" {
		return remoteAddr.String()
	}

	parts := strings.Split(xff, ",")
	var fallback netip.Addr
	for i := len(parts) - 1; i >= 0; i-- {
		candidateStr := strings.TrimSpace(parts[i])
		if candidateStr == "" {
			continue
		}
		addr, parseErr := netip.ParseAddr(candidateStr)
		if parseErr != nil {
			continue
		}
		addr = addr.Unmap()
		if !fallback.IsValid() {
			fallback = addr
		}
		if !isTrustedProxyAddr(addr) {
			return addr.String()
		}
	}

	if fallback.IsValid() {
		return fallback.String()
	}
	return remoteAddr.String()
}

func extractHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func isTrustedProxyAddr(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}
