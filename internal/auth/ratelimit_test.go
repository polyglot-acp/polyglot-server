package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIPRateLimiterBurstRefillAndEviction(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	limiter := NewIPRateLimiter(RateLimiterConfig{
		Burst:             3,
		RefillPerSecond:   0.5, // 1 token per 2s
		MaxTrackedClients: 2,
		IdleTTL:           time.Minute,
		TrustPrivateProxy: true,
		Now:               func() time.Time { return now },
	})

	for i := 0; i < 3; i++ {
		if ok, _ := limiter.Allow("203.0.113.10"); !ok {
			t.Fatalf("attempt %d should be allowed within burst", i+1)
		}
	}
	if ok, retry := limiter.Allow("203.0.113.10"); ok || retry < 2*time.Second {
		t.Fatalf("expected throttle with >=2s Retry-After, got ok=%v retry=%v", ok, retry)
	}

	// Advance 2s -> 1 token refilled.
	now = now.Add(2 * time.Second)
	if ok, _ := limiter.Allow("203.0.113.10"); !ok {
		t.Fatal("expected token refill after 2s")
	}

	// Bounded map capacity evicts oldest client instead of growing unbounded.
	limiter.Allow("203.0.113.11")
	limiter.Allow("203.0.113.12")
	if len(limiter.buckets) > 2 {
		t.Fatalf("bucket count = %d, exceeds MaxTrackedClients=2", len(limiter.buckets))
	}
}

func TestClientIPProxyTrustAndSpoofingDefense(t *testing.T) {
	t.Parallel()

	// Behind Podman Caddy bridge (10.89.0.2): client spoofs left-most XFF, Caddy appends real IP on right.
	reqProxied := httptest.NewRequest(http.MethodPost, "/v1/pair", nil)
	reqProxied.RemoteAddr = "10.89.0.2:41234"
	reqProxied.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.77")
	if got := ClientIP(reqProxied, true); got != "198.51.100.77" {
		t.Fatalf("ClientIP(proxied) = %q, want right-most real IP 198.51.100.77", got)
	}

	// Direct public connection: MUST ignore spoofed X-Forwarded-For.
	reqDirect := httptest.NewRequest(http.MethodPost, "/v1/pair", nil)
	reqDirect.RemoteAddr = "198.51.100.99:55111"
	reqDirect.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := ClientIP(reqDirect, true); got != "198.51.100.99" {
		t.Fatalf("ClientIP(direct public) = %q, want RemoteAddr 198.51.100.99", got)
	}

	// Middleware returns 429 + Retry-After when exhausted.
	now := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	limiter := NewIPRateLimiter(RateLimiterConfig{
		Burst:             1,
		RefillPerSecond:   0.1,
		TrustPrivateProxy: true,
		Now:               func() time.Time { return now },
	})
	h := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, reqProxied)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("first status = %d, want 201", rec1.Code)
	}

	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, reqProxied)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
}
