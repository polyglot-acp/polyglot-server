package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

type contextKey int

const (
	deviceContextKey contextKey = iota
	workerContextKey
)

// DeviceFromContext returns the authenticated DeviceRecord attached by RequireBearer
// or RequireBearerOrWorker.
func DeviceFromContext(ctx context.Context) (DeviceRecord, bool) {
	rec, ok := ctx.Value(deviceContextKey).(DeviceRecord)
	return rec, ok
}

// WithDevice returns a derived context carrying the authenticated DeviceRecord.
func WithDevice(ctx context.Context, rec DeviceRecord) context.Context {
	return context.WithValue(ctx, deviceContextKey, rec)
}

// WorkerFromContext returns the authenticated WorkerTokenRecord when a request
// authenticated via an ephemeral worker token on /v1/ws.
func WorkerFromContext(ctx context.Context) (WorkerTokenRecord, bool) {
	rec, ok := ctx.Value(workerContextKey).(WorkerTokenRecord)
	return rec, ok
}

// WithWorker returns a derived context carrying the authenticated WorkerTokenRecord.
func WithWorker(ctx context.Context, rec WorkerTokenRecord) context.Context {
	return context.WithValue(ctx, workerContextKey, rec)
}

// ExtractBearerToken parses an HTTP Authorization header of the form "Bearer <token>".
func ExtractBearerToken(headerValue string) (string, bool) {
	trimmed := strings.TrimSpace(headerValue)
	if len(trimmed) < len("Bearer ") {
		return "", false
	}
	prefix := trimmed[:len("Bearer ")]
	if !strings.EqualFold(prefix, "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(trimmed[len("Bearer "):])
	if token == "" {
		return "", false
	}
	return token, true
}

// RequireBearer enforces constant-time Bearer token authentication against persisted devices only.
// Ephemeral worker tokens are unconditionally rejected here so workers can never call REST control APIs.
// Unauthorized requests receive HTTP 401 with `{"ok":false,"error":"Unauthorized"}`.
func RequireBearer(store *Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, ok := ExtractBearerToken(r.Header.Get("Authorization"))
			if !ok {
				writeUnauthorized(w)
				return
			}
			device, valid := store.Authenticate(token)
			if !valid {
				writeUnauthorized(w)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithDevice(r.Context(), device)))
		})
	}
}

// RequireBearerOrWorker accepts a persisted device token, an active ephemeral worker token
// (`pgw_*`), or a single-use short-lived browser WebSocket ticket (`?ticket=pgtkt_*`).
// Use ONLY on /v1/ws so isolated workers and single-use browser upgrade tickets never gain
// access to REST/Admin/Profile endpoints.
func RequireBearerOrWorker(store *Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if token, ok := ExtractBearerToken(r.Header.Get("Authorization")); ok {
				if device, valid := store.Authenticate(token); valid {
					next.ServeHTTP(w, r.WithContext(WithDevice(r.Context(), device)))
					return
				}
				if worker, valid := store.AuthenticateWorker(token); valid {
					ctx := WithWorker(r.Context(), worker)
					ctx = WithDevice(ctx, worker.SyntheticDevice())
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				writeUnauthorized(w)
				return
			}
			if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
				if device, valid := store.ConsumeWSTicket(ticket); valid {
					next.ServeHTTP(w, r.WithContext(WithDevice(r.Context(), device)))
					return
				}
			}
			writeUnauthorized(w)
		})
	}
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="polyglot-server"`)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    false,
		"error": "Unauthorized",
	})
}
