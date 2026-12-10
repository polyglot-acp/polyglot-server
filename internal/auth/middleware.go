package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

type contextKey int

const deviceContextKey contextKey = iota

// DeviceFromContext returns the authenticated DeviceRecord attached by RequireBearer.
func DeviceFromContext(ctx context.Context) (DeviceRecord, bool) {
	rec, ok := ctx.Value(deviceContextKey).(DeviceRecord)
	return rec, ok
}

// WithDevice returns a derived context carrying the authenticated DeviceRecord.
func WithDevice(ctx context.Context, rec DeviceRecord) context.Context {
	return context.WithValue(ctx, deviceContextKey, rec)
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

// RequireBearer enforces constant-time Bearer token authentication against store.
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

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="polyglot-server"`)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    false,
		"error": "Unauthorized",
	})
}
