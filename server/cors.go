package server

import (
	"net/http"
	"strings"
)

// ParseOriginAllowlist parses a comma-separated CORS Origin allowlist,
// explicitly discarding wildcard '*' entries for Bearer-authenticated APIs.
func ParseOriginAllowlist(csv string) map[string]struct{} {
	allowed := make(map[string]struct{})
	for _, raw := range strings.Split(csv, ",") {
		norm := strings.TrimRight(strings.TrimSpace(raw), "/")
		if norm == "" || norm == "*" {
			// Explicitly reject wildcard '*' for Bearer-authenticated APIs.
			continue
		}
		allowed[norm] = struct{}{}
	}
	return allowed
}

func withCORS(next http.Handler, allowedOrigins map[string]struct{}) http.Handler {
	if len(allowedOrigins) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
		if origin != "" {
			if _, ok := allowedOrigins[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Max-Age", "600")
				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
