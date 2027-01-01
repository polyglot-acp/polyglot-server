package auth

import (
	"errors"
	"net/http"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/db"
)

const (
	// IrohAccessTokenEnvVar enables the internal iroh-relay [access.http] webhook
	// endpoint when set to a non-empty bearer token. When unset, /internal/iroh-access
	// responds with 404 Not Found for zero exposure surface by default.
	IrohAccessTokenEnvVar = "POLYGLOT_IROH_ACCESS_TOKEN"

	// HeaderIrohEndpointID is the primary HTTP header sent by iroh-relay 1.x
	// [access.http] carrying the connecting peer's hex-encoded Ed25519 EndpointId.
	HeaderIrohEndpointID = "X-Iroh-Endpoint-Id"

	// HeaderIrohNodeIDDeprecated is the deprecated legacy header sent alongside
	// X-Iroh-Endpoint-Id by iroh-relay for backwards compatibility.
	HeaderIrohNodeIDDeprecated = "X-Iroh-NodeId"
)

// NewIrohAccessHandler serves the internal webhook compatible with upstream
// iroh-relay 1.x `[access.http]` (`n0-computer/iroh`, `iroh-relay/src/main.rs`):
//   - Disabled (empty accessToken): returns 404 Not Found.
//   - Method: POST only (405 otherwise).
//   - Auth: `Authorization: Bearer <token>` verified via constant-time comparison (401 otherwise).
//   - Peer ID: `X-Iroh-Endpoint-Id` (falling back to deprecated `X-Iroh-NodeId`; mismatched pair denied).
//   - Allow response: HTTP 200 OK with exact plain-text body `true` (no trailing newline).
//   - Deny response: HTTP 403 Forbidden with plain-text body `false`.
func NewIrohAccessHandler(store db.Store, accessToken string) http.Handler {
	expectedToken := strings.TrimSpace(accessToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedToken == "" || store == nil {
			writeError(w, http.StatusNotFound, "Unknown route: "+r.URL.Path)
			return
		}
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}

		providedToken, ok := ExtractBearerToken(r.Header.Get("Authorization"))
		if !ok || !ConstantTimeTokenEqual(providedToken, expectedToken) {
			writeUnauthorized(w)
			return
		}

		endpointID, valid := extractIrohEndpointID(r.Header)
		if !valid {
			writeIrohAccessResult(w, http.StatusForbidden, false)
			return
		}

		_, err := store.FindActiveDeviceByPeerPublicKey(r.Context(), endpointID)
		if err == nil {
			writeIrohAccessResult(w, http.StatusOK, true)
			return
		}
		if errors.Is(err, db.ErrNotFound) {
			writeIrohAccessResult(w, http.StatusForbidden, false)
			return
		}
		writeIrohAccessResult(w, http.StatusInternalServerError, false)
	})
}

func extractIrohEndpointID(h http.Header) (string, bool) {
	primary := strings.ToLower(strings.TrimSpace(h.Get(HeaderIrohEndpointID)))
	legacy := strings.ToLower(strings.TrimSpace(h.Get(HeaderIrohNodeIDDeprecated)))

	if primary != "" && legacy != "" && primary != legacy {
		return "", false
	}
	candidate := primary
	if candidate == "" {
		candidate = legacy
	}
	if _, err := ValidatePeerPublicKeyHex(candidate); err != nil {
		return "", false
	}
	return candidate, true
}

func writeIrohAccessResult(w http.ResponseWriter, status int, allow bool) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	if allow {
		// Upstream iroh-relay strictly checks `res.text().await == "true"`.
		_, _ = w.Write([]byte("true"))
		return
	}
	_, _ = w.Write([]byte("false"))
}
