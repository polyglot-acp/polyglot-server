package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const (
	// PairKeyProofPrefix domain-separates Ed25519 Proof-of-Possession signatures
	// submitted during POST /v1/pair.
	PairKeyProofPrefix = "polyglot-pair-key-v1:"
	// PeerKeyProofPrefix domain-separates Ed25519 Proof-of-Possession signatures
	// submitted during PUT /v1/devices/me/peer-key.
	PeerKeyProofPrefix = "polyglot-peer-key-v1:"

	peerPublicKeyHexLen = ed25519.PublicKeySize * 2 // 64 lowercase hex chars
	maxCertFingerprint  = 256
)

var (
	// ErrInvalidPeerPublicKey indicates a malformed or non-canonical Ed25519 public key.
	ErrInvalidPeerPublicKey = errors.New("peerPublicKey must be 64 lowercase hex characters")
	// ErrInvalidPeerKeyProof indicates a missing, malformed, or invalid Ed25519 PoP signature.
	ErrInvalidPeerKeyProof = errors.New("invalid Ed25519 peerKeyProof signature")
	// ErrInvalidCertFingerprint indicates a malformed certificate fingerprint string.
	ErrInvalidCertFingerprint = errors.New("invalid certFingerprint")
)

// PeerKeyRegistration carries optional Ed25519 peer identity fields during pairing.
type PeerKeyRegistration struct {
	PeerPublicKey   string
	PeerKeyProof    string
	CertFingerprint string
}

// TrustedPeerView exposes a tenant-scoped trusted peer device without secret token hashes.
type TrustedPeerView struct {
	DeviceID        string     `json:"deviceId"`
	UserID          string     `json:"userId,omitempty"`
	Name            string     `json:"name"`
	Role            string     `json:"role"`
	PeerPublicKey   string     `json:"peerPublicKey"`
	CertFingerprint string     `json:"certFingerprint,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
	LastSeenAt      *time.Time `json:"lastSeenAt,omitempty"`
}

// ValidatePeerPublicKeyHex validates that pubKeyHex is strictly 64 lowercase hex
// characters representing a 32-byte Ed25519 public key.
func ValidatePeerPublicKeyHex(pubKeyHex string) (ed25519.PublicKey, error) {
	if len(pubKeyHex) != peerPublicKeyHexLen {
		return nil, ErrInvalidPeerPublicKey
	}
	for i := 0; i < len(pubKeyHex); i++ {
		c := pubKeyHex[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return nil, ErrInvalidPeerPublicKey
		}
	}
	raw, err := hex.DecodeString(pubKeyHex)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrInvalidPeerPublicKey
	}
	return ed25519.PublicKey(raw), nil
}

// ValidateCertFingerprint sanitizes and bounds an optional TLS certificate fingerprint.
func ValidateCertFingerprint(fp string) (string, error) {
	trimmed := strings.TrimSpace(fp)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxCertFingerprint {
		return "", fmt.Errorf("%w: exceeds %d bytes", ErrInvalidCertFingerprint, maxCertFingerprint)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("%w: must not contain whitespace or control characters", ErrInvalidCertFingerprint)
		}
	}
	return trimmed, nil
}

// DecodePeerKeySignature decodes a 64-byte Ed25519 signature encoded as either
// 128 hex characters or standard/URL-safe base64 (with or without padding).
func DecodePeerKeySignature(proof string) ([]byte, error) {
	trimmed := strings.TrimSpace(proof)
	if trimmed == "" {
		return nil, ErrInvalidPeerKeyProof
	}
	if len(trimmed) == hex.EncodedLen(ed25519.SignatureSize) {
		sig, err := hex.DecodeString(trimmed)
		if err == nil && len(sig) == ed25519.SignatureSize {
			return sig, nil
		}
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	}
	for _, enc := range encodings {
		sig, err := enc.DecodeString(trimmed)
		if err == nil && len(sig) == ed25519.SignatureSize {
			return sig, nil
		}
	}
	return nil, ErrInvalidPeerKeyProof
}

// BuildPairKeyProofMessage returns the canonical PoP message signed for POST /v1/pair.
func BuildPairKeyProofMessage(pairingCode, pubKeyHex string) string {
	return PairKeyProofPrefix + strings.TrimSpace(pairingCode) + ":" + pubKeyHex
}

// BuildPeerKeyProofMessage returns the canonical PoP message signed for PUT /v1/devices/me/peer-key.
func BuildPeerKeyProofMessage(deviceID, pubKeyHex string) string {
	return PeerKeyProofPrefix + strings.TrimSpace(deviceID) + ":" + pubKeyHex
}

// VerifyPairKeyProof verifies Ed25519 Proof-of-Possession during device pairing.
func VerifyPairKeyProof(pubKeyHex, pairingCode, proof string) error {
	pubKey, err := ValidatePeerPublicKeyHex(pubKeyHex)
	if err != nil {
		return err
	}
	sig, err := DecodePeerKeySignature(proof)
	if err != nil {
		return err
	}
	msg := BuildPairKeyProofMessage(pairingCode, pubKeyHex)
	if !ed25519.Verify(pubKey, []byte(msg), sig) {
		return ErrInvalidPeerKeyProof
	}
	return nil
}

// VerifyPeerKeyProof verifies Ed25519 Proof-of-Possession for an already-paired device.
func VerifyPeerKeyProof(pubKeyHex, deviceID, proof string) error {
	pubKey, err := ValidatePeerPublicKeyHex(pubKeyHex)
	if err != nil {
		return err
	}
	sig, err := DecodePeerKeySignature(proof)
	if err != nil {
		return err
	}
	msg := BuildPeerKeyProofMessage(deviceID, pubKeyHex)
	if !ed25519.Verify(pubKey, []byte(msg), sig) {
		return ErrInvalidPeerKeyProof
	}
	return nil
}

type updateMyPeerKeyRequest struct {
	PeerPublicKey   string `json:"peerPublicKey"`
	PeerKeyProof    string `json:"peerKeyProof"`
	CertFingerprint string `json:"certFingerprint,omitempty"`
}

func (h *AdminHandler) handleUpdateMyPeerKey(w http.ResponseWriter, r *http.Request, caller Caller) {
	var req updateMyPeerKeyRequest
	if !decodeJSON(w, r, 16<<10, &req) {
		return
	}
	if err := VerifyPeerKeyProof(req.PeerPublicKey, caller.Device.ID, req.PeerKeyProof); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	certFP, err := ValidateCertFingerprint(req.CertFingerprint)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := h.authStore.SetDevicePeerPublicKey(r.Context(), caller.Device.ID, req.PeerPublicKey, certFP)
	if err != nil {
		writeStoreError(w, err, "Failed to update device peer public key")
		return
	}
	if h.onPeerKeyUpdate != nil {
		h.onPeerKeyUpdate(updated.ID, updated.PeerPublicKey)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"device": toDeviceView(updated),
	})
}

func (h *AdminHandler) handleListTrustedPeers(w http.ResponseWriter, r *http.Request, caller Caller) {
	// Read revocationEpoch strictly BEFORE ListTrustedPeerDevices so a concurrent
	// revocation can never stamp a pre-revocation peer list with a post-revocation epoch.
	epoch, err := h.db.GetRevocationEpoch(r.Context())
	if err != nil {
		writeStoreError(w, err, "Failed to read revocation epoch")
		return
	}
	devices, err := h.db.ListTrustedPeerDevices(r.Context(), caller.User.ID)
	if err != nil {
		writeStoreError(w, err, "Failed to list trusted peer devices")
		return
	}

	peers := make([]TrustedPeerView, 0, len(devices))
	for _, d := range devices {
		peers = append(peers, TrustedPeerView{
			DeviceID:        d.ID,
			UserID:          d.UserID,
			Name:            d.Name,
			Role:            d.Role,
			PeerPublicKey:   d.PeerPublicKey,
			CertFingerprint: d.PeerCertFingerprint,
			CreatedAt:       d.CreatedAt,
			LastSeenAt:      d.LastSeenAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"revocationEpoch": epoch,
		"peers":           peers,
	})
}
