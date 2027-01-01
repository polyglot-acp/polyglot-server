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
	// ErrInvalidPeerPublicKey indicates a malformed, non-canonical, or small-order Ed25519 public key.
	ErrInvalidPeerPublicKey = errors.New("peerPublicKey must be 64 lowercase hex characters")
	// ErrInvalidPeerKeyProof indicates a missing, malformed, or invalid Ed25519 PoP signature.
	ErrInvalidPeerKeyProof = errors.New("invalid Ed25519 peerKeyProof signature")
	// ErrInvalidCertFingerprint indicates a malformed certificate fingerprint string.
	ErrInvalidCertFingerprint = errors.New("invalid certFingerprint")
)

// ed25519SmallOrderYCoords lists all 5 distinct 255-bit little-endian y-coordinates
// covering the entire 8-element Ed25519 torsion subgroup E[8] (plus the 2 non-canonical
// negative-zero encodings for x = 0 once the top sign bit is masked off):
//   - Order 1: (0, 1) -> 0100...00
//   - Order 2: (0, p-1) -> ecff...7f
//   - Order 4 (x2): (+-sqrt(-1), 0) -> 0000...00 / 0000...80
//   - Order 8 (x4): 26e8958f...05 / ...85 and c7176a70...7a / ...fa
//
// Go's crypto/ed25519.Verify does not reject small-order public keys, allowing
// zero-private-key PoP forgery (e.g. A = identity, R = identity, S = 0).
var ed25519SmallOrderYCoords = [5][ed25519.PublicKeySize]byte{
	// Order 1: y = 1
	{0x01},
	// Order 2: y = p - 1 = 2^255 - 20
	{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	// Order 4 (both sign bits): y = 0
	{0x00},
	// Order 8 (both sign bits): y = y8_a
	{
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0,
		0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
		0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	},
	// Order 8 (both sign bits): y = y8_b
	{
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
		0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
		0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	},
}

func isNonCanonicalEd25519Y(y [ed25519.PublicKeySize]byte) bool {
	// Field prime p = 2^255 - 19 = 0x7fff...ffed (little-endian: y[0]=0xed, y[1..30]=0xff, y[31]=0x7f).
	if y[31] != 0x7f {
		return false
	}
	for i := 1; i <= 30; i++ {
		if y[i] != 0xff {
			return false
		}
	}
	return y[0] >= 0xed
}

func isSmallOrderEd25519Point(raw []byte) bool {
	var y [ed25519.PublicKeySize]byte
	copy(y[:], raw)
	y[31] &= 0x7f // mask out x-sign bit; both +-x for a torsion y lie in E[8]
	if isNonCanonicalEd25519Y(y) {
		return true
	}
	for i := range ed25519SmallOrderYCoords {
		if y == ed25519SmallOrderYCoords[i] {
			return true
		}
	}
	return false
}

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
	if isSmallOrderEd25519Point(raw) {
		return nil, fmt.Errorf("%w: non-canonical or small-order Ed25519 point rejected", ErrInvalidPeerPublicKey)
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
