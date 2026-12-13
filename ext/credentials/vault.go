package credentials

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// KeyEnvVar is the vendor-neutral environment variable supplying the 32-byte AES-256 master key.
	KeyEnvVar = "POLYGLOT_VAULT_KEY"

	// MasterKeyBytes is the required raw key size (256 bits).
	MasterKeyBytes = 32
)

var (
	// ErrVaultUnconfigured is returned when attempting to store/read encrypted secrets without POLYGLOT_VAULT_KEY.
	ErrVaultUnconfigured = errors.New("credential vault master key is not configured (set POLYGLOT_VAULT_KEY)")
	// ErrInvalidMasterKey is returned when the supplied master key cannot decode to 32 bytes.
	ErrInvalidMasterKey = errors.New("invalid vault master key (expected 64-char hex or base64 encoding 32 bytes)")
	// ErrDecryptFailed is returned on ciphertext corruption, wrong key, or AAD mismatch.
	ErrDecryptFailed = errors.New("credential decryption or authentication failed")
)

// Vault encrypts and authenticates per-profile provider credentials using AES-256-GCM
// with Additional Authenticated Data (AAD) bound to (profileID, providerID).
type Vault struct {
	aead       cipher.AEAD
	keyVersion int
}

// ParseMasterKey decodes a 32-byte key from hex (64 chars) or standard/URL base64 (padded or raw).
func ParseMasterKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrInvalidMasterKey
	}

	if len(trimmed) == MasterKeyBytes*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == MasterKeyBytes {
			return decoded, nil
		}
	}

	decoders := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range decoders {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) == MasterKeyBytes {
			return decoded, nil
		}
	}

	return nil, ErrInvalidMasterKey
}

// New constructs an AES-256-GCM Vault from a raw 32-byte master key.
func NewVault(masterKey []byte, keyVersion int) (*Vault, error) {
	if len(masterKey) != MasterKeyBytes {
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidMasterKey, len(masterKey))
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}
	if keyVersion <= 0 {
		keyVersion = 1
	}
	return &Vault{
		aead:       aead,
		keyVersion: keyVersion,
	}, nil
}

// OpenVaultFromEnv initializes a Vault from POLYGLOT_VAULT_KEY.
// Returns (nil, nil) when POLYGLOT_VAULT_KEY is unset so pure remote_node deployments work cleanly.
func OpenVaultFromEnv() (*Vault, error) {
	raw := strings.TrimSpace(os.Getenv(KeyEnvVar))
	if raw == "" {
		return nil, nil
	}
	key, err := ParseMasterKey(raw)
	if err != nil {
		return nil, err
	}
	return NewVault(key, 1)
}

// KeyVersion returns the active master key version stamp.
func (v *Vault) KeyVersion() int {
	if v == nil {
		return 0
	}
	return v.keyVersion
}

// Seal encrypts plaintext with a fresh random 12-byte nonce and binds AAD to profileID + providerID.
func (v *Vault) Seal(profileID, providerID string, plaintext []byte) (ciphertext, nonce []byte, keyVersion int, err error) {
	if v == nil {
		return nil, nil, 0, ErrVaultUnconfigured
	}
	if strings.TrimSpace(profileID) == "" || strings.TrimSpace(providerID) == "" {
		return nil, nil, 0, fmt.Errorf("profileID and providerID are required for AAD binding")
	}
	if len(plaintext) == 0 {
		return nil, nil, 0, fmt.Errorf("credential secret must not be empty")
	}

	nonce = make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, 0, fmt.Errorf("generate gcm nonce: %w", err)
	}

	aad := buildAAD(profileID, providerID)
	ciphertext = v.aead.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, v.keyVersion, nil
}

// Open decrypts and verifies ciphertext using the bound (profileID, providerID) AAD.
func (v *Vault) Open(profileID, providerID string, ciphertext, nonce []byte) ([]byte, error) {
	if v == nil {
		return nil, ErrVaultUnconfigured
	}
	if len(nonce) != v.aead.NonceSize() || len(ciphertext) == 0 {
		return nil, ErrDecryptFailed
	}

	aad := buildAAD(profileID, providerID)
	plaintext, err := v.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

// MaskSecret produces a safe display hint (e.g., "sk-a...9f2e") without exposing sensitive material.
func MaskSecret(secret string) string {
	trimmed := strings.TrimSpace(secret)
	if len(trimmed) < 10 {
		return "***"
	}
	return trimmed[:4] + "..." + trimmed[len(trimmed)-4:]
}

func buildAAD(profileID, providerID string) []byte {
	return []byte("polyglot:cred:v1:" + strings.TrimSpace(profileID) + "|" + strings.ToLower(strings.TrimSpace(providerID)))
}
