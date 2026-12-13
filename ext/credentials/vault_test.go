package credentials

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
)

func TestParseMasterKeyHexAndBase64(t *testing.T) {
	t.Parallel()

	raw := bytes.Repeat([]byte{0x42}, MasterKeyBytes)

	fromHex, err := ParseMasterKey(hex.EncodeToString(raw))
	if err != nil || !bytes.Equal(fromHex, raw) {
		t.Fatalf("ParseMasterKey(hex) = (%x, %v)", fromHex, err)
	}

	fromStdB64, err := ParseMasterKey(base64.StdEncoding.EncodeToString(raw))
	if err != nil || !bytes.Equal(fromStdB64, raw) {
		t.Fatalf("ParseMasterKey(std b64) = (%x, %v)", fromStdB64, err)
	}

	fromRawURLB64, err := ParseMasterKey(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil || !bytes.Equal(fromRawURLB64, raw) {
		t.Fatalf("ParseMasterKey(raw url b64) = (%x, %v)", fromRawURLB64, err)
	}

	if _, err := ParseMasterKey("too-short"); !errors.Is(err, ErrInvalidMasterKey) {
		t.Fatalf("expected ErrInvalidMasterKey, got %v", err)
	}
}

func TestVaultSealOpenTamperAndCrossProfileAADRejection(t *testing.T) {
	t.Parallel()

	v, err := NewVault(bytes.Repeat([]byte{0x7a}, MasterKeyBytes), 1)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	secret := []byte("sk-ant-api03-super-secret-value-9f2e")
	ct1, nonce1, kv, err := v.Seal("prof_alice", "anthropic", secret)
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	if kv != 1 {
		t.Fatalf("keyVersion = %d, want 1", kv)
	}
	if bytes.Contains(ct1, secret) {
		t.Fatal("ciphertext must never contain plaintext")
	}

	// Second seal of identical plaintext uses fresh random nonce -> distinct ciphertext.
	ct2, nonce2, _, err := v.Seal("prof_alice", "anthropic", secret)
	if err != nil {
		t.Fatalf("Seal(2) error = %v", err)
	}
	if bytes.Equal(nonce1, nonce2) || bytes.Equal(ct1, ct2) {
		t.Fatal("repeated Seal must use unique nonces")
	}

	// Round-trip open succeeds with matching AAD.
	opened, err := v.Open("prof_alice", "Anthropic", ct1, nonce1)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if !bytes.Equal(opened, secret) {
		t.Fatalf("opened = %q, want %q", opened, secret)
	}

	// Cross-profile replay MUST fail authentication.
	if _, err := v.Open("prof_bob", "anthropic", ct1, nonce1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on cross-profile AAD mismatch, got %v", err)
	}

	// Cross-provider replay MUST fail authentication.
	if _, err := v.Open("prof_alice", "openai", ct1, nonce1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on cross-provider AAD mismatch, got %v", err)
	}

	// Bit flip in ciphertext MUST fail authentication.
	tampered := append([]byte(nil), ct1...)
	tampered[0] ^= 0xff
	if _, err := v.Open("prof_alice", "anthropic", tampered, nonce1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered ciphertext, got %v", err)
	}
}

func TestMaskSecret(t *testing.T) {
	t.Parallel()

	if got := MaskSecret("short"); got != "***" {
		t.Fatalf("MaskSecret(short) = %q, want ***", got)
	}
	if got := MaskSecret("sk-ant-api03-1234567890abcd"); got != "sk-a...abcd" {
		t.Fatalf("MaskSecret(long) = %q, want sk-a...abcd", got)
	}
}
