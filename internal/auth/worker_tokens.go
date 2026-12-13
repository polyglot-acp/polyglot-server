package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	// DefaultWorkerTokenTTL is the default lifetime for an ephemeral worker node token.
	DefaultWorkerTokenTTL = 1 * time.Hour
)

// WorkerTokenOptions specifies the immutable scope of a short-lived worker token.
type WorkerTokenOptions struct {
	WorkerID  string
	NodeID    string
	UserID    string
	ProfileID string
	SessionID string
	TTL       time.Duration
}

// WorkerTokenRecord tracks an in-memory, short-lived, single-user worker credential.
// It is never persisted to disk and is accepted exclusively on /v1/ws.
type WorkerTokenRecord struct {
	WorkerID  string     `json:"workerId"`
	NodeID    string     `json:"nodeId"`
	UserID    string     `json:"userId"`
	ProfileID string     `json:"profileId,omitempty"`
	SessionID string     `json:"sessionId,omitempty"`
	TokenHash string     `json:"-"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
}

// IsActive reports whether the worker token is unrevoked and not expired at now.
func (w WorkerTokenRecord) IsActive(now time.Time) bool {
	if w.RevokedAt != nil {
		return false
	}
	return !now.After(w.ExpiresAt)
}

// SyntheticDevice constructs a scoped node-only DeviceRecord for Hub WS routing.
func (w WorkerTokenRecord) SyntheticDevice() DeviceRecord {
	name := "Worker " + w.NodeID
	if strings.TrimSpace(w.NodeID) == "" {
		name = "Worker " + w.WorkerID
	}
	return DeviceRecord{
		ID:        w.WorkerID,
		UserID:    w.UserID,
		Name:      name,
		Role:      RoleNode,
		CreatedAt: w.CreatedAt,
	}
}

// MintWorkerToken generates an ephemeral `pgw_*` Bearer token bound strictly to a single
// user/session worker. The plaintext token is returned only once and never stored.
func (s *Store) MintWorkerToken(opts WorkerTokenOptions) (WorkerTokenRecord, string, error) {
	userID := strings.TrimSpace(opts.UserID)
	if userID == "" {
		return WorkerTokenRecord{}, "", fmt.Errorf("worker token requires non-empty userId")
	}

	workerID := strings.TrimSpace(opts.WorkerID)
	if workerID == "" {
		var err error
		workerID, err = randomPrefixedHex("wrk_", 8)
		if err != nil {
			return WorkerTokenRecord{}, "", fmt.Errorf("generate worker id: %w", err)
		}
	}

	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		nodeID = "worker-" + workerID
	}

	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultWorkerTokenTTL
	}

	token, err := generateWorkerBearerToken()
	if err != nil {
		return WorkerTokenRecord{}, "", fmt.Errorf("generate worker bearer token: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.pruneExpiredWorkerTokensLocked(now)

	rec := WorkerTokenRecord{
		WorkerID:  workerID,
		NodeID:    nodeID,
		UserID:    userID,
		ProfileID: strings.TrimSpace(opts.ProfileID),
		SessionID: strings.TrimSpace(opts.SessionID),
		TokenHash: hashTokenHex(token),
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if s.workerTokens == nil {
		s.workerTokens = make(map[string]WorkerTokenRecord)
	}
	s.workerTokens[rec.WorkerID] = rec
	return rec, token, nil
}

// AuthenticateWorker validates an ephemeral worker Bearer token in constant time.
func (s *Store) AuthenticateWorker(token string) (WorkerTokenRecord, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return WorkerTokenRecord{}, false
	}
	providedHash := sha256.Sum256([]byte(token))

	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now().UTC()
	var matched WorkerTokenRecord
	found := false
	for _, rec := range s.workerTokens {
		hashBytes, err := hex.DecodeString(rec.TokenHash)
		if err != nil || len(hashBytes) != sha256.Size {
			continue
		}
		eq := subtle.ConstantTimeCompare(providedHash[:], hashBytes) == 1
		if eq && rec.IsActive(now) {
			matched = rec
			found = true
		}
	}
	return matched, found
}

// RevokeWorkerToken immediately invalidates the ephemeral token for workerID.
func (s *Store) RevokeWorkerToken(workerID string) bool {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.workerTokens[workerID]
	if !ok {
		return false
	}
	now := s.now().UTC()
	rec.RevokedAt = &now
	s.workerTokens[workerID] = rec
	return true
}

// ListActiveWorkerTokens returns a snapshot of all currently active ephemeral worker tokens.
func (s *Store) ListActiveWorkerTokens() []WorkerTokenRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now().UTC()
	out := make([]WorkerTokenRecord, 0, len(s.workerTokens))
	for _, rec := range s.workerTokens {
		if rec.IsActive(now) {
			out = append(out, rec)
		}
	}
	return out
}

func (s *Store) pruneExpiredWorkerTokensLocked(now time.Time) {
	for id, rec := range s.workerTokens {
		if !rec.IsActive(now) {
			delete(s.workerTokens, id)
		}
	}
}

func generateWorkerBearerToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "pgw_" + base64.RawURLEncoding.EncodeToString(buf), nil
}
