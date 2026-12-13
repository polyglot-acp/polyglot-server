package auth

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

const (
	// DefaultWSTicketTTL is the short single-use lifetime of a browser WebSocket upgrade ticket.
	DefaultWSTicketTTL = 30 * time.Second
)

type wsTicketRecord struct {
	deviceID  string
	expiresAt time.Time
}

// IssueWSTicket mints a cryptographically random, single-use, short-lived WebSocket upgrade
// ticket (`pgtkt_*`) for an active persisted device. Plaintext tickets are never persisted
// and are indexed solely by SHA-256 digest in memory.
func (s *Store) IssueWSTicket(deviceID string, ttl time.Duration) (string, time.Time, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return "", time.Time{}, ErrDeviceNotFound
	}
	if ttl <= 0 {
		ttl = DefaultWSTicketTTL
	}

	ticket, err := generateWSTicket()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("generate ws ticket: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dev, ok := s.devices[deviceID]
	if !ok || dev.RevokedAt != nil {
		return "", time.Time{}, ErrDeviceNotFound
	}

	now := s.now().UTC()
	s.pruneExpiredWSTicketsLocked(now)

	expiresAt := now.Add(ttl)
	if s.wsTickets == nil {
		s.wsTickets = make(map[string]wsTicketRecord)
	}
	s.wsTickets[hashTokenHex(ticket)] = wsTicketRecord{
		deviceID:  deviceID,
		expiresAt: expiresAt,
	}
	return ticket, expiresAt, nil
}

// ConsumeWSTicket atomically validates and deletes a single-use `pgtkt_*` WebSocket upgrade
// ticket, returning the owning active DeviceRecord if valid and unrevoked.
func (s *Store) ConsumeWSTicket(ticket string) (DeviceRecord, bool) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return DeviceRecord{}, false
	}
	key := hashTokenHex(ticket)

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.wsTickets[key]
	if !ok {
		return DeviceRecord{}, false
	}
	// Single-use: remove immediately regardless of expiry or revocation state.
	delete(s.wsTickets, key)

	now := s.now().UTC()
	if now.After(rec.expiresAt) {
		return DeviceRecord{}, false
	}
	dev, ok := s.devices[rec.deviceID]
	if !ok || dev.RevokedAt != nil {
		return DeviceRecord{}, false
	}
	return dev, true
}

func (s *Store) pruneExpiredWSTicketsLocked(now time.Time) {
	for k, rec := range s.wsTickets {
		if now.After(rec.expiresAt) {
			delete(s.wsTickets, k)
		}
	}
}

func generateWSTicket() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "pgtkt_" + base64.RawURLEncoding.EncodeToString(buf), nil
}
