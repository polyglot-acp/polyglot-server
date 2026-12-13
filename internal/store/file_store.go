package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const DevicesFileName = "devices.json"

type persistedDevicesFile struct {
	Version int            `json:"version"`
	Devices []DeviceRecord `json:"devices"`
}

// FileStore preserves backward-compatible C2C relay persistence in `<dataDir>/devices.json`.
// When dataDir is empty, it operates purely in memory (useful for unit tests).
type FileStore struct {
	mu      sync.RWMutex
	dataDir string
	devices map[string]DeviceRecord
	presets PresetConfig
}

// OpenFile initializes a FileStore backed by `<dataDir>/devices.json` (or in-memory if dataDir is empty).
func OpenFile(dataDir string) (*FileStore, error) {
	presets, err := LoadPresets()
	if err != nil {
		return nil, err
	}
	fs := &FileStore{
		dataDir: strings.TrimSpace(dataDir),
		devices: make(map[string]DeviceRecord),
		presets: presets,
	}
	if fs.dataDir != "" {
		if err := os.MkdirAll(fs.dataDir, 0o700); err != nil {
			return nil, fmt.Errorf("create file store dir: %w", err)
		}
		if err := fs.loadLocked(); err != nil {
			return nil, err
		}
	}
	return fs, nil
}

func (s *FileStore) Driver() string { return DriverFile }
func (s *FileStore) Close() error   { return nil }

func (s *FileStore) ListDevices(_ context.Context) ([]DeviceRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]DeviceRecord, 0, len(s.devices))
	for _, rec := range s.devices {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *FileStore) GetDevice(_ context.Context, id string) (DeviceRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.devices[id]
	if !ok {
		return DeviceRecord{}, ErrNotFound
	}
	return rec, nil
}

func (s *FileStore) UpsertDevice(_ context.Context, rec DeviceRecord) error {
	if strings.TrimSpace(rec.ID) == "" {
		return fmt.Errorf("device id is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev, existed := s.devices[rec.ID]
	s.devices[rec.ID] = rec
	if err := s.saveLocked(); err != nil {
		if existed {
			s.devices[rec.ID] = prev
		} else {
			delete(s.devices, rec.ID)
		}
		return err
	}
	return nil
}

func (s *FileStore) RevokeDevice(_ context.Context, id string, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.devices[id]
	if !ok {
		return ErrNotFound
	}
	if rec.IsRevoked() {
		return nil
	}
	prev := rec
	ts := revokedAt.UTC()
	rec.RevokedAt = &ts
	s.devices[id] = rec
	if err := s.saveLocked(); err != nil {
		s.devices[id] = prev
		return err
	}
	return nil
}

func (s *FileStore) TouchDeviceLastSeen(_ context.Context, id string, seenAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.devices[id]
	if !ok {
		return ErrNotFound
	}
	prev := rec
	ts := seenAt.UTC()
	rec.LastSeenAt = &ts
	s.devices[id] = rec
	if err := s.saveLocked(); err != nil {
		s.devices[id] = prev
		return err
	}
	return nil
}

func (s *FileStore) ListRoles(_ context.Context) ([]RoleRecord, error) {
	out := make([]RoleRecord, len(s.presets.Presets))
	copy(out, s.presets.Presets)
	return out, nil
}

func (s *FileStore) GetRole(_ context.Context, id string) (RoleRecord, error) {
	for _, r := range s.presets.Presets {
		if r.ID == id {
			return r, nil
		}
	}
	return RoleRecord{}, ErrNotFound
}

func (s *FileStore) UpsertRole(_ context.Context, _ RoleRecord) error {
	return fmt.Errorf("%w: custom roles require --storage-driver=sqlite", ErrUnsupported)
}

func (s *FileStore) DeleteRole(_ context.Context, _ string) error {
	return fmt.Errorf("%w: custom roles require --storage-driver=sqlite", ErrUnsupported)
}

func (s *FileStore) CountCustomMRoles(_ context.Context, _ string) (CustomRoleCounts, error) {
	return CustomRoleCounts{}, nil
}

func (s *FileStore) ListUsers(_ context.Context) ([]UserRecord, error) {
	return []UserRecord{defaultSyntheticAdminUser()}, nil
}

func (s *FileStore) GetUser(_ context.Context, id string) (UserRecord, error) {
	u := defaultSyntheticAdminUser()
	if id == u.ID {
		return u, nil
	}
	return UserRecord{}, ErrNotFound
}

func (s *FileStore) GetUserByUsername(_ context.Context, username string) (UserRecord, error) {
	u := defaultSyntheticAdminUser()
	if strings.EqualFold(strings.TrimSpace(username), u.Username) {
		return u, nil
	}
	return UserRecord{}, ErrNotFound
}

func (s *FileStore) UpsertUser(_ context.Context, _ UserRecord) error {
	return fmt.Errorf("%w: multi-user management requires --storage-driver=sqlite", ErrUnsupported)
}

func (s *FileStore) ListProfiles(_ context.Context, _ string) ([]ProfileRecord, error) {
	return []ProfileRecord{}, nil
}

func (s *FileStore) GetProfile(_ context.Context, _ string) (ProfileRecord, error) {
	return ProfileRecord{}, ErrNotFound
}

func (s *FileStore) UpsertProfile(_ context.Context, _ ProfileRecord) error {
	return fmt.Errorf("%w: profiles require --storage-driver=sqlite", ErrUnsupported)
}

func (s *FileStore) DeleteProfile(_ context.Context, _ string) error {
	return fmt.Errorf("%w: profiles require --storage-driver=sqlite", ErrUnsupported)
}

func (s *FileStore) ListCredentialBindings(_ context.Context, _ string) ([]CredentialBindingRecord, error) {
	return []CredentialBindingRecord{}, nil
}

func (s *FileStore) UpsertCredentialBinding(_ context.Context, _ CredentialBindingRecord) error {
	return fmt.Errorf("%w: credential bindings require --storage-driver=sqlite", ErrUnsupported)
}

func (s *FileStore) DeleteCredentialBinding(_ context.Context, _ string) error {
	return fmt.Errorf("%w: credential bindings require --storage-driver=sqlite", ErrUnsupported)
}

func defaultSyntheticAdminUser() UserRecord {
	epoch := time.Unix(0, 0).UTC()
	return UserRecord{
		ID:          DefaultAdminUserID,
		Username:    DefaultAdminUsername,
		DisplayName: "Super Admin",
		RoleID:      PresetRoleSA,
		CreatedAt:   epoch,
		UpdatedAt:   epoch,
	}
}

func (s *FileStore) devicesPath() string {
	return filepath.Join(s.dataDir, DevicesFileName)
}

func (s *FileStore) loadLocked() error {
	devices, err := ReadLegacyDevicesFile(s.devicesPath())
	if err != nil {
		return err
	}
	for _, rec := range devices {
		if rec.ID != "" {
			s.devices[rec.ID] = rec
		}
	}
	return nil
}

// ReadLegacyDevicesFile loads device records from a legacy devices.json path (returning nil if missing).
func ReadLegacyDevicesFile(path string) ([]DeviceRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read devices store: %w", err)
	}
	var state persistedDevicesFile
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("parse devices store: %w", err)
	}
	return state.Devices, nil
}

func (s *FileStore) saveLocked() error {
	if s.dataDir == "" {
		return nil
	}
	devices := make([]DeviceRecord, 0, len(s.devices))
	for _, rec := range s.devices {
		devices = append(devices, rec)
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })

	payload, err := json.MarshalIndent(persistedDevicesFile{
		Version: 1,
		Devices: devices,
	}, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	target := s.devicesPath()
	tmp := fmt.Sprintf("%s.%d.tmp", target, os.Getpid())
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
