package db

import (
	"context"
	"io"
	"time"
)

// CustomRoleCounts reports active custom M-tier role counts for enforcing A-tier quotas.
type CustomRoleCounts struct {
	ByCreator int
	OrgTotal  int
}

// Store is the pluggable persistence contract implemented by file (C2C), pure-Go sqlite,
// and future managed database backends (e.g. PostgreSQL).
type Store interface {
	io.Closer
	Driver() string

	// Devices
	ListDevices(ctx context.Context) ([]DeviceRecord, error)
	GetDevice(ctx context.Context, id string) (DeviceRecord, error)
	UpsertDevice(ctx context.Context, rec DeviceRecord) error
	RevokeDevice(ctx context.Context, id string, revokedAt time.Time) error
	TouchDeviceLastSeen(ctx context.Context, id string, seenAt time.Time) error
	SetDevicePeerPublicKey(ctx context.Context, deviceID, peerPublicKey, certFingerprint string) error
	FindActiveDeviceByPeerPublicKey(ctx context.Context, peerPublicKey string) (DeviceRecord, error)
	ListTrustedPeerDevices(ctx context.Context, userID string) ([]DeviceRecord, error)
	GetRevocationEpoch(ctx context.Context) (int64, error)
	EnsureRevocationEpochAtLeast(ctx context.Context, minEpoch int64) error

	// Roles
	ListRoles(ctx context.Context) ([]RoleRecord, error)
	GetRole(ctx context.Context, id string) (RoleRecord, error)
	UpsertRole(ctx context.Context, rec RoleRecord) error
	DeleteRole(ctx context.Context, id string) error
	CountCustomMRoles(ctx context.Context, createdByUserID string) (CustomRoleCounts, error)

	// Users
	ListUsers(ctx context.Context) ([]UserRecord, error)
	GetUser(ctx context.Context, id string) (UserRecord, error)
	GetUserByUsername(ctx context.Context, username string) (UserRecord, error)
	UpsertUser(ctx context.Context, rec UserRecord) error

	// Profiles (empty userID lists all profiles across the org for snapshot export)
	ListProfiles(ctx context.Context, userID string) ([]ProfileRecord, error)
	GetProfile(ctx context.Context, id string) (ProfileRecord, error)
	UpsertProfile(ctx context.Context, rec ProfileRecord) error
	DeleteProfile(ctx context.Context, id string) error

	// CredentialBindings (empty profileID lists all bindings across the org for snapshot export)
	ListCredentialBindings(ctx context.Context, profileID string) ([]CredentialBindingRecord, error)
	UpsertCredentialBinding(ctx context.Context, rec CredentialBindingRecord) error
	DeleteCredentialBinding(ctx context.Context, id string) error
}
