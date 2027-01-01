package db

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

//go:embed presets.json
var embeddedPresetsJSON []byte

const (
	DriverFile   = "file"
	DriverSQLite = "sqlite"

	TierSA = "SA"
	TierA  = "A"
	TierM  = "M"

	PresetRoleSA     = "role_sa"
	PresetRoleAdmin  = "role_admin"
	PresetRoleMember = "role_member"

	DefaultAdminUserID   = "usr_admin"
	DefaultAdminUsername = "admin"

	CredentialModeRemoteNode = "remote_node"
	CredentialModeOAuthHome  = "oauth_home"
	CredentialModeAPIKey     = "api_key"
)

const (
	PermUsersRead            = "users:read"
	PermUsersManageM         = "users:manage_m"
	PermRolesManageM         = "roles:manage_m"
	PermCredentialsManageOrg = "credentials:manage_org"
	PermUsersManageA         = "users:manage_a"
	PermRolesManageA         = "roles:manage_a"
	PermSystemManage         = "system:manage"
)

// AllAdminPermissions is the canonical Go RBAC permission SoT set.
// validatePresetConfig enforces exact set equality between this list and presets.json.
var AllAdminPermissions = []string{
	PermUsersRead,
	PermUsersManageM,
	PermRolesManageM,
	PermCredentialsManageOrg,
	PermUsersManageA,
	PermRolesManageA,
	PermSystemManage,
}

var (
	ErrNotFound            = errors.New("record not found")
	ErrConflict            = errors.New("record conflict")
	ErrUnsupported         = errors.New("operation unsupported by current storage driver")
	ErrRoleInUse           = errors.New("role is currently assigned to one or more users")
	ErrQuotaExceeded       = errors.New("custom role quota exceeded")
	ErrPrivilegeEscalation = errors.New("requested permissions or capabilities exceed creator authority")
)

// RoleQuotas caps custom M-tier roles created by A-tier organization admins.
type RoleQuotas struct {
	MaxCustomMRolesPerAdmin int `json:"maxCustomMRolesPerAdmin"`
	MaxCustomMRolesOrgTotal int `json:"maxCustomMRolesOrgTotal"`
}

// CapabilityPolicy defines AI provider/model access, tool execution switches, and spend caps.
type CapabilityPolicy struct {
	AllowedProviders   []string `json:"allowedProviders,omitempty"`
	AllowedModels      []string `json:"allowedModels,omitempty"`
	AllowShell         bool     `json:"allowShell"`
	AllowFileWrite     bool     `json:"allowFileWrite"`
	AllowNetwork       bool     `json:"allowNetwork"`
	AllowComputerUse   bool     `json:"allowComputerUse"`
	MonthlyBudgetCents int64    `json:"monthlyBudgetCents"`
}

// RoleRecord represents a built-in preset or custom hierarchical RBAC role.
type RoleRecord struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	BaseTier         string           `json:"baseTier"`
	IsPreset         bool             `json:"isPreset"`
	CreatedByUserID  string           `json:"createdByUserId,omitempty"`
	Permissions      []string         `json:"permissions"`
	CapabilityPolicy CapabilityPolicy `json:"capabilityPolicy"`
	CreatedAt        time.Time        `json:"createdAt"`
	UpdatedAt        time.Time        `json:"updatedAt"`
}

// UserRecord represents a single-organization user bound to a role.
type UserRecord struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"displayName"`
	RoleID      string     `json:"roleId"`
	DisabledAt  *time.Time `json:"disabledAt,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   time.Time  `json:"updatedAt"`
}

// IsDisabled reports whether the user account is disabled.
func (u UserRecord) IsDisabled() bool {
	return u.DisabledAt != nil
}

// DeviceRecord represents a paired device (token stored strictly as SHA-256 hex digest).
type DeviceRecord struct {
	ID                  string     `json:"id"`
	UserID              string     `json:"userId,omitempty"`
	Name                string     `json:"name"`
	Role                string     `json:"role"`
	TokenHash           string     `json:"tokenHash"`
	PeerPublicKey       string     `json:"peerPublicKey,omitempty"`
	PeerCertFingerprint string     `json:"peerCertFingerprint,omitempty"`
	CreatedAt           time.Time  `json:"createdAt"`
	LastSeenAt          *time.Time `json:"lastSeenAt,omitempty"`
	RevokedAt           *time.Time `json:"revokedAt,omitempty"`
}

// IsRevoked reports whether this device's Bearer token has been revoked.
func (d DeviceRecord) IsRevoked() bool {
	return d.RevokedAt != nil
}

// ProfileRecord represents a user-scoped workspace/persona configuration whose policy
// narrows (never widens) the user's assigned role CapabilityPolicy.
type ProfileRecord struct {
	ID               string           `json:"id"`
	UserID           string           `json:"userId"`
	Name             string           `json:"name"`
	IsDefault        bool             `json:"isDefault"`
	CapabilityPolicy CapabilityPolicy `json:"capabilityPolicy"`
	CreatedAt        time.Time        `json:"createdAt"`
	UpdatedAt        time.Time        `json:"updatedAt"`
}

// CredentialBindingRecord binds a provider to a profile via remote_node, oauth_home, or api_key.
// Sensitive payloads are stored strictly as AES-256-GCM ciphertext + nonce.
type CredentialBindingRecord struct {
	ID            string          `json:"id"`
	ProfileID     string          `json:"profileId"`
	ProviderID    string          `json:"providerId"`
	Mode          string          `json:"mode"`
	EncryptedBlob []byte          `json:"encryptedBlob,omitempty"`
	Nonce         []byte          `json:"nonce,omitempty"`
	KeyVersion    int             `json:"keyVersion"`
	MetaJSON      json.RawMessage `json:"meta,omitempty"`
	CreatedAt     time.Time       `json:"createdAt"`
	UpdatedAt     time.Time       `json:"updatedAt"`
}

// PresetConfig is loaded from embedded presets.json and defines the canonical RBAC baseline.
type PresetConfig struct {
	Version          int          `json:"version"`
	Quotas           RoleQuotas   `json:"quotas"`
	AdminPermissions []string     `json:"adminPermissions"`
	Presets          []RoleRecord `json:"presets"`
}

var (
	presetsOnce   sync.Once
	cachedPresets PresetConfig
	presetsErr    error
)

// LoadPresets parses and validates the embedded static presets.json configuration.
func LoadPresets() (PresetConfig, error) {
	presetsOnce.Do(func() {
		var cfg PresetConfig
		if err := json.Unmarshal(embeddedPresetsJSON, &cfg); err != nil {
			presetsErr = fmt.Errorf("parse embedded presets.json: %w", err)
			return
		}
		if err := validatePresetConfig(cfg); err != nil {
			presetsErr = err
			return
		}
		cachedPresets = cfg
	})
	if presetsErr != nil {
		return PresetConfig{}, presetsErr
	}
	// Return a shallow copy of slices so callers cannot mutate the global cache.
	out := cachedPresets
	out.AdminPermissions = append([]string(nil), cachedPresets.AdminPermissions...)
	out.Presets = make([]RoleRecord, len(cachedPresets.Presets))
	for i, r := range cachedPresets.Presets {
		r.Permissions = append([]string(nil), r.Permissions...)
		r.CapabilityPolicy.AllowedProviders = append([]string(nil), r.CapabilityPolicy.AllowedProviders...)
		r.CapabilityPolicy.AllowedModels = append([]string(nil), r.CapabilityPolicy.AllowedModels...)
		out.Presets[i] = r
	}
	return out, nil
}

func validatePresetConfig(cfg PresetConfig) error {
	if cfg.Version != 1 {
		return fmt.Errorf("unsupported presets.json version %d", cfg.Version)
	}
	if cfg.Quotas.MaxCustomMRolesPerAdmin <= 0 || cfg.Quotas.MaxCustomMRolesOrgTotal <= 0 {
		return fmt.Errorf("presets.json quotas must be positive")
	}
	expectedPerms := make(map[string]struct{}, len(AllAdminPermissions))
	for _, p := range AllAdminPermissions {
		expectedPerms[p] = struct{}{}
	}
	validPerms := make(map[string]struct{}, len(cfg.AdminPermissions))
	for _, p := range cfg.AdminPermissions {
		if _, known := expectedPerms[p]; !known {
			return fmt.Errorf("presets.json declares unknown adminPermission %q not in Go RBAC SoT", p)
		}
		if _, dup := validPerms[p]; dup {
			return fmt.Errorf("presets.json declares duplicate adminPermission %q", p)
		}
		validPerms[p] = struct{}{}
	}
	for _, p := range AllAdminPermissions {
		if _, ok := validPerms[p]; !ok {
			return fmt.Errorf("presets.json missing Go RBAC SoT adminPermission %q", p)
		}
	}
	seenIDs := make(map[string]bool, len(cfg.Presets))
	for _, role := range cfg.Presets {
		if role.ID == "" || role.Name == "" || !role.IsPreset {
			return fmt.Errorf("invalid preset entry: %+v", role)
		}
		if seenIDs[role.ID] {
			return fmt.Errorf("presets.json declares duplicate preset %q", role.ID)
		}
		if !IsValidTier(role.BaseTier) {
			return fmt.Errorf("preset %q has invalid baseTier %q", role.ID, role.BaseTier)
		}
		if role.BaseTier == TierM && len(role.Permissions) > 0 {
			return fmt.Errorf("M-tier preset %q cannot carry admin permissions", role.ID)
		}
		for _, perm := range role.Permissions {
			if _, ok := validPerms[perm]; !ok {
				return fmt.Errorf("preset %q references unknown permission %q", role.ID, perm)
			}
		}
		seenIDs[role.ID] = true
	}
	for _, required := range []string{PresetRoleSA, PresetRoleAdmin, PresetRoleMember} {
		if !seenIDs[required] {
			return fmt.Errorf("presets.json missing required preset %q", required)
		}
	}
	return nil
}

// IsValidTier reports whether tier is one of SA, A, or M.
func IsValidTier(tier string) bool {
	return tier == TierSA || tier == TierA || tier == TierM
}
