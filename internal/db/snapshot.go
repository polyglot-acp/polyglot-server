package db

import (
	"context"
	"fmt"
	"sort"
	"time"
)

const SnapshotVersion = 1

// CanonicalSnapshot is the backend-agnostic interchange format enabling O(N)
// star-topology migration between any two Store implementations (A -> Snapshot -> B).
type CanonicalSnapshot struct {
	Version            int                       `json:"version"`
	ExportedAt         time.Time                 `json:"exportedAt"`
	SourceDriver       string                    `json:"sourceDriver"`
	RevocationEpoch    int64                     `json:"revocationEpoch,omitempty"`
	Roles              []RoleRecord              `json:"roles"`
	Users              []UserRecord              `json:"users"`
	Devices            []DeviceRecord            `json:"devices"`
	Profiles           []ProfileRecord           `json:"profiles"`
	CredentialBindings []CredentialBindingRecord `json:"credentialBindings"`
}

// ExportSnapshot reads all state from src into a deterministic CanonicalSnapshot.
func ExportSnapshot(ctx context.Context, src Store) (CanonicalSnapshot, error) {
	revocationEpoch, err := src.GetRevocationEpoch(ctx)
	if err != nil {
		return CanonicalSnapshot{}, fmt.Errorf("export revocation epoch: %w", err)
	}
	roles, err := src.ListRoles(ctx)
	if err != nil {
		return CanonicalSnapshot{}, fmt.Errorf("export roles: %w", err)
	}
	users, err := src.ListUsers(ctx)
	if err != nil {
		return CanonicalSnapshot{}, fmt.Errorf("export users: %w", err)
	}
	devices, err := src.ListDevices(ctx)
	if err != nil {
		return CanonicalSnapshot{}, fmt.Errorf("export devices: %w", err)
	}
	profiles, err := src.ListProfiles(ctx, "")
	if err != nil {
		return CanonicalSnapshot{}, fmt.Errorf("export profiles: %w", err)
	}
	bindings, err := src.ListCredentialBindings(ctx, "")
	if err != nil {
		return CanonicalSnapshot{}, fmt.Errorf("export credential bindings: %w", err)
	}

	sort.Slice(roles, func(i, j int) bool { return roles[i].ID < roles[j].ID })
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].ID < profiles[j].ID })
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].ID < bindings[j].ID })

	return CanonicalSnapshot{
		Version:            SnapshotVersion,
		ExportedAt:         time.Now().UTC(),
		SourceDriver:       src.Driver(),
		RevocationEpoch:    revocationEpoch,
		Roles:              roles,
		Users:              users,
		Devices:            devices,
		Profiles:           profiles,
		CredentialBindings: bindings,
	}, nil
}

// ImportSnapshot idempotently imports a CanonicalSnapshot into dst in strict foreign-key order.
func ImportSnapshot(ctx context.Context, dst Store, snap CanonicalSnapshot) error {
	if snap.Version != SnapshotVersion {
		return fmt.Errorf("unsupported snapshot version %d (expected %d)", snap.Version, SnapshotVersion)
	}

	// 1. Roles first (presets first, then custom roles; createdByUserId may reference users added in step 2,
	// so clear transient created_by_user_id on pass 1 if needed, then update after users exist).
	for _, r := range snap.Roles {
		initial := r
		if initial.CreatedByUserID != "" {
			initial.CreatedByUserID = ""
		}
		if err := dst.UpsertRole(ctx, initial); err != nil {
			return fmt.Errorf("import role %q: %w", r.ID, err)
		}
	}

	// 2. Users (depend on roles.id).
	for _, u := range snap.Users {
		if err := dst.UpsertUser(ctx, u); err != nil {
			return fmt.Errorf("import user %q: %w", u.ID, err)
		}
	}

	// 2b. Restore created_by_user_id references on custom roles now that users exist.
	for _, r := range snap.Roles {
		if r.CreatedByUserID == "" {
			continue
		}
		if err := dst.UpsertRole(ctx, r); err != nil {
			return fmt.Errorf("link role creator %q: %w", r.ID, err)
		}
	}

	// 3. Devices (optionally depend on users.id; normalize single-operator empty userId
	//    to DefaultAdminUserID when importing into multi-user backends).
	for _, d := range snap.Devices {
		if d.UserID == "" && dst.Driver() != DriverFile {
			d.UserID = DefaultAdminUserID
		}
		if err := dst.UpsertDevice(ctx, d); err != nil {
			return fmt.Errorf("import device %q: %w", d.ID, err)
		}
	}

	// 4. Profiles (depend on users.id).
	for _, p := range snap.Profiles {
		if err := dst.UpsertProfile(ctx, p); err != nil {
			return fmt.Errorf("import profile %q: %w", p.ID, err)
		}
	}

	// 5. CredentialBindings (depend on profiles.id).
	for _, b := range snap.CredentialBindings {
		if err := dst.UpsertCredentialBinding(ctx, b); err != nil {
			return fmt.Errorf("import credential binding %q: %w", b.ID, err)
		}
	}

	// 6. Preserve monotonic revocationEpoch so snapshot restores never regress epoch to 0.
	if snap.RevocationEpoch > 0 {
		if err := dst.EnsureRevocationEpochAtLeast(ctx, snap.RevocationEpoch); err != nil {
			return fmt.Errorf("import revocation epoch: %w", err)
		}
	}

	return nil
}
