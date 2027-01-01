package db

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDevicePeerPublicKeysAndRevocationEpochDualDrivers(t *testing.T) {
	t.Parallel()

	pubKeyA := strings.Repeat("a1", 32)
	pubKeyB := strings.Repeat("b2", 32)
	pubKeyC := strings.Repeat("c3", 32)
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

	type driverCase struct {
		name   string
		open   func(t *testing.T, dir string) Store
		reopen func(t *testing.T, dir string) Store
	}

	drivers := []driverCase{
		{
			name: "sqlite",
			open: func(t *testing.T, dir string) Store {
				st, err := OpenSQLite(context.Background(), filepath.Join(dir, "polyglot.db"), SQLiteOptions{})
				if err != nil {
					t.Fatalf("OpenSQLite: %v", err)
				}
				return st
			},
			reopen: func(t *testing.T, dir string) Store {
				st, err := OpenSQLite(context.Background(), filepath.Join(dir, "polyglot.db"), SQLiteOptions{})
				if err != nil {
					t.Fatalf("reopen OpenSQLite: %v", err)
				}
				return st
			},
		},
		{
			name: "file",
			open: func(t *testing.T, dir string) Store {
				st, err := OpenFile(dir)
				if err != nil {
					t.Fatalf("OpenFile: %v", err)
				}
				return st
			},
			reopen: func(t *testing.T, dir string) Store {
				st, err := OpenFile(dir)
				if err != nil {
					t.Fatalf("reopen OpenFile: %v", err)
				}
				return st
			},
		},
	}

	for _, dc := range drivers {
		dc := dc
		t.Run(dc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			dir := t.TempDir()

			st := dc.open(t, dir)
			t.Cleanup(func() { _ = st.Close() })

			// 1. Multiple devices without peer_public_key coexist cleanly (partial unique index).
			dev1 := DeviceRecord{
				ID:        "dev_01",
				UserID:    DefaultAdminUserID,
				Name:      "Workstation 1",
				Role:      "dual",
				TokenHash: strings.Repeat("11", 32),
				CreatedAt: now,
			}
			dev2 := DeviceRecord{
				ID:        "dev_02",
				UserID:    DefaultAdminUserID,
				Name:      "Phone 1",
				Role:      "client",
				TokenHash: strings.Repeat("22", 32),
				CreatedAt: now,
			}
			if err := st.UpsertDevice(ctx, dev1); err != nil {
				t.Fatalf("UpsertDevice(dev1): %v", err)
			}
			if err := st.UpsertDevice(ctx, dev2); err != nil {
				t.Fatalf("UpsertDevice(dev2): %v", err)
			}

			epoch0, err := st.GetRevocationEpoch(ctx)
			if err != nil || epoch0 != 0 {
				t.Fatalf("initial GetRevocationEpoch() = (%d, %v), want (0, nil)", epoch0, err)
			}

			// 2. SetDevicePeerPublicKey succeeds and enforces active uniqueness.
			if err := st.SetDevicePeerPublicKey(ctx, dev1.ID, pubKeyA, "sha256:fp-a1"); err != nil {
				t.Fatalf("SetDevicePeerPublicKey(dev1): %v", err)
			}
			// Idempotent update on the same device succeeds (and updates fingerprint).
			if err := st.SetDevicePeerPublicKey(ctx, dev1.ID, pubKeyA, "sha256:fp-a2"); err != nil {
				t.Fatalf("SetDevicePeerPublicKey(dev1 idempotent): %v", err)
			}
			// Claiming pubKeyA from another active device MUST fail with ErrConflict.
			if err := st.SetDevicePeerPublicKey(ctx, dev2.ID, pubKeyA, "sha256:fp-bad"); !errors.Is(err, ErrConflict) {
				t.Fatalf("SetDevicePeerPublicKey(dev2 duplicate) = %v, want ErrConflict", err)
			}
			// Unknown device MUST fail with ErrNotFound.
			if err := st.SetDevicePeerPublicKey(ctx, "dev_missing", pubKeyB, ""); !errors.Is(err, ErrNotFound) {
				t.Fatalf("SetDevicePeerPublicKey(missing) = %v, want ErrNotFound", err)
			}

			// 3. FindActiveDeviceByPeerPublicKey returns dev1 with updated fingerprint.
			found, err := st.FindActiveDeviceByPeerPublicKey(ctx, pubKeyA)
			if err != nil {
				t.Fatalf("FindActiveDeviceByPeerPublicKey(pubKeyA): %v", err)
			}
			if found.ID != dev1.ID || found.PeerPublicKey != pubKeyA || found.PeerCertFingerprint != "sha256:fp-a2" {
				t.Fatalf("unexpected FindActiveDeviceByPeerPublicKey result: %+v", found)
			}
			if _, err := st.FindActiveDeviceByPeerPublicKey(ctx, pubKeyB); !errors.Is(err, ErrNotFound) {
				t.Fatalf("FindActiveDeviceByPeerPublicKey(unknown) = %v, want ErrNotFound", err)
			}

			// 4. ListTrustedPeerDevices returns only keyed, active devices for the tenant.
			trusted, err := st.ListTrustedPeerDevices(ctx, DefaultAdminUserID)
			if err != nil {
				t.Fatalf("ListTrustedPeerDevices: %v", err)
			}
			if len(trusted) != 1 || trusted[0].ID != dev1.ID {
				t.Fatalf("ListTrustedPeerDevices = %+v, want [dev_01]", trusted)
			}

			// 5. Key rotation on dev1 works and releases old key.
			if err := st.SetDevicePeerPublicKey(ctx, dev1.ID, pubKeyB, "sha256:fp-b1"); err != nil {
				t.Fatalf("rotate dev1 to pubKeyB: %v", err)
			}
			if _, err := st.FindActiveDeviceByPeerPublicKey(ctx, pubKeyA); !errors.Is(err, ErrNotFound) {
				t.Fatalf("old rotated key pubKeyA still matched: %v", err)
			}
			if err := st.SetDevicePeerPublicKey(ctx, dev2.ID, pubKeyA, "sha256:fp-a3"); err != nil {
				t.Fatalf("dev2 claim released pubKeyA: %v", err)
			}

			// 6. RevokeDevice atomically increments revocationEpoch (idempotent on repeat),
			//    excludes dev2 from active lookups/trusted peers, and allows another active
			//    device to reclaim the revoked device's key.
			if err := st.RevokeDevice(ctx, dev2.ID, now.Add(time.Minute)); err != nil {
				t.Fatalf("RevokeDevice(dev2): %v", err)
			}
			if err := st.RevokeDevice(ctx, dev2.ID, now.Add(2*time.Minute)); err != nil {
				t.Fatalf("repeat RevokeDevice(dev2): %v", err)
			}
			epoch1, err := st.GetRevocationEpoch(ctx)
			if err != nil || epoch1 != 1 {
				t.Fatalf("GetRevocationEpoch() after revoke = (%d, %v), want (1, nil)", epoch1, err)
			}
			if _, err := st.FindActiveDeviceByPeerPublicKey(ctx, pubKeyA); !errors.Is(err, ErrNotFound) {
				t.Fatalf("revoked device pubKeyA must not match FindActiveDeviceByPeerPublicKey: %v", err)
			}
			if err := st.SetDevicePeerPublicKey(ctx, dev2.ID, pubKeyC, ""); !errors.Is(err, ErrConflict) {
				t.Fatalf("SetDevicePeerPublicKey on revoked device = %v, want ErrConflict", err)
			}
			// Re-pair a new device with pubKeyA now that dev2 is revoked.
			dev3 := DeviceRecord{
				ID:                  "dev_03",
				UserID:              DefaultAdminUserID,
				Name:                "Phone Re-paired",
				Role:                "client",
				TokenHash:           strings.Repeat("33", 32),
				PeerPublicKey:       pubKeyA,
				PeerCertFingerprint: "sha256:fp-a4",
				CreatedAt:           now.Add(3 * time.Minute),
			}
			if err := st.UpsertDevice(ctx, dev3); err != nil {
				t.Fatalf("UpsertDevice(dev3 reclaiming revoked pubKeyA): %v", err)
			}

			// 7. Reopen store from disk to verify persistence of keys and revocationEpoch.
			if err := st.Close(); err != nil {
				t.Fatalf("Close(): %v", err)
			}
			reopened := dc.reopen(t, dir)
			t.Cleanup(func() { _ = reopened.Close() })

			reEpoch, err := reopened.GetRevocationEpoch(ctx)
			if err != nil || reEpoch != 1 {
				t.Fatalf("reopened GetRevocationEpoch() = (%d, %v), want (1, nil)", reEpoch, err)
			}
			reFound, err := reopened.FindActiveDeviceByPeerPublicKey(ctx, pubKeyA)
			if err != nil || reFound.ID != dev3.ID {
				t.Fatalf("reopened FindActiveDeviceByPeerPublicKey(pubKeyA) = (%+v, %v), want dev_03", reFound, err)
			}
			reTrusted, err := reopened.ListTrustedPeerDevices(ctx, DefaultAdminUserID)
			if err != nil || len(reTrusted) != 2 {
				t.Fatalf("reopened ListTrustedPeerDevices = (%+v, %v), want 2 active devices", reTrusted, err)
			}
		})
	}
}

func TestSQLitePeerKeyExcludesDisabledUsersAndIsolatesTenants(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	sq, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "polyglot.db"), SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = sq.Close() })

	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	alice := UserRecord{
		ID:          "usr_alice",
		Username:    "alice",
		DisplayName: "Alice",
		RoleID:      PresetRoleMember,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	bob := UserRecord{
		ID:          "usr_bob",
		Username:    "bob",
		DisplayName: "Bob",
		RoleID:      PresetRoleMember,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := sq.UpsertUser(ctx, alice); err != nil {
		t.Fatalf("UpsertUser(alice): %v", err)
	}
	if err := sq.UpsertUser(ctx, bob); err != nil {
		t.Fatalf("UpsertUser(bob): %v", err)
	}

	aliceKey := strings.Repeat("d4", 32)
	bobKey := strings.Repeat("e5", 32)
	if err := sq.UpsertDevice(ctx, DeviceRecord{
		ID:            "dev_alice",
		UserID:        alice.ID,
		Name:          "Alice Mac",
		Role:          "dual",
		TokenHash:     strings.Repeat("44", 32),
		PeerPublicKey: aliceKey,
		CreatedAt:     now,
	}); err != nil {
		t.Fatalf("UpsertDevice(alice): %v", err)
	}
	if err := sq.UpsertDevice(ctx, DeviceRecord{
		ID:            "dev_bob",
		UserID:        bob.ID,
		Name:          "Bob Linux",
		Role:          "dual",
		TokenHash:     strings.Repeat("55", 32),
		PeerPublicKey: bobKey,
		CreatedAt:     now,
	}); err != nil {
		t.Fatalf("UpsertDevice(bob): %v", err)
	}

	alicePeers, err := sq.ListTrustedPeerDevices(ctx, alice.ID)
	if err != nil || len(alicePeers) != 1 || alicePeers[0].ID != "dev_alice" {
		t.Fatalf("ListTrustedPeerDevices(alice) = (%+v, %v), want [dev_alice]", alicePeers, err)
	}
	bobPeers, err := sq.ListTrustedPeerDevices(ctx, bob.ID)
	if err != nil || len(bobPeers) != 1 || bobPeers[0].ID != "dev_bob" {
		t.Fatalf("ListTrustedPeerDevices(bob) = (%+v, %v), want [dev_bob]", bobPeers, err)
	}

	// Disable Alice -> excluded from FindActiveDeviceByPeerPublicKey & ListTrustedPeerDevices,
	// and revocationEpoch bumps atomically.
	disabledAt := now.Add(time.Minute)
	alice.DisabledAt = &disabledAt
	alice.UpdatedAt = disabledAt
	if err := sq.UpsertUser(ctx, alice); err != nil {
		t.Fatalf("disable alice: %v", err)
	}

	if _, err := sq.FindActiveDeviceByPeerPublicKey(ctx, aliceKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled user device must not match FindActiveDeviceByPeerPublicKey: %v", err)
	}
	alicePeersAfter, err := sq.ListTrustedPeerDevices(ctx, alice.ID)
	if err != nil || len(alicePeersAfter) != 0 {
		t.Fatalf("disabled user ListTrustedPeerDevices = (%+v, %v), want []", alicePeersAfter, err)
	}
	epoch, err := sq.GetRevocationEpoch(ctx)
	if err != nil || epoch != 1 {
		t.Fatalf("GetRevocationEpoch after disabling user = (%d, %v), want (1, nil)", epoch, err)
	}
	// Bob remains unaffected.
	if got, err := sq.FindActiveDeviceByPeerPublicKey(ctx, bobKey); err != nil || got.ID != "dev_bob" {
		t.Fatalf("FindActiveDeviceByPeerPublicKey(bob) = (%+v, %v), want dev_bob", got, err)
	}
}

func TestRevocationEpochPreservedAcrossSnapshotAndLegacyMigrationAndEmptyUserParity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	key1 := strings.Repeat("1a", 32)
	key2 := strings.Repeat("2b", 32)
	key3 := strings.Repeat("3c", 32)

	// 1. Seed a FileStore with single-operator empty UserID devices and two revocations (epoch = 2).
	fileDir := t.TempDir()
	fs, err := OpenFile(fileDir)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = fs.Close() })

	for _, dev := range []DeviceRecord{
		{ID: "dev_keep", UserID: "", Name: "Keep", Role: "dual", TokenHash: strings.Repeat("a1", 32), PeerPublicKey: key1, CreatedAt: now},
		{ID: "dev_rev1", UserID: "", Name: "Rev1", Role: "client", TokenHash: strings.Repeat("a2", 32), PeerPublicKey: key2, CreatedAt: now},
		{ID: "dev_rev2", UserID: "", Name: "Rev2", Role: "client", TokenHash: strings.Repeat("a3", 32), PeerPublicKey: key3, CreatedAt: now},
	} {
		if err := fs.UpsertDevice(ctx, dev); err != nil {
			t.Fatalf("FileStore.UpsertDevice(%s): %v", dev.ID, err)
		}
	}
	if err := fs.RevokeDevice(ctx, "dev_rev1", now.Add(time.Minute)); err != nil {
		t.Fatalf("RevokeDevice(dev_rev1): %v", err)
	}
	if err := fs.RevokeDevice(ctx, "dev_rev2", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RevokeDevice(dev_rev2): %v", err)
	}
	fsEpoch, err := fs.GetRevocationEpoch(ctx)
	if err != nil || fsEpoch != 2 {
		t.Fatalf("FileStore epoch = (%d, %v), want 2", fsEpoch, err)
	}

	// Verify FileStore empty userID and DefaultAdminUserID return identical results.
	fsEmpty, _ := fs.ListTrustedPeerDevices(ctx, "")
	fsAdmin, _ := fs.ListTrustedPeerDevices(ctx, DefaultAdminUserID)
	if len(fsEmpty) != 1 || len(fsAdmin) != 1 || fsEmpty[0].ID != "dev_keep" || fsAdmin[0].ID != "dev_keep" {
		t.Fatalf("FileStore empty vs admin mismatch: empty=%+v admin=%+v", fsEmpty, fsAdmin)
	}

	// 2. Auto-migration path (LegacyDevicesJSONPath -> SQLite) preserves revocationEpoch = 2
	//    and matches empty userID / DefaultAdminUserID symmetrically.
	sqLegacy, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "legacy-migrated.db"), SQLiteOptions{
		LegacyDevicesJSONPath: filepath.Join(fileDir, DevicesFileName),
	})
	if err != nil {
		t.Fatalf("OpenSQLite(legacy): %v", err)
	}
	t.Cleanup(func() { _ = sqLegacy.Close() })

	legEpoch, err := sqLegacy.GetRevocationEpoch(ctx)
	if err != nil || legEpoch != 2 {
		t.Fatalf("legacy-migrated SQLite epoch = (%d, %v), want 2", legEpoch, err)
	}
	sqEmpty, err := sqLegacy.ListTrustedPeerDevices(ctx, "")
	if err != nil || len(sqEmpty) != 1 || sqEmpty[0].ID != "dev_keep" {
		t.Fatalf("SQLite ListTrustedPeerDevices(\"\") = (%+v, %v), want [dev_keep]", sqEmpty, err)
	}
	sqAdmin, err := sqLegacy.ListTrustedPeerDevices(ctx, DefaultAdminUserID)
	if err != nil || len(sqAdmin) != 1 || sqAdmin[0].ID != "dev_keep" {
		t.Fatalf("SQLite ListTrustedPeerDevices(admin) = (%+v, %v), want [dev_keep]", sqAdmin, err)
	}

	// 3. CanonicalSnapshot export/import (FileStore -> fresh SQLite) preserves revocationEpoch = 2
	//    and enforces monotonic non-regression when importing an older snapshot.
	snap, err := ExportSnapshot(ctx, fs)
	if err != nil {
		t.Fatalf("ExportSnapshot(fs): %v", err)
	}
	if snap.RevocationEpoch != 2 {
		t.Fatalf("snap.RevocationEpoch = %d, want 2", snap.RevocationEpoch)
	}

	sqSnap, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "snap-restored.db"), SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite(snap): %v", err)
	}
	t.Cleanup(func() { _ = sqSnap.Close() })

	if err := ImportSnapshot(ctx, sqSnap, snap); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}
	restoredEpoch, err := sqSnap.GetRevocationEpoch(ctx)
	if err != nil || restoredEpoch != 2 {
		t.Fatalf("snapshot-restored SQLite epoch = (%d, %v), want 2", restoredEpoch, err)
	}

	// Importing a stale snapshot with lower epoch=1 must NOT regress destination epoch=2.
	olderSnap := snap
	olderSnap.RevocationEpoch = 1
	if err := ImportSnapshot(ctx, sqSnap, olderSnap); err != nil {
		t.Fatalf("ImportSnapshot(older): %v", err)
	}
	afterOlderEpoch, err := sqSnap.GetRevocationEpoch(ctx)
	if err != nil || afterOlderEpoch != 2 {
		t.Fatalf("epoch regressed after older snapshot import: got %d, want 2", afterOlderEpoch)
	}
}
