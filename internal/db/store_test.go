package db

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadPresetsValidatesStaticJSON(t *testing.T) {
	t.Parallel()

	cfg, err := LoadPresets()
	if err != nil {
		t.Fatalf("LoadPresets() error = %v", err)
	}
	if cfg.Quotas.MaxCustomMRolesPerAdmin != 5 || cfg.Quotas.MaxCustomMRolesOrgTotal != 20 {
		t.Fatalf("unexpected default quotas: %+v", cfg.Quotas)
	}
	if len(cfg.AdminPermissions) != 7 {
		t.Fatalf("expected 7 admin permissions, got %d", len(cfg.AdminPermissions))
	}
	if len(cfg.Presets) != 3 {
		t.Fatalf("expected 3 built-in presets, got %d", len(cfg.Presets))
	}
}

func TestHierarchicalRoleSubsetValidation(t *testing.T) {
	t.Parallel()

	presets, err := LoadPresets()
	if err != nil {
		t.Fatalf("LoadPresets() error = %v", err)
	}
	byID := make(map[string]RoleRecord)
	for _, r := range presets.Presets {
		byID[r.ID] = r
	}
	saRole := byID[PresetRoleSA]
	adminRole := byID[PresetRoleAdmin]
	memberRole := byID[PresetRoleMember]

	// 1. A-tier admin can create a restricted family M-tier role.
	familyRole := RoleRecord{
		ID:       "role_family",
		Name:     "family_chat",
		BaseTier: TierM,
		CapabilityPolicy: CapabilityPolicy{
			AllowedProviders:   []string{"openai"},
			AllowShell:         false,
			AllowFileWrite:     false,
			AllowNetwork:       true,
			AllowComputerUse:   false,
			MonthlyBudgetCents: 2000,
		},
	}
	if err := ValidateCustomRoleMutation(adminRole, familyRole); err != nil {
		t.Fatalf("expected A-tier to create family M-tier role, got error = %v", err)
	}

	// 2. A-tier admin CANNOT escalate capabilities beyond their own (allowComputerUse=true).
	escalatedCap := familyRole
	escalatedCap.CapabilityPolicy.AllowComputerUse = true
	if err := ValidateCustomRoleMutation(adminRole, escalatedCap); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation for allowComputerUse, got %v", err)
	}

	// 3. A-tier admin CANNOT create an A-tier role or grant admin permissions to M-tier.
	customA := RoleRecord{
		ID:          "role_ops_admin",
		Name:        "ops_admin",
		BaseTier:    TierA,
		Permissions: []string{PermUsersRead},
	}
	if err := ValidateCustomRoleMutation(adminRole, customA); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected A-tier creating A-tier to fail with ErrPrivilegeEscalation, got %v", err)
	}
	if err := ValidateCustomRoleMutation(saRole, customA); err != nil {
		t.Fatalf("expected SA creating custom A-tier to succeed, got %v", err)
	}

	// 4. SA cannot create a custom SA role.
	customSA := RoleRecord{ID: "role_sa2", Name: "sa2", BaseTier: TierSA}
	if err := ValidateCustomRoleMutation(saRole, customSA); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected custom SA role to be rejected, got %v", err)
	}

	// 5. M-tier member cannot create any role.
	if err := ValidateCustomRoleMutation(memberRole, familyRole); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected M-tier creating role to fail, got %v", err)
	}

	// 6. Capped budget parent cannot produce unlimited (0) or higher budget child.
	cappedAdmin := adminRole
	cappedAdmin.CapabilityPolicy.MonthlyBudgetCents = 5000
	cappedAdmin.CapabilityPolicy.AllowedProviders = []string{"openai", "gemini"}

	unlimitedChild := familyRole
	unlimitedChild.CapabilityPolicy.MonthlyBudgetCents = 0
	if err := ValidateCustomRoleMutation(cappedAdmin, unlimitedChild); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected unlimited budget child under capped admin to fail, got %v", err)
	}

	badProviderChild := familyRole
	badProviderChild.CapabilityPolicy.AllowedProviders = []string{"anthropic"}
	if err := ValidateCustomRoleMutation(cappedAdmin, badProviderChild); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected disallowed provider child to fail, got %v", err)
	}
}

func TestSQLiteMigrationsLegacyImportAndSnapshotRoundtrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Seed a legacy FileStore with one paired device.
	legacyDir := t.TempDir()
	fs, err := OpenFile(legacyDir)
	if err != nil {
		t.Fatalf("OpenFile() error = %v", err)
	}
	defer fs.Close()

	now := time.Date(2026, 12, 13, 5, 0, 0, 0, time.UTC)
	legacyDev := DeviceRecord{
		ID:        "dev_legacy1",
		Name:      "Desktop Primary",
		Role:      "dual",
		TokenHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		CreatedAt: now,
	}
	if err := fs.UpsertDevice(ctx, legacyDev); err != nil {
		t.Fatalf("FileStore.UpsertDevice() error = %v", err)
	}

	// 2. Open SQLiteStore pointing at legacy devices.json -> auto-migrates device into usr_admin.
	dbPath := filepath.Join(t.TempDir(), "polyglot.db")
	sq, err := OpenSQLite(ctx, dbPath, SQLiteOptions{
		LegacyDevicesJSONPath: filepath.Join(legacyDir, DevicesFileName),
	})
	if err != nil {
		t.Fatalf("OpenSQLite() error = %v", err)
	}
	defer sq.Close()

	gotDev, err := sq.GetDevice(ctx, legacyDev.ID)
	if err != nil {
		t.Fatalf("GetDevice(legacy) error = %v", err)
	}
	if gotDev.UserID != DefaultAdminUserID {
		t.Fatalf("legacy device userId = %q, want %q", gotDev.UserID, DefaultAdminUserID)
	}

	// 3. Create an A-tier admin user, a custom M-tier role created by that admin, a family user,
	//    a profile, and an encrypted credential binding.
	adminUser := UserRecord{
		ID:          "usr_org_admin_1",
		Username:    "alice",
		DisplayName: "Alice Admin",
		RoleID:      PresetRoleAdmin,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := sq.UpsertUser(ctx, adminUser); err != nil {
		t.Fatalf("UpsertUser(admin) error = %v", err)
	}

	customRole := RoleRecord{
		ID:              "role_family_1",
		Name:            "family_chat",
		BaseTier:        TierM,
		IsPreset:        false,
		CreatedByUserID: adminUser.ID,
		Permissions:     []string{},
		CapabilityPolicy: CapabilityPolicy{
			AllowedProviders:   []string{"gemini"},
			AllowShell:         false,
			AllowFileWrite:     false,
			AllowNetwork:       true,
			AllowComputerUse:   false,
			MonthlyBudgetCents: 1500,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sq.UpsertRole(ctx, customRole); err != nil {
		t.Fatalf("UpsertRole(custom) error = %v", err)
	}

	counts, err := sq.CountCustomMRoles(ctx, adminUser.ID)
	if err != nil {
		t.Fatalf("CountCustomMRoles() error = %v", err)
	}
	if counts.ByCreator != 1 || counts.OrgTotal != 1 {
		t.Fatalf("unexpected custom M role counts: %+v", counts)
	}

	familyUser := UserRecord{
		ID:          "usr_family_1",
		Username:    "mom",
		DisplayName: "Mom",
		RoleID:      customRole.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := sq.UpsertUser(ctx, familyUser); err != nil {
		t.Fatalf("UpsertUser(family) error = %v", err)
	}

	// Deleting an in-use role must fail with ErrRoleInUse (FK ON DELETE RESTRICT).
	if err := sq.DeleteRole(ctx, customRole.ID); !errors.Is(err, ErrRoleInUse) {
		t.Fatalf("expected ErrRoleInUse when deleting assigned role, got %v", err)
	}

	profile := ProfileRecord{
		ID:        "prof_mom_default",
		UserID:    familyUser.ID,
		Name:      "Daily Chat",
		IsDefault: true,
		CapabilityPolicy: CapabilityPolicy{
			AllowedProviders:   []string{"gemini"},
			AllowNetwork:       true,
			MonthlyBudgetCents: 1000,
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := sq.UpsertProfile(ctx, profile); err != nil {
		t.Fatalf("UpsertProfile() error = %v", err)
	}

	binding := CredentialBindingRecord{
		ID:            "cred_1",
		ProfileID:     profile.ID,
		ProviderID:    "gemini",
		Mode:          CredentialModeAPIKey,
		EncryptedBlob: []byte{0x01, 0x02, 0x03},
		Nonce:         []byte{0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15},
		KeyVersion:    1,
		MetaJSON:      json.RawMessage(`{"masked":"AIza...9f1a"}`),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := sq.UpsertCredentialBinding(ctx, binding); err != nil {
		t.Fatalf("UpsertCredentialBinding() error = %v", err)
	}

	// 4. Export CanonicalSnapshot from SQLite #1 -> Import into fresh SQLite #2.
	snap, err := ExportSnapshot(ctx, sq)
	if err != nil {
		t.Fatalf("ExportSnapshot() error = %v", err)
	}

	sq2, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "polyglot-restored.db"), SQLiteOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite(sq2) error = %v", err)
	}
	defer sq2.Close()

	if err := ImportSnapshot(ctx, sq2, snap); err != nil {
		t.Fatalf("ImportSnapshot() error = %v", err)
	}

	restoredUser, err := sq2.GetUserByUsername(ctx, "MOM")
	if err != nil || restoredUser.RoleID != customRole.ID {
		t.Fatalf("restored family user mismatch: (%+v, %v)", restoredUser, err)
	}
	restoredBindings, err := sq2.ListCredentialBindings(ctx, profile.ID)
	if err != nil || len(restoredBindings) != 1 || restoredBindings[0].ProviderID != "gemini" {
		t.Fatalf("restored bindings mismatch: (%+v, %v)", restoredBindings, err)
	}
	restoredRole, err := sq2.GetRole(ctx, customRole.ID)
	if err != nil || restoredRole.CreatedByUserID != adminUser.ID {
		t.Fatalf("restored custom role creator mismatch: (%+v, %v)", restoredRole, err)
	}
}

func TestProviderSpecCanonicalizationAndPolicyAliases(t *testing.T) {
	t.Parallel()

	aliasCases := map[string]string{
		"google":        ProviderGemini,
		"google-gemini": ProviderGemini,
		"gemini-api":    ProviderGemini,
		"codex":         ProviderOpenAI,
		"OPENAI":        ProviderOpenAI,
		"claude":        ProviderAnthropic,
		"grok":          ProviderXAI,
		"custom-x":      "custom-x",
	}
	for in, want := range aliasCases {
		if got := CanonicalProviderID(in); got != want {
			t.Errorf("CanonicalProviderID(%q) = %q, want %q", in, got, want)
		}
	}

	codexSpec, ok := LookupProviderSpec("codex")
	if !ok || codexSpec.CanonicalID != ProviderOpenAI {
		t.Fatalf("LookupProviderSpec(codex) = (%+v, %v), want openai", codexSpec, ok)
	}
	if codexSpec.BaseURLEnvVar != "OPENAI_BASE_URL" || len(codexSpec.APIKeyEnvVars) < 2 {
		t.Fatalf("expected openai spec to include OPENAI_API_KEY + CODEX_API_KEY + OPENAI_BASE_URL, got %+v", codexSpec)
	}

	parent := CapabilityPolicy{AllowedProviders: []string{"gemini", "openai"}}
	if !parent.AllowsProvider("google") {
		t.Fatal("expected policy allowing gemini to permit alias google")
	}
	if !parent.AllowsProvider("codex") {
		t.Fatal("expected policy allowing openai to permit alias codex")
	}
	child := CapabilityPolicy{AllowedProviders: []string{"google", "codex"}}
	if err := child.IsSubsetOf(parent); err != nil {
		t.Fatalf("expected alias subset policy to pass IsSubsetOf: %v", err)
	}
	inter := parent.Intersect(CapabilityPolicy{AllowedProviders: []string{"google", "claude"}})
	if len(inter.AllowedProviders) != 1 || inter.AllowedProviders[0] != ProviderGemini {
		t.Fatalf("unexpected Intersect AllowedProviders: %+v", inter.AllowedProviders)
	}

	// Exact-match precedence: a "codex" binding sorted before "openai" must NOT shadow "openai".
	bindings := []CredentialBindingRecord{
		{ID: "cred_0001", ProviderID: "codex", Mode: CredentialModeOAuthHome},
		{ID: "cred_ffff", ProviderID: "openai", Mode: CredentialModeAPIKey},
	}
	gotOpenAI, ok := MatchCredentialBinding(bindings, "openai", nil)
	if !ok || gotOpenAI.ProviderID != "openai" || gotOpenAI.Mode != CredentialModeAPIKey {
		t.Fatalf("MatchCredentialBinding(openai) = (%+v, %v), want exact openai binding", gotOpenAI, ok)
	}
	gotCodex, ok := MatchCredentialBinding(bindings, "codex", nil)
	if !ok || gotCodex.ProviderID != "codex" || gotCodex.Mode != CredentialModeOAuthHome {
		t.Fatalf("MatchCredentialBinding(codex) = (%+v, %v), want exact codex binding", gotCodex, ok)
	}
	// When only the alias binding exists, canonical query falls back cleanly.
	gotFallback, ok := MatchCredentialBinding(bindings[:1], "openai", nil)
	if !ok || gotFallback.ProviderID != "codex" {
		t.Fatalf("MatchCredentialBinding(openai fallback) = (%+v, %v), want codex alias", gotFallback, ok)
	}
}

func TestValidatePresetConfigRejectsRBACDrift(t *testing.T) {
	t.Parallel()

	valid, err := LoadPresets()
	if err != nil {
		t.Fatalf("LoadPresets() error = %v", err)
	}
	if err := validatePresetConfig(valid); err != nil {
		t.Fatalf("embedded presets.json failed validation: %v", err)
	}

	// Missing a Go RBAC constant from presets.json must fail.
	missingPerm := valid
	missingPerm.AdminPermissions = append([]string(nil), valid.AdminPermissions[:len(valid.AdminPermissions)-1]...)
	if err := validatePresetConfig(missingPerm); err == nil {
		t.Fatal("expected validatePresetConfig to reject missing Go RBAC permission")
	}

	// Unknown permission in presets.json must fail.
	unknownPerm := valid
	unknownPerm.AdminPermissions = append(append([]string(nil), valid.AdminPermissions...), "ghost:perm")
	if err := validatePresetConfig(unknownPerm); err == nil {
		t.Fatal("expected validatePresetConfig to reject unknown permission")
	}

	// Duplicate permission in presets.json must fail.
	dupPerm := valid
	dupPerm.AdminPermissions = append(append([]string(nil), valid.AdminPermissions...), valid.AdminPermissions[0])
	if err := validatePresetConfig(dupPerm); err == nil {
		t.Fatal("expected validatePresetConfig to reject duplicate permission")
	}
}
