package db

import (
	"fmt"
	"strings"
)

// IsSubsetOf verifies that c never widens any capability or spend limit beyond parent.
func (c CapabilityPolicy) IsSubsetOf(parent CapabilityPolicy) error {
	if c.AllowShell && !parent.AllowShell {
		return fmt.Errorf("%w: allowShell exceeds parent policy", ErrPrivilegeEscalation)
	}
	if c.AllowFileWrite && !parent.AllowFileWrite {
		return fmt.Errorf("%w: allowFileWrite exceeds parent policy", ErrPrivilegeEscalation)
	}
	if c.AllowNetwork && !parent.AllowNetwork {
		return fmt.Errorf("%w: allowNetwork exceeds parent policy", ErrPrivilegeEscalation)
	}
	if c.AllowComputerUse && !parent.AllowComputerUse {
		return fmt.Errorf("%w: allowComputerUse exceeds parent policy", ErrPrivilegeEscalation)
	}
	if c.MonthlyBudgetCents < 0 {
		return fmt.Errorf("%w: negative monthlyBudgetCents", ErrPrivilegeEscalation)
	}
	if parent.MonthlyBudgetCents > 0 {
		if c.MonthlyBudgetCents == 0 || c.MonthlyBudgetCents > parent.MonthlyBudgetCents {
			return fmt.Errorf("%w: monthlyBudgetCents (%d) exceeds parent cap (%d)", ErrPrivilegeEscalation, c.MonthlyBudgetCents, parent.MonthlyBudgetCents)
		}
	}
	if err := stringAllowlistIsSubset(c.AllowedProviders, parent.AllowedProviders, "allowedProviders", CanonicalProviderID); err != nil {
		return err
	}
	if err := stringAllowlistIsSubset(c.AllowedModels, parent.AllowedModels, "allowedModels", normalizeLowerTrim); err != nil {
		return err
	}
	return nil
}

func normalizeLowerTrim(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func stringAllowlistIsSubset(child, parent []string, field string, normalize func(string) string) error {
	if len(parent) == 0 {
		// Parent is unrestricted; any child list (empty or explicit) is a subset.
		return nil
	}
	if len(child) == 0 {
		return fmt.Errorf("%w: unrestricted %s exceeds parent allowlist", ErrPrivilegeEscalation, field)
	}
	allowed := make(map[string]struct{}, len(parent))
	for _, entry := range parent {
		norm := normalize(entry)
		if norm != "" {
			allowed[norm] = struct{}{}
		}
	}
	for _, entry := range child {
		norm := normalize(entry)
		if norm == "" {
			continue
		}
		if _, ok := allowed[norm]; !ok {
			return fmt.Errorf("%w: %s entry %q not permitted by parent", ErrPrivilegeEscalation, field, entry)
		}
	}
	return nil
}

// PermissionsAreSubset verifies every permission in child is known and held by parent.
func PermissionsAreSubset(child, parent []string) error {
	presets, err := LoadPresets()
	if err != nil {
		return err
	}
	known := make(map[string]struct{}, len(presets.AdminPermissions))
	for _, p := range presets.AdminPermissions {
		known[p] = struct{}{}
	}
	parentSet := make(map[string]struct{}, len(parent))
	for _, p := range parent {
		parentSet[p] = struct{}{}
	}
	for _, p := range child {
		if _, ok := known[p]; !ok {
			return fmt.Errorf("%w: unknown admin permission %q", ErrPrivilegeEscalation, p)
		}
		if _, ok := parentSet[p]; !ok {
			return fmt.Errorf("%w: admin permission %q not held by creator", ErrPrivilegeEscalation, p)
		}
	}
	return nil
}

// HasPermission reports whether role contains perm.
func (r RoleRecord) HasPermission(perm string) bool {
	for _, p := range r.Permissions {
		if p == perm {
			return true
		}
	}
	return false
}

// ValidateCustomRoleMutation enforces the SA/A/M tier hierarchy and strict subset invariants
// when creatorRole creates or modifies target.
func ValidateCustomRoleMutation(creatorRole, target RoleRecord) error {
	if target.IsPreset {
		return fmt.Errorf("%w: built-in presets cannot be mutated", ErrPrivilegeEscalation)
	}
	if !IsValidTier(target.BaseTier) {
		return fmt.Errorf("%w: invalid baseTier %q", ErrPrivilegeEscalation, target.BaseTier)
	}

	switch creatorRole.BaseTier {
	case TierSA:
		if target.BaseTier == TierSA {
			return fmt.Errorf("%w: custom SA roles are not allowed; assign built-in SA preset instead", ErrPrivilegeEscalation)
		}
		if target.BaseTier == TierA && !creatorRole.HasPermission(PermRolesManageA) {
			return fmt.Errorf("%w: creator lacks %s", ErrPrivilegeEscalation, PermRolesManageA)
		}
		if target.BaseTier == TierM && !creatorRole.HasPermission(PermRolesManageM) {
			return fmt.Errorf("%w: creator lacks %s", ErrPrivilegeEscalation, PermRolesManageM)
		}
	case TierA:
		if target.BaseTier != TierM {
			return fmt.Errorf("%w: A-tier admins can only define M-tier custom roles", ErrPrivilegeEscalation)
		}
		if !creatorRole.HasPermission(PermRolesManageM) {
			return fmt.Errorf("%w: creator lacks %s", ErrPrivilegeEscalation, PermRolesManageM)
		}
	default:
		return fmt.Errorf("%w: M-tier members cannot manage roles", ErrPrivilegeEscalation)
	}

	if target.BaseTier == TierM && len(target.Permissions) > 0 {
		return fmt.Errorf("%w: M-tier roles cannot hold admin permissions", ErrPrivilegeEscalation)
	}
	if err := PermissionsAreSubset(target.Permissions, creatorRole.Permissions); err != nil {
		return err
	}
	if err := target.CapabilityPolicy.IsSubsetOf(creatorRole.CapabilityPolicy); err != nil {
		return err
	}
	return nil
}

// AllowsProvider reports whether providerID is permitted under c.AllowedProviders.
// An empty allowlist permits any provider. Provider aliases are normalized via CanonicalProviderID.
func (c CapabilityPolicy) AllowsProvider(providerID string) bool {
	if len(c.AllowedProviders) == 0 {
		return true
	}
	target := CanonicalProviderID(providerID)
	if target == "" {
		return false
	}
	for _, entry := range c.AllowedProviders {
		if CanonicalProviderID(entry) == target {
			return true
		}
	}
	return false
}

// AllowsModel reports whether modelID is permitted under c.AllowedModels.
// An empty allowlist permits any model.
func (c CapabilityPolicy) AllowsModel(modelID string) bool {
	if len(c.AllowedModels) == 0 {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(modelID))
	if target == "" {
		return false
	}
	for _, entry := range c.AllowedModels {
		if strings.ToLower(strings.TrimSpace(entry)) == target {
			return true
		}
	}
	return false
}

// RequiresSandboxOS reports whether c permits any OS/host execution capability.
func (c CapabilityPolicy) RequiresSandboxOS() bool {
	return c.AllowShell || c.AllowFileWrite || c.AllowComputerUse
}

// Intersect computes the strict intersection of rolePolicy and profilePolicy so a
// profile can never retain capabilities that were subsequently revoked on its role.
func (c CapabilityPolicy) Intersect(other CapabilityPolicy) CapabilityPolicy {
	budget := c.MonthlyBudgetCents
	if other.MonthlyBudgetCents > 0 && (budget == 0 || other.MonthlyBudgetCents < budget) {
		budget = other.MonthlyBudgetCents
	}
	return CapabilityPolicy{
		AllowedProviders:   intersectAllowlists(c.AllowedProviders, other.AllowedProviders, CanonicalProviderID, true),
		AllowedModels:      intersectAllowlists(c.AllowedModels, other.AllowedModels, normalizeLowerTrim, false),
		AllowShell:         c.AllowShell && other.AllowShell,
		AllowFileWrite:     c.AllowFileWrite && other.AllowFileWrite,
		AllowNetwork:       c.AllowNetwork && other.AllowNetwork,
		AllowComputerUse:   c.AllowComputerUse && other.AllowComputerUse,
		MonthlyBudgetCents: budget,
	}
}

func intersectAllowlists(a, b []string, normalize func(string) string, emitNormalized bool) []string {
	if len(a) == 0 {
		return append([]string(nil), b...)
	}
	if len(b) == 0 {
		return append([]string(nil), a...)
	}
	setB := make(map[string]struct{}, len(b))
	for _, entry := range b {
		norm := normalize(entry)
		if norm != "" {
			setB[norm] = struct{}{}
		}
	}
	out := make([]string, 0, len(a))
	seen := make(map[string]struct{}, len(a))
	for _, entry := range a {
		norm := normalize(entry)
		if norm == "" {
			continue
		}
		if _, ok := setB[norm]; !ok {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		if emitNormalized {
			out = append(out, norm)
		} else {
			out = append(out, strings.TrimSpace(entry))
		}
	}
	return out
}
