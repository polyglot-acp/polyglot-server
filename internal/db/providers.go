package db

import "strings"

const (
	ProviderGemini    = "gemini"
	ProviderOpenAI    = "openai"
	ProviderAnthropic = "anthropic"
	ProviderXAI       = "xai"
)

// ProviderSpec is the single source of truth for canonical provider identifiers,
// accepted aliases, and worker environment variable mappings across policy checks,
// direct HTTP execution, credential lookup, and session hydration.
type ProviderSpec struct {
	CanonicalID   string
	Aliases       []string
	APIKeyEnvVars []string
	BaseURLEnvVar string
}

var providerSpecs = []ProviderSpec{
	{
		CanonicalID:   ProviderGemini,
		Aliases:       []string{"google", "google-gemini", "gemini-api"},
		APIKeyEnvVars: []string{"GEMINI_API_KEY"},
		BaseURLEnvVar: "GOOGLE_GEMINI_BASE_URL",
	},
	{
		CanonicalID:   ProviderOpenAI,
		Aliases:       []string{"openai-compatible", "codex"},
		APIKeyEnvVars: []string{"OPENAI_API_KEY", "CODEX_API_KEY"},
		BaseURLEnvVar: "OPENAI_BASE_URL",
	},
	{
		CanonicalID:   ProviderAnthropic,
		Aliases:       []string{"claude"},
		APIKeyEnvVars: []string{"ANTHROPIC_API_KEY"},
		BaseURLEnvVar: "ANTHROPIC_BASE_URL",
	},
	{
		CanonicalID:   ProviderXAI,
		Aliases:       []string{"grok"},
		APIKeyEnvVars: []string{"XAI_API_KEY"},
	},
}

var (
	providerSpecByCanonical map[string]ProviderSpec
	providerAliasToCanon    map[string]string
)

func init() {
	providerSpecByCanonical = make(map[string]ProviderSpec, len(providerSpecs))
	providerAliasToCanon = make(map[string]string, len(providerSpecs)*3)
	for _, spec := range providerSpecs {
		canon := strings.ToLower(strings.TrimSpace(spec.CanonicalID))
		spec.CanonicalID = canon
		providerSpecByCanonical[canon] = spec
		providerAliasToCanon[canon] = canon
		for _, alias := range spec.Aliases {
			norm := strings.ToLower(strings.TrimSpace(alias))
			if norm != "" {
				providerAliasToCanon[norm] = canon
			}
		}
	}
}

// CanonicalProviderID normalizes provider aliases (e.g. "google" -> "gemini",
// "codex" -> "openai", "claude" -> "anthropic") to a single canonical lowercase ID.
// Unknown/custom provider IDs are returned trimmed and lowercased.
func CanonicalProviderID(providerID string) string {
	norm := strings.ToLower(strings.TrimSpace(providerID))
	if norm == "" {
		return ""
	}
	if canon, ok := providerAliasToCanon[norm]; ok {
		return canon
	}
	return norm
}

// LookupProviderSpec resolves providerID (or any of its aliases) to its canonical ProviderSpec.
func LookupProviderSpec(providerID string) (ProviderSpec, bool) {
	canon := CanonicalProviderID(providerID)
	spec, ok := providerSpecByCanonical[canon]
	if !ok {
		return ProviderSpec{}, false
	}
	spec.Aliases = append([]string(nil), spec.Aliases...)
	spec.APIKeyEnvVars = append([]string(nil), spec.APIKeyEnvVars...)
	return spec, true
}

// ProviderSpecs returns a copy of all registered canonical provider specifications.
func ProviderSpecs() []ProviderSpec {
	out := make([]ProviderSpec, len(providerSpecs))
	for i, spec := range providerSpecs {
		spec.Aliases = append([]string(nil), spec.Aliases...)
		spec.APIKeyEnvVars = append([]string(nil), spec.APIKeyEnvVars...)
		out[i] = spec
	}
	return out
}

// MatchCredentialBinding resolves a credential binding for rawProviderID with
// deterministic precedence so exact bindings are never shadowed by aliases:
//  1. Exact case-insensitive match on rawProviderID
//  2. Exact case-insensitive match on canonical(rawProviderID)
//  3. Alias fallback where canonical(binding.ProviderID) == canonical(rawProviderID)
func MatchCredentialBinding(
	bindings []CredentialBindingRecord,
	rawProviderID string,
	canonical func(string) string,
) (CredentialBindingRecord, bool) {
	raw := strings.TrimSpace(rawProviderID)
	if raw == "" || len(bindings) == 0 {
		return CredentialBindingRecord{}, false
	}
	if canonical == nil {
		canonical = CanonicalProviderID
	}
	targetCanon := canonical(raw)
	var (
		canonMatch *CredentialBindingRecord
		aliasMatch *CredentialBindingRecord
	)
	for i := range bindings {
		b := &bindings[i]
		if strings.EqualFold(b.ProviderID, raw) {
			return *b, true
		}
		if canonMatch == nil && targetCanon != "" && strings.EqualFold(b.ProviderID, targetCanon) {
			canonMatch = b
		}
		if aliasMatch == nil && targetCanon != "" && canonical(b.ProviderID) == targetCanon {
			aliasMatch = b
		}
	}
	if canonMatch != nil {
		return *canonMatch, true
	}
	if aliasMatch != nil {
		return *aliasMatch, true
	}
	return CredentialBindingRecord{}, false
}
