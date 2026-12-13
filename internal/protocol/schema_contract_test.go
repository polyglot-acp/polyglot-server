package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// hubProtocolSchemaDoc captures the subset of JSON Schema Draft 2020-12 needed to
// validate TranscriptEntry payloads directly against the neutral SoT without adding
// third-party dependencies to go.mod.
type hubProtocolSchemaDoc struct {
	Defs map[string]jsonSchemaDef `json:"$defs"`
}

type jsonSchemaDef struct {
	Type                 any                      `json:"type"`
	Const                any                      `json:"const"`
	Enum                 []any                    `json:"enum"`
	Format               string                   `json:"format"`
	Ref                  string                   `json:"$ref"`
	OneOf                []jsonSchemaDef          `json:"oneOf"`
	Required             []string                 `json:"required"`
	AdditionalProperties any                      `json:"additionalProperties"`
	Properties           map[string]jsonSchemaDef `json:"properties"`
	Items                *jsonSchemaDef           `json:"items"`
}

func loadPinnedSoTSchema(t *testing.T) hubProtocolSchemaDoc {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "hub-protocol-v1.schema.json"))
	if err != nil {
		t.Fatalf("read pinned SoT schema: %v", err)
	}
	var doc hubProtocolSchemaDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse pinned SoT schema: %v", err)
	}
	return doc
}

// TestPinnedSchemaMatchesUpstreamSoT checks byte-for-byte parity against
// polyglot-acpd/spec/hub-protocol-v1.schema.json whenever the sibling SoT repository
// is checked out next to polyglot-server in local development.
func TestPinnedSchemaMatchesUpstreamSoT(t *testing.T) {
	t.Parallel()

	upstreamPath := filepath.Join("..", "..", "..", "polyglot-acpd", "spec", "hub-protocol-v1.schema.json")
	upstreamBytes, err := os.ReadFile(upstreamPath)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("sibling polyglot-acpd repo not present; validating against pinned testdata/hub-protocol-v1.schema.json")
		}
		t.Fatalf("read upstream SoT schema: %v", err)
	}
	pinnedBytes, err := os.ReadFile(filepath.Join("testdata", "hub-protocol-v1.schema.json"))
	if err != nil {
		t.Fatalf("read pinned SoT schema: %v", err)
	}

	upHash := sha256.Sum256(upstreamBytes)
	pinHash := sha256.Sum256(pinnedBytes)
	if upHash != pinHash {
		t.Fatalf("pinned testdata/hub-protocol-v1.schema.json (%s) drifted from upstream polyglot-acpd/spec/hub-protocol-v1.schema.json (%s); refresh testdata copy",
			hex.EncodeToString(pinHash[:8]), hex.EncodeToString(upHash[:8]))
	}
}

func TestTranscriptEntriesConformToHubProtocolV1Schema(t *testing.T) {
	t.Parallel()

	doc := loadPinnedSoTSchema(t)
	now := time.Date(2026, 12, 13, 15, 35, 0, 0, time.UTC)
	completed := now.Add(500 * time.Millisecond)
	exitZero := 0
	lineNum := 42

	samples := []struct {
		name  string
		entry TranscriptEntry
	}{
		{
			name:  "user_prompt",
			entry: NewUserPromptEntry("ent_u1", "Explain SQLite WAL mode.", now),
		},
		{
			name: "assistant_message",
			entry: NewAssistantMessageEntry(
				"ent_a1",
				"WAL allows concurrent readers alongside a single writer.",
				completed,
				"gemini",
				"gemini-4-hydrogen",
				&TokenUsage{
					InputTokens:  Int64Ptr(12),
					OutputTokens: Int64Ptr(18),
					TotalTokens:  Int64Ptr(30),
				},
				Int64Ptr(500),
			),
		},
		{
			name: "thought",
			entry: TranscriptEntry{
				ID:          "ent_th1",
				Timestamp:   now,
				Type:        EntryTypeThought,
				Text:        "Checking table schema alignment.",
				StartedAt:   &now,
				CompletedAt: &completed,
				AgentID:     "gemini",
				ModelID:     "gemini-4-hydrogen",
			},
		},
		{
			name: "tool_call",
			entry: TranscriptEntry{
				ID:         "ent_tc1",
				Timestamp:  now,
				Type:       EntryTypeToolCall,
				ToolCallID: "call_1",
				Title:      "Read file",
				Kind:       "read",
				Status:     "completed",
				Locations:  []ToolCallLocation{{Path: "ext/chat/chat.go", Line: &lineNum}},
				AgentID:    "agy",
			},
		},
		{
			name: "local_shell",
			entry: TranscriptEntry{
				ID:               "ent_sh1",
				Timestamp:        now,
				Type:             EntryTypeLocalShell,
				Command:          "go test ./...",
				WorkingDirectory: "/workspace",
				Stdout:           "ok",
				ExitCode:         &exitZero,
				IsRunning:        BoolPtr(false),
				SharedWithAgent:  BoolPtr(true),
				DurationMs:       Int64Ptr(250),
			},
		},
		{
			name: "provider_handoff",
			entry: TranscriptEntry{
				ID:           "ent_ho1",
				Timestamp:    now,
				Type:         EntryTypeProviderHandoff,
				FromAgentID:  "gemini",
				ToAgentID:    "codex",
				ToAgentName:  "Codex CLI",
				ToModelLabel: "gpt-5",
				SummaryNote:  "Upgraded to sandboxed worker",
			},
		},
	}

	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.entry)
			if err != nil {
				t.Fatalf("json.Marshal(%s): %v", tc.name, err)
			}
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				t.Fatalf("json.Unmarshal(%s): %v", tc.name, err)
			}
			if err := validateTranscriptEntryObject(doc, obj); err != nil {
				t.Fatalf("SoT schema validation failed for %s (%s): %v", tc.name, string(raw), err)
			}
		})
	}
}

func validateTranscriptEntryObject(doc hubProtocolSchemaDoc, obj map[string]any) error {
	teDef, ok := doc.Defs["TranscriptEntry"]
	if !ok {
		return fmt.Errorf("schema missing $defs.TranscriptEntry")
	}
	entryType, _ := obj["type"].(string)
	for _, branch := range teDef.OneOf {
		def := resolveSchemaRef(doc, branch)
		typeProp, hasType := def.Properties["type"]
		if !hasType || typeProp.Const != entryType {
			continue
		}
		return validateObjectAgainstDef(doc, def, obj, "$")
	}
	return fmt.Errorf("unknown TranscriptEntry.type %q not found in hub-protocol-v1.schema.json", entryType)
}

func resolveSchemaRef(doc hubProtocolSchemaDoc, def jsonSchemaDef) jsonSchemaDef {
	if def.Ref == "" {
		return def
	}
	const prefix = "#/$defs/"
	if len(def.Ref) > len(prefix) && def.Ref[:len(prefix)] == prefix {
		name := def.Ref[len(prefix):]
		if resolved, ok := doc.Defs[name]; ok {
			return resolved
		}
	}
	return def
}

func validateObjectAgainstDef(doc hubProtocolSchemaDoc, def jsonSchemaDef, obj map[string]any, path string) error {
	def = resolveSchemaRef(doc, def)
	for _, req := range def.Required {
		if _, present := obj[req]; !present {
			return fmt.Errorf("%s: missing required property %q", path, req)
		}
	}
	if b, ok := def.AdditionalProperties.(bool); ok && !b {
		for k := range obj {
			if _, allowed := def.Properties[k]; !allowed {
				return fmt.Errorf("%s: unexpected property %q (additionalProperties=false)", path, k)
			}
		}
	}
	for k, v := range obj {
		propDef, ok := def.Properties[k]
		if !ok {
			continue
		}
		if err := validateValueAgainstDef(doc, propDef, v, path+"."+k); err != nil {
			return err
		}
	}
	return nil
}

func validateValueAgainstDef(doc hubProtocolSchemaDoc, def jsonSchemaDef, val any, path string) error {
	def = resolveSchemaRef(doc, def)
	if len(def.OneOf) > 0 {
		var lastErr error
		for _, sub := range def.OneOf {
			if err := validateValueAgainstDef(doc, sub, val, path); err == nil {
				return nil
			} else {
				lastErr = err
			}
		}
		return fmt.Errorf("%s: did not match any oneOf branch (%v)", path, lastErr)
	}
	if def.Const != nil && val != def.Const {
		return fmt.Errorf("%s: got %v, want const %v", path, val, def.Const)
	}
	if len(def.Enum) > 0 {
		matched := false
		for _, allowed := range def.Enum {
			if val == allowed {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value %v not in enum %v", path, val, def.Enum)
		}
	}

	allowedTypes := normalizeAllowedTypes(def.Type)
	if len(allowedTypes) == 0 {
		return nil
	}
	actualType := jsonValueType(val)
	typeOK := false
	for _, allowed := range allowedTypes {
		if allowed == actualType || (allowed == "number" && actualType == "integer") {
			typeOK = true
			break
		}
	}
	if !typeOK {
		return fmt.Errorf("%s: type mismatch got %s (%v), want %v", path, actualType, val, allowedTypes)
	}

	if actualType == "string" && def.Format == "date-time" {
		if _, err := time.Parse(time.RFC3339Nano, val.(string)); err != nil {
			return fmt.Errorf("%s: invalid date-time %q: %w", path, val, err)
		}
	}
	if actualType == "object" {
		if m, ok := val.(map[string]any); ok {
			return validateObjectAgainstDef(doc, def, m, path)
		}
	}
	if actualType == "array" && def.Items != nil {
		if arr, ok := val.([]any); ok {
			for i, item := range arr {
				if err := validateValueAgainstDef(doc, *def.Items, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func normalizeAllowedTypes(raw any) []string {
	switch t := raw.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func jsonValueType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if x == float64(int64(x)) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", v)
	}
}
