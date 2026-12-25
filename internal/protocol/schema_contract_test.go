package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

// hubProtocolSchemaDoc captures the subset of JSON Schema Draft 2020-12 needed to
// validate envelopes and TranscriptEntry payloads directly against the neutral SoT
// without adding third-party dependencies to go.mod.
type hubProtocolSchemaDoc struct {
	Required             []string                 `json:"required"`
	AdditionalProperties any                      `json:"additionalProperties"`
	Properties           map[string]jsonSchemaDef `json:"properties"`
	AllOf                []jsonSchemaIfThen       `json:"allOf"`
	Defs                 map[string]jsonSchemaDef `json:"$defs"`
}

type jsonSchemaIfThen struct {
	If   jsonSchemaDef `json:"if"`
	Then jsonSchemaDef `json:"then"`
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
	MinItems             *int                     `json:"minItems"`
	MaxItems             *int                     `json:"maxItems"`
}

type goldenHubFixtureBundle struct {
	SchemaVersion int                        `json:"schemaVersion"`
	Cases         map[string]json.RawMessage `json:"cases"`
}

func assertNoDuplicateJSONKeys(t *testing.T, raw []byte, label string) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func(path string) error
	walk = func(path string) error {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return fmt.Errorf("%s key: %w", path, err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return fmt.Errorf("%s: expected string key, got %T", path, keyTok)
				}
				if _, dup := seen[key]; dup {
					return fmt.Errorf("%s: duplicate JSON key %q", path, key)
				}
				seen[key] = struct{}{}
				if err := walk(path + "." + key); err != nil {
					return err
				}
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return fmt.Errorf("%s: expected closing '}'", path)
			}
		case '[':
			idx := 0
			for dec.More() {
				if err := walk(fmt.Sprintf("%s[%d]", path, idx)); err != nil {
					return err
				}
				idx++
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return fmt.Errorf("%s: expected closing ']'", path)
			}
		}
		return nil
	}
	if err := walk("$"); err != nil {
		t.Fatalf("%s failed strict duplicate-key check: %v", label, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("%s has trailing data after JSON document: %v", label, err)
	}
}

func loadPinnedSoTSchema(t *testing.T) hubProtocolSchemaDoc {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "hub-protocol-v1.schema.json"))
	if err != nil {
		t.Fatalf("read pinned SoT schema: %v", err)
	}
	assertNoDuplicateJSONKeys(t, raw, "testdata/hub-protocol-v1.schema.json")
	var doc hubProtocolSchemaDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse pinned SoT schema: %v", err)
	}
	return doc
}

func loadPinnedGoldenFixtures(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "hub_protocol_v1_golden.json"))
	if err != nil {
		t.Fatalf("read pinned golden fixtures: %v", err)
	}
	assertNoDuplicateJSONKeys(t, raw, "testdata/hub_protocol_v1_golden.json")
	var bundle goldenHubFixtureBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("parse pinned golden fixtures: %v", err)
	}
	if len(bundle.Cases) == 0 {
		t.Fatalf("pinned golden fixtures contain no cases")
	}
	return bundle.Cases
}

func assertPinnedMatchesUpstream(t *testing.T, pinnedRel string, upstreamRel ...string) {
	t.Helper()
	specRoot := os.Getenv("POLYGLOT_ACPD_SPEC_DIR")
	if specRoot == "" {
		specRoot = filepath.Join("..", "..", "..", "polyglot-acpd", "spec")
	}
	upstreamPath := filepath.Join(append([]string{specRoot}, upstreamRel...)...)
	upstreamBytes, err := os.ReadFile(upstreamPath)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skipf("sibling polyglot-acpd repo not present; validating against pinned %s", pinnedRel)
		}
		t.Fatalf("read upstream SoT %s: %v", upstreamPath, err)
	}
	pinnedBytes, err := os.ReadFile(pinnedRel)
	if err != nil {
		t.Fatalf("read pinned %s: %v", pinnedRel, err)
	}
	upHash := sha256.Sum256(upstreamBytes)
	pinHash := sha256.Sum256(pinnedBytes)
	if upHash != pinHash {
		t.Fatalf("pinned %s (%s) drifted from upstream %s (%s); refresh testdata copy",
			pinnedRel, hex.EncodeToString(pinHash[:8]), upstreamPath, hex.EncodeToString(upHash[:8]))
	}
}

// TestPinnedSchemaMatchesUpstreamSoT checks byte-for-byte parity against
// polyglot-acpd/spec/hub-protocol-v1.schema.json when the sibling SoT repo is present.
func TestPinnedSchemaMatchesUpstreamSoT(t *testing.T) {
	t.Parallel()
	assertPinnedMatchesUpstream(t, filepath.Join("testdata", "hub-protocol-v1.schema.json"), "hub-protocol-v1.schema.json")
}

// TestPinnedGoldenFixturesMatchUpstreamSoT checks byte-for-byte parity against
// polyglot-acpd/spec/fixtures/hub_protocol_v1_golden.json when the sibling SoT repo is present.
func TestPinnedGoldenFixturesMatchUpstreamSoT(t *testing.T) {
	t.Parallel()
	assertPinnedMatchesUpstream(t, filepath.Join("testdata", "hub_protocol_v1_golden.json"), "fixtures", "hub_protocol_v1_golden.json")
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
		if resolved, ok := doc.Defs[def.Ref[len(prefix):]]; ok {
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
	if actualType == "array" {
		if arr, ok := val.([]any); ok {
			if def.MinItems != nil && len(arr) < *def.MinItems {
				return fmt.Errorf("%s: array length %d < minItems %d", path, len(arr), *def.MinItems)
			}
			if def.MaxItems != nil && len(arr) > *def.MaxItems {
				return fmt.Errorf("%s: array length %d > maxItems %d", path, len(arr), *def.MaxItems)
			}
			if def.Items != nil {
				for i, item := range arr {
					if err := validateValueAgainstDef(doc, *def.Items, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
						return err
					}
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

func lookupEnvelopePayloadDef(doc hubProtocolSchemaDoc, msgType string) (jsonSchemaDef, bool) {
	for _, rule := range doc.AllOf {
		typeCond, ok := rule.If.Properties["type"]
		if !ok || typeCond.Const != msgType {
			continue
		}
		if payloadDef, hasPayload := rule.Then.Properties["payload"]; hasPayload {
			return payloadDef, true
		}
	}
	return jsonSchemaDef{}, false
}

// assertPreservedNonNullFields checks that every non-null, non-false-zero-default field in
// src (decoded from an upstream golden fixture) survives Go struct round-tripping in dst.
func assertPreservedNonNullFields(src, dst any, path string) error {
	switch s := src.(type) {
	case map[string]any:
		d, ok := dst.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected object after round-trip, got %T", path, dst)
		}
		for k, sv := range s {
			if sv == nil {
				continue
			}
			// Go omitempty intentionally omits explicit zero values on optional booleans/empty slices/zeros.
			dv, exists := d[k]
			if !exists {
				if isOmitEmptyZero(sv) {
					continue
				}
				return fmt.Errorf("%s.%s: dropped during Go struct round-trip (orig=%#v)", path, k, sv)
			}
			if err := assertPreservedNonNullFields(sv, dv, path+"."+k); err != nil {
				return err
			}
		}
		return nil
	case []any:
		d, ok := dst.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array after round-trip, got %T", path, dst)
		}
		if len(s) != len(d) {
			return fmt.Errorf("%s: array length changed %d -> %d", path, len(s), len(d))
		}
		for i := range s {
			if err := assertPreservedNonNullFields(s[i], d[i], fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
		return nil
	default:
		if !reflect.DeepEqual(src, dst) {
			// Accept equivalent RFC3339 timestamps (e.g. "+00:00" vs "Z").
			if sStr, ok1 := src.(string); ok1 {
				if dStr, ok2 := dst.(string); ok2 {
					t1, err1 := time.Parse(time.RFC3339Nano, sStr)
					t2, err2 := time.Parse(time.RFC3339Nano, dStr)
					if err1 == nil && err2 == nil && t1.Equal(t2) {
						return nil
					}
				}
			}
			return fmt.Errorf("%s: value changed %#v -> %#v", path, src, dst)
		}
		return nil
	}
}

func isOmitEmptyZero(v any) bool {
	switch x := v.(type) {
	case bool:
		return !x
	case float64:
		return x == 0
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	default:
		return false
	}
}

// payloadRegistry maps every typed Hub Protocol v1 envelope type to a fresh target struct
// so golden fixture validation automatically verifies Go wire parity without hand-rolled per-field assertions.
var payloadRegistry = map[string]func() any{
	TypeApprovalDecide:               func() any { return new(ApprovalDecisionPayload) },
	TypeApprovalRequested:            func() any { return new(ApprovalRequestPayload) },
	TypeHostHookInvoke:               func() any { return new(HostHookInvokePayload) },
	TypeHostHookResult:               func() any { return new(HostHookResultPayload) },
	TypeNodeFileTransferAbort:        func() any { return new(NodeFileTransferAbortPayload) },
	TypeNodeFileTransferChunk:        func() any { return new(NodeFileTransferChunkPayload) },
	TypeNodeFileTransferCommit:       func() any { return new(NodeFileTransferCommitPayload) },
	TypeNodeFileTransferInit:         func() any { return new(NodeFileTransferInitPayload) },
	TypeNodeInventory:                func() any { return new(NodeInventoryPayload) },
	TypeOrchestrationChildCompleted:  func() any { return new(ChildCompletedPayload) },
	TypePromptSend:                   func() any { return new(SessionPromptPayload) },
	TypeSendToSession:                func() any { return new(SessionDispatchPayload) },
	TypeSessionBackgroundTaskCancel:  func() any { return new(SessionBackgroundTaskCancelPayload) },
	TypeSessionBranchBroadcast:       func() any { return new(SessionBranchBroadcastPayload) },
	TypeSessionBranchBroadcastResult: func() any { return new(SessionBranchBroadcastResultPayload) },
	TypeSessionBranchCancel:          func() any { return new(SessionBranchCancelPayload) },
	TypeSessionBranchDispose:         func() any { return new(SessionBranchDisposePayload) },
	TypeSessionBranchDisposed:        func() any { return new(SessionBranchDisposedPayload) },
	TypeSessionBranchFork:            func() any { return new(SessionBranchForkPayload) },
	TypeSessionBranchLand:            func() any { return new(SessionBranchLandPayload) },
	TypeSessionBranchLandBatch:       func() any { return new(SessionBranchLandBatchPayload) },
	TypeSessionBranchLandBatchResult: func() any { return new(SessionBranchLandBatchResultPayload) },
	TypeSessionBranchLandResult:      func() any { return new(SessionBranchLandResultPayload) },
	TypeSessionBranchPeek:            func() any { return new(SessionBranchPeekPayload) },
	TypeSessionBranchPeekResult:      func() any { return new(SessionBranchPeekResultPayload) },
	TypeSessionBranchPrune:           func() any { return new(SessionBranchPrunePayload) },
	TypeSessionBranchRestore:         func() any { return new(SessionBranchRestorePayload) },
	TypeSessionBranchSend:            func() any { return new(SessionBranchSendPayload) },
	TypeSessionBranchUpdate:          func() any { return new(SessionBranchUpdatePayload) },
	TypeSessionCompact:               func() any { return new(SessionCompactPayload) },
	TypeSessionCreate:                func() any { return new(SessionCreatePayload) },
	TypeSessionDelta:                 func() any { return new(SessionDeltaPayload) },
	TypeSessionList:                  func() any { return new(SessionListPayload) },
	TypeSessionListResult:            func() any { return new(SessionListResultPayload) },
	TypeSessionMainlineReset:         func() any { return new(SessionMainlineResetPayload) },
	TypeSessionMainlineResetResult:   func() any { return new(SessionMainlineResetResultPayload) },
	TypeSessionMainlineUndoReset:     func() any { return new(SessionMainlineUndoResetPayload) },
	TypeSessionSearch:                func() any { return new(SessionSearchPayload) },
	TypeSessionSnapshot:              func() any { return new(SessionSnapshotPayload) },
	TypeSessionSubscribe:             func() any { return new(SessionSubscribePayload) },
}

// TestAllGoldenHubFixturesValidateAndRoundTripAgainstSoTSchema validates EVERY golden fixture
// against the SoT schema AND round-trips every typed payload through its Go struct to guarantee
// zero dropped/renamed fields or schema drift.
func TestAllGoldenHubFixturesValidateAndRoundTripAgainstSoTSchema(t *testing.T) {
	t.Parallel()

	doc := loadPinnedSoTSchema(t)
	cases := loadPinnedGoldenFixtures(t)
	rootDef := jsonSchemaDef{
		Type:                 "object",
		Required:             doc.Required,
		AdditionalProperties: doc.AdditionalProperties,
		Properties:           doc.Properties,
	}

	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			raw := cases[name]
			var env Envelope
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatalf("unmarshal envelope: %v", err)
			}
			if err := env.Validate(); err != nil {
				t.Fatalf("Envelope.Validate(): %v", err)
			}

			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				t.Fatalf("unmarshal generic envelope: %v", err)
			}
			if err := validateObjectAgainstDef(doc, rootDef, obj, name); err != nil {
				t.Fatalf("root envelope schema validation failed: %v", err)
			}

			payloadDef, found := lookupEnvelopePayloadDef(doc, env.Type)
			if !found {
				t.Fatalf("schema missing allOf payload definition for envelope type %q", env.Type)
			}
			if err := validateValueAgainstDef(doc, payloadDef, obj["payload"], name+".payload"); err != nil {
				t.Fatalf("payload schema validation failed: %v", err)
			}

			factory, hasGoStruct := payloadRegistry[env.Type]
			if !hasGoStruct {
				if env.Type != "engine.lagged" {
					t.Fatalf("unregistered golden envelope type %q: add Go struct to payloadRegistry", env.Type)
				}
				return
			}

			target := factory()
			if err := json.Unmarshal(env.Payload, target); err != nil {
				t.Fatalf("unmarshal %s into %T: %v", name, target, err)
			}
			reencoded, err := json.Marshal(target)
			if err != nil {
				t.Fatalf("re-marshal %s from %T: %v", name, target, err)
			}
			var redecoded any
			if err := json.Unmarshal(reencoded, &redecoded); err != nil {
				t.Fatalf("decode re-marshaled %s: %v", name, err)
			}
			if err := validateValueAgainstDef(doc, payloadDef, redecoded, name+".roundtrip"); err != nil {
				t.Fatalf("round-trip schema validation failed (%s): %v", string(reencoded), err)
			}
			if err := assertPreservedNonNullFields(obj["payload"], redecoded, name+".payload"); err != nil {
				t.Fatalf("round-trip field preservation failed: %v", err)
			}
		})
	}
}

func TestTranscriptEntriesConformToHubProtocolV1Schema(t *testing.T) {
	t.Parallel()

	doc := loadPinnedSoTSchema(t)
	now := time.Date(2026, 12, 13, 15, 35, 0, 0, time.UTC)
	completed := now.Add(500 * time.Millisecond)
	exitZero, lineNum, startTurn, endTurn := 0, 42, 1, 2
	summary := "Retained open TODOs and architecture constraints."

	quotedPrompt := NewUserPromptEntry("ent_u1", "Explain SQLite WAL mode.", now)
	quotedPrompt.Attachments = []PromptAttachmentSummary{{
		Kind:            "quote",
		DisplayName:     "Turn 1-2",
		SourceSessionID: "sess-quote-1",
		SourceEntryID:   "ent-1",
		SourceEntryIDs:  []string{"ent-1", "ent-2"},
		TurnIndex:       &startTurn,
		EndTurnIndex:    &endTurn,
		QuotedText:      "Line one\n\nLine two",
		Comment:         "Please explain both turns.",
	}}

	samples := []struct {
		name  string
		entry TranscriptEntry
	}{
		{"user_prompt_with_bound_quote", quotedPrompt},
		{
			"assistant_message",
			NewAssistantMessageEntry("ent_a1", "WAL allows concurrent readers.", completed, "gemini", "gemini-4-hydrogen",
				&TokenUsage{InputTokens: Int64Ptr(12), OutputTokens: Int64Ptr(18), TotalTokens: Int64Ptr(30)}, Int64Ptr(500)),
		},
		{
			"thought",
			TranscriptEntry{ID: "ent_th1", Timestamp: now, Type: EntryTypeThought, Text: "Checking alignment.", StartedAt: &now, CompletedAt: &completed, AgentID: "gemini", ModelID: "gemini-4-hydrogen"},
		},
		{
			"tool_call",
			TranscriptEntry{ID: "ent_tc1", Timestamp: now, Type: EntryTypeToolCall, ToolCallID: "call_1", Title: "Read file", Kind: "read", Status: "completed", Locations: []ToolCallLocation{{Path: "ext/chat/chat.go", Line: &lineNum}}, AgentID: "agy"},
		},
		{
			"local_shell",
			TranscriptEntry{ID: "ent_sh1", Timestamp: now, Type: EntryTypeLocalShell, Command: "go test ./...", WorkingDirectory: "/workspace", Stdout: "ok", ExitCode: &exitZero, IsRunning: BoolPtr(false), SharedWithAgent: BoolPtr(true), DurationMs: Int64Ptr(250)},
		},
		{
			"provider_handoff",
			TranscriptEntry{ID: "ent_ho1", Timestamp: now, Type: EntryTypeProviderHandoff, FromAgentID: "gemini", ToAgentID: "codex", ToAgentName: "Codex CLI", ToModelLabel: "gpt-5", SummaryNote: "Upgraded to sandboxed worker"},
		},
		{
			"compaction",
			TranscriptEntry{ID: "ent_cmp1", Timestamp: now, Type: EntryTypeCompaction, Status: "completed", Trigger: "manual", Summary: &summary, TokensBefore: Int64Ptr(180000), TokensAfter: Int64Ptr(24000)},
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

// TestProtocolPayloadContractsAndWireEdgeCases validates typed structs not covered by golden
// fixtures (session.list, session.list.result, session.hydrate, session.create/update, bound quotes)
// and pins wire-format edge cases (explicit empty slices vs omitted, broadcast cap, hook timeout bounds).
func TestProtocolPayloadContractsAndWireEdgeCases(t *testing.T) {
	t.Parallel()

	doc := loadPinnedSoTSchema(t)
	now := time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC)
	timeout, limit, startTurn, endTurn, msgCount := 2000, 50, 1, 2, 3
	projectID, activeID, srcSess, srcEntry, agentID := "acme/demo-app", "sess-1", "sess-quote-1", "ent-1", "agy"
	quoted, comment, preview := "Line one\n\nLine two", "Explain both turns.", "Checked auth paths."
	updateSubs := []HookSubscription{{Event: HookEventOnPermissionRequest, TimeoutMs: &timeout, FailurePolicy: HookFailurePolicyFailClosed}}

	tenTargets := make([]BranchTargetSpec, 10)
	for i := range tenTargets {
		tenTargets[i] = BranchTargetSpec{AgentProfileID: "gemini"}
	}

	checks := []struct {
		def string
		val any
	}{
		{"SessionListRequest", SessionListPayload{ProjectID: &projectID, Pinned: BoolPtr(true), Limit: &limit}},
		{"SessionListResult", SessionListResultPayload{
			ActiveSessionID: &activeID,
			Sessions: []SessionSummary{{
				ID: "sess-1", Title: "Demo", WorkspacePath: "/workspace", HasWorkspace: true,
				AgentID: "agy", Pinned: false, Status: "idle", EntryCount: 2,
			}},
		}},
		{"SessionSnapshot", SessionSnapshotPayload{
			Header: SessionSummary{
				ID: "sess-1", Title: "Demo", WorkspacePath: "/workspace", HasWorkspace: true,
				AgentID: "agy", Status: "idle", EntryCount: 1,
			},
			Seq:     1,
			Entries: []TranscriptEntry{NewUserPromptEntry("u1", "hi", now)},
		}},
		{"SessionCreateRequest", SessionCreatePayload{
			HookSubscriptions: []HookSubscription{{Event: HookEventBeforePrompt, TimeoutMs: &timeout, FailurePolicy: HookFailurePolicyFailOpen}},
		}},
		{"SessionUpdateRequest", SessionUpdatePayload{SessionID: "sess-1", HookSubscriptions: &updateSubs}},
		{"ComposerAttachment", ComposerAttachment{
			ID: "att-quote-1", Kind: "quote", DisplayName: "Turn 1-2",
			SourceSessionID: &srcSess, SourceEntryID: &srcEntry, SourceEntryIDs: []string{"ent-1", "ent-2"},
			TurnIndex: &startTurn, EndTurnIndex: &endTurn, AgentID: &agentID, QuotedText: &quoted, Comment: &comment,
		}},
		{"SideBranchRecord", SideBranchRecord{
			BranchID: "br-1", AnchorEntryID: "u1", AgentProfileID: "codex", Status: "landed",
			MainlineEpoch: 1, ReturnPolicy: BranchReturnPolicyAgentDecided, LandedBy: BranchLandedByUser,
			MergeGroupID: "mg-1", TurnStatus: BranchTurnStatusIdle, CreatedAt: now,
		}},
		{"BranchHandleRecord", BranchHandleRecord{
			BranchID: "br-1", AgentProfileID: "codex", MainlineEpoch: 1, AcpSessionID: "acp-1",
			SyncedEntryCount: 2, Status: "disposed",
		}},
		{"SideBranchSummaryIndex", SideBranchSummaryIndex{
			BranchID: "br-1", AgentProfileID: "codex", Status: "active", AnchorEntryID: "u1",
			SummaryPreview: &preview, TurnStatus: BranchTurnStatusRunning, MessageCount: &msgCount,
		}},
		{"SessionBranchBroadcastRequest", SessionBranchBroadcastPayload{
			SessionID: "sess-v2", Prompt: "Compare 10 slots.", Targets: tenTargets,
		}},
	}

	for _, tc := range checks {
		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("marshal %s: %v", tc.def, err)
		}
		var generic any
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatalf("unmarshal %s: %v", tc.def, err)
		}
		if err := validateValueAgainstDef(doc, doc.Defs[tc.def], generic, tc.def); err != nil {
			t.Fatalf("%s failed schema validation (%s): %v", tc.def, string(raw), err)
		}
	}

	// 1. Typed SessionHydratePayload round-trip + canonical entry schema check.
	hydrate := SessionHydratePayload{
		SessionID:         "sess-hyd-1",
		AgentID:           "gemini",
		Title:             "Cloud Handoff",
		WorkspacePath:     "/workspace",
		Entries:           []TranscriptEntry{NewUserPromptEntry("u1", "run tests", now), NewAssistantMessageEntry("a1", "ok", now, "gemini", "gemini-4-hydrogen", nil, nil)},
		History:           []SessionHydrateHistoryMessage{{Role: "user", Text: "run tests"}, {Role: "assistant", Text: "ok"}},
		EnvOverrides:      map[string]string{"CUSTOM_API_KEY": "example0001"},
		SystemPrompt:      "Stay concise.",
		HookSubscriptions: []HookSubscription{{Event: HookEventBeforePrompt, TimeoutMs: &timeout, FailurePolicy: HookFailurePolicyFailClosed}},
	}
	rawHyd, err := json.Marshal(hydrate)
	if err != nil {
		t.Fatalf("marshal SessionHydratePayload: %v", err)
	}
	var hydDecoded SessionHydratePayload
	if err := json.Unmarshal(rawHyd, &hydDecoded); err != nil {
		t.Fatalf("unmarshal SessionHydratePayload: %v", err)
	}
	if hydDecoded.SessionID != hydrate.SessionID || hydDecoded.AgentID != "gemini" || len(hydDecoded.Entries) != 2 || len(hydDecoded.History) != 2 || len(hydDecoded.HookSubscriptions) != 1 || hydDecoded.EnvOverrides["CUSTOM_API_KEY"] != "example0001" {
		t.Fatalf("SessionHydratePayload lost fields on round-trip: %+v", hydDecoded)
	}
	for i, entry := range hydDecoded.Entries {
		b, _ := json.Marshal(entry)
		var obj map[string]any
		_ = json.Unmarshal(b, &obj)
		if err := validateTranscriptEntryObject(doc, obj); err != nil {
			t.Fatalf("SessionHydratePayload.Entries[%d] failed schema validation: %v", i, err)
		}
	}

	// 2. Explicit empty pointer-slices serialize as [] (clearing), while nil omits the key.
	assertTriStateSlice := func(name string, omittedWire, clearedWire []byte, field string) {
		t.Helper()
		var omObj, clObj map[string]any
		_ = json.Unmarshal(omittedWire, &omObj)
		_ = json.Unmarshal(clearedWire, &clObj)
		if _, exists := omObj[field]; exists {
			t.Fatalf("%s: nil %s should be omitted, got %s", name, field, string(omittedWire))
		}
		if arr, ok := clObj[field].([]any); !ok || len(arr) != 0 {
			t.Fatalf("%s: empty %s should serialize as [], got %s", name, field, string(clearedWire))
		}
	}
	emptyTags := []string{}
	omTags, _ := json.Marshal(SessionBranchUpdatePayload{SessionID: "s1", BranchID: "br1"})
	clTags, _ := json.Marshal(SessionBranchUpdatePayload{SessionID: "s1", BranchID: "br1", Tags: &emptyTags})
	assertTriStateSlice("SessionBranchUpdatePayload", omTags, clTags, "tags")

	emptySubs := []HookSubscription{}
	omSubs, _ := json.Marshal(SessionUpdatePayload{SessionID: "s1"})
	clSubs, _ := json.Marshal(SessionUpdatePayload{SessionID: "s1", HookSubscriptions: &emptySubs})
	assertTriStateSlice("SessionUpdatePayload", omSubs, clSubs, "hookSubscriptions")

	emptyMcp := []json.RawMessage{}
	omDisp, _ := json.Marshal(SessionDispatchPayload{Prompt: "run"})
	clDisp, _ := json.Marshal(SessionDispatchPayload{Prompt: "run", McpServers: &emptyMcp, HookSubscriptions: &emptySubs})
	assertTriStateSlice("SessionDispatchPayload", omDisp, clDisp, "mcpServers")
	assertTriStateSlice("SessionDispatchPayload", omDisp, clDisp, "hookSubscriptions")

	// 3. Broadcast with 11 targets must fail SoT schema maxItems: 10.
	broadcast11 := SessionBranchBroadcastPayload{
		SessionID: "sess-v2",
		Prompt:    "Too many slots.",
		Targets:   append(append([]BranchTargetSpec(nil), tenTargets...), BranchTargetSpec{AgentProfileID: "codex"}),
	}
	raw11, _ := json.Marshal(broadcast11)
	var gen11 any
	_ = json.Unmarshal(raw11, &gen11)
	if err := validateValueAgainstDef(doc, doc.Defs["SessionBranchBroadcastRequest"], gen11, "SessionBranchBroadcastRequest"); err == nil {
		t.Fatalf("expected 11-target SessionBranchBroadcastRequest to fail maxItems=10 validation")
	}

	// 4. Hook timeout clamping and defaults.
	zeroTimeout := 0
	if ClampHookTimeoutMs(0) != MinHookTimeoutMs ||
		ResolveHookTimeoutMs(HookEventBeforePrompt, &zeroTimeout) != MinHookTimeoutMs ||
		ResolveHookTimeoutMs(HookEventBeforePrompt, nil) != DefaultBeforePromptHookTimeoutMs ||
		ResolveHookTimeoutMs(HookEventOnPermissionRequest, nil) != DefaultPermissionHookTimeoutMs {
		t.Fatalf("unexpected hook timeout clamping/default resolution")
	}

	// 5. ChildCompletedPayload default: omitted notifyParentOnComplete decodes to false,
	//    and marshaling always emits explicit notifyParentOnComplete for schema compliance.
	var defaultChild ChildCompletedPayload
	if err := json.Unmarshal([]byte(`{
		"parentSessionId": "sess-parent-1",
		"childSessionId": "sess-child-1",
		"sourceNodeId": "node-worker-1",
		"sourceSessionId": "sess-child-1",
		"status": "completed",
		"summary": "All checks passed.",
		"completedAt": "2026-12-26T01:15:00Z"
	}`), &defaultChild); err != nil {
		t.Fatalf("unmarshal ChildCompletedPayload default: %v", err)
	}
	if defaultChild.NotifyParentOnComplete {
		t.Fatalf("omitted notifyParentOnComplete must default to false")
	}
	marshaledChild, err := json.Marshal(defaultChild)
	if err != nil {
		t.Fatalf("marshal ChildCompletedPayload: %v", err)
	}
	var childObj map[string]any
	if err := json.Unmarshal(marshaledChild, &childObj); err != nil {
		t.Fatalf("unmarshal marshaled ChildCompletedPayload: %v", err)
	}
	if val, ok := childObj["notifyParentOnComplete"].(bool); !ok || val {
		t.Fatalf("expected explicit notifyParentOnComplete=false on wire, got %s", string(marshaledChild))
	}
	if err := validateValueAgainstDef(doc, doc.Defs["ChildCompletedEvent"], childObj, "ChildCompletedEvent"); err != nil {
		t.Fatalf("ChildCompletedEvent failed schema validation: %v", err)
	}
}
