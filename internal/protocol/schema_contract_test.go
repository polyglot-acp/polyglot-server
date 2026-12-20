package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
		{
			name: "compaction",
			entry: func() TranscriptEntry {
				summary := "Retained open TODOs and architecture constraints."
				return TranscriptEntry{
					ID:           "ent_cmp1",
					Timestamp:    now,
					Type:         EntryTypeCompaction,
					Status:       "completed",
					Trigger:      "manual",
					Summary:      &summary,
					TokensBefore: Int64Ptr(180000),
					TokensAfter:  Int64Ptr(24000),
				}
			}(),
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

type goldenHubFixtureBundle struct {
	SchemaVersion int                        `json:"schemaVersion"`
	Cases         map[string]json.RawMessage `json:"cases"`
}

func loadPinnedGoldenFixtures(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "hub_protocol_v1_golden.json"))
	if err != nil {
		t.Fatalf("read pinned golden fixtures: %v", err)
	}
	var bundle goldenHubFixtureBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("parse pinned golden fixtures: %v", err)
	}
	if len(bundle.Cases) == 0 {
		t.Fatalf("pinned golden fixtures contain no cases")
	}
	return bundle.Cases
}

// TestPinnedGoldenFixturesMatchUpstreamSoT checks byte-for-byte parity against
// polyglot-acpd/spec/fixtures/hub_protocol_v1_golden.json whenever the sibling SoT repository
// is checked out next to polyglot-server in local development.
func TestPinnedGoldenFixturesMatchUpstreamSoT(t *testing.T) {
	t.Parallel()

	upstreamPath := filepath.Join("..", "..", "..", "polyglot-acpd", "spec", "fixtures", "hub_protocol_v1_golden.json")
	upstreamBytes, err := os.ReadFile(upstreamPath)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("sibling polyglot-acpd repo not present; validating against pinned testdata/hub_protocol_v1_golden.json")
		}
		t.Fatalf("read upstream golden fixtures: %v", err)
	}
	pinnedBytes, err := os.ReadFile(filepath.Join("testdata", "hub_protocol_v1_golden.json"))
	if err != nil {
		t.Fatalf("read pinned golden fixtures: %v", err)
	}

	upHash := sha256.Sum256(upstreamBytes)
	pinHash := sha256.Sum256(pinnedBytes)
	if upHash != pinHash {
		t.Fatalf("pinned testdata/hub_protocol_v1_golden.json (%s) drifted from upstream polyglot-acpd/spec/fixtures/hub_protocol_v1_golden.json (%s); refresh testdata copy",
			hex.EncodeToString(pinHash[:8]), hex.EncodeToString(upHash[:8]))
	}
}

func TestGoldenHubFixturesRoundTripWithoutDroppingFields(t *testing.T) {
	t.Parallel()

	cases := loadPinnedGoldenFixtures(t)

	// 1. Web pure-image prompt.send must preserve bytesBase64 and mimeType intact.
	var imgEnv Envelope
	if err := json.Unmarshal(cases["prompt_send_web_image_only"], &imgEnv); err != nil {
		t.Fatalf("unmarshal prompt_send_web_image_only envelope: %v", err)
	}
	var imgPayload SessionPromptPayload
	if err := json.Unmarshal(imgEnv.Payload, &imgPayload); err != nil {
		t.Fatalf("unmarshal prompt_send_web_image_only payload: %v", err)
	}
	if imgPayload.SessionID != "sess-golden-1" || imgPayload.Prompt != "" {
		t.Fatalf("unexpected image-only prompt payload: %+v", imgPayload)
	}
	if len(imgPayload.Attachments) != 1 {
		t.Fatalf("expected 1 image attachment, got %d", len(imgPayload.Attachments))
	}
	att := imgPayload.Attachments[0]
	if att.Kind != "image" || att.MimeType == nil || *att.MimeType != "image/png" || att.BytesBase64 == nil || len(*att.BytesBase64) < 20 {
		t.Fatalf("image attachment fields dropped or corrupted: %+v", att)
	}
	reencoded, err := json.Marshal(imgPayload)
	if err != nil {
		t.Fatalf("re-marshal image prompt payload: %v", err)
	}
	var decodedAgain SessionPromptPayload
	if err := json.Unmarshal(reencoded, &decodedAgain); err != nil {
		t.Fatalf("round-trip decode image prompt payload: %v", err)
	}
	if decodedAgain.Attachments[0].BytesBase64 == nil || *decodedAgain.Attachments[0].BytesBase64 != *att.BytesBase64 {
		t.Fatalf("bytesBase64 did not survive round-trip")
	}

	// 2. Text + quote + file prompt.send.
	var quoteEnv Envelope
	if err := json.Unmarshal(cases["prompt_send_text_and_quote"], &quoteEnv); err != nil {
		t.Fatalf("unmarshal prompt_send_text_and_quote envelope: %v", err)
	}
	var quotePayload SessionPromptPayload
	if err := json.Unmarshal(quoteEnv.Payload, &quotePayload); err != nil {
		t.Fatalf("unmarshal prompt_send_text_and_quote payload: %v", err)
	}
	if quotePayload.DispatchMode != "enqueue" || len(quotePayload.Attachments) != 2 {
		t.Fatalf("unexpected quote prompt payload: %+v", quotePayload)
	}
	if quotePayload.Attachments[0].QuotedText == nil || *quotePayload.Attachments[0].QuotedText != "Schema validation beats codegen." {
		t.Fatalf("quote attachment text lost: %+v", quotePayload.Attachments[0])
	}

	// 3. session.subscribe with fromSeq.
	var subEnv Envelope
	if err := json.Unmarshal(cases["session_subscribe_from_seq"], &subEnv); err != nil {
		t.Fatalf("unmarshal session_subscribe_from_seq envelope: %v", err)
	}
	var subPayload SessionSubscribePayload
	if err := json.Unmarshal(subEnv.Payload, &subPayload); err != nil {
		t.Fatalf("unmarshal session_subscribe_from_seq payload: %v", err)
	}
	if subPayload.SessionID != "sess-golden-1" || subPayload.FromSeq == nil || *subPayload.FromSeq != 147 {
		t.Fatalf("unexpected subscribe payload: %+v", subPayload)
	}

	// 4. approval.decide.
	var aprEnv Envelope
	if err := json.Unmarshal(cases["approval_decide_allow"], &aprEnv); err != nil {
		t.Fatalf("unmarshal approval_decide_allow envelope: %v", err)
	}
	var aprPayload ApprovalDecisionPayload
	if err := json.Unmarshal(aprEnv.Payload, &aprPayload); err != nil {
		t.Fatalf("unmarshal approval_decide_allow payload: %v", err)
	}
	if aprPayload.ApprovalID != "apr-golden-1" || aprPayload.Outcome.Kind != "permission_selected" || aprPayload.Outcome.OptionID != "allow-once" {
		t.Fatalf("unexpected approval decision payload: %+v", aprPayload)
	}

	// 5. session.snapshot and session.delta envelopes decode cleanly and snapshot entries satisfy schema.
	doc := loadPinnedSoTSchema(t)
	var snapEnv Envelope
	if err := json.Unmarshal(cases["session_snapshot_active"], &snapEnv); err != nil {
		t.Fatalf("unmarshal session_snapshot_active envelope: %v", err)
	}
	var snap struct {
		Header           SessionSummary    `json:"header"`
		Seq              int64             `json:"seq"`
		Entries          []TranscriptEntry `json:"entries"`
		IsQueuePaused    bool              `json:"isQueuePaused"`
		QueuePauseReason string            `json:"queuePauseReason"`
	}
	if err := json.Unmarshal(snapEnv.Payload, &snap); err != nil {
		t.Fatalf("unmarshal session_snapshot_active payload: %v", err)
	}
	if snap.Header.ID != "sess-golden-1" || snap.Seq != 12 || len(snap.Entries) != 4 || !snap.IsQueuePaused || snap.QueuePauseReason != "manual" {
		t.Fatalf("unexpected snapshot payload: header=%s seq=%d entries=%d paused=%v reason=%s", snap.Header.ID, snap.Seq, len(snap.Entries), snap.IsQueuePaused, snap.QueuePauseReason)
	}
	for i, entry := range snap.Entries {
		entryRaw, err := json.Marshal(entry)
		if err != nil {
			t.Fatalf("re-marshal snapshot entry[%d]: %v", i, err)
		}
		var entryVal any
		if err := json.Unmarshal(entryRaw, &entryVal); err != nil {
			t.Fatalf("decode snapshot entry[%d] to generic json: %v", i, err)
		}
		if err := validateValueAgainstDef(doc, doc.Defs["TranscriptEntry"], entryVal, fmt.Sprintf("snapshot.entries[%d]", i)); err != nil {
			t.Fatalf("golden snapshot entry[%d] failed schema check after Go round-trip: %v", i, err)
		}
	}

	var deltaEnv Envelope
	if err := json.Unmarshal(cases["session_delta_settlement"], &deltaEnv); err != nil {
		t.Fatalf("unmarshal session_delta_settlement envelope: %v", err)
	}
	var delta SessionDeltaPayload
	if err := json.Unmarshal(deltaEnv.Payload, &delta); err != nil {
		t.Fatalf("unmarshal session_delta_settlement payload: %v", err)
	}
	if delta.Seq != 14 || len(delta.Ops) != 4 {
		t.Fatalf("unexpected settlement delta: seq=%d ops=%d", delta.Seq, len(delta.Ops))
	}

	// 6. node.inventory sparse.
	var invEnv Envelope
	if err := json.Unmarshal(cases["node_inventory_sparse"], &invEnv); err != nil {
		t.Fatalf("unmarshal node_inventory_sparse envelope: %v", err)
	}
	var inv NodeInventoryPayload
	if err := json.Unmarshal(invEnv.Payload, &inv); err != nil {
		t.Fatalf("unmarshal node_inventory_sparse payload: %v", err)
	}
	if inv.NodeID != "node-desktop-1" || len(inv.Sessions) != 1 {
		t.Fatalf("unexpected node inventory payload: %+v", inv)
	}

	// 7. node.file.transfer.{init,chunk,commit,abort} round-trip decode.
	var xferInitEnv Envelope
	if err := json.Unmarshal(cases["node_file_transfer_init"], &xferInitEnv); err != nil {
		t.Fatalf("unmarshal node_file_transfer_init envelope: %v", err)
	}
	var xferInit NodeFileTransferInitPayload
	if err := json.Unmarshal(xferInitEnv.Payload, &xferInit); err != nil {
		t.Fatalf("unmarshal node_file_transfer_init payload: %v", err)
	}
	if xferInit.TransferID != "xfer_golden_001" || xferInit.Filename != "design-spec.pdf" || xferInit.ByteSize != 11 || xferInit.PreferredTransport != "relay_chunked" {
		t.Fatalf("unexpected node.file.transfer.init payload: %+v", xferInit)
	}

	var xferChunkEnv Envelope
	if err := json.Unmarshal(cases["node_file_transfer_chunk"], &xferChunkEnv); err != nil {
		t.Fatalf("unmarshal node_file_transfer_chunk envelope: %v", err)
	}
	var xferChunk NodeFileTransferChunkPayload
	if err := json.Unmarshal(xferChunkEnv.Payload, &xferChunk); err != nil {
		t.Fatalf("unmarshal node_file_transfer_chunk payload: %v", err)
	}
	if xferChunk.TransferID != "xfer_golden_001" || xferChunk.DataBase64 != "aGVsbG8gd29ybGQ=" || xferChunk.IsLast == nil || !*xferChunk.IsLast {
		t.Fatalf("unexpected node.file.transfer.chunk payload: %+v", xferChunk)
	}

	var xferCommitEnv Envelope
	if err := json.Unmarshal(cases["node_file_transfer_commit"], &xferCommitEnv); err != nil {
		t.Fatalf("unmarshal node_file_transfer_commit envelope: %v", err)
	}
	var xferCommit NodeFileTransferCommitPayload
	if err := json.Unmarshal(xferCommitEnv.Payload, &xferCommit); err != nil {
		t.Fatalf("unmarshal node_file_transfer_commit payload: %v", err)
	}
	if xferCommit.TransferID != "xfer_golden_001" || xferCommit.SHA256 == nil || *xferCommit.SHA256 == "" {
		t.Fatalf("unexpected node.file.transfer.commit payload: %+v", xferCommit)
	}

	var xferAbortEnv Envelope
	if err := json.Unmarshal(cases["node_file_transfer_abort"], &xferAbortEnv); err != nil {
		t.Fatalf("unmarshal node_file_transfer_abort envelope: %v", err)
	}
	var xferAbort NodeFileTransferAbortPayload
	if err := json.Unmarshal(xferAbortEnv.Payload, &xferAbort); err != nil {
		t.Fatalf("unmarshal node_file_transfer_abort payload: %v", err)
	}
	if xferAbort.TransferID != "xfer_golden_001" || xferAbort.Reason == nil || *xferAbort.Reason != "user_removed_attachment" {
		t.Fatalf("unexpected node.file.transfer.abort payload: %+v", xferAbort)
	}

	// 8. ADR 0007 golden cases (M1–M3 + unified extensions) decode into Go structs
	//    and re-marshal cleanly without dropping fields or violating SoT schema.
	roundTripCase := func(caseName string, target any, assertFn func()) {
		t.Helper()
		rawCase, ok := cases[caseName]
		if !ok {
			t.Fatalf("missing golden case %q", caseName)
		}
		var env Envelope
		if err := json.Unmarshal(rawCase, &env); err != nil {
			t.Fatalf("unmarshal %s envelope: %v", caseName, err)
		}
		if err := json.Unmarshal(env.Payload, target); err != nil {
			t.Fatalf("unmarshal %s payload: %v", caseName, err)
		}
		if assertFn != nil {
			assertFn()
		}
		reencoded, err := json.Marshal(target)
		if err != nil {
			t.Fatalf("re-marshal %s payload: %v", caseName, err)
		}
		var generic any
		if err := json.Unmarshal(reencoded, &generic); err != nil {
			t.Fatalf("decode re-marshaled %s: %v", caseName, err)
		}
		payloadDef, found := lookupEnvelopePayloadDef(doc, env.Type)
		if !found {
			t.Fatalf("schema missing allOf payload mapping for envelope type %q (case %s)", env.Type, caseName)
		}
		if err := validateValueAgainstDef(doc, payloadDef, generic, caseName+".payload"); err != nil {
			t.Fatalf("%s failed schema check after Go round-trip (%s): %v", caseName, string(reencoded), err)
		}
	}

	var resetReq SessionMainlineResetPayload
	roundTripCase("session_mainline_reset", &resetReq, func() {
		if resetReq.SessionID != "sess-golden-1" || resetReq.AnchorEntryID != "entry-2" {
			t.Fatalf("unexpected session_mainline_reset: %+v", resetReq)
		}
	})
	var resetRes SessionMainlineResetResultPayload
	roundTripCase("session_mainline_reset_result", &resetRes, func() {
		if resetRes.MainlineEpoch != 1 || len(resetRes.DetachedEntryIDs) != 2 || len(resetRes.DetachedBranchIDs) != 1 {
			t.Fatalf("unexpected session_mainline_reset_result: %+v", resetRes)
		}
	})
	var undoReq SessionMainlineUndoResetPayload
	roundTripCase("session_mainline_undo_reset", &undoReq, func() {
		if undoReq.SessionID != "sess-golden-1" {
			t.Fatalf("unexpected session_mainline_undo_reset: %+v", undoReq)
		}
	})
	var dispReq SessionBranchDisposePayload
	roundTripCase("session_branch_dispose", &dispReq, func() {
		if dispReq.BranchID != "br-1" || dispReq.Reason != "landed" {
			t.Fatalf("unexpected session_branch_dispose: %+v", dispReq)
		}
	})
	var dispEv SessionBranchDisposedPayload
	roundTripCase("session_branch_disposed", &dispEv, func() {
		if dispEv.BranchID != "br-1" || !dispEv.ClosedUpstream || dispEv.DeleteOutcome != "deleted" {
			t.Fatalf("unexpected session_branch_disposed: %+v", dispEv)
		}
	})
	var bcReq SessionBranchBroadcastPayload
	roundTripCase("session_branch_broadcast", &bcReq, func() {
		if len(bcReq.Targets) != 3 {
			t.Fatalf("unexpected session_branch_broadcast: %+v", bcReq)
		}
	})
	var bcRes SessionBranchBroadcastResultPayload
	roundTripCase("session_branch_broadcast_result", &bcRes, func() {
		if bcRes.AnchorEntryID != "entry-10" || len(bcRes.Branches) != 1 {
			t.Fatalf("unexpected session_branch_broadcast_result: %+v", bcRes)
		}
	})
	var bcRich SessionBranchBroadcastPayload
	roundTripCase("session_branch_broadcast_rich", &bcRich, func() {
		if bcRich.ReturnPolicy != BranchReturnPolicyAgentDecided || bcRich.MaxRounds == nil || *bcRich.MaxRounds != 2 ||
			len(bcRich.Targets) != 2 || bcRich.Targets[0].ConfigOverrides["model"] != "gemini-4-neon" || bcRich.Targets[0].ConfigOverrides["thought_level"] != "high" {
			t.Fatalf("unexpected session_branch_broadcast_rich: %+v", bcRich)
		}
	})
	var forkReq SessionBranchForkPayload
	roundTripCase("session_branch_fork", &forkReq, func() {
		if forkReq.AnchorEntryID != "entry-10" || forkReq.AgentProfileID != "agy" {
			t.Fatalf("unexpected session_branch_fork: %+v", forkReq)
		}
	})
	var landReq SessionBranchLandPayload
	roundTripCase("session_branch_land", &landReq, func() {
		if landReq.BranchID != "br-codex-1" || landReq.DisposeUpstream == nil || !*landReq.DisposeUpstream {
			t.Fatalf("unexpected session_branch_land: %+v", landReq)
		}
	})
	var landRes SessionBranchLandResultPayload
	roundTripCase("session_branch_land_result", &landRes, func() {
		if landRes.SummaryEntryID != "entry-11" || !landRes.DisposedUpstream {
			t.Fatalf("unexpected session_branch_land_result: %+v", landRes)
		}
	})
	var landBatchReq SessionBranchLandBatchPayload
	roundTripCase("session_branch_land_batch", &landBatchReq, func() {
		if len(landBatchReq.BranchIDs) != 2 || landBatchReq.LandedBy != BranchLandedByUser ||
			landBatchReq.SummaryTexts["br-agy-1"] != "Verified lock-free read path." ||
			landBatchReq.DirectInsertMaxChars == nil || *landBatchReq.DirectInsertMaxChars != 2000 {
			t.Fatalf("unexpected session_branch_land_batch: %+v", landBatchReq)
		}
	})
	var landBatchRes SessionBranchLandBatchResultPayload
	roundTripCase("session_branch_land_batch_result", &landBatchRes, func() {
		if landBatchRes.MainlineEpoch != 1 || len(landBatchRes.Items) != 2 ||
			!landBatchRes.Items[0].DisposedUpstream || landBatchRes.Items[0].DisposalDeferred ||
			landBatchRes.Items[1].DisposedUpstream || !landBatchRes.Items[1].DisposalDeferred {
			t.Fatalf("unexpected session_branch_land_batch_result: %+v", landBatchRes)
		}
	})
	var cancelReq SessionBranchCancelPayload
	roundTripCase("session_branch_cancel", &cancelReq, func() {
		if cancelReq.SessionID != "sess-golden-1" || cancelReq.BranchID != "br-deepseek-1" {
			t.Fatalf("unexpected session_branch_cancel: %+v", cancelReq)
		}
	})
	var pruneReq SessionBranchPrunePayload
	roundTripCase("session_branch_prune", &pruneReq, func() {
		if pruneReq.BranchID != "br-agy-1" {
			t.Fatalf("unexpected session_branch_prune: %+v", pruneReq)
		}
	})
	var peekReq SessionBranchPeekPayload
	roundTripCase("session_branch_peek", &peekReq, func() {
		if peekReq.BranchID == nil || *peekReq.BranchID != "br-codex-1" {
			t.Fatalf("unexpected session_branch_peek: %+v", peekReq)
		}
	})
	var peekRes SessionBranchPeekResultPayload
	roundTripCase("session_branch_peek_result", &peekRes, func() {
		if len(peekRes.SiblingSummaries) != 1 || peekRes.SiblingSummaries[0].BranchID != "br-codex-1" {
			t.Fatalf("unexpected session_branch_peek_result: %+v", peekRes)
		}
	})
	var sendReq SessionBranchSendPayload
	roundTripCase("session_branch_send", &sendReq, func() {
		if sendReq.BranchID != "br-codex-1" || sendReq.Prompt == "" {
			t.Fatalf("unexpected session_branch_send: %+v", sendReq)
		}
	})
	var updateReq SessionBranchUpdatePayload
	roundTripCase("session_branch_update", &updateReq, func() {
		if updateReq.Tags == nil || len(*updateReq.Tags) != 2 || (*updateReq.Tags)[0] != "perf" || (*updateReq.Tags)[1] != "reviewed" {
			t.Fatalf("unexpected session_branch_update: %+v", updateReq)
		}
	})
	var restoreReq SessionBranchRestorePayload
	roundTripCase("session_branch_restore", &restoreReq, func() {
		if restoreReq.BranchID != "br-agy-1" {
			t.Fatalf("unexpected session_branch_restore: %+v", restoreReq)
		}
	})
	var searchReq SessionSearchPayload
	roundTripCase("session_search_branch_scope", &searchReq, func() {
		if searchReq.Query != "caching" || searchReq.Scope != SessionSearchScopeBranch || searchReq.BranchID != "br-agy-1" || searchReq.Limit != 10 {
			t.Fatalf("unexpected session_search_branch_scope: %+v", searchReq)
		}
	})

	// 9. ADR 0007 v2 golden cases (mergeGroupId, skipSummarization, summarized, includeAnchor, unlandedBranchIds, noOp, entry_update).
	var resetV2Req SessionMainlineResetPayload
	roundTripCase("session_mainline_reset_include_anchor", &resetV2Req, func() {
		if resetV2Req.SessionID != "sess-golden-1" || resetV2Req.AnchorEntryID != "entry-u2" || !resetV2Req.IncludeAnchor {
			t.Fatalf("unexpected session_mainline_reset_include_anchor: %+v", resetV2Req)
		}
	})
	var resetV2Res SessionMainlineResetResultPayload
	roundTripCase("session_mainline_reset_result_v2", &resetV2Res, func() {
		if resetV2Res.MainlineEpoch != 2 || len(resetV2Res.UnlandedBranchIDs) != 1 || resetV2Res.UnlandedBranchIDs[0] != "br-u1-1" || resetV2Res.NoOp {
			t.Fatalf("unexpected session_mainline_reset_result_v2: %+v", resetV2Res)
		}
	})
	var resetNoopRes SessionMainlineResetResultPayload
	roundTripCase("session_mainline_reset_result_noop", &resetNoopRes, func() {
		if resetNoopRes.PreviousEpoch != 0 || resetNoopRes.MainlineEpoch != 0 || !resetNoopRes.NoOp || len(resetNoopRes.DetachedEntryIDs) != 0 {
			t.Fatalf("unexpected session_mainline_reset_result_noop: %+v", resetNoopRes)
		}
	})
	var landV2Req SessionBranchLandPayload
	roundTripCase("session_branch_land_v2", &landV2Req, func() {
		if landV2Req.MergeGroupID != "mg-golden-0001" || !landV2Req.SkipSummarization || landV2Req.LandedBy != BranchLandedByUser {
			t.Fatalf("unexpected session_branch_land_v2: %+v", landV2Req)
		}
	})
	var landV2Res SessionBranchLandResultPayload
	roundTripCase("session_branch_land_result_v2", &landV2Res, func() {
		if landV2Res.MergeGroupID != "mg-golden-0001" || !landV2Res.Summarized || landV2Res.DirectInserted {
			t.Fatalf("unexpected session_branch_land_result_v2: %+v", landV2Res)
		}
	})
	var landBatchV2Req SessionBranchLandBatchPayload
	roundTripCase("session_branch_land_batch_v2", &landBatchV2Req, func() {
		if landBatchV2Req.MergeGroupID != "mg-golden-0002" || landBatchV2Req.SkipSummarization || len(landBatchV2Req.BranchIDs) != 2 {
			t.Fatalf("unexpected session_branch_land_batch_v2: %+v", landBatchV2Req)
		}
	})
	var landBatchV2Res SessionBranchLandBatchResultPayload
	roundTripCase("session_branch_land_batch_result_v2", &landBatchV2Res, func() {
		if landBatchV2Res.MergeGroupID != "mg-golden-0002" || len(landBatchV2Res.Items) != 2 || !landBatchV2Res.Items[0].Summarized || landBatchV2Res.Items[1].Summarized {
			t.Fatalf("unexpected session_branch_land_batch_result_v2: %+v", landBatchV2Res)
		}
	})
	var deltaV2 SessionDeltaPayload
	roundTripCase("session_delta_v2_convergence_and_reset", &deltaV2, func() {
		if deltaV2.Seq != 22 || len(deltaV2.Ops) != 3 {
			t.Fatalf("unexpected session_delta_v2_convergence_and_reset: %+v", deltaV2)
		}
		if deltaV2.Ops[0].Op != "entry_update" || deltaV2.Ops[0].EntryID != "land_1" || deltaV2.Ops[0].Entry == nil || deltaV2.Ops[0].Entry.MergeGroupID != "mg-golden-0002" {
			t.Fatalf("entry_update op dropped mergeGroupId: %+v", deltaV2.Ops[0])
		}
		if deltaV2.Ops[1].Op != "side_branches_replace" || len(deltaV2.Ops[1].SideBranches) != 1 || deltaV2.Ops[1].SideBranches[0].MergeGroupID != "mg-golden-0002" {
			t.Fatalf("side_branches_replace op dropped mergeGroupId: %+v", deltaV2.Ops[1])
		}
		if deltaV2.Ops[2].Op != "mainline_reset" || len(deltaV2.Ops[2].UnlandedBranchIDs) != 1 || deltaV2.Ops[2].UnlandedBranchIDs[0] != "br-agy-1" {
			t.Fatalf("mainline_reset op dropped unlandedBranchIds: %+v", deltaV2.Ops[2])
		}
	})

	// 10. ADR 0003 §2.3 immutable landedTrace snapshot on tool-only landed mainline entry.
	var deltaTrace SessionDeltaPayload
	roundTripCase("session_delta_landed_trace_snapshot", &deltaTrace, func() {
		if deltaTrace.Seq != 23 || len(deltaTrace.Ops) != 1 {
			t.Fatalf("unexpected session_delta_landed_trace_snapshot: %+v", deltaTrace)
		}
		entry := deltaTrace.Ops[0].Entry
		if entry == nil || entry.SummaryOfBranchID == nil || *entry.SummaryOfBranchID != "br-agy-tool-only" {
			t.Fatalf("expected landed entry summaryOfBranchId, got %+v", entry)
		}
		if len(entry.LandedTrace) != 2 || entry.LandedTrace[0].Type != "thought" || entry.LandedTrace[1].Type != "tool_call" {
			t.Fatalf("expected 2 landedTrace items (thought + tool_call), got %+v", entry.LandedTrace)
		}
	})

	// 11. ADR 0004 session.compact and CompactionEntry + extended SessionUsage delta round-trip.
	var compactReq SessionCompactPayload
	roundTripCase("session_compact_manual", &compactReq, func() {
		if compactReq.SessionID != "sess-golden-1" || compactReq.Instructions == nil || *compactReq.Instructions != "Keep open TODOs and protocol decisions." || compactReq.Trigger == nil || *compactReq.Trigger != "manual" {
			t.Fatalf("unexpected session_compact_manual: %+v", compactReq)
		}
	})
	var compactDelta SessionDeltaPayload
	roundTripCase("session_delta_compaction_and_usage", &compactDelta, func() {
		if compactDelta.Seq != 210 || len(compactDelta.Ops) != 2 {
			t.Fatalf("unexpected session_delta_compaction_and_usage: %+v", compactDelta)
		}
		cmp := compactDelta.Ops[0].Entry
		if cmp == nil || cmp.Type != EntryTypeCompaction || cmp.Status != "completed" || cmp.Trigger != "manual" || cmp.Summary == nil || *cmp.Summary != "Retained protocol contract invariants." || cmp.TokensBefore == nil || *cmp.TokensBefore != 180000 || cmp.TokensAfter == nil || *cmp.TokensAfter != 24000 {
			t.Fatalf("compaction entry dropped fields on Go round-trip: %+v", cmp)
		}
		usage := compactDelta.Ops[1].Usage
		if usage == nil || usage.ContextUsed != 24000 || usage.ContextSize != 1000000 || usage.EffectiveCompactLimit == nil || *usage.EffectiveCompactLimit != 250000 || usage.LastTurnTps == nil || *usage.LastTurnTps != 92.5 || usage.SessionCacheHitRatio == nil || *usage.SessionCacheHitRatio != 0.8 {
			t.Fatalf("extended session usage dropped fields on Go round-trip: %+v", usage)
		}
	})

	// 12. ADR 0008 host.hook.invoke and host.hook.result round-trip.
	var hookInvoke HostHookInvokePayload
	roundTripCase("host_hook_invoke", &hookInvoke, func() {
		if hookInvoke.InvocationID != "hk_golden_001" || hookInvoke.Event != HookEventBeforePrompt || hookInvoke.SessionID != "sess-golden-1" || hookInvoke.TimeoutMs != 2000 {
			t.Fatalf("unexpected host_hook_invoke: %+v", hookInvoke)
		}
	})
	var hookResult HostHookResultPayload
	roundTripCase("host_hook_result", &hookResult, func() {
		if hookResult.InvocationID != "hk_golden_001" || hookResult.SessionID != "sess-golden-1" || hookResult.Action != HookActionContinue {
			t.Fatalf("unexpected host_hook_result: %+v", hookResult)
		}
	})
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

// TestAllGoldenHubFixturesValidateAgainstSoTSchema validates EVERY golden fixture case
// in hub_protocol_v1_golden.json against the top-level envelope schema and its matched
// allOf payload $ref definition.
func TestAllGoldenHubFixturesValidateAgainstSoTSchema(t *testing.T) {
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
		})
	}
}

func TestCrossTurnBoundQuoteRoundTripMatchesSchema(t *testing.T) {
	t.Parallel()

	doc := loadPinnedSoTSchema(t)
	startTurn := 1
	endTurn := 2
	srcSess := "sess-quote-1"
	srcEntry := "ent-1"
	agentID := "agy"
	quoted := "Line one\n\nLine two"
	comment := "Please explain both turns."

	promptPayload := SessionPromptPayload{
		SessionID:    "sess-quote-1",
		Prompt:       "",
		DispatchMode: "normal",
		Attachments: []ComposerAttachment{
			{
				ID:              "att-quote-1",
				Kind:            "quote",
				DisplayName:     "Turn 1–2",
				SourceSessionID: &srcSess,
				SourceEntryID:   &srcEntry,
				SourceEntryIDs:  []string{"ent-1", "ent-2"},
				TurnIndex:       &startTurn,
				EndTurnIndex:    &endTurn,
				AgentID:         &agentID,
				QuotedText:      &quoted,
				Comment:         &comment,
			},
		},
	}

	rawPrompt, err := json.Marshal(promptPayload)
	if err != nil {
		t.Fatalf("marshal prompt payload: %v", err)
	}
	var decodedPrompt SessionPromptPayload
	if err := json.Unmarshal(rawPrompt, &decodedPrompt); err != nil {
		t.Fatalf("unmarshal prompt payload: %v", err)
	}
	if len(decodedPrompt.Attachments) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(decodedPrompt.Attachments))
	}
	att := decodedPrompt.Attachments[0]
	if len(att.SourceEntryIDs) != 2 || att.SourceEntryIDs[0] != "ent-1" || att.SourceEntryIDs[1] != "ent-2" {
		t.Fatalf("sourceEntryIds dropped or corrupted: %+v", att.SourceEntryIDs)
	}
	if att.EndTurnIndex == nil || *att.EndTurnIndex != 2 {
		t.Fatalf("endTurnIndex dropped or corrupted: %+v", att.EndTurnIndex)
	}
	if att.Comment == nil || *att.Comment != comment {
		t.Fatalf("comment dropped or corrupted: %+v", att.Comment)
	}

	var attVal any
	rawAtt, err := json.Marshal(att)
	if err != nil {
		t.Fatalf("marshal composer attachment: %v", err)
	}
	if err := json.Unmarshal(rawAtt, &attVal); err != nil {
		t.Fatalf("decode composer attachment to generic json: %v", err)
	}
	if err := validateValueAgainstDef(doc, doc.Defs["ComposerAttachment"], attVal, "ComposerAttachment"); err != nil {
		t.Fatalf("ComposerAttachment failed schema validation: %v", err)
	}

	entry := NewUserPromptEntry("ent-user-1", "Follow-up question.", time.Date(2026, 12, 15, 6, 0, 5, 0, time.UTC))
	entry.Attachments = []PromptAttachmentSummary{
		{
			Kind:            "quote",
			DisplayName:     "Turn 1–2",
			SourceSessionID: srcSess,
			SourceEntryID:   srcEntry,
			SourceEntryIDs:  []string{"ent-1", "ent-2"},
			TurnIndex:       &startTurn,
			EndTurnIndex:    &endTurn,
			QuotedText:      quoted,
			Comment:         comment,
		},
	}
	rawEntry, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal user_prompt entry: %v", err)
	}
	var decodedEntry TranscriptEntry
	if err := json.Unmarshal(rawEntry, &decodedEntry); err != nil {
		t.Fatalf("unmarshal user_prompt entry: %v", err)
	}
	if len(decodedEntry.Attachments) != 1 || len(decodedEntry.Attachments[0].SourceEntryIDs) != 2 || decodedEntry.Attachments[0].EndTurnIndex == nil || *decodedEntry.Attachments[0].EndTurnIndex != 2 || decodedEntry.Attachments[0].Comment != comment {
		t.Fatalf("user_prompt summary attachment lost quote fields: %+v", decodedEntry.Attachments)
	}
	var entryVal any
	if err := json.Unmarshal(rawEntry, &entryVal); err != nil {
		t.Fatalf("decode user_prompt entry to generic json: %v", err)
	}
	if err := validateValueAgainstDef(doc, doc.Defs["TranscriptEntry"], entryVal, "UserPromptEntry"); err != nil {
		t.Fatalf("UserPromptEntry with bound quote failed schema validation: %v", err)
	}
}

func TestSideBranchAndMainlineResetConformToHubProtocolV1Schema(t *testing.T) {
	t.Parallel()

	doc := loadPinnedSoTSchema(t)
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	epoch := int64(2)
	branchID := "br-review-1"
	summaryOf := "br-review-1"

	branch := SideBranchRecord{
		BranchID:                 branchID,
		AnchorEntryID:            "user_1",
		AgentProfileID:           "codex",
		Status:                   "landed",
		MainlineEpoch:            1,
		ReturnPolicy:             BranchReturnPolicyAgentDecided,
		LandedBy:                 BranchLandedByAgent,
		TurnStatus:               BranchTurnStatusIdle,
		SuppressedQuestionsCount: 1,
		HasUnlandedUpdates:       false,
		CreatedAt:                now,
	}
	handle := BranchHandleRecord{
		BranchID:         branchID,
		AgentProfileID:   "codex",
		MainlineEpoch:    1,
		AcpSessionID:     "acp-br-1",
		SyncedEntryCount: 2,
		Status:           "disposed",
	}
	summaryEntry := NewAssistantMessageEntry("msg_sum_1", "Concise conclusion.", now, "codex", "gpt-6", nil, nil)
	summaryEntry.BranchID = nil
	summaryEntry.Detached = true
	summaryEntry.DetachedAtEpoch = &epoch
	summaryEntry.SummaryOfBranchID = &summaryOf
	summaryEntry.LandedBy = BranchLandedByAgent

	resetResult := SessionMainlineResetResultPayload{
		SessionID:             "sess_1",
		AnchorEntryID:         "user_1",
		PreviousEpoch:         1,
		MainlineEpoch:         2,
		DetachedEntryIDs:      []string{"msg_sum_1"},
		DetachedBranchIDs:     []string{branchID},
		InvalidatedHandleKeys: []string{"main:codex:1"},
	}
	disposed := SessionBranchDisposedPayload{
		SessionID:      "sess_1",
		BranchID:       branchID,
		AgentProfileID: "codex",
		Reason:         "landed",
		ClosedUpstream: true,
		DeleteOutcome:  "deleted",
	}

	maxRounds := 2
	directMax := 2000
	msgCount := 3
	disposeTrue := true
	branchTitle := "Security Review"
	preview := "Checked auth paths."
	attRaw, err := json.Marshal(ComposerAttachment{
		ID:          "att_1",
		Kind:        "file",
		DisplayName: "auth.go",
	})
	if err != nil {
		t.Fatalf("marshal attachment: %v", err)
	}

	broadcastReq := SessionBranchBroadcastPayload{
		SessionID:    "sess_1",
		Prompt:       "Audit token verification.",
		ReturnPolicy: BranchReturnPolicyAgentDecided,
		MaxRounds:    &maxRounds,
		Blocks:       []json.RawMessage{json.RawMessage(`{"type":"text","text":"Audit token verification."}`)},
		Attachments:  []json.RawMessage{attRaw},
		Targets: []BranchTargetSpec{
			{
				AgentProfileID:  "codex",
				Title:           &branchTitle,
				ConfigOverrides: map[string]string{"model": "gpt-6", "thought_level": "high"},
			},
		},
	}
	forkReq := SessionBranchForkPayload{
		SessionID:       "sess_1",
		AnchorEntryID:   "user_1",
		AgentProfileID:  "codex",
		AutoLand:        true,
		ReturnPolicy:    BranchReturnPolicyDirect,
		ConfigOverrides: map[string]string{"model": "gpt-6"},
		McpServers:      []json.RawMessage{json.RawMessage(`{"name":"polyglot_app","type":"http","url":"https://gateway.example/mcp/sessions/sess_1"}`)},
		SystemPrompt:    json.RawMessage(`"Stay concise."`),
	}
	landReq := SessionBranchLandPayload{
		SessionID:            "sess_1",
		BranchID:             branchID,
		DirectInsertMaxChars: &directMax,
		DisposeUpstream:      &disposeTrue,
		LandedBy:             BranchLandedByAgent,
	}
	landRes := SessionBranchLandResultPayload{
		SessionID:        "sess_1",
		BranchID:         branchID,
		SummaryEntryID:   "msg_sum_1",
		DirectInserted:   true,
		DisposedUpstream: false,
		DisposalDeferred: true,
		ReplacedExisting: false,
		MainlineEpoch:    &epoch,
	}
	landBatchReq := SessionBranchLandBatchPayload{
		SessionID:            "sess_1",
		BranchIDs:            []string{"br_1", "br_2"},
		SwitchAdopted:        false,
		SummaryTexts:         map[string]string{"br_1": "Branch 1 findings"},
		DirectInsertMaxChars: &directMax,
		DisposeUpstream:      &disposeTrue,
		LandedBy:             BranchLandedByUser,
	}
	landBatchRes := SessionBranchLandBatchResultPayload{
		SessionID:     "sess_1",
		MainlineEpoch: epoch,
		Items: []SessionBranchLandBatchItem{
			{
				BranchID:         "br_1",
				SummaryEntryID:   "land_1",
				DirectInserted:   true,
				DisposedUpstream: false,
				DisposalDeferred: true,
				ReplacedExisting: false,
			},
		},
	}
	cancelReq := SessionBranchCancelPayload{
		SessionID: "sess_1",
		BranchID:  branchID,
	}
	summaryIdx := SideBranchSummaryIndex{
		BranchID:       branchID,
		AgentProfileID: "codex",
		Status:         "active",
		AnchorEntryID:  "user_1",
		SummaryPreview: &preview,
		TurnStatus:     BranchTurnStatusRunning,
		MessageCount:   &msgCount,
	}
	emptyTags := []string{}
	updateReqClear := SessionBranchUpdatePayload{
		SessionID: "sess_1",
		BranchID:  branchID,
		Tags:      &emptyTags,
	}
	searchReq := SessionSearchPayload{
		Query:    "auth",
		Scope:    SessionSearchScopeBranch,
		BranchID: branchID,
		Limit:    10,
	}
	approvalReq := ApprovalRequestPayload{
		ApprovalID: "appr_br_1",
		NodeID:     "node_1",
		SessionID:  "sess_1",
		BranchID:   branchID,
		Kind:       "permission",
		ReceivedAt: now,
	}

	checks := []struct {
		def string
		val any
	}{
		{"SideBranchRecord", branch},
		{"BranchHandleRecord", handle},
		{"TranscriptEntry", summaryEntry},
		{"SessionMainlineResetResult", resetResult},
		{"SessionBranchDisposedEvent", disposed},
		{"SessionBranchBroadcastRequest", broadcastReq},
		{"SessionBranchForkRequest", forkReq},
		{"SessionBranchLandRequest", landReq},
		{"SessionBranchLandResult", landRes},
		{"SessionBranchLandBatchRequest", landBatchReq},
		{"SessionBranchLandBatchResult", landBatchRes},
		{"SessionBranchCancelRequest", cancelReq},
		{"SideBranchSummaryIndex", summaryIdx},
		{"SessionBranchUpdateRequest", updateReqClear},
		{"SessionSearchRequest", searchReq},
		{"ApprovalRequestedEvent", approvalReq},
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
}

func TestSessionBranchUpdateTagsEmptyVsOmittedSerialization(t *testing.T) {
	t.Parallel()

	// 1. Omitted tags (nil pointer) MUST omit "tags" key on marshal.
	var omitted SessionBranchUpdatePayload
	if err := json.Unmarshal([]byte(`{"sessionId":"s1","branchId":"br1","title":"Renamed"}`), &omitted); err != nil {
		t.Fatalf("unmarshal omitted tags: %v", err)
	}
	if omitted.Tags != nil {
		t.Fatalf("expected omitted Tags == nil, got %+v", *omitted.Tags)
	}
	omittedWire, err := json.Marshal(omitted)
	if err != nil {
		t.Fatalf("marshal omitted tags: %v", err)
	}
	var omittedObj map[string]any
	if err := json.Unmarshal(omittedWire, &omittedObj); err != nil {
		t.Fatalf("unmarshal omitted wire: %v", err)
	}
	if _, exists := omittedObj["tags"]; exists {
		t.Fatalf("expected no tags key when omitted, got %s", string(omittedWire))
	}

	// 2. Explicit empty tags: [] MUST decode to non-nil empty slice and re-marshal as "tags":[].
	var cleared SessionBranchUpdatePayload
	if err := json.Unmarshal([]byte(`{"sessionId":"s1","branchId":"br1","tags":[]}`), &cleared); err != nil {
		t.Fatalf("unmarshal empty tags: %v", err)
	}
	if cleared.Tags == nil || len(*cleared.Tags) != 0 {
		t.Fatalf("expected non-nil empty slice for explicit tags:[], got %#v", cleared.Tags)
	}
	clearedWire, err := json.Marshal(cleared)
	if err != nil {
		t.Fatalf("marshal cleared tags: %v", err)
	}
	var clearedObj map[string]any
	if err := json.Unmarshal(clearedWire, &clearedObj); err != nil {
		t.Fatalf("unmarshal cleared wire: %v", err)
	}
	rawTags, exists := clearedObj["tags"]
	if !exists {
		t.Fatalf("explicit empty tags:[] was stripped by omitempty: %s", string(clearedWire))
	}
	arr, ok := rawTags.([]any)
	if !ok || len(arr) != 0 {
		t.Fatalf("expected tags to marshal as [], got %#v (%s)", rawTags, string(clearedWire))
	}

	// 3. Non-empty tags preserve values.
	var populated SessionBranchUpdatePayload
	if err := json.Unmarshal([]byte(`{"sessionId":"s1","branchId":"br1","tags":["perf","audit"]}`), &populated); err != nil {
		t.Fatalf("unmarshal populated tags: %v", err)
	}
	if populated.Tags == nil || len(*populated.Tags) != 2 || (*populated.Tags)[0] != "perf" || (*populated.Tags)[1] != "audit" {
		t.Fatalf("unexpected populated tags: %#v", populated.Tags)
	}
}

func TestADR0007V2FieldsAndBroadcastCapSchemaContract(t *testing.T) {
	t.Parallel()

	doc := loadPinnedSoTSchema(t)
	now := time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC)
	epoch := int64(2)
	branchID := "br-v2-1"

	// 1. V2 structs with mergeGroupId, skipSummarization, summarized, includeAnchor, unlandedBranchIds, noOp.
	landedEntry := NewAssistantMessageEntry("ent-v2-1", "Synthesized summary.", now, "agy", "gemini-4-neon", nil, nil)
	landedEntry.SummaryOfBranchID = &branchID
	landedEntry.LandedBy = BranchLandedByUser
	landedEntry.MergeGroupID = "mg-v2-1"

	branchRec := SideBranchRecord{
		BranchID:       branchID,
		AnchorEntryID:  "ent-u1",
		AgentProfileID: "agy",
		Status:         "landed",
		MainlineEpoch:  epoch,
		LandedBy:       BranchLandedByUser,
		MergeGroupID:   "mg-v2-1",
		CreatedAt:      now,
	}

	resetReq := SessionMainlineResetPayload{
		SessionID:     "sess-v2",
		AnchorEntryID: "ent-u2",
		IncludeAnchor: true,
	}
	resetResNoOp := SessionMainlineResetResultPayload{
		SessionID:             "sess-v2",
		AnchorEntryID:         "ent-tail",
		PreviousEpoch:         0,
		MainlineEpoch:         0,
		DetachedEntryIDs:      []string{},
		DetachedBranchIDs:     []string{},
		UnlandedBranchIDs:     []string{},
		InvalidatedHandleKeys: []string{},
		NoOp:                  true,
	}
	landReq := SessionBranchLandPayload{
		SessionID:         "sess-v2",
		BranchID:          branchID,
		LandedBy:          BranchLandedByUser,
		MergeGroupID:      "mg-v2-1",
		SkipSummarization: true,
	}
	landRes := SessionBranchLandResultPayload{
		SessionID:        "sess-v2",
		BranchID:         branchID,
		SummaryEntryID:   "ent-v2-1",
		DirectInserted:   false,
		DisposedUpstream: true,
		MainlineEpoch:    &epoch,
		MergeGroupID:     "mg-v2-1",
		Summarized:       true,
	}
	landBatchReq := SessionBranchLandBatchPayload{
		SessionID:         "sess-v2",
		BranchIDs:         []string{"br-v2-1", "br-v2-2"},
		LandedBy:          BranchLandedByUser,
		MergeGroupID:      "mg-v2-1",
		SkipSummarization: true,
	}
	landBatchRes := SessionBranchLandBatchResultPayload{
		SessionID:     "sess-v2",
		MainlineEpoch: epoch,
		MergeGroupID:  "mg-v2-1",
		Items: []SessionBranchLandBatchItem{
			{BranchID: "br-v2-1", SummaryEntryID: "ent-v2-1", DirectInserted: false, DisposedUpstream: true, Summarized: true},
			{BranchID: "br-v2-2", SummaryEntryID: "ent-v2-2", DirectInserted: true, DisposedUpstream: true, Summarized: false},
		},
	}

	// 2. Broadcast with 10 targets conforms to SoT schema maxItems: 10.
	tenTargets := make([]BranchTargetSpec, 10)
	for i := range tenTargets {
		tenTargets[i] = BranchTargetSpec{AgentProfileID: "gemini"}
	}
	broadcast10 := SessionBranchBroadcastPayload{
		SessionID: "sess-v2",
		Prompt:    "Compare 10 slots.",
		Targets:   tenTargets,
	}

	checks := []struct {
		def string
		val any
	}{
		{"TranscriptEntry", landedEntry},
		{"SideBranchRecord", branchRec},
		{"SessionMainlineResetRequest", resetReq},
		{"SessionMainlineResetResult", resetResNoOp},
		{"SessionBranchLandRequest", landReq},
		{"SessionBranchLandResult", landRes},
		{"SessionBranchLandBatchRequest", landBatchReq},
		{"SessionBranchLandBatchResult", landBatchRes},
		{"SessionBranchBroadcastRequest", broadcast10},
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
			t.Fatalf("%s failed v2 schema validation (%s): %v", tc.def, string(raw), err)
		}
	}

	// 3. Broadcast with 11 targets MUST fail SoT schema maxItems: 10.
	broadcast11 := SessionBranchBroadcastPayload{
		SessionID: "sess-v2",
		Prompt:    "Too many slots.",
		Targets:   append(append([]BranchTargetSpec(nil), tenTargets...), BranchTargetSpec{AgentProfileID: "codex"}),
	}
	raw11, err := json.Marshal(broadcast11)
	if err != nil {
		t.Fatalf("marshal broadcast11: %v", err)
	}
	var generic11 any
	if err := json.Unmarshal(raw11, &generic11); err != nil {
		t.Fatalf("unmarshal broadcast11: %v", err)
	}
	if err := validateValueAgainstDef(doc, doc.Defs["SessionBranchBroadcastRequest"], generic11, "SessionBranchBroadcastRequest"); err == nil {
		t.Fatalf("expected 11-target SessionBranchBroadcastRequest to fail schema maxItems=10 validation, but it passed")
	}
}

func TestADR0008HookPayloadsConformToHubProtocolV1Schema(t *testing.T) {
	t.Parallel()

	doc := loadPinnedSoTSchema(t)
	timeout := 2000
	prompt := "check deploy status"
	reason := "ok"

	createReq := SessionCreatePayload{
		HookSubscriptions: []HookSubscription{
			{Event: HookEventBeforePrompt, TimeoutMs: &timeout, FailurePolicy: HookFailurePolicyFailOpen},
		},
	}
	updateSubs := []HookSubscription{
		{Event: HookEventOnPermissionRequest, TimeoutMs: &timeout, FailurePolicy: HookFailurePolicyFailClosed},
	}
	updateReq := SessionUpdatePayload{
		SessionID:         "sess-1",
		HookSubscriptions: &updateSubs,
	}
	invokeEv := HostHookInvokePayload{
		InvocationID:  "hk_schema_1",
		Event:         HookEventBeforePrompt,
		SessionID:     "sess-1",
		AgentID:       "codex",
		BranchScope:   HookBranchScopeMainline,
		TimeoutMs:     2000,
		FailurePolicy: HookFailurePolicyFailOpen,
		Prompt:        &prompt,
	}
	resultReq := HostHookResultPayload{
		InvocationID: "hk_schema_1",
		SessionID:    "sess-1",
		Action:       HookActionContinue,
		Reason:       &reason,
		Prompt:       &prompt,
	}

	checks := []struct {
		def string
		val any
	}{
		{"SessionCreateRequest", createReq},
		{"SessionUpdateRequest", updateReq},
		{"HostHookInvokeEvent", invokeEv},
		{"HostHookResultRequest", resultReq},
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
			t.Fatalf("%s failed ADR 0008 schema validation (%s): %v", tc.def, string(raw), err)
		}
	}

	// Explicit empty hookSubscriptions slice must serialize as [] (clearing subscriptions)
	// rather than being omitted, while nil omits the key.
	emptySubs := []HookSubscription{}
	clearReq := SessionUpdatePayload{
		SessionID:         "sess-1",
		HookSubscriptions: &emptySubs,
	}
	clearRaw, err := json.Marshal(clearReq)
	if err != nil {
		t.Fatalf("marshal empty hookSubscriptions: %v", err)
	}
	var clearObj map[string]any
	if err := json.Unmarshal(clearRaw, &clearObj); err != nil {
		t.Fatalf("unmarshal empty hookSubscriptions: %v", err)
	}
	if subsVal, exists := clearObj["hookSubscriptions"]; !exists {
		t.Fatalf("expected explicit empty hookSubscriptions key to be preserved in JSON, got %s", string(clearRaw))
	} else if arr, ok := subsVal.([]any); !ok || len(arr) != 0 {
		t.Fatalf("expected hookSubscriptions to be [], got %#v", subsVal)
	}
	if err := validateValueAgainstDef(doc, doc.Defs["SessionUpdateRequest"], clearObj, "SessionUpdateRequest(clear)"); err != nil {
		t.Fatalf("clear hookSubscriptions failed schema validation: %v", err)
	}

	// Explicit timeoutMs=0 must clamp to MinHookTimeoutMs (50), while nil uses event default.
	zeroTimeout := 0
	if got := ClampHookTimeoutMs(0); got != MinHookTimeoutMs {
		t.Fatalf("ClampHookTimeoutMs(0) = %d, want %d", got, MinHookTimeoutMs)
	}
	if got := ResolveHookTimeoutMs(HookEventBeforePrompt, &zeroTimeout); got != MinHookTimeoutMs {
		t.Fatalf("ResolveHookTimeoutMs(before_prompt, &0) = %d, want %d", got, MinHookTimeoutMs)
	}
	if got := ResolveHookTimeoutMs(HookEventBeforePrompt, nil); got != DefaultBeforePromptHookTimeoutMs {
		t.Fatalf("ResolveHookTimeoutMs(before_prompt, nil) = %d, want %d", got, DefaultBeforePromptHookTimeoutMs)
	}
	if got := ResolveHookTimeoutMs(HookEventOnPermissionRequest, nil); got != DefaultPermissionHookTimeoutMs {
		t.Fatalf("ResolveHookTimeoutMs(on_permission_request, nil) = %d, want %d", got, DefaultPermissionHookTimeoutMs)
	}
}
