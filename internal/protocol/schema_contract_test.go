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
	"strings"
	"testing"
	"time"
)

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

func loadPinnedSoTSchema(t *testing.T) *compiledHubSchema {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "hub-protocol-v1.schema.json"))
	if err != nil {
		t.Fatalf("read pinned SoT schema: %v", err)
	}
	assertNoDuplicateJSONKeys(t, raw, "testdata/hub-protocol-v1.schema.json")
	cs, err := loadCompiledHubSchema()
	if err != nil {
		t.Fatalf("compile embedded SoT schema: %v", err)
	}
	return cs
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
			if jsonValuesEqual(src, dst) {
				return nil
			}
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
	case json.Number:
		f, err := x.Float64()
		return err == nil && f == 0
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

// payloadRegistry maps every Hub-typed Hub Protocol v1 envelope type to a fresh target struct
// so golden fixture validation automatically verifies Go wire parity without hand-rolled per-field assertions.
var payloadRegistry = map[string]func() any{
	TypeApprovalDecide:               func() any { return new(ApprovalDecisionPayload) },
	TypeApprovalRequested:            func() any { return new(ApprovalRequestPayload) },
	TypeHostHookInvoke:               func() any { return new(HostHookInvokePayload) },
	TypeHostHookResult:               func() any { return new(HostHookResultPayload) },
	TypeNodeFileStreamPull:           func() any { return new(NodeFileStreamPullPayload) },
	TypeNodeFileTransferAbort:        func() any { return new(NodeFileTransferAbortPayload) },
	TypeNodeFileTransferChunk:        func() any { return new(NodeFileTransferChunkPayload) },
	TypeNodeFileTransferCommit:       func() any { return new(NodeFileTransferCommitPayload) },
	TypeNodeFileTransferInit:         func() any { return new(NodeFileTransferInitPayload) },
	TypeNodeInventory:                func() any { return new(NodeInventoryPayload) },
	TypeOrchestrationChildCompleted:  func() any { return new(ChildCompletedPayload) },
	TypePromptQueueControl:           func() any { return new(PromptQueueControlPayload) },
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
	TypeSessionEntriesPage:           func() any { return new(SessionEntriesPagePayload) },
	TypeSessionEntriesPageResult:     func() any { return new(SessionEntriesPageResultPayload) },
	TypeSessionEntryDetailGet:        func() any { return new(SessionEntryDetailGetPayload) },
	TypeSessionEntryDetailResult:     func() any { return new(SessionEntryDetailResultPayload) },
	TypeSessionList:                  func() any { return new(SessionListPayload) },
	TypeSessionListResult:            func() any { return new(SessionListResultPayload) },
	TypeSessionMainlineReset:         func() any { return new(SessionMainlineResetPayload) },
	TypeSessionMainlineResetResult:   func() any { return new(SessionMainlineResetResultPayload) },
	TypeSessionMainlineUndoReset:     func() any { return new(SessionMainlineUndoResetPayload) },
	TypeSessionSearch:                func() any { return new(SessionSearchPayload) },
	TypeSessionSnapshot:              func() any { return new(SessionSnapshotPayload) },
	TypeSessionSubscribe:             func() any { return new(SessionSubscribePayload) },
}

// hubOpaqueEnvelopeTypes are valid Hub Protocol v1 frames emitted/consumed directly by
// daemon/desktop peers that the Hub router does not decode into dedicated Go structs.
// They are still fully validated against the embedded SoT schema.
var hubOpaqueEnvelopeTypes = map[string]struct{}{
	"engine.lagged":        {},
	"provider.auth.cancel": {},
	"provider.auth.stderr": {},
	"provider.query":       {},
	"session.evicted":      {},
	"session.goal.control": {},
}

// TestAllGoldenHubFixturesValidateAndRoundTripAgainstSoTSchema validates EVERY golden fixture
// against the embedded SoT schema AND round-trips every Hub-typed payload through its Go struct
// to guarantee zero dropped/renamed fields or schema drift.
func TestAllGoldenHubFixturesValidateAndRoundTripAgainstSoTSchema(t *testing.T) {
	t.Parallel()

	cs := loadPinnedSoTSchema(t)
	cases := loadPinnedGoldenFixtures(t)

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

			val, err := decodeJSONValue(raw)
			if err != nil {
				t.Fatalf("decode generic envelope: %v", err)
			}
			obj, ok := val.(map[string]any)
			if !ok {
				t.Fatalf("expected object envelope, got %T", val)
			}
			if err := cs.validateEnvelopeValue(obj, name); err != nil {
				t.Fatalf("root envelope schema validation failed: %v", err)
			}
			if err := ValidatePayload(env.Type, env.Payload); err != nil {
				t.Fatalf("ValidatePayload(%s) failed: %v", env.Type, err)
			}

			factory, hasGoStruct := payloadRegistry[env.Type]
			if !hasGoStruct {
				if _, opaque := hubOpaqueEnvelopeTypes[env.Type]; !opaque {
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
			if err := ValidatePayload(env.Type, reencoded); err != nil {
				t.Fatalf("round-trip ValidatePayload failed (%s): %v", string(reencoded), err)
			}
			redecoded, err := decodeJSONValue(reencoded)
			if err != nil {
				t.Fatalf("decode re-marshaled %s: %v", name, err)
			}
			if err := assertPreservedNonNullFields(obj["payload"], redecoded, name+".payload"); err != nil {
				t.Fatalf("round-trip field preservation failed: %v", err)
			}
		})
	}
}

// TestHubPayloadStructsCoverEverySchemaProperty guards relays that decode and re-encode a payload:
// a schema property without a matching struct field would be silently dropped in transit.
func TestHubPayloadStructsCoverEverySchemaProperty(t *testing.T) {
	t.Parallel()

	cs := loadPinnedSoTSchema(t)
	for msgType, newPayload := range payloadRegistry {
		t.Run(msgType, func(t *testing.T) {
			ref, ok := cs.payloadByType[canonicalEnvelopeType(msgType)]
			if !ok {
				t.Fatalf("no schema payload definition")
			}
			def, err := cs.resolve(ref)
			if err != nil {
				t.Fatalf("resolve payload definition: %v", err)
			}
			fields := make(map[string]struct{})
			for _, f := range reflect.VisibleFields(reflect.TypeOf(newPayload()).Elem()) {
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				fields[name] = struct{}{}
			}
			for property := range def.Properties {
				if _, ok := fields[property]; !ok {
					t.Errorf("schema property %q has no struct field and would be dropped by the Hub", property)
				}
			}
		})
	}
}

func TestTranscriptEntriesConformToHubProtocolV1Schema(t *testing.T) {
	t.Parallel()

	cs := loadPinnedSoTSchema(t)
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
			"tool_call_subagent",
			func() TranscriptEntry {
				sid := "sub-example-0001"
				return TranscriptEntry{ID: "ent_tc_sub1", Timestamp: now, Type: EntryTypeToolCall, ToolCallID: "sub-example-0001:call_1", Title: "Read README", Kind: "read", Status: "completed", AgentID: "agy", SubagentID: &sid}
			}(),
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
			val, err := decodeJSONValue(raw)
			if err != nil {
				t.Fatalf("decodeJSONValue(%s): %v", tc.name, err)
			}
			if err := cs.validateDefByName("TranscriptEntry", val, tc.name); err != nil {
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

	cs := loadPinnedSoTSchema(t)
	now := time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC)
	timeout, limit, startTurn, endTurn, msgCount := 2000, 50, 1, 2, 3
	projectID, activeID, srcSess, srcEntry, agentID := "acme/demo-app", "sess-1", "sess-quote-1", "ent-1", "agy"
	quoted, comment, preview := "Line one\n\nLine two", "Explain both turns.", "Checked auth paths."
	updateSubs := []HookSubscription{{Event: HookEventOnPermissionRequest, TimeoutMs: &timeout, FailurePolicy: HookFailurePolicyFailClosed}}

	tenTargets := make([]BranchTargetSpec, 10)
	for i := range tenTargets {
		tenTargets[i] = BranchTargetSpec{AgentProfileID: "gemini"}
	}

	catalogUserEntry := json.RawMessage(`{"type":"user_prompt","id":"u1","seq":0,"timestamp":"2026-12-17T04:00:00Z","text":"hi","textSlice":{"offsetBytes":0,"lengthBytes":2,"totalBytes":2,"isComplete":true}}`)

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
			Seq:                1,
			Entries:            []json.RawMessage{catalogUserEntry},
			TotalEntryCount:    1,
			HasMoreBefore:      false,
			NextBeforeCursor:   nil,
			PendingApprovalIDs: []string{},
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
		{"SubagentRecord", func() SubagentRecord {
			title := "Codebase Researcher"
			return SubagentRecord{
				ID: "sub-example-0001", Title: &title, Status: "running", EntryCount: 3,
			}
		}()},
		{"SubagentRecord", SubagentRecord{
			ID: "sub-example-minimal", EntryCount: 0,
		}},
		{"SideBranchSummaryIndex", SideBranchSummaryIndex{
			BranchID: "br-1", AgentProfileID: "codex", Status: "active", AnchorEntryID: "u1",
			SummaryPreview: &preview, TurnStatus: BranchTurnStatusRunning, MessageCount: &msgCount,
		}},
		{"SessionBranchBroadcastRequest", SessionBranchBroadcastPayload{
			SessionID: "sess-v2", Prompt: "Compare 10 slots.", Targets: tenTargets,
		}},
		{"NodeRegister", NodeRegisterPayload{
			NodeID: "node-1", Name: "Desktop", Kind: "desktop", Platform: "windows",
			AppVersion: "0.5.0", ProtocolVersion: ProtocolVersion,
			PeerPublicKey: strings.Repeat("a1", 32),
			DirectHints: &DirectHints{
				LanAddrs:        []string{"192.0.2.10:8443"},
				IrohEndpointID:  strings.Repeat("a1", 32),
				CertFingerprint: "sha256:example0001",
			},
		}},
		{"NodeInventory", NodeInventoryPayload{
			NodeID: "node-1", Projects: []ProjectSummary{}, Sessions: []SessionSummary{},
			PeerPublicKey: strings.Repeat("a1", 32),
			DirectHints: &DirectHints{
				LanAddrs:        []string{"192.0.2.10:8443"},
				IrohEndpointID:  strings.Repeat("a1", 32),
				CertFingerprint: "sha256:example0001",
			},
		}},
		{"NodePresenceEntry", NodePresenceEntry{
			NodeID: "node-1", Name: "Desktop", Kind: "desktop", Platform: "windows",
			Online: true, LastSeenAt: now,
			PeerPublicKey: strings.Repeat("a1", 32),
			DirectHints: &DirectHints{
				LanAddrs:        []string{"192.0.2.10:8443"},
				IrohEndpointID:  strings.Repeat("a1", 32),
				CertFingerprint: "sha256:example0001",
			},
		}},
	}

	for _, tc := range checks {
		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("marshal %s: %v", tc.def, err)
		}
		generic, err := decodeJSONValue(raw)
		if err != nil {
			t.Fatalf("decode %s: %v", tc.def, err)
		}
		if err := cs.validateDefByName(tc.def, generic, tc.def); err != nil {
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
		val, _ := decodeJSONValue(b)
		if err := cs.validateDefByName("TranscriptEntry", val, fmt.Sprintf("SessionHydratePayload.Entries[%d]", i)); err != nil {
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
	gen11, _ := decodeJSONValue(raw11)
	if err := cs.validateDefByName("SessionBranchBroadcastRequest", gen11, "SessionBranchBroadcastRequest"); err == nil {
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
	if err := ValidatePayload(TypeOrchestrationChildCompleted, marshaledChild); err != nil {
		t.Fatalf("ChildCompletedEvent failed schema validation: %v", err)
	}
}

// TestStrictCatalogSchemaRejectsLegacyAndMalformedPayloads verifies ADR 0007 PR S2
// negative contract enforcement: legacy inline detail fields, missing required catalog
// fields, invalid delta ops, legacy approval payloads, and legacy pagination/file-stream
// shapes MUST all be rejected directly by the embedded SoT schema validator.
func TestStrictCatalogSchemaRejectsLegacyAndMalformedPayloads(t *testing.T) {
	t.Parallel()

	const validHeader = `{
		"id": "sess-1",
		"title": "Demo",
		"workspacePath": "/repo",
		"hasWorkspace": true,
		"agentId": "agy",
		"pinned": false,
		"status": "idle",
		"entryCount": 1
	}`

	cases := []struct {
		name    string
		msgType string
		payload string
	}{
		{
			name:    "snapshot_with_legacy_consolidatedDiffs",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[],"totalEntryCount":0,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[],"consolidatedDiffs":[]}`,
		},
		{
			name:    "snapshot_with_legacy_pendingApproval",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[],"totalEntryCount":0,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[],"pendingApproval":{"approvalId":"a1"}}`,
		},
		{
			name:    "snapshot_with_legacy_pendingApprovals",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[],"totalEntryCount":0,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[],"pendingApprovals":[]}`,
		},
		{
			name:    "snapshot_missing_required_catalog_fields",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[]}`,
		},
		{
			name:    "snapshot_missing_pendingApprovalIds",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[],"totalEntryCount":0,"hasMoreBefore":false,"nextBeforeCursor":null}`,
		},
		{
			name:    "snapshot_with_unexpected_top_level_nodeId",
			msgType: TypeSessionSnapshot,
			payload: `{"nodeId":"node-1","header":` + validHeader + `,"seq":1,"entries":[],"totalEntryCount":0,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[]}`,
		},
		{
			name:    "snapshot_tool_call_with_legacy_rawOutput",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[{"type":"tool_call","id":"e1","seq":0,"timestamp":"2026-12-30T10:00:00Z","toolCallId":"c1","title":"Run","kind":"execute","status":"completed","durationMs":10,"changedFiles":[],"details":[],"detailTag":"empty","rawOutput":{"ok":true}}],"totalEntryCount":1,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[]}`,
		},
		{
			name:    "snapshot_tool_call_with_legacy_rawInput_and_content",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[{"type":"tool_call","id":"e1","seq":0,"timestamp":"2026-12-30T10:00:00Z","toolCallId":"c1","title":"Run","kind":"execute","status":"completed","durationMs":10,"changedFiles":[],"details":[],"detailTag":"empty","rawInput":{"cmd":"ls"},"content":[]}],"totalEntryCount":1,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[]}`,
		},
		{
			name:    "snapshot_tool_call_missing_detailTag",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[{"type":"tool_call","id":"e1","seq":0,"timestamp":"2026-12-30T10:00:00Z","toolCallId":"c1","title":"Run","kind":"execute","status":"completed","durationMs":10,"changedFiles":[],"details":[]}],"totalEntryCount":1,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[]}`,
		},
		{
			name:    "snapshot_thought_with_inline_text",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[{"type":"thought","id":"e1","seq":0,"timestamp":"2026-12-30T10:00:00Z","startedAt":"2026-12-30T10:00:00Z","completedAt":null,"durationMs":null,"details":[],"detailTag":"empty","text":"leaked inline thought"}],"totalEntryCount":1,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[]}`,
		},
		{
			name:    "snapshot_local_shell_with_inline_stdout",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[{"type":"local_shell","id":"e1","seq":0,"timestamp":"2026-12-30T10:00:00Z","command":"ls","workingDirectory":"/repo","exitCode":0,"isRunning":false,"durationMs":5,"sharedWithAgent":false,"contextDelivered":false,"details":[],"detailTag":"empty","stdout":"inline output"}],"totalEntryCount":1,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[]}`,
		},
		{
			name:    "snapshot_user_prompt_missing_textSlice",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[{"type":"user_prompt","id":"e1","seq":0,"timestamp":"2026-12-30T10:00:00Z","text":"hi"}],"totalEntryCount":1,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[]}`,
		},
		{
			name:    "snapshot_queuedPrompts_with_inline_bytesBase64",
			msgType: TypeSessionSnapshot,
			payload: `{"header":` + validHeader + `,"seq":1,"entries":[],"totalEntryCount":0,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[],"queuedPrompts":[{"id":"q1","text":"hi","createdAtMs":1,"attachments":[{"id":"a1","kind":"image","displayName":"a.png","bytesBase64":"AAAA"}]}]}`,
		},
		{
			name:    "delta_with_unexpected_top_level_nodeId",
			msgType: TypeSessionDelta,
			payload: `{"nodeId":"node-1","sessionId":"sess-1","seq":1,"ops":[{"op":"text_append","entryId":"e1","field":"text","delta":"hi"}]}`,
		},
		{
			name:    "delta_with_empty_ops",
			msgType: TypeSessionDelta,
			payload: `{"sessionId":"sess-1","seq":1,"ops":[]}`,
		},
		{
			name:    "delta_text_append_forbidden_stdout_field",
			msgType: TypeSessionDelta,
			payload: `{"sessionId":"sess-1","seq":1,"ops":[{"op":"text_append","entryId":"e1","field":"stdout","delta":"leaked"}]}`,
		},
		{
			name:    "delta_text_append_forbidden_stderr_field",
			msgType: TypeSessionDelta,
			payload: `{"sessionId":"sess-1","seq":1,"ops":[{"op":"text_append","entryId":"e1","field":"stderr","delta":"leaked"}]}`,
		},
		{
			name:    "delta_tool_call_patch_with_legacy_rawOutput",
			msgType: TypeSessionDelta,
			payload: `{"sessionId":"sess-1","seq":1,"ops":[{"op":"tool_call_patch","entryId":"e1","toolCallId":"c1","detailTag":"empty","rawOutput":{"x":1}}]}`,
		},
		{
			name:    "delta_tool_call_patch_with_legacy_terminalOutputDelta",
			msgType: TypeSessionDelta,
			payload: `{"sessionId":"sess-1","seq":1,"ops":[{"op":"tool_call_patch","entryId":"e1","toolCallId":"c1","detailTag":"empty","terminalOutputDelta":"chunk"}]}`,
		},
		{
			name:    "delta_tool_call_patch_missing_detailTag",
			msgType: TypeSessionDelta,
			payload: `{"sessionId":"sess-1","seq":1,"ops":[{"op":"tool_call_patch","entryId":"e1","toolCallId":"c1","status":"completed"}]}`,
		},
		{
			name:    "entries_page_with_legacy_beforeSeq_and_limit",
			msgType: TypeSessionEntriesPage,
			payload: `{"nodeId":"node-1","sessionId":"sess-1","beforeSeq":10,"limit":50}`,
		},
		{
			name:    "entries_page_missing_beforeCursor",
			msgType: TypeSessionEntriesPage,
			payload: `{"nodeId":"node-1","sessionId":"sess-1","maxEntries":50}`,
		},
		{
			name:    "entries_page_result_with_legacy_tool_call",
			msgType: TypeSessionEntriesPageResult,
			payload: `{"sessionId":"sess-1","entries":[{"type":"tool_call","id":"e1","seq":0,"timestamp":"2026-12-30T10:00:00Z","toolCallId":"c1","title":"Run","kind":"execute","status":"completed","durationMs":10,"changedFiles":[],"details":[],"detailTag":"empty","locations":[{"path":"a.go"}]}],"totalEntryCount":1,"hasMoreBefore":false,"nextBeforeCursor":null}`,
		},
		{
			name:    "entry_detail_get_missing_cursor",
			msgType: TypeSessionEntryDetailGet,
			payload: `{"nodeId":"node-1","sessionId":"sess-1","target":{"kind":"entry","entryId":"e1","traceEntryId":null}}`,
		},
		{
			name:    "entry_detail_get_mixed_target_fields",
			msgType: TypeSessionEntryDetailGet,
			payload: `{"nodeId":"node-1","sessionId":"sess-1","target":{"kind":"entry","entryId":"e1","traceEntryId":null,"approvalId":"a1"},"cursor":null}`,
		},
		{
			name:    "entry_detail_result_missing_detailTag",
			msgType: TypeSessionEntryDetailResult,
			payload: `{"sessionId":"sess-1","target":{"kind":"entry","entryId":"e1","traceEntryId":null},"notModified":false,"resetToStart":false,"items":[],"hasMore":false,"nextCursor":null}`,
		},
		{
			name:    "approval_requested_legacy_toolCall",
			msgType: TypeApprovalRequested,
			payload: `{"approvalId":"apr-1","nodeId":"node-1","sessionId":"sess-1","kind":"permission","receivedAt":"2026-12-30T10:00:00Z","permission":{"toolCall":{"toolCallId":"c1"},"options":[{"optionId":"allow","name":"Allow","kind":"allow_once"}]}}`,
		},
		{
			name:    "approval_request_alias_legacy_toolCall",
			msgType: TypeApprovalRequest,
			payload: `{"approvalId":"apr-1","nodeId":"node-1","sessionId":"sess-1","kind":"permission","receivedAt":"2026-12-30T10:00:00Z","permission":{"toolCall":{"toolCallId":"c1"},"options":[{"optionId":"allow","name":"Allow","kind":"allow_once"}]}}`,
		},
		{
			name:    "approval_requested_permission_missing_paginated_fields",
			msgType: TypeApprovalRequested,
			payload: `{"approvalId":"apr-1","nodeId":"node-1","sessionId":"sess-1","kind":"permission","receivedAt":"2026-12-30T10:00:00Z","permission":{"options":[{"optionId":"allow","name":"Allow","kind":"allow_once"}]}}`,
		},
		{
			name:    "approval_requested_cross_session_missing_promptSlice",
			msgType: TypeApprovalRequested,
			payload: `{"approvalId":"apr-2","nodeId":"node-1","sessionId":"sess-1","kind":"cross_session_dispatch","receivedAt":"2026-12-30T10:00:00Z","crossSessionDispatch":{"id":"d1","targetSessionTitle":"W","prompt":"hi","delegationChain":[],"delegationDepth":1,"maxDelegationDepth":4,"isSameProject":true,"willCreateSession":false}}`,
		},
		{
			name:    "branch_peek_result_with_legacy_tool_call",
			msgType: TypeSessionBranchPeekResult,
			payload: `{"sessionId":"sess-1","mainlineEpoch":1,"mainlineDelta":[{"type":"tool_call","id":"e1","seq":0,"timestamp":"2026-12-30T10:00:00Z","toolCallId":"c1","title":"Run","kind":"execute","status":"completed","durationMs":10,"changedFiles":[],"details":[],"detailTag":"empty","rawInput":{}}],"siblingSummaries":[]}`,
		},
		{
			name:    "file_stream_pull_with_legacy_top_level_path",
			msgType: TypeNodeFileStreamPull,
			payload: `{"streamId":"s1","path":"/repo/a.png","source":{"kind":"path","path":"/repo/a.png"}}`,
		},
		{
			name:    "file_stream_pull_with_legacy_top_level_nodeId",
			msgType: TypeNodeFileStreamPull,
			payload: `{"nodeId":"node-1","streamId":"s1","source":{"kind":"path","path":"/repo/a.png"}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePayload(tc.msgType, json.RawMessage(tc.payload))
			if err == nil {
				t.Fatalf("expected ValidatePayload(%s) to reject %s, but it succeeded", tc.msgType, tc.name)
			}
		})
	}
}

func TestValidatePayloadTruncatesOversizedErrorValues(t *testing.T) {
	t.Parallel()

	huge := strings.Repeat("x", 2000)
	cases := []struct {
		name    string
		msgType string
		payload string
	}{
		{
			name:    "huge_invalid_enum_value",
			msgType: TypeSessionSnapshot,
			payload: `{"header":{"id":"sess-1","nodeId":"node-1","title":"T","workspacePath":"/repo","hasWorkspace":true,"agentId":"agy","pinned":false,"status":"` + huge + `","entryCount":0},"seq":1,"entries":[],"totalEntryCount":0,"hasMoreBefore":false,"nextBeforeCursor":null,"pendingApprovalIds":[]}`,
		},
		{
			name:    "huge_invalid_datetime_value",
			msgType: TypeApprovalRequested,
			payload: `{"approvalId":"apr-1","nodeId":"node-1","sessionId":"sess-1","kind":"permission","receivedAt":"` + huge + `","permission":{"toolCallId":"c1","toolName":"run_command","title":"Run","kind":"execute","options":[{"optionId":"allow","name":"Allow","kind":"allow_once"}],"changedFiles":[],"details":[],"inlineDetail":[],"hasMoreDetail":false,"nextDetailCursor":null,"totalDetailBytes":0}}`,
		},
		{
			name:    "huge_unexpected_property_key",
			msgType: TypeSessionEntriesPage,
			payload: `{"nodeId":"node-1","sessionId":"sess-1","beforeCursor":null,"` + huge + `":1}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePayload(tc.msgType, json.RawMessage(tc.payload))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			msg := err.Error()
			if len(msg) >= 512 {
				t.Fatalf("error message not bounded (len=%d): %.120s...", len(msg), msg)
			}
			if !strings.Contains(msg, "...") {
				t.Fatalf("expected truncated error message with '...', got: %s", msg)
			}
		})
	}
}
