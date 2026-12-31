package hub_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func strictTestHeader(sessionID, nodeID string) map[string]any {
	return map[string]any{
		"id":            sessionID,
		"nodeId":        nodeID,
		"title":         "Strict Gate Session",
		"workspacePath": "/repo",
		"hasWorkspace":  true,
		"agentId":       "agy",
		"pinned":        false,
		"status":        "idle",
		"entryCount":    1,
	}
}

func TestStrictCatalogGateRejectsLegacyNodeFramesWithInvalidPayloadAndZeroFanout(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Strict Node", auth.RoleDual)
	_, clientWS := th.pairAndDial("Strict Client", auth.RoleClient)

	registerNode(t, nodeWS, "node-strict", "Strict Node", []protocol.SessionSummary{
		{ID: "sess-1", Title: "Strict Gate Session", WorkspacePath: "/repo", HasWorkspace: true, AgentID: "agy", Status: "idle"},
	})
	_ = readUntilType(t, clientWS, protocol.TypeNodeInventory)

	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-strict",
		SessionID: "sess-1",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	cases := []struct {
		name    string
		msgType string
		payload map[string]any
	}{
		{
			name:    "snapshot_with_legacy_consolidatedDiffs",
			msgType: protocol.TypeSessionSnapshot,
			payload: map[string]any{
				"header":             strictTestHeader("sess-1", "node-strict"),
				"seq":                1,
				"entries":            []any{},
				"totalEntryCount":    0,
				"hasMoreBefore":      false,
				"nextBeforeCursor":   nil,
				"pendingApprovalIds": []string{},
				"consolidatedDiffs":  []any{},
			},
		},
		{
			name:    "snapshot_with_legacy_pendingApprovals",
			msgType: protocol.TypeSessionSnapshot,
			payload: map[string]any{
				"header":             strictTestHeader("sess-1", "node-strict"),
				"seq":                1,
				"entries":            []any{},
				"totalEntryCount":    0,
				"hasMoreBefore":      false,
				"nextBeforeCursor":   nil,
				"pendingApprovalIds": []string{},
				"pendingApprovals":   []any{},
			},
		},
		{
			name:    "snapshot_missing_catalog_pagination_fields",
			msgType: protocol.TypeSessionSnapshot,
			payload: map[string]any{
				"header":  strictTestHeader("sess-1", "node-strict"),
				"seq":     1,
				"entries": []any{},
			},
		},
		{
			name:    "snapshot_with_legacy_inline_thought_text",
			msgType: protocol.TypeSessionSnapshot,
			payload: map[string]any{
				"header":             strictTestHeader("sess-1", "node-strict"),
				"seq":                1,
				"totalEntryCount":    1,
				"hasMoreBefore":      false,
				"nextBeforeCursor":   nil,
				"pendingApprovalIds": []string{},
				"entries": []map[string]any{
					{
						"type":        "thought",
						"id":          "th-1",
						"seq":         0,
						"timestamp":   "2026-12-30T00:00:00Z",
						"startedAt":   "2026-12-30T00:00:00Z",
						"completedAt": nil,
						"durationMs":  nil,
						"details":     []any{},
						"detailTag":   "sha256:t",
						"text":        "forbidden inline thought body",
					},
				},
			},
		},
		{
			name:    "snapshot_with_legacy_inline_tool_call_rawOutput",
			msgType: protocol.TypeSessionSnapshot,
			payload: map[string]any{
				"header":             strictTestHeader("sess-1", "node-strict"),
				"seq":                1,
				"totalEntryCount":    1,
				"hasMoreBefore":      false,
				"nextBeforeCursor":   nil,
				"pendingApprovalIds": []string{},
				"entries": []map[string]any{
					{
						"type":         "tool_call",
						"id":           "tc-1",
						"seq":          0,
						"timestamp":    "2026-12-30T00:00:00Z",
						"toolCallId":   "call-1",
						"title":        "Run",
						"kind":         "execute",
						"status":       "completed",
						"durationMs":   10,
						"changedFiles": []any{},
						"details":      []any{},
						"detailTag":    "sha256:tc",
						"rawOutput":    map[string]any{"ok": true},
					},
				},
			},
		},
		{
			name:    "snapshot_with_legacy_inline_local_shell_stdout",
			msgType: protocol.TypeSessionSnapshot,
			payload: map[string]any{
				"header":             strictTestHeader("sess-1", "node-strict"),
				"seq":                1,
				"totalEntryCount":    1,
				"hasMoreBefore":      false,
				"nextBeforeCursor":   nil,
				"pendingApprovalIds": []string{},
				"entries": []map[string]any{
					{
						"type":             "local_shell",
						"id":               "sh-1",
						"seq":              0,
						"timestamp":        "2026-12-30T00:00:00Z",
						"command":          "echo hi",
						"workingDirectory": "/repo",
						"exitCode":         0,
						"isRunning":        false,
						"durationMs":       5,
						"sharedWithAgent":  false,
						"contextDelivered": false,
						"details":          []any{},
						"detailTag":        "sha256:sh",
						"stdout":           "hi\n",
					},
				},
			},
		},
		{
			name:    "delta_text_append_forbidden_stdout_field",
			msgType: protocol.TypeSessionDelta,
			payload: map[string]any{
				"sessionId": "sess-1",
				"seq":       1,
				"ops": []map[string]any{
					{"op": "text_append", "entryId": "sh-1", "field": "stdout", "delta": "boom"},
				},
			},
		},
		{
			name:    "delta_tool_call_patch_legacy_rawOutput",
			msgType: protocol.TypeSessionDelta,
			payload: map[string]any{
				"sessionId": "sess-1",
				"seq":       2,
				"ops": []map[string]any{
					{"op": "tool_call_patch", "entryId": "tc-1", "detailTag": "sha256:tc", "rawOutput": "legacy"},
				},
			},
		},
		{
			name:    "delta_tool_call_patch_missing_detailTag",
			msgType: protocol.TypeSessionDelta,
			payload: map[string]any{
				"sessionId": "sess-1",
				"seq":       3,
				"ops": []map[string]any{
					{"op": "tool_call_patch", "entryId": "tc-1", "status": "completed"},
				},
			},
		},
		{
			name:    "approval_requested_legacy_toolCall",
			msgType: protocol.TypeApprovalRequested,
			payload: map[string]any{
				"approvalId": "appr-legacy-1",
				"nodeId":     "node-strict",
				"sessionId":  "sess-1",
				"kind":       "permission",
				"receivedAt": time.Now().UTC().Format(time.RFC3339),
				"permission": map[string]any{
					"toolCall": map[string]any{"name": "run"},
					"options":  []map[string]any{{"optionId": "allow", "name": "Allow", "kind": "allow_once"}},
				},
			},
		},
		{
			name:    "approval_request_alias_legacy_toolCall",
			msgType: protocol.TypeApprovalRequest,
			payload: map[string]any{
				"approvalId": "appr-legacy-2",
				"nodeId":     "node-strict",
				"sessionId":  "sess-1",
				"kind":       "permission",
				"receivedAt": time.Now().UTC().Format(time.RFC3339),
				"permission": map[string]any{
					"toolCall": map[string]any{"name": "run"},
					"options":  []map[string]any{{"optionId": "allow", "name": "Allow", "kind": "allow_once"}},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := protocol.NewEnvelope(tc.msgType, tc.payload)
			if err != nil {
				t.Fatalf("NewEnvelope(%s): %v", tc.msgType, err)
			}
			env.NodeID = "node-strict"
			writeEnvelope(t, nodeWS, env)

			errEnv := readUntilType(t, nodeWS, protocol.TypeError)
			if errEnv.CorrelationID != env.ID {
				t.Fatalf("error correlationId = %q, want %q", errEnv.CorrelationID, env.ID)
			}
			ep, err := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
			if err != nil || ep.Code != "invalid_payload" {
				t.Fatalf("got error code=%q (err=%v), want invalid_payload", ep.Code, err)
			}
		})
	}

	// Verify ZERO rejected frames leaked to clientWS: send a valid delta and assert it is the very next frame on clientWS.
	validDelta, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		SessionID: "sess-1",
		Seq:       10,
		Ops:       []protocol.TranscriptDeltaOp{{Op: "text_append", EntryID: "a-1", Field: "text", Delta: "clean"}},
	})
	validDelta.NodeID = "node-strict"
	writeEnvelope(t, nodeWS, validDelta)

	gotClean := readUntilType(t, clientWS, protocol.TypeSessionDelta)
	parsed, err := protocol.DecodePayload[protocol.SessionDeltaPayload](gotClean)
	if err != nil || parsed.Seq != 10 {
		t.Fatalf("expected clean delta seq=10 with zero prior leaked frames, got %+v err=%v", parsed, err)
	}
}

func TestStrictCatalogGateRejectsLegacyPaginationRequestsAndCorruptCorrelatedReplies(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Strict RPC Node", auth.RoleDual)
	_, clientWS := th.pairAndDial("Strict RPC Client", auth.RoleClient)

	registerNode(t, nodeWS, "node-rpc-strict", "Strict RPC Node", []protocol.SessionSummary{
		{ID: "sess-1", Title: "Strict RPC", WorkspacePath: "/repo", HasWorkspace: true, AgentID: "agy", Status: "idle"},
	})
	_ = readUntilType(t, clientWS, protocol.TypeNodeInventory)

	// 1. Client sends legacy session.entries.page with beforeSeq/limit -> rejected with invalid_payload.
	for _, tc := range []struct {
		name    string
		msgType string
		raw     string
	}{
		{
			name:    "entries_page_legacy_beforeSeq_limit",
			msgType: protocol.TypeSessionEntriesPage,
			raw:     `{"nodeId":"node-rpc-strict","sessionId":"sess-1","beforeSeq":10,"limit":20}`,
		},
		{
			name:    "entries_page_missing_beforeCursor",
			msgType: protocol.TypeSessionEntriesPage,
			raw:     `{"nodeId":"node-rpc-strict","sessionId":"sess-1","maxEntries":20}`,
		},
		{
			name:    "detail_get_missing_cursor",
			msgType: protocol.TypeSessionEntryDetailGet,
			raw:     `{"nodeId":"node-rpc-strict","sessionId":"sess-1","target":{"kind":"entry","entryId":"e-1","traceEntryId":null}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := protocol.Envelope{
				Version:   protocol.ProtocolVersion,
				ID:        "req_" + tc.name,
				Type:      tc.msgType,
				NodeID:    "node-rpc-strict",
				Timestamp: time.Now().UTC(),
				Payload:   json.RawMessage(tc.raw),
			}
			writeEnvelope(t, clientWS, env)

			errEnv := readUntilType(t, clientWS, protocol.TypeError)
			if errEnv.CorrelationID != env.ID {
				t.Fatalf("error correlationId = %q, want %q", errEnv.CorrelationID, env.ID)
			}
			ep, _ := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
			if ep.Code != "invalid_payload" {
				t.Fatalf("error code = %q, want invalid_payload", ep.Code)
			}
		})
	}

	// 2. Corrupt correlated replies (session.entries.page.result & session.entry.detail.result & session.branch.peek.result)
	// MUST return invalid_payload to BOTH the misbehaving node AND the waiting client (no corrupt forwarding, no timeout).
	t.Run("corrupt_entries_page_result_rejected_to_node_and_client", func(t *testing.T) {
		req, _ := protocol.NewEnvelope(protocol.TypeSessionEntriesPage, protocol.SessionEntriesPagePayload{
			NodeID:       "node-rpc-strict",
			SessionID:    "sess-1",
			BeforeCursor: &protocol.CatalogPageCursor{EntrySeq: 5, TextEndByte: nil},
		})
		writeEnvelope(t, clientWS, req)
		fwd := readUntilType(t, nodeWS, protocol.TypeSessionEntriesPage)

		// Reply omits required totalEntryCount and hasMoreBefore.
		badReply := protocol.Envelope{
			Version:       protocol.ProtocolVersion,
			ID:            "bad-page-res-1",
			Type:          protocol.TypeSessionEntriesPageResult,
			NodeID:        "node-rpc-strict",
			CorrelationID: fwd.CorrelationID,
			Timestamp:     time.Now().UTC(),
			Payload:       json.RawMessage(`{"sessionId":"sess-1","entries":[]}`),
		}
		writeEnvelope(t, nodeWS, badReply)

		nodeErr := readUntilType(t, nodeWS, protocol.TypeError)
		nodeEP, _ := protocol.DecodePayload[protocol.ErrorPayload](nodeErr)
		if nodeErr.CorrelationID != badReply.ID || nodeEP.Code != "invalid_payload" {
			t.Fatalf("node error = (corr=%q, code=%q), want (%q, invalid_payload)", nodeErr.CorrelationID, nodeEP.Code, badReply.ID)
		}

		clientErr := readUntilType(t, clientWS, protocol.TypeError)
		clientEP, _ := protocol.DecodePayload[protocol.ErrorPayload](clientErr)
		if clientErr.CorrelationID != req.ID || clientEP.Code != "invalid_payload" {
			t.Fatalf("client error = (corr=%q, code=%q), want (%q, invalid_payload)", clientErr.CorrelationID, clientEP.Code, req.ID)
		}
	})

	t.Run("corrupt_entry_detail_result_rejected_to_node_and_client", func(t *testing.T) {
		req, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailGet, protocol.SessionEntryDetailGetPayload{
			NodeID:    "node-rpc-strict",
			SessionID: "sess-1",
			Target:    protocol.DetailTarget{Kind: protocol.DetailTargetKindEntry, EntryID: "tc-1"},
			Cursor:    nil,
		})
		writeEnvelope(t, clientWS, req)
		fwd := readUntilType(t, nodeWS, protocol.TypeSessionEntryDetailGet)

		// Reply omits required detailTag/notModified/resetToStart/hasMore/nextCursor.
		badReply := protocol.Envelope{
			Version:       protocol.ProtocolVersion,
			ID:            "bad-detail-res-1",
			Type:          protocol.TypeSessionEntryDetailResult,
			NodeID:        "node-rpc-strict",
			CorrelationID: fwd.CorrelationID,
			Timestamp:     time.Now().UTC(),
			Payload:       json.RawMessage(`{"sessionId":"sess-1","target":{"kind":"entry","entryId":"tc-1","traceEntryId":null},"items":[]}`),
		}
		writeEnvelope(t, nodeWS, badReply)

		nodeErr := readUntilType(t, nodeWS, protocol.TypeError)
		nodeEP, _ := protocol.DecodePayload[protocol.ErrorPayload](nodeErr)
		if nodeErr.CorrelationID != badReply.ID || nodeEP.Code != "invalid_payload" {
			t.Fatalf("node error = (corr=%q, code=%q), want (%q, invalid_payload)", nodeErr.CorrelationID, nodeEP.Code, badReply.ID)
		}

		clientErr := readUntilType(t, clientWS, protocol.TypeError)
		clientEP, _ := protocol.DecodePayload[protocol.ErrorPayload](clientErr)
		if clientErr.CorrelationID != req.ID || clientEP.Code != "invalid_payload" {
			t.Fatalf("client error = (corr=%q, code=%q), want (%q, invalid_payload)", clientErr.CorrelationID, clientEP.Code, req.ID)
		}
	})

	t.Run("corrupt_branch_peek_result_rejected_to_node_and_client", func(t *testing.T) {
		branchID := "br-1"
		req, _ := protocol.NewEnvelope(protocol.TypeSessionBranchPeek, protocol.SessionBranchPeekPayload{
			NodeID:    "node-rpc-strict",
			SessionID: "sess-1",
			BranchID:  &branchID,
		})
		writeEnvelope(t, clientWS, req)
		fwd := readUntilType(t, nodeWS, protocol.TypeSessionBranchPeek)

		// Reply carries legacy inline thought.text inside peerEntries.
		badReply := protocol.Envelope{
			Version:       protocol.ProtocolVersion,
			ID:            "bad-peek-res-1",
			Type:          protocol.TypeSessionBranchPeekResult,
			NodeID:        "node-rpc-strict",
			CorrelationID: fwd.CorrelationID,
			Timestamp:     time.Now().UTC(),
			Payload: json.RawMessage(`{
				"sessionId":"sess-1",
				"branchId":"br-1",
				"mainlineEpoch":1,
				"mainlineDelta":[],
				"peerEntries":[{
					"type":"thought","id":"th-1","seq":0,"timestamp":"2026-12-30T00:00:00Z",
					"startedAt":"2026-12-30T00:00:00Z","completedAt":null,"durationMs":null,
					"details":[],"detailTag":"sha256:t","text":"forbidden legacy inline text"
				}]
			}`),
		}
		writeEnvelope(t, nodeWS, badReply)

		nodeErr := readUntilType(t, nodeWS, protocol.TypeError)
		nodeEP, _ := protocol.DecodePayload[protocol.ErrorPayload](nodeErr)
		if nodeErr.CorrelationID != badReply.ID || nodeEP.Code != "invalid_payload" {
			t.Fatalf("node error = (corr=%q, code=%q), want (%q, invalid_payload)", nodeErr.CorrelationID, nodeEP.Code, badReply.ID)
		}

		clientErr := readUntilType(t, clientWS, protocol.TypeError)
		clientEP, _ := protocol.DecodePayload[protocol.ErrorPayload](clientErr)
		if clientErr.CorrelationID != req.ID || clientEP.Code != "invalid_payload" {
			t.Fatalf("client error = (corr=%q, code=%q), want (%q, invalid_payload)", clientErr.CorrelationID, clientEP.Code, req.ID)
		}
	})
}
