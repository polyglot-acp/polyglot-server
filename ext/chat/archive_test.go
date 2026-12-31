package chat

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func setupWorkerArchiveTest(
	t *testing.T,
	limits *ArchiveLimits,
	nodeID string,
	workerLoop func(ctx context.Context, ws *websocket.Conn, sid string),
) (*chatTestEnv, *Manager, string, *atomic.Bool, *string) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "archive.db")
	policy := db.CapabilityPolicy{
		AllowedProviders: []string{"gemini"},
		AllowedModels:    []string{"gemini-4-hydrogen"},
		AllowShell:       true,
		AllowFileWrite:   true,
		AllowNetwork:     true,
	}
	env := newChatTestEnv(t, dbPath, "prof_archive", "SYNTH_API_KEY", "http://127.0.0.1:1", policy)

	var (
		stopped    atomic.Bool
		stopReason string
	)
	readCtx, readCancel := context.WithCancel(env.ctx)
	t.Cleanup(readCancel)

	workerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, in WorkerEnsureInput) (WorkerLease, error) {
			ws := env.dialAndRegisterNode(nodeID, "")
			go workerLoop(readCtx, ws, in.SessionID)
			return WorkerLease{WorkerID: "wrk-" + nodeID, NodeID: nodeID}, nil
		},
		onStop: func(_ string, reason string) {
			stopReason = reason
			stopped.Store(true)
		},
	}

	mgr, err := NewManager(Deps{
		SQLDB:         env.sqlStore.SQLDB(),
		Creds:         env.creds,
		Direct:        direct.NewDefaultRegistry(nil),
		Workers:       workerFake,
		Hub:           env.hub,
		ArchiveLimits: limits,
		Now:           func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	env.startServer(mgr)

	sess, err := mgr.CreateSession(env.ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       env.profile.ID,
		Title:           "Synthetic Archival Session",
		ModePreference:  ModeWorker,
		ProviderID:      "gemini",
		Model:           "gemini-4-hydrogen",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession(worker): %v", err)
	}
	return env, mgr, sess.ID, &stopped, &stopReason
}

func switchWorkerToDirectAndReload(t *testing.T, env *chatTestEnv, mgr *Manager, sessionID string) []protocol.TranscriptEntry {
	t.Helper()
	policy := db.CapabilityPolicy{
		AllowedProviders: []string{"gemini"},
		AllowedModels:    []string{"gemini-4-hydrogen"},
		AllowShell:       true,
		AllowFileWrite:   true,
		AllowNetwork:     true,
	}
	_, err := mgr.SwitchTrack(env.ctx, SwitchTrackInput{
		SessionID:       sessionID,
		TargetTrack:     TrackDirect,
		TargetProvider:  "gemini",
		TargetModel:     "gemini-4-hydrogen",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("SwitchTrack(worker->direct): %v", err)
	}

	// Reload from SQLite via a fresh Manager to verify durable persistence.
	reloadedMgr, err := NewManager(Deps{
		SQLDB:  env.sqlStore.SQLDB(),
		Creds:  env.creds,
		Direct: direct.NewDefaultRegistry(nil),
		Now:    func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("NewManager(reload): %v", err)
	}
	page, ok, err := reloadedMgr.GetSessionPage(env.ctx, sessionID, 100, nil)
	if err != nil || !ok {
		t.Fatalf("GetSessionPage(reload): ok=%v err=%v", ok, err)
	}
	return page.Session.Entries
}

func writeWorkerEnvelope(ctx context.Context, ws *websocket.Conn, env protocol.Envelope) {
	_ = wsjson.Write(ctx, ws, env)
}

func archiveTestHeader(sessionID, nodeID, title string, entryCount int) map[string]any {
	return map[string]any{
		"id":            sessionID,
		"nodeId":        nodeID,
		"title":         title,
		"workspacePath": "/workspace",
		"hasWorkspace":  true,
		"agentId":       "agy",
		"pinned":        false,
		"status":        "idle",
		"entryCount":    entryCount,
	}
}

func TestWorkerArchivalCompleteCatalogAndDetailDrain(t *testing.T) {
	// Multi-byte UTF-8 prose split cleanly across two catalog pages ("你好，" = 9 bytes, "世界!" = 7 bytes).
	fullProse := "你好，世界!"
	prefixProse := fullProse[:9]
	suffixProse := fullProse[9:]

	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-complete", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			switch frame.Type {
			case protocol.TypeSessionSubscribe:
				snapPayload := map[string]any{
					"header":             archiveTestHeader(sessionID, "worker-arch-complete", "Complete Archival", 4),
					"seq":                10,
					"totalEntryCount":    4,
					"hasMoreBefore":      true,
					"pendingApprovalIds": []string{},
					"nextBeforeCursor": map[string]any{
						"entrySeq":    1,
						"textEndByte": 9,
					},
					"entries": []map[string]any{
						{
							"type":      "assistant_message",
							"id":        "a-1",
							"seq":       1,
							"timestamp": "2026-12-20T12:00:02Z",
							"text":      suffixProse,
							"textSlice": map[string]any{
								"offsetBytes": 9,
								"lengthBytes": len(suffixProse),
								"totalBytes":  len(fullProse),
								"isComplete":  true,
							},
							"isStreaming": false,
							"landedTrace": []map[string]any{
								{
									"type":        "thought",
									"id":          "trace-th-1",
									"seq":         0,
									"timestamp":   "2026-12-20T12:00:01Z",
									"startedAt":   "2026-12-20T12:00:01Z",
									"completedAt": "2026-12-20T12:00:01Z",
									"durationMs":  12,
									"details":     []map[string]any{{"kind": "thought", "byteSize": 22, "count": 1}},
									"detailTag":   "sha256:trace-th-1",
								},
							},
						},
						{
							"type":       "tool_call",
							"id":         "tc-1",
							"seq":        2,
							"timestamp":  "2026-12-20T12:00:03Z",
							"toolCallId": "call-1",
							"title":      "Edit app.go",
							"kind":       "edit",
							"status":     "completed",
							"durationMs": 15,
							"changedFiles": []map[string]any{
								{"path": "src/app.go", "addedLines": 2, "removedLines": 1, "isDeleted": false},
							},
							"details": []map[string]any{
								{"kind": "tool_input", "byteSize": 20, "count": 1},
								{"kind": "diff", "byteSize": 18, "count": 1},
								{"kind": "tool_output", "byteSize": 16, "count": 2},
							},
							"detailTag": "sha256:tc-1",
						},
						{
							"type":             "local_shell",
							"id":               "sh-1",
							"seq":              3,
							"timestamp":        "2026-12-20T12:00:04Z",
							"command":          "go test",
							"workingDirectory": "/workspace",
							"exitCode":         0,
							"isRunning":        false,
							"durationMs":       100,
							"sharedWithAgent":  false,
							"contextDelivered": false,
							"details": []map[string]any{
								{"kind": "shell_stdout", "byteSize": 6, "count": 1},
								{"kind": "shell_stderr", "byteSize": 4, "count": 1},
							},
							"detailTag": "sha256:sh-1",
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-complete"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)

			case protocol.TypeSessionEntriesPage:
				// Assert canonical SoT CatalogPageCursor wire field ("entrySeq", not "beforeSeq").
				var rawPageReq map[string]any
				if err := json.Unmarshal(frame.Payload, &rawPageReq); err != nil {
					return
				}
				curMap, _ := rawPageReq["beforeCursor"].(map[string]any)
				if curMap["entrySeq"] != float64(1) || curMap["textEndByte"] != float64(9) {
					return
				}
				pagePayload := map[string]any{
					"sessionId":        sessionID,
					"totalEntryCount":  4,
					"hasMoreBefore":    false,
					"nextBeforeCursor": nil,
					"entries": []map[string]any{
						{
							"type":      "user_prompt",
							"id":        "u-0",
							"seq":       0,
							"timestamp": "2026-12-20T12:00:00Z",
							"text":      "Please patch app.go",
							"textSlice": map[string]any{
								"offsetBytes": 0,
								"lengthBytes": 19,
								"totalBytes":  19,
								"isComplete":  true,
							},
						},
						{
							"type":      "assistant_message",
							"id":        "a-1",
							"seq":       1,
							"timestamp": "2026-12-20T12:00:02Z",
							"text":      prefixProse,
							"textSlice": map[string]any{
								"offsetBytes": 0,
								"lengthBytes": len(prefixProse),
								"totalBytes":  len(fullProse),
								"isComplete":  false,
							},
							"isStreaming": false,
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntriesPageResult, pagePayload)
				resp.NodeID = "worker-arch-complete"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)

			case protocol.TypeSessionEntryDetailGet:
				req, err := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
				if err != nil {
					return
				}
				var res protocol.SessionEntryDetailResultPayload
				res.SessionID = sessionID
				res.Target = req.Target
				switch {
				case req.Target.TraceEntryID != nil && *req.Target.TraceEntryID == "trace-th-1":
					res.DetailTag = "sha256:trace-th-1"
					res.Items = []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindThought,
							PartIndex:      0,
							PartGeneration: "g-1",
							Text:           "checking diff invariants",
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":24,"totalBytes":24,"isComplete":true}`),
						},
					}
				case req.Target.EntryID == "tc-1" && req.Cursor == nil:
					oldPart1 := "old-1\n"
					res.DetailTag = "sha256:tc-1"
					res.HasMore = true
					res.NextCursor = &protocol.DetailPageCursor{PartIndex: 1, PartGeneration: "g-diff", ByteOffset: 6}
					res.Items = []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindToolInput,
							PartIndex:      0,
							PartGeneration: "g-in",
							Encoding:       "json",
							Data:           `{"path":"src/app.go"}`,
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":21,"totalBytes":21,"isComplete":true}`),
						},
						{
							Kind:           protocol.DetailKindDiff,
							PartIndex:      1,
							PartGeneration: "g-diff",
							Path:           "src/app.go",
							AddedLines:     2,
							RemovedLines:   1,
							OldText:        &oldPart1,
							NewText:        "",
							Slice:          json.RawMessage(`{"section":"old","offsetBytes":0,"lengthBytes":6,"totalOldBytes":12,"totalNewBytes":9,"isComplete":false}`),
						},
					}
				case req.Target.EntryID == "tc-1" && req.Cursor != nil && req.Cursor.PartIndex == 1 && req.Cursor.ByteOffset == 6:
					oldPart2 := "old-2\n"
					res.DetailTag = "sha256:tc-1"
					res.HasMore = true
					res.NextCursor = &protocol.DetailPageCursor{PartIndex: 1, PartGeneration: "g-diff", ByteOffset: 12}
					res.Items = []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindDiff,
							PartIndex:      1,
							PartGeneration: "g-diff",
							Path:           "src/app.go",
							AddedLines:     2,
							RemovedLines:   1,
							OldText:        &oldPart2,
							NewText:        "",
							Slice:          json.RawMessage(`{"section":"old","offsetBytes":6,"lengthBytes":6,"totalOldBytes":12,"totalNewBytes":9,"isComplete":false}`),
						},
					}
				case req.Target.EntryID == "tc-1" && req.Cursor != nil && req.Cursor.PartIndex == 1 && req.Cursor.ByteOffset == 12:
					res.DetailTag = "sha256:tc-1"
					res.HasMore = true
					res.NextCursor = &protocol.DetailPageCursor{PartIndex: 2, PartGeneration: "g-out-text", ByteOffset: 0}
					res.Items = []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindDiff,
							PartIndex:      1,
							PartGeneration: "g-diff",
							Path:           "src/app.go",
							AddedLines:     2,
							RemovedLines:   1,
							OldText:        nil,
							NewText:        "new line\n",
							Slice:          json.RawMessage(`{"section":"new","offsetBytes":0,"lengthBytes":9,"totalOldBytes":12,"totalNewBytes":9,"isComplete":true}`),
						},
					}
				case req.Target.EntryID == "tc-1" && req.Cursor != nil && req.Cursor.PartIndex == 2:
					res.DetailTag = "sha256:tc-1"
					res.HasMore = false
					res.Items = []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindToolOutput,
							PartIndex:      2,
							PartGeneration: "g-out-text",
							Origin:         protocol.ToolOutputOriginContentText,
							Encoding:       "text",
							Data:           "content text block",
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":18,"totalBytes":18,"isComplete":true}`),
						},
						{
							Kind:           protocol.DetailKindToolOutput,
							PartIndex:      3,
							PartGeneration: "g-out-raw",
							Origin:         protocol.ToolOutputOriginRawOutput,
							Encoding:       "json",
							Data:           `{"applied":true}`,
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":16,"totalBytes":16,"isComplete":true}`),
						},
					}
				case req.Target.EntryID == "sh-1":
					res.DetailTag = "sha256:sh-1"
					res.HasMore = false
					res.Items = []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindShellStdout,
							PartIndex:      0,
							PartGeneration: "g-out",
							Data:           "PASS\n",
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":5,"totalBytes":5,"isComplete":true}`),
						},
						{
							Kind:           protocol.DetailKindShellStderr,
							PartIndex:      1,
							PartGeneration: "g-err",
							Data:           "warn",
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":4,"totalBytes":4,"isComplete":true}`),
						},
					}
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
				resp.NodeID = "worker-arch-complete"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() {
		t.Fatalf("expected StopWorker to be invoked after archival drain")
	}
	if len(entries) != 4 {
		t.Fatalf("reloaded entries len = %d, want 4", len(entries))
	}
	if entries[0].ID != "u-0" || entries[0].Text != "Please patch app.go" {
		t.Fatalf("entries[0] mismatch: %+v", entries[0])
	}
	if entries[1].ID != "a-1" || entries[1].Text != fullProse {
		t.Fatalf("entries[1] reassembled prose = %q, want %q", entries[1].Text, fullProse)
	}
	if len(entries[1].LandedTrace) != 1 || entries[1].LandedTrace[0].Text != "checking diff invariants" {
		t.Fatalf("entries[1].LandedTrace mismatch: %+v", entries[1].LandedTrace)
	}
	if entries[2].ID != "tc-1" || entries[2].ArchiveIncomplete {
		t.Fatalf("entries[2] unexpected state: %+v", entries[2])
	}
	if string(entries[2].RawInput) != `{"path":"src/app.go"}` || string(entries[2].RawOutput) != `{"applied":true}` {
		t.Fatalf("entries[2] rawInput=%s rawOutput=%s", string(entries[2].RawInput), string(entries[2].RawOutput))
	}
	if len(entries[2].Content) != 2 ||
		!strings.Contains(string(entries[2].Content[0]), `"oldText":"old-1\nold-2\n"`) ||
		!strings.Contains(string(entries[2].Content[0]), `"newText":"new line\n"`) ||
		!strings.Contains(string(entries[2].Content[1]), `"text":"content text block"`) {
		t.Fatalf("entries[2] multi-page diff + content text block mismatch: %v", entries[2].Content)
	}
	if entries[3].ID != "sh-1" || entries[3].Stdout != "PASS\n" || entries[3].Stderr != "warn" || entries[3].ArchiveIncomplete {
		t.Fatalf("entries[3] mismatch: %+v", entries[3])
	}
}

func TestWorkerArchivalPageLimitExceededCommitsPartialAndStopsWorker(t *testing.T) {
	limits := &ArchiveLimits{
		MaxDetailPagesPerEntry: 2,
		MaxTotalPages:          10,
		DrainDeadline:          5 * time.Second,
	}
	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, limits, "worker-arch-pagelimit", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			switch frame.Type {
			case protocol.TypeSessionSubscribe:
				snapPayload := map[string]any{
					"header":             archiveTestHeader(sessionID, "worker-arch-pagelimit", "Cap Test", 1),
					"seq":                2,
					"totalEntryCount":    1,
					"hasMoreBefore":      false,
					"nextBeforeCursor":   nil,
					"pendingApprovalIds": []string{},
					"entries": []map[string]any{
						{
							"type":         "tool_call",
							"id":           "tc-huge",
							"seq":          0,
							"timestamp":    "2026-12-20T12:00:00Z",
							"toolCallId":   "call-huge",
							"title":        "Huge log",
							"kind":         "execute",
							"status":       "completed",
							"durationMs":   10,
							"changedFiles": []any{},
							"details":      []map[string]any{{"kind": "tool_output", "byteSize": 9999999, "count": 1}},
							"detailTag":    "sha256:huge",
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-pagelimit"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)

			case protocol.TypeSessionEntryDetailGet:
				req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
				nextOff := int64(5)
				if req.Cursor != nil {
					nextOff = req.Cursor.ByteOffset + 5
				}
				res := protocol.SessionEntryDetailResultPayload{
					SessionID: sessionID,
					Target:    req.Target,
					DetailTag: "sha256:huge",
					HasMore:   true,
					NextCursor: &protocol.DetailPageCursor{
						PartIndex:      0,
						PartGeneration: "g-1",
						ByteOffset:     nextOff,
					},
					Items: []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindToolOutput,
							PartIndex:      0,
							PartGeneration: "g-1",
							Origin:         protocol.ToolOutputOriginRawOutput,
							Encoding:       "text",
							Data:           "chunk",
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":5,"totalBytes":9999999,"isComplete":false}`),
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
				resp.NodeID = "worker-arch-pagelimit"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() {
		t.Fatalf("expected StopWorker to proceed after hitting page limit")
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 persisted entry, got %d", len(entries))
	}
	e := entries[0]
	if !e.ArchiveIncomplete || e.ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonPageLimitExceeded {
		t.Fatalf("expected archiveIncomplete=true reason=%q, got incomplete=%v reason=%q",
			protocol.ArchiveIncompleteReasonPageLimitExceeded, e.ArchiveIncomplete, e.ArchiveIncompleteReason)
	}
	if len(e.Details) != 1 || e.Details[0].ByteSize != 9999999 {
		t.Fatalf("expected original catalog details metadata preserved, got %+v", e.Details)
	}
	if string(e.RawOutput) != `"chunkchunk"` {
		t.Fatalf("expected 2 fetched pages committed verbatim, got rawOutput=%s", string(e.RawOutput))
	}
}

func TestWorkerArchivalDeadlineExceededCommitsPartialAndStopsWorker(t *testing.T) {
	limits := &ArchiveLimits{
		MaxDetailPagesPerEntry: 32,
		MaxTotalPages:          256,
		DrainDeadline:          150 * time.Millisecond,
	}
	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, limits, "worker-arch-deadline", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			if frame.Type == protocol.TypeSessionSubscribe {
				snapPayload := map[string]any{
					"header":             archiveTestHeader(sessionID, "worker-arch-deadline", "Deadline Test", 2),
					"seq":                2,
					"totalEntryCount":    2,
					"hasMoreBefore":      false,
					"nextBeforeCursor":   nil,
					"pendingApprovalIds": []string{},
					"entries": []map[string]any{
						{
							"type":      "user_prompt",
							"id":        "u-0",
							"seq":       0,
							"timestamp": "2026-12-20T12:00:00Z",
							"text":      "Run slow command",
							"textSlice": map[string]any{"offsetBytes": 0, "lengthBytes": 16, "totalBytes": 16, "isComplete": true},
						},
						{
							"type":         "tool_call",
							"id":           "tc-stall",
							"seq":          1,
							"timestamp":    "2026-12-20T12:00:01Z",
							"toolCallId":   "call-stall",
							"title":        "Stalled tool",
							"kind":         "execute",
							"status":       "completed",
							"durationMs":   10,
							"changedFiles": []any{},
							"details":      []map[string]any{{"kind": "tool_output", "byteSize": 4096, "count": 1}},
							"detailTag":    "sha256:stall",
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-deadline"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)
			}
			// Intentionally never reply to session.entry.detail.get to trigger deadline_exceeded.
		}
	})

	start := time.Now()
	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("archival teardown took %v, expected bounded deadline", elapsed)
	}
	if !stopped.Load() {
		t.Fatalf("expected StopWorker to proceed after deadline")
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 committed entries, got %d", len(entries))
	}
	if entries[0].ArchiveIncomplete {
		t.Fatalf("expected u-0 complete, got %+v", entries[0])
	}
	if !entries[1].ArchiveIncomplete || entries[1].ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonDeadlineExceeded {
		t.Fatalf("expected tc-stall deadline_exceeded, got incomplete=%v reason=%q",
			entries[1].ArchiveIncomplete, entries[1].ArchiveIncompleteReason)
	}
	if len(entries[1].Details) != 1 || entries[1].Details[0].ByteSize != 4096 {
		t.Fatalf("expected original details preserved, got %+v", entries[1].Details)
	}
}

func TestWorkerArchivalMidDrainWorkerDisconnectedCommitsPartialAndStopsWorker(t *testing.T) {
	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-drop", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			switch frame.Type {
			case protocol.TypeSessionSubscribe:
				snapPayload := map[string]any{
					"header":             archiveTestHeader(sessionID, "worker-arch-drop", "Drop Test", 2),
					"seq":                2,
					"totalEntryCount":    2,
					"hasMoreBefore":      false,
					"nextBeforeCursor":   nil,
					"pendingApprovalIds": []string{},
					"entries": []map[string]any{
						{
							"type":         "tool_call",
							"id":           "tc-ok",
							"seq":          0,
							"timestamp":    "2026-12-20T12:00:00Z",
							"toolCallId":   "call-ok",
							"title":        "Fast tool",
							"kind":         "read",
							"status":       "completed",
							"durationMs":   5,
							"changedFiles": []any{},
							"details":      []map[string]any{{"kind": "tool_output", "byteSize": 9, "count": 1}},
							"detailTag":    "sha256:ok",
						},
						{
							"type":         "tool_call",
							"id":           "tc-drop",
							"seq":          1,
							"timestamp":    "2026-12-20T12:00:01Z",
							"toolCallId":   "call-drop",
							"title":        "Dropped tool",
							"kind":         "execute",
							"status":       "completed",
							"durationMs":   12,
							"changedFiles": []any{},
							"details":      []map[string]any{{"kind": "tool_output", "byteSize": 8192, "count": 1}},
							"detailTag":    "sha256:drop",
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-drop"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)

			case protocol.TypeSessionEntryDetailGet:
				req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
				if req.Target.EntryID == "tc-ok" {
					res := protocol.SessionEntryDetailResultPayload{
						SessionID: sessionID,
						Target:    req.Target,
						DetailTag: "sha256:ok",
						HasMore:   false,
						Items: []protocol.DetailPageItem{
							{
								Kind:           protocol.DetailKindToolOutput,
								PartIndex:      0,
								PartGeneration: "g-ok",
								Origin:         protocol.ToolOutputOriginRawOutput,
								Encoding:       "json",
								Data:           `{"ok":1}`,
								Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":8,"totalBytes":8,"isComplete":true}`),
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
					resp.NodeID = "worker-arch-drop"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
					continue
				}
				// Drop worker WS abruptly on the second entry's detail pull.
				_ = ws.Close(websocket.StatusGoingAway, "worker crashed mid-drain")
				return
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() {
		t.Fatalf("expected StopWorker to proceed after worker disconnect")
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries committed, got %d", len(entries))
	}
	if entries[0].ArchiveIncomplete || string(entries[0].RawOutput) != `{"ok":1}` {
		t.Fatalf("expected tc-ok complete with rawOutput, got %+v", entries[0])
	}
	if !entries[1].ArchiveIncomplete || entries[1].ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonWorkerDisconnected {
		t.Fatalf("expected tc-drop worker_disconnected, got incomplete=%v reason=%q",
			entries[1].ArchiveIncomplete, entries[1].ArchiveIncompleteReason)
	}
	if len(entries[1].Details) != 1 || entries[1].Details[0].ByteSize != 8192 {
		t.Fatalf("expected tc-drop catalog details preserved, got %+v", entries[1].Details)
	}
}

func TestWorkerArchivalRejectsLegacyNonCatalogSnapshotAndFailsClosed(t *testing.T) {
	var detailRequests atomic.Int32
	var pageRequests atomic.Int32
	var rejectedInvalidPayload atomic.Bool

	limits := &ArchiveLimits{
		InitialSnapshotTimeout: 200 * time.Millisecond,
		DrainDeadline:          5 * time.Second,
	}
	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, limits, "worker-arch-legacy", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			switch frame.Type {
			case protocol.TypeSessionSubscribe:
				// Pre-ADR-0007 daemon snapshot: full inline entries, no totalEntryCount/details/detailTag.
				snapPayload := map[string]any{
					"header": archiveTestHeader(sessionID, "worker-arch-legacy", "Legacy Worker", 3),
					"seq":    3,
					"entries": []map[string]any{
						{
							"type":      "thought",
							"id":        "th-legacy-1",
							"timestamp": "2026-12-20T12:00:00Z",
							"text":      "legacy inline reasoning text",
						},
						{
							"type":       "tool_call",
							"id":         "tc-legacy-1",
							"timestamp":  "2026-12-20T12:00:01Z",
							"toolCallId": "call-legacy-1",
							"title":      "Read config",
							"kind":       "read",
							"status":     "completed",
							"rawInput":   map[string]any{"path": "config.yaml"},
							"rawOutput":  map[string]any{"lines": 42},
							"content":    []map[string]any{{"type": "diff", "path": "config.yaml", "newText": "port: 8080\n"}},
						},
						{
							"type":             "local_shell",
							"id":               "sh-legacy-1",
							"timestamp":        "2026-12-20T12:00:02Z",
							"command":          "echo ok",
							"workingDirectory": "/workspace",
							"stdout":           "ok\n",
							"stderr":           "",
							"exitCode":         0,
							"isRunning":        false,
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-legacy"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)
			case protocol.TypeError:
				ep, err := protocol.DecodePayload[protocol.ErrorPayload](frame)
				if err == nil && ep.Code == "invalid_payload" {
					rejectedInvalidPayload.Store(true)
				}
			case protocol.TypeSessionEntriesPage:
				pageRequests.Add(1)
			case protocol.TypeSessionEntryDetailGet:
				detailRequests.Add(1)
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() {
		t.Fatalf("expected StopWorker to proceed even when legacy snapshot is rejected")
	}
	if !rejectedInvalidPayload.Load() {
		t.Fatalf("expected Hub strict gate to reject legacy non-catalog snapshot with invalid_payload")
	}
	if detailRequests.Load() != 0 || pageRequests.Load() != 0 {
		t.Fatalf("rejected legacy snapshot must not issue detail/page RPCs (got detail=%d page=%d)", detailRequests.Load(), pageRequests.Load())
	}
	if len(entries) != 0 {
		t.Fatalf("legacy non-catalog snapshot must fail closed without persisting unvalidated entries, got %d", len(entries))
	}
}

func setupWorkerArchiveTestWithAuth(
	t *testing.T,
	limits *ArchiveLimits,
	nodeID string,
	workerLoop func(ctx context.Context, ws *websocket.Conn, sid, srvURL, workerToken string),
) (*chatTestEnv, *Manager, string, *atomic.Bool) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "archive-auth.db")
	policy := db.CapabilityPolicy{
		AllowedProviders: []string{"gemini"},
		AllowedModels:    []string{"gemini-4-hydrogen"},
		AllowShell:       true,
		AllowFileWrite:   true,
		AllowNetwork:     true,
	}
	env := newChatTestEnv(t, dbPath, "prof_archive_auth", "SYNTH_API_KEY", "http://127.0.0.1:1", policy)

	var stopped atomic.Bool
	readCtx, readCancel := context.WithCancel(env.ctx)
	t.Cleanup(readCancel)

	workerFake := &fakeWorkerRunner{
		enabled: true,
		ensure: func(_ context.Context, in WorkerEnsureInput) (WorkerLease, error) {
			_, tok, err := env.authStore.MintWorkerToken(auth.WorkerTokenOptions{
				UserID: db.DefaultAdminUserID,
				NodeID: nodeID,
			})
			if err != nil {
				return WorkerLease{}, err
			}
			ws := env.dialAndRegisterNode(nodeID, tok)
			go workerLoop(readCtx, ws, in.SessionID, env.srv.URL, tok)
			return WorkerLease{WorkerID: "wrk-" + nodeID, NodeID: nodeID}, nil
		},
		onStop: func(_ string, _ string) {
			stopped.Store(true)
		},
	}

	mgr, err := NewManager(Deps{
		SQLDB:         env.sqlStore.SQLDB(),
		Creds:         env.creds,
		Direct:        direct.NewDefaultRegistry(nil),
		Workers:       workerFake,
		Hub:           env.hub,
		ArchiveLimits: limits,
		Now:           func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	env.startServer(mgr)

	sess, err := mgr.CreateSession(env.ctx, CreateSessionInput{
		UserID:          db.DefaultAdminUserID,
		ProfileID:       env.profile.ID,
		Title:           "Synthetic Archival Session",
		ModePreference:  ModeWorker,
		ProviderID:      "gemini",
		Model:           "gemini-4-hydrogen",
		EffectivePolicy: policy,
	})
	if err != nil {
		t.Fatalf("CreateSession(worker): %v", err)
	}
	return env, mgr, sess.ID, &stopped
}

// Item 5 regression: prose slice gap (missing leading 100 bytes) with NO abort reason
// MUST still mark archiveIncomplete = true.
func TestWorkerArchivalMarksIncompleteOnProseSliceGapWithoutAbort(t *testing.T) {
	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-gap", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			if frame.Type == protocol.TypeSessionSubscribe {
				snapPayload := map[string]any{
					"header":             archiveTestHeader(sessionID, "worker-arch-gap", "Gap Test", 1),
					"seq":                1,
					"totalEntryCount":    1,
					"hasMoreBefore":      false,
					"nextBeforeCursor":   nil,
					"pendingApprovalIds": []string{},
					"entries": []map[string]any{
						{
							"type":      "assistant_message",
							"id":        "a-gap",
							"seq":       0,
							"timestamp": "2026-12-20T12:00:00Z",
							"text":      "tail-12bytes",
							"textSlice": map[string]any{
								"offsetBytes": 100,
								"lengthBytes": 12,
								"totalBytes":  112,
								"isComplete":  true,
							},
							"isStreaming": false,
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-gap"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() {
		t.Fatalf("expected StopWorker to proceed")
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 persisted entry, got %d", len(entries))
	}
	if !entries[0].ArchiveIncomplete || entries[0].ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonProseSliceIncomplete {
		t.Fatalf("expected prose_slice_incomplete on missing [0,100), got incomplete=%v reason=%q",
			entries[0].ArchiveIncomplete, entries[0].ArchiveIncompleteReason)
	}
}

// Item 5 regression: hasMoreBefore=true with nil cursor AND detail hasMore=true with nil cursor
// MUST both mark archiveIncomplete = true (missing_page_cursor).
func TestWorkerArchivalMarksIncompleteOnMissingPageCursor(t *testing.T) {
	t.Run("catalog_hasMoreBefore_without_cursor", func(t *testing.T) {
		env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-nocursor-cat", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var frame protocol.Envelope
				if json.Unmarshal(raw, &frame) != nil {
					continue
				}
				if frame.Type == protocol.TypeSessionSubscribe {
					snapPayload := map[string]any{
						"header":             archiveTestHeader(sessionID, "worker-arch-nocursor-cat", "Cursor Test", 5),
						"seq":                2,
						"totalEntryCount":    5,
						"hasMoreBefore":      true,
						"nextBeforeCursor":   nil,
						"pendingApprovalIds": []string{},
						"entries": []map[string]any{
							{
								"type":      "user_prompt",
								"id":        "u-tail",
								"seq":       4,
								"timestamp": "2026-12-20T12:00:00Z",
								"text":      "hello",
								"textSlice": map[string]any{"offsetBytes": 0, "lengthBytes": 5, "totalBytes": 5, "isComplete": true},
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
					resp.NodeID = "worker-arch-nocursor-cat"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				}
			}
		})

		entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
		if !stopped.Load() || len(entries) != 1 {
			t.Fatalf("expected worker stopped with 1 entry, stopped=%v len=%d", stopped.Load(), len(entries))
		}
		if !entries[0].ArchiveIncomplete || entries[0].ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonMissingPageCursor {
			t.Fatalf("expected missing_page_cursor, got incomplete=%v reason=%q",
				entries[0].ArchiveIncomplete, entries[0].ArchiveIncompleteReason)
		}
	})

	t.Run("detail_hasMore_without_cursor", func(t *testing.T) {
		env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-nocursor-det", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var frame protocol.Envelope
				if json.Unmarshal(raw, &frame) != nil {
					continue
				}
				switch frame.Type {
				case protocol.TypeSessionSubscribe:
					snapPayload := map[string]any{
						"header":             archiveTestHeader(sessionID, "worker-arch-nocursor-det", "Detail Cursor Test", 1),
						"seq":                1,
						"totalEntryCount":    1,
						"hasMoreBefore":      false,
						"nextBeforeCursor":   nil,
						"pendingApprovalIds": []string{},
						"entries": []map[string]any{
							{
								"type":         "tool_call",
								"id":           "tc-nc",
								"seq":          0,
								"timestamp":    "2026-12-20T12:00:00Z",
								"toolCallId":   "call-nc",
								"title":        "Run",
								"kind":         "execute",
								"status":       "completed",
								"durationMs":   5,
								"changedFiles": []any{},
								"details":      []map[string]any{{"kind": "tool_output", "byteSize": 50, "count": 1}},
								"detailTag":    "sha256:nc",
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
					resp.NodeID = "worker-arch-nocursor-det"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				case protocol.TypeSessionEntryDetailGet:
					req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
					res := protocol.SessionEntryDetailResultPayload{
						SessionID:  sessionID,
						Target:     req.Target,
						DetailTag:  "sha256:nc",
						HasMore:    true,
						NextCursor: nil,
						Items: []protocol.DetailPageItem{
							{
								Kind:           protocol.DetailKindToolOutput,
								PartIndex:      0,
								PartGeneration: "g-1",
								Origin:         protocol.ToolOutputOriginRawOutput,
								Encoding:       "text",
								Data:           "partial",
								Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":7,"totalBytes":50,"isComplete":false}`),
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
					resp.NodeID = "worker-arch-nocursor-det"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				}
			}
		})

		entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
		if !stopped.Load() || len(entries) != 1 {
			t.Fatalf("expected worker stopped with 1 entry, stopped=%v len=%d", stopped.Load(), len(entries))
		}
		if !entries[0].ArchiveIncomplete || entries[0].ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonMissingPageCursor {
			t.Fatalf("expected missing_page_cursor on detail, got incomplete=%v reason=%q",
				entries[0].ArchiveIncomplete, entries[0].ArchiveIncompleteReason)
		}
	})
}

// ADR 0007 PR S2 regression: malformed entries inside a worker snapshot are rejected
// at the Hub strict schema gate with invalid_payload, failing archival closed without
// persisting corrupt entries or blocking teardown.
func TestWorkerArchivalRejectsMalformedCatalogSnapshotAtHubGate(t *testing.T) {
	var rejectedInvalidPayload atomic.Bool
	limits := &ArchiveLimits{
		InitialSnapshotTimeout: 200 * time.Millisecond,
		DrainDeadline:          5 * time.Second,
	}
	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, limits, "worker-arch-malformed", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			switch frame.Type {
			case protocol.TypeSessionSubscribe:
				snapPayload := map[string]any{
					"header":             archiveTestHeader(sessionID, "worker-arch-malformed", "Malformed Test", 2),
					"seq":                2,
					"totalEntryCount":    2,
					"hasMoreBefore":      false,
					"nextBeforeCursor":   nil,
					"pendingApprovalIds": []string{},
					"entries": []any{
						map[string]any{
							"type":      "user_prompt",
							"id":        "u-good",
							"seq":       0,
							"timestamp": "2026-12-20T12:00:00Z",
							"text":      "valid prompt",
							"textSlice": map[string]any{"offsetBytes": 0, "lengthBytes": 12, "totalBytes": 12, "isComplete": true},
						},
						map[string]any{
							"type":      "user_prompt",
							"id":        "u-bad-seq",
							"seq":       "not-an-integer",
							"timestamp": "2026-12-20T12:00:01Z",
						},
						map[string]any{
							"type":      "user_prompt",
							"id":        "",
							"seq":       2,
							"timestamp": "2026-12-20T12:00:02Z",
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-malformed"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)
			case protocol.TypeError:
				ep, err := protocol.DecodePayload[protocol.ErrorPayload](frame)
				if err == nil && ep.Code == "invalid_payload" {
					rejectedInvalidPayload.Store(true)
				}
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() {
		t.Fatalf("expected worker stopped after malformed snapshot rejection")
	}
	if !rejectedInvalidPayload.Load() {
		t.Fatalf("expected Hub strict gate to reject malformed snapshot with invalid_payload")
	}
	if len(entries) != 0 {
		t.Fatalf("expected malformed snapshot to fail closed with 0 persisted entries, got %d", len(entries))
	}
}

// Item 6 regression: in-cap image fetch failure MUST mark archiveIncomplete = true
// (`image_fetch_failed`), while strictly over-per-image-cap (> 4 MiB) intentionally
// retains image_asset_ref WITHOUT marking archiveIncomplete.
func TestWorkerArchivalImageFetchFailureMarksIncompleteWhileOverCapRemainsComplete(t *testing.T) {
	t.Run("in_cap_fetch_failure_marks_incomplete", func(t *testing.T) {
		var pullCount atomic.Int32
		env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-img-fail", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var frame protocol.Envelope
				if json.Unmarshal(raw, &frame) != nil {
					continue
				}
				switch frame.Type {
				case protocol.TypeSessionSubscribe:
					snapPayload := map[string]any{
						"header":             archiveTestHeader(sessionID, "worker-arch-img-fail", "Img Fail", 1),
						"seq":                1,
						"totalEntryCount":    1,
						"hasMoreBefore":      false,
						"nextBeforeCursor":   nil,
						"pendingApprovalIds": []string{},
						"entries": []map[string]any{
							{
								"type":         "tool_call",
								"id":           "tc-img-fail",
								"seq":          0,
								"timestamp":    "2026-12-20T12:00:00Z",
								"toolCallId":   "call-img-fail",
								"title":        "Generate image",
								"kind":         "other",
								"status":       "completed",
								"durationMs":   10,
								"changedFiles": []any{},
								"details":      []map[string]any{{"kind": "image", "byteSize": 1024, "count": 1}},
								"detailTag":    "sha256:img-fail",
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
					resp.NodeID = "worker-arch-img-fail"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				case protocol.TypeSessionEntryDetailGet:
					req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
					res := protocol.SessionEntryDetailResultPayload{
						SessionID: sessionID,
						Target:    req.Target,
						DetailTag: "sha256:img-fail",
						HasMore:   false,
						Items: []protocol.DetailPageItem{
							{
								Kind:           protocol.DetailKindImage,
								PartIndex:      0,
								PartGeneration: "g-img",
								AssetID:        "asset-1",
								MimeType:       "image/png",
								ByteSize:       1024,
								SHA256:         strings.Repeat("ab", 32),
								Source: &protocol.EntryAssetSource{
									Kind:      protocol.FileStreamSourceKindEntryAsset,
									SessionID: sessionID,
									EntryID:   "tc-img-fail",
									AssetID:   "asset-1",
								},
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
					resp.NodeID = "worker-arch-img-fail"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				case protocol.TypeNodeFileStreamPull:
					pullCount.Add(1)
					pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](frame)
					errEnv, _ := protocol.NewEnvelope(protocol.TypeNodeFileStreamError, protocol.NodeFileStreamErrorPayload{
						NodeID:     "worker-arch-img-fail",
						StreamID:   pull.StreamID,
						Code:       "asset_not_found",
						Message:    "synthetic missing asset",
						StatusCode: http.StatusNotFound,
					})
					errEnv.NodeID = "worker-arch-img-fail"
					writeWorkerEnvelope(ctx, ws, errEnv)
				}
			}
		})

		entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
		if !stopped.Load() || len(entries) != 1 {
			t.Fatalf("expected stopped worker with 1 entry, stopped=%v len=%d", stopped.Load(), len(entries))
		}
		if pullCount.Load() != 1 {
			t.Fatalf("expected 1 entry_asset pull attempt, got %d", pullCount.Load())
		}
		e := entries[0]
		if !e.ArchiveIncomplete || e.ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonImageFetchFailed {
			t.Fatalf("expected image_fetch_failed on in-cap fetch error, got incomplete=%v reason=%q",
				e.ArchiveIncomplete, e.ArchiveIncompleteReason)
		}
		if len(e.Content) != 1 || !strings.Contains(string(e.Content[0]), `"type":"image_asset_ref"`) {
			t.Fatalf("expected image_asset_ref retained on failure, got %v", e.Content)
		}
	})

	t.Run("over_single_image_cap_retains_ref_without_marking_incomplete", func(t *testing.T) {
		var pullCount atomic.Int32
		env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-img-overcap", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var frame protocol.Envelope
				if json.Unmarshal(raw, &frame) != nil {
					continue
				}
				switch frame.Type {
				case protocol.TypeSessionSubscribe:
					snapPayload := map[string]any{
						"header":             archiveTestHeader(sessionID, "worker-arch-img-overcap", "Img Overcap", 1),
						"seq":                1,
						"totalEntryCount":    1,
						"hasMoreBefore":      false,
						"nextBeforeCursor":   nil,
						"pendingApprovalIds": []string{},
						"entries": []map[string]any{
							{
								"type":         "tool_call",
								"id":           "tc-img-huge",
								"seq":          0,
								"timestamp":    "2026-12-20T12:00:00Z",
								"toolCallId":   "call-img-huge",
								"title":        "Generate huge image",
								"kind":         "other",
								"status":       "completed",
								"durationMs":   10,
								"changedFiles": []any{},
								"details":      []map[string]any{{"kind": "image", "byteSize": 5 << 20, "count": 1}},
								"detailTag":    "sha256:img-huge",
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
					resp.NodeID = "worker-arch-img-overcap"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				case protocol.TypeSessionEntryDetailGet:
					req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
					res := protocol.SessionEntryDetailResultPayload{
						SessionID: sessionID,
						Target:    req.Target,
						DetailTag: "sha256:img-huge",
						HasMore:   false,
						Items: []protocol.DetailPageItem{
							{
								Kind:           protocol.DetailKindImage,
								PartIndex:      0,
								PartGeneration: "g-img-huge",
								AssetID:        "asset-huge",
								MimeType:       "image/png",
								ByteSize:       5 << 20, // > 4 MiB per-image cap
								SHA256:         strings.Repeat("cd", 32),
								Source: &protocol.EntryAssetSource{
									Kind:      protocol.FileStreamSourceKindEntryAsset,
									SessionID: sessionID,
									EntryID:   "tc-img-huge",
									AssetID:   "asset-huge",
								},
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
					resp.NodeID = "worker-arch-img-overcap"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				case protocol.TypeNodeFileStreamPull:
					pullCount.Add(1)
				}
			}
		})

		entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
		if !stopped.Load() || len(entries) != 1 {
			t.Fatalf("expected stopped worker with 1 entry, stopped=%v len=%d", stopped.Load(), len(entries))
		}
		if pullCount.Load() != 0 {
			t.Fatalf("over-cap image must not trigger entry_asset pull, got %d", pullCount.Load())
		}
		e := entries[0]
		if e.ArchiveIncomplete || e.ArchiveIncompleteReason != "" {
			t.Fatalf("over-per-image-cap ref retention must NOT set archiveIncomplete, got incomplete=%v reason=%q",
				e.ArchiveIncomplete, e.ArchiveIncompleteReason)
		}
		if len(e.Content) != 1 || !strings.Contains(string(e.Content[0]), `"type":"image_asset_ref"`) {
			t.Fatalf("expected image_asset_ref retained, got %v", e.Content)
		}
	})
}

// Item 7 regression: a tool_call with ONLY content[] text (origin="content_text") and NO rawOutput
// MUST archive that text into content[] and keep rawOutput empty.
func TestWorkerArchivalContentOnlyToolOutputPreservesContentAndKeepsRawOutputEmpty(t *testing.T) {
	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-content-only", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			switch frame.Type {
			case protocol.TypeSessionSubscribe:
				snapPayload := map[string]any{
					"header":             archiveTestHeader(sessionID, "worker-arch-content-only", "Content Only", 1),
					"seq":                1,
					"totalEntryCount":    1,
					"hasMoreBefore":      false,
					"nextBeforeCursor":   nil,
					"pendingApprovalIds": []string{},
					"entries": []map[string]any{
						{
							"type":         "tool_call",
							"id":           "tc-content-only",
							"seq":          0,
							"timestamp":    "2026-12-20T12:00:00Z",
							"toolCallId":   "call-content-only",
							"title":        "Inspect file",
							"kind":         "read",
							"status":       "completed",
							"durationMs":   5,
							"changedFiles": []any{},
							"details":      []map[string]any{{"kind": "tool_output", "byteSize": 26, "count": 1}},
							"detailTag":    "sha256:content-only",
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-content-only"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)
			case protocol.TypeSessionEntryDetailGet:
				req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
				res := protocol.SessionEntryDetailResultPayload{
					SessionID: sessionID,
					Target:    req.Target,
					DetailTag: "sha256:content-only",
					HasMore:   false,
					Items: []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindToolOutput,
							PartIndex:      0,
							PartGeneration: "g-ct-0",
							Origin:         protocol.ToolOutputOriginContentText,
							Encoding:       "text",
							Data:           "rendered content text only",
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":26,"totalBytes":26,"isComplete":true}`),
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
				resp.NodeID = "worker-arch-content-only"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() || len(entries) != 1 {
		t.Fatalf("expected stopped worker with 1 entry, stopped=%v len=%d", stopped.Load(), len(entries))
	}
	e := entries[0]
	if e.ArchiveIncomplete {
		t.Fatalf("expected complete archival, got incomplete reason=%q", e.ArchiveIncompleteReason)
	}
	if len(e.RawOutput) != 0 {
		t.Fatalf("content_text-only tool_call must keep RawOutput empty, got %s", string(e.RawOutput))
	}
	if len(e.Content) != 1 || !strings.Contains(string(e.Content[0]), `"text":"rendered content text only"`) {
		t.Fatalf("expected content[] text block preserved, got %v", e.Content)
	}
}

// Item 8 regression: total inline image byte budget shared across the archival drain bounds Hub
// memory; images beyond budget are NOT fetched, retain image_asset_ref, mark image_budget_exceeded,
// and do NOT abort subsequent non-image entries.
func TestWorkerArchivalTotalImageBudgetCapsHubMemoryAndMarksOverflowIncomplete(t *testing.T) {
	imgBytes := bytes.Repeat([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D}, 200) // 1000 bytes
	expectedB64 := base64.StdEncoding.EncodeToString(imgBytes)

	limits := &ArchiveLimits{
		MaxInlineImageBytes: 1024, // each 1000-byte image is within per-image cap
		MaxTotalImageBytes:  1500, // total budget fits only 1 image (1000 <= 1500, 2000 > 1500)
		DrainDeadline:       5 * time.Second,
	}
	var pullCount atomic.Int32

	env, mgr, sid, stopped := setupWorkerArchiveTestWithAuth(t, limits, "worker-arch-img-budget", func(ctx context.Context, ws *websocket.Conn, sessionID, srvURL, workerToken string) {
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame protocol.Envelope
			if json.Unmarshal(raw, &frame) != nil {
				continue
			}
			switch frame.Type {
			case protocol.TypeSessionSubscribe:
				snapPayload := map[string]any{
					"header":             archiveTestHeader(sessionID, "worker-arch-img-budget", "Img Budget", 3),
					"seq":                3,
					"totalEntryCount":    3,
					"hasMoreBefore":      false,
					"nextBeforeCursor":   nil,
					"pendingApprovalIds": []string{},
					"entries": []map[string]any{
						{
							"type":         "tool_call",
							"id":           "tc-img-1",
							"seq":          0,
							"timestamp":    "2026-12-20T12:00:00Z",
							"toolCallId":   "call-img-1",
							"title":        "Image 1",
							"kind":         "other",
							"status":       "completed",
							"durationMs":   10,
							"changedFiles": []any{},
							"details":      []map[string]any{{"kind": "image", "byteSize": len(imgBytes), "count": 1}},
							"detailTag":    "sha256:img-1",
						},
						{
							"type":         "tool_call",
							"id":           "tc-img-2",
							"seq":          1,
							"timestamp":    "2026-12-20T12:00:01Z",
							"toolCallId":   "call-img-2",
							"title":        "Image 2",
							"kind":         "other",
							"status":       "completed",
							"durationMs":   10,
							"changedFiles": []any{},
							"details":      []map[string]any{{"kind": "image", "byteSize": len(imgBytes), "count": 1}},
							"detailTag":    "sha256:img-2",
						},
						{
							"type":         "tool_call",
							"id":           "tc-after",
							"seq":          2,
							"timestamp":    "2026-12-20T12:00:02Z",
							"toolCallId":   "call-after",
							"title":        "Text tool after budget",
							"kind":         "read",
							"status":       "completed",
							"durationMs":   5,
							"changedFiles": []any{},
							"details":      []map[string]any{{"kind": "tool_output", "byteSize": 11, "count": 1}},
							"detailTag":    "sha256:after",
						},
					},
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
				resp.NodeID = "worker-arch-img-budget"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)

			case protocol.TypeSessionEntryDetailGet:
				req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
				var res protocol.SessionEntryDetailResultPayload
				res.SessionID = sessionID
				res.Target = req.Target
				switch req.Target.EntryID {
				case "tc-img-1", "tc-img-2":
					assetID := "asset-" + req.Target.EntryID
					res.DetailTag = "sha256:" + req.Target.EntryID
					res.Items = []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindImage,
							PartIndex:      0,
							PartGeneration: "g-" + assetID,
							AssetID:        assetID,
							MimeType:       "image/png",
							ByteSize:       int64(len(imgBytes)),
							SHA256:         strings.Repeat("ef", 32),
							Source: &protocol.EntryAssetSource{
								Kind:      protocol.FileStreamSourceKindEntryAsset,
								SessionID: sessionID,
								EntryID:   req.Target.EntryID,
								AssetID:   assetID,
							},
						},
					}
				case "tc-after":
					res.DetailTag = "sha256:after"
					res.Items = []protocol.DetailPageItem{
						{
							Kind:           protocol.DetailKindToolOutput,
							PartIndex:      0,
							PartGeneration: "g-after",
							Origin:         protocol.ToolOutputOriginRawOutput,
							Encoding:       "json",
							Data:           `{"done":1}`,
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":10,"totalBytes":10,"isComplete":true}`),
						},
					}
				}
				resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
				resp.NodeID = "worker-arch-img-budget"
				resp.CorrelationID = frame.ID
				writeWorkerEnvelope(ctx, ws, resp)

			case protocol.TypeNodeFileStreamPull:
				pullCount.Add(1)
				pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](frame)
				go func(streamID string) {
					uploadURL := fmt.Sprintf("%s/v1/nodes/worker-arch-img-budget/file-streams/%s", srvURL, streamID)
					httpReq, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, bytes.NewReader(imgBytes))
					if err != nil {
						return
					}
					httpReq.Header.Set("Authorization", "Bearer "+workerToken)
					httpReq.Header.Set("Content-Type", "image/png")
					httpReq.ContentLength = int64(len(imgBytes))
					httpResp, err := http.DefaultClient.Do(httpReq)
					if err == nil {
						_ = httpResp.Body.Close()
					}
				}(pull.StreamID)
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() || len(entries) != 3 {
		t.Fatalf("expected stopped worker with 3 entries, stopped=%v len=%d", stopped.Load(), len(entries))
	}
	if pullCount.Load() != 1 {
		t.Fatalf("expected exactly 1 image streamed before hitting total budget, got %d", pullCount.Load())
	}
	// First image: inlined completely.
	if entries[0].ArchiveIncomplete {
		t.Fatalf("entries[0] should archive completely, got reason=%q", entries[0].ArchiveIncompleteReason)
	}
	if len(entries[0].Content) != 1 || !strings.Contains(string(entries[0].Content[0]), expectedB64) {
		t.Fatalf("entries[0] expected inline base64 image, got %v", entries[0].Content)
	}
	// Second image: over total budget -> image_asset_ref + image_budget_exceeded.
	if !entries[1].ArchiveIncomplete || entries[1].ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonImageBudgetExceeded {
		t.Fatalf("entries[1] expected image_budget_exceeded, got incomplete=%v reason=%q",
			entries[1].ArchiveIncomplete, entries[1].ArchiveIncompleteReason)
	}
	if len(entries[1].Content) != 1 || !strings.Contains(string(entries[1].Content[0]), `"type":"image_asset_ref"`) {
		t.Fatalf("entries[1] expected image_asset_ref, got %v", entries[1].Content)
	}
	// Third entry: non-image text detail still archived completely.
	if entries[2].ArchiveIncomplete || string(entries[2].RawOutput) != `{"done":1}` {
		t.Fatalf("entries[2] expected complete non-image archival, got %+v", entries[2])
	}
}

// Item 9 regression: an unresponsive daemon MUST fail fast under InitialSnapshotTimeout (4s default),
// not stall for the full 30s DrainDeadline reserved for post-snapshot pagination.
func TestWorkerArchivalUnresponsiveDaemonFailsFastOnInitialSnapshotTimeout(t *testing.T) {
	limits := &ArchiveLimits{
		InitialSnapshotTimeout: 150 * time.Millisecond,
		DrainDeadline:          5 * time.Second,
	}
	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, limits, "worker-arch-unresponsive", func(ctx context.Context, ws *websocket.Conn, _ string) {
		for {
			if _, _, err := ws.Read(ctx); err != nil {
				return
			}
			// Intentionally never reply to session.subscribe.
		}
	})

	start := time.Now()
	_ = switchWorkerToDirectAndReload(t, env, mgr, sid)
	elapsed := time.Since(start)
	if !stopped.Load() {
		t.Fatalf("expected StopWorker to proceed after initial snapshot timeout")
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("unresponsive daemon waited %v (expected fast failure near InitialSnapshotTimeout=150ms, not DrainDeadline=5s)", elapsed)
	}
}

// Item 5 regression (detail slice gap + empty detail items + empty aborted snapshot fail-closed).
func TestWorkerArchivalDetailSliceGapEmptyItemsAndEmptyAbortFailClosed(t *testing.T) {
	t.Run("detail_text_slice_truncated_without_abort", func(t *testing.T) {
		env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-det-gap", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var frame protocol.Envelope
				if json.Unmarshal(raw, &frame) != nil {
					continue
				}
				switch frame.Type {
				case protocol.TypeSessionSubscribe:
					snapPayload := map[string]any{
						"header":             archiveTestHeader(sessionID, "worker-arch-det-gap", "Det Gap", 1),
						"seq":                1,
						"totalEntryCount":    1,
						"hasMoreBefore":      false,
						"nextBeforeCursor":   nil,
						"pendingApprovalIds": []string{},
						"entries": []map[string]any{
							{
								"type":         "tool_call",
								"id":           "tc-det-gap",
								"seq":          0,
								"timestamp":    "2026-12-20T12:00:00Z",
								"toolCallId":   "call-det-gap",
								"title":        "Truncated detail",
								"kind":         "execute",
								"status":       "completed",
								"durationMs":   5,
								"changedFiles": []any{},
								"details":      []map[string]any{{"kind": "tool_output", "byteSize": 50, "count": 1}},
								"detailTag":    "sha256:det-gap",
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
					resp.NodeID = "worker-arch-det-gap"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				case protocol.TypeSessionEntryDetailGet:
					req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
					res := protocol.SessionEntryDetailResultPayload{
						SessionID: sessionID,
						Target:    req.Target,
						DetailTag: "sha256:det-gap",
						HasMore:   false,
						Items: []protocol.DetailPageItem{
							{
								Kind:           protocol.DetailKindToolOutput,
								PartIndex:      0,
								PartGeneration: "g-1",
								Origin:         protocol.ToolOutputOriginRawOutput,
								Encoding:       "text",
								Data:           "partial",
								Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":7,"totalBytes":50,"isComplete":false}`),
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
					resp.NodeID = "worker-arch-det-gap"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				}
			}
		})

		entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
		if !stopped.Load() || len(entries) != 1 {
			t.Fatalf("expected stopped worker with 1 entry, stopped=%v len=%d", stopped.Load(), len(entries))
		}
		if !entries[0].ArchiveIncomplete || entries[0].ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonProseSliceIncomplete {
			t.Fatalf("expected prose_slice_incomplete on truncated detail slice, got incomplete=%v reason=%q",
				entries[0].ArchiveIncomplete, entries[0].ArchiveIncompleteReason)
		}
	})

	t.Run("detail_empty_items_for_non_empty_details", func(t *testing.T) {
		env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-det-empty", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var frame protocol.Envelope
				if json.Unmarshal(raw, &frame) != nil {
					continue
				}
				switch frame.Type {
				case protocol.TypeSessionSubscribe:
					snapPayload := map[string]any{
						"header":             archiveTestHeader(sessionID, "worker-arch-det-empty", "Det Empty", 1),
						"seq":                1,
						"totalEntryCount":    1,
						"hasMoreBefore":      false,
						"nextBeforeCursor":   nil,
						"pendingApprovalIds": []string{},
						"entries": []map[string]any{
							{
								"type":         "tool_call",
								"id":           "tc-det-empty",
								"seq":          0,
								"timestamp":    "2026-12-20T12:00:00Z",
								"toolCallId":   "call-det-empty",
								"title":        "Empty detail",
								"kind":         "execute",
								"status":       "completed",
								"durationMs":   5,
								"changedFiles": []any{},
								"details":      []map[string]any{{"kind": "tool_output", "byteSize": 100, "count": 1}},
								"detailTag":    "sha256:det-empty",
							},
						},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
					resp.NodeID = "worker-arch-det-empty"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				case protocol.TypeSessionEntryDetailGet:
					req, _ := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](frame)
					res := protocol.SessionEntryDetailResultPayload{
						SessionID: sessionID,
						Target:    req.Target,
						DetailTag: "sha256:det-empty",
						HasMore:   false,
						Items:     []protocol.DetailPageItem{},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, res)
					resp.NodeID = "worker-arch-det-empty"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				}
			}
		})

		entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
		if !stopped.Load() || len(entries) != 1 {
			t.Fatalf("expected stopped worker with 1 entry, stopped=%v len=%d", stopped.Load(), len(entries))
		}
		if !entries[0].ArchiveIncomplete || entries[0].ArchiveIncompleteReason != protocol.ArchiveIncompleteReasonMalformedEntry {
			t.Fatalf("expected malformed_entry on empty detail items, got incomplete=%v reason=%q",
				entries[0].ArchiveIncomplete, entries[0].ArchiveIncompleteReason)
		}
	})

	t.Run("empty_aborted_snapshot_fails_closed", func(t *testing.T) {
		env, mgr, sid, _, _ := setupWorkerArchiveTest(t, nil, "worker-arch-empty-abort", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
			for {
				_, raw, err := ws.Read(ctx)
				if err != nil {
					return
				}
				var frame protocol.Envelope
				if json.Unmarshal(raw, &frame) != nil {
					continue
				}
				if frame.Type == protocol.TypeSessionSubscribe {
					snapPayload := map[string]any{
						"header":             archiveTestHeader(sessionID, "worker-arch-empty-abort", "Empty Abort", 50),
						"seq":                10,
						"totalEntryCount":    50,
						"hasMoreBefore":      true,
						"nextBeforeCursor":   nil,
						"pendingApprovalIds": []string{},
						"entries":            []map[string]any{},
					}
					resp, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, snapPayload)
					resp.NodeID = "worker-arch-empty-abort"
					resp.CorrelationID = frame.ID
					writeWorkerEnvelope(ctx, ws, resp)
				}
			}
		})

		entries, ok := mgr.fetchWorkerEntriesBeforeStop(env.ctx, "worker-arch-empty-abort", sid)
		if ok || len(entries) != 0 {
			t.Fatalf("expected empty aborted snapshot to fail closed (ok=false, len=0), got ok=%v len=%d", ok, len(entries))
		}
	})
}
