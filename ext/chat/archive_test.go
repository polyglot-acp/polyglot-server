package chat

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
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
					"header": map[string]any{
						"id":     sessionID,
						"nodeId": "worker-arch-complete",
						"title":  "Complete Archival",
					},
					"seq":             10,
					"totalEntryCount": 4,
					"hasMoreBefore":   true,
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
									"type":      "thought",
									"id":        "trace-th-1",
									"seq":       0,
									"timestamp": "2026-12-20T12:00:01Z",
									"startedAt": "2026-12-20T12:00:01Z",
									"details":   []map[string]any{{"kind": "thought", "byteSize": 22}},
									"detailTag": "sha256:trace-th-1",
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
							"changedFiles": []map[string]any{
								{"path": "src/app.go", "addedLines": 2, "removedLines": 1, "isDeleted": false},
							},
							"details": []map[string]any{
								{"kind": "tool_input", "byteSize": 20},
								{"kind": "diff", "byteSize": 18},
								{"kind": "tool_output", "byteSize": 16},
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
							"details": []map[string]any{
								{"kind": "shell_stdout", "byteSize": 6},
								{"kind": "shell_stderr", "byteSize": 4},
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
							Encoding:       "text",
							Data:           "content text block",
							Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":18,"totalBytes":18,"isComplete":true}`),
						},
						{
							Kind:           protocol.DetailKindToolOutput,
							PartIndex:      3,
							PartGeneration: "g-out-raw",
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
					"header":           map[string]any{"id": sessionID, "nodeId": "worker-arch-pagelimit", "title": "Cap Test"},
					"seq":              2,
					"totalEntryCount":  1,
					"hasMoreBefore":    false,
					"nextBeforeCursor": nil,
					"entries": []map[string]any{
						{
							"type":       "tool_call",
							"id":         "tc-huge",
							"seq":        0,
							"timestamp":  "2026-12-20T12:00:00Z",
							"toolCallId": "call-huge",
							"title":      "Huge log",
							"kind":       "execute",
							"status":     "completed",
							"details":    []map[string]any{{"kind": "tool_output", "byteSize": 9999999}},
							"detailTag":  "sha256:huge",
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
					"header":           map[string]any{"id": sessionID, "nodeId": "worker-arch-deadline", "title": "Deadline Test"},
					"seq":              2,
					"totalEntryCount":  2,
					"hasMoreBefore":    false,
					"nextBeforeCursor": nil,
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
							"type":       "tool_call",
							"id":         "tc-stall",
							"seq":        1,
							"timestamp":  "2026-12-20T12:00:01Z",
							"toolCallId": "call-stall",
							"title":      "Stalled tool",
							"kind":       "execute",
							"status":     "completed",
							"details":    []map[string]any{{"kind": "tool_output", "byteSize": 4096}},
							"detailTag":  "sha256:stall",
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
					"header":           map[string]any{"id": sessionID, "nodeId": "worker-arch-drop", "title": "Drop Test"},
					"seq":              2,
					"totalEntryCount":  2,
					"hasMoreBefore":    false,
					"nextBeforeCursor": nil,
					"entries": []map[string]any{
						{
							"type":       "tool_call",
							"id":         "tc-ok",
							"seq":        0,
							"timestamp":  "2026-12-20T12:00:00Z",
							"toolCallId": "call-ok",
							"title":      "Fast tool",
							"kind":       "read",
							"status":     "completed",
							"details":    []map[string]any{{"kind": "tool_output", "byteSize": 9}},
							"detailTag":  "sha256:ok",
						},
						{
							"type":       "tool_call",
							"id":         "tc-drop",
							"seq":        1,
							"timestamp":  "2026-12-20T12:00:01Z",
							"toolCallId": "call-drop",
							"title":      "Dropped tool",
							"kind":       "execute",
							"status":     "completed",
							"details":    []map[string]any{{"kind": "tool_output", "byteSize": 8192}},
							"detailTag":  "sha256:drop",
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

func TestWorkerArchivalLegacyFullEntriesPersistedVerbatimWithoutArchiveIncomplete(t *testing.T) {
	var detailRequests atomic.Int32
	var pageRequests atomic.Int32

	env, mgr, sid, stopped, _ := setupWorkerArchiveTest(t, nil, "worker-arch-legacy", func(ctx context.Context, ws *websocket.Conn, sessionID string) {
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
					"header": map[string]any{"id": sessionID, "nodeId": "worker-arch-legacy", "title": "Legacy Worker"},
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
			case protocol.TypeSessionEntriesPage:
				pageRequests.Add(1)
			case protocol.TypeSessionEntryDetailGet:
				detailRequests.Add(1)
			}
		}
	})

	entries := switchWorkerToDirectAndReload(t, env, mgr, sid)
	if !stopped.Load() {
		t.Fatalf("expected StopWorker after legacy archival")
	}
	if detailRequests.Load() != 0 || pageRequests.Load() != 0 {
		t.Fatalf("legacy snapshot must not issue detail/page RPCs (got detail=%d page=%d)", detailRequests.Load(), pageRequests.Load())
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 legacy entries persisted verbatim, got %d", len(entries))
	}
	for i, e := range entries {
		if e.ArchiveIncomplete || e.ArchiveIncompleteReason != "" {
			t.Fatalf("legacy entry[%d] must NOT set archiveIncomplete: %+v", i, e)
		}
	}
	if entries[0].Text != "legacy inline reasoning text" {
		t.Fatalf("legacy thought text lost: %q", entries[0].Text)
	}
	if string(entries[1].RawInput) != `{"path":"config.yaml"}` || string(entries[1].RawOutput) != `{"lines":42}` || len(entries[1].Content) != 1 {
		t.Fatalf("legacy tool_call fields lost: input=%s output=%s content=%v", string(entries[1].RawInput), string(entries[1].RawOutput), entries[1].Content)
	}
	if entries[2].Stdout != "ok\n" {
		t.Fatalf("legacy local_shell stdout lost: %q", entries[2].Stdout)
	}
}
