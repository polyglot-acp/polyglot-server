package hub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestCatalogDetailAndDiffsRoutesCorrelatedAndTenantIsolated(t *testing.T) {
	store, _, srv := newFileStreamTestServer(t)

	aliceNodeTok := pairTokenForUser(t, store, "usr_alice", "node-alice", auth.RoleNode)
	aliceClientTok := pairTokenForUser(t, store, "usr_alice", "client-alice", auth.RoleClient)
	bobClientTok := pairTokenForUser(t, store, "usr_bob", "client-bob", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, aliceNodeTok)
	aliceWS := dialWithToken(t, srv, aliceClientTok)
	bobWS := dialWithToken(t, srv, bobClientTok)

	registerNode(t, nodeWS, "node-catalog-a", "Alice Node", nil)
	// Drain initial presence/inventory frames on clients.
	_ = readUntilType(t, aliceWS, protocol.TypeNodePresence)
	_ = readUntilType(t, bobWS, protocol.TypeNodePresence)

	// 1. Correlated session.entry.detail.get -> session.entry.detail.result (entry target + traceEntryId).
	traceID := "trace-thought-1"
	detailReq, err := protocol.NewEnvelope(protocol.TypeSessionEntryDetailGet, protocol.SessionEntryDetailGetPayload{
		NodeID:    "node-catalog-a",
		SessionID: "sess-synth-1",
		Target: protocol.DetailTarget{
			Kind:         protocol.DetailTargetKindEntry,
			EntryID:      "entry-a1",
			TraceEntryID: &traceID,
		},
		Cursor: nil,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(detail.get) error = %v", err)
	}
	sendEnv(t, aliceWS, detailReq)

	gotNodeReq := readUntilType(t, nodeWS, protocol.TypeSessionEntryDetailGet)
	if gotNodeReq.CorrelationID != detailReq.ID {
		t.Fatalf("forwarded correlationId = %q, want %q", gotNodeReq.CorrelationID, detailReq.ID)
	}
	decodedReq, err := protocol.DecodePayload[protocol.SessionEntryDetailGetPayload](gotNodeReq)
	if err != nil {
		t.Fatalf("decode forwarded detail.get: %v", err)
	}
	if decodedReq.Target.Kind != protocol.DetailTargetKindEntry ||
		decodedReq.Target.EntryID != "entry-a1" ||
		decodedReq.Target.TraceEntryID == nil || *decodedReq.Target.TraceEntryID != traceID {
		t.Fatalf("unexpected forwarded target: %+v", decodedReq.Target)
	}

	detailRes, err := protocol.NewEnvelope(protocol.TypeSessionEntryDetailResult, protocol.SessionEntryDetailResultPayload{
		SessionID: "sess-synth-1",
		Target:    decodedReq.Target,
		DetailTag: "sha256:synthetic-tag",
		Items: []protocol.DetailPageItem{
			{
				Kind:           protocol.DetailKindThought,
				PartIndex:      0,
				PartGeneration: "g-1",
				Replaced:       false,
				Text:           "synthetic reasoning text",
				Slice:          json.RawMessage(`{"offsetBytes":0,"lengthBytes":24,"totalBytes":24,"isComplete":true}`),
			},
		},
		HasMore:    false,
		NextCursor: nil,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(detail.result) error = %v", err)
	}
	detailRes.NodeID = "node-catalog-a"
	detailRes.CorrelationID = gotNodeReq.CorrelationID
	sendEnv(t, nodeWS, detailRes)

	gotClientRes := readUntilType(t, aliceWS, protocol.TypeSessionEntryDetailResult)
	if gotClientRes.CorrelationID != detailReq.ID {
		t.Fatalf("client result correlationId = %q, want %q", gotClientRes.CorrelationID, detailReq.ID)
	}
	parsedRes, err := protocol.DecodePayload[protocol.SessionEntryDetailResultPayload](gotClientRes)
	if err != nil {
		t.Fatalf("decode client detail.result: %v", err)
	}
	if parsedRes.DetailTag != "sha256:synthetic-tag" || len(parsedRes.Items) != 1 || parsedRes.Items[0].Text != "synthetic reasoning text" {
		t.Fatalf("unexpected detail.result payload: %+v", parsedRes)
	}

	// 2. Invalid target (missing entryId) rejected with invalid_payload.
	badReq, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailGet, protocol.SessionEntryDetailGetPayload{
		NodeID:    "node-catalog-a",
		SessionID: "sess-synth-1",
		Target:    protocol.DetailTarget{Kind: protocol.DetailTargetKindEntry},
	})
	sendEnv(t, aliceWS, badReq)
	badErr := readUntilType(t, aliceWS, protocol.TypeError)
	errPayload, _ := protocol.DecodePayload[protocol.ErrorPayload](badErr)
	if errPayload.Code != "invalid_payload" {
		t.Fatalf("invalid target error code = %q, want invalid_payload", errPayload.Code)
	}

	// 3. Cross-tenant detail.get, diffs.read, and entries.page rejected with forbidden.
	bobDetailReq, _ := protocol.NewEnvelope(protocol.TypeSessionEntryDetailGet, protocol.SessionEntryDetailGetPayload{
		NodeID:    "node-catalog-a",
		SessionID: "sess-synth-1",
		Target:    protocol.DetailTarget{Kind: protocol.DetailTargetKindApproval, ApprovalID: "appr-1"},
	})
	sendEnv(t, bobWS, bobDetailReq)
	bobDetailErr := readUntilType(t, bobWS, protocol.TypeError)
	bobErrPayload, _ := protocol.DecodePayload[protocol.ErrorPayload](bobDetailErr)
	if bobErrPayload.Code != "forbidden" {
		t.Fatalf("cross-tenant detail.get code = %q, want forbidden", bobErrPayload.Code)
	}

	bobDiffsReq, _ := protocol.NewEnvelope(protocol.TypeSessionDiffsRead, map[string]any{
		"nodeId":    "node-catalog-a",
		"sessionId": "sess-synth-1",
	})
	sendEnv(t, bobWS, bobDiffsReq)
	bobDiffsErr := readUntilType(t, bobWS, protocol.TypeError)
	bobDiffsPayload, _ := protocol.DecodePayload[protocol.ErrorPayload](bobDiffsErr)
	if bobDiffsPayload.Code != "forbidden" {
		t.Fatalf("cross-tenant diffs.read code = %q, want forbidden", bobDiffsPayload.Code)
	}

	bobPageReq, _ := protocol.NewEnvelope(protocol.TypeSessionEntriesPage, protocol.SessionEntriesPagePayload{
		NodeID:    "node-catalog-a",
		SessionID: "sess-synth-1",
		BeforeCursor: &protocol.CatalogPageCursor{
			EntrySeq:    5,
			TextEndByte: nil,
		},
	})
	sendEnv(t, bobWS, bobPageReq)
	bobPageErr := readUntilType(t, bobWS, protocol.TypeError)
	bobPagePayload, _ := protocol.DecodePayload[protocol.ErrorPayload](bobPageErr)
	if bobPagePayload.Code != "forbidden" {
		t.Fatalf("cross-tenant entries.page code = %q, want forbidden", bobPagePayload.Code)
	}

	// 4. Same-tenant session.diffs.read (preserving includeContent & maxCharsPerDiff, omitting nodeId in payload) -> session.diffs.result round-trip.
	includeContent := true
	maxChars := 4096
	diffsReq, _ := protocol.NewEnvelope(protocol.TypeSessionDiffsRead, protocol.SessionDiffsReadPayload{
		SessionID:       "sess-synth-1",
		IncludeContent:  &includeContent,
		MaxCharsPerDiff: &maxChars,
	})
	diffsReq.NodeID = "node-catalog-a"
	sendEnv(t, aliceWS, diffsReq)
	gotDiffsNode := readUntilType(t, nodeWS, protocol.TypeSessionDiffsRead)
	var rawDiffsPayload map[string]any
	if err := json.Unmarshal(gotDiffsNode.Payload, &rawDiffsPayload); err != nil {
		t.Fatalf("unmarshal forwarded diffs.read: %v", err)
	}
	if _, hasNodeID := rawDiffsPayload["nodeId"]; hasNodeID {
		t.Fatalf("forwarded diffs.read payload must not inject non-SoT nodeId: %v", rawDiffsPayload)
	}
	if rawDiffsPayload["includeContent"] != true || rawDiffsPayload["maxCharsPerDiff"] != float64(4096) {
		t.Fatalf("forwarded diffs.read lost SoT options: %v", rawDiffsPayload)
	}
	diffsRes, _ := protocol.NewEnvelope(protocol.TypeSessionDiffsResult, protocol.SessionDiffsResultPayload{
		SessionID:     "sess-synth-1",
		SessionTitle:  "Synthetic Session",
		WorkspacePath: "/tmp/synthetic-workspace",
		DiffCount:     1,
		Diffs:         []json.RawMessage{json.RawMessage(`{"path":"src/main.rs","addedLines":3,"removedLines":1}`)},
	})
	diffsRes.NodeID = "node-catalog-a"
	diffsRes.CorrelationID = gotDiffsNode.CorrelationID
	sendEnv(t, nodeWS, diffsRes)

	gotDiffsClient := readUntilType(t, aliceWS, protocol.TypeSessionDiffsResult)
	if gotDiffsClient.CorrelationID != diffsReq.ID {
		t.Fatalf("diffs.result correlationId = %q, want %q", gotDiffsClient.CorrelationID, diffsReq.ID)
	}

	// 5. ADR 0007 session.entries.page(beforeCursor + maxEntries) -> session.entries.page.result
	// verifying exact SoT wire JSON ("entrySeq" and nullable "textEndByte").
	maxEntries := 40
	pageReq, _ := protocol.NewEnvelope(protocol.TypeSessionEntriesPage, protocol.SessionEntriesPagePayload{
		NodeID:    "node-catalog-a",
		SessionID: "sess-synth-1",
		BeforeCursor: &protocol.CatalogPageCursor{
			EntrySeq:    12,
			TextEndByte: nil,
		},
		MaxEntries: &maxEntries,
	})
	sendEnv(t, aliceWS, pageReq)
	gotPageNode := readUntilType(t, nodeWS, protocol.TypeSessionEntriesPage)
	var rawPagePayload map[string]any
	if err := json.Unmarshal(gotPageNode.Payload, &rawPagePayload); err != nil {
		t.Fatalf("unmarshal forwarded entries.page: %v", err)
	}
	rawCur, ok := rawPagePayload["beforeCursor"].(map[string]any)
	if !ok {
		t.Fatalf("forwarded beforeCursor missing or wrong type: %v", rawPagePayload)
	}
	if _, hasLegacy := rawCur["beforeSeq"]; hasLegacy {
		t.Fatalf("forwarded beforeCursor emitted non-SoT beforeSeq: %v", rawCur)
	}
	if rawCur["entrySeq"] != float64(12) {
		t.Fatalf("forwarded beforeCursor.entrySeq = %v, want 12", rawCur["entrySeq"])
	}
	if _, hasTextEnd := rawCur["textEndByte"]; !hasTextEnd || rawCur["textEndByte"] != nil {
		t.Fatalf("forwarded beforeCursor must emit explicit null textEndByte: %v", rawCur)
	}
	decodedPageReq, err := protocol.DecodePayload[protocol.SessionEntriesPagePayload](gotPageNode)
	if err != nil {
		t.Fatalf("decode forwarded entries.page: %v", err)
	}
	if decodedPageReq.BeforeCursor == nil || decodedPageReq.BeforeCursor.EntrySeq != 12 ||
		decodedPageReq.BeforeCursor.TextEndByte != nil ||
		decodedPageReq.MaxEntries == nil || *decodedPageReq.MaxEntries != 40 {
		t.Fatalf("forwarded entries.page lost ADR 0007 cursor fields: %+v", decodedPageReq)
	}

	pageRes, _ := protocol.NewEnvelope(protocol.TypeSessionEntriesPageResult, protocol.SessionEntriesPageResultPayload{
		SessionID:        "sess-synth-1",
		Entries:          []json.RawMessage{json.RawMessage(`{"type":"user_prompt","id":"u-1","seq":0,"timestamp":"2026-01-01T00:00:00Z","text":"hi","textSlice":{"offsetBytes":0,"lengthBytes":2,"totalBytes":2,"isComplete":true}}`)},
		TotalEntryCount:  13,
		HasMoreBefore:    false,
		NextBeforeCursor: nil,
	})
	pageRes.NodeID = "node-catalog-a"
	pageRes.CorrelationID = gotPageNode.CorrelationID
	sendEnv(t, nodeWS, pageRes)

	gotPageClient := readUntilType(t, aliceWS, protocol.TypeSessionEntriesPageResult)
	if gotPageClient.CorrelationID != pageReq.ID {
		t.Fatalf("entries.page.result correlationId = %q, want %q", gotPageClient.CorrelationID, pageReq.ID)
	}
}

func TestPaginatedApprovalRequestedPreservesAllFieldsOnFanoutAndReplay(t *testing.T) {
	store, _, srv := newFileStreamTestServer(t)

	nodeTok := pairTokenForUser(t, store, "usr_alice", "node-appr", auth.RoleNode)
	client1Tok := pairTokenForUser(t, store, "usr_alice", "client-1", auth.RoleClient)
	client2Tok := pairTokenForUser(t, store, "usr_alice", "client-2", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeTok)
	client1WS := dialWithToken(t, srv, client1Tok)

	registerNode(t, nodeWS, "node-appr-a", "Approval Node", nil)
	_ = readUntilType(t, client1WS, protocol.TypeNodePresence)

	// Subscribe client1.
	sub1, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-appr-a",
		SessionID: "sess-appr-1",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	sendEnv(t, client1WS, sub1)
	_ = readUntilType(t, client1WS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	// Node sends ADR 0007 paginated approval.requested (with empty changedFiles, hasMoreDetail:false, nextDetailCursor:null, totalDetailBytes:0).
	hasMoreFalse := false
	totalZero := int64(0)
	apprEnv, err := protocol.NewEnvelope(protocol.TypeApprovalRequested, protocol.ApprovalRequestPayload{
		ApprovalID: "appr-paginated-1",
		NodeID:     "node-appr-a",
		SessionID:  "sess-appr-1",
		Kind:       "permission",
		ReceivedAt: time.Now().UTC(),
		Permission: &protocol.PendingPermissionPayload{
			Title:            strPtr("Edit config"),
			Options:          []protocol.PermissionOption{{OptionID: "allow", Name: "Allow", Kind: "allow_once"}},
			ChangedFiles:     json.RawMessage(`[]`),
			Details:          json.RawMessage(`[]`),
			InlineDetail:     json.RawMessage(`[]`),
			HasMoreDetail:    &hasMoreFalse,
			NextDetailCursor: json.RawMessage(`null`),
			TotalDetailBytes: &totalZero,
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(approval.requested): %v", err)
	}
	apprEnv.NodeID = "node-appr-a"
	sendEnv(t, nodeWS, apprEnv)

	gotLive := readUntilType(t, client1WS, protocol.TypeApprovalRequested)
	assertPaginatedApprovalJSON(t, gotLive.Payload)

	// Late-joining client2 subscribes and must receive identical replayed paginated fields.
	client2WS := dialWithToken(t, srv, client2Tok)
	_ = readUntilType(t, client2WS, protocol.TypeNodePresence)
	sub2, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-appr-a",
		SessionID: "sess-appr-1",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	sendEnv(t, client2WS, sub2)
	_ = readUntilType(t, client2WS, protocol.TypeAck)
	gotReplay := readUntilType(t, client2WS, protocol.TypeApprovalRequested)
	assertPaginatedApprovalJSON(t, gotReplay.Payload)
}

func assertPaginatedApprovalJSON(t *testing.T, raw json.RawMessage) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal approval payload: %v", err)
	}
	perm, ok := m["permission"].(map[string]any)
	if !ok {
		t.Fatalf("expected permission object, got %T", m["permission"])
	}
	if _, hasToolCall := perm["toolCall"]; hasToolCall {
		t.Fatalf("paginated approval unexpectedly injected legacy toolCall key: %v", perm)
	}
	for _, key := range []string{"changedFiles", "details", "inlineDetail", "hasMoreDetail", "nextDetailCursor", "totalDetailBytes"} {
		if _, exists := perm[key]; !exists {
			t.Fatalf("paginated approval missing required ADR 0007 key %q in %v", key, perm)
		}
	}
	if perm["hasMoreDetail"] != false {
		t.Fatalf("hasMoreDetail = %v, want false", perm["hasMoreDetail"])
	}
	if perm["nextDetailCursor"] != nil {
		t.Fatalf("nextDetailCursor = %v, want null", perm["nextDetailCursor"])
	}
}

func TestFileStreamEntryAssetModeEndToEndAndErrors(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t)

	aliceNodeTok := pairTokenForUser(t, store, "usr_alice", "node-asset", auth.RoleNode)
	aliceClientTok := pairTokenForUser(t, store, "usr_alice", "client-asset", auth.RoleClient)
	bobClientTok := pairTokenForUser(t, store, "usr_bob", "client-bob", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, aliceNodeTok)
	registerNode(t, nodeWS, "node-asset-a", "Asset Node", nil)

	// 1. Happy path: entry_asset 200 OK binary stream with traceEntryId + ETag.
	rawPNG := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0x42}, 16384)...)
	wantETag := `"0123456789abcdef"`

	nodeErrCh := make(chan error, 1)
	go func() {
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, err := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		if err != nil {
			nodeErrCh <- err
			return
		}
		if pull.Path != "" {
			nodeErrCh <- fmt.Errorf("entry_asset pull must not set legacy path, got %q", pull.Path)
			return
		}
		if pull.Source == nil ||
			pull.Source.Kind != protocol.FileStreamSourceKindEntryAsset ||
			pull.Source.SessionID != "sess-img-1" ||
			pull.Source.EntryID != "entry-tc-1" ||
			pull.Source.TraceEntryID == nil || *pull.Source.TraceEntryID != "trace-tc-1" ||
			pull.Source.AssetID != "img-0" {
			nodeErrCh <- fmt.Errorf("unexpected entry_asset source: %+v", pull.Source)
			return
		}

		putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, pull.NodeID, pull.StreamID)
		putReq, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader(rawPNG))
		putReq.Header.Set("Authorization", "Bearer "+aliceNodeTok)
		putReq.Header.Set("Content-Type", "image/png")
		putReq.Header.Set("ETag", wantETag)
		putReq.ContentLength = int64(len(rawPNG))
		resp, err := http.DefaultClient.Do(putReq)
		if err != nil {
			nodeErrCh <- err
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			nodeErrCh <- fmt.Errorf("PUT status = %d", resp.StatusCode)
			return
		}
		nodeErrCh <- nil
	}()

	getURL := srv.URL + "/v1/nodes/node-asset-a/files/raw?sessionId=sess-img-1&entryId=entry-tc-1&traceEntryId=trace-tc-1&assetId=img-0"
	req, _ := http.NewRequest(http.MethodGet, getURL, nil)
	req.Header.Set("Authorization", "Bearer "+aliceClientTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET entry_asset error = %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET entry_asset status = %d, want 200 (body=%s)", resp.StatusCode, string(gotBody))
	}
	if resp.Header.Get("ETag") != wantETag || resp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("unexpected headers: ct=%q etag=%q", resp.Header.Get("Content-Type"), resp.Header.Get("ETag"))
	}
	if !bytes.Equal(gotBody, rawPNG) {
		t.Fatalf("entry_asset bytes mismatch")
	}
	if err := <-nodeErrCh; err != nil {
		t.Fatalf("node producer error: %v", err)
	}

	// 2. 404 asset_not_found and 413 asset_too_large mapping via node.file.stream.error.
	for _, tc := range []struct {
		code       string
		wantStatus int
	}{
		{code: "asset_not_found", wantStatus: http.StatusNotFound},
		{code: "asset_too_large", wantStatus: http.StatusRequestEntityTooLarge},
	} {
		go func(errCode string) {
			env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
			pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
			errEnv, _ := protocol.NewEnvelope(protocol.TypeNodeFileStreamError, protocol.NodeFileStreamErrorPayload{
				NodeID:   "node-asset-a",
				StreamID: pull.StreamID,
				Code:     errCode,
				Message:  "synthetic " + errCode,
			})
			errEnv.NodeID = "node-asset-a"
			sendEnv(t, nodeWS, errEnv)
		}(tc.code)

		errReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-asset-a/files/raw?sessionId=sess-img-1&entryId=entry-tc-1&assetId=img-99", nil)
		errReq.Header.Set("Authorization", "Bearer "+aliceClientTok)
		errResp, err := http.DefaultClient.Do(errReq)
		if err != nil {
			t.Fatalf("GET %s error = %v", tc.code, err)
		}
		errResp.Body.Close()
		if errResp.StatusCode != tc.wantStatus {
			t.Fatalf("status for %s = %d, want %d", tc.code, errResp.StatusCode, tc.wantStatus)
		}
	}

	// 3. 400 invalid_payload for mixed query params and incomplete entry_asset params.
	for _, badQuery := range []string{
		"path=" + url.QueryEscape("a.png") + "&sessionId=s1&entryId=e1&assetId=img-0",
		"sessionId=s1&entryId=e1",
		"assetId=img-0",
		"",
	} {
		badReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-asset-a/files/raw?"+badQuery, nil)
		badReq.Header.Set("Authorization", "Bearer "+aliceClientTok)
		badResp, err := http.DefaultClient.Do(badReq)
		if err != nil {
			t.Fatalf("GET bad query %q error = %v", badQuery, err)
		}
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status for bad query %q = %d, want 400", badQuery, badResp.StatusCode)
		}
	}

	// 4. 403 forbidden on cross-tenant entry_asset request.
	bobReq, _ := http.NewRequest(http.MethodGet, getURL, nil)
	bobReq.Header.Set("Authorization", "Bearer "+bobClientTok)
	bobResp, err := http.DefaultClient.Do(bobReq)
	if err != nil {
		t.Fatalf("GET cross-tenant error = %v", err)
	}
	bobResp.Body.Close()
	if bobResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-tenant entry_asset status = %d, want 403", bobResp.StatusCode)
	}

	waitForActiveStreams(t, h, 0)
}

func sendEnv(t *testing.T, conn *websocket.Conn, env protocol.Envelope) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, conn, env); err != nil {
		t.Fatalf("wsjson.Write(%s) error = %v", env.Type, err)
	}
}
