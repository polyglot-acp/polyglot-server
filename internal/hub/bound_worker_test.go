package hub

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestBoundProbeTrackerConsumesOnlyTrackedProbe(t *testing.T) {
	tracker := newBoundProbeTracker()
	tracker.Record("probe_1")

	if tracker.Consume("caller_99") {
		t.Fatalf("expected untracked correlationId not to be consumed")
	}
	if !tracker.Consume("probe_1") {
		t.Fatalf("expected tracked probe correlationId to be consumed")
	}
	if tracker.Consume("probe_1") {
		t.Fatalf("expected consumed probe correlationId not to be consumed twice")
	}
}

func TestRewriteInboundBoundEnvelopeSelectivelyRewritesPayloads(t *testing.T) {
	const boundID = "pgw-agentcore-bound-1"

	// 1. Control envelope (node.register) rewrites nested payload.nodeId.
	regPayload := json.RawMessage(`{"nodeId":"acpd-local","name":"local"}`)
	regEnv := protocol.Envelope{
		Version: protocol.ProtocolVersion,
		ID:      "env_1",
		Type:    protocol.TypeNodeRegister,
		NodeID:  "acpd-local",
		Payload: regPayload,
	}
	rewrittenReg := rewriteInboundBoundEnvelope(boundID, regEnv)
	if rewrittenReg.NodeID != boundID {
		t.Fatalf("top-level NodeID = %q, want %q", rewrittenReg.NodeID, boundID)
	}
	var regObj map[string]any
	if err := json.Unmarshal(rewrittenReg.Payload, &regObj); err != nil {
		t.Fatalf("unmarshal rewritten register payload: %v", err)
	}
	if regObj["nodeId"] != boundID {
		t.Fatalf("payload.nodeId = %v, want %q", regObj["nodeId"], boundID)
	}

	// 2. Snapshot envelope rewrites payload.header.nodeId.
	snapPayload := json.RawMessage(`{"header":{"id":"sess_1","nodeId":"acpd-local"},"entries":[]}`)
	snapEnv := protocol.Envelope{
		Version: protocol.ProtocolVersion,
		ID:      "env_2",
		Type:    protocol.TypeSessionSnapshot,
		NodeID:  "acpd-local",
		Payload: snapPayload,
	}
	rewrittenSnap := rewriteInboundBoundEnvelope(boundID, snapEnv)
	var snapObj struct {
		Header struct {
			NodeID string `json:"nodeId"`
		} `json:"header"`
	}
	if err := json.Unmarshal(rewrittenSnap.Payload, &snapObj); err != nil {
		t.Fatalf("unmarshal rewritten snapshot: %v", err)
	}
	if snapObj.Header.NodeID != boundID {
		t.Fatalf("header.nodeId = %q, want %q", snapObj.Header.NodeID, boundID)
	}

	// 3. Hot streaming delta preserves exact raw payload bytes (no JSON round-trip).
	deltaRaw := json.RawMessage(`{ "nodeId": "acpd-local", "chunk": "hello" }`)
	deltaEnv := protocol.Envelope{
		Version: protocol.ProtocolVersion,
		ID:      "env_3",
		Type:    protocol.TypeSessionDelta,
		NodeID:  "acpd-local",
		Payload: deltaRaw,
	}
	rewrittenDelta := rewriteInboundBoundEnvelope(boundID, deltaEnv)
	if rewrittenDelta.NodeID != boundID {
		t.Fatalf("delta top-level NodeID = %q, want %q", rewrittenDelta.NodeID, boundID)
	}
	if string(rewrittenDelta.Payload) != string(deltaRaw) {
		t.Fatalf("delta payload was unexpectedly re-encoded: got %s, want %s", rewrittenDelta.Payload, deltaRaw)
	}
}

type chanTransport struct {
	inCh  chan protocol.Envelope
	outCh chan protocol.Envelope
}

func newChanTransport() *chanTransport {
	return &chanTransport{
		inCh:  make(chan protocol.Envelope, 32),
		outCh: make(chan protocol.Envelope, 32),
	}
}

func (c *chanTransport) ReadEnvelope(ctx context.Context) (protocol.Envelope, error) {
	select {
	case env, ok := <-c.inCh:
		if !ok {
			return protocol.Envelope{}, context.Canceled
		}
		return env, nil
	case <-ctx.Done():
		return protocol.Envelope{}, ctx.Err()
	}
}

func (c *chanTransport) WriteEnvelope(_ context.Context, env protocol.Envelope) error {
	c.outCh <- env
	return nil
}

func (c *chanTransport) Close(string) error {
	return nil
}

func TestFetchSessionSnapshotFromBoundWorker(t *testing.T) {
	const boundID = "pgw-sandbox-snap-1"
	const sessionID = "cs_sync_1"

	h := New()
	defer h.Close()

	tr := newChanTransport()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.serveTransport(ctx, tr, auth.DeviceRecord{ID: "dev-worker-1", Role: auth.RoleNode}, boundID)
	}()

	// Register bound worker (intentionally sending acpd-local to test authoritative rewrite).
	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, map[string]any{
		"nodeId": "acpd-local",
		"name":   "Sandbox Worker",
		"kind":   "acpd_daemon",
	})
	tr.inCh <- regEnv

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := h.FindNode(boundID); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := h.FindNode(boundID); !ok {
		t.Fatalf("bound node %q failed to register", boundID)
	}

	// Simulate worker answering session.subscribe with a session.snapshot containing acpd-local header.
	go func() {
		for env := range tr.outCh {
			if env.Type == protocol.TypeSessionSubscribe {
				snapEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, map[string]any{
					"header": map[string]any{
						"id":     sessionID,
						"nodeId": "acpd-local",
					},
					"seq": 2,
					"entries": []protocol.TranscriptEntry{
						{ID: "u_1", Type: protocol.EntryTypeUserPrompt, Text: "run ls in /tmp"},
						{ID: "a_1", Type: protocol.EntryTypeAssistantMessage, Text: "found /tmp/test.txt"},
					},
				})
				tr.inCh <- snapEnv
				return
			}
		}
	}()

	fetchCtx, fetchCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer fetchCancel()
	entries, err := h.FetchSessionSnapshot(fetchCtx, boundID, sessionID)
	if err != nil {
		t.Fatalf("FetchSessionSnapshot: %v", err)
	}
	if len(entries) != 2 || entries[0].Text != "run ls in /tmp" || entries[1].Text != "found /tmp/test.txt" {
		t.Fatalf("unexpected snapshot entries: %+v", entries)
	}

	cancel()
	<-done
}

func TestBoundWorkerDispatchesApprovalsDeltasAndNonProbeSessionListResult(t *testing.T) {
	const boundID = "pgw-sandbox-e2e-1"
	const sessionID = "cs_e2e_1"

	h := New()
	defer h.Close()

	workerTr := newChanTransport()
	clientTr := newChanTransport()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		h.serveTransport(ctx, workerTr, auth.DeviceRecord{ID: "dev-worker-e2e", Role: auth.RoleNode}, boundID)
	}()

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		h.serveTransport(ctx, clientTr, auth.DeviceRecord{ID: "dev-client-e2e", Role: auth.RoleClient}, "")
	}()

	// 1. Register bound worker with mismatched internal nodeId ("acpd-local").
	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, map[string]any{
		"nodeId": "acpd-local",
		"name":   "Sandbox Worker",
		"kind":   "acpd_daemon",
	})
	workerTr.inCh <- regEnv

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := h.FindNode(boundID); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := h.FindNode(boundID); !ok {
		t.Fatalf("bound node %q failed to register", boundID)
	}

	// 2. Subscribe client to (boundID, sessionID).
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, map[string]any{
		"nodeId":    boundID,
		"sessionId": sessionID,
	})
	clientTr.inCh <- subEnv
	// Wait for session.subscribe to reach worker so Hub's sub table is populated.
	waitForEnv := func(ch <-chan protocol.Envelope, wantType string) protocol.Envelope {
		t.Helper()
		timeout := time.After(2 * time.Second)
		for {
			select {
			case env := <-ch:
				if env.Type == wantType {
					return env
				}
				if env.Type == protocol.TypeError {
					t.Fatalf("unexpected error envelope while waiting for %q: %s", wantType, string(env.Payload))
				}
			case <-timeout:
				t.Fatalf("timed out waiting for %q", wantType)
			}
		}
	}
	waitForEnv(workerTr.outCh, protocol.TypeSessionSubscribe)

	// 3. Bound worker emits session.delta with payload.nodeId="acpd-local" -> client receives it (no forbidden_node).
	deltaEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, map[string]any{
		"nodeId":    "acpd-local",
		"sessionId": sessionID,
		"seq":       1,
		"ops":       []any{},
	})
	workerTr.inCh <- deltaEnv
	gotDelta := waitForEnv(clientTr.outCh, protocol.TypeSessionDelta)
	if gotDelta.NodeID != boundID {
		t.Fatalf("delta NodeID = %q, want %q", gotDelta.NodeID, boundID)
	}

	// 4. Bound worker emits approval.requested with payload.nodeId="acpd-local" -> client receives rewritten boundID.
	apprEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalRequested, map[string]any{
		"approvalId": "appr_e2e_1",
		"nodeId":     "acpd-local",
		"sessionId":  sessionID,
		"kind":       "permission",
		"title":      "Allow shell command",
	})
	workerTr.inCh <- apprEnv
	gotAppr := waitForEnv(clientTr.outCh, protocol.TypeApprovalRequested)
	if gotAppr.NodeID != boundID {
		t.Fatalf("approval NodeID = %q, want %q", gotAppr.NodeID, boundID)
	}
	var apprPayload protocol.ApprovalRequestPayload
	if err := json.Unmarshal(gotAppr.Payload, &apprPayload); err != nil {
		t.Fatalf("unmarshal approval payload: %v", err)
	}
	if apprPayload.NodeID != boundID {
		t.Fatalf("approval payload.nodeId = %q, want %q", apprPayload.NodeID, boundID)
	}

	// 5. Client requests node.sessions.list -> bound worker replies with session.list.result -> client receives it.
	listReq, _ := protocol.NewEnvelope(protocol.TypeNodeSessionsList, map[string]any{
		"nodeId": boundID,
	})
	clientTr.inCh <- listReq
	fwdList := waitForEnv(workerTr.outCh, protocol.TypeNodeSessionsList)

	listRes, _ := protocol.NewEnvelope("session.list.result", map[string]any{
		"sessions": []map[string]any{{"id": sessionID}},
	})
	listRes.CorrelationID = fwdList.CorrelationID
	workerTr.inCh <- listRes

	gotListRes := waitForEnv(clientTr.outCh, "session.list.result")
	if gotListRes.CorrelationID != listReq.ID {
		t.Fatalf("session.list.result correlationId = %q, want %q", gotListRes.CorrelationID, listReq.ID)
	}

	// 6. Client sends session.compact -> Hub forwards to bound worker and correlates ack back.
	compactReq, _ := protocol.NewEnvelope(protocol.TypeSessionCompact, map[string]any{
		"nodeId":       boundID,
		"sessionId":    sessionID,
		"instructions": "Keep open TODOs",
		"trigger":      "manual",
	})
	clientTr.inCh <- compactReq
	fwdCompact := waitForEnv(workerTr.outCh, protocol.TypeSessionCompact)
	var fwdCompactPayload protocol.SessionCompactPayload
	if err := json.Unmarshal(fwdCompact.Payload, &fwdCompactPayload); err != nil {
		t.Fatalf("unmarshal forwarded session.compact payload: %v", err)
	}
	if fwdCompactPayload.SessionID != sessionID || fwdCompactPayload.NodeID != "" || fwdCompactPayload.Instructions == nil || *fwdCompactPayload.Instructions != "Keep open TODOs" {
		t.Fatalf("unexpected forwarded session.compact payload: %+v", fwdCompactPayload)
	}
	compactAck, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{OK: true, Detail: "compaction_started"})
	compactAck.CorrelationID = fwdCompact.CorrelationID
	workerTr.inCh <- compactAck
	gotCompactAck := waitForEnv(clientTr.outCh, protocol.TypeAck)
	if gotCompactAck.CorrelationID != compactReq.ID {
		t.Fatalf("session.compact ack correlationId = %q, want %q", gotCompactAck.CorrelationID, compactReq.ID)
	}

	// 7. Client sends session.update (compactionPolicy) -> Hub forwards to bound worker and correlates ack.
	updateReq, _ := protocol.NewEnvelope(protocol.TypeSessionUpdate, map[string]any{
		"nodeId":    boundID,
		"sessionId": sessionID,
		"compactionPolicy": map[string]any{
			"postTurnAutoCompact": true,
			"budgetTokens":        200000,
			"forwardNativeEnv":    true,
		},
	})
	clientTr.inCh <- updateReq
	fwdUpdate := waitForEnv(workerTr.outCh, protocol.TypeSessionUpdate)
	var fwdUpdatePayload protocol.SessionUpdatePayload
	if err := json.Unmarshal(fwdUpdate.Payload, &fwdUpdatePayload); err != nil {
		t.Fatalf("unmarshal forwarded session.update payload: %v", err)
	}
	if fwdUpdatePayload.SessionID != sessionID || fwdUpdatePayload.NodeID != "" || fwdUpdatePayload.CompactionPolicy == nil || fwdUpdatePayload.CompactionPolicy.BudgetTokens == nil || *fwdUpdatePayload.CompactionPolicy.BudgetTokens != 200000 {
		t.Fatalf("unexpected forwarded session.update payload: %+v", fwdUpdatePayload)
	}
	updateAck, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{OK: true, Detail: "session_updated"})
	updateAck.CorrelationID = fwdUpdate.CorrelationID
	workerTr.inCh <- updateAck
	gotUpdateAck := waitForEnv(clientTr.outCh, protocol.TypeAck)
	if gotUpdateAck.CorrelationID != updateReq.ID {
		t.Fatalf("session.update ack correlationId = %q, want %q", gotUpdateAck.CorrelationID, updateReq.ID)
	}

	cancel()
	<-workerDone
	<-clientDone
}
