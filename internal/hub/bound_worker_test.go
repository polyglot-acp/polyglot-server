package hub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func dialBoundWorkerOverRealWS(
	t *testing.T,
	h *hub.Hub,
	boundNodeID string,
	workerHandler func(ctx context.Context, ws *websocket.Conn),
) (done <-chan struct{}, stop func()) {
	t.Helper()

	workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		workerHandler(r.Context(), ws)
	}))
	t.Cleanup(workerSrv.Close)

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	wsURL := "ws" + strings.TrimPrefix(workerSrv.URL, "http")
	hubSideWS, _, err := websocket.Dial(dialCtx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial bound worker WS: %v", err)
	}

	connCtx, cancelConn := context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer func() { _ = hubSideWS.CloseNow() }()
		h.ServeBoundNodeConn(connCtx, hubSideWS, auth.DeviceRecord{
			ID:   "dev-bound-" + boundNodeID,
			Name: "Bound Worker",
			Role: auth.RoleNode,
		}, boundNodeID)
	}()

	stopFn := func() {
		cancelConn()
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Errorf("timed out waiting for ServeBoundNodeConn(%s) exit", boundNodeID)
		}
	}
	t.Cleanup(stopFn)
	return finished, stopFn
}

func TestBoundWorkerRealWSBackboneAndProtocolRewriting(t *testing.T) {
	t.Parallel()

	const boundID = "pgw-sandbox-e2e-1"
	const sessionID = "cs_e2e_1"

	th := newTestHarness(t)
	_, clientWS := th.pairAndDial("Client E2E", auth.RoleClient)

	workerInbound := make(chan protocol.Envelope, 32)
	workerOutbound := make(chan protocol.Envelope, 32)
	registered := make(chan struct{})

	_, stopWorker := dialBoundWorkerOverRealWS(t, th.hub, boundID, func(ctx context.Context, ws *websocket.Conn) {
		// Announce internal container nodeId ("acpd-local") to verify Hub rewrites it to boundID.
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "acpd-local",
			Name:   "Sandbox Worker",
			Kind:   "acpd_daemon",
		})
		if err := wsjson.Write(ctx, ws, regEnv); err != nil {
			return
		}

		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case env := <-workerOutbound:
					if err := wsjson.Write(ctx, ws, env); err != nil {
						return
					}
				}
			}
		}()

		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, ws, &env); err != nil {
				return
			}
			if env.Type == protocol.TypeAck && env.CorrelationID == regEnv.ID {
				select {
				case <-registered:
				default:
					close(registered)
				}
				continue
			}
			// Ignore Hub's background session.list liveness probes if one raced registration.
			if env.Type == protocol.TypeSessionList {
				continue
			}
			select {
			case workerInbound <- env:
			case <-ctx.Done():
				return
			}
		}
	})

	select {
	case <-registered:
	case <-time.After(3 * time.Second):
		t.Fatalf("bound worker %q did not receive registration ack", boundID)
	}
	if _, ok := th.hub.FindNode(boundID); !ok {
		t.Fatalf("expected bound node %q registered on Hub", boundID)
	}
	if _, leaked := th.hub.FindNode("acpd-local"); leaked {
		t.Fatalf("internal daemon nodeId acpd-local leaked into Hub registry")
	}

	waitWorker := func(wantType string) protocol.Envelope {
		t.Helper()
		timeout := time.After(3 * time.Second)
		for {
			select {
			case env := <-workerInbound:
				if env.Type == wantType {
					return env
				}
			case <-timeout:
				t.Fatalf("timed out waiting for worker to receive %q", wantType)
			}
		}
	}

	// 1. Subscribe client -> verify delta and approval frames with acpd-local are rewritten to boundID.
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    boundID,
		SessionID: sessionID,
		Trigger:   protocol.SubscribeTriggerManual,
	})
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = waitWorker(protocol.TypeSessionSubscribe)

	deltaEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		SessionID: sessionID,
		Seq:       1,
		Ops:       []protocol.TranscriptDeltaOp{{Op: "text_append", EntryID: "e1", Field: "text", Delta: "hello"}},
	})
	deltaEnv.NodeID = "acpd-local"
	workerOutbound <- deltaEnv
	gotDelta := readUntilType(t, clientWS, protocol.TypeSessionDelta)
	if gotDelta.NodeID != boundID {
		t.Fatalf("delta NodeID = %q, want %q", gotDelta.NodeID, boundID)
	}

	apprEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalRequested, protocol.ApprovalRequestPayload{
		ApprovalID: "appr_e2e_1",
		NodeID:     "acpd-local",
		SessionID:  sessionID,
		Kind:       "permission",
		ReceivedAt: time.Now().UTC(),
		Permission: &protocol.PendingPermissionPayload{
			Options:          []protocol.PermissionOption{{OptionID: "allow_once", Name: "Allow", Kind: "allow_once"}},
			ChangedFiles:     json.RawMessage(`[]`),
			Details:          json.RawMessage(`[]`),
			InlineDetail:     json.RawMessage(`[]`),
			HasMoreDetail:    false,
			NextDetailCursor: nil,
			TotalDetailBytes: 0,
		},
	})
	workerOutbound <- apprEnv
	gotAppr := readUntilType(t, clientWS, protocol.TypeApprovalRequested)
	apprPayload, err := protocol.DecodePayload[protocol.ApprovalRequestPayload](gotAppr)
	if err != nil || gotAppr.NodeID != boundID || apprPayload.NodeID != boundID {
		t.Fatalf("approval nodeId rewrite failed: env.NodeID=%q payload=%+v err=%v", gotAppr.NodeID, apprPayload, err)
	}

	// 2. Non-probe session.list.result reply for caller-initiated node.sessions.list must reach client.
	listReq, _ := protocol.NewEnvelope(protocol.TypeNodeSessionsList, protocol.NodeSessionsListPayload{NodeID: boundID})
	writeEnvelope(t, clientWS, listReq)
	fwdList := waitWorker(protocol.TypeNodeSessionsList)

	listRes, _ := protocol.NewEnvelope(protocol.TypeSessionListResult, protocol.SessionListResultPayload{
		Sessions: []protocol.SessionSummary{{ID: sessionID, Title: "Bound", WorkspacePath: "/workspace", AgentID: "gemini", Status: "idle"}},
	})
	listRes.CorrelationID = fwdList.CorrelationID
	workerOutbound <- listRes
	gotListRes := readUntilType(t, clientWS, protocol.TypeSessionListResult)
	if gotListRes.CorrelationID != listReq.ID {
		t.Fatalf("session.list.result correlationId = %q, want %q", gotListRes.CorrelationID, listReq.ID)
	}

	// 3. session.compact & session.update forward with payload.nodeId stripped and correlate acks.
	instr, trigger := "Keep open TODOs", "manual"
	compactReq, _ := protocol.NewEnvelope(protocol.TypeSessionCompact, protocol.SessionCompactPayload{
		NodeID:       boundID,
		SessionID:    sessionID,
		Instructions: &instr,
		Trigger:      &trigger,
	})
	writeEnvelope(t, clientWS, compactReq)
	fwdCompact := waitWorker(protocol.TypeSessionCompact)
	fwdCompactPayload, err := protocol.DecodePayload[protocol.SessionCompactPayload](fwdCompact)
	if err != nil || fwdCompactPayload.SessionID != sessionID || fwdCompactPayload.NodeID != "" || fwdCompactPayload.Instructions == nil || *fwdCompactPayload.Instructions != instr {
		t.Fatalf("unexpected forwarded session.compact: %+v err=%v", fwdCompactPayload, err)
	}
	compactAck, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{OK: true, Detail: "compaction_started"})
	compactAck.CorrelationID = fwdCompact.CorrelationID
	workerOutbound <- compactAck
	if ack := readUntilType(t, clientWS, protocol.TypeAck); ack.CorrelationID != compactReq.ID {
		t.Fatalf("session.compact ack correlationId = %q, want %q", ack.CorrelationID, compactReq.ID)
	}

	budget := int64(200000)
	updateReq, _ := protocol.NewEnvelope(protocol.TypeSessionUpdate, protocol.SessionUpdatePayload{
		NodeID:    boundID,
		SessionID: sessionID,
		CompactionPolicy: &protocol.CompactionPolicy{
			PostTurnAutoCompact: true,
			BudgetTokens:        &budget,
			ForwardNativeEnv:    protocol.BoolPtr(true),
		},
	})
	writeEnvelope(t, clientWS, updateReq)
	fwdUpdate := waitWorker(protocol.TypeSessionUpdate)
	fwdUpdatePayload, err := protocol.DecodePayload[protocol.SessionUpdatePayload](fwdUpdate)
	if err != nil || fwdUpdatePayload.SessionID != sessionID || fwdUpdatePayload.NodeID != "" || fwdUpdatePayload.CompactionPolicy == nil || fwdUpdatePayload.CompactionPolicy.BudgetTokens == nil || *fwdUpdatePayload.CompactionPolicy.BudgetTokens != budget {
		t.Fatalf("unexpected forwarded session.update: %+v err=%v", fwdUpdatePayload, err)
	}
	updateAck, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{OK: true, Detail: "session_updated"})
	updateAck.CorrelationID = fwdUpdate.CorrelationID
	workerOutbound <- updateAck
	if ack := readUntilType(t, clientWS, protocol.TypeAck); ack.CorrelationID != updateReq.ID {
		t.Fatalf("session.update ack correlationId = %q, want %q", ack.CorrelationID, updateReq.ID)
	}

	// 4. Hub.FetchSessionSnapshot pulls canonical entries even when worker stamps acpd-local header.
	const fetchSessionID = "cs_fetch_only"
	go func() {
		fwdSub := waitWorker(protocol.TypeSessionSubscribe)
		ts := time.Now().UTC().Format(time.RFC3339)
		snapEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, protocol.SessionSnapshotPayload{
			Header: protocol.SessionSummary{
				ID: fetchSessionID, NodeID: "acpd-local", Title: "Sync",
				WorkspacePath: "/workspace", HasWorkspace: true, AgentID: "gemini", Status: "idle", EntryCount: 2,
			},
			Seq: 2,
			Entries: []json.RawMessage{
				json.RawMessage(`{"type":"user_prompt","id":"u_1","seq":0,"timestamp":"` + ts + `","text":"run ls in /tmp","textSlice":{"offsetBytes":0,"lengthBytes":14,"totalBytes":14,"isComplete":true}}`),
				json.RawMessage(`{"type":"assistant_message","id":"a_1","seq":1,"timestamp":"` + ts + `","text":"found /tmp/test.txt","textSlice":{"offsetBytes":0,"lengthBytes":19,"totalBytes":19,"isComplete":true},"isStreaming":false,"agentId":"gemini","modelId":"gemini-4-hydrogen"}`),
			},
			TotalEntryCount:    2,
			HasMoreBefore:      false,
			NextBeforeCursor:   nil,
			PendingApprovalIDs: []string{},
		})
		snapEnv.CorrelationID = fwdSub.ID
		workerOutbound <- snapEnv
	}()

	fetchCtx, fetchCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer fetchCancel()
	entries, err := th.hub.FetchSessionSnapshot(fetchCtx, boundID, fetchSessionID)
	if err != nil {
		t.Fatalf("FetchSessionSnapshot: %v", err)
	}
	if len(entries) != 2 || entries[0].Text != "run ls in /tmp" || entries[1].Text != "found /tmp/test.txt" {
		t.Fatalf("unexpected snapshot entries: %+v", entries)
	}
	// Verify FetchSessionSnapshot unsubscribes when no real client subscribers exist.
	unsub := waitWorker(protocol.TypeSessionUnsubscribe)
	var unsubPayload protocol.SessionUnsubscribePayload
	if err := json.Unmarshal(unsub.Payload, &unsubPayload); err != nil || unsubPayload.SessionID != fetchSessionID {
		t.Fatalf("expected session.unsubscribe for %q after FetchSessionSnapshot, got %+v err=%v", fetchSessionID, unsubPayload, err)
	}

	stopWorker()
}

// TestBoundWorkerKeepaliveSkipsPingHonorsHeartbeatAndEvictsSilentDead verifies all three
// ADR 0005 bound-worker liveness invariants over a real WebSocket:
// 1. RFC 6455 Ping is skipped (peer never calls ws.Read, so a server Ping would time out and kill it);
// 2. Periodic application-level node.heartbeat frames keep the bound worker online indefinitely;
// 3. Once heartbeats cease (silently dead peer), Hub's liveness watchdog evicts and unregisters it.
func TestBoundWorkerKeepaliveSkipsPingHonorsHeartbeatAndEvictsSilentDead(t *testing.T) {
	t.Parallel()

	const boundID = "pgw-sandbox-liveness-1"
	h := hub.New(hub.WithKeepalive(40*time.Millisecond, 40*time.Millisecond))
	t.Cleanup(h.Close)

	heartbeatsDone := make(chan struct{})
	releaseWorker := make(chan struct{})
	t.Cleanup(func() { close(releaseWorker) })

	done, _ := dialBoundWorkerOverRealWS(t, h, boundID, func(ctx context.Context, ws *websocket.Conn) {
		// Intentionally NEVER call ws.Read on this socket: coder/websocket only answers
		// RFC 6455 Ping inside Read, so any Hub-sent Ping would fail after 40ms.
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "acpd-local",
			Name:   "Heartbeat Worker",
			Kind:   "acpd_daemon",
		})
		if err := wsjson.Write(ctx, ws, regEnv); err != nil {
			return
		}

		// Phase A: emit 8 application-level heartbeats every 20ms (~160ms > 2x idleLimit=80ms).
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for i := 0; i < 8; i++ {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				hb, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
					NodeID: "acpd-local",
					Status: "online",
				})
				if err := wsjson.Write(ctx, ws, hb); err != nil {
					return
				}
			}
		}
		close(heartbeatsDone)

		// Phase B: go completely silent while keeping TCP open until Hub evicts or test ends.
		select {
		case <-ctx.Done():
		case <-releaseWorker:
		}
	})

	select {
	case <-heartbeatsDone:
	case <-done:
		t.Fatal("bound worker was prematurely evicted while emitting node.heartbeat (RFC 6455 Ping leak or watchdog bug)")
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for heartbeat phase")
	}

	if _, online := h.FindNode(boundID); !online {
		t.Fatalf("expected bound worker %q to remain online throughout heartbeat phase", boundID)
	}

	// Phase B: silent bound worker MUST be evicted promptly once idleLimit (80ms) elapses.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("silently dead bound worker %q was not evicted by Hub liveness watchdog", boundID)
	}
	if _, online := h.FindNode(boundID); online {
		t.Fatalf("expected evicted bound worker %q to be removed from Hub registry", boundID)
	}
}

func TestBoundWorkerRewritesKnowledgeChangedAndSessionDeltaPayload(t *testing.T) {
	t.Parallel()

	const boundID = "pgw-sandbox-rewrite-1"
	const sessionID = "cs_rewrite_1"

	th := newTestHarness(t)
	_, clientWS := th.pairAndDial("Client Rewrite", auth.RoleClient)

	workerInbound := make(chan protocol.Envelope, 16)
	workerOutbound := make(chan protocol.Envelope, 16)
	registered := make(chan struct{})

	_, stopWorker := dialBoundWorkerOverRealWS(t, th.hub, boundID, func(ctx context.Context, ws *websocket.Conn) {
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "acpd-local",
			Name:   "Rewrite Worker",
			Kind:   "acpd_daemon",
		})
		if err := wsjson.Write(ctx, ws, regEnv); err != nil {
			return
		}
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case env := <-workerOutbound:
					if err := wsjson.Write(ctx, ws, env); err != nil {
						return
					}
				}
			}
		}()
		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, ws, &env); err != nil {
				return
			}
			if env.Type == protocol.TypeAck && env.CorrelationID == regEnv.ID {
				select {
				case <-registered:
				default:
					close(registered)
				}
				continue
			}
			if env.Type == protocol.TypeSessionList {
				continue
			}
			select {
			case workerInbound <- env:
			case <-ctx.Done():
				return
			}
		}
	})
	defer stopWorker()

	select {
	case <-registered:
	case <-time.After(3 * time.Second):
		t.Fatalf("bound worker %q did not register", boundID)
	}

	// Subscribe client to session on boundID.
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    boundID,
		SessionID: sessionID,
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = boundID
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)

	// Wait until worker receives session.subscribe so Hub subscription is active.
	timeout := time.After(3 * time.Second)
	for {
		select {
		case env := <-workerInbound:
			if env.Type == protocol.TypeSessionSubscribe {
				goto subscribed
			}
		case <-timeout:
			t.Fatal("timed out waiting for worker session.subscribe")
		}
	}
subscribed:

	// 1. Worker emits session.delta with outer env.NodeID="acpd-local" -> client must receive boundID on envelope.
	deltaEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		SessionID: sessionID,
		Seq:       1,
		Ops:       []protocol.TranscriptDeltaOp{{Op: "text_append", EntryID: "e1", Field: "text", Delta: "bound"}},
	})
	deltaEnv.NodeID = "acpd-local"
	workerOutbound <- deltaEnv

	gotDelta := readUntilType(t, clientWS, protocol.TypeSessionDelta)
	gotDeltaPayload, err := protocol.DecodePayload[protocol.SessionDeltaPayload](gotDelta)
	if err != nil {
		t.Fatalf("decode session.delta: %v", err)
	}
	if gotDelta.NodeID != boundID || gotDeltaPayload.SessionID != sessionID {
		t.Fatalf("session.delta nodeId rewrite failed: env.NodeID=%q sessionId=%q want nodeId=%q", gotDelta.NodeID, gotDeltaPayload.SessionID, boundID)
	}

	// 2. Worker emits knowledge.changed with authorityNodeId="acpd-local" -> Hub must rewrite to boundID & fan out cleanly.
	rev := int64(7)
	kcEnv, _ := protocol.NewEnvelope(protocol.TypeKnowledgeChanged, protocol.KnowledgeChangedPayload{
		AuthorityNodeID: "acpd-local",
		Rev:             &rev,
	})
	kcEnv.NodeID = "acpd-local"
	workerOutbound <- kcEnv

	gotKC := readUntilType(t, clientWS, protocol.TypeKnowledgeChanged)
	gotKCPayload, err := protocol.DecodePayload[protocol.KnowledgeChangedPayload](gotKC)
	if err != nil {
		t.Fatalf("decode knowledge.changed: %v", err)
	}
	if gotKC.NodeID != boundID || gotKCPayload.AuthorityNodeID != boundID {
		t.Fatalf("knowledge.changed rewrite failed: env.NodeID=%q authorityNodeId=%q want %q", gotKC.NodeID, gotKCPayload.AuthorityNodeID, boundID)
	}
	if gotKCPayload.Rev == nil || *gotKCPayload.Rev != 7 {
		t.Fatalf("knowledge.changed rev mismatch: %+v", gotKCPayload)
	}
}
