package hub_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func assertHeartbeatBarrier(t *testing.T, ws *websocket.Conn, nodeID string) {
	t.Helper()
	hb, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID: nodeID,
		Status: "online",
	})
	hb.NodeID = nodeID
	writeEnvelope(t, ws, hb)
	echo := readUntilType(t, ws, protocol.TypeNodeHeartbeat)
	if echo.CorrelationID != hb.ID {
		t.Fatalf("%s heartbeat correlationId = %q, want %q", nodeID, echo.CorrelationID, hb.ID)
	}
}

type boundWorkerHandle struct {
	send chan protocol.Envelope
	recv chan protocol.Envelope
	stop func()
}

func (b *boundWorkerHandle) readType(t *testing.T, wantType string) protocol.Envelope {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case env := <-b.recv:
			if env.Type == wantType {
				return env
			}
		case <-deadline:
			t.Fatalf("timed out waiting for bound worker envelope %s", wantType)
		}
	}
}

func startRegisteredBoundWorker(t *testing.T, h *hub.Hub, boundID string) *boundWorkerHandle {
	t.Helper()
	registered := make(chan struct{})
	bw := &boundWorkerHandle{
		send: make(chan protocol.Envelope, 8),
		recv: make(chan protocol.Envelope, 16),
	}
	_, stop := dialBoundWorkerOverRealWS(t, h, boundID, func(ctx context.Context, ws *websocket.Conn) {
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "acpd-local",
			Name:   "Bound Worker",
			Kind:   "acpd_daemon",
		})
		if err := wsjson.Write(ctx, ws, regEnv); err != nil {
			return
		}
		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, ws, &env); err != nil {
				return
			}
			if env.Type == protocol.TypeAck && env.CorrelationID == regEnv.ID {
				close(registered)
				break
			}
		}
		go func() {
			for {
				select {
				case env := <-bw.send:
					if err := wsjson.Write(ctx, ws, env); err != nil {
						return
					}
				case <-ctx.Done():
					return
				}
			}
		}()
		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, ws, &env); err != nil {
				return
			}
			select {
			case bw.recv <- env:
			case <-ctx.Done():
				return
			}
		}
	})
	bw.stop = stop
	select {
	case <-registered:
	case <-time.After(3 * time.Second):
		stop()
		t.Fatalf("bound worker %q did not register", boundID)
	}
	return bw
}

func TestChildCompletedCrossNodeRoutingAndClientFanout(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, parentWS := th.pairAndDial("Desktop Parent", auth.RoleDual)
	_, otherDualWS := th.pairAndDial("Other Desktop", auth.RoleDual)
	_, workerWS := th.pairAndDial("Worker Node", auth.RoleNode)
	_, mobileWS := th.pairAndDial("Mobile Client", auth.RoleClient)

	registerNode(t, parentWS, "node-parent", "Desktop Parent", []protocol.SessionSummary{
		{ID: "sess-parent-1", Title: "Parent", WorkspacePath: "/repo", HasWorkspace: true, AgentID: "agy", Status: "idle"},
	})
	registerNode(t, otherDualWS, "node-desktop-other", "Other Desktop", nil)
	registerNode(t, workerWS, "node-worker", "Worker Node", []protocol.SessionSummary{
		{ID: "sess-child-1", Title: "Child", WorkspacePath: "/repo", HasWorkspace: true, AgentID: "agy", Status: "running"},
	})

	parentNodeID := "node-parent"
	completedAt := time.Date(2026, 12, 26, 1, 20, 0, 0, time.UTC)

	// 1. Default (`notifyParentOnComplete: false`) with explicit `parentNodeId`.
	evDefault, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentNodeID: &parentNodeID, ParentSessionID: "sess-parent-1", ChildSessionID: "sess-child-1",
		SourceNodeID: "node-worker", SourceSessionID: "sess-child-1",
		Status: protocol.ChildCompletionStatusCompleted, Summary: "All checks passed.",
		CompletedAt: completedAt, NotifyParentOnComplete: false,
	})
	evDefault.NodeID = "node-worker"
	writeEnvelope(t, workerWS, evDefault)

	for name, ws := range map[string]*websocket.Conn{"parent": parentWS, "otherDual": otherDualWS, "mobile": mobileWS} {
		p, err := protocol.DecodePayload[protocol.ChildCompletedPayload](readUntilType(t, ws, protocol.TypeOrchestrationChildCompleted))
		if err != nil {
			t.Fatalf("%s decode default: %v", name, err)
		}
		if p.ParentSessionID != "sess-parent-1" || p.ChildSessionID != "sess-child-1" || p.SourceNodeID != "node-worker" ||
			p.Status != protocol.ChildCompletionStatusCompleted || p.NotifyParentOnComplete {
			t.Fatalf("%s unexpected default payload: %+v", name, p)
		}
	}

	// 2. Opt-in (`notifyParentOnComplete: true`) without `parentNodeId` resolves `node-parent` from inventory.
	dispatchID, childTurnIndex, childMainlineEpoch := "disp-1", uint32(3), uint64(0)
	evOptIn, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentSessionID: "sess-parent-1", ChildSessionID: "sess-child-2",
		SourceNodeID: "node-worker", SourceSessionID: "sess-child-2",
		Status: protocol.ChildCompletionStatusFailed, Summary: "Build failed.",
		CompletedAt: completedAt.Add(time.Minute), NotifyParentOnComplete: true,
		DispatchID: &dispatchID, ChildTurnIndex: &childTurnIndex, ChildMainlineEpoch: &childMainlineEpoch,
	})
	evOptIn.NodeID = "node-worker"
	writeEnvelope(t, workerWS, evOptIn)

	for name, ws := range map[string]*websocket.Conn{"parent": parentWS, "otherDual": otherDualWS, "mobile": mobileWS} {
		p, err := protocol.DecodePayload[protocol.ChildCompletedPayload](readUntilType(t, ws, protocol.TypeOrchestrationChildCompleted))
		if err != nil {
			t.Fatalf("%s decode opt-in: %v", name, err)
		}
		if p.ParentNodeID == nil || *p.ParentNodeID != "node-parent" || p.Status != protocol.ChildCompletionStatusFailed || !p.NotifyParentOnComplete {
			t.Fatalf("%s unexpected opt-in payload: %+v", name, p)
		}
		if p.DispatchID == nil || *p.DispatchID != dispatchID ||
			p.ChildTurnIndex == nil || *p.ChildTurnIndex != childTurnIndex ||
			p.ChildMainlineEpoch == nil || *p.ChildMainlineEpoch != childMainlineEpoch {
			t.Fatalf("%s lost wakeup dedup fields in relay: %+v", name, p)
		}
	}

	// 3. Whitespace-only `parentNodeId` with unknown parent normalizes to nil.
	wsParent := "   "
	evWS, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentNodeID: &wsParent, ParentSessionID: "sess-unknown", ChildSessionID: "sess-child-3",
		SourceNodeID: "node-worker", SourceSessionID: "sess-child-3",
		Status: protocol.ChildCompletionStatusCompleted, Summary: "ok",
		CompletedAt: completedAt.Add(2 * time.Minute), NotifyParentOnComplete: false,
	})
	evWS.NodeID = "node-worker"
	writeEnvelope(t, workerWS, evWS)
	for _, ws := range []*websocket.Conn{parentWS, otherDualWS, mobileWS} {
		p, _ := protocol.DecodePayload[protocol.ChildCompletedPayload](readUntilType(t, ws, protocol.TypeOrchestrationChildCompleted))
		if p.ParentNodeID != nil {
			t.Fatalf("whitespace parentNodeId should normalize to nil, got %q", *p.ParentNodeID)
		}
	}

	// 4. Deterministic barrier proving zero echo to workerWS and zero duplicate delivery to dual peers.
	assertHeartbeatBarrier(t, workerWS, "node-worker")
	assertHeartbeatBarrier(t, parentWS, "node-parent")
	assertHeartbeatBarrier(t, otherDualWS, "node-desktop-other")
}

func TestChildCompletedRejectsSpoofedSourceNodeAndInvalidStatus(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, parentWS := th.pairAndDial("Desktop Parent", auth.RoleDual)
	_, workerWS := th.pairAndDial("Worker Node", auth.RoleNode)
	registerNode(t, parentWS, "node-parent", "Desktop Parent", nil)
	registerNode(t, workerWS, "node-worker", "Worker Node", nil)

	now := time.Date(2026, 12, 26, 1, 25, 0, 0, time.UTC)
	cases := []struct {
		name     string
		source   string
		status   string
		wantCode string
	}{
		{"spoofed_node", "node-parent", protocol.ChildCompletionStatusCompleted, "forbidden_node"},
		{"invalid_status", "node-worker", "unknown_status", "invalid_payload"},
	}
	for _, tc := range cases {
		ev, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
			ParentSessionID: "sess-parent-1", ChildSessionID: "sess-child-1",
			SourceNodeID: tc.source, SourceSessionID: "sess-child-1",
			Status: tc.status, Summary: tc.name, CompletedAt: now,
		})
		ev.NodeID = tc.source
		writeEnvelope(t, workerWS, ev)
		errPayload, err := protocol.DecodePayload[protocol.ErrorPayload](readUntilType(t, workerWS, protocol.TypeError))
		if err != nil || errPayload.Code != tc.wantCode {
			t.Fatalf("%s: got code=%q err=%v, want %q", tc.name, errPayload.Code, err, tc.wantCode)
		}
	}
}

func TestBoundWorkerChildCompletedAndSelfNodeIDNormalization(t *testing.T) {
	t.Parallel()

	const boundID = "pgw-worker-42"
	th := newTestHarness(t)
	_, desktopWS := th.pairAndDial("Desktop Node", auth.RoleDual)
	_, clientWS := th.pairAndDial("Mobile Client", auth.RoleClient)
	registerNode(t, desktopWS, "node-desktop", "Desktop Node", nil)

	bw := startRegisteredBoundWorker(t, th.hub, boundID)
	defer bw.stop()

	now := time.Date(2026, 12, 26, 1, 30, 0, 0, time.UTC)

	// 1. Outbound child_completed from bound worker: sourceNodeId -> boundID; remote parentNodeId preserved, same-node parentNodeId -> boundID.
	remoteParent := "node-desktop"
	evRemote, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentNodeID: &remoteParent, ParentSessionID: "sess-parent-1", ChildSessionID: "sess-bound-child",
		SourceNodeID: "acpd-local", SourceSessionID: "sess-bound-child",
		Status: protocol.ChildCompletionStatusCompleted, Summary: "Remote ok.", CompletedAt: now, NotifyParentOnComplete: true,
	})
	evRemote.NodeID = "acpd-local"
	bw.send <- evRemote

	for name, ws := range map[string]*websocket.Conn{"desktop": desktopWS, "client": clientWS} {
		got := readUntilType(t, ws, protocol.TypeOrchestrationChildCompleted)
		p, _ := protocol.DecodePayload[protocol.ChildCompletedPayload](got)
		if got.NodeID != boundID || p.SourceNodeID != boundID || p.ParentNodeID == nil || *p.ParentNodeID != "node-desktop" || !p.NotifyParentOnComplete {
			t.Fatalf("%s outbound remote bound child mismatch: env=%q payload=%+v", name, got.NodeID, p)
		}
	}

	localParent := "acpd-local"
	evLocal, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentNodeID: &localParent, ParentSessionID: "sess-bound-parent", ChildSessionID: "sess-bound-child-2",
		SourceNodeID: "acpd-local", SourceSessionID: "sess-bound-child-2",
		Status: protocol.ChildCompletionStatusCompleted, Summary: "Local ok.", CompletedAt: now.Add(time.Minute),
	})
	evLocal.NodeID = "acpd-local"
	bw.send <- evLocal
	pLocal, _ := protocol.DecodePayload[protocol.ChildCompletedPayload](readUntilType(t, clientWS, protocol.TypeOrchestrationChildCompleted))
	if pLocal.SourceNodeID != boundID || pLocal.ParentNodeID == nil || *pLocal.ParentNodeID != boundID {
		t.Fatalf("outbound local bound child mismatch: %+v", pLocal)
	}
	_ = readUntilType(t, desktopWS, protocol.TypeOrchestrationChildCompleted)

	// 2. Inbound child_completed targeting bound worker clears parentNodeId for bound worker while preserving boundID for clients.
	targetParent := boundID
	evToBound, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentNodeID: &targetParent, ParentSessionID: "sess-bound-parent", ChildSessionID: "sess-desktop-child",
		SourceNodeID: "node-desktop", SourceSessionID: "sess-desktop-child",
		Status: protocol.ChildCompletionStatusCompleted, Summary: "Desktop child done.", CompletedAt: now.Add(2 * time.Minute), NotifyParentOnComplete: true,
	})
	evToBound.NodeID = "node-desktop"
	writeEnvelope(t, desktopWS, evToBound)

	wp, _ := protocol.DecodePayload[protocol.ChildCompletedPayload](bw.readType(t, protocol.TypeOrchestrationChildCompleted))
	if wp.ParentNodeID != nil || wp.ParentSessionID != "sess-bound-parent" || !wp.NotifyParentOnComplete {
		t.Fatalf("bound worker inbound child_completed mismatch: %+v", wp)
	}
	cp, _ := protocol.DecodePayload[protocol.ChildCompletedPayload](readUntilType(t, clientWS, protocol.TypeOrchestrationChildCompleted))
	if cp.ParentNodeID == nil || *cp.ParentNodeID != boundID {
		t.Fatalf("client inbound child_completed parentNodeId = %v, want %q", cp.ParentNodeID, boundID)
	}

	// 3. Outbound send_to_session from bound worker pins internal callerNodeId ("acpd-local") -> boundID (R4)
	//    and preserves explicit empty mcpServers/hookSubscriptions slices (R3).
	internalCaller := "acpd-local"
	desktopTarget := "node-desktop"
	emptyMcp := []json.RawMessage{}
	emptyHooks := []protocol.HookSubscription{}
	outDisp, _ := protocol.NewEnvelope(protocol.TypeSendToSession, protocol.SessionDispatchPayload{
		CallerNodeID: &internalCaller, TargetNodeID: &desktopTarget, Prompt: "Run remote isolated job",
		McpServers: &emptyMcp, HookSubscriptions: &emptyHooks, NotifyParentOnComplete: true,
	})
	outDisp.NodeID = desktopTarget
	bw.send <- outDisp

	fwdDisp := readUntilType(t, desktopWS, protocol.TypeSendToSession)
	dp, _ := protocol.DecodePayload[protocol.SessionDispatchPayload](fwdDisp)
	if dp.CallerNodeID == nil || *dp.CallerNodeID != boundID {
		t.Fatalf("outbound bound send_to_session callerNodeId = %v, want %q", dp.CallerNodeID, boundID)
	}
	if dp.McpServers == nil || len(*dp.McpServers) != 0 || dp.HookSubscriptions == nil || len(*dp.HookSubscriptions) != 0 {
		t.Fatalf("outbound send_to_session stripped explicit empty slices: mcp=%v hooks=%v", dp.McpServers, dp.HookSubscriptions)
	}

	// 4. Inbound self vs remote nodeId normalization across session.create, send_to_session, and session.prompt.
	selfID, remoteID := boundID, "node-desktop"
	for _, want := range []*string{nil, &remoteID} {
		inID := &selfID
		if want != nil {
			inID = &remoteID
		}
		check := func(kind string, got *string) {
			t.Helper()
			if (want == nil) != (got == nil) || (want != nil && *got != *want) {
				t.Fatalf("%s nodeId = %v, want %v", kind, got, want)
			}
		}

		cEnv, _ := protocol.NewEnvelope(protocol.TypeSessionCreate, protocol.SessionCreatePayload{NodeID: boundID, ParentNodeID: inID})
		cEnv.NodeID = boundID
		writeEnvelope(t, clientWS, cEnv)
		cGot, _ := protocol.DecodePayload[protocol.SessionCreatePayload](bw.readType(t, protocol.TypeSessionCreate))
		check("session.create", cGot.ParentNodeID)

		tgt := boundID
		dEnv, _ := protocol.NewEnvelope(protocol.TypeSendToSession, protocol.SessionDispatchPayload{CallerNodeID: inID, TargetNodeID: &tgt, Prompt: "work"})
		dEnv.NodeID = boundID
		writeEnvelope(t, clientWS, dEnv)
		dGot, _ := protocol.DecodePayload[protocol.SessionDispatchPayload](bw.readType(t, protocol.TypeSendToSession))
		check("send_to_session", dGot.CallerNodeID)

		pEnv, _ := protocol.NewEnvelope(protocol.TypeSessionPrompt, protocol.SessionPromptPayload{NodeID: boundID, SessionID: "s1", Prompt: "hi", SourceNodeID: inID})
		pEnv.NodeID = boundID
		writeEnvelope(t, clientWS, pEnv)
		pGot, _ := protocol.DecodePayload[protocol.SessionPromptPayload](bw.readType(t, protocol.TypeSessionPrompt))
		check("session.prompt", pGot.SourceNodeID)
	}
}

func TestSessionBackgroundTaskCancelForwardedToTargetNode(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Desktop Node", auth.RoleDual)
	_, clientWS := th.pairAndDial("Mobile Client", auth.RoleClient)
	registerNode(t, nodeWS, "node-a", "Desktop Node", nil)

	req, _ := protocol.NewEnvelope(protocol.TypeSessionBackgroundTaskCancel, protocol.SessionBackgroundTaskCancelPayload{
		NodeID: "node-a", SessionID: "sess-1", TaskID: "bg-timer-9",
	})
	req.NodeID = "node-a"
	writeEnvelope(t, clientWS, req)

	fwd := readUntilType(t, nodeWS, protocol.TypeSessionBackgroundTaskCancel)
	p, err := protocol.DecodePayload[protocol.SessionBackgroundTaskCancelPayload](fwd)
	if err != nil || fwd.NodeID != "node-a" || fwd.CorrelationID != req.ID || p.SessionID != "sess-1" || p.TaskID != "bg-timer-9" {
		t.Fatalf("forwarded cancel mismatch: env=%+v payload=%+v err=%v", fwd, p, err)
	}

	writeEnvelope(t, nodeWS, protocol.NewAckEnvelope(fwd.CorrelationID, "node-a", "background_task_cancelled"))
	if ack := readUntilType(t, clientWS, protocol.TypeAck); ack.CorrelationID != req.ID {
		t.Fatalf("client ack correlationId = %q, want %q", ack.CorrelationID, req.ID)
	}
}
