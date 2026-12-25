package hub_test

import (
	"context"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestChildCompletedCrossNodeRoutingAndClientFanout(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, parentWS := th.pairAndDial("Desktop Parent", auth.RoleDual)
	_, otherDualWS := th.pairAndDial("Other Desktop", auth.RoleDual)
	_, workerWS := th.pairAndDial("Worker Node", auth.RoleNode)
	_, mobileWS := th.pairAndDial("Mobile Client", auth.RoleClient)

	registerNode(t, parentWS, "node-parent", "Desktop Parent", []protocol.SessionSummary{
		{
			ID:            "sess-parent-1",
			Title:         "Parent Session",
			WorkspacePath: "/workspace/demo",
			HasWorkspace:  true,
			AgentID:       "agy",
			Status:        "idle",
		},
	})
	registerNode(t, otherDualWS, "node-desktop-other", "Other Desktop", nil)
	registerNode(t, workerWS, "node-worker", "Worker Node", []protocol.SessionSummary{
		{
			ID:            "sess-child-1",
			Title:         "Child Worker",
			WorkspacePath: "/workspace/demo",
			HasWorkspace:  true,
			AgentID:       "agy",
			Status:        "running",
		},
	})

	parentNodeID := "node-parent"
	completedAt := time.Date(2026, 12, 26, 1, 20, 0, 0, time.UTC)

	// 1. Default event (`notifyParentOnComplete: false`) with explicit `parentNodeId`.
	evDefault, err := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentNodeID:           &parentNodeID,
		ParentSessionID:        "sess-parent-1",
		ChildSessionID:         "sess-child-1",
		SourceNodeID:           "node-worker",
		SourceSessionID:        "sess-child-1",
		Status:                 protocol.ChildCompletionStatusCompleted,
		Summary:                "All 14 integration checks passed.",
		CompletedAt:            completedAt,
		NotifyParentOnComplete: false,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(child_completed default): %v", err)
	}
	evDefault.NodeID = "node-worker"
	writeEnvelope(t, workerWS, evDefault)

	parentRecv1 := readUntilType(t, parentWS, protocol.TypeOrchestrationChildCompleted)
	otherRecv1 := readUntilType(t, otherDualWS, protocol.TypeOrchestrationChildCompleted)
	mobileRecv1 := readUntilType(t, mobileWS, protocol.TypeOrchestrationChildCompleted)
	for name, got := range map[string]protocol.Envelope{"parent": parentRecv1, "otherDual": otherRecv1, "mobile": mobileRecv1} {
		p, err := protocol.DecodePayload[protocol.ChildCompletedPayload](got)
		if err != nil {
			t.Fatalf("%s decode ChildCompletedPayload: %v", name, err)
		}
		if p.ParentSessionID != "sess-parent-1" || p.ChildSessionID != "sess-child-1" || p.SourceNodeID != "node-worker" || p.SourceSessionID != "sess-child-1" {
			t.Fatalf("%s unexpected ids: %+v", name, p)
		}
		if p.Status != protocol.ChildCompletionStatusCompleted || p.NotifyParentOnComplete {
			t.Fatalf("%s unexpected status/notify: %+v", name, p)
		}
	}

	// 2. Opt-in event (`notifyParentOnComplete: true`) WITHOUT explicit `parentNodeId`:
	//    Hub must resolve `node-parent` from registered session inventories and stamp `parentNodeId`.
	evOptIn, err := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentSessionID:        "sess-parent-1",
		ChildSessionID:         "sess-child-2",
		SourceNodeID:           "node-worker",
		SourceSessionID:        "sess-child-2",
		Status:                 protocol.ChildCompletionStatusFailed,
		Summary:                "Build failed in acme-utils.",
		CompletedAt:            completedAt.Add(time.Minute),
		NotifyParentOnComplete: true,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(child_completed opt-in): %v", err)
	}
	evOptIn.NodeID = "node-worker"
	writeEnvelope(t, workerWS, evOptIn)

	parentRecv2 := readUntilType(t, parentWS, protocol.TypeOrchestrationChildCompleted)
	otherRecv2 := readUntilType(t, otherDualWS, protocol.TypeOrchestrationChildCompleted)
	mobileRecv2 := readUntilType(t, mobileWS, protocol.TypeOrchestrationChildCompleted)
	for name, got := range map[string]protocol.Envelope{"parent": parentRecv2, "otherDual": otherRecv2, "mobile": mobileRecv2} {
		p, err := protocol.DecodePayload[protocol.ChildCompletedPayload](got)
		if err != nil {
			t.Fatalf("%s decode opt-in ChildCompletedPayload: %v", name, err)
		}
		if p.ParentNodeID == nil || *p.ParentNodeID != "node-parent" {
			t.Fatalf("%s expected resolved parentNodeId=node-parent, got %+v", name, p.ParentNodeID)
		}
		if p.Status != protocol.ChildCompletionStatusFailed || !p.NotifyParentOnComplete {
			t.Fatalf("%s unexpected opt-in payload: %+v", name, p)
		}
	}

	// 3. Deterministic barrier proving zero echo to workerWS and zero duplicate delivery to dual parentWS.
	hbWorker, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID: "node-worker",
		Status: "online",
	})
	hbWorker.NodeID = "node-worker"
	writeEnvelope(t, workerWS, hbWorker)
	workerEcho := readUntilType(t, workerWS, protocol.TypeNodeHeartbeat)
	if workerEcho.CorrelationID != hbWorker.ID {
		t.Fatalf("worker heartbeat correlationId = %q, want %q", workerEcho.CorrelationID, hbWorker.ID)
	}

	hbParent, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID: "node-parent",
		Status: "online",
	})
	hbParent.NodeID = "node-parent"
	writeEnvelope(t, parentWS, hbParent)
	parentEcho := readUntilType(t, parentWS, protocol.TypeNodeHeartbeat)
	if parentEcho.CorrelationID != hbParent.ID {
		t.Fatalf("parent heartbeat correlationId = %q, want %q", parentEcho.CorrelationID, hbParent.ID)
	}

	hbOther, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID: "node-desktop-other",
		Status: "online",
	})
	hbOther.NodeID = "node-desktop-other"
	writeEnvelope(t, otherDualWS, hbOther)
	otherEcho := readUntilType(t, otherDualWS, protocol.TypeNodeHeartbeat)
	if otherEcho.CorrelationID != hbOther.ID {
		t.Fatalf("otherDual heartbeat correlationId = %q, want %q", otherEcho.CorrelationID, hbOther.ID)
	}
}

func TestChildCompletedRejectsSpoofedSourceNodeAndInvalidStatus(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, parentWS := th.pairAndDial("Desktop Parent", auth.RoleDual)
	_, workerWS := th.pairAndDial("Worker Node", auth.RoleNode)

	registerNode(t, parentWS, "node-parent", "Desktop Parent", nil)
	registerNode(t, workerWS, "node-worker", "Worker Node", nil)

	now := time.Date(2026, 12, 26, 1, 25, 0, 0, time.UTC)

	spoofed, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentSessionID:        "sess-parent-1",
		ChildSessionID:         "sess-child-1",
		SourceNodeID:           "node-parent",
		SourceSessionID:        "sess-child-1",
		Status:                 protocol.ChildCompletionStatusCompleted,
		Summary:                "spoofed",
		CompletedAt:            now,
		NotifyParentOnComplete: false,
	})
	spoofed.NodeID = "node-parent"
	writeEnvelope(t, workerWS, spoofed)
	errEnv := readUntilType(t, workerWS, protocol.TypeError)
	errPayload, err := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
	if err != nil {
		t.Fatalf("decode spoofed error: %v", err)
	}
	if errPayload.Code != "forbidden_node" {
		t.Fatalf("spoofed error code = %q, want forbidden_node", errPayload.Code)
	}

	invalidStatus, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentSessionID:        "sess-parent-1",
		ChildSessionID:         "sess-child-1",
		SourceNodeID:           "node-worker",
		SourceSessionID:        "sess-child-1",
		Status:                 "unknown_status",
		Summary:                "bad status",
		CompletedAt:            now,
		NotifyParentOnComplete: false,
	})
	invalidStatus.NodeID = "node-worker"
	writeEnvelope(t, workerWS, invalidStatus)
	errEnv2 := readUntilType(t, workerWS, protocol.TypeError)
	errPayload2, err := protocol.DecodePayload[protocol.ErrorPayload](errEnv2)
	if err != nil {
		t.Fatalf("decode invalid status error: %v", err)
	}
	if errPayload2.Code != "invalid_payload" {
		t.Fatalf("invalid status error code = %q, want invalid_payload", errPayload2.Code)
	}
}

func TestBoundWorkerRewritesSourceNodeIDOnChildCompleted(t *testing.T) {
	t.Parallel()

	const boundID = "pgw-worker-42"

	th := newTestHarness(t)
	_, parentWS := th.pairAndDial("Desktop Parent", auth.RoleDual)
	_, clientWS := th.pairAndDial("Mobile Client", auth.RoleClient)
	registerNode(t, parentWS, "node-parent", "Desktop Parent", nil)

	registered := make(chan struct{})
	sendEvent := make(chan struct{})

	_, stopWorker := dialBoundWorkerOverRealWS(t, th.hub, boundID, func(ctx context.Context, ws *websocket.Conn) {
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "acpd-local",
			Name:   "Bound Sandbox Worker",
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

		<-sendEvent
		// Case 1: cross-node parentNodeId is preserved while sourceNodeId is rewritten to boundID.
		parentNode := "node-parent"
		ev, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
			ParentNodeID:           &parentNode,
			ParentSessionID:        "sess-parent-1",
			ChildSessionID:         "sess-bound-child",
			SourceNodeID:           "acpd-local",
			SourceSessionID:        "sess-bound-child",
			Status:                 protocol.ChildCompletionStatusCompleted,
			Summary:                "Cloud sandbox task finished.",
			CompletedAt:            time.Date(2026, 12, 26, 1, 30, 0, 0, time.UTC),
			NotifyParentOnComplete: true,
		})
		ev.NodeID = "acpd-local"
		_ = wsjson.Write(ctx, ws, ev)

		// Case 2: same-node parentNodeId ("acpd-local") is ALSO rewritten to boundID.
		localParent := "acpd-local"
		evLocal, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
			ParentNodeID:           &localParent,
			ParentSessionID:        "sess-bound-parent",
			ChildSessionID:         "sess-bound-child-2",
			SourceNodeID:           "acpd-local",
			SourceSessionID:        "sess-bound-child-2",
			Status:                 protocol.ChildCompletionStatusCompleted,
			Summary:                "Local bound child finished.",
			CompletedAt:            time.Date(2026, 12, 26, 1, 31, 0, 0, time.UTC),
			NotifyParentOnComplete: false,
		})
		evLocal.NodeID = "acpd-local"
		_ = wsjson.Write(ctx, ws, evLocal)
		<-ctx.Done()
	})
	defer stopWorker()

	select {
	case <-registered:
	case <-time.After(3 * time.Second):
		t.Fatalf("bound worker %q did not register", boundID)
	}
	close(sendEvent)

	parentGot := readUntilType(t, parentWS, protocol.TypeOrchestrationChildCompleted)
	clientGot := readUntilType(t, clientWS, protocol.TypeOrchestrationChildCompleted)
	for name, env := range map[string]protocol.Envelope{"parent": parentGot, "client": clientGot} {
		if env.NodeID != boundID {
			t.Fatalf("%s env.NodeID = %q, want %q", name, env.NodeID, boundID)
		}
		p, err := protocol.DecodePayload[protocol.ChildCompletedPayload](env)
		if err != nil {
			t.Fatalf("%s decode ChildCompletedPayload: %v", name, err)
		}
		if p.SourceNodeID != boundID {
			t.Fatalf("%s payload.SourceNodeID = %q, want %q", name, p.SourceNodeID, boundID)
		}
		if p.ParentNodeID == nil || *p.ParentNodeID != "node-parent" {
			t.Fatalf("%s payload.ParentNodeID = %v, want node-parent", name, p.ParentNodeID)
		}
		if !p.NotifyParentOnComplete {
			t.Fatalf("%s expected notifyParentOnComplete=true", name)
		}
	}

	clientLocalGot := readUntilType(t, clientWS, protocol.TypeOrchestrationChildCompleted)
	pLocal, err := protocol.DecodePayload[protocol.ChildCompletedPayload](clientLocalGot)
	if err != nil {
		t.Fatalf("decode local bound child payload: %v", err)
	}
	if pLocal.SourceNodeID != boundID {
		t.Fatalf("local bound sourceNodeId = %q, want %q", pLocal.SourceNodeID, boundID)
	}
	if pLocal.ParentNodeID == nil || *pLocal.ParentNodeID != boundID {
		t.Fatalf("local bound parentNodeId = %v, want %q", pLocal.ParentNodeID, boundID)
	}
}

func TestChildCompletedCrossNodeDeliveryToBoundWorkerParentClearsParentNodeID(t *testing.T) {
	t.Parallel()

	const boundID = "pgw-worker-parent-7"

	th := newTestHarness(t)
	_, desktopWS := th.pairAndDial("Desktop Child", auth.RoleDual)
	_, clientWS := th.pairAndDial("Mobile Client", auth.RoleClient)
	registerNode(t, desktopWS, "node-desktop", "Desktop Child", nil)

	registered := make(chan struct{})
	workerGot := make(chan protocol.Envelope, 1)

	_, stopWorker := dialBoundWorkerOverRealWS(t, th.hub, boundID, func(ctx context.Context, ws *websocket.Conn) {
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "acpd-local",
			Name:   "Bound Parent Worker",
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
		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, ws, &env); err != nil {
				return
			}
			if env.Type == protocol.TypeOrchestrationChildCompleted {
				workerGot <- env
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

	targetParent := boundID
	ev, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentNodeID:           &targetParent,
		ParentSessionID:        "sess-bound-parent",
		ChildSessionID:         "sess-desktop-child",
		SourceNodeID:           "node-desktop",
		SourceSessionID:        "sess-desktop-child",
		Status:                 protocol.ChildCompletionStatusCompleted,
		Summary:                "Desktop child completed.",
		CompletedAt:            time.Date(2026, 12, 26, 1, 35, 0, 0, time.UTC),
		NotifyParentOnComplete: true,
	})
	ev.NodeID = "node-desktop"
	writeEnvelope(t, desktopWS, ev)

	// Bound worker receives unicast copy with parentNodeId == nil so its internal "acpd-local" engine accepts it.
	select {
	case wEnv := <-workerGot:
		wp, err := protocol.DecodePayload[protocol.ChildCompletedPayload](wEnv)
		if err != nil {
			t.Fatalf("decode bound worker payload: %v", err)
		}
		if wp.ParentNodeID != nil {
			t.Fatalf("bound worker parentNodeId = %q, want nil", *wp.ParentNodeID)
		}
		if wp.ParentSessionID != "sess-bound-parent" || !wp.NotifyParentOnComplete {
			t.Fatalf("unexpected bound worker payload: %+v", wp)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("bound worker did not receive orchestration.child_completed")
	}

	// UI client still receives canonical parentNodeId == boundID.
	cEnv := readUntilType(t, clientWS, protocol.TypeOrchestrationChildCompleted)
	cp, err := protocol.DecodePayload[protocol.ChildCompletedPayload](cEnv)
	if err != nil {
		t.Fatalf("decode client payload: %v", err)
	}
	if cp.ParentNodeID == nil || *cp.ParentNodeID != boundID {
		t.Fatalf("client parentNodeId = %v, want %q", cp.ParentNodeID, boundID)
	}
}

func TestSessionBackgroundTaskCancelForwardedToTargetNode(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Desktop Node", auth.RoleDual)
	_, clientWS := th.pairAndDial("Mobile Client", auth.RoleClient)

	registerNode(t, nodeWS, "node-a", "Desktop Node", nil)

	req, err := protocol.NewEnvelope(protocol.TypeSessionBackgroundTaskCancel, protocol.SessionBackgroundTaskCancelPayload{
		NodeID:    "node-a",
		SessionID: "sess-1",
		TaskID:    "bg-timer-9",
	})
	if err != nil {
		t.Fatalf("NewEnvelope(session.background_task.cancel): %v", err)
	}
	req.NodeID = "node-a"
	writeEnvelope(t, clientWS, req)

	fwd := readUntilType(t, nodeWS, protocol.TypeSessionBackgroundTaskCancel)
	if fwd.NodeID != "node-a" || fwd.CorrelationID != req.ID {
		t.Fatalf("forwarded envelope header mismatch: nodeId=%q corr=%q", fwd.NodeID, fwd.CorrelationID)
	}
	p, err := protocol.DecodePayload[protocol.SessionBackgroundTaskCancelPayload](fwd)
	if err != nil {
		t.Fatalf("decode forwarded cancel payload: %v", err)
	}
	if p.SessionID != "sess-1" || p.TaskID != "bg-timer-9" {
		t.Fatalf("unexpected forwarded cancel payload: %+v", p)
	}

	writeEnvelope(t, nodeWS, protocol.NewAckEnvelope(fwd.CorrelationID, "node-a", "background_task_cancelled"))
	ack := readUntilType(t, clientWS, protocol.TypeAck)
	if ack.CorrelationID != req.ID {
		t.Fatalf("client ack correlationId = %q, want %q", ack.CorrelationID, req.ID)
	}
}

func TestChildCompletedNormalizesWhitespaceParentNodeID(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, workerWS := th.pairAndDial("Worker", auth.RoleNode)
	_, clientWS := th.pairAndDial("Client", auth.RoleClient)
	registerNode(t, workerWS, "node-w", "Worker", nil)

	wsParent := "   "
	ev, _ := protocol.NewEnvelope(protocol.TypeOrchestrationChildCompleted, protocol.ChildCompletedPayload{
		ParentNodeID:           &wsParent,
		ParentSessionID:        "sess-missing",
		ChildSessionID:         "sess-c",
		SourceNodeID:           "node-w",
		SourceSessionID:        "sess-c",
		Status:                 protocol.ChildCompletionStatusCompleted,
		Summary:                "ok",
		CompletedAt:            time.Date(2026, 12, 26, 1, 40, 0, 0, time.UTC),
		NotifyParentOnComplete: false,
	})
	ev.NodeID = "node-w"
	writeEnvelope(t, workerWS, ev)

	got := readUntilType(t, clientWS, protocol.TypeOrchestrationChildCompleted)
	p, err := protocol.DecodePayload[protocol.ChildCompletedPayload](got)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if p.ParentNodeID != nil {
		t.Fatalf("whitespace parentNodeId should be normalized to nil, got %q", *p.ParentNodeID)
	}
}

func TestBoundWorkerInboundSelfNodeIDNormalizedForSameNodeChildFlows(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, clientWS := th.pairAndDial("Client", auth.RoleClient)

	const boundID = "pgw-worker-self-norm"
	registered := make(chan struct{})
	received := make(chan protocol.Envelope, 8)

	_, stopWorker := dialBoundWorkerOverRealWS(t, th.hub, boundID, func(ctx context.Context, ws *websocket.Conn) {
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: "acpd-local",
			Name:   "Bound Norm Worker",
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
		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, ws, &env); err != nil {
				return
			}
			select {
			case received <- env:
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

	readBound := func(wantType string) protocol.Envelope {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case env := <-received:
				if env.Type == wantType {
					return env
				}
			case <-deadline:
				t.Fatalf("timed out waiting for bound worker %s", wantType)
			}
		}
	}

	selfID := boundID
	remoteID := "node-desktop-remote"

	// 1. session.create: self parentNodeId -> nil, remote parentNodeId preserved.
	titleSelf := "Same-node child"
	createSelf, _ := protocol.NewEnvelope(protocol.TypeSessionCreate, protocol.SessionCreatePayload{
		NodeID:       boundID,
		Title:        &titleSelf,
		ParentNodeID: &selfID,
	})
	createSelf.NodeID = boundID
	writeEnvelope(t, clientWS, createSelf)
	gotCreateSelf, _ := protocol.DecodePayload[protocol.SessionCreatePayload](readBound(protocol.TypeSessionCreate))
	if gotCreateSelf.ParentNodeID != nil {
		t.Fatalf("session.create self parentNodeId = %q, want nil", *gotCreateSelf.ParentNodeID)
	}

	titleRemote := "Remote-parent child"
	createRemote, _ := protocol.NewEnvelope(protocol.TypeSessionCreate, protocol.SessionCreatePayload{
		NodeID:       boundID,
		Title:        &titleRemote,
		ParentNodeID: &remoteID,
	})
	createRemote.NodeID = boundID
	writeEnvelope(t, clientWS, createRemote)
	gotCreateRemote, _ := protocol.DecodePayload[protocol.SessionCreatePayload](readBound(protocol.TypeSessionCreate))
	if gotCreateRemote.ParentNodeID == nil || *gotCreateRemote.ParentNodeID != remoteID {
		t.Fatalf("session.create remote parentNodeId = %v, want %q", gotCreateRemote.ParentNodeID, remoteID)
	}

	// 2. orchestration.send_to_session: self callerNodeId -> nil, remote callerNodeId preserved.
	target := boundID
	dispSelf, _ := protocol.NewEnvelope(protocol.TypeSendToSession, protocol.SessionDispatchPayload{
		CallerNodeID: &selfID,
		TargetNodeID: &target,
		Prompt:       "Run same-node delegated task",
	})
	dispSelf.NodeID = boundID
	writeEnvelope(t, clientWS, dispSelf)
	gotDispSelf, _ := protocol.DecodePayload[protocol.SessionDispatchPayload](readBound(protocol.TypeSendToSession))
	if gotDispSelf.CallerNodeID != nil {
		t.Fatalf("send_to_session self callerNodeId = %q, want nil", *gotDispSelf.CallerNodeID)
	}

	dispRemote, _ := protocol.NewEnvelope(protocol.TypeSendToSession, protocol.SessionDispatchPayload{
		CallerNodeID: &remoteID,
		TargetNodeID: &target,
		Prompt:       "Run remote delegated task",
	})
	dispRemote.NodeID = boundID
	writeEnvelope(t, clientWS, dispRemote)
	gotDispRemote, _ := protocol.DecodePayload[protocol.SessionDispatchPayload](readBound(protocol.TypeSendToSession))
	if gotDispRemote.CallerNodeID == nil || *gotDispRemote.CallerNodeID != remoteID {
		t.Fatalf("send_to_session remote callerNodeId = %v, want %q", gotDispRemote.CallerNodeID, remoteID)
	}

	// 3. session.prompt: self sourceNodeId -> nil, remote sourceNodeId preserved.
	promptSelf, _ := protocol.NewEnvelope(protocol.TypeSessionPrompt, protocol.SessionPromptPayload{
		NodeID:       boundID,
		SessionID:    "sess-1",
		Prompt:       "Same-node prompt",
		SourceNodeID: &selfID,
	})
	promptSelf.NodeID = boundID
	writeEnvelope(t, clientWS, promptSelf)
	gotPromptSelf, _ := protocol.DecodePayload[protocol.SessionPromptPayload](readBound(protocol.TypeSessionPrompt))
	if gotPromptSelf.SourceNodeID != nil {
		t.Fatalf("session.prompt self sourceNodeId = %q, want nil", *gotPromptSelf.SourceNodeID)
	}

	promptRemote, _ := protocol.NewEnvelope(protocol.TypeSessionPrompt, protocol.SessionPromptPayload{
		NodeID:       boundID,
		SessionID:    "sess-1",
		Prompt:       "Remote prompt",
		SourceNodeID: &remoteID,
	})
	promptRemote.NodeID = boundID
	writeEnvelope(t, clientWS, promptRemote)
	gotPromptRemote, _ := protocol.DecodePayload[protocol.SessionPromptPayload](readBound(protocol.TypeSessionPrompt))
	if gotPromptRemote.SourceNodeID == nil || *gotPromptRemote.SourceNodeID != remoteID {
		t.Fatalf("session.prompt remote sourceNodeId = %v, want %q", gotPromptRemote.SourceNodeID, remoteID)
	}
}
