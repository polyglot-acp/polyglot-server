package hub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

type testHarness struct {
	t     *testing.T
	store *auth.Store
	hub   *hub.Hub
	srv   *httptest.Server
}

func newTestHarness(t *testing.T, opts ...hub.Option) *testHarness {
	t.Helper()
	store, err := auth.Open("")
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	h := hub.New(opts...)
	mux := http.NewServeMux()
	mux.Handle("/v1/ws", auth.RequireBearer(store)(http.HandlerFunc(h.ServeWS)))
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		h.Close()
		srv.Close()
	})
	return &testHarness{
		t:     t,
		store: store,
		hub:   h,
		srv:   srv,
	}
}

func (th *testHarness) pairAndDial(name, role string) (auth.DeviceRecord, *websocket.Conn) {
	th.t.Helper()
	return th.pairAndDialForUser(name, role, "")
}

func (th *testHarness) pairAndDialForUser(name, role, userID string) (auth.DeviceRecord, *websocket.Conn) {
	th.t.Helper()
	code, err := th.store.GeneratePairingCodeForUser(5*time.Minute, name, userID)
	if err != nil {
		th.t.Fatalf("GeneratePairingCodeForUser(%s, %s) error = %v", name, userID, err)
	}
	dev, token, err := th.store.RedeemPairingCode(code.Code, name, role)
	if err != nil {
		th.t.Fatalf("RedeemPairingCode(%s) error = %v", name, err)
	}

	wsURL := "ws" + strings.TrimPrefix(th.srv.URL, "http") + "/v1/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + token},
		},
	})
	if err != nil {
		th.t.Fatalf("websocket.Dial(%s) error = %v", name, err)
	}
	th.t.Cleanup(func() {
		_ = ws.CloseNow()
	})
	return dev, ws
}

func writeEnvelope(t *testing.T, ws *websocket.Conn, env protocol.Envelope) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, ws, env); err != nil {
		t.Fatalf("wsjson.Write(%s) error = %v", env.Type, err)
	}
}

func readUntilType(t *testing.T, ws *websocket.Conn, wantType string) protocol.Envelope {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		var env protocol.Envelope
		if err := wsjson.Read(ctx, ws, &env); err != nil {
			t.Fatalf("wsjson.Read(want=%s) error = %v", wantType, err)
		}
		if env.Type == wantType {
			return env
		}
		// Ignore background presence/inventory broadcasts while awaiting a specific frame.
		if env.Type == protocol.TypeNodePresence || env.Type == protocol.TypeNodeInventory {
			continue
		}
		t.Fatalf("unexpected envelope type %q while waiting for %q (payload=%s)", env.Type, wantType, string(env.Payload))
	}
}

func registerNode(t *testing.T, ws *websocket.Conn, nodeID, name string, sessions []protocol.SessionSummary) {
	t.Helper()
	env, err := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:          nodeID,
		Name:            name,
		Kind:            "desktop",
		Platform:        "windows",
		AppVersion:      "0.5.0",
		ProtocolVersion: protocol.ProtocolVersion,
		Projects: []protocol.ProjectSummary{
			{
				ID:          "proj-1",
				RootPath:    "/workspace/polyglot",
				DisplayName: "polyglot",
				IsGitRepo:   true,
				Exists:      true,
				Workspaces: []protocol.WorktreeSummary{
					{Path: "/workspace/polyglot", Kind: "main", DisplayLabel: "main", Exists: true},
				},
			},
		},
		Sessions: sessions,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(node.register) error = %v", err)
	}
	env.NodeID = nodeID
	writeEnvelope(t, ws, env)
	ack := readUntilType(t, ws, protocol.TypeAck)
	if ack.CorrelationID != env.ID {
		t.Fatalf("ack correlationId = %q, want %q", ack.CorrelationID, env.ID)
	}
}

func TestC2CDeltaStreamingAndPromptForwarding(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("Desktop A", auth.RoleDual)
	devB, clientB := th.pairAndDial("Desktop B", auth.RoleClient)

	registerNode(t, nodeA, "node-a", "Desktop A", []protocol.SessionSummary{
		{
			ID:            "sess-1",
			Title:         "Implement Hub",
			WorkspacePath: "/workspace/polyglot",
			HasWorkspace:  true,
			AgentID:       "agy",
			Status:        "running",
		},
	})

	nodes := th.hub.ListNodes()
	if len(nodes) != 1 || nodes[0].NodeID != "node-a" || len(nodes[0].Sessions) != 1 {
		t.Fatalf("unexpected ListNodes(): %+v", nodes)
	}

	// Client B subscribes to (node-a, sess-1).
	subEnv, err := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-a",
		SessionID: "sess-1",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(session.subscribe) error = %v", err)
	}
	subEnv.NodeID = "node-a"
	writeEnvelope(t, clientB, subEnv)
	_ = readUntilType(t, clientB, protocol.TypeAck)

	// Node A receives the subscribe notification so it can begin streaming.
	nodeSub := readUntilType(t, nodeA, protocol.TypeSessionSubscribe)
	subPayload, err := protocol.DecodePayload[protocol.SessionSubscribePayload](nodeSub)
	if err != nil || subPayload.SessionID != "sess-1" {
		t.Fatalf("nodeA received invalid subscribe: %+v err=%v", subPayload, err)
	}

	// Node A streams a 16 ms coalesced transcript delta; Client B receives it.
	deltaEnv, err := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		SessionID:        "sess-1",
		Seq:              1,
		CoalesceWindowMs: 16,
		Ops: []protocol.TranscriptDeltaOp{
			{
				Op:      "text_append",
				EntryID: "entry-42",
				Field:   "text",
				Delta:   "Streaming delta chunk",
			},
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(session.delta) error = %v", err)
	}
	deltaEnv.NodeID = "node-a"
	writeEnvelope(t, nodeA, deltaEnv)

	gotDeltaEnv := readUntilType(t, clientB, protocol.TypeSessionDelta)
	gotDelta, err := protocol.DecodePayload[protocol.SessionDeltaPayload](gotDeltaEnv)
	if err != nil {
		t.Fatalf("DecodePayload(session.delta) error = %v", err)
	}
	if gotDelta.Seq != 1 || len(gotDelta.Ops) != 1 || gotDelta.Ops[0].Delta != "Streaming delta chunk" {
		t.Fatalf("unexpected delta payload: %+v", gotDelta)
	}

	// Client B sends a prompt to Node A; Hub stamps verified sender provenance.
	promptEnv, err := protocol.NewEnvelope(protocol.TypeSessionPrompt, protocol.SessionPromptPayload{
		NodeID:         "node-a",
		SessionID:      "sess-1",
		Prompt:         "Run go test -race ./...",
		SenderDeviceID: "spoofed-device-id",
	})
	if err != nil {
		t.Fatalf("NewEnvelope(session.prompt) error = %v", err)
	}
	promptEnv.NodeID = "node-a"
	writeEnvelope(t, clientB, promptEnv)

	gotPromptEnv := readUntilType(t, nodeA, protocol.TypeSessionPrompt)
	gotPrompt, err := protocol.DecodePayload[protocol.SessionPromptPayload](gotPromptEnv)
	if err != nil {
		t.Fatalf("DecodePayload(session.prompt) error = %v", err)
	}
	if gotPrompt.Prompt != "Run go test -race ./..." {
		t.Fatalf("prompt mismatch: %q", gotPrompt.Prompt)
	}
	if gotPrompt.SenderDeviceID != devB.ID {
		t.Fatalf("SenderDeviceID = %q, want verified %q", gotPrompt.SenderDeviceID, devB.ID)
	}
}

func TestSingleWinnerApprovalArbitration(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("Desktop A", auth.RoleDual)
	devB, clientB := th.pairAndDial("Client B", auth.RoleClient)
	devC, clientC := th.pairAndDial("Client C", auth.RoleClient)

	registerNode(t, nodeA, "node-a", "Desktop A", nil)

	// Both Client B and Client C subscribe to (node-a, sess-approve).
	for _, ws := range []*websocket.Conn{clientB, clientC} {
		subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
			NodeID:    "node-a",
			SessionID: "sess-approve",
			Trigger:   protocol.SubscribeTriggerManual,
		})
		subEnv.NodeID = "node-a"
		writeEnvelope(t, ws, subEnv)
		_ = readUntilType(t, ws, protocol.TypeAck)
		_ = readUntilType(t, nodeA, protocol.TypeSessionSubscribe)
	}

	// Node A emits an approval request.
	cmdPreview := "rm -rf /tmp/test"
	reqEnv, err := protocol.NewEnvelope(protocol.TypeApprovalRequest, protocol.ApprovalRequestPayload{
		ApprovalID: "appr-1",
		NodeID:     "node-a",
		SessionID:  "sess-approve",
		Kind:       "permission",
		ReceivedAt: time.Now().UTC(),
		Permission: &protocol.PendingPermissionPayload{
			Title:          strPtr("run_command"),
			CommandPreview: &cmdPreview,
			Options: []protocol.PermissionOption{
				{OptionID: "allow_once", Name: "Allow once", Kind: "allow_once"},
				{OptionID: "reject_once", Name: "Reject", Kind: "reject_once"},
			},
			ChangedFiles:     json.RawMessage(`[]`),
			Details:          json.RawMessage(`[]`),
			InlineDetail:     json.RawMessage(`[]`),
			HasMoreDetail:    false,
			NextDetailCursor: nil,
			TotalDetailBytes: 0,
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(approval.request) error = %v", err)
	}
	reqEnv.NodeID = "node-a"
	writeEnvelope(t, nodeA, reqEnv)

	// Both Client B and Client C receive the approval request.
	_ = readUntilType(t, clientB, protocol.TypeApprovalRequest)
	_ = readUntilType(t, clientC, protocol.TypeApprovalRequest)

	// Race Client B (allow_once) and Client C (reject_once) simultaneously.
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)

	sendDecision := func(ws *websocket.Conn, optionID string) {
		defer wg.Done()
		<-start
		decEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalDecision, protocol.ApprovalDecisionPayload{
			ApprovalID: "appr-1",
			NodeID:     "node-a",
			SessionID:  "sess-approve",
			Outcome: protocol.ApprovalOutcome{
				Kind:     "permission_selected",
				OptionID: optionID,
			},
		})
		decEnv.NodeID = "node-a"
		writeEnvelope(t, ws, decEnv)
	}

	go sendDecision(clientB, "allow_once")
	go sendDecision(clientC, "reject_once")
	close(start)
	wg.Wait()

	// Owning Node A must receive exactly ONE decision.
	winningNodeEnv := readUntilType(t, nodeA, protocol.TypeApprovalDecision)
	winningDecision, err := protocol.DecodePayload[protocol.ApprovalDecisionPayload](winningNodeEnv)
	if err != nil {
		t.Fatalf("DecodePayload(approval.decision) error = %v", err)
	}
	if winningDecision.DecidedByDeviceID != devB.ID && winningDecision.DecidedByDeviceID != devC.ID {
		t.Fatalf("unexpected winning device ID: %q", winningDecision.DecidedByDeviceID)
	}

	// Both clients must receive approval.resolved with the exact same winner and outcome,
	// and the losing client receives an approval_already_resolved error.
	readClientOutcome := func(ws *websocket.Conn, isWinner bool) protocol.ApprovalResolvedPayload {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var resolved *protocol.ApprovalResolvedPayload
		sawAlreadyResolvedErr := false
		for resolved == nil || (!isWinner && !sawAlreadyResolvedErr) {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, ws, &env); err != nil {
				t.Fatalf("wsjson.Read(client isWinner=%v) error = %v", isWinner, err)
			}
			switch env.Type {
			case protocol.TypeApprovalResolved:
				p, err := protocol.DecodePayload[protocol.ApprovalResolvedPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload(approval.resolved) error = %v", err)
				}
				resolved = &p
			case protocol.TypeError:
				p, err := protocol.DecodePayload[protocol.ErrorPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload(error) error = %v", err)
				}
				if p.Code == "approval_already_resolved" {
					sawAlreadyResolvedErr = true
				}
			}
		}
		return *resolved
	}

	resB := readClientOutcome(clientB, winningDecision.DecidedByDeviceID == devB.ID)
	resC := readClientOutcome(clientC, winningDecision.DecidedByDeviceID == devC.ID)

	if resB.WinnerDeviceID == nil || resC.WinnerDeviceID == nil {
		t.Fatalf("expected WinnerDeviceID on resolved payloads: B=%+v C=%+v", resB, resC)
	}
	if *resB.WinnerDeviceID != winningDecision.DecidedByDeviceID || *resC.WinnerDeviceID != winningDecision.DecidedByDeviceID {
		t.Fatalf("winner mismatch: node=%q clientB=%q clientC=%q",
			winningDecision.DecidedByDeviceID, *resB.WinnerDeviceID, *resC.WinnerDeviceID)
	}
	if resB.Outcome.OptionID != winningDecision.Outcome.OptionID || resC.Outcome.OptionID != winningDecision.Outcome.OptionID {
		t.Fatalf("option mismatch: node=%q clientB=%q clientC=%q",
			winningDecision.Outcome.OptionID, resB.Outcome.OptionID, resC.Outcome.OptionID)
	}
	if th.hub.PendingApprovalCount() != 0 {
		t.Fatalf("PendingApprovalCount() = %d, want 0", th.hub.PendingApprovalCount())
	}

	// Verify no second decision is forwarded to Node A.
	noMoreCtx, cancelNoMore := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelNoMore()
	var extra protocol.Envelope
	if err := wsjson.Read(noMoreCtx, nodeA, &extra); err == nil {
		t.Fatalf("owning node received duplicate decision frame: %+v", extra)
	}
}

func TestNodeDisconnectCleanup(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("Desktop A", auth.RoleDual)
	_, clientB := th.pairAndDial("Client B", auth.RoleClient)

	registerNode(t, nodeA, "node-a", "Desktop A", nil)

	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-a",
		SessionID: "sess-drop",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = "node-a"
	writeEnvelope(t, clientB, subEnv)
	_ = readUntilType(t, clientB, protocol.TypeAck)
	_ = readUntilType(t, nodeA, protocol.TypeSessionSubscribe)

	// Emit a pending approval before abruptly disconnecting Node A.
	reqEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalRequest, protocol.ApprovalRequestPayload{
		ApprovalID: "appr-drop",
		NodeID:     "node-a",
		SessionID:  "sess-drop",
		Kind:       "permission",
		ReceivedAt: time.Now().UTC(),
		Permission: &protocol.PendingPermissionPayload{
			Options: []protocol.PermissionOption{
				{OptionID: "allow_once", Name: "Allow once", Kind: "allow_once"},
			},
			ChangedFiles:     json.RawMessage(`[]`),
			Details:          json.RawMessage(`[]`),
			InlineDetail:     json.RawMessage(`[]`),
			HasMoreDetail:    false,
			NextDetailCursor: nil,
			TotalDetailBytes: 0,
		},
	})
	reqEnv.NodeID = "node-a"
	writeEnvelope(t, nodeA, reqEnv)
	_ = readUntilType(t, clientB, protocol.TypeApprovalRequest)

	if th.hub.PendingApprovalCount() != 1 {
		t.Fatalf("PendingApprovalCount() = %d, want 1", th.hub.PendingApprovalCount())
	}

	// Disconnect Node A.
	_ = nodeA.Close(websocket.StatusNormalClosure, "bye")

	// Client B must receive an immediate approval.resolved cancellation.
	resolvedEnv := readUntilType(t, clientB, protocol.TypeApprovalResolved)
	resolved, err := protocol.DecodePayload[protocol.ApprovalResolvedPayload](resolvedEnv)
	if err != nil {
		t.Fatalf("DecodePayload(approval.resolved) error = %v", err)
	}
	if resolved.ApprovalID != "appr-drop" || resolved.Outcome.Kind != "permission_cancelled" {
		t.Fatalf("unexpected disconnect resolution payload: %+v", resolved)
	}

	// Verify Node A is removed from the registry and no approvals linger.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(th.hub.ListNodes()) == 0 && th.hub.PendingApprovalCount() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected empty node registry and 0 pending approvals, got nodes=%d approvals=%d",
		len(th.hub.ListNodes()), th.hub.PendingApprovalCount())
}

func TestCrossDeviceSessionDispatchAndGuardrails(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("Desktop A", auth.RoleDual)
	_, nodeB := th.pairAndDial("Desktop B", auth.RoleDual)

	registerNode(t, nodeA, "node-a", "Desktop A", nil)
	registerNode(t, nodeB, "node-b", "Desktop B", nil)

	targetNode := "node-b"
	targetSession := "sess-b1"
	callerSession := "sess-a1"

	// Valid cross-device dispatch routes from Node A -> Node B with callerNodeId stamped.
	dispatchEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDispatch, protocol.SessionDispatchPayload{
		TargetNodeID:    &targetNode,
		SessionID:       &targetSession,
		CallerSessionID: &callerSession,
		Prompt:          "Run integration tests on Linux node",
		DelegationChain: []string{"sess-a1"},
	})
	dispatchEnv.NodeID = targetNode
	writeEnvelope(t, nodeA, dispatchEnv)

	gotEnv := readUntilType(t, nodeB, protocol.TypeSessionDispatch)
	gotPayload, err := protocol.DecodePayload[protocol.SessionDispatchPayload](gotEnv)
	if err != nil {
		t.Fatalf("DecodePayload(session.dispatch) error = %v", err)
	}
	if gotPayload.CallerNodeID == nil || *gotPayload.CallerNodeID != "node-a" {
		t.Fatalf("CallerNodeID = %v, want node-a", gotPayload.CallerNodeID)
	}
	if gotPayload.Prompt != "Run integration tests on Linux node" {
		t.Fatalf("Prompt = %q", gotPayload.Prompt)
	}

	// Cycle detection rejects dispatching back into an ancestor session.
	cyclicSession := "sess-a1"
	cycleEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDispatch, protocol.SessionDispatchPayload{
		TargetNodeID:    &targetNode,
		SessionID:       &cyclicSession,
		Prompt:          "Loop back",
		DelegationChain: []string{"sess-a1", "sess-b1"},
	})
	writeEnvelope(t, nodeA, cycleEnv)
	errEnv := readUntilType(t, nodeA, protocol.TypeError)
	errPayload, err := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
	if err != nil || errPayload.Code != "cycle_detected" {
		t.Fatalf("expected cycle_detected error, got %+v err=%v", errPayload, err)
	}

	// Max delegation depth guardrail rejects chains >= DefaultMaxDelegationDepth.
	deepEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDispatch, protocol.SessionDispatchPayload{
		TargetNodeID:    &targetNode,
		Prompt:          "Too deep",
		DelegationChain: []string{"s1", "s2", "s3", "s4", "s5"},
	})
	writeEnvelope(t, nodeA, deepEnv)
	depthErrEnv := readUntilType(t, nodeA, protocol.TypeError)
	depthErr, err := protocol.DecodePayload[protocol.ErrorPayload](depthErrEnv)
	if err != nil || depthErr.Code != "max_depth_exceeded" {
		t.Fatalf("expected max_depth_exceeded error, got %+v err=%v", depthErr, err)
	}
}

func TestRemoteSessionCreateAndConfigSetRouting(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("Desktop A", auth.RoleDual)
	_, clientB := th.pairAndDial("Desktop B", auth.RoleDual)

	registerNode(t, nodeA, "node-a", "Desktop A", nil)

	// 1. Client B sends session.create targeting node-a.
	title := "Created From B"
	createEnv, _ := protocol.NewEnvelope(protocol.TypeSessionCreate, protocol.SessionCreatePayload{
		NodeID: "node-a",
		Title:  &title,
	})
	createEnv.NodeID = "node-a"
	writeEnvelope(t, clientB, createEnv)

	fwdCreate := readUntilType(t, nodeA, protocol.TypeSessionCreate)
	if fwdCreate.CorrelationID != createEnv.ID {
		t.Fatalf("forwarded correlationId = %q, want %q", fwdCreate.CorrelationID, createEnv.ID)
	}
	gotCreate, err := protocol.DecodePayload[protocol.SessionCreatePayload](fwdCreate)
	if err != nil || gotCreate.Title == nil || *gotCreate.Title != "Created From B" {
		t.Fatalf("unexpected forwarded session.create payload: %+v err=%v", gotCreate, err)
	}

	// Node A replies with correlated ack containing the created SessionSummary.
	ackEnv, _ := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{
		OK:     true,
		Detail: "session_created",
		Session: &protocol.SessionSummary{
			ID:      "sess-new-1",
			NodeID:  "node-a",
			Title:   "Created From B",
			AgentID: "agy",
			Status:  "idle",
		},
	})
	ackEnv.CorrelationID = fwdCreate.CorrelationID
	ackEnv.NodeID = "node-a"
	writeEnvelope(t, nodeA, ackEnv)

	gotAck := readUntilType(t, clientB, protocol.TypeAck)
	if gotAck.CorrelationID != createEnv.ID {
		t.Fatalf("ack correlationId = %q, want %q", gotAck.CorrelationID, createEnv.ID)
	}
	ackPayload, err := protocol.DecodePayload[protocol.AckPayload](gotAck)
	if err != nil || !ackPayload.OK || ackPayload.Session == nil || ackPayload.Session.ID != "sess-new-1" {
		t.Fatalf("unexpected ack payload: %+v err=%v", ackPayload, err)
	}

	// 2. Client B sends session.config.set targeting node-a.
	cfgEnv, _ := protocol.NewEnvelope(protocol.TypeSessionConfigSet, protocol.SessionConfigSetPayload{
		NodeID:    "node-a",
		SessionID: "sess-new-1",
		ConfigID:  "model",
		Value:     "gemini-4-neon",
	})
	cfgEnv.NodeID = "node-a"
	writeEnvelope(t, clientB, cfgEnv)

	fwdCfg := readUntilType(t, nodeA, protocol.TypeSessionConfigSet)
	gotCfg, err := protocol.DecodePayload[protocol.SessionConfigSetPayload](fwdCfg)
	if err != nil || gotCfg.SessionID != "sess-new-1" || gotCfg.ConfigID != "model" || gotCfg.Value != "gemini-4-neon" {
		t.Fatalf("unexpected forwarded session.config.set payload: %+v err=%v", gotCfg, err)
	}
	cfgAck := protocol.NewAckEnvelope(fwdCfg.CorrelationID, "node-a", "config_updated")
	writeEnvelope(t, nodeA, cfgAck)

	gotCfgAck := readUntilType(t, clientB, protocol.TypeAck)
	if gotCfgAck.CorrelationID != cfgEnv.ID {
		t.Fatalf("config ack correlationId = %q, want %q", gotCfgAck.CorrelationID, cfgEnv.ID)
	}
}

func TestRemoteShellSkillsAndFilePreviewRouting(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("Desktop A", auth.RoleDual)
	_, clientB := th.pairAndDial("Desktop B", auth.RoleDual)

	registerNode(t, nodeA, "node-a", "Desktop A", nil)

	// 1. session.shell
	shellEnv, _ := protocol.NewEnvelope(protocol.TypeSessionShell, protocol.SessionShellPayload{
		NodeID:          "node-a",
		SessionID:       "sess-1",
		Command:         "uname -a",
		SharedWithAgent: true,
	})
	shellEnv.NodeID = "node-a"
	writeEnvelope(t, clientB, shellEnv)
	fwdShell := readUntilType(t, nodeA, protocol.TypeSessionShell)
	gotShell, err := protocol.DecodePayload[protocol.SessionShellPayload](fwdShell)
	if err != nil || gotShell.Command != "uname -a" || !gotShell.SharedWithAgent {
		t.Fatalf("unexpected session.shell: %+v err=%v", gotShell, err)
	}
	writeEnvelope(t, nodeA, protocol.NewAckEnvelope(fwdShell.CorrelationID, "node-a", "shell_completed"))
	if ack := readUntilType(t, clientB, protocol.TypeAck); ack.CorrelationID != shellEnv.ID {
		t.Fatalf("shell ack corr = %q, want %q", ack.CorrelationID, shellEnv.ID)
	}

	// 2. shell.highlight & shell.complete
	hlEnv, _ := protocol.NewEnvelope(protocol.TypeShellHighlight, protocol.ShellHighlightPayload{
		NodeID:  "node-a",
		Command: "git status",
	})
	writeEnvelope(t, clientB, hlEnv)
	fwdHl := readUntilType(t, nodeA, protocol.TypeShellHighlight)
	hlAck, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":        true,
		"shellName": "zsh",
		"platform":  "macos",
		"spans":     []map[string]any{{"start": 0, "end": 3, "fg": "green"}},
	})
	hlAck.CorrelationID = fwdHl.CorrelationID
	writeEnvelope(t, nodeA, hlAck)
	gotHlAck := readUntilType(t, clientB, protocol.TypeAck)
	if gotHlAck.CorrelationID != hlEnv.ID {
		t.Fatalf("highlight ack corr = %q, want %q", gotHlAck.CorrelationID, hlEnv.ID)
	}

	compEnv, _ := protocol.NewEnvelope(protocol.TypeShellComplete, protocol.ShellCompletePayload{
		NodeID:       "node-a",
		Command:      "cat READ",
		CursorOffset: 8,
	})
	writeEnvelope(t, clientB, compEnv)
	fwdComp := readUntilType(t, nodeA, protocol.TypeShellComplete)
	compAck, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":           true,
		"replaceStart": 4,
		"replaceEnd":   8,
		"items":        []map[string]any{{"insertText": "README.md", "displayLabel": "README.md", "kind": "file"}},
	})
	compAck.CorrelationID = fwdComp.CorrelationID
	writeEnvelope(t, nodeA, compAck)
	if gotComp := readUntilType(t, clientB, protocol.TypeAck); gotComp.CorrelationID != compEnv.ID {
		t.Fatalf("complete ack corr = %q, want %q", gotComp.CorrelationID, compEnv.ID)
	}

	// 3. node.skills.list
	skillsEnv, _ := protocol.NewEnvelope(protocol.TypeNodeSkillsList, protocol.NodeSkillsListPayload{
		NodeID: "node-a",
	})
	writeEnvelope(t, clientB, skillsEnv)
	fwdSkills := readUntilType(t, nodeA, protocol.TypeNodeSkillsList)
	skillsAck, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":     true,
		"skills": []map[string]any{{"slug": "deploy-prod", "name": "Deploy Prod", "description": "Remote deploy"}},
	})
	skillsAck.CorrelationID = fwdSkills.CorrelationID
	writeEnvelope(t, nodeA, skillsAck)
	if gotSkills := readUntilType(t, clientB, protocol.TypeAck); gotSkills.CorrelationID != skillsEnv.ID {
		t.Fatalf("skills ack corr = %q, want %q", gotSkills.CorrelationID, skillsEnv.ID)
	}

	// 4. node.file.read & node.file.write
	readEnv, _ := protocol.NewEnvelope(protocol.TypeNodeFileRead, protocol.NodeFileReadPayload{
		NodeID: "node-a",
		Path:   "README.md",
	})
	writeEnvelope(t, clientB, readEnv)
	fwdRead := readUntilType(t, nodeA, protocol.TypeNodeFileRead)
	readAck, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok": true,
		"file": map[string]any{
			"path":     "README.md",
			"exists":   true,
			"isBinary": false,
			"mimeType": "text/markdown",
			"text":     "# Hello Remote",
		},
	})
	readAck.CorrelationID = fwdRead.CorrelationID
	writeEnvelope(t, nodeA, readAck)
	if gotRead := readUntilType(t, clientB, protocol.TypeAck); gotRead.CorrelationID != readEnv.ID {
		t.Fatalf("file.read ack corr = %q, want %q", gotRead.CorrelationID, readEnv.ID)
	}

	writeEnv, _ := protocol.NewEnvelope(protocol.TypeNodeFileWrite, protocol.NodeFileWritePayload{
		NodeID: "node-a",
		Path:   "README.md",
		Text:   "# Updated Remote",
	})
	writeEnvelope(t, clientB, writeEnv)
	fwdWrite := readUntilType(t, nodeA, protocol.TypeNodeFileWrite)
	writeEnvelope(t, nodeA, protocol.NewAckEnvelope(fwdWrite.CorrelationID, "node-a", "file_written"))
	if gotWrite := readUntilType(t, clientB, protocol.TypeAck); gotWrite.CorrelationID != writeEnv.ID {
		t.Fatalf("file.write ack corr = %q, want %q", gotWrite.CorrelationID, writeEnv.ID)
	}

	// 4b. node.mcp.call generic remote Polyglot MCP proxy
	mcpEnv, _ := protocol.NewEnvelope(protocol.TypeNodeMcpCall, protocol.NodeMcpCallPayload{
		NodeID:   "node-a",
		ToolName: "polyglot_read_session",
		Args:     map[string]any{"id": "sess-1"},
	})
	writeEnvelope(t, clientB, mcpEnv)
	fwdMcp := readUntilType(t, nodeA, protocol.TypeNodeMcpCall)
	mcpAck, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":         true,
		"statusCode": 200,
		"body":       map[string]any{"ok": true, "session": map[string]any{"id": "sess-1"}},
	})
	mcpAck.CorrelationID = fwdMcp.CorrelationID
	writeEnvelope(t, nodeA, mcpAck)
	if gotMcp := readUntilType(t, clientB, protocol.TypeAck); gotMcp.CorrelationID != mcpEnv.ID {
		t.Fatalf("node.mcp.call ack corr = %q, want %q", gotMcp.CorrelationID, mcpEnv.ID)
	}

	// 5. Offline node returns structured node_offline error.
	offlineEnv, _ := protocol.NewEnvelope(protocol.TypeNodeFileRead, protocol.NodeFileReadPayload{
		NodeID: "node-missing",
		Path:   "README.md",
	})
	writeEnvelope(t, clientB, offlineEnv)
	errEnv := readUntilType(t, clientB, protocol.TypeError)
	errPayload, err := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
	if err != nil || errPayload.Code != "node_offline" {
		t.Fatalf("expected node_offline error, got %+v err=%v", errPayload, err)
	}
}

func TestDevLatencyInjection(t *testing.T) {
	t.Parallel()
	th := newTestHarness(t, hub.WithDevLatency(100*time.Millisecond))
	_, nodeA := th.pairAndDial("NodeA", "dual")
	_, clientB := th.pairAndDial("ClientB", "client")

	reg, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:   "node-lat",
		Name:     "Node Lat",
		Kind:     "desktop",
		Platform: "macos",
	})
	writeEnvelope(t, nodeA, reg)
	_ = readUntilType(t, nodeA, protocol.TypeAck)

	start := time.Now()
	hlEnv, _ := protocol.NewEnvelope(protocol.TypeShellHighlight, protocol.ShellHighlightPayload{
		NodeID:  "node-lat",
		Command: "git status",
	})
	writeEnvelope(t, clientB, hlEnv)
	fwd := readUntilType(t, nodeA, protocol.TypeShellHighlight)
	ack, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{"ok": true, "spans": []any{}})
	ack.CorrelationID = fwd.CorrelationID
	writeEnvelope(t, nodeA, ack)
	got := readUntilType(t, clientB, protocol.TypeAck)
	elapsed := time.Since(start)
	if got.CorrelationID != hlEnv.ID {
		t.Fatalf("ack corr = %q, want %q", got.CorrelationID, hlEnv.ID)
	}
	if elapsed < 75*time.Millisecond {
		t.Fatalf("expected synthetic RTT >= 75ms, got %v", elapsed)
	}
}

type blockingPingTransport struct {
	readCh  chan protocol.Envelope
	pingCh  chan struct{}
	closed  chan struct{}
	closeMu sync.Mutex
	isClose bool
}

func newBlockingPingTransport() *blockingPingTransport {
	return &blockingPingTransport{
		readCh: make(chan protocol.Envelope, 4),
		pingCh: make(chan struct{}, 4),
		closed: make(chan struct{}),
	}
}

func (b *blockingPingTransport) ReadEnvelope(ctx context.Context) (protocol.Envelope, error) {
	select {
	case <-ctx.Done():
		return protocol.Envelope{}, ctx.Err()
	case <-b.closed:
		return protocol.Envelope{}, context.Canceled
	case env := <-b.readCh:
		return env, nil
	}
}

func (b *blockingPingTransport) WriteEnvelope(_ context.Context, _ protocol.Envelope) error {
	return nil
}

func (b *blockingPingTransport) Ping(ctx context.Context) error {
	select {
	case b.pingCh <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

func (b *blockingPingTransport) Close(_ string) error {
	b.closeMu.Lock()
	defer b.closeMu.Unlock()
	if !b.isClose {
		b.isClose = true
		close(b.closed)
	}
	return nil
}

func TestHubKeepaliveKeepsHealthyPeerAlive(t *testing.T) {
	t.Parallel()
	th := newTestHarness(t, hub.WithKeepalive(40*time.Millisecond, 250*time.Millisecond))
	_, nodeWS := th.pairAndDial("NodeKeepalive", "dual")

	registerNode(t, nodeWS, "node-ka", "Keepalive Node", nil)

	// Keep the client read loop active (coder/websocket processes Ping/Pong inside Read).
	readerErr := make(chan error, 1)
	hbReplies := make(chan protocol.Envelope, 4)
	readCtx, stopReader := context.WithCancel(context.Background())
	defer stopReader()
	go func() {
		for {
			var env protocol.Envelope
			if err := wsjson.Read(readCtx, nodeWS, &env); err != nil {
				readerErr <- err
				return
			}
			if env.Type == protocol.TypeNodeHeartbeat {
				hbReplies <- env
			}
		}
	}()

	// Wait across multiple 40ms ping intervals — healthy peer must stay registered & responsive.
	time.Sleep(160 * time.Millisecond)

	hb, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{
		NodeID: "node-ka",
		Status: "online",
	})
	writeEnvelope(t, nodeWS, hb)

	select {
	case reply := <-hbReplies:
		if reply.CorrelationID != hb.ID {
			t.Fatalf("heartbeat reply correlationId = %q, want %q", reply.CorrelationID, hb.ID)
		}
	case err := <-readerErr:
		t.Fatalf("healthy peer disconnected prematurely during keepalive: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for heartbeat reply")
	}

	if _, online := th.hub.FindNode("node-ka"); !online {
		t.Fatal("expected node-ka to remain online across keepalive cycles")
	}
}

func TestHubKeepaliveEvictsUnresponsivePeer(t *testing.T) {
	t.Parallel()
	h := hub.New(hub.WithKeepalive(25*time.Millisecond, 40*time.Millisecond))
	defer h.Close()

	tr := newBlockingPingTransport()
	regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
		NodeID:   "node-zombie",
		Name:     "Zombie Desktop",
		Kind:     "desktop",
		Platform: "windows",
	})
	tr.readCh <- regEnv

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeTransport(context.Background(), tr, auth.DeviceRecord{
			ID:   "dev_zombie",
			Name: "Zombie Desktop",
			Role: auth.RoleDual,
		})
	}()

	select {
	case <-tr.pingCh:
	case <-time.After(1 * time.Second):
		t.Fatal("expected Hub keepalive loop to issue Ping")
	}

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("expected unresponsive peer to be evicted after keepalive timeout")
	}

	if _, online := h.FindNode("node-zombie"); online {
		t.Fatal("expected zombie node to be unregistered after keepalive timeout")
	}
}

func TestHubSessionSwitchProviderForwarding(t *testing.T) {
	t.Parallel()
	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("DesktopSwitch", "dual")
	_, clientWS := th.pairAndDial("WebSwitch", "client")

	registerNode(t, nodeWS, "node-switch", "DesktopSwitch", []protocol.SessionSummary{
		{ID: "sess-1", Title: "Handoff Thread", AgentID: "codex", Status: "idle"},
	})
	_ = readUntilType(t, clientWS, protocol.TypeNodePresence)

	modelID := "claude-sonnet-4-6"
	reqEnv, err := protocol.NewEnvelope(protocol.TypeSessionSwitchProvider, protocol.SessionSwitchProviderPayload{
		NodeID:        "node-switch",
		SessionID:     "sess-1",
		TargetAgentID: "claude-code",
		TargetModelID: &modelID,
	})
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	writeEnvelope(t, clientWS, reqEnv)

	fwd := readUntilType(t, nodeWS, protocol.TypeSessionSwitchProvider)
	if fwd.CorrelationID != reqEnv.ID {
		t.Fatalf("forwarded correlationId = %q, want %q", fwd.CorrelationID, reqEnv.ID)
	}
	fwdPayload, err := protocol.DecodePayload[protocol.SessionSwitchProviderPayload](fwd)
	if err != nil {
		t.Fatalf("decode forwarded payload: %v", err)
	}
	if fwdPayload.SessionID != "sess-1" || fwdPayload.TargetAgentID != "claude-code" {
		t.Fatalf("unexpected forwarded payload: %+v", fwdPayload)
	}
	if fwdPayload.TargetModelID == nil || *fwdPayload.TargetModelID != modelID {
		t.Fatalf("expected targetModelId %q, got %v", modelID, fwdPayload.TargetModelID)
	}

	ack, err := protocol.NewEnvelope(protocol.TypeAck, protocol.AckPayload{
		OK:     true,
		Detail: "provider_switched",
		Session: &protocol.SessionSummary{
			ID:      "sess-1",
			Title:   "Handoff Thread",
			AgentID: "claude-code",
			Status:  "idle",
		},
	})
	if err != nil {
		t.Fatalf("NewEnvelope ack: %v", err)
	}
	ack.CorrelationID = fwd.CorrelationID
	writeEnvelope(t, nodeWS, ack)

	got := readUntilType(t, clientWS, protocol.TypeAck)
	if got.CorrelationID != reqEnv.ID {
		t.Fatalf("ack correlationId = %q, want %q", got.CorrelationID, reqEnv.ID)
	}
	ackPayload, err := protocol.DecodePayload[protocol.AckPayload](got)
	if err != nil {
		t.Fatalf("decode ack payload: %v", err)
	}
	if !ackPayload.OK || ackPayload.Session == nil || ackPayload.Session.AgentID != "claude-code" {
		t.Fatalf("unexpected ack payload: %+v", ackPayload)
	}

	// Missing targetAgentId must return invalid_payload error directly to caller.
	badEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSwitchProvider, protocol.SessionSwitchProviderPayload{
		NodeID:    "node-switch",
		SessionID: "sess-1",
	})
	writeEnvelope(t, clientWS, badEnv)
	errReply := readUntilType(t, clientWS, protocol.TypeError)
	if errReply.CorrelationID != badEnv.ID {
		t.Fatalf("error correlationId = %q, want %q", errReply.CorrelationID, badEnv.ID)
	}
}

func TestSnapshotPendingApprovalIDsPrunesStaleAndRetainsActiveForRemoteDecision(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("MacBook", auth.RoleDual)
	devB, clientB := th.pairAndDial("Web Client", auth.RoleClient)

	registerNode(t, nodeA, "node-mac", "MacBook", nil)

	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-mac",
		SessionID: "sess-push",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = "node-mac"
	writeEnvelope(t, clientB, subEnv)
	_ = readUntilType(t, clientB, protocol.TypeAck)
	_ = readUntilType(t, nodeA, protocol.TypeSessionSubscribe)

	// Node emits two decoupled approval.requested frames (ADR 0007): one stays active, one becomes stale.
	cmdPreview := "git push origin main"
	for _, apprID := range []string{"appr-snap-1", "appr-stale-2"} {
		reqEnv, err := protocol.NewEnvelope(protocol.TypeApprovalRequested, protocol.ApprovalRequestPayload{
			ApprovalID: apprID,
			NodeID:     "node-mac",
			SessionID:  "sess-push",
			Kind:       "permission",
			ReceivedAt: time.Now().UTC(),
			Permission: &protocol.PendingPermissionPayload{
				CommandPreview: &cmdPreview,
				Options: []protocol.PermissionOption{
					{OptionID: "allow_once", Name: "Allow", Kind: "allow_once"},
					{OptionID: "reject_once", Name: "Deny", Kind: "reject_once"},
				},
				ChangedFiles:     json.RawMessage(`[]`),
				Details:          json.RawMessage(`[]`),
				InlineDetail:     json.RawMessage(`[]`),
				HasMoreDetail:    false,
				NextDetailCursor: nil,
				TotalDetailBytes: 0,
			},
		})
		if err != nil {
			t.Fatalf("NewEnvelope(approval.requested): %v", err)
		}
		reqEnv.NodeID = "node-mac"
		writeEnvelope(t, nodeA, reqEnv)
		_ = readUntilType(t, clientB, protocol.TypeApprovalRequested)
	}
	if th.hub.PendingApprovalCount() != 2 {
		t.Fatalf("PendingApprovalCount() before snapshot = %d, want 2", th.hub.PendingApprovalCount())
	}

	// Node sends authoritative ADR 0007 session.snapshot carrying only pendingApprovalIds: ["appr-snap-1"].
	// Hub must prune appr-stale-2 while keeping appr-snap-1 active for remote decision.
	snapEnv, err := protocol.NewEnvelope(protocol.TypeSessionSnapshot, map[string]any{
		"header": map[string]any{
			"id":            "sess-push",
			"nodeId":        "node-mac",
			"title":         "Push Session",
			"workspacePath": "/repo",
			"hasWorkspace":  true,
			"agentId":       "agy",
			"pinned":        false,
			"status":        "needs_permission",
			"entryCount":    0,
		},
		"seq":                7,
		"entries":            []any{},
		"totalEntryCount":    0,
		"hasMoreBefore":      false,
		"nextBeforeCursor":   nil,
		"pendingApprovalIds": []string{"appr-snap-1"},
	})
	if err != nil {
		t.Fatalf("NewEnvelope(session.snapshot): %v", err)
	}
	snapEnv.NodeID = "node-mac"
	writeEnvelope(t, nodeA, snapEnv)

	_ = readUntilType(t, clientB, protocol.TypeSessionSnapshot)
	if th.hub.PendingApprovalCount() != 1 {
		t.Fatalf("PendingApprovalCount() after snapshot = %d, want 1", th.hub.PendingApprovalCount())
	}

	// Client B decides the snapshot-hydrated approval.
	decEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalDecide, protocol.ApprovalDecisionPayload{
		ApprovalID: "appr-snap-1",
		NodeID:     "node-mac",
		SessionID:  "sess-push",
		Outcome: protocol.ApprovalOutcome{
			Kind:     "permission_selected",
			OptionID: "allow_once",
		},
	})
	decEnv.NodeID = "node-mac"
	writeEnvelope(t, clientB, decEnv)

	// Node receives approval.decide and Client B receives approval.resolved.
	nodeDecEnv := readUntilType(t, nodeA, protocol.TypeApprovalDecide)
	nodeDec, err := protocol.DecodePayload[protocol.ApprovalDecisionPayload](nodeDecEnv)
	if err != nil {
		t.Fatalf("DecodePayload(approval.decide): %v", err)
	}
	if nodeDec.ApprovalID != "appr-snap-1" || nodeDec.DecidedByDeviceID != devB.ID || nodeDec.Outcome.OptionID != "allow_once" {
		t.Fatalf("unexpected node decision: %+v", nodeDec)
	}

	resolvedEnv := readUntilType(t, clientB, protocol.TypeApprovalResolved)
	resolved, err := protocol.DecodePayload[protocol.ApprovalResolvedPayload](resolvedEnv)
	if err != nil {
		t.Fatalf("DecodePayload(approval.resolved): %v", err)
	}
	if resolved.ApprovalID != "appr-snap-1" || resolved.Outcome.OptionID != "allow_once" {
		t.Fatalf("unexpected resolved payload: %+v", resolved)
	}
	if th.hub.PendingApprovalCount() != 0 {
		t.Fatalf("PendingApprovalCount() after decide = %d, want 0", th.hub.PendingApprovalCount())
	}

	// Duplicate decision for the already-resolved approval must fail cleanly at Hub.
	dupEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalDecide, protocol.ApprovalDecisionPayload{
		ApprovalID: "appr-snap-1",
		NodeID:     "node-mac",
		SessionID:  "sess-push",
		Outcome:    protocol.ApprovalOutcome{Kind: "permission_selected", OptionID: "allow_once"},
	})
	dupEnv.NodeID = "node-mac"
	writeEnvelope(t, clientB, dupEnv)
	errEnv := readUntilType(t, clientB, protocol.TypeError)
	errPayload, _ := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
	if errPayload.Code != "approval_already_resolved" {
		t.Fatalf("duplicate decision error code = %q, want approval_already_resolved", errPayload.Code)
	}
}

func TestNodeLocalApprovalResolvedBroadcastsAndClearsHub(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("MacBook", auth.RoleDual)
	_, clientB := th.pairAndDial("Windows Client", auth.RoleClient)

	registerNode(t, nodeA, "node-local-res", "MacBook", nil)

	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-local-res",
		SessionID: "sess-local",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = "node-local-res"
	writeEnvelope(t, clientB, subEnv)
	_ = readUntilType(t, clientB, protocol.TypeAck)
	_ = readUntilType(t, nodeA, protocol.TypeSessionSubscribe)

	reqEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalRequested, protocol.ApprovalRequestPayload{
		ApprovalID: "appr-local-1",
		NodeID:     "node-local-res",
		SessionID:  "sess-local",
		Kind:       "permission",
		ReceivedAt: time.Now().UTC(),
		Permission: &protocol.PendingPermissionPayload{
			Options: []protocol.PermissionOption{
				{OptionID: "allow_once", Name: "Allow", Kind: "allow_once"},
			},
			ChangedFiles:     json.RawMessage(`[]`),
			Details:          json.RawMessage(`[]`),
			InlineDetail:     json.RawMessage(`[]`),
			HasMoreDetail:    false,
			NextDetailCursor: nil,
			TotalDetailBytes: 0,
		},
	})
	reqEnv.NodeID = "node-local-res"
	writeEnvelope(t, nodeA, reqEnv)
	_ = readUntilType(t, clientB, protocol.TypeApprovalRequested)

	// User resolves the approval directly on MacBook -> Node emits approval.resolved.
	resEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalResolved, protocol.ApprovalResolvedPayload{
		ApprovalID: "appr-local-1",
		NodeID:     "node-local-res",
		SessionID:  "sess-local",
		ResolvedAt: time.Now().UTC(),
		Outcome:    protocol.ApprovalOutcome{Kind: "permission_selected", OptionID: "allow_once"},
	})
	resEnv.NodeID = "node-local-res"
	writeEnvelope(t, nodeA, resEnv)

	clientRes := readUntilType(t, clientB, protocol.TypeApprovalResolved)
	p, err := protocol.DecodePayload[protocol.ApprovalResolvedPayload](clientRes)
	if err != nil {
		t.Fatalf("DecodePayload(approval.resolved): %v", err)
	}
	if p.ApprovalID != "appr-local-1" || p.Outcome.OptionID != "allow_once" {
		t.Fatalf("unexpected broadcast approval.resolved: %+v", p)
	}
	if th.hub.PendingApprovalCount() != 0 {
		t.Fatalf("PendingApprovalCount() = %d, want 0", th.hub.PendingApprovalCount())
	}

	// Node must NOT receive an unsupported_type error.
	noErrCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	var unexpected protocol.Envelope
	if err := wsjson.Read(noErrCtx, nodeA, &unexpected); err == nil {
		t.Fatalf("expected no error frame to nodeA, got: %+v", unexpected)
	}
}

func TestApprovalDecisionPassthroughFallbackAfterHubColdStart(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("MacBook", auth.RoleDual)
	_, clientB := th.pairAndDial("Web Client", auth.RoleClient)

	registerNode(t, nodeA, "node-cold", "MacBook", nil)

	// Client sends approval.decide for an approval Hub hasn't cached (e.g. Hub restarted).
	decEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalDecide, protocol.ApprovalDecisionPayload{
		ApprovalID: "appr-cold-1",
		NodeID:     "node-cold",
		SessionID:  "sess-cold",
		Outcome:    protocol.ApprovalOutcome{Kind: "permission_selected", OptionID: "allow_once"},
	})
	decEnv.NodeID = "node-cold"
	writeEnvelope(t, clientB, decEnv)

	// Hub delegates to online owning Node.
	fwd := readUntilType(t, nodeA, protocol.TypeApprovalDecide)
	if fwd.CorrelationID != decEnv.ID {
		t.Fatalf("forwarded correlationId = %q, want %q", fwd.CorrelationID, decEnv.ID)
	}

	// Node resolves and emits approval.resolved with matching correlationId.
	resEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalResolved, protocol.ApprovalResolvedPayload{
		ApprovalID: "appr-cold-1",
		NodeID:     "node-cold",
		SessionID:  "sess-cold",
		ResolvedAt: time.Now().UTC(),
		Outcome:    protocol.ApprovalOutcome{Kind: "permission_selected", OptionID: "allow_once"},
	})
	resEnv.NodeID = "node-cold"
	resEnv.CorrelationID = fwd.CorrelationID
	writeEnvelope(t, nodeA, resEnv)

	got := readUntilType(t, clientB, protocol.TypeApprovalResolved)
	p, err := protocol.DecodePayload[protocol.ApprovalResolvedPayload](got)
	if err != nil {
		t.Fatalf("DecodePayload(approval.resolved): %v", err)
	}
	if p.ApprovalID != "appr-cold-1" {
		t.Fatalf("unexpected approvalId: %q", p.ApprovalID)
	}
}

func TestPromptQueueControlAndElicitationApprovalForwarding(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("MacBook", auth.RoleDual)
	_, clientWS := th.pairAndDial("Windows Client", auth.RoleClient)

	registerNode(t, nodeWS, "node-q", "MacBook", nil)

	// 1. prompt.queue.control forwards correlated RPC to target node and relays ack back.
	itemID := "q_42"
	qEnv, err := protocol.NewEnvelope(protocol.TypePromptQueueControl, protocol.PromptQueueControlPayload{
		NodeID:    "node-q",
		SessionID: "sess-q",
		Action:    "remove",
		ItemID:    &itemID,
	})
	if err != nil {
		t.Fatalf("NewEnvelope(prompt.queue.control): %v", err)
	}
	qEnv.NodeID = "node-q"
	writeEnvelope(t, clientWS, qEnv)

	fwd := readUntilType(t, nodeWS, protocol.TypePromptQueueControl)
	if fwd.CorrelationID != qEnv.ID {
		t.Fatalf("forwarded correlationId = %q, want %q", fwd.CorrelationID, qEnv.ID)
	}
	fwdPayload, err := protocol.DecodePayload[protocol.PromptQueueControlPayload](fwd)
	if err != nil {
		t.Fatalf("DecodePayload(prompt.queue.control): %v", err)
	}
	if fwdPayload.SessionID != "sess-q" || fwdPayload.Action != "remove" || fwdPayload.ItemID == nil || *fwdPayload.ItemID != "q_42" {
		t.Fatalf("unexpected forwarded prompt.queue.control payload: %+v", fwdPayload)
	}

	ackEnv := protocol.NewAckEnvelope(fwd.CorrelationID, "node-q", "queue_updated")
	writeEnvelope(t, nodeWS, ackEnv)
	gotAck := readUntilType(t, clientWS, protocol.TypeAck)
	if gotAck.CorrelationID != qEnv.ID {
		t.Fatalf("ack correlationId = %q, want %q", gotAck.CorrelationID, qEnv.ID)
	}

	// Missing action must return invalid_payload directly to caller.
	badEnv, _ := protocol.NewEnvelope(protocol.TypePromptQueueControl, protocol.PromptQueueControlPayload{
		NodeID:    "node-q",
		SessionID: "sess-q",
	})
	writeEnvelope(t, clientWS, badEnv)
	errReply := readUntilType(t, clientWS, protocol.TypeError)
	if errReply.CorrelationID != badEnv.ID {
		t.Fatalf("error correlationId = %q, want %q", errReply.CorrelationID, badEnv.ID)
	}

	// 2. Question (elicitation) approval delivered via decoupled approval.requested preserves content on approval.decide.
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-q",
		SessionID: "sess-q",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = "node-q"
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	qReqEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalRequested, map[string]any{
		"approvalId": "appr-q-1",
		"nodeId":     "node-q",
		"sessionId":  "sess-q",
		"kind":       "question",
		"receivedAt": time.Now().UTC().Format(time.RFC3339),
		"question": map[string]any{
			"id":        "q-1",
			"mode":      "elicitation_form",
			"message":   "Choose deploy target",
			"questions": []any{},
		},
	})
	qReqEnv.NodeID = "node-q"
	writeEnvelope(t, nodeWS, qReqEnv)
	_ = readUntilType(t, clientWS, protocol.TypeApprovalRequested)

	snapEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, map[string]any{
		"header": map[string]any{
			"id":            "sess-q",
			"nodeId":        "node-q",
			"title":         "Queue Session",
			"workspacePath": "/repo",
			"hasWorkspace":  true,
			"agentId":       "agy",
			"pinned":        false,
			"status":        "needs_permission",
			"entryCount":    0,
		},
		"seq":                2,
		"entries":            []any{},
		"totalEntryCount":    0,
		"hasMoreBefore":      false,
		"nextBeforeCursor":   nil,
		"pendingApprovalIds": []string{"appr-q-1"},
	})
	snapEnv.NodeID = "node-q"
	writeEnvelope(t, nodeWS, snapEnv)
	_ = readUntilType(t, clientWS, protocol.TypeSessionSnapshot)

	decEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalDecide, protocol.ApprovalDecisionPayload{
		ApprovalID: "appr-q-1",
		NodeID:     "node-q",
		SessionID:  "sess-q",
		Outcome: protocol.ApprovalOutcome{
			Kind:    "elicitation_accept",
			Content: map[string]any{"env": "prod"},
		},
	})
	decEnv.NodeID = "node-q"
	writeEnvelope(t, clientWS, decEnv)

	nodeDec := readUntilType(t, nodeWS, protocol.TypeApprovalDecide)
	decPayload, err := protocol.DecodePayload[protocol.ApprovalDecisionPayload](nodeDec)
	if err != nil {
		t.Fatalf("DecodePayload(approval.decide): %v", err)
	}
	if decPayload.Outcome.Kind != "elicitation_accept" || decPayload.Outcome.Content["env"] != "prod" {
		t.Fatalf("unexpected elicitation decision forwarded to node: %+v", decPayload.Outcome)
	}

	clientRes := readUntilType(t, clientWS, protocol.TypeApprovalResolved)
	resPayload, err := protocol.DecodePayload[protocol.ApprovalResolvedPayload](clientRes)
	if err != nil {
		t.Fatalf("DecodePayload(approval.resolved): %v", err)
	}
	if resPayload.ApprovalID != "appr-q-1" || resPayload.Outcome.Kind != "elicitation_accept" || resPayload.Outcome.Content["env"] != "prod" {
		t.Fatalf("unexpected elicitation resolved broadcast: %+v", resPayload)
	}
}

func TestSessionBranchDisposedUnsolicitedAndCorrelatedFanOut(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Desktop Host", auth.RoleDual)
	_, clientB := th.pairAndDial("Web Client B", auth.RoleClient)
	_, clientC := th.pairAndDial("Web Client C", auth.RoleClient)
	_, clientOther := th.pairAndDial("Other Session Client", auth.RoleClient)
	_, clientUnsub := th.pairAndDial("Unsubscribed Client", auth.RoleClient)

	registerNode(t, nodeWS, "node-br", "Desktop Host", []protocol.SessionSummary{
		{ID: "sess-1", Title: "Main", WorkspacePath: "/workspace/demo", HasWorkspace: true, AgentID: "agy", Status: "idle"},
		{ID: "sess-other", Title: "Other", WorkspacePath: "/workspace/demo", HasWorkspace: true, AgentID: "agy", Status: "idle"},
	})

	subscribe := func(ws *websocket.Conn, sessionID string) {
		subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
			NodeID:    "node-br",
			SessionID: sessionID,
			Trigger:   protocol.SubscribeTriggerManual,
		})
		subEnv.NodeID = "node-br"
		writeEnvelope(t, ws, subEnv)
		_ = readUntilType(t, ws, protocol.TypeAck)
		_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)
	}
	subscribe(clientB, "sess-1")
	subscribe(clientC, "sess-1")
	subscribe(clientOther, "sess-other")

	// assertNoPendingEvent sends a Hub-local invalid request so the Hub's FIFO priority
	// reply proves no earlier event (e.g. session.branch.disposed) was queued on ws,
	// without triggering a coder/websocket read-timeout connection close.
	assertNoPendingEvent := func(ws *websocket.Conn, label string) {
		t.Helper()
		probe, _ := protocol.NewEnvelope(protocol.TypeSessionBranchCancel, protocol.SessionBranchCancelPayload{
			NodeID:    "node-br",
			SessionID: "sess-1",
		})
		writeEnvelope(t, ws, probe)
		errEnv := readUntilType(t, ws, protocol.TypeError)
		if errEnv.CorrelationID != probe.ID {
			t.Fatalf("%s sentinel error correlationId = %q, want %q", label, errEnv.CorrelationID, probe.ID)
		}
	}

	// 1. Unsolicited session.branch.disposed (CorrelationID == "") MUST fan out to all sess-1 subscribers.
	unsolicitedEnv, err := protocol.NewEnvelope(protocol.TypeSessionBranchDisposed, protocol.SessionBranchDisposedPayload{
		SessionID:      "sess-1",
		BranchID:       "br-auto-1",
		AgentProfileID: "codex",
		Reason:         "landed",
		ClosedUpstream: true,
		DeleteOutcome:  "deleted",
	})
	if err != nil {
		t.Fatalf("NewEnvelope(unsolicited disposed): %v", err)
	}
	unsolicitedEnv.NodeID = "node-br"
	writeEnvelope(t, nodeWS, unsolicitedEnv)

	for name, ws := range map[string]*websocket.Conn{"clientB": clientB, "clientC": clientC} {
		got := readUntilType(t, ws, protocol.TypeSessionBranchDisposed)
		if got.CorrelationID != "" || got.NodeID != "node-br" {
			t.Fatalf("%s unsolicited header = (corr=%q, node=%q), want (\"\", \"node-br\")", name, got.CorrelationID, got.NodeID)
		}
		p, err := protocol.DecodePayload[protocol.SessionBranchDisposedPayload](got)
		if err != nil || p.BranchID != "br-auto-1" || p.Reason != "landed" || !p.ClosedUpstream {
			t.Fatalf("%s unexpected unsolicited payload: %+v err=%v", name, p, err)
		}
	}
	assertNoPendingEvent(clientOther, "clientOther (unsolicited)")
	assertNoPendingEvent(clientUnsub, "clientUnsub (unsolicited)")

	// 2. Correlated session.branch.dispose from subscribed Client B:
	//    Client B receives ONE correlated reply (no duplicate), Client C receives fan-out with empty correlationId.
	dispReqB, _ := protocol.NewEnvelope(protocol.TypeSessionBranchDispose, protocol.SessionBranchDisposePayload{
		NodeID:    "node-br",
		SessionID: "sess-1",
		BranchID:  "br-explicit-2",
		Reason:    "pruned",
	})
	writeEnvelope(t, clientB, dispReqB)

	fwdB := readUntilType(t, nodeWS, protocol.TypeSessionBranchDispose)
	if fwdB.CorrelationID != dispReqB.ID || fwdB.NodeID != "node-br" {
		t.Fatalf("forwarded dispose header = (corr=%q, node=%q), want (%q, \"node-br\")", fwdB.CorrelationID, fwdB.NodeID, dispReqB.ID)
	}
	var fwdBMap map[string]any
	if err := json.Unmarshal(fwdB.Payload, &fwdBMap); err != nil {
		t.Fatalf("unmarshal forwarded dispose payload: %v", err)
	}
	if _, hasNodeID := fwdBMap["nodeId"]; hasNodeID {
		t.Fatalf("expected nodeId stripped from forwarded dispose payload, got %s", string(fwdB.Payload))
	}

	replyB, _ := protocol.NewEnvelope(protocol.TypeSessionBranchDisposed, protocol.SessionBranchDisposedPayload{
		SessionID:      "sess-1",
		BranchID:       "br-explicit-2",
		AgentProfileID: "codex",
		Reason:         "pruned",
		ClosedUpstream: true,
		DeleteOutcome:  "closed_only",
	})
	replyB.NodeID = "node-br"
	replyB.CorrelationID = fwdB.CorrelationID
	writeEnvelope(t, nodeWS, replyB)

	gotB := readUntilType(t, clientB, protocol.TypeSessionBranchDisposed)
	if gotB.CorrelationID != dispReqB.ID {
		t.Fatalf("clientB correlated reply correlationId = %q, want %q", gotB.CorrelationID, dispReqB.ID)
	}
	assertNoPendingEvent(clientB, "clientB (must not receive duplicate fan-out)")

	gotC := readUntilType(t, clientC, protocol.TypeSessionBranchDisposed)
	if gotC.CorrelationID != "" {
		t.Fatalf("clientC fan-out correlationId = %q, want empty", gotC.CorrelationID)
	}
	pC, _ := protocol.DecodePayload[protocol.SessionBranchDisposedPayload](gotC)
	if pC.BranchID != "br-explicit-2" {
		t.Fatalf("clientC fan-out branchId = %q, want br-explicit-2", pC.BranchID)
	}

	// 3. Correlated dispose from UNSUBSCRIBED Client E:
	//    Client E receives correlated reply, AND subscribed Clients B & C both receive fan-out!
	dispReqE, _ := protocol.NewEnvelope(protocol.TypeSessionBranchDispose, protocol.SessionBranchDisposePayload{
		SessionID: "sess-1",
		BranchID:  "br-explicit-3",
		Reason:    "detached",
	})
	dispReqE.NodeID = "node-br"
	writeEnvelope(t, clientUnsub, dispReqE)

	fwdE := readUntilType(t, nodeWS, protocol.TypeSessionBranchDispose)
	replyE, _ := protocol.NewEnvelope(protocol.TypeSessionBranchDisposed, protocol.SessionBranchDisposedPayload{
		SessionID:      "sess-1",
		BranchID:       "br-explicit-3",
		AgentProfileID: "gemini",
		Reason:         "detached",
		ClosedUpstream: false,
		DeleteOutcome:  "skipped_unsupported",
	})
	replyE.NodeID = "node-br"
	replyE.CorrelationID = fwdE.CorrelationID
	writeEnvelope(t, nodeWS, replyE)

	gotE := readUntilType(t, clientUnsub, protocol.TypeSessionBranchDisposed)
	if gotE.CorrelationID != dispReqE.ID {
		t.Fatalf("clientUnsub correlated reply correlationId = %q, want %q", gotE.CorrelationID, dispReqE.ID)
	}
	for name, ws := range map[string]*websocket.Conn{"clientB": clientB, "clientC": clientC} {
		got := readUntilType(t, ws, protocol.TypeSessionBranchDisposed)
		p, _ := protocol.DecodePayload[protocol.SessionBranchDisposedPayload](got)
		if got.CorrelationID != "" || p.BranchID != "br-explicit-3" {
			t.Fatalf("%s fan-out mismatch: corr=%q branchId=%q", name, got.CorrelationID, p.BranchID)
		}
	}

	// 4. Client peer attempting to emit session.branch.disposed must be rejected with forbidden_node.
	spoof, _ := protocol.NewEnvelope(protocol.TypeSessionBranchDisposed, protocol.SessionBranchDisposedPayload{
		SessionID:      "sess-1",
		BranchID:       "br-spoof",
		AgentProfileID: "codex",
		Reason:         "pruned",
		ClosedUpstream: false,
		DeleteOutcome:  "failed",
	})
	spoof.NodeID = "node-br"
	writeEnvelope(t, clientB, spoof)
	errEnv := readUntilType(t, clientB, protocol.TypeError)
	errPayload, _ := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
	if errPayload.Code != "forbidden_node" {
		t.Fatalf("spoof error code = %q, want forbidden_node", errPayload.Code)
	}
}

func TestSessionBranchUpdateTagsEmptyVsOmittedThroughHub(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Desktop Host", auth.RoleDual)
	_, clientWS := th.pairAndDial("Web Client", auth.RoleClient)
	registerNode(t, nodeWS, "node-tags", "Desktop Host", nil)

	// 1. Explicit empty tags: [] must survive Hub decoding/forwarding intact.
	clearEnv := protocol.Envelope{
		Version:   protocol.ProtocolVersion,
		ID:        "req-clear-tags",
		Type:      protocol.TypeSessionBranchUpdate,
		Timestamp: time.Now().UTC(),
		NodeID:    "node-tags",
		Payload:   json.RawMessage(`{"nodeId":"node-tags","sessionId":"sess-1","branchId":"br-1","tags":[]}`),
	}
	writeEnvelope(t, clientWS, clearEnv)

	fwdClear := readUntilType(t, nodeWS, protocol.TypeSessionBranchUpdate)
	if fwdClear.NodeID != "node-tags" || fwdClear.CorrelationID != "req-clear-tags" {
		t.Fatalf("forwarded clear header = (node=%q, corr=%q)", fwdClear.NodeID, fwdClear.CorrelationID)
	}
	var clearObj map[string]any
	if err := json.Unmarshal(fwdClear.Payload, &clearObj); err != nil {
		t.Fatalf("unmarshal forwarded clear payload: %v", err)
	}
	if _, hasNodeID := clearObj["nodeId"]; hasNodeID {
		t.Fatalf("expected nodeId stripped from forwarded payload: %s", string(fwdClear.Payload))
	}
	rawTags, exists := clearObj["tags"]
	if !exists {
		t.Fatalf("explicit tags:[] was stripped by Hub: %s", string(fwdClear.Payload))
	}
	arr, ok := rawTags.([]any)
	if !ok || len(arr) != 0 {
		t.Fatalf("expected tags:[], got %#v (%s)", rawTags, string(fwdClear.Payload))
	}

	// 2. Omitted tags (title-only update) must NOT inject a tags key.
	titleEnv := protocol.Envelope{
		Version:   protocol.ProtocolVersion,
		ID:        "req-title-only",
		Type:      protocol.TypeSessionBranchUpdate,
		Timestamp: time.Now().UTC(),
		NodeID:    "node-tags",
		Payload:   json.RawMessage(`{"sessionId":"sess-1","branchId":"br-1","title":"New Title"}`),
	}
	writeEnvelope(t, clientWS, titleEnv)

	fwdTitle := readUntilType(t, nodeWS, protocol.TypeSessionBranchUpdate)
	var titleObj map[string]any
	if err := json.Unmarshal(fwdTitle.Payload, &titleObj); err != nil {
		t.Fatalf("unmarshal forwarded title payload: %v", err)
	}
	if _, hasTags := titleObj["tags"]; hasTags {
		t.Fatalf("omitted tags should remain absent in forwarded payload: %s", string(fwdTitle.Payload))
	}
	if titleObj["title"] != "New Title" {
		t.Fatalf("title mismatch: %#v", titleObj["title"])
	}
}

func TestSessionBranchBroadcastLandBatchCancelAndSearchRouting(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Desktop Host", auth.RoleDual)
	_, clientWS := th.pairAndDial("Web Client", auth.RoleClient)
	registerNode(t, nodeWS, "node-ops", "Desktop Host", []protocol.SessionSummary{
		{ID: "sess-ops", Title: "Ops", WorkspacePath: "/workspace/demo", HasWorkspace: true, AgentID: "agy", Status: "idle"},
	})

	// 1. Broadcast rejects empty / whitespace-only prompt when no blocks/attachments are supplied.
	for _, badPrompt := range []string{"", "   \t\n  "} {
		badEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchBroadcast, protocol.SessionBranchBroadcastPayload{
			NodeID:    "node-ops",
			SessionID: "sess-ops",
			Prompt:    badPrompt,
			Targets:   []protocol.BranchTargetSpec{{AgentProfileID: "codex"}},
		})
		writeEnvelope(t, clientWS, badEnv)
		errEnv := readUntilType(t, clientWS, protocol.TypeError)
		errPayload, _ := protocol.DecodePayload[protocol.ErrorPayload](errEnv)
		if errEnv.CorrelationID != badEnv.ID || errPayload.Code != "invalid_payload" {
			t.Fatalf("empty broadcast prompt %q -> (corr=%q, code=%q), want (%q, invalid_payload)", badPrompt, errEnv.CorrelationID, errPayload.Code, badEnv.ID)
		}
	}

	// 2. Valid broadcast with returnPolicy, maxRounds, configOverrides, and payload-only nodeId forwards cleanly.
	maxRounds := 3
	bcEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchBroadcast, protocol.SessionBranchBroadcastPayload{
		NodeID:       "node-ops",
		SessionID:    "sess-ops",
		Prompt:       "Compare locking strategies.",
		ReturnPolicy: protocol.BranchReturnPolicyAgentDecided,
		MaxRounds:    &maxRounds,
		Targets: []protocol.BranchTargetSpec{
			{AgentProfileID: "codex", ConfigOverrides: map[string]string{"model": "gpt-6"}},
			{AgentProfileID: "gemini", ConfigOverrides: map[string]string{"thought_level": "high"}},
		},
	})
	writeEnvelope(t, clientWS, bcEnv)

	fwdBC := readUntilType(t, nodeWS, protocol.TypeSessionBranchBroadcast)
	if fwdBC.NodeID != "node-ops" || fwdBC.CorrelationID != bcEnv.ID {
		t.Fatalf("forwarded broadcast header = (node=%q, corr=%q)", fwdBC.NodeID, fwdBC.CorrelationID)
	}
	var bcRaw map[string]any
	_ = json.Unmarshal(fwdBC.Payload, &bcRaw)
	if _, hasNodeID := bcRaw["nodeId"]; hasNodeID {
		t.Fatalf("expected nodeId stripped from forwarded broadcast payload: %s", string(fwdBC.Payload))
	}
	fwdBCPayload, err := protocol.DecodePayload[protocol.SessionBranchBroadcastPayload](fwdBC)
	if err != nil {
		t.Fatalf("DecodePayload(broadcast): %v", err)
	}
	if fwdBCPayload.ReturnPolicy != protocol.BranchReturnPolicyAgentDecided || fwdBCPayload.MaxRounds == nil || *fwdBCPayload.MaxRounds != 3 ||
		len(fwdBCPayload.Targets) != 2 || fwdBCPayload.Targets[0].ConfigOverrides["model"] != "gpt-6" {
		t.Fatalf("broadcast fields dropped: %+v", fwdBCPayload)
	}

	// 3. session.branch.land_batch validation + forwarding + correlated .result routing.
	badBatch, _ := protocol.NewEnvelope(protocol.TypeSessionBranchLandBatch, protocol.SessionBranchLandBatchPayload{
		NodeID:    "node-ops",
		SessionID: "sess-ops",
		BranchIDs: []string{},
	})
	writeEnvelope(t, clientWS, badBatch)
	badBatchErr := readUntilType(t, clientWS, protocol.TypeError)
	if badBatchErr.CorrelationID != badBatch.ID {
		t.Fatalf("badBatch error correlationId = %q, want %q", badBatchErr.CorrelationID, badBatch.ID)
	}

	disposeTrue := true
	directMax := 2000
	batchEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchLandBatch, protocol.SessionBranchLandBatchPayload{
		NodeID:               "node-ops",
		SessionID:            "sess-ops",
		BranchIDs:            []string{"br_1", "br_2"},
		SwitchAdopted:        false,
		SummaryTexts:         map[string]string{"br_1": "Concise summary 1"},
		DirectInsertMaxChars: &directMax,
		DisposeUpstream:      &disposeTrue,
		LandedBy:             protocol.BranchLandedByUser,
	})
	writeEnvelope(t, clientWS, batchEnv)

	fwdBatch := readUntilType(t, nodeWS, protocol.TypeSessionBranchLandBatch)
	if fwdBatch.NodeID != "node-ops" || fwdBatch.CorrelationID != batchEnv.ID {
		t.Fatalf("forwarded land_batch header = (node=%q, corr=%q)", fwdBatch.NodeID, fwdBatch.CorrelationID)
	}
	fwdBatchPayload, err := protocol.DecodePayload[protocol.SessionBranchLandBatchPayload](fwdBatch)
	if err != nil || len(fwdBatchPayload.BranchIDs) != 2 || fwdBatchPayload.LandedBy != protocol.BranchLandedByUser || fwdBatchPayload.SummaryTexts["br_1"] != "Concise summary 1" {
		t.Fatalf("unexpected forwarded land_batch payload: %+v err=%v", fwdBatchPayload, err)
	}

	batchResEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchLandBatchResult, protocol.SessionBranchLandBatchResultPayload{
		SessionID:     "sess-ops",
		MainlineEpoch: 2,
		Items: []protocol.SessionBranchLandBatchItem{
			{BranchID: "br_1", SummaryEntryID: "land_1", DirectInserted: true, DisposedUpstream: true},
			{BranchID: "br_2", SummaryEntryID: "land_2", DirectInserted: true, DisposedUpstream: false, DisposalDeferred: true},
		},
	})
	batchResEnv.NodeID = "node-ops"
	batchResEnv.CorrelationID = fwdBatch.CorrelationID
	writeEnvelope(t, nodeWS, batchResEnv)

	gotBatchRes := readUntilType(t, clientWS, protocol.TypeSessionBranchLandBatchResult)
	if gotBatchRes.CorrelationID != batchEnv.ID {
		t.Fatalf("land_batch.result correlationId = %q, want %q", gotBatchRes.CorrelationID, batchEnv.ID)
	}
	resPayload, err := protocol.DecodePayload[protocol.SessionBranchLandBatchResultPayload](gotBatchRes)
	if err != nil || resPayload.MainlineEpoch != 2 || len(resPayload.Items) != 2 || !resPayload.Items[1].DisposalDeferred {
		t.Fatalf("unexpected land_batch.result payload: %+v err=%v", resPayload, err)
	}

	// 4. session.branch.cancel validation + forwarding + correlated ack routing.
	badCancel, _ := protocol.NewEnvelope(protocol.TypeSessionBranchCancel, protocol.SessionBranchCancelPayload{
		NodeID:    "node-ops",
		SessionID: "sess-ops",
		BranchID:  "   ",
	})
	writeEnvelope(t, clientWS, badCancel)
	badCancelErr := readUntilType(t, clientWS, protocol.TypeError)
	if badCancelErr.CorrelationID != badCancel.ID {
		t.Fatalf("badCancel error correlationId = %q, want %q", badCancelErr.CorrelationID, badCancel.ID)
	}

	cancelEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchCancel, protocol.SessionBranchCancelPayload{
		NodeID:    "node-ops",
		SessionID: "sess-ops",
		BranchID:  "br_2",
	})
	writeEnvelope(t, clientWS, cancelEnv)

	fwdCancel := readUntilType(t, nodeWS, protocol.TypeSessionBranchCancel)
	if fwdCancel.NodeID != "node-ops" || fwdCancel.CorrelationID != cancelEnv.ID {
		t.Fatalf("forwarded cancel header = (node=%q, corr=%q)", fwdCancel.NodeID, fwdCancel.CorrelationID)
	}
	fwdCancelPayload, err := protocol.DecodePayload[protocol.SessionBranchCancelPayload](fwdCancel)
	if err != nil || fwdCancelPayload.SessionID != "sess-ops" || fwdCancelPayload.BranchID != "br_2" {
		t.Fatalf("unexpected forwarded cancel payload: %+v err=%v", fwdCancelPayload, err)
	}
	writeEnvelope(t, nodeWS, protocol.NewAckEnvelope(fwdCancel.CorrelationID, "node-ops", "branch_cancelled"))
	gotCancelAck := readUntilType(t, clientWS, protocol.TypeAck)
	if gotCancelAck.CorrelationID != cancelEnv.ID {
		t.Fatalf("cancel ack correlationId = %q, want %q", gotCancelAck.CorrelationID, cancelEnv.ID)
	}

	// 5. session.search with scope + branchId forwards cleanly and routes session.search.result back.
	searchEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSearch, protocol.SessionSearchPayload{
		NodeID:   "node-ops",
		Query:    "locking",
		Scope:    protocol.SessionSearchScopeBranch,
		BranchID: "br_1",
		Limit:    15,
	})
	writeEnvelope(t, clientWS, searchEnv)

	fwdSearch := readUntilType(t, nodeWS, protocol.TypeSessionSearch)
	fwdSearchPayload, err := protocol.DecodePayload[protocol.SessionSearchPayload](fwdSearch)
	if err != nil || fwdSearchPayload.Query != "locking" || fwdSearchPayload.Scope != protocol.SessionSearchScopeBranch || fwdSearchPayload.BranchID != "br_1" {
		t.Fatalf("unexpected forwarded search payload: %+v err=%v", fwdSearchPayload, err)
	}
	searchResEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSearchResult, protocol.SessionSearchResultPayload{
		Query:     "locking",
		TotalHits: 1,
		Hits: []protocol.SessionSearchHit{
			{
				SessionID:     "sess-ops",
				SessionTitle:  "Ops",
				WorkspacePath: "/workspace/demo",
				ActiveAgentID: "agy",
				Snippet:       "Compare locking strategies.",
				MatchCount:    1,
			},
		},
	})
	searchResEnv.NodeID = "node-ops"
	searchResEnv.CorrelationID = fwdSearch.CorrelationID
	writeEnvelope(t, nodeWS, searchResEnv)

	gotSearchRes := readUntilType(t, clientWS, protocol.TypeSessionSearchResult)
	if gotSearchRes.CorrelationID != searchEnv.ID {
		t.Fatalf("search result correlationId = %q, want %q", gotSearchRes.CorrelationID, searchEnv.ID)
	}

	// 6. session.delta with mainline_reset & side_branches_replace updates cached node session metadata,
	//    and approval.requested preserves branchId across fan-out.
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-ops",
		SessionID: "sess-ops",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = "node-ops"
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	prevEpoch := int64(2)
	nextEpoch := int64(3)
	deltaEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		SessionID: "sess-ops",
		Seq:       1,
		Ops: []protocol.TranscriptDeltaOp{
			{
				Op:                "mainline_reset",
				AnchorEntryID:     "u1",
				PreviousEpoch:     &prevEpoch,
				MainlineEpoch:     &nextEpoch,
				DetachedEntryIDs:  []string{},
				DetachedBranchIDs: []string{},
			},
			{
				Op: "side_branches_replace",
				SideBranches: []protocol.SideBranchRecord{
					{BranchID: "br_1", AnchorEntryID: "u1", AgentProfileID: "codex", Status: "active", MainlineEpoch: 3, CreatedAt: time.Now().UTC()},
					{BranchID: "br_2", AnchorEntryID: "u1", AgentProfileID: "gemini", Status: "landed", MainlineEpoch: 3, CreatedAt: time.Now().UTC()},
				},
			},
		},
	})
	deltaEnv.NodeID = "node-ops"
	writeEnvelope(t, nodeWS, deltaEnv)
	_ = readUntilType(t, clientWS, protocol.TypeSessionDelta)

	nodeInfo, ok := th.hub.FindNode("node-ops")
	if !ok || len(nodeInfo.Sessions) != 1 || nodeInfo.Sessions[0].MainlineEpoch != 3 || nodeInfo.Sessions[0].ActiveBranchCount != 1 {
		t.Fatalf("expected Hub node session cache updated to epoch=3 activeBranches=1, got %+v", nodeInfo.Sessions)
	}

	apprEnv, _ := protocol.NewEnvelope(protocol.TypeApprovalRequested, protocol.ApprovalRequestPayload{
		ApprovalID: "appr-branch-1",
		NodeID:     "node-ops",
		SessionID:  "sess-ops",
		BranchID:   "br_1",
		Kind:       "permission",
		ReceivedAt: time.Now().UTC(),
		Permission: &protocol.PendingPermissionPayload{
			Options: []protocol.PermissionOption{
				{OptionID: "allow_once", Name: "Allow", Kind: "allow_once"},
			},
			ChangedFiles:     json.RawMessage(`[]`),
			Details:          json.RawMessage(`[]`),
			InlineDetail:     json.RawMessage(`[]`),
			HasMoreDetail:    false,
			NextDetailCursor: nil,
			TotalDetailBytes: 0,
		},
	})
	apprEnv.NodeID = "node-ops"
	writeEnvelope(t, nodeWS, apprEnv)

	gotAppr := readUntilType(t, clientWS, protocol.TypeApprovalRequested)
	apprPayload, err := protocol.DecodePayload[protocol.ApprovalRequestPayload](gotAppr)
	if err != nil || apprPayload.BranchID != "br_1" {
		t.Fatalf("expected approval branchId=\"br_1\" preserved across Hub, got %+v err=%v", apprPayload, err)
	}
}

func TestADR0007V2BroadcastCapMergeGroupAndResetAnchorRouting(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Desktop Host", auth.RoleDual)
	_, clientWS := th.pairAndDial("Web Client", auth.RoleClient)
	registerNode(t, nodeWS, "node-v2", "Desktop Host", []protocol.SessionSummary{
		{ID: "sess-v2", Title: "V2", WorkspacePath: "/workspace/demo", HasWorkspace: true, AgentID: "agy", Status: "idle"},
	})

	// 1. Broadcast cap allows up to 10 targets (ADR 0007 v2 #3) and rejects 11 targets.
	tenTargets := make([]protocol.BranchTargetSpec, hub.MaxBroadcastTargets)
	for i := range tenTargets {
		tenTargets[i] = protocol.BranchTargetSpec{
			AgentProfileID:  "gemini",
			ConfigOverrides: map[string]string{"model": "gemini-4-neon"},
		}
	}
	okBroadcast, _ := protocol.NewEnvelope(protocol.TypeSessionBranchBroadcast, protocol.SessionBranchBroadcastPayload{
		NodeID:    "node-v2",
		SessionID: "sess-v2",
		Prompt:    "Evaluate 10 variants.",
		Targets:   tenTargets,
	})
	writeEnvelope(t, clientWS, okBroadcast)
	fwdTen := readUntilType(t, nodeWS, protocol.TypeSessionBranchBroadcast)
	fwdTenPayload, err := protocol.DecodePayload[protocol.SessionBranchBroadcastPayload](fwdTen)
	if err != nil || len(fwdTenPayload.Targets) != hub.MaxBroadcastTargets {
		t.Fatalf("expected 10 targets forwarded, got len=%d err=%v", len(fwdTenPayload.Targets), err)
	}

	elevenTargets := append(append([]protocol.BranchTargetSpec(nil), tenTargets...), protocol.BranchTargetSpec{AgentProfileID: "codex"})
	tooManyBroadcast, _ := protocol.NewEnvelope(protocol.TypeSessionBranchBroadcast, protocol.SessionBranchBroadcastPayload{
		NodeID:    "node-v2",
		SessionID: "sess-v2",
		Prompt:    "Too many targets.",
		Targets:   elevenTargets,
	})
	writeEnvelope(t, clientWS, tooManyBroadcast)
	capErrEnv := readUntilType(t, clientWS, protocol.TypeError)
	capErr, _ := protocol.DecodePayload[protocol.ErrorPayload](capErrEnv)
	if capErrEnv.CorrelationID != tooManyBroadcast.ID || capErr.Code != "invalid_payload" {
		t.Fatalf("11-target broadcast -> (corr=%q, code=%q), want (%q, invalid_payload)", capErrEnv.CorrelationID, capErr.Code, tooManyBroadcast.ID)
	}

	// 2. session.branch.land preserves mergeGroupId & skipSummarization; .result preserves mergeGroupId & summarized.
	landEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchLand, protocol.SessionBranchLandPayload{
		NodeID:            "node-v2",
		SessionID:         "sess-v2",
		BranchID:          "br_1",
		LandedBy:          protocol.BranchLandedByUser,
		MergeGroupID:      "mg_001",
		SkipSummarization: true,
	})
	writeEnvelope(t, clientWS, landEnv)
	fwdLand := readUntilType(t, nodeWS, protocol.TypeSessionBranchLand)
	fwdLandPayload, err := protocol.DecodePayload[protocol.SessionBranchLandPayload](fwdLand)
	if err != nil || fwdLandPayload.MergeGroupID != "mg_001" || !fwdLandPayload.SkipSummarization {
		t.Fatalf("session.branch.land v2 fields dropped: %+v err=%v", fwdLandPayload, err)
	}
	landResEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchLandResult, protocol.SessionBranchLandResultPayload{
		SessionID:        "sess-v2",
		BranchID:         "br_1",
		SummaryEntryID:   "ent_land_1",
		DirectInserted:   false,
		DisposedUpstream: true,
		MergeGroupID:     "mg_001",
		Summarized:       true,
	})
	landResEnv.NodeID = "node-v2"
	landResEnv.CorrelationID = fwdLand.CorrelationID
	writeEnvelope(t, nodeWS, landResEnv)
	gotLandRes := readUntilType(t, clientWS, protocol.TypeSessionBranchLandResult)
	gotLandResPayload, err := protocol.DecodePayload[protocol.SessionBranchLandResultPayload](gotLandRes)
	if err != nil || gotLandResPayload.MergeGroupID != "mg_001" || !gotLandResPayload.Summarized {
		t.Fatalf("session.branch.land.result v2 fields dropped: %+v err=%v", gotLandResPayload, err)
	}

	// 3. session.branch.land_batch preserves mergeGroupId & skipSummarization; .result preserves mergeGroupId & item.summarized.
	batchEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchLandBatch, protocol.SessionBranchLandBatchPayload{
		NodeID:            "node-v2",
		SessionID:         "sess-v2",
		BranchIDs:         []string{"br_1", "br_2"},
		LandedBy:          protocol.BranchLandedByUser,
		MergeGroupID:      "mg_batch_1",
		SkipSummarization: true,
	})
	writeEnvelope(t, clientWS, batchEnv)
	fwdBatch := readUntilType(t, nodeWS, protocol.TypeSessionBranchLandBatch)
	fwdBatchPayload, err := protocol.DecodePayload[protocol.SessionBranchLandBatchPayload](fwdBatch)
	if err != nil || fwdBatchPayload.MergeGroupID != "mg_batch_1" || !fwdBatchPayload.SkipSummarization {
		t.Fatalf("session.branch.land_batch v2 fields dropped: %+v err=%v", fwdBatchPayload, err)
	}
	batchResEnv, _ := protocol.NewEnvelope(protocol.TypeSessionBranchLandBatchResult, protocol.SessionBranchLandBatchResultPayload{
		SessionID:     "sess-v2",
		MainlineEpoch: 2,
		MergeGroupID:  "mg_batch_1",
		Items: []protocol.SessionBranchLandBatchItem{
			{BranchID: "br_1", SummaryEntryID: "ent_b1", DirectInserted: true, DisposedUpstream: true, Summarized: false},
			{BranchID: "br_2", SummaryEntryID: "ent_b2", DirectInserted: false, DisposedUpstream: true, Summarized: true},
		},
	})
	batchResEnv.NodeID = "node-v2"
	batchResEnv.CorrelationID = fwdBatch.CorrelationID
	writeEnvelope(t, nodeWS, batchResEnv)
	gotBatchRes := readUntilType(t, clientWS, protocol.TypeSessionBranchLandBatchResult)
	gotBatchResPayload, err := protocol.DecodePayload[protocol.SessionBranchLandBatchResultPayload](gotBatchRes)
	if err != nil || gotBatchResPayload.MergeGroupID != "mg_batch_1" || len(gotBatchResPayload.Items) != 2 || !gotBatchResPayload.Items[1].Summarized {
		t.Fatalf("session.branch.land_batch.result v2 fields dropped: %+v err=%v", gotBatchResPayload, err)
	}

	// 4. session.mainline.reset preserves includeAnchor; .result preserves unlandedBranchIds & noOp.
	resetEnv, _ := protocol.NewEnvelope(protocol.TypeSessionMainlineReset, protocol.SessionMainlineResetPayload{
		NodeID:        "node-v2",
		SessionID:     "sess-v2",
		AnchorEntryID: "u_2",
		IncludeAnchor: true,
	})
	writeEnvelope(t, clientWS, resetEnv)
	fwdReset := readUntilType(t, nodeWS, protocol.TypeSessionMainlineReset)
	fwdResetPayload, err := protocol.DecodePayload[protocol.SessionMainlineResetPayload](fwdReset)
	if err != nil || !fwdResetPayload.IncludeAnchor || fwdResetPayload.AnchorEntryID != "u_2" {
		t.Fatalf("session.mainline.reset includeAnchor dropped: %+v err=%v", fwdResetPayload, err)
	}
	resetResEnv, _ := protocol.NewEnvelope(protocol.TypeSessionMainlineResetResult, protocol.SessionMainlineResetResultPayload{
		SessionID:             "sess-v2",
		AnchorEntryID:         "u_2",
		PreviousEpoch:         2,
		MainlineEpoch:         3,
		DetachedEntryIDs:      []string{"u_2", "ent_land_1"},
		DetachedBranchIDs:     []string{},
		UnlandedBranchIDs:     []string{"br_1"},
		InvalidatedHandleKeys: []string{"main:agy:2"},
		NoOp:                  false,
	})
	resetResEnv.NodeID = "node-v2"
	resetResEnv.CorrelationID = fwdReset.CorrelationID
	writeEnvelope(t, nodeWS, resetResEnv)
	gotResetRes := readUntilType(t, clientWS, protocol.TypeSessionMainlineResetResult)
	gotResetResPayload, err := protocol.DecodePayload[protocol.SessionMainlineResetResultPayload](gotResetRes)
	if err != nil || len(gotResetResPayload.UnlandedBranchIDs) != 1 || gotResetResPayload.UnlandedBranchIDs[0] != "br_1" || gotResetResPayload.NoOp {
		t.Fatalf("session.mainline.reset.result v2 fields dropped: %+v err=%v", gotResetResPayload, err)
	}

	// 5. No-op reset result preserves noOp: true.
	noopResetEnv, _ := protocol.NewEnvelope(protocol.TypeSessionMainlineReset, protocol.SessionMainlineResetPayload{
		NodeID:        "node-v2",
		SessionID:     "sess-v2",
		AnchorEntryID: "a_tail",
	})
	writeEnvelope(t, clientWS, noopResetEnv)
	fwdNoop := readUntilType(t, nodeWS, protocol.TypeSessionMainlineReset)
	noopResEnv, _ := protocol.NewEnvelope(protocol.TypeSessionMainlineResetResult, protocol.SessionMainlineResetResultPayload{
		SessionID:             "sess-v2",
		AnchorEntryID:         "a_tail",
		PreviousEpoch:         3,
		MainlineEpoch:         3,
		DetachedEntryIDs:      []string{},
		DetachedBranchIDs:     []string{},
		InvalidatedHandleKeys: []string{},
		NoOp:                  true,
	})
	noopResEnv.NodeID = "node-v2"
	noopResEnv.CorrelationID = fwdNoop.CorrelationID
	writeEnvelope(t, nodeWS, noopResEnv)
	gotNoopRes := readUntilType(t, clientWS, protocol.TypeSessionMainlineResetResult)
	gotNoopPayload, err := protocol.DecodePayload[protocol.SessionMainlineResetResultPayload](gotNoopRes)
	if err != nil || !gotNoopPayload.NoOp || gotNoopPayload.MainlineEpoch != 3 {
		t.Fatalf("session.mainline.reset.result noOp dropped: %+v err=%v", gotNoopPayload, err)
	}

	// 6. session.delta with mainline_reset (unlandedBranchIds) & side_branches_replace (mergeGroupId) fans out intact.
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-v2",
		SessionID: "sess-v2",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = "node-v2"
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	prevEpoch2 := int64(2)
	epoch3 := int64(3)
	deltaEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
		SessionID: "sess-v2",
		Seq:       1,
		Ops: []protocol.TranscriptDeltaOp{
			{
				Op:                "mainline_reset",
				AnchorEntryID:     "u_2",
				PreviousEpoch:     &prevEpoch2,
				MainlineEpoch:     &epoch3,
				DetachedEntryIDs:  []string{},
				DetachedBranchIDs: []string{},
				UnlandedBranchIDs: []string{"br_1"},
			},
			{
				Op: "side_branches_replace",
				SideBranches: []protocol.SideBranchRecord{
					{BranchID: "br_1", AnchorEntryID: "u_1", AgentProfileID: "codex", Status: "active", MainlineEpoch: 3, CreatedAt: time.Now().UTC()},
					{BranchID: "br_2", AnchorEntryID: "u_1", AgentProfileID: "gemini", Status: "landed", MainlineEpoch: 3, MergeGroupID: "mg_001", CreatedAt: time.Now().UTC()},
				},
			},
		},
	})
	deltaEnv.NodeID = "node-v2"
	writeEnvelope(t, nodeWS, deltaEnv)

	gotDelta := readUntilType(t, clientWS, protocol.TypeSessionDelta)
	gotDeltaPayload, err := protocol.DecodePayload[protocol.SessionDeltaPayload](gotDelta)
	if err != nil || len(gotDeltaPayload.Ops) != 2 {
		t.Fatalf("DecodePayload(session.delta): %+v err=%v", gotDeltaPayload, err)
	}
	if len(gotDeltaPayload.Ops[0].UnlandedBranchIDs) != 1 || gotDeltaPayload.Ops[0].UnlandedBranchIDs[0] != "br_1" {
		t.Fatalf("delta mainline_reset unlandedBranchIds dropped: %+v", gotDeltaPayload.Ops[0])
	}
	if len(gotDeltaPayload.Ops[1].SideBranches) != 2 || gotDeltaPayload.Ops[1].SideBranches[1].MergeGroupID != "mg_001" {
		t.Fatalf("delta side_branches_replace mergeGroupId dropped: %+v", gotDeltaPayload.Ops[1].SideBranches)
	}
}

func TestHandleNodeMcpCallCallerNodeIDFallbackAndGenericCorrelatedReply(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeAWS := th.pairAndDial("Node A", auth.RoleDual)
	_, nodeBWS := th.pairAndDial("Node B", auth.RoleDual)
	_, spoofWS := th.pairAndDial("Node Spoof", auth.RoleNode)

	registerNode := func(ws *websocket.Conn, nodeID string) {
		t.Helper()
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: nodeID,
			Name:   nodeID,
			Kind:   "acpd_daemon",
		})
		writeEnvelope(t, ws, regEnv)
		_ = readUntilType(t, ws, protocol.TypeAck)
	}
	registerNode(nodeAWS, "node-a")
	registerNode(nodeBWS, "node-b")
	registerNode(spoofWS, "node-spoof")

	// 1. node.mcp.call with empty CallerNodeID is stamped with peer.NodeID() ("node-a").
	mcpEnv, _ := protocol.NewEnvelope(protocol.TypeNodeMcpCall, protocol.NodeMcpCallPayload{
		NodeID:   "node-b",
		ToolName: "polyglot_list_sessions",
	})
	mcpEnv.NodeID = "node-b"
	writeEnvelope(t, nodeAWS, mcpEnv)

	fwdMcp := readUntilType(t, nodeBWS, protocol.TypeNodeMcpCall)
	fwdMcpPayload, err := protocol.DecodePayload[protocol.NodeMcpCallPayload](fwdMcp)
	if err != nil {
		t.Fatalf("decode forwarded node.mcp.call: %v", err)
	}
	if fwdMcpPayload.CallerNodeID == nil || *fwdMcpPayload.CallerNodeID != "node-a" {
		t.Fatalf("expected CallerNodeID stamped with node-a, got %v", fwdMcpPayload.CallerNodeID)
	}

	// 2. Spoofed correlated reply from node-spoof is rejected with forbidden and does NOT consume pendingRequests.
	spoofReply, _ := protocol.NewEnvelope("node.mcp.call.result", map[string]any{"spoofed": true})
	spoofReply.NodeID = "node-spoof"
	spoofReply.CorrelationID = fwdMcp.CorrelationID
	writeEnvelope(t, spoofWS, spoofReply)

	spoofErrEnv := readUntilType(t, spoofWS, protocol.TypeError)
	spoofErr, _ := protocol.DecodePayload[protocol.ErrorPayload](spoofErrEnv)
	if spoofErr.Code != "forbidden" {
		t.Fatalf("expected spoofed reply error code forbidden, got %+v", spoofErr)
	}

	// 3. Legitimate target node-b replies with an arbitrary/future correlated *.result envelope -> generically routed to node-a!
	mcpReply, _ := protocol.NewEnvelope("node.mcp.call.result", map[string]any{"ok": true, "sessions": []string{"s1"}})
	mcpReply.NodeID = "node-b"
	mcpReply.CorrelationID = fwdMcp.CorrelationID
	writeEnvelope(t, nodeBWS, mcpReply)

	gotMcpReply := readUntilType(t, nodeAWS, "node.mcp.call.result")
	if gotMcpReply.CorrelationID != mcpEnv.ID || gotMcpReply.NodeID != "node-b" {
		t.Fatalf("unexpected generic correlated reply: %+v", gotMcpReply)
	}

	// 4. session.list is wired to target node and its session.list.result routes back via generic pending correlationId.
	listEnv, _ := protocol.NewEnvelope(protocol.TypeSessionList, protocol.SessionListPayload{})
	listEnv.NodeID = "node-b"
	writeEnvelope(t, nodeAWS, listEnv)

	fwdList := readUntilType(t, nodeBWS, protocol.TypeSessionList)
	listRes, _ := protocol.NewEnvelope(protocol.TypeSessionListResult, protocol.SessionListResultPayload{
		Sessions: []protocol.SessionSummary{{ID: "sess_listed_1", Title: "Listed"}},
	})
	listRes.NodeID = "node-b"
	listRes.CorrelationID = fwdList.CorrelationID
	writeEnvelope(t, nodeBWS, listRes)

	gotListRes := readUntilType(t, nodeAWS, protocol.TypeSessionListResult)
	gotListPayload, err := protocol.DecodePayload[protocol.SessionListResultPayload](gotListRes)
	if err != nil || len(gotListPayload.Sessions) != 1 || gotListPayload.Sessions[0].ID != "sess_listed_1" {
		t.Fatalf("unexpected session.list.result: %+v err=%v", gotListPayload, err)
	}

	// 5. Unsolicited unknown envelope type (no pending correlationId) still yields unsupported_type.
	unsolicited, _ := protocol.NewEnvelope("future.unsolicited.result", map[string]any{"x": 1})
	unsolicited.CorrelationID = "nonexistent-corr-id"
	writeEnvelope(t, nodeBWS, unsolicited)

	unsolErrEnv := readUntilType(t, nodeBWS, protocol.TypeError)
	unsolErr, _ := protocol.DecodePayload[protocol.ErrorPayload](unsolErrEnv)
	if unsolErr.Code != "unsupported_type" {
		t.Fatalf("expected unsupported_type for unsolicited reply, got %+v", unsolErr)
	}
}

func TestPendingSnapshotAntiSpoofingAndCallNodeReconnectFailFast(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, clientWS := th.pairAndDial("Client Snap", auth.RoleClient)
	_, spoofWS := th.pairAndDial("Node Spoof", auth.RoleNode)

	dialWithToken := func(token string) *websocket.Conn {
		t.Helper()
		wsURL := "ws" + strings.TrimPrefix(th.srv.URL, "http") + "/v1/ws"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
		})
		if err != nil {
			t.Fatalf("websocket.Dial error = %v", err)
		}
		t.Cleanup(func() { _ = ws.CloseNow() })
		return ws
	}

	nodeACode, err := th.store.GeneratePairingCodeForUser(5*time.Minute, "Node A", "")
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser(Node A): %v", err)
	}
	_, nodeAToken, err := th.store.RedeemPairingCode(nodeACode.Code, "Node A", auth.RoleNode)
	if err != nil {
		t.Fatalf("RedeemPairingCode(Node A): %v", err)
	}
	nodeAWS := dialWithToken(nodeAToken)

	registerNode := func(ws *websocket.Conn, nodeID string) {
		t.Helper()
		regEnv, _ := protocol.NewEnvelope(protocol.TypeNodeRegister, protocol.NodeRegisterPayload{
			NodeID: nodeID,
			Name:   nodeID,
			Kind:   "acpd_daemon",
		})
		writeEnvelope(t, ws, regEnv)
		_ = readUntilType(t, ws, protocol.TypeAck)
	}
	registerNode(nodeAWS, "node-snap-a")
	registerNode(spoofWS, "node-snap-spoof")

	// 1. Client subscribes to (node-snap-a, sess-1); node-snap-spoof attempts to poison pendingSnapshots[corr].
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-snap-a",
		SessionID: "sess-1",
		Trigger:   protocol.SubscribeTriggerManual,
	})
	subEnv.NodeID = "node-snap-a"
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	fwdSub := readUntilType(t, nodeAWS, protocol.TypeSessionSubscribe)

	spoofSnap, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, protocol.SessionSnapshotPayload{
		Header: protocol.SessionSummary{
			ID:            "sess-spoof",
			NodeID:        "node-snap-spoof",
			Title:         "Spoof",
			WorkspacePath: "/repo",
			HasWorkspace:  true,
			AgentID:       "agy",
			Status:        "idle",
		},
		Entries:            []json.RawMessage{},
		PendingApprovalIDs: []string{},
	})
	spoofSnap.NodeID = "node-snap-spoof"
	spoofSnap.CorrelationID = fwdSub.CorrelationID
	writeEnvelope(t, spoofWS, spoofSnap)

	// Send legitimate snapshot from node-snap-a -> client MUST still receive it.
	legitSnap, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, protocol.SessionSnapshotPayload{
		Header: protocol.SessionSummary{
			ID:            "sess-1",
			NodeID:        "node-snap-a",
			Title:         "Authoritative",
			WorkspacePath: "/repo",
			HasWorkspace:  true,
			AgentID:       "agy",
			Status:        "idle",
		},
		Entries:            []json.RawMessage{},
		PendingApprovalIDs: []string{},
	})
	legitSnap.NodeID = "node-snap-a"
	legitSnap.CorrelationID = fwdSub.CorrelationID
	writeEnvelope(t, nodeAWS, legitSnap)

	gotSnap := readUntilType(t, clientWS, protocol.TypeSessionSnapshot)
	gotSnapPayload, err := protocol.DecodePayload[protocol.SessionSnapshotPayload](gotSnap)
	if err != nil || gotSnap.NodeID != "node-snap-a" || gotSnapPayload.Header.Title != "Authoritative" {
		t.Fatalf("legitimate snapshot lost or corrupted after spoof attempt: env=%+v payload=%+v err=%v", gotSnap, gotSnapPayload, err)
	}

	// 2. In-flight CallNode fails fast with node_offline when the target node reconnects on a new peer.
	callDone := make(chan protocol.Envelope, 1)
	callErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		reply, err := th.hub.CallNode(ctx, "node-snap-a", protocol.TypeSessionList, protocol.SessionListPayload{}, false)
		if err != nil {
			callErr <- err
			return
		}
		callDone <- reply
	}()

	// Wait until old nodeAWS receives the forwarded session.list before replacing it.
	_ = readUntilType(t, nodeAWS, protocol.TypeSessionList)

	// Replace node-snap-a with a fresh connection using the same device token; old peer is evicted and CallNode must fail fast.
	nodeANewWS := dialWithToken(nodeAToken)
	registerNode(nodeANewWS, "node-snap-a")

	select {
	case err := <-callErr:
		t.Fatalf("CallNode returned context/transport error instead of fast node_offline envelope: %v", err)
	case reply := <-callDone:
		if reply.Type != protocol.TypeError {
			t.Fatalf("expected error reply on replaced peer, got %+v", reply)
		}
		ep, err := protocol.DecodePayload[protocol.ErrorPayload](reply)
		if err != nil || ep.Code != "node_offline" {
			t.Fatalf("expected node_offline on replaced peer, got %+v err=%v", ep, err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("CallNode stalled instead of failing fast when target node peer was replaced")
	}
}
