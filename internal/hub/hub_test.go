package hub_test

import (
	"context"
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
	code, err := th.store.GeneratePairingCode(5*time.Minute, name)
	if err != nil {
		th.t.Fatalf("GeneratePairingCode(%s) error = %v", name, err)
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
		NodeID:           "node-a",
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
		})
		subEnv.NodeID = "node-a"
		writeEnvelope(t, ws, subEnv)
		_ = readUntilType(t, ws, protocol.TypeAck)
		_ = readUntilType(t, nodeA, protocol.TypeSessionSubscribe)
	}

	// Node A emits an approval request.
	reqEnv, err := protocol.NewEnvelope(protocol.TypeApprovalRequest, protocol.ApprovalRequestPayload{
		ApprovalID: "appr-1",
		NodeID:     "node-a",
		SessionID:  "sess-approve",
		Kind:       "permission",
		ReceivedAt: time.Now().UTC(),
		Permission: &protocol.PendingPermissionPayload{
			ToolCall: map[string]any{"name": "run_command", "command": "rm -rf /tmp/test"},
			Options: []protocol.PermissionOption{
				{OptionID: "allow_once", Name: "Allow once", Kind: "allow_once"},
				{OptionID: "reject_once", Name: "Reject", Kind: "reject_once"},
			},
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

func TestSnapshotHydratesPendingApprovalsForRemoteDecision(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeA := th.pairAndDial("MacBook", auth.RoleDual)
	devB, clientB := th.pairAndDial("Web Client", auth.RoleClient)

	registerNode(t, nodeA, "node-mac", "MacBook", nil)

	// Client B subscribes to a session whose approval already existed before subscribe
	// (Hub never saw an earlier approval.requested).
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-mac",
		SessionID: "sess-push",
	})
	subEnv.NodeID = "node-mac"
	writeEnvelope(t, clientB, subEnv)
	_ = readUntilType(t, clientB, protocol.TypeAck)
	_ = readUntilType(t, nodeA, protocol.TypeSessionSubscribe)

	// Node sends session.snapshot carrying pendingApprovals.
	cmdPreview := "git push origin main"
	snapEnv, err := protocol.NewEnvelope(protocol.TypeSessionSnapshot, map[string]any{
		"header": map[string]any{
			"id":     "sess-push",
			"nodeId": "node-mac",
			"status": "needs_permission",
		},
		"seq":     7,
		"entries": []any{},
		"pendingApprovals": []protocol.ApprovalRequestPayload{
			{
				ApprovalID: "appr-snap-1",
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
				},
			},
		},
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
		Action:    "promote",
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
	if fwdPayload.SessionID != "sess-q" || fwdPayload.Action != "promote" || fwdPayload.ItemID == nil || *fwdPayload.ItemID != "q_42" {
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

	// 2. Question (elicitation) approval hydrated from snapshot preserves content on approval.decide.
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-q",
		SessionID: "sess-q",
	})
	subEnv.NodeID = "node-q"
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)
	_ = readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)

	snapEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSnapshot, map[string]any{
		"header":  map[string]any{"id": "sess-q", "nodeId": "node-q", "status": "needs_permission"},
		"seq":     2,
		"entries": []any{},
		"pendingApprovals": []map[string]any{
			{
				"approvalId": "appr-q-1",
				"nodeId":     "node-q",
				"sessionId":  "sess-q",
				"kind":       "question",
				"receivedAt": time.Now().UTC().Format(time.RFC3339),
				"question": map[string]any{
					"mode":    "form",
					"message": "Choose deploy target",
				},
			},
		},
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
