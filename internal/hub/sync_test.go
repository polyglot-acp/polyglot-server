package hub_test

import (
	"testing"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func TestHubSyncFromSeqDeltaReplayAndPromptIdempotency(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Node A", auth.RoleNode)
	_, clientWS := th.pairAndDial("Client B", auth.RoleClient)

	registerNode(t, nodeWS, "node-sync", "Node A", []protocol.SessionSummary{
		{ID: "sess-1", Title: "Sync Test", WorkspacePath: "/repo", AgentID: "agy", Status: "running"},
	})

	// Node emits 3 sequential deltas (seq 1, 2, 3) into Hub's sync ring buffer.
	for seq := int64(1); seq <= 3; seq++ {
		deltaEnv, _ := protocol.NewEnvelope(protocol.TypeSessionDelta, protocol.SessionDeltaPayload{
			NodeID:    "node-sync",
			SessionID: "sess-1",
			Seq:       seq,
			Ops: []protocol.TranscriptDeltaOp{
				{Op: "text_append", EntryID: "e1", Field: "text", Delta: "chunk"},
			},
		})
		deltaEnv.NodeID = "node-sync"
		writeEnvelope(t, nodeWS, deltaEnv)
	}

	// Synchronize briefly by issuing a heartbeat on nodeWS so all 3 deltas are processed by Hub.
	hbEnv, _ := protocol.NewEnvelope(protocol.TypeNodeHeartbeat, protocol.NodeHeartbeatPayload{NodeID: "node-sync"})
	writeEnvelope(t, nodeWS, hbEnv)
	_ = readUntilType(t, nodeWS, protocol.TypeNodeHeartbeat)

	// 1. Client reconnects with fromSeq=1 -> Hub replays seq 2 and seq 3 directly from cache!
	fromSeq := int64(1)
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-sync",
		SessionID: "sess-1",
		FromSeq:   &fromSeq,
	})
	writeEnvelope(t, clientWS, subEnv)

	ack := readUntilType(t, clientWS, protocol.TypeAck)
	if ack.CorrelationID != subEnv.ID {
		t.Fatalf("ack correlationId = %q, want %q", ack.CorrelationID, subEnv.ID)
	}
	ackPayload, err := protocol.DecodePayload[protocol.AckPayload](ack)
	if err != nil || ackPayload.Detail != "replayed" {
		t.Fatalf("expected ack detail=replayed, got %+v (err=%v)", ackPayload, err)
	}

	d2 := readUntilType(t, clientWS, protocol.TypeSessionDelta)
	d3 := readUntilType(t, clientWS, protocol.TypeSessionDelta)
	p2, _ := protocol.DecodePayload[protocol.SessionDeltaPayload](d2)
	p3, _ := protocol.DecodePayload[protocol.SessionDeltaPayload](d3)
	if p2.Seq != 2 || p3.Seq != 3 {
		t.Fatalf("replayed seqs = [%d, %d], want [2, 3]", p2.Seq, p3.Seq)
	}

	// 2. Client sends prompt with clientMessageId twice -> first reaches Node, second gets ack(duplicate_ignored).
	prompt1, _ := protocol.NewEnvelope(protocol.TypePromptSend, protocol.SessionPromptPayload{
		NodeID:          "node-sync",
		SessionID:       "sess-1",
		Prompt:          "Deploy safely",
		ClientMessageID: "cmid-42",
	})
	writeEnvelope(t, clientWS, prompt1)
	fwd := readUntilType(t, nodeWS, protocol.TypePromptSend)
	if fwd.CorrelationID != prompt1.ID {
		t.Fatalf("expected prompt1 forwarded to node, got corr=%q", fwd.CorrelationID)
	}

	prompt2, _ := protocol.NewEnvelope(protocol.TypePromptSend, protocol.SessionPromptPayload{
		NodeID:          "node-sync",
		SessionID:       "sess-1",
		Prompt:          "Deploy safely",
		ClientMessageID: "cmid-42",
	})
	writeEnvelope(t, clientWS, prompt2)
	dupAck := readUntilType(t, clientWS, protocol.TypeAck)
	dupPayload, _ := protocol.DecodePayload[protocol.AckPayload](dupAck)
	if dupAck.CorrelationID != prompt2.ID || dupPayload.Detail != "duplicate_ignored" {
		t.Fatalf("expected duplicate_ignored ack for retry, got corr=%q payload=%+v", dupAck.CorrelationID, dupPayload)
	}
}

func TestHubPaginationRPCRelayAndInventoryCounts(t *testing.T) {
	t.Parallel()

	th := newTestHarness(t)
	_, nodeWS := th.pairAndDial("Node Pager", auth.RoleNode)
	_, clientWS := th.pairAndDial("Client Pager", auth.RoleClient)

	registerNode(t, nodeWS, "node-page", "Node Pager", []protocol.SessionSummary{
		{ID: "sess-a", Title: "Recent A", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"},
	})

	// 1. Node publishes capped node.inventory with totalSessionCount=120, hasMoreSessions=true.
	total := 120
	invEnv, _ := protocol.NewEnvelope(protocol.TypeNodeInventory, protocol.NodeInventoryPayload{
		NodeID:            "node-page",
		Projects:          []protocol.ProjectSummary{},
		Sessions:          []protocol.SessionSummary{{ID: "sess-a", Title: "Recent A", WorkspacePath: "/repo", AgentID: "agy", Status: "idle"}},
		TotalSessionCount: &total,
		HasMoreSessions:   true,
	})
	invEnv.NodeID = "node-page"
	writeEnvelope(t, nodeWS, invEnv)

	invFwd := readUntilType(t, clientWS, protocol.TypeNodeInventory)
	invPayload, err := protocol.DecodePayload[protocol.NodeInventoryPayload](invFwd)
	if err != nil || invPayload.TotalSessionCount == nil || *invPayload.TotalSessionCount != 120 || !invPayload.HasMoreSessions {
		t.Fatalf("expected capped inventory metadata forwarded, got %+v (err=%v)", invPayload, err)
	}

	nodes := th.hub.ListNodes()
	if len(nodes) != 1 || nodes[0].TotalSessionCount != 120 || !nodes[0].HasMoreSessions {
		t.Fatalf("ListNodes() did not retain pagination metadata: %+v", nodes)
	}

	// 2. Client sends session.subscribe with tailLimit=50 -> Hub forwards tailLimit intact to Node.
	tail := 50
	subEnv, _ := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    "node-page",
		SessionID: "sess-a",
		TailLimit: &tail,
	})
	writeEnvelope(t, clientWS, subEnv)
	_ = readUntilType(t, clientWS, protocol.TypeAck)

	subFwd := readUntilType(t, nodeWS, protocol.TypeSessionSubscribe)
	subPayload, err := protocol.DecodePayload[protocol.SessionSubscribePayload](subFwd)
	if err != nil || subPayload.TailLimit == nil || *subPayload.TailLimit != 50 {
		t.Fatalf("expected tailLimit=50 forwarded to node, got %+v (err=%v)", subPayload, err)
	}

	// 3. Client sends session.entries.page -> Hub relays correlated RPC to Node and routes ack back to Client.
	before := 40
	pageReq, _ := protocol.NewEnvelope(protocol.TypeSessionEntriesPage, protocol.SessionEntriesPagePayload{
		NodeID:    "node-page",
		SessionID: "sess-a",
		BeforeSeq: &before,
		Limit:     25,
	})
	writeEnvelope(t, clientWS, pageReq)

	pageFwd := readUntilType(t, nodeWS, protocol.TypeSessionEntriesPage)
	if pageFwd.CorrelationID != pageReq.ID {
		t.Fatalf("session.entries.page corr=%q, want %q", pageFwd.CorrelationID, pageReq.ID)
	}
	pageReply, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":            true,
		"sessionId":     "sess-a",
		"entries":       []any{},
		"hasMoreBefore": false,
	})
	pageReply.CorrelationID = pageFwd.CorrelationID
	pageReply.NodeID = "node-page"
	writeEnvelope(t, nodeWS, pageReply)

	clientPageAck := readUntilType(t, clientWS, protocol.TypeAck)
	if clientPageAck.CorrelationID != pageReq.ID {
		t.Fatalf("client page ack corr=%q, want %q", clientPageAck.CorrelationID, pageReq.ID)
	}

	// 4. Client sends node.sessions.list -> Hub relays correlated RPC to Node and routes ack back to Client.
	listReq, _ := protocol.NewEnvelope(protocol.TypeNodeSessionsList, protocol.NodeSessionsListPayload{
		NodeID: "node-page",
		Limit:  30,
		Offset: 50,
	})
	writeEnvelope(t, clientWS, listReq)

	listFwd := readUntilType(t, nodeWS, protocol.TypeNodeSessionsList)
	if listFwd.CorrelationID != listReq.ID {
		t.Fatalf("node.sessions.list corr=%q, want %q", listFwd.CorrelationID, listReq.ID)
	}
	listReply, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":         true,
		"sessions":   []any{},
		"totalCount": 120,
		"hasMore":    true,
	})
	listReply.CorrelationID = listFwd.CorrelationID
	listReply.NodeID = "node-page"
	writeEnvelope(t, nodeWS, listReply)

	clientListAck := readUntilType(t, clientWS, protocol.TypeAck)
	if clientListAck.CorrelationID != listReq.ID {
		t.Fatalf("client list ack corr=%q, want %q", clientListAck.CorrelationID, listReq.ID)
	}
}
