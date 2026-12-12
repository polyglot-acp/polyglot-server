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
