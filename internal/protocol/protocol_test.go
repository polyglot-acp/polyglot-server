package protocol

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestEnvelopeRoundTripAndValidation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)
	entryRaw := json.RawMessage(`{"type":"assistant_message","id":"entry-1","seq":0,"timestamp":"` + now.Format(time.RFC3339) + `","text":"Hello from remote desktop","textSlice":{"offsetBytes":0,"lengthBytes":25,"totalBytes":25,"isComplete":true},"isStreaming":false,"agentId":"agy"}`)
	orig := SessionDeltaPayload{
		SessionID:        "session-1",
		Seq:              42,
		CoalesceWindowMs: 16,
		Ops: []TranscriptDeltaOp{
			{
				Op:    "entry_append",
				Entry: entryRaw,
			},
		},
	}

	env, err := NewEnvelope(TypeSessionDelta, orig)
	if err != nil {
		t.Fatalf("NewEnvelope() error = %v", err)
	}
	env.NodeID = "node-a"

	if err := env.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if err := ValidatePayload(TypeSessionDelta, env.Payload); err != nil {
		t.Fatalf("ValidatePayload() error = %v", err)
	}

	wire, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}

	var decoded Envelope
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if decoded.Version != ProtocolVersion || decoded.Type != TypeSessionDelta || decoded.ID == "" {
		t.Fatalf("unexpected envelope header: %+v", decoded)
	}

	payload, err := DecodePayload[SessionDeltaPayload](decoded)
	if err != nil {
		t.Fatalf("DecodePayload() error = %v", err)
	}
	if payload.Seq != 42 || payload.CoalesceWindowMs != 16 || len(payload.Ops) != 1 {
		t.Fatalf("decoded payload mismatch: %+v", payload)
	}
	var gotEntry struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(payload.Ops[0].Entry, &gotEntry); err != nil || gotEntry.Text != "Hello from remote desktop" {
		t.Fatalf("decoded entry mismatch: %s (err=%v)", string(payload.Ops[0].Entry), err)
	}
}

func TestEnvelopeValidateRejectsInvalid(t *testing.T) {
	t.Parallel()

	if err := (Envelope{Version: 99, Type: TypeNodeHeartbeat}).Validate(); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion, got %v", err)
	}
	if err := (Envelope{Version: ProtocolVersion}).Validate(); !errors.Is(err, ErrEmptyType) {
		t.Fatalf("expected ErrEmptyType, got %v", err)
	}
}
