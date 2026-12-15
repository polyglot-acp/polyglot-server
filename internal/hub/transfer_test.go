package hub_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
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

func newTransferTestServer(t *testing.T) (*auth.Store, *hub.Hub, *httptest.Server) {
	t.Helper()
	store, err := auth.Open("")
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	h := hub.New()
	mux := http.NewServeMux()
	requireAuth := auth.RequireBearer(store)
	mux.Handle("/v1/ws", requireAuth(http.HandlerFunc(h.ServeWS)))
	mux.Handle("/v1/nodes/{nodeId}/transfers/{transferId}/chunks", requireAuth(http.HandlerFunc(h.ServeNodeTransferChunkUpload)))
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		h.Close()
		srv.Close()
	})
	return store, h, srv
}

func pairToken(t *testing.T, store *auth.Store, name, role string) string {
	t.Helper()
	code, err := store.GeneratePairingCode(5*time.Minute, name)
	if err != nil {
		t.Fatalf("GeneratePairingCode(%s) error = %v", name, err)
	}
	_, token, err := store.RedeemPairingCode(code.Code, name, role)
	if err != nil {
		t.Fatalf("RedeemPairingCode(%s) error = %v", name, err)
	}
	return token
}

func dialWithToken(t *testing.T, srv *httptest.Server, token string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + token},
		},
	})
	if err != nil {
		t.Fatalf("websocket.Dial error = %v", err)
	}
	t.Cleanup(func() { _ = ws.CloseNow() })
	return ws
}

func TestNodeFileTransferEndToEndRelay(t *testing.T) {
	store, _, srv := newTransferTestServer(t)

	nodeToken := pairToken(t, store, "desktop-node", auth.RoleNode)
	clientToken := pairToken(t, store, "web-client", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	clientWS := dialWithToken(t, srv, clientToken)

	registerNode(t, nodeWS, "node-a", "Desktop A", nil)

	// 1. Client sends node.file.transfer.init over WS; Node receives and replies ack.
	initEnv, err := protocol.NewEnvelope(protocol.TypeNodeFileTransferInit, protocol.NodeFileTransferInitPayload{
		NodeID:     "node-a",
		TransferID: "xfer-1",
		Filename:   "report.pdf",
		ByteSize:   11,
	})
	if err != nil {
		t.Fatalf("NewEnvelope init error = %v", err)
	}
	initEnv.NodeID = "node-a"
	writeEnvelope(t, clientWS, initEnv)

	nodeInit := readUntilType(t, nodeWS, protocol.TypeNodeFileTransferInit)
	initPayload, err := protocol.DecodePayload[protocol.NodeFileTransferInitPayload](nodeInit)
	if err != nil {
		t.Fatalf("DecodePayload init error = %v", err)
	}
	if initPayload.TransferID != "xfer-1" || initPayload.Filename != "report.pdf" {
		t.Fatalf("unexpected init payload: %+v", initPayload)
	}

	initAck, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":           true,
		"detail":       "transfer_ready",
		"transferId":   "xfer-1",
		"transport":    "relay_chunked",
		"chunkSize":    524288,
		"resumeOffset": 0,
	})
	initAck.CorrelationID = nodeInit.CorrelationID
	initAck.NodeID = "node-a"
	writeEnvelope(t, nodeWS, initAck)

	clientInitAck := readUntilType(t, clientWS, protocol.TypeAck)
	if clientInitAck.CorrelationID != initEnv.ID {
		t.Fatalf("init ack correlationId = %q, want %q", clientInitAck.CorrelationID, initEnv.ID)
	}

	// 2. Client uploads raw binary chunk over HTTP PUT; Node receives chunk on WS and replies ack.
	rawBytes := []byte("hello world")
	nodeDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var env protocol.Envelope
		for {
			if err := wsjson.Read(ctx, nodeWS, &env); err != nil {
				nodeDone <- err
				return
			}
			if env.Type == protocol.TypeNodePresence || env.Type == protocol.TypeNodeInventory {
				continue
			}
			break
		}
		if env.Type != protocol.TypeNodeFileTransferChunk {
			nodeDone <- io.ErrUnexpectedEOF
			return
		}
		chunkReq, err := protocol.DecodePayload[protocol.NodeFileTransferChunkPayload](env)
		if err != nil {
			nodeDone <- err
			return
		}
		decoded, err := base64.StdEncoding.DecodeString(chunkReq.DataBase64)
		if err != nil {
			nodeDone <- err
			return
		}
		if !bytes.Equal(decoded, rawBytes) || chunkReq.Offset != 0 || chunkReq.TransferID != "xfer-1" {
			nodeDone <- io.ErrShortWrite
			return
		}
		ackEnv, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
			"ok":             true,
			"detail":         "chunk_received",
			"transferId":     "xfer-1",
			"receivedOffset": len(decoded),
			"byteSize":       len(decoded),
		})
		ackEnv.CorrelationID = env.CorrelationID
		ackEnv.NodeID = "node-a"
		nodeDone <- wsjson.Write(ctx, nodeWS, ackEnv)
	}()

	req, err := http.NewRequest(http.MethodPut, srv.URL+"/v1/nodes/node-a/transfers/xfer-1/chunks?offset=0&isLast=true", bytes.NewReader(rawBytes))
	if err != nil {
		t.Fatalf("http.NewRequest error = %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+clientToken)
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP PUT chunk error = %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("HTTP PUT status = %d, want 200 (body=%s)", resp.StatusCode, string(body))
	}
	var chunkResp struct {
		OK             bool   `json:"ok"`
		TransferID     string `json:"transferId"`
		ReceivedOffset int    `json:"receivedOffset"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&chunkResp); err != nil {
		t.Fatalf("decode HTTP chunk response: %v", err)
	}
	if !chunkResp.OK || chunkResp.TransferID != "xfer-1" || chunkResp.ReceivedOffset != len(rawBytes) {
		t.Fatalf("unexpected chunk response: %+v", chunkResp)
	}
	if err := <-nodeDone; err != nil {
		t.Fatalf("node chunk handler error = %v", err)
	}

	// 3. Client sends node.file.transfer.commit over WS; Node receives and replies ack.
	commitEnv, _ := protocol.NewEnvelope(protocol.TypeNodeFileTransferCommit, protocol.NodeFileTransferCommitPayload{
		NodeID:     "node-a",
		TransferID: "xfer-1",
	})
	commitEnv.NodeID = "node-a"
	writeEnvelope(t, clientWS, commitEnv)

	nodeCommit := readUntilType(t, nodeWS, protocol.TypeNodeFileTransferCommit)
	commitAck, _ := protocol.NewEnvelope(protocol.TypeAck, map[string]any{
		"ok":         true,
		"detail":     "transfer_committed",
		"transferId": "xfer-1",
		"file": map[string]any{
			"resolvedPath": "/tmp/staging/xfer-1/report.pdf",
		},
	})
	commitAck.CorrelationID = nodeCommit.CorrelationID
	commitAck.NodeID = "node-a"
	writeEnvelope(t, nodeWS, commitAck)

	clientCommitAck := readUntilType(t, clientWS, protocol.TypeAck)
	if clientCommitAck.CorrelationID != commitEnv.ID {
		t.Fatalf("commit ack correlationId = %q, want %q", clientCommitAck.CorrelationID, commitEnv.ID)
	}
}

func TestHTTPTransferChunkErrorMapping(t *testing.T) {
	store, _, srv := newTransferTestServer(t)
	clientToken := pairToken(t, store, "web-client", auth.RoleClient)

	// Offline node -> 503 Service Unavailable.
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/nodes/node-missing/transfers/xfer-1/chunks?offset=0", bytes.NewReader([]byte("abc")))
	req.Header.Set("Authorization", "Bearer "+clientToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT offline node error = %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("offline node status = %d, want 503", resp.StatusCode)
	}

	// Oversized chunk (> MaxHTTPTransferChunkBytes) -> 413.
	oversized := bytes.Repeat([]byte("a"), hub.MaxHTTPTransferChunkBytes+1)
	req2, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/nodes/node-missing/transfers/xfer-1/chunks?offset=0", bytes.NewReader(oversized))
	req2.Header.Set("Authorization", "Bearer "+clientToken)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("PUT oversized chunk error = %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chunk status = %d, want 413", resp2.StatusCode)
	}

	// Node returns offset_mismatch -> 409 Conflict.
	nodeToken := pairToken(t, store, "desktop-node", auth.RoleNode)
	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-err", "Desktop Err", nil)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileTransferChunk)
		errEnv := protocol.NewErrorEnvelope(env.CorrelationID, "offset_mismatch", "expected offset 512")
		errEnv.NodeID = "node-err"
		_ = wsjson.Write(ctx, nodeWS, errEnv)
	}()

	req3, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/nodes/node-err/transfers/xfer-1/chunks?offset=1024", bytes.NewReader([]byte("xyz")))
	req3.Header.Set("Authorization", "Bearer "+clientToken)
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("PUT offset mismatch error = %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusConflict {
		t.Fatalf("offset_mismatch status = %d, want 409", resp3.StatusCode)
	}
}
