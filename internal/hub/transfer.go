package hub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	// MaxHTTPTransferChunkBytes caps the raw binary body of a single HTTP chunk
	// upload so its base64-wrapped WS frame stays bounded well below the 16 MiB
	// WebSocket frame ceiling and never spikes Hub memory.
	MaxHTTPTransferChunkBytes = 2 << 20 // 2 MiB

	defaultTransferChunkTimeout = 30 * time.Second
)

type pendingHTTPRPCWaiter struct {
	nodeID     string
	targetPeer *Peer
	ch         chan protocol.Envelope
}

func (h *Hub) handleNodeFileTransferInit(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeFileTransferInitPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	transferID := strings.TrimSpace(payload.TransferID)
	filename := strings.TrimSpace(payload.Filename)
	if targetNodeID == "" || transferID == "" || filename == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.file.transfer.init requires nodeId, transferId, and filename"))
		return
	}
	payload.NodeID = targetNodeID
	payload.TransferID = transferID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeNodeFileTransferInit, payload)
}

func (h *Hub) handleNodeFileTransferChunk(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeFileTransferChunkPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	transferID := strings.TrimSpace(payload.TransferID)
	if targetNodeID == "" || transferID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.file.transfer.chunk requires nodeId and transferId"))
		return
	}
	payload.NodeID = targetNodeID
	payload.TransferID = transferID
	h.forwardCorrelatedNodeTransfer(peer, env, targetNodeID, protocol.TypeNodeFileTransferChunk, payload)
}

func (h *Hub) handleNodeFileTransferCommit(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeFileTransferCommitPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	transferID := strings.TrimSpace(payload.TransferID)
	if targetNodeID == "" || transferID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.file.transfer.commit requires nodeId and transferId"))
		return
	}
	payload.NodeID = targetNodeID
	payload.TransferID = transferID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeNodeFileTransferCommit, payload)
}

func (h *Hub) handleNodeFileTransferAbort(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeFileTransferAbortPayload](env)
	if err != nil {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", err.Error()))
		return
	}
	targetNodeID := firstNonEmpty(payload.NodeID, env.NodeID)
	transferID := strings.TrimSpace(payload.TransferID)
	if targetNodeID == "" || transferID == "" {
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "invalid_payload", "node.file.transfer.abort requires nodeId and transferId"))
		return
	}
	payload.NodeID = targetNodeID
	payload.TransferID = transferID
	h.forwardCorrelatedNodeRequest(peer, env, targetNodeID, protocol.TypeNodeFileTransferAbort, payload)
}

// forwardCorrelatedNodeTransfer forwards a bulk transfer chunk to the target
// Node over its low-priority backpressured transfer lane.
func (h *Hub) forwardCorrelatedNodeTransfer(peer *Peer, env protocol.Envelope, targetNodeID string, msgType string, payload any) {
	h.mu.Lock()
	entry, ok := h.nodes[targetNodeID]
	if !ok {
		h.mu.Unlock()
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "node_offline", fmt.Sprintf("node %q is offline", targetNodeID)))
		return
	}
	if env.ID != "" {
		h.pendingRequests[env.ID] = pendingRequest{requester: peer, targetPeer: entry.peer}
	}
	nodePeer := entry.peer
	h.mu.Unlock()

	fwd, err := protocol.NewEnvelope(msgType, payload)
	if err != nil {
		h.clearPendingRequest(env.ID, peer)
		peer.SendPriority(protocol.NewErrorEnvelope(env.ID, "internal_error", err.Error()))
		return
	}
	fwd.NodeID = targetNodeID
	fwd.CorrelationID = env.ID

	timeout := h.writeTimeout
	if timeout <= 0 {
		timeout = defaultWriteTimeout
	}
	sendCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := nodePeer.SendTransfer(sendCtx, fwd); err != nil {
		h.clearPendingRequest(env.ID, peer)
		code := "transfer_backpressure"
		msg := fmt.Sprintf("node %q transfer queue saturated; retry chunk", targetNodeID)
		if errors.Is(err, ErrPeerClosed) {
			code = "node_offline"
			msg = fmt.Sprintf("node %q disconnected", targetNodeID)
		}
		errEnv, _ := protocol.NewEnvelope(protocol.TypeError, protocol.ErrorPayload{
			Code:      code,
			Message:   msg,
			Retryable: true,
		})
		errEnv.CorrelationID = env.ID
		peer.SendPriority(errEnv)
	}
}

func (h *Hub) clearPendingRequest(reqID string, owner *Peer) {
	if reqID == "" {
		return
	}
	h.mu.Lock()
	if cur, ok := h.pendingRequests[reqID]; ok && cur.requester == owner {
		delete(h.pendingRequests, reqID)
	}
	h.mu.Unlock()
}

// CallNode dispatches a correlated Hub Protocol v1 request to an online Node and
// waits for its correlated ack or error reply. When lowPriority is true, the
// frame is dispatched on the Node's backpressured transfer lane.
func (h *Hub) CallNode(ctx context.Context, targetNodeID, msgType string, payload any, lowPriority bool) (protocol.Envelope, error) {
	fwd, err := protocol.NewEnvelope(msgType, payload)
	if err != nil {
		return protocol.Envelope{}, err
	}
	fwd.NodeID = targetNodeID
	fwd.CorrelationID = fwd.ID

	waiter := &pendingHTTPRPCWaiter{
		nodeID: targetNodeID,
		ch:     make(chan protocol.Envelope, 1),
	}

	h.mu.Lock()
	entry, ok := h.nodes[targetNodeID]
	if !ok {
		h.mu.Unlock()
		errEnv := protocol.NewErrorEnvelope(fwd.ID, "node_offline", fmt.Sprintf("node %q is offline", targetNodeID))
		errEnv.NodeID = targetNodeID
		return errEnv, nil
	}
	waiter.targetPeer = entry.peer
	h.pendingHTTPRPC[fwd.ID] = waiter
	nodePeer := entry.peer
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		if cur, exists := h.pendingHTTPRPC[fwd.ID]; exists && cur == waiter {
			delete(h.pendingHTTPRPC, fwd.ID)
		}
		h.mu.Unlock()
	}()

	if lowPriority {
		if err := nodePeer.SendTransfer(ctx, fwd); err != nil {
			if errors.Is(err, ErrPeerClosed) {
				errEnv := protocol.NewErrorEnvelope(fwd.ID, "node_offline", fmt.Sprintf("node %q disconnected", targetNodeID))
				errEnv.NodeID = targetNodeID
				return errEnv, nil
			}
			return protocol.Envelope{}, err
		}
	} else if !nodePeer.SendPriority(fwd) {
		errEnv := protocol.NewErrorEnvelope(fwd.ID, "node_offline", fmt.Sprintf("node %q disconnected", targetNodeID))
		errEnv.NodeID = targetNodeID
		return errEnv, nil
	}

	select {
	case reply := <-waiter.ch:
		return reply, nil
	case <-ctx.Done():
		return protocol.Envelope{}, ctx.Err()
	}
}

// ServeNodeTransferChunkUpload bridges binary HTTP chunk uploads
// (`PUT /v1/nodes/{nodeId}/transfers/{transferId}/chunks?offset=<n>`) directly
// into the target Node's low-priority `node.file.transfer.chunk` relay lane
// without writing file bytes to Hub disk.
func (h *Hub) ServeNodeTransferChunkUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeHubJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"ok":    false,
			"code":  "method_not_allowed",
			"error": "Method not allowed",
		})
		return
	}
	if _, ok := auth.DeviceFromContext(r.Context()); !ok {
		writeHubJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":    false,
			"code":  "unauthorized",
			"error": "Unauthorized",
		})
		return
	}

	nodeID := strings.TrimSpace(r.PathValue("nodeId"))
	transferID := strings.TrimSpace(r.PathValue("transferId"))
	if nodeID == "" || transferID == "" {
		writeHubJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"code":  "invalid_payload",
			"error": "nodeId and transferId path parameters are required",
		})
		return
	}

	offsetRaw := strings.TrimSpace(r.URL.Query().Get("offset"))
	if offsetRaw == "" {
		writeHubJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"code":  "invalid_payload",
			"error": "offset query parameter is required",
		})
		return
	}
	offset, err := strconv.ParseUint(offsetRaw, 10, 64)
	if err != nil {
		writeHubJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"code":  "invalid_payload",
			"error": "offset must be a non-negative integer",
		})
		return
	}

	var isLast *bool
	if rawLast := strings.TrimSpace(r.URL.Query().Get("isLast")); rawLast != "" {
		parsed, parseErr := strconv.ParseBool(rawLast)
		if parseErr != nil {
			writeHubJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"code":  "invalid_payload",
				"error": "isLast must be a boolean",
			})
			return
		}
		isLast = &parsed
	}

	if r.Body == nil {
		writeHubJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"code":  "invalid_payload",
			"error": "missing chunk body",
		})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxHTTPTransferChunkBytes+1))
	if err != nil {
		writeHubJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"code":  "read_failed",
			"error": "failed to read chunk body",
		})
		return
	}
	if len(body) > MaxHTTPTransferChunkBytes {
		writeHubJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"ok":    false,
			"code":  "chunk_too_large",
			"error": fmt.Sprintf("chunk exceeds maximum size of %d bytes", MaxHTTPTransferChunkBytes),
		})
		return
	}

	payload := protocol.NodeFileTransferChunkPayload{
		NodeID:     nodeID,
		TransferID: transferID,
		Offset:     offset,
		DataBase64: base64.StdEncoding.EncodeToString(body),
		IsLast:     isLast,
	}

	callCtx, cancel := context.WithTimeout(r.Context(), defaultTransferChunkTimeout)
	defer cancel()

	reply, err := h.CallNode(callCtx, nodeID, protocol.TypeNodeFileTransferChunk, payload, true)
	if err != nil {
		status := http.StatusGatewayTimeout
		code := "transfer_timeout"
		if errors.Is(err, context.Canceled) {
			status = http.StatusRequestTimeout
			code = "transfer_canceled"
		}
		writeHubJSON(w, status, map[string]any{
			"ok":        false,
			"code":      code,
			"error":     err.Error(),
			"retryable": true,
		})
		return
	}

	if reply.Type == protocol.TypeAck {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if len(reply.Payload) > 0 {
			_, _ = w.Write(reply.Payload)
		} else {
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
		return
	}

	errPayload, decErr := protocol.DecodePayload[protocol.ErrorPayload](reply)
	if decErr != nil {
		writeHubJSON(w, http.StatusBadGateway, map[string]any{
			"ok":    false,
			"code":  "upstream_error",
			"error": "invalid error reply from node",
		})
		return
	}

	status := mapTransferErrorStatus(errPayload.Code)
	writeHubJSON(w, status, map[string]any{
		"ok":        false,
		"code":      errPayload.Code,
		"error":     errPayload.Message,
		"retryable": errPayload.Retryable || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout,
	})
}

func mapTransferErrorStatus(code string) int {
	switch code {
	case "node_offline", "transfer_backpressure":
		return http.StatusServiceUnavailable
	case "transfer_not_found":
		return http.StatusNotFound
	case "offset_mismatch":
		return http.StatusConflict
	case "file_too_large", "chunk_too_large":
		return http.StatusRequestEntityTooLarge
	case "invalid_payload", "invalid_base64", "invalid_filename", "invalid_transfer_id", "unsupported_transport", "checksum_mismatch":
		return http.StatusBadRequest
	default:
		return http.StatusBadGateway
	}
}

func writeHubJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
