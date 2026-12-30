package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	// DefaultFileStreamHandshakeTimeout caps how long GET /v1/nodes/{nodeId}/files/raw
	// waits for the target Node to connect PUT /v1/nodes/{nodeId}/file-streams/{streamId}.
	DefaultFileStreamHandshakeTimeout = 15 * time.Second

	// DefaultMaxFileStreamsPerUser caps concurrent active raw binary HTTP file streams
	// per authenticated user tenant to protect Hub goroutines and sockets.
	DefaultMaxFileStreamsPerUser = 8

	// MaxFileStreamBytes caps the maximum payload accepted on a single Hub raw
	// binary file stream upload (64 MiB).
	MaxFileStreamBytes int64 = 64 << 20
)

var errFileStreamTooLarge = errors.New("file stream exceeds maximum allowed size")

type fileStreamHandshake struct {
	contentType   string
	contentLength string
	etag          string

	errStatus int
	errCode   string
	errMsg    string
}

type pendingFileStream struct {
	streamID   string
	nodeID     string
	userKey    string
	nodeDevice auth.DeviceRecord
	pipeReader *io.PipeReader
	pipeWriter *io.PipeWriter
	readyCh    chan fileStreamHandshake
	doneCh     chan struct{}
	doneOnce   sync.Once

	mu      sync.Mutex
	claimed bool
}

func (s *pendingFileStream) claim() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claimed {
		return false
	}
	s.claimed = true
	return true
}

func (s *pendingFileStream) failHandshake(status int, code, msg string) bool {
	return s.failHandshakeWithETag(status, code, msg, "")
}

func (s *pendingFileStream) failHandshakeWithETag(status int, code, msg, etag string) bool {
	if !s.claim() {
		return false
	}
	s.readyCh <- fileStreamHandshake{
		etag:      strings.TrimSpace(etag),
		errStatus: status,
		errCode:   code,
		errMsg:    msg,
	}
	return true
}

func (s *pendingFileStream) markDone() {
	s.doneOnce.Do(func() {
		close(s.doneCh)
	})
}

func newFileStreamID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("fs_%d", time.Now().UTC().UnixNano())
	}
	return "fs_" + hex.EncodeToString(b[:])
}

func sameFileStreamTenant(a, b auth.DeviceRecord) bool {
	return strings.TrimSpace(a.UserID) == strings.TrimSpace(b.UserID)
}

// ActiveFileStreamCount returns the number of currently registered in-flight HTTP file streams.
func (h *Hub) ActiveFileStreamCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.fileStreams)
}

func (h *Hub) releaseFileStream(stream *pendingFileStream) {
	if stream == nil {
		return
	}
	stream.claim()
	stream.markDone()
	_ = stream.pipeReader.CloseWithError(context.Canceled)

	h.mu.Lock()
	if cur, ok := h.fileStreams[stream.streamID]; ok && cur == stream {
		delete(h.fileStreams, stream.streamID)
		if count := h.userActiveFileStreams[stream.userKey]; count <= 1 {
			delete(h.userActiveFileStreams, stream.userKey)
		} else {
			h.userActiveFileStreams[stream.userKey] = count - 1
		}
	}
	h.mu.Unlock()
}

// ServeNodeFileRawDownload streams raw binary file bytes from a target Node to an
// authenticated consumer over `GET /v1/nodes/{nodeId}/files/raw` through a
// zero-buffer synchronous `io.Pipe` with zero Hub disk persistence.
func (h *Hub) ServeNodeFileRawDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeHubJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"ok":    false,
			"code":  "method_not_allowed",
			"error": "Method not allowed",
		})
		return
	}
	requester, ok := auth.DeviceFromContext(r.Context())
	if !ok {
		writeHubJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":    false,
			"code":  "unauthorized",
			"error": "Unauthorized",
		})
		return
	}

	nodeID := strings.TrimSpace(r.PathValue("nodeId"))
	q := r.URL.Query()
	rawPath := strings.TrimSpace(q.Get("path"))
	rawWorkspacePath := strings.TrimSpace(q.Get("workspacePath"))
	rawSessionID := strings.TrimSpace(q.Get("sessionId"))
	rawEntryID := strings.TrimSpace(q.Get("entryId"))
	rawTraceEntryID := strings.TrimSpace(q.Get("traceEntryId"))
	rawAssetID := strings.TrimSpace(q.Get("assetId"))

	if nodeID == "" {
		writeHubJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"code":  "invalid_payload",
			"error": "nodeId path parameter is required",
		})
		return
	}

	hasPathParams := rawPath != "" || rawWorkspacePath != ""
	hasEntryAssetParams := rawSessionID != "" || rawEntryID != "" || rawTraceEntryID != "" || rawAssetID != ""
	if hasPathParams && hasEntryAssetParams {
		writeHubJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"code":  "invalid_payload",
			"error": "path and entry asset query parameters are mutually exclusive",
		})
		return
	}

	var (
		workspacePath *string
		streamSource  *protocol.NodeFileStreamSource
		legacyPath    string
	)
	if hasEntryAssetParams {
		if rawSessionID == "" || rawEntryID == "" || rawAssetID == "" {
			writeHubJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"code":  "invalid_payload",
				"error": "entry asset stream requires sessionId, entryId, and assetId query parameters",
			})
			return
		}
		var traceEntryID *string
		if rawTraceEntryID != "" {
			traceEntryID = &rawTraceEntryID
		}
		streamSource = &protocol.NodeFileStreamSource{
			Kind:         protocol.FileStreamSourceKindEntryAsset,
			SessionID:    rawSessionID,
			EntryID:      rawEntryID,
			TraceEntryID: traceEntryID,
			AssetID:      rawAssetID,
		}
	} else {
		if rawPath == "" {
			writeHubJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"code":  "invalid_payload",
				"error": "nodeId path parameter and either path or (sessionId, entryId, assetId) query parameters are required",
			})
			return
		}
		if rawWorkspacePath != "" {
			workspacePath = &rawWorkspacePath
		}
		legacyPath = rawPath
		streamSource = &protocol.NodeFileStreamSource{
			Kind:          protocol.FileStreamSourceKindPath,
			Path:          rawPath,
			WorkspacePath: workspacePath,
		}
	}

	var maxWidth *int
	if rawMaxW := strings.TrimSpace(q.Get("maxWidth")); rawMaxW != "" {
		parsed, err := strconv.Atoi(rawMaxW)
		if err != nil || parsed <= 0 {
			writeHubJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"code":  "invalid_payload",
				"error": "maxWidth must be a positive integer",
			})
			return
		}
		maxWidth = &parsed
	}

	userKey := strings.TrimSpace(requester.UserID)
	streamID := newFileStreamID()
	pr, pw := io.Pipe()

	h.mu.Lock()
	entry, exists := h.nodes[nodeID]
	if !exists || entry == nil || entry.peer == nil {
		h.mu.Unlock()
		_ = pr.Close()
		_ = pw.Close()
		writeHubJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":    false,
			"code":  "node_offline",
			"error": fmt.Sprintf("node %q is offline", nodeID),
		})
		return
	}
	if !sameFileStreamTenant(requester, entry.peer.device) {
		h.mu.Unlock()
		_ = pr.Close()
		_ = pw.Close()
		writeHubJSON(w, http.StatusForbidden, map[string]any{
			"ok":    false,
			"code":  "forbidden",
			"error": fmt.Sprintf("cross-tenant file stream access to node %q is forbidden", nodeID),
		})
		return
	}
	if h.userActiveFileStreams[userKey] >= h.maxFileStreamsPerUser {
		h.mu.Unlock()
		_ = pr.Close()
		_ = pw.Close()
		writeHubJSON(w, http.StatusTooManyRequests, map[string]any{
			"ok":    false,
			"code":  "too_many_streams",
			"error": fmt.Sprintf("active file stream limit (%d) reached for user", h.maxFileStreamsPerUser),
		})
		return
	}

	stream := &pendingFileStream{
		streamID:   streamID,
		nodeID:     nodeID,
		userKey:    userKey,
		nodeDevice: entry.peer.device,
		pipeReader: pr,
		pipeWriter: pw,
		readyCh:    make(chan fileStreamHandshake, 1),
		doneCh:     make(chan struct{}),
	}
	h.fileStreams[streamID] = stream
	h.userActiveFileStreams[userKey]++
	nodePeer := entry.peer
	h.mu.Unlock()

	defer h.releaseFileStream(stream)

	ifNoneMatch := strings.TrimSpace(r.Header.Get("If-None-Match"))

	pullEnv, err := protocol.NewEnvelope(protocol.TypeNodeFileStreamPull, protocol.NodeFileStreamPullPayload{
		NodeID:        nodeID,
		StreamID:      streamID,
		Source:        streamSource,
		Path:          legacyPath,
		WorkspacePath: workspacePath,
		MaxWidth:      maxWidth,
		IfNoneMatch:   ifNoneMatch,
	})
	if err != nil {
		writeHubJSON(w, http.StatusInternalServerError, map[string]any{
			"ok":    false,
			"code":  "internal_error",
			"error": err.Error(),
		})
		return
	}
	pullEnv.NodeID = nodeID
	if !nodePeer.SendPriority(pullEnv) {
		writeHubJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":    false,
			"code":  "node_offline",
			"error": fmt.Sprintf("node %q disconnected", nodeID),
		})
		return
	}

	handshakeTimeout := h.fileStreamHandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = DefaultFileStreamHandshakeTimeout
	}
	timer := time.NewTimer(handshakeTimeout)
	defer timer.Stop()

	var hs fileStreamHandshake
	select {
	case hs = <-stream.readyCh:
	case <-r.Context().Done():
		return
	case <-timer.C:
		writeHubJSON(w, http.StatusGatewayTimeout, map[string]any{
			"ok":    false,
			"code":  "stream_timeout",
			"error": "timed out waiting for node to start file stream",
		})
		return
	}

	if hs.errStatus == http.StatusNotModified {
		etag := strings.TrimSpace(hs.etag)
		if etag == "" {
			etag = ifNoneMatch
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if hs.errStatus != 0 {
		writeHubJSON(w, hs.errStatus, map[string]any{
			"ok":    false,
			"code":  hs.errCode,
			"error": hs.errMsg,
		})
		return
	}

	contentType := strings.TrimSpace(hs.contentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "private, no-store")
	if hs.contentLength != "" {
		w.Header().Set("Content-Length", hs.contentLength)
	}
	if hs.etag != "" {
		w.Header().Set("ETag", hs.etag)
	}
	w.WriteHeader(http.StatusOK)

	copyDone := make(chan struct{})
	go func() {
		select {
		case <-r.Context().Done():
			_ = pr.CloseWithError(r.Context().Err())
		case <-copyDone:
		}
	}()

	_, copyErr := io.Copy(w, pr)
	close(copyDone)
	if copyErr != nil && r.Context().Err() == nil {
		// Abort the HTTP stream without sending a terminating chunk so the
		// consumer never mistakes a truncated body for a complete 200 OK.
		panic(http.ErrAbortHandler)
	}
}

// ServeNodeFileStreamUpload accepts raw binary file bytes uploaded by a target Node
// on `PUT /v1/nodes/{nodeId}/file-streams/{streamId}` and pipes them synchronously
// to the waiting HTTP GET consumer without buffering or disk writes.
func (h *Hub) ServeNodeFileStreamUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeHubJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"ok":    false,
			"code":  "method_not_allowed",
			"error": "Method not allowed",
		})
		return
	}
	uploader, ok := auth.DeviceFromContext(r.Context())
	if !ok {
		writeHubJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":    false,
			"code":  "unauthorized",
			"error": "Unauthorized",
		})
		return
	}

	nodeID := strings.TrimSpace(r.PathValue("nodeId"))
	streamID := strings.TrimSpace(r.PathValue("streamId"))
	if nodeID == "" || streamID == "" {
		writeHubJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"code":  "invalid_payload",
			"error": "nodeId and streamId path parameters are required",
		})
		return
	}

	h.mu.RLock()
	stream, exists := h.fileStreams[streamID]
	h.mu.RUnlock()
	if !exists || stream == nil {
		writeHubJSON(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"code":  "stream_not_found",
			"error": "file stream does not exist or already expired",
		})
		return
	}

	if stream.nodeID != nodeID ||
		!sameFileStreamTenant(uploader, stream.nodeDevice) ||
		uploader.ID != stream.nodeDevice.ID {
		writeHubJSON(w, http.StatusForbidden, map[string]any{
			"ok":    false,
			"code":  "forbidden",
			"error": "uploading device does not own target node file stream",
		})
		return
	}

	maxBytes := h.maxFileStreamBytes
	if maxBytes <= 0 {
		maxBytes = MaxFileStreamBytes
	}
	if r.ContentLength > maxBytes {
		msg := fmt.Sprintf("file stream exceeds maximum allowed size (%d bytes)", maxBytes)
		if !stream.failHandshake(http.StatusRequestEntityTooLarge, "file_too_large", msg) {
			writeHubJSON(w, http.StatusConflict, map[string]any{
				"ok":    false,
				"code":  "stream_already_claimed",
				"error": "file stream was already claimed or cancelled",
			})
			return
		}
		writeHubJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"ok":    false,
			"code":  "file_too_large",
			"error": msg,
		})
		return
	}

	if !stream.claim() {
		writeHubJSON(w, http.StatusConflict, map[string]any{
			"ok":    false,
			"code":  "stream_already_claimed",
			"error": "file stream was already claimed or cancelled",
		})
		return
	}

	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	contentLength := ""
	if r.ContentLength >= 0 {
		contentLength = strconv.FormatInt(r.ContentLength, 10)
	}
	etag := strings.TrimSpace(r.Header.Get("ETag"))

	stream.readyCh <- fileStreamHandshake{
		contentType:   contentType,
		contentLength: contentLength,
		etag:          etag,
	}

	copyDone := make(chan struct{})
	go func() {
		select {
		case <-r.Context().Done():
			_ = stream.pipeWriter.CloseWithError(r.Context().Err())
		case <-stream.doneCh:
			_ = stream.pipeWriter.CloseWithError(io.ErrClosedPipe)
		case <-copyDone:
		}
	}()

	var written int64
	var copyErr error
	var tooLarge bool
	if r.Body != nil {
		written, copyErr = io.Copy(stream.pipeWriter, io.LimitReader(r.Body, maxBytes))
		if copyErr == nil && written == maxBytes {
			var extra [1]byte
			n, probeErr := io.ReadFull(r.Body, extra[:])
			if n > 0 {
				tooLarge = true
			} else if probeErr != nil && !errors.Is(probeErr, io.EOF) {
				copyErr = probeErr
			}
		}
	}
	close(copyDone)

	if tooLarge {
		_ = stream.pipeWriter.CloseWithError(errFileStreamTooLarge)
		writeHubJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"ok":    false,
			"code":  "file_too_large",
			"error": fmt.Sprintf("file stream exceeds maximum allowed size (%d bytes)", maxBytes),
		})
		return
	}

	if copyErr != nil {
		_ = stream.pipeWriter.CloseWithError(copyErr)
		writeHubJSON(w, http.StatusConflict, map[string]any{
			"ok":    false,
			"code":  "stream_aborted",
			"error": copyErr.Error(),
		})
		return
	}

	_ = stream.pipeWriter.Close()
	writeHubJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"streamId":     streamID,
		"bytesWritten": written,
	})
}

func (h *Hub) handleNodeFileStreamError(peer *Peer, env protocol.Envelope) {
	payload, err := protocol.DecodePayload[protocol.NodeFileStreamErrorPayload](env)
	if err != nil {
		return
	}
	streamID := strings.TrimSpace(payload.StreamID)
	if streamID == "" {
		return
	}

	h.mu.RLock()
	stream, exists := h.fileStreams[streamID]
	h.mu.RUnlock()
	if !exists || stream == nil {
		return
	}
	if !sameFileStreamTenant(peer.device, stream.nodeDevice) || peer.device.ID != stream.nodeDevice.ID {
		return
	}

	code := strings.TrimSpace(payload.Code)
	if code == "" {
		code = "stream_error"
	}
	msg := strings.TrimSpace(payload.Message)
	if msg == "" {
		msg = "node failed to stream requested file"
	}
	status := mapFileStreamErrorStatus(code, payload.StatusCode)
	stream.failHandshakeWithETag(status, code, msg, payload.ETag)
}

func mapFileStreamErrorStatus(code string, explicitStatus int) int {
	if explicitStatus == http.StatusNotModified || code == "not_modified" {
		return http.StatusNotModified
	}
	if explicitStatus >= 400 && explicitStatus <= 599 {
		return explicitStatus
	}
	switch code {
	case "file_not_found", "not_found", "asset_not_found", "entry_not_found", "session_not_found":
		return http.StatusNotFound
	case "file_too_large", "asset_too_large":
		return http.StatusRequestEntityTooLarge
	case "forbidden", "path_outside_workspace":
		return http.StatusForbidden
	case "invalid_payload":
		return http.StatusBadRequest
	case "node_offline":
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadGateway
	}
}
