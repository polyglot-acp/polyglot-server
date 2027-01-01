package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

// ErrWorkerDisconnected is returned by internal Hub RPC helpers when the target
// node is offline or disconnects while an RPC or snapshot fetch is in flight.
var ErrWorkerDisconnected = errors.New("worker node disconnected")

// boundProbeTracker tracks exact envelope IDs of internal liveness probes sent by
// Hub to server-dialed bound workers so only Hub's own probe replies are consumed,
// leaving all caller-initiated `session.list.result` replies intact.
type boundProbeTracker struct {
	mu  sync.Mutex
	ids map[string]struct{}
}

func newBoundProbeTracker() *boundProbeTracker {
	return &boundProbeTracker{
		ids: make(map[string]struct{}),
	}
}

func (t *boundProbeTracker) Record(id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	t.mu.Lock()
	t.ids[id] = struct{}{}
	t.mu.Unlock()
}

func (t *boundProbeTracker) Consume(correlationID string) bool {
	correlationID = strings.TrimSpace(correlationID)
	if correlationID == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.ids[correlationID]; !ok {
		return false
	}
	delete(t.ids, correlationID)
	return true
}

// startBoundWorkerProber elicits a live reply from server-dialed bound workers behind
// managed proxies (e.g. AWS Bedrock AgentCore Runtime) that may drop t=0 server-pushed
// frames during upgrade or defer opening the backend socket until the first client frame.
func startBoundWorkerProber(
	ctx context.Context,
	peer *Peer,
	boundNodeID string,
	tracker *boundProbeTracker,
) {
	go func() {
		delays := []time.Duration{
			150 * time.Millisecond,
			500 * time.Millisecond,
			1500 * time.Millisecond,
			3000 * time.Millisecond,
		}
		for _, d := range delays {
			timer := time.NewTimer(d)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if peer.NodeID() != "" {
				return
			}
			if probe, err := protocol.NewEnvelope(protocol.TypeSessionList, protocol.SessionListPayload{}); err == nil {
				probe.NodeID = boundNodeID
				tracker.Record(probe.ID)
				peer.SendPriority(probe)
			}
		}
	}()
}

// registerProvisionalBoundNode registers a live server-dialed cloud worker peer in Hub
// when an upstream WebSocket proxy swallows the daemon's initial t=0 node.register frame
// but the worker proves liveness by answering a tracked probe or sending inventory/heartbeat.
func (h *Hub) registerProvisionalBoundNode(peer *Peer, boundNodeID string) {
	now := h.now().UTC()
	var deliveries []struct {
		target *Peer
		env    protocol.Envelope
	}

	h.mu.Lock()
	var replacedPeer *Peer
	if existing, ok := h.nodes[boundNodeID]; ok {
		if existing.peer == peer {
			h.mu.Unlock()
			return
		}
		replacedPeer = existing.peer
	}
	info := protocol.NodeInfo{
		NodeID:      boundNodeID,
		DeviceID:    peer.device.ID,
		Name:        "Polyglot Cloud Sandbox",
		Kind:        "acpd_daemon",
		Platform:    "linux",
		Online:      true,
		Status:      "online",
		ConnectedAt: now,
		LastSeenAt:  now,
		Projects:    []protocol.ProjectSummary{},
		Sessions:    []protocol.SessionSummary{},
	}
	h.nodes[boundNodeID] = &nodeEntry{
		peer: peer,
		info: info,
	}
	peer.setNodeID(boundNodeID)
	presenceByTenant := make(map[string]protocol.Envelope)
	for _, p := range h.peers {
		if p != peer && p.BoundNodeID() == "" {
			tenantKey := strings.TrimSpace(p.device.UserID)
			pEnv, cached := presenceByTenant[tenantKey]
			if !cached {
				pEnv = h.buildPresenceEnvelopeForDeviceLocked(p.device)
				presenceByTenant[tenantKey] = pEnv
			}
			deliveries = append(deliveries, struct {
				target *Peer
				env    protocol.Envelope
			}{target: p, env: pEnv})
		}
	}
	h.mu.Unlock()

	if replacedPeer != nil {
		replacedPeer.Close()
	}

	h.notifyStats()
	h.logger.Info("hub bound worker provisionally registered after liveness reply", "peerId", peer.id, "nodeId", boundNodeID)
	for _, d := range deliveries {
		d.target.SendDelta(d.env)
	}
}

// boundNodeFieldRule describes the JSON payload fields that carry a bound worker's
// own node identity and must be rewritten to its authoritative boundNodeID.
type boundNodeFieldRule struct {
	topLevelKeys         []string
	nestedHeaderNodeID   bool
	sourceNodeKey        string
	matchingSameNodeKeys []string
}

var boundPayloadRewriteRules = map[string]boundNodeFieldRule{
	protocol.TypeNodeRegister:                {topLevelKeys: []string{"nodeId"}},
	protocol.TypeNodeInventory:               {topLevelKeys: []string{"nodeId"}},
	protocol.TypeNodeHeartbeat:               {topLevelKeys: []string{"nodeId"}},
	protocol.TypeNodePresence:                {topLevelKeys: []string{"nodeId"}},
	protocol.TypeNodeFileStreamError:         {topLevelKeys: []string{"nodeId"}},
	protocol.TypeSessionSnapshot:             {nestedHeaderNodeID: true},
	protocol.TypeApprovalRequested:           {topLevelKeys: []string{"nodeId"}},
	protocol.TypeApprovalRequest:             {topLevelKeys: []string{"nodeId"}},
	protocol.TypeApprovalResolved:            {topLevelKeys: []string{"nodeId"}},
	protocol.TypeKnowledgeChanged:            {topLevelKeys: []string{"authorityNodeId"}},
	protocol.TypeOrchestrationChildCompleted: {sourceNodeKey: "sourceNodeId", matchingSameNodeKeys: []string{"parentNodeId"}},
}

// rewriteInboundBoundEnvelope stamps an authoritative boundNodeID onto an inbound
// worker envelope. Top-level env.NodeID is always stamped in O(1); payload node-identity
// fields are rewritten strictly according to boundPayloadRewriteRules.
func rewriteInboundBoundEnvelope(boundNodeID string, env protocol.Envelope) protocol.Envelope {
	origEnvNodeID := strings.TrimSpace(env.NodeID)
	env.NodeID = boundNodeID
	if len(env.Payload) == 0 {
		return env
	}
	rule, ok := boundPayloadRewriteRules[env.Type]
	if !ok {
		return env
	}
	var obj map[string]any
	if err := json.Unmarshal(env.Payload, &obj); err != nil || obj == nil {
		return env
	}
	changed := false
	for _, key := range rule.topLevelKeys {
		if _, present := obj[key]; present {
			obj[key] = boundNodeID
			changed = true
		}
	}
	if rule.sourceNodeKey != "" {
		if origSourceRaw, present := obj[rule.sourceNodeKey]; present {
			origSource, _ := origSourceRaw.(string)
			origSource = strings.TrimSpace(firstNonEmpty(origSource, origEnvNodeID))
			obj[rule.sourceNodeKey] = boundNodeID
			changed = true
			if origSource != "" {
				for _, matchKey := range rule.matchingSameNodeKeys {
					if val, ok := obj[matchKey].(string); ok && strings.TrimSpace(val) == origSource {
						obj[matchKey] = boundNodeID
					}
				}
			}
		}
	}
	if rule.nestedHeaderNodeID {
		if header, ok := obj["header"].(map[string]any); ok {
			if _, hasHeaderNodeID := header["nodeId"]; hasHeaderNodeID {
				header["nodeId"] = boundNodeID
				changed = true
			}
		}
	}
	if !changed {
		return env
	}
	if rewritten, err := json.Marshal(obj); err == nil {
		env.Payload = rewritten
	}
	return env
}

// stripSelfBoundNodeID clears a parent/caller/source nodeId field when forwarding to a
// bound worker whose own boundNodeID matches that field, so internal `acpd-core`
// instances (e.g. `node_id = "acpd-local"`) recognize same-node relationships locally.
func stripSelfBoundNodeID(target *Peer, field **string) {
	if target == nil || field == nil || *field == nil {
		return
	}
	if boundID := target.BoundNodeID(); boundID != "" && strings.TrimSpace(**field) == boundID {
		*field = nil
	}
}

// FetchSessionSnapshot requests the authoritative canonical TranscriptEntry snapshot for
// (nodeID, sessionID) using Hub Protocol v1 (`session.subscribe` -> `session.snapshot`).
// Used before stopping a cloud worker (worker -> direct / worker -> c2c) so turns produced
// inside the sandbox are synced back cleanly without losing context.
func (h *Hub) FetchSessionSnapshot(
	ctx context.Context,
	nodeID string,
	sessionID string,
) ([]protocol.TranscriptEntry, error) {
	raw, err := h.FetchSessionSnapshotRaw(ctx, nodeID, sessionID)
	if err != nil {
		return nil, err
	}
	var snap protocol.SessionSnapshotPayload
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("decode session.snapshot payload: %w", err)
	}
	entries := make([]protocol.TranscriptEntry, 0, len(snap.Entries))
	for _, rawEntry := range snap.Entries {
		var entry protocol.TranscriptEntry
		if err := json.Unmarshal(rawEntry, &entry); err != nil {
			return nil, fmt.Errorf("decode session.snapshot entry: %w", err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// FetchSessionSnapshotRaw requests the raw JSON `session.snapshot` payload for
// (nodeID, sessionID) over Hub Protocol v1 (`session.subscribe` -> `session.snapshot`).
func (h *Hub) FetchSessionSnapshotRaw(
	ctx context.Context,
	nodeID string,
	sessionID string,
) (json.RawMessage, error) {
	nodeID = strings.TrimSpace(nodeID)
	sessionID = strings.TrimSpace(sessionID)
	if nodeID == "" || sessionID == "" {
		return nil, fmt.Errorf("fetch session snapshot requires nodeId and sessionId")
	}

	subEnv, err := protocol.NewEnvelope(protocol.TypeSessionSubscribe, protocol.SessionSubscribePayload{
		NodeID:    nodeID,
		SessionID: sessionID,
		Trigger:   protocol.SubscribeTriggerAuto,
	})
	if err != nil {
		return nil, err
	}
	subEnv.NodeID = nodeID

	key := sessionKey{nodeID: nodeID, sessionID: sessionID}
	snapCh := make(chan protocol.Envelope, 1)
	errWaiter := &pendingHTTPRPCWaiter{
		nodeID: nodeID,
		ch:     make(chan protocol.Envelope, 1),
	}

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry == nil || entry.peer == nil {
		h.mu.Unlock()
		return nil, fmt.Errorf("%w: node %q is offline", ErrWorkerDisconnected, nodeID)
	}
	nodePeer := entry.peer
	errWaiter.targetPeer = nodePeer
	h.snapshotWaiters[key] = append(h.snapshotWaiters[key], snapCh)
	h.pendingHTTPRPC[subEnv.ID] = errWaiter
	h.mu.Unlock()

	defer func() {
		var sendUnsubPeer *Peer
		h.mu.Lock()
		if cur, exists := h.pendingHTTPRPC[subEnv.ID]; exists && cur == errWaiter {
			delete(h.pendingHTTPRPC, subEnv.ID)
		}
		if list := h.snapshotWaiters[key]; len(list) > 0 {
			filtered := list[:0]
			for _, ch := range list {
				if ch != snapCh {
					filtered = append(filtered, ch)
				}
			}
			if len(filtered) == 0 {
				delete(h.snapshotWaiters, key)
			} else {
				h.snapshotWaiters[key] = filtered
			}
		}
		// Avoid leaving a dangling subscriber refcount on the node when no real
		// client subscribers exist for (nodeID, sessionID).
		if len(h.subs[key]) == 0 {
			if curEntry, online := h.nodes[nodeID]; online && curEntry.peer == nodePeer {
				sendUnsubPeer = nodePeer
			}
		}
		h.mu.Unlock()

		if sendUnsubPeer != nil {
			if unsubEnv, err := protocol.NewEnvelope(protocol.TypeSessionUnsubscribe, protocol.SessionUnsubscribePayload{
				NodeID:    nodeID,
				SessionID: sessionID,
			}); err == nil {
				unsubEnv.NodeID = nodeID
				sendUnsubPeer.SendPriority(unsubEnv)
			}
		}
	}()

	if !nodePeer.SendPriority(subEnv) {
		return nil, fmt.Errorf("%w: node %q send queue closed", ErrWorkerDisconnected, nodeID)
	}

	select {
	case env, open := <-snapCh:
		if !open {
			return nil, fmt.Errorf("%w: node %q disconnected while awaiting session.snapshot", ErrWorkerDisconnected, nodeID)
		}
		return env.Payload, nil

	case errEnv := <-errWaiter.ch:
		if errEnv.Type == protocol.TypeError {
			var p protocol.ErrorPayload
			if err := json.Unmarshal(errEnv.Payload, &p); err == nil && p.Message != "" {
				if p.Code == "node_offline" {
					return nil, fmt.Errorf("%w: %s", ErrWorkerDisconnected, p.Message)
				}
				return nil, fmt.Errorf("node error (%s): %s", p.Code, p.Message)
			}
			return nil, fmt.Errorf("node returned error for session.subscribe")
		}
		return nil, fmt.Errorf("unexpected response %q for session.subscribe", errEnv.Type)

	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *Hub) sendInternalNodeRPC(
	ctx context.Context,
	nodeID string,
	reqType string,
	payload any,
	expectedReplyType string,
) (protocol.Envelope, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return protocol.Envelope{}, fmt.Errorf("%s requires nodeId", reqType)
	}
	reqEnv, err := protocol.NewEnvelope(reqType, payload)
	if err != nil {
		return protocol.Envelope{}, err
	}
	reqEnv.NodeID = nodeID

	waiter := &pendingHTTPRPCWaiter{
		nodeID: nodeID,
		ch:     make(chan protocol.Envelope, 1),
	}

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry == nil || entry.peer == nil {
		h.mu.Unlock()
		return protocol.Envelope{}, fmt.Errorf("%w: node %q is offline", ErrWorkerDisconnected, nodeID)
	}
	nodePeer := entry.peer
	waiter.targetPeer = nodePeer
	h.pendingHTTPRPC[reqEnv.ID] = waiter
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		if cur, exists := h.pendingHTTPRPC[reqEnv.ID]; exists && cur == waiter {
			delete(h.pendingHTTPRPC, reqEnv.ID)
		}
		h.mu.Unlock()
	}()

	if !nodePeer.SendPriority(reqEnv) {
		return protocol.Envelope{}, fmt.Errorf("%w: node %q send queue closed", ErrWorkerDisconnected, nodeID)
	}

	select {
	case reply := <-waiter.ch:
		if reply.Type == protocol.TypeError {
			var p protocol.ErrorPayload
			if err := json.Unmarshal(reply.Payload, &p); err == nil && p.Message != "" {
				if p.Code == "node_offline" {
					return protocol.Envelope{}, fmt.Errorf("%w: %s", ErrWorkerDisconnected, p.Message)
				}
				return protocol.Envelope{}, fmt.Errorf("node error (%s): %s", p.Code, p.Message)
			}
			return protocol.Envelope{}, fmt.Errorf("node returned error for %s", reqType)
		}
		if expectedReplyType != "" && reply.Type != expectedReplyType {
			return protocol.Envelope{}, fmt.Errorf("unexpected response %q for %s (want %q)", reply.Type, reqType, expectedReplyType)
		}
		return reply, nil

	case <-ctx.Done():
		return protocol.Envelope{}, ctx.Err()
	}
}

// FetchSessionEntriesPage issues a single correlated `session.entries.page` RPC to nodeID
// and decodes its `session.entries.page.result` reply (`ADR 0007 §4.8`).
func (h *Hub) FetchSessionEntriesPage(
	ctx context.Context,
	nodeID string,
	req protocol.SessionEntriesPagePayload,
) (protocol.SessionEntriesPageResultPayload, error) {
	req.NodeID = strings.TrimSpace(nodeID)
	reply, err := h.sendInternalNodeRPC(ctx, nodeID, protocol.TypeSessionEntriesPage, req, protocol.TypeSessionEntriesPageResult)
	if err != nil {
		return protocol.SessionEntriesPageResultPayload{}, err
	}
	return protocol.DecodePayload[protocol.SessionEntriesPageResultPayload](reply)
}

// FetchSessionEntryDetail issues a single correlated `session.entry.detail.get` RPC to nodeID
// and decodes its `session.entry.detail.result` reply (`ADR 0007 §4.8`).
func (h *Hub) FetchSessionEntryDetail(
	ctx context.Context,
	nodeID string,
	req protocol.SessionEntryDetailGetPayload,
) (protocol.SessionEntryDetailResultPayload, error) {
	req.NodeID = strings.TrimSpace(nodeID)
	reply, err := h.sendInternalNodeRPC(ctx, nodeID, protocol.TypeSessionEntryDetailGet, req, protocol.TypeSessionEntryDetailResult)
	if err != nil {
		return protocol.SessionEntryDetailResultPayload{}, err
	}
	return protocol.DecodePayload[protocol.SessionEntryDetailResultPayload](reply)
}

// StreamEntryAsset pulls a bounded binary `entry_asset` directly from nodeID over
// `node.file.stream.pull` + `PUT /v1/nodes/{nodeId}/file-streams/{streamId}` (`ADR 0007 §4.8`).
// Returns an error if the asset exceeds maxBytes or cannot be streamed before ctx expires.
func (h *Hub) StreamEntryAsset(
	ctx context.Context,
	nodeID string,
	source protocol.EntryAssetSource,
	maxBytes int64,
) (string, []byte, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || strings.TrimSpace(source.SessionID) == "" || strings.TrimSpace(source.EntryID) == "" || strings.TrimSpace(source.AssetID) == "" {
		return "", nil, fmt.Errorf("invalid entry_asset source")
	}
	if maxBytes <= 0 {
		maxBytes = MaxFileStreamBytes
	}

	streamID := newFileStreamID()
	pr, pw := io.Pipe()

	h.mu.Lock()
	entry, ok := h.nodes[nodeID]
	if !ok || entry == nil || entry.peer == nil {
		h.mu.Unlock()
		_ = pr.Close()
		_ = pw.Close()
		return "", nil, fmt.Errorf("%w: node %q is offline", ErrWorkerDisconnected, nodeID)
	}
	userKey := strings.TrimSpace(entry.peer.device.UserID)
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

	pullEnv, err := protocol.NewEnvelope(protocol.TypeNodeFileStreamPull, protocol.NodeFileStreamPullPayload{
		StreamID: streamID,
		Source: &protocol.NodeFileStreamSource{
			Kind:         protocol.FileStreamSourceKindEntryAsset,
			SessionID:    source.SessionID,
			EntryID:      source.EntryID,
			TraceEntryID: source.TraceEntryID,
			AssetID:      source.AssetID,
		},
	})
	if err != nil {
		return "", nil, err
	}
	pullEnv.NodeID = nodeID
	if !nodePeer.SendPriority(pullEnv) {
		return "", nil, fmt.Errorf("%w: node %q send queue closed", ErrWorkerDisconnected, nodeID)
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
	case <-ctx.Done():
		return "", nil, ctx.Err()
	case <-timer.C:
		return "", nil, fmt.Errorf("entry_asset stream handshake timed out")
	}

	if hs.errStatus != 0 {
		if hs.errCode == "node_offline" || hs.errStatus == http.StatusServiceUnavailable {
			return "", nil, fmt.Errorf("%w: %s", ErrWorkerDisconnected, hs.errMsg)
		}
		return "", nil, fmt.Errorf("entry_asset stream error (%s): %s", hs.errCode, hs.errMsg)
	}

	copyDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = pr.CloseWithError(ctx.Err())
		case <-copyDone:
		}
	}()

	data, readErr := io.ReadAll(io.LimitReader(pr, maxBytes+1))
	close(copyDone)
	if readErr != nil {
		return "", nil, readErr
	}
	if int64(len(data)) > maxBytes {
		return "", nil, errFileStreamTooLarge
	}
	ct := strings.TrimSpace(hs.contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	return ct, data, nil
}
