package registry

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/polyglot-acp/polyglot-server-yingzao/internal/protocol"
)

var (
	ErrNotActiveHost       = errors.New("sender is not the active host")
	ErrNoActiveHost        = errors.New("no active host connected")
	ErrUnauthorizedRole    = errors.New("connection role is not authorized for this operation")
	ErrSessionUnavailable  = errors.New("session is not published by active host")
	ErrSubscriptionDenied  = errors.New("subscription binding mismatch")
	ErrRosterTooLarge      = errors.New("peer.status broadcast exceeds 64 KiB control message cap")
	ErrSessionMetaMismatch = errors.New("session.meta authority_node_id or ledger_gen does not match registered session")
)

// PeerSink is the transport-agnostic handle held by Registry for each live peer.
// All methods MUST be strictly non-blocking (O(1) bounded channel enqueue or
// async close signal) so Registry can linearize state mutations with FIFO
// notification enqueue under its lock while performing ZERO network I/O.
type PeerSink interface {
	ConnID() uint64
	NodeID() string
	Role() protocol.Role
	SendControl(payload []byte) bool
	SendBinary(payload []byte, droppable bool) bool
	Kick(reason string)
}

// Subscription binds a monotonically unique, never-reused sub_id to one
// (mirror_conn_id, host_conn_id, session_id) tuple.
type Subscription struct {
	SubID        string
	MirrorConnID uint64
	HostConnID   uint64
	SessionID    string
}

// LookupStatus classifies Host->Mirror sub_id routing lookups so late frames for
// a recently revoked sub_id are silently dropped without kicking the active Host.
type LookupStatus int

const (
	LookupFound LookupStatus = iota
	LookupRevoked
	LookupMismatch
)

// Registry is the pure-memory, mutex-protected owner of live connections,
// active Host session roster, and active Mirror subscriptions.
//
// State updates and their corresponding FIFO control enqueues execute under the
// same mutex so concurrent host takeovers, disconnects, and subscriptions can
// never deliver notifications out of causal order; actual WebSocket I/O runs
// outside the lock in each peer's independent writer goroutine.
type Registry struct {
	mu              sync.Mutex
	nextConnSeq     uint64
	nextSubSeq      uint64
	allowedSessions map[string]bool

	peers            map[uint64]PeerSink
	activeHostConnID uint64
	activeHostNodeID string
	hostSessions     map[string]protocol.SessionSummary
	subs             map[string]Subscription
}

// New creates an empty in-memory Registry. If allowedSessions is non-empty,
// only those session IDs are exposed to mirrors even if the host announces others.
func New(allowedSessions []string) *Registry {
	var allowed map[string]bool
	if len(allowedSessions) > 0 {
		allowed = make(map[string]bool, len(allowedSessions))
		for _, sid := range allowedSessions {
			if sid != "" {
				allowed[sid] = true
			}
		}
	}
	return &Registry{
		allowedSessions: allowed,
		peers:           make(map[uint64]PeerSink),
		hostSessions:    make(map[string]protocol.SessionSummary),
		subs:            make(map[string]Subscription),
	}
}

// NextConnID mints a process-unique monotonic connection identifier.
func (r *Registry) NextConnID() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextConnSeq++
	return r.nextConnSeq
}

// RegisterPeer binds an authenticated peer into the live registry and atomically
// enqueues initial/broadcast notifications in exact causal order.
func (r *Registry) RegisterPeer(sink PeerSink) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.peers[sink.ConnID()] = sink

	if sink.Role() == protocol.RoleMirror {
		statusBytes, err := protocol.EncodeControl(r.buildPeerStatusLocked(r.hostSessions))
		if err != nil {
			delete(r.peers, sink.ConnID())
			return err
		}
		enqueueControlOrKick(sink, statusBytes, "slow_mirror_initial_status")
		return nil
	}

	// Host registration: supersede any previous active host cleanly.
	var oldHost PeerSink
	if r.activeHostConnID != 0 && r.activeHostConnID != sink.ConnID() {
		oldHost = r.peers[r.activeHostConnID]
		r.revokeAllSubsLocked("host_replaced")
	}

	r.activeHostConnID = sink.ConnID()
	r.activeHostNodeID = sink.NodeID()
	r.hostSessions = make(map[string]protocol.SessionSummary)

	statusBytes, err := protocol.EncodeControl(r.buildPeerStatusLocked(r.hostSessions))
	if err == nil {
		for _, mirror := range r.allMirrorSinksLocked() {
			enqueueControlOrKick(mirror, statusBytes, "slow_mirror_host_online")
		}
	}
	if oldHost != nil {
		oldHost.Kick("superseded_by_new_host")
	}
	return nil
}

// UpdateHostSessions replaces the active Host's published session roster.
// Pre-validates that the resulting peer.status broadcast fits within the 64 KiB
// control message cap BEFORE mutating state; rejects and preserves the previous
// roster if over budget.
func (r *Registry) UpdateHostSessions(hostConnID uint64, incoming []protocol.SessionSummary) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.activeHostConnID == 0 || r.activeHostConnID != hostConnID {
		return ErrNotActiveHost
	}

	next := make(map[string]protocol.SessionSummary, len(incoming))
	for _, s := range incoming {
		if s.SessionID == "" || s.AuthorityNodeID == "" || s.LedgerGen == "" {
			return errors.New("host.register session requires non-empty session_id, authority_node_id, and ledger_gen")
		}
		if len(r.allowedSessions) > 0 && !r.allowedSessions[s.SessionID] {
			continue
		}
		next[s.SessionID] = s
	}

	// Validate final outbound peer.status size BEFORE committing the new roster.
	statusBytes, err := protocol.EncodeControl(r.buildPeerStatusLocked(next))
	if err != nil {
		return ErrRosterTooLarge
	}

	r.hostSessions = next

	for subID, sub := range r.subs {
		if sub.HostConnID == hostConnID {
			if _, stillPresent := next[sub.SessionID]; !stillPresent {
				delete(r.subs, subID)
				if mirrorSink, ok := r.peers[sub.MirrorConnID]; ok {
					enqueueSubClosed(mirrorSink, sub.SubID, sub.SessionID, "session_unregistered")
				}
			}
		}
	}

	for _, mirror := range r.allMirrorSinksLocked() {
		enqueueControlOrKick(mirror, statusBytes, "slow_mirror_roster_update")
	}
	return nil
}

// ApplyHostSessionMeta validates and broadcasts a non-seq session.meta update.
// - Unregistered or withdrawn sessions produce ZERO outbound broadcast.
// - Authority node ID and ledger_gen MUST match the registered session (contract:
//   session.meta never rotates ledger_gen or reassigns authority).
// - Re-encodes the validated SessionMetaMsg struct so unvalidated extra JSON
//   fields are never forwarded.
func (r *Registry) ApplyHostSessionMeta(hostConnID uint64, meta protocol.SessionMetaMsg) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.activeHostConnID == 0 || r.activeHostConnID != hostConnID {
		return ErrNotActiveHost
	}
	if meta.SessionID == "" || meta.AuthorityNodeID == "" || meta.LedgerGen == "" {
		return errors.New("session.meta requires non-empty session_id, authority_node_id, and ledger_gen")
	}
	existing, published := r.hostSessions[meta.SessionID]
	if !published {
		// Unregistered or previously withdrawn session: zero outbound broadcast.
		return nil
	}
	if meta.AuthorityNodeID != existing.AuthorityNodeID || meta.LedgerGen != existing.LedgerGen {
		return ErrSessionMetaMismatch
	}
	if meta.AsOfLedgerSeq < existing.AsOfLedgerSeq {
		// Stale metadata snapshot: do not regress cached roster or broadcast.
		return nil
	}

	sanitized := protocol.SessionMetaMsg{
		V:                    protocol.ProtocolVersion,
		Type:                 protocol.TypeSessionMeta,
		SessionID:            meta.SessionID,
		AuthorityNodeID:      existing.AuthorityNodeID,
		LedgerGen:            existing.LedgerGen,
		AsOfLedgerSeq:        meta.AsOfLedgerSeq,
		WorkspaceDisplayName: meta.WorkspaceDisplayName,
		Title:                meta.Title,
		Status:               meta.Status,
		LastActiveMs:         meta.LastActiveMs,
		DeletedAtMs:          meta.DeletedAtMs,
	}
	// Preserve same-generation soft-delete monotonicity on cached roster too.
	if existing.DeletedAtMs != nil {
		sanitized.DeletedAtMs = existing.DeletedAtMs
	}
	wireBytes, err := protocol.EncodeControl(sanitized)
	if err != nil {
		return err
	}

	updated := existing
	updated.AsOfLedgerSeq = sanitized.AsOfLedgerSeq
	updated.WorkspaceDisplayName = sanitized.WorkspaceDisplayName
	updated.Title = sanitized.Title
	updated.Status = sanitized.Status
	if sanitized.LastActiveMs > updated.LastActiveMs {
		updated.LastActiveMs = sanitized.LastActiveMs
	}
	updated.DeletedAtMs = sanitized.DeletedAtMs

	// Preserve the exact same 64 KiB full-roster invariant as host.register:
	// verify the updated full peer.status still encodes within 64 KiB BEFORE
	// committing so a rename/soft-delete can never lock out newly connecting mirrors.
	candidate := make(map[string]protocol.SessionSummary, len(r.hostSessions))
	for k, v := range r.hostSessions {
		candidate[k] = v
	}
	candidate[meta.SessionID] = updated
	if _, err := protocol.EncodeControl(r.buildPeerStatusLocked(candidate)); err != nil {
		return ErrRosterTooLarge
	}

	r.hostSessions[meta.SessionID] = updated

	for _, mirror := range r.allMirrorSinksLocked() {
		enqueueControlOrKick(mirror, wireBytes, "slow_mirror_session_meta")
	}
	return nil
}

// Subscribe mints a strictly monotonic, never-reused sub_id binding
// (mirrorConnID, activeHostConnID, sessionID) and atomically enqueues
// subscribe.ok (to Mirror) and subscribe (to Host) in causal order.
func (r *Registry) Subscribe(mirrorConnID uint64, req protocol.SubscribeMsg) (Subscription, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	mirrorSink, ok := r.peers[mirrorConnID]
	if !ok || mirrorSink.Role() != protocol.RoleMirror {
		return Subscription{}, ErrUnauthorizedRole
	}
	if r.activeHostConnID == 0 {
		return Subscription{}, ErrNoActiveHost
	}
	if _, ok := r.hostSessions[req.SessionID]; !ok {
		return Subscription{}, ErrSessionUnavailable
	}
	hostSink, ok := r.peers[r.activeHostConnID]
	if !ok {
		return Subscription{}, ErrNoActiveHost
	}

	r.nextSubSeq++
	subID := fmt.Sprintf("sub-%d", r.nextSubSeq)

	okBytes, err := protocol.EncodeControl(protocol.SubscribeOKMsg{
		V:         protocol.ProtocolVersion,
		Type:      protocol.TypeSubscribeOK,
		SubID:     subID,
		SessionID: req.SessionID,
	})
	if err != nil {
		return Subscription{}, err
	}
	fwdBytes, err := protocol.EncodeControl(protocol.SubscribeMsg{
		V:              protocol.ProtocolVersion,
		Type:           protocol.TypeSubscribe,
		SubID:          subID,
		SessionID:      req.SessionID,
		AfterLedgerSeq: req.AfterLedgerSeq,
		KnownLedgerGen: req.KnownLedgerGen,
	})
	if err != nil {
		return Subscription{}, err
	}

	sub := Subscription{
		SubID:        subID,
		MirrorConnID: mirrorConnID,
		HostConnID:   r.activeHostConnID,
		SessionID:    req.SessionID,
	}
	r.subs[subID] = sub

	enqueueControlOrKick(mirrorSink, okBytes, "slow_mirror_subscribe_ok")
	enqueueControlOrKick(hostSink, fwdBytes, "slow_host_subscribe")
	return sub, nil
}

// UnsubscribeByMirror removes a mirror-owned subscription and atomically
// enqueues unsubscribe to the bound Host in causal order.
func (r *Registry) UnsubscribeByMirror(mirrorConnID uint64, subID, sessionID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	sub, ok := r.subs[subID]
	if !ok || sub.MirrorConnID != mirrorConnID || sub.SessionID != sessionID {
		return ErrSubscriptionDenied
	}
	delete(r.subs, subID)
	if hostSink, ok := r.peers[sub.HostConnID]; ok {
		if raw, err := protocol.EncodeControl(protocol.UnsubscribeMsg{
			V:         protocol.ProtocolVersion,
			Type:      protocol.TypeUnsubscribe,
			SubID:     subID,
			SessionID: sessionID,
		}); err == nil {
			enqueueControlOrKick(hostSink, raw, "slow_host_unsubscribe")
		}
	}
	return nil
}

// LookupHostForMirror validates a Mirror->Host routed frame against the active sub_id binding.
func (r *Registry) LookupHostForMirror(mirrorConnID uint64, subID, sessionID string) (PeerSink, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	sub, ok := r.subs[subID]
	if !ok || sub.MirrorConnID != mirrorConnID || sub.SessionID != sessionID {
		return nil, ErrSubscriptionDenied
	}
	hostSink, ok := r.peers[sub.HostConnID]
	if !ok {
		return nil, ErrNoActiveHost
	}
	return hostSink, nil
}

// LookupMirrorForHost validates a Host->Mirror routed frame against the active sub_id binding.
// Returns LookupRevoked if subID was a previously minted monotonic ID from this process
// that has since been revoked, allowing late in-flight frames from the active Host to
// drop cleanly without disconnecting the Host or leaking unbounded revoked-ID state.
func (r *Registry) LookupMirrorForHost(hostConnID uint64, subID, sessionID string) (PeerSink, LookupStatus) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.activeHostConnID == 0 || r.activeHostConnID != hostConnID {
		return nil, LookupMismatch
	}
	sub, ok := r.subs[subID]
	if !ok {
		if seq, valid := parseSubSeq(subID); valid && seq <= r.nextSubSeq {
			return nil, LookupRevoked
		}
		return nil, LookupMismatch
	}
	if sub.HostConnID != hostConnID || sub.SessionID != sessionID {
		return nil, LookupMismatch
	}
	mirrorSink, ok := r.peers[sub.MirrorConnID]
	if !ok {
		return nil, LookupRevoked
	}
	return mirrorSink, LookupFound
}

// UnregisterPeer removes a disconnected peer, revokes its bound subscriptions,
// and atomically enqueues cleanup notifications in strict causal order.
// If connID was an already-superseded Host, the current active Host's roster is untouched.
func (r *Registry) UnregisterPeer(connID uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	sink, exists := r.peers[connID]
	if !exists {
		return
	}
	delete(r.peers, connID)

	if sink.Role() == protocol.RoleMirror {
		for subID, sub := range r.subs {
			if sub.MirrorConnID == connID {
				delete(r.subs, subID)
				if hostSink, ok := r.peers[sub.HostConnID]; ok {
					if raw, err := protocol.EncodeControl(protocol.UnsubscribeMsg{
						V:         protocol.ProtocolVersion,
						Type:      protocol.TypeUnsubscribe,
						SubID:     sub.SubID,
						SessionID: sub.SessionID,
					}); err == nil {
						enqueueControlOrKick(hostSink, raw, "slow_host_mirror_disconnect")
					}
				}
			}
		}
		return
	}

	// Only clear the active host roster if this exact connID is still the active host.
	if r.activeHostConnID != connID {
		return
	}

	r.revokeAllSubsLocked("host_disconnected")
	prevHostNodeID := r.activeHostNodeID
	r.activeHostConnID = 0
	r.activeHostNodeID = ""
	r.hostSessions = make(map[string]protocol.SessionSummary)

	offline := protocol.PeerStatusMsg{
		V:          protocol.ProtocolVersion,
		Type:       protocol.TypePeerStatus,
		HostNodeID: prevHostNodeID,
		Online:     false,
		Sessions:   []protocol.SessionSummary{},
	}
	if raw, err := protocol.EncodeControl(offline); err == nil {
		for _, mirror := range r.allMirrorSinksLocked() {
			enqueueControlOrKick(mirror, raw, "slow_mirror_host_offline")
		}
	}
}

// CloseAll asynchronously tears down every currently connected WebSocket peer
// (used on server shutdown because http.Server.Shutdown does not close hijacked
// WebSocket connections).
func (r *Registry) CloseAll(reason string) {
	r.mu.Lock()
	sinks := make([]PeerSink, 0, len(r.peers))
	for _, p := range r.peers {
		sinks = append(sinks, p)
	}
	r.mu.Unlock()

	for _, p := range sinks {
		p.Kick(reason)
	}
}

func (r *Registry) revokeAllSubsLocked(reason string) {
	for subID, sub := range r.subs {
		delete(r.subs, subID)
		if mirrorSink, ok := r.peers[sub.MirrorConnID]; ok {
			enqueueSubClosed(mirrorSink, sub.SubID, sub.SessionID, reason)
		}
	}
}

func (r *Registry) allMirrorSinksLocked() []PeerSink {
	var out []PeerSink
	for _, p := range r.peers {
		if p.Role() == protocol.RoleMirror {
			out = append(out, p)
		}
	}
	return out
}

func (r *Registry) buildPeerStatusLocked(sessionMap map[string]protocol.SessionSummary) protocol.PeerStatusMsg {
	sessions := make([]protocol.SessionSummary, 0, len(sessionMap))
	for _, s := range sessionMap {
		sessions = append(sessions, s)
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].LastActiveMs != sessions[j].LastActiveMs {
			return sessions[i].LastActiveMs > sessions[j].LastActiveMs
		}
		return sessions[i].SessionID < sessions[j].SessionID
	})
	return protocol.PeerStatusMsg{
		V:          protocol.ProtocolVersion,
		Type:       protocol.TypePeerStatus,
		HostNodeID: r.activeHostNodeID,
		Online:     r.activeHostConnID != 0,
		Sessions:   sessions,
	}
}

func enqueueControlOrKick(target PeerSink, payload []byte, kickReason string) {
	cp := make([]byte, len(payload))
	copy(cp, payload)
	if !target.SendControl(cp) {
		target.Kick(kickReason)
	}
}

func enqueueSubClosed(target PeerSink, subID, sessionID, reason string) {
	raw, err := protocol.EncodeControl(protocol.SubClosedMsg{
		V:         protocol.ProtocolVersion,
		Type:      protocol.TypeSubClosed,
		SubID:     subID,
		SessionID: sessionID,
		Reason:    reason,
	})
	if err == nil {
		enqueueControlOrKick(target, raw, "slow_mirror_sub_closed")
	}
}

func parseSubSeq(subID string) (uint64, bool) {
	if !strings.HasPrefix(subID, "sub-") {
		return 0, false
	}
	n, err := strconv.ParseUint(subID[len("sub-"):], 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return n, true
}
