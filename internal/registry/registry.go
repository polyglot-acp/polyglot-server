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
	ErrNotActiveHost      = errors.New("sender is not the active host")
	ErrNoActiveHost       = errors.New("no active host connected")
	ErrUnauthorizedRole   = errors.New("connection role is not authorized for this operation")
	ErrSessionUnavailable = errors.New("session is not published by active host")
	ErrSubscriptionDenied = errors.New("subscription binding mismatch")
)

// PeerSink is the transport-agnostic handle held by Registry for each live peer.
// All implementations MUST be non-blocking; Registry never invokes network I/O under its lock.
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

// RevokedSub pairs a revoked Subscription with the surviving peer sink to notify.
type RevokedSub struct {
	Sub    Subscription
	Target PeerSink
}

// RegisterResult returns actions for the transport layer to perform outside the lock.
type RegisterResult struct {
	SupersededHost    PeerSink
	RevokedForMirrors []RevokedSub
	BroadcastStatus   *protocol.PeerStatusMsg
	MirrorTargets     []PeerSink
	InitialStatus     *protocol.PeerStatusMsg
}

// HostRosterUpdateResult returns fan-out targets after a host.register update.
type HostRosterUpdateResult struct {
	RevokedForMirrors []RevokedSub
	BroadcastStatus   protocol.PeerStatusMsg
	MirrorTargets     []PeerSink
}

// UnregisterResult returns cleanup notifications after any peer disconnects.
type UnregisterResult struct {
	RevokedForHost    []RevokedSub
	RevokedForMirrors []RevokedSub
	BroadcastStatus   *protocol.PeerStatusMsg
	MirrorTargets     []PeerSink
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

// RegisterPeer binds an authenticated peer into the live registry.
// If a new Host connects while an older Host is active, the older Host is
// atomically superseded and returned for non-blocking teardown outside the lock.
func (r *Registry) RegisterPeer(sink PeerSink) RegisterResult {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.peers[sink.ConnID()] = sink

	if sink.Role() == protocol.RoleMirror {
		status := r.buildPeerStatusLocked()
		return RegisterResult{InitialStatus: &status}
	}

	// Host registration: supersede any previous active host cleanly.
	var res RegisterResult
	if r.activeHostConnID != 0 && r.activeHostConnID != sink.ConnID() {
		if oldHost, ok := r.peers[r.activeHostConnID]; ok {
			res.SupersededHost = oldHost
		}
		res.RevokedForMirrors = r.revokeAllSubsLocked()
	}

	r.activeHostConnID = sink.ConnID()
	r.activeHostNodeID = sink.NodeID()
	r.hostSessions = make(map[string]protocol.SessionSummary)

	status := r.buildPeerStatusLocked()
	res.BroadcastStatus = &status
	res.MirrorTargets = r.allMirrorSinksLocked()
	return res
}

// UpdateHostSessions replaces the active Host's published session roster.
// Strictly verifies connID == activeHostConnID so a superseded Host cannot
// clobber the current Host's roster.
func (r *Registry) UpdateHostSessions(hostConnID uint64, incoming []protocol.SessionSummary) (HostRosterUpdateResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.activeHostConnID == 0 || r.activeHostConnID != hostConnID {
		return HostRosterUpdateResult{}, ErrNotActiveHost
	}

	next := make(map[string]protocol.SessionSummary, len(incoming))
	for _, s := range incoming {
		if s.SessionID == "" || s.AuthorityNodeID == "" || s.LedgerGen == "" {
			return HostRosterUpdateResult{}, errors.New("host.register session requires non-empty session_id, authority_node_id, and ledger_gen")
		}
		if len(r.allowedSessions) > 0 && !r.allowedSessions[s.SessionID] {
			continue
		}
		next[s.SessionID] = s
	}
	r.hostSessions = next

	var revoked []RevokedSub
	for subID, sub := range r.subs {
		if sub.HostConnID == hostConnID {
			if _, stillPresent := next[sub.SessionID]; !stillPresent {
				delete(r.subs, subID)
				if mirrorSink, ok := r.peers[sub.MirrorConnID]; ok {
					revoked = append(revoked, RevokedSub{Sub: sub, Target: mirrorSink})
				}
			}
		}
	}

	return HostRosterUpdateResult{
		RevokedForMirrors: revoked,
		BroadcastStatus:   r.buildPeerStatusLocked(),
		MirrorTargets:     r.allMirrorSinksLocked(),
	}, nil
}

// ApplyHostSessionMeta verifies the sender is the active Host, updates its
// in-memory session summary if authorized, and returns all connected mirrors
// for broadcast (session.meta carries no sub_id per contract).
func (r *Registry) ApplyHostSessionMeta(hostConnID uint64, meta protocol.SessionMetaMsg) ([]PeerSink, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.activeHostConnID == 0 || r.activeHostConnID != hostConnID {
		return nil, false, ErrNotActiveHost
	}
	if meta.SessionID == "" || meta.AuthorityNodeID == "" || meta.LedgerGen == "" {
		return nil, false, errors.New("session.meta requires non-empty session_id, authority_node_id, and ledger_gen")
	}
	if len(r.allowedSessions) > 0 && !r.allowedSessions[meta.SessionID] {
		return nil, false, nil
	}

	if existing, ok := r.hostSessions[meta.SessionID]; ok {
		existing.AuthorityNodeID = meta.AuthorityNodeID
		existing.LedgerGen = meta.LedgerGen
		existing.AsOfLedgerSeq = meta.AsOfLedgerSeq
		existing.WorkspaceDisplayName = meta.WorkspaceDisplayName
		existing.Title = meta.Title
		existing.Status = meta.Status
		existing.LastActiveMs = meta.LastActiveMs
		existing.DeletedAtMs = meta.DeletedAtMs
		r.hostSessions[meta.SessionID] = existing
	}

	return r.allMirrorSinksLocked(), true, nil
}

// Subscribe mints a strictly monotonic, never-reused sub_id binding
// (mirrorConnID, activeHostConnID, sessionID).
func (r *Registry) Subscribe(mirrorConnID uint64, sessionID string) (Subscription, PeerSink, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	mirror, ok := r.peers[mirrorConnID]
	if !ok || mirror.Role() != protocol.RoleMirror {
		return Subscription{}, nil, ErrUnauthorizedRole
	}
	if r.activeHostConnID == 0 {
		return Subscription{}, nil, ErrNoActiveHost
	}
	if _, ok := r.hostSessions[sessionID]; !ok {
		return Subscription{}, nil, ErrSessionUnavailable
	}
	hostSink, ok := r.peers[r.activeHostConnID]
	if !ok {
		return Subscription{}, nil, ErrNoActiveHost
	}

	r.nextSubSeq++
	subID := fmt.Sprintf("sub-%d", r.nextSubSeq)
	sub := Subscription{
		SubID:        subID,
		MirrorConnID: mirrorConnID,
		HostConnID:   r.activeHostConnID,
		SessionID:    sessionID,
	}
	r.subs[subID] = sub
	return sub, hostSink, nil
}

// UnsubscribeByMirror removes a mirror-owned subscription and returns the bound Host sink.
func (r *Registry) UnsubscribeByMirror(mirrorConnID uint64, subID, sessionID string) (PeerSink, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	sub, ok := r.subs[subID]
	if !ok || sub.MirrorConnID != mirrorConnID || sub.SessionID != sessionID {
		return nil, ErrSubscriptionDenied
	}
	delete(r.subs, subID)
	return r.peers[sub.HostConnID], nil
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

// UnregisterPeer removes a disconnected peer and revokes its bound subscriptions.
// If connID was an already-superseded Host, the current active Host's roster is left untouched.
func (r *Registry) UnregisterPeer(connID uint64) UnregisterResult {
	r.mu.Lock()
	defer r.mu.Unlock()

	sink, exists := r.peers[connID]
	if !exists {
		return UnregisterResult{}
	}
	delete(r.peers, connID)

	if sink.Role() == protocol.RoleMirror {
		var revokedForHost []RevokedSub
		for subID, sub := range r.subs {
			if sub.MirrorConnID == connID {
				delete(r.subs, subID)
				if hostSink, ok := r.peers[sub.HostConnID]; ok {
					revokedForHost = append(revokedForHost, RevokedSub{Sub: sub, Target: hostSink})
				}
			}
		}
		return UnregisterResult{RevokedForHost: revokedForHost}
	}

	// Only clear the active host roster if this exact connID is still the active host.
	if r.activeHostConnID != connID {
		return UnregisterResult{}
	}

	revokedForMirrors := r.revokeAllSubsLocked()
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
	return UnregisterResult{
		RevokedForMirrors: revokedForMirrors,
		BroadcastStatus:   &offline,
		MirrorTargets:     r.allMirrorSinksLocked(),
	}
}

func (r *Registry) revokeAllSubsLocked() []RevokedSub {
	var revoked []RevokedSub
	for subID, sub := range r.subs {
		delete(r.subs, subID)
		if mirrorSink, ok := r.peers[sub.MirrorConnID]; ok {
			revoked = append(revoked, RevokedSub{Sub: sub, Target: mirrorSink})
		}
	}
	return revoked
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

func (r *Registry) allMirrorSinksLocked() []PeerSink {
	var out []PeerSink
	for _, p := range r.peers {
		if p.Role() == protocol.RoleMirror {
			out = append(out, p)
		}
	}
	return out
}

func (r *Registry) buildPeerStatusLocked() protocol.PeerStatusMsg {
	sessions := make([]protocol.SessionSummary, 0, len(r.hostSessions))
	for _, s := range r.hostSessions {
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
