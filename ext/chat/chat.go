package chat

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	TrackDirect = "direct"
	TrackWorker = "worker"
	TrackC2C    = "c2c"

	ModeAuto   = "auto"
	ModeDirect = "direct"
	ModeWorker = "worker"
	ModeC2C    = "c2c"

	// DefaultMaxTranscriptMessages caps the outbound direct-LLM prompt context window
	// (20 user/assistant turns) while full session history remains durably persisted in SQLite.
	DefaultMaxTranscriptMessages = 40

	maxSessionTitleLen = 200
)

var (
	// ErrSessionNotFound is returned when a cloud session ID does not exist.
	ErrSessionNotFound = errors.New("cloud session not found")
	// ErrComplianceRejected is returned when a request violates ADR 0003 compliance invariants
	// (e.g. attempting to run consumer oauth_home credentials on the direct stateless track).
	ErrComplianceRejected = errors.New("compliance policy rejected requested execution track")
	// ErrPolicyForbidden is returned when requested capabilities, providers, or models exceed RBAC policy.
	ErrPolicyForbidden = errors.New("requested capabilities exceed effective capability policy")
	// ErrNodeOffline is returned when a requested C2C Desktop Node is not currently connected.
	ErrNodeOffline = errors.New("target C2C node is offline")
	// ErrTrackMismatch is returned when calling a track-specific operation (e.g. direct turn on a worker session).
	ErrTrackMismatch = errors.New("operation is not valid for the session's current execution track")
)

// CapabilityRequirements captures what OS capabilities a caller requests for a session or upgrade.
type CapabilityRequirements struct {
	NeedShell       bool `json:"needShell"`
	NeedFileWrite   bool `json:"needFileWrite"`
	NeedComputerUse bool `json:"needComputerUse"`
}

// RequiresOS reports whether any OS/host tool capability is requested.
func (r CapabilityRequirements) RequiresOS() bool {
	return r.NeedShell || r.NeedFileWrite || r.NeedComputerUse
}

// DecisionInput contains all policy, credential, and runtime inputs to DecideTrack.
type DecisionInput struct {
	ModePreference string
	ProviderID     string
	Model          string
	CredentialMode string
	Policy         db.CapabilityPolicy
	Requirements   CapabilityRequirements
	TargetNodeID   string
	NodeOnline     bool
	DirectSupports bool
	WorkerEnabled  bool
}

// Decision is the deterministic output of DecideTrack.
type Decision struct {
	Track  string `json:"track"`
	Reason string `json:"reason"`
}

// DecideTrack deterministically chooses between TrackDirect, TrackWorker, and TrackC2C while
// strictly enforcing RBAC CapabilityPolicy and ADR 0003 compliance guardrails.
func DecideTrack(in DecisionInput) (Decision, error) {
	mode := strings.ToLower(strings.TrimSpace(in.ModePreference))
	if mode == "" {
		mode = ModeAuto
	}
	if mode != ModeAuto && mode != ModeDirect && mode != ModeWorker && mode != ModeC2C {
		return Decision{}, fmt.Errorf("invalid mode %q (expected auto, direct, worker, or c2c)", mode)
	}

	if in.ProviderID != "" && !in.Policy.AllowsProvider(in.ProviderID) {
		return Decision{}, fmt.Errorf("%w: provider %q is not permitted", ErrPolicyForbidden, in.ProviderID)
	}
	if in.Model != "" && !in.Policy.AllowsModel(in.Model) {
		return Decision{}, fmt.Errorf("%w: model %q is not permitted", ErrPolicyForbidden, in.Model)
	}
	if in.Requirements.NeedShell && !in.Policy.AllowShell {
		return Decision{}, fmt.Errorf("%w: allowShell is disabled", ErrPolicyForbidden)
	}
	if in.Requirements.NeedFileWrite && !in.Policy.AllowFileWrite {
		return Decision{}, fmt.Errorf("%w: allowFileWrite is disabled", ErrPolicyForbidden)
	}
	if in.Requirements.NeedComputerUse && !in.Policy.AllowComputerUse {
		return Decision{}, fmt.Errorf("%w: allowComputerUse is disabled", ErrPolicyForbidden)
	}

	credMode := strings.ToLower(strings.TrimSpace(in.CredentialMode))
	needsOS := in.Requirements.RequiresOS()

	switch mode {
	case ModeDirect:
		if needsOS {
			return Decision{}, fmt.Errorf("%w: direct sandbox-free track cannot satisfy OS capabilities", ErrPolicyForbidden)
		}
		if credMode == db.CredentialModeOAuthHome {
			return Decision{}, fmt.Errorf("%w: oauth_home subscriptions must execute via official CLIs on c2c or isolated worker tracks", ErrComplianceRejected)
		}
		if credMode != "" && credMode != db.CredentialModeAPIKey {
			return Decision{}, fmt.Errorf("%w: direct track requires official api_key binding (got %q)", ErrComplianceRejected, credMode)
		}
		if !in.DirectSupports {
			return Decision{}, fmt.Errorf("%w: %q", direct.ErrUnsupportedProvider, in.ProviderID)
		}
		return Decision{Track: TrackDirect, Reason: "explicit_direct_api_key"}, nil

	case ModeC2C:
		if strings.TrimSpace(in.TargetNodeID) == "" || !in.NodeOnline {
			return Decision{}, fmt.Errorf("%w: %q", ErrNodeOffline, in.TargetNodeID)
		}
		return Decision{Track: TrackC2C, Reason: "explicit_c2c_node"}, nil

	case ModeWorker:
		if !in.WorkerEnabled {
			return Decision{}, ErrWorkerUnavailable
		}
		return Decision{Track: TrackWorker, Reason: "explicit_isolated_worker"}, nil

	default: // ModeAuto
		if credMode == db.CredentialModeRemoteNode {
			if strings.TrimSpace(in.TargetNodeID) != "" && in.NodeOnline {
				return Decision{Track: TrackC2C, Reason: "auto_remote_node_binding"}, nil
			}
			return Decision{}, fmt.Errorf("%w: remote_node binding target %q is offline", ErrNodeOffline, in.TargetNodeID)
		}

		// Eligible for sandbox-free direct track when no OS tools are needed, official api_key is bound,
		// and a pure-Go stateless HTTP adapter supports the provider.
		if !needsOS && credMode == db.CredentialModeAPIKey && in.DirectSupports {
			return Decision{Track: TrackDirect, Reason: "auto_sandbox_free_api_key"}, nil
		}

		// Prefer personal C2C node when explicitly targeted and online (especially for consumer oauth_home).
		if strings.TrimSpace(in.TargetNodeID) != "" && in.NodeOnline {
			return Decision{Track: TrackC2C, Reason: "auto_c2c_online_node"}, nil
		}

		// Fall back to isolated worker when OS capabilities, oauth_home, or ACP-only provider requires CLI.
		if in.WorkerEnabled {
			return Decision{Track: TrackWorker, Reason: "auto_isolated_worker"}, nil
		}
		if credMode == db.CredentialModeOAuthHome {
			return Decision{}, fmt.Errorf("%w: oauth_home cannot use sandbox-free direct track; connect a personal c2c node or configure WORKER_BRIDGE_URL", ErrComplianceRejected)
		}
		return Decision{}, ErrWorkerUnavailable
	}
}

const (
	// DefaultSessionListLimit caps GET /v1/cloud-sessions page size.
	DefaultSessionListLimit = 50
	// MaxSessionListLimit is the hard ceiling for GET /v1/cloud-sessions.
	MaxSessionListLimit = 200
	// DefaultEntryPageLimit caps GET /v1/cloud-sessions/{id} entry page size.
	DefaultEntryPageLimit = 100
	// MaxEntryPageLimit is the hard ceiling for GET /v1/cloud-sessions/{id}.
	MaxEntryPageLimit = 500
)

// SessionListPage represents a paginated list of lightweight session summaries
// (without full transcript entry payloads).
type SessionListPage struct {
	Sessions   []SessionRecord `json:"sessions"`
	TotalCount int             `json:"totalCount"`
	Limit      int             `json:"limit"`
	Offset     int             `json:"offset"`
	HasMore    bool            `json:"hasMore"`
	NextOffset int             `json:"nextOffset"`
}

// SessionDetailPage represents a single cloud session along with a bounded page
// of its canonical TranscriptEntries.
type SessionDetailPage struct {
	Session         SessionRecord
	TotalEntryCount int
	HasMoreBefore   bool
	OldestSeq       *int
	Limit           int
}

// SessionRecord stores the live routing state and canonical transcript of a cloud session.
// Entries holds canonical hub-protocol-v1.schema.json TranscriptEntry objects;
// Transcript is derived from Entries for backwards-compatible direct-chat views.
type SessionRecord struct {
	ID                 string                     `json:"id"`
	UserID             string                     `json:"userId"`
	ProfileID          string                     `json:"profileId,omitempty"`
	Title              string                     `json:"title"`
	Track              string                     `json:"track"` // "direct" | "worker" | "c2c"
	ModePreference     string                     `json:"modePreference"`
	RoutingReason      string                     `json:"routingReason,omitempty"`
	ProviderID         string                     `json:"providerId"`
	Model              string                     `json:"model,omitempty"`
	SystemPrompt       string                     `json:"systemPrompt,omitempty"`
	EnableGoogleSearch bool                       `json:"enableGoogleSearch"`
	WorkerID           string                     `json:"workerId,omitempty"`
	NodeID             string                     `json:"nodeId,omitempty"`
	UpgradedFrom       string                     `json:"upgradedFrom,omitempty"`
	Hydrated           bool                       `json:"hydrated,omitempty"`
	EntryCount         int                        `json:"entryCount"`
	Entries            []protocol.TranscriptEntry `json:"entries"`
	Transcript         []direct.Message           `json:"transcript"`
	CreatedAt          time.Time                  `json:"createdAt"`
	UpdatedAt          time.Time                  `json:"updatedAt"`
	entriesLoaded      bool
}

// Manager owns cloud session state, durable vertical SQLite persistence, execution track routing,
// direct turns, and track switching/upgrade.
type Manager struct {
	store          *sessionStore
	creds          CredentialResolver
	directRegistry *direct.Registry
	workers        WorkerRunner
	hub            *hub.Hub
	hooks          *hub.HookPipeline
	maxTranscript  int
	now            func() time.Time

	mu       sync.RWMutex
	sessions map[string]*SessionRecord
}

// NewManager constructs a dual-track cloud session Manager using explicit constructor DI.
// When deps.SQLDB is non-nil, it migrates cloud_sessions + cloud_entries and hydrates persisted sessions.
func NewManager(deps Deps) (*Manager, error) {
	reg := deps.Direct
	if reg == nil {
		reg = direct.NewDefaultRegistry(nil)
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	st, err := openSessionStore(context.Background(), deps.SQLDB)
	if err != nil {
		return nil, err
	}
	hydrated, err := st.loadSessionHeaders(context.Background())
	if err != nil {
		return nil, err
	}

	return &Manager{
		store:          st,
		creds:          deps.Creds,
		directRegistry: reg,
		workers:        deps.Workers,
		hub:            deps.Hub,
		hooks:          deps.Hooks,
		maxTranscript:  DefaultMaxTranscriptMessages,
		now:            nowFn,
		sessions:       hydrated,
	}, nil
}

// Persistent reports whether vertical SQLite persistence (cloud_sessions + cloud_entries) is active.
func (m *Manager) Persistent() bool {
	return m != nil && m.store != nil
}

// CreateSessionInput configures a new routed cloud session.
type CreateSessionInput struct {
	UserID             string
	ProfileID          string
	Title              string
	ModePreference     string
	ProviderID         string
	Model              string
	SystemPrompt       string
	EnableGoogleSearch bool
	TargetNodeID       string
	Requirements       CapabilityRequirements
	EffectivePolicy    db.CapabilityPolicy
}

// CreateSession evaluates execution track routing, persists the session row, and returns SessionRecord.
func (m *Manager) CreateSession(ctx context.Context, in CreateSessionInput) (created SessionRecord, err error) {
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.create_session")
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	providerID := strings.TrimSpace(in.ProviderID)
	if providerID == "" {
		providerID = direct.ProviderGemini
	}
	model := strings.TrimSpace(in.Model)
	if model == "" {
		if p, ok := m.directRegistry.Resolve(providerID); ok {
			model = p.DefaultModel()
		}
	}
	span.SetAttributes(
		attribute.String("chat.provider", providerID),
		attribute.String("chat.model", model),
		attribute.String("chat.mode_preference", strings.ToLower(strings.TrimSpace(in.ModePreference))),
	)

	binding, hasBinding, err := m.findCredentialBinding(ctx, in.ProfileID, providerID)
	if err != nil {
		return SessionRecord{}, err
	}

	targetNodeID := strings.TrimSpace(in.TargetNodeID)
	credMode := ""
	credRef := ""
	if hasBinding {
		credMode = binding.Mode
		credRef = binding.Ref
		if credRef == "" {
			credRef = "profiles/" + binding.ProfileID + "/credentials/" + binding.ProviderID
		}
		if targetNodeID == "" && binding.Mode == db.CredentialModeRemoteNode {
			targetNodeID = binding.NodeID
		}
	}

	nodeOnline := false
	if targetNodeID != "" && m.hub != nil {
		_, nodeOnline = m.hub.FindNode(targetNodeID)
	}

	decision, err := DecideTrack(DecisionInput{
		ModePreference: in.ModePreference,
		ProviderID:     providerID,
		Model:          model,
		CredentialMode: credMode,
		Policy:         in.EffectivePolicy,
		Requirements:   in.Requirements,
		TargetNodeID:   targetNodeID,
		NodeOnline:     nodeOnline,
		DirectSupports: m.directRegistry.Supports(providerID),
		WorkerEnabled:  m.workers != nil && m.workers.Enabled(),
	})
	if err != nil {
		return SessionRecord{}, err
	}
	span.SetAttributes(
		attribute.String("chat.track", decision.Track),
		attribute.String("chat.routing_reason", decision.Reason),
	)

	sessID, err := randomPrefixedID("csess_")
	if err != nil {
		return SessionRecord{}, err
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "Cloud Session"
	}
	if len(title) > maxSessionTitleLen {
		title = title[:maxSessionTitleLen]
	}
	modePref := strings.ToLower(strings.TrimSpace(in.ModePreference))
	if modePref == "" {
		modePref = ModeAuto
	}

	now := m.now().UTC()
	rec := &SessionRecord{
		ID:                 sessID,
		UserID:             in.UserID,
		ProfileID:          strings.TrimSpace(in.ProfileID),
		Title:              title,
		Track:              decision.Track,
		ModePreference:     modePref,
		RoutingReason:      decision.Reason,
		ProviderID:         providerID,
		Model:              model,
		SystemPrompt:       strings.TrimSpace(in.SystemPrompt),
		EnableGoogleSearch: in.EnableGoogleSearch,
		Entries:            []protocol.TranscriptEntry{},
		Transcript:         []direct.Message{},
		EntryCount:         0,
		CreatedAt:          now,
		UpdatedAt:          now,
		entriesLoaded:      true,
	}

	hookEnv := m.applySessionStartHooks(ctx, rec, "/workspace", false)

	switch decision.Track {
	case TrackC2C:
		rec.NodeID = targetNodeID
	case TrackWorker:
		lease, err := m.workers.EnsureWorker(ctx, WorkerEnsureInput{
			UserID:            in.UserID,
			ProfileID:         rec.ProfileID,
			SessionID:         rec.ID,
			CredentialRef:     credRef,
			CredentialMode:    credMode,
			CapabilityProfile: in.EffectivePolicy,
		})
		if err != nil {
			return SessionRecord{}, err
		}
		rec.WorkerID = lease.WorkerID
		rec.NodeID = lease.NodeID
		rec.Hydrated = m.dispatchSessionHydrate(ctx, rec.NodeID, *rec, providerID, "/workspace", hookEnv)
	}

	if err := m.store.insertSession(ctx, rec); err != nil {
		if rec.WorkerID != "" && m.workers != nil {
			_ = m.workers.StopWorker(ctx, rec.WorkerID, "persist_failed")
		}
		return SessionRecord{}, err
	}

	m.mu.Lock()
	m.sessions[rec.ID] = rec
	cp := cloneSession(rec)
	m.mu.Unlock()
	return cp, nil
}

// ensureEntriesLoaded lazily hydrates a session's full entry history from SQLite
// only when required by callers that need the full record (such as SwitchTrack or GetSession).
func (m *Manager) ensureEntriesLoaded(ctx context.Context, sessionID string) error {
	id := strings.TrimSpace(sessionID)
	m.mu.RLock()
	rec, ok := m.sessions[id]
	alreadyLoaded := ok && (rec.entriesLoaded || m.store == nil)
	m.mu.RUnlock()
	if !ok || alreadyLoaded {
		return nil
	}

	entries, err := m.store.loadAllEntries(ctx, id)
	if err != nil {
		return err
	}
	transcript := deriveMessagesFromEntries(entries)

	m.mu.Lock()
	if live, exists := m.sessions[id]; exists && !live.entriesLoaded {
		live.Entries = entries
		live.Transcript = transcript
		live.EntryCount = len(entries)
		live.entriesLoaded = true
	}
	m.mu.Unlock()
	return nil
}

// GetSession returns a copy of sessionID if present, lazily loading its persisted entries if needed.
func (m *Manager) GetSession(sessionID string) (SessionRecord, bool) {
	id := strings.TrimSpace(sessionID)
	_ = m.ensureEntriesLoaded(context.Background(), id)
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.sessions[id]
	if !ok {
		return SessionRecord{}, false
	}
	return cloneSession(rec), true
}

// GetSessionMeta returns lightweight session metadata without loading historical entries.
func (m *Manager) GetSessionMeta(sessionID string) (SessionRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.sessions[strings.TrimSpace(sessionID)]
	if !ok {
		return SessionRecord{}, false
	}
	return cloneSessionSummary(rec), true
}

// GetSessionPage returns a single session with a bounded page of canonical entries
// queried directly from SQLite via the (session_id, seq) index when persistent.
func (m *Manager) GetSessionPage(
	ctx context.Context,
	sessionID string,
	limit int,
	beforeSeq *int,
) (page SessionDetailPage, found bool, err error) {
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.get_session_page")
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	id := strings.TrimSpace(sessionID)
	if limit <= 0 {
		limit = DefaultEntryPageLimit
	}
	if limit > MaxEntryPageLimit {
		limit = MaxEntryPageLimit
	}
	span.SetAttributes(attribute.Int("chat.page_limit", limit))

	m.mu.RLock()
	rec, ok := m.sessions[id]
	if !ok {
		m.mu.RUnlock()
		return SessionDetailPage{}, false, nil
	}
	summary := cloneSessionSummary(rec)
	totalCount := rec.EntryCount
	useMemory := m.store == nil || rec.entriesLoaded
	var memEntries []protocol.TranscriptEntry
	if useMemory {
		memEntries = make([]protocol.TranscriptEntry, len(rec.Entries))
		copy(memEntries, rec.Entries)
		totalCount = len(memEntries)
	}
	m.mu.RUnlock()

	if !useMemory {
		span.SetAttributes(attribute.String("chat.source", "sqlite"))
		entries, hasMoreBefore, oldestSeq, err := m.store.loadEntriesPage(ctx, id, limit, beforeSeq)
		if err != nil {
			return SessionDetailPage{}, true, err
		}
		summary.EntryCount = totalCount
		summary.Entries = entries
		summary.Transcript = deriveMessagesFromEntries(entries)
		return SessionDetailPage{
			Session:         summary,
			TotalEntryCount: totalCount,
			HasMoreBefore:   hasMoreBefore,
			OldestSeq:       oldestSeq,
			Limit:           limit,
		}, true, nil
	}
	span.SetAttributes(attribute.String("chat.source", "memory"))

	// In-memory slice pagination (used when SQLite is disabled or already hydrated).
	end := len(memEntries)
	if beforeSeq != nil {
		if *beforeSeq < 0 {
			end = 0
		} else if *beforeSeq < end {
			end = *beforeSeq
		}
	}
	start := end - limit
	if start < 0 {
		start = 0
	}
	pageEntries := make([]protocol.TranscriptEntry, end-start)
	for i := start; i < end; i++ {
		e := memEntries[i]
		e.Index = i
		pageEntries[i-start] = e
	}
	var oldestSeq *int
	if len(pageEntries) > 0 {
		first := start
		oldestSeq = &first
	}
	summary.EntryCount = totalCount
	summary.Entries = pageEntries
	summary.Transcript = deriveMessagesFromEntries(pageEntries)
	return SessionDetailPage{
		Session:         summary,
		TotalEntryCount: totalCount,
		HasMoreBefore:   start > 0,
		OldestSeq:       oldestSeq,
		Limit:           limit,
	}, true, nil
}

// ListSessions lists lightweight cloud session summaries (omitting full message payloads),
// optionally filtered to a single userID, sorted by updatedAt DESC.
func (m *Manager) ListSessions(filterUserID string) []SessionRecord {
	page := m.ListSessionsPage(filterUserID, MaxSessionListLimit, 0)
	return page.Sessions
}

// ListSessionsPage returns a bounded page of lightweight cloud session summaries
// without serializing historical entries or transcript bodies.
func (m *Manager) ListSessionsPage(filterUserID string, limit, offset int) SessionListPage {
	if limit <= 0 {
		limit = DefaultSessionListLimit
	}
	if limit > MaxSessionListLimit {
		limit = MaxSessionListLimit
	}
	if offset < 0 {
		offset = 0
	}

	filter := strings.TrimSpace(filterUserID)
	m.mu.RLock()
	all := make([]SessionRecord, 0, len(m.sessions))
	for _, rec := range m.sessions {
		if filter != "" && rec.UserID != filter {
			continue
		}
		all = append(all, cloneSessionSummary(rec))
	}
	m.mu.RUnlock()

	sort.Slice(all, func(i, j int) bool {
		return all[i].UpdatedAt.After(all[j].UpdatedAt)
	})

	total := len(all)
	if offset >= total {
		return SessionListPage{
			Sessions:   []SessionRecord{},
			TotalCount: total,
			Limit:      limit,
			Offset:     offset,
			HasMore:    false,
			NextOffset: total,
		}
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return SessionListPage{
		Sessions:   all[offset:end],
		TotalCount: total,
		Limit:      limit,
		Offset:     offset,
		HasMore:    end < total,
		NextOffset: end,
	}
}

// RenameSession updates a cloud session's title durably in SQLite and memory.
func (m *Manager) RenameSession(ctx context.Context, sessionID, title string) (SessionRecord, error) {
	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		return SessionRecord{}, fmt.Errorf("title is required")
	}
	if len(cleanTitle) > maxSessionTitleLen {
		return SessionRecord{}, fmt.Errorf("title exceeds maximum length (%d characters)", maxSessionTitleLen)
	}
	id := strings.TrimSpace(sessionID)

	m.mu.RLock()
	_, exists := m.sessions[id]
	m.mu.RUnlock()
	if !exists {
		return SessionRecord{}, ErrSessionNotFound
	}

	now := m.now().UTC()
	if err := m.store.renameSession(ctx, id, cleanTitle, now); err != nil {
		return SessionRecord{}, err
	}

	m.mu.Lock()
	live, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return SessionRecord{}, ErrSessionNotFound
	}
	live.Title = cleanTitle
	live.UpdatedAt = now
	updated := cloneSession(live)
	m.mu.Unlock()
	return updated, nil
}

// DeleteSession stops any attached compute worker, deletes the session and its cascaded entries
// from SQLite, and removes it from memory.
func (m *Manager) DeleteSession(ctx context.Context, sessionID string) error {
	id := strings.TrimSpace(sessionID)

	m.mu.RLock()
	rec, exists := m.sessions[id]
	if !exists {
		m.mu.RUnlock()
		return ErrSessionNotFound
	}
	workerID := rec.WorkerID
	deletedSnap := cloneSessionSummary(rec)
	m.mu.RUnlock()

	if workerID != "" && m.workers != nil {
		_ = m.workers.StopWorker(ctx, workerID, "session_deleted")
	}
	if err := m.store.deleteSession(ctx, id); err != nil {
		return err
	}

	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
	m.fireSessionEndHooks(ctx, deletedSnap, "session_deleted")
	return nil
}

// DirectTurnInput executes one sandbox-free direct turn on an active TrackDirect session.
type DirectTurnInput struct {
	SessionID          string
	UserID             string
	Prompt             string
	ModelOverride      string
	EnableGoogleSearch *bool
	MaxOutputTokens    int
	EffectivePolicy    db.CapabilityPolicy
}

// ExecuteDirectTurn decrypts the user+profile official api_key strictly in memory via DI,
// calls the pure-Go direct LLM adapter, and atomically appends canonical user_prompt +
// assistant_message TranscriptEntries to cloud_entries (O(1) append).
func (m *Manager) ExecuteDirectTurn(
	ctx context.Context,
	in DirectTurnInput,
	onDelta direct.DeltaFunc,
) (turnRes direct.TurnResult, turnSession SessionRecord, err error) {
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.execute_direct_turn")
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	prompt := strings.TrimSpace(in.Prompt)
	if prompt == "" {
		return direct.TurnResult{}, SessionRecord{}, fmt.Errorf("prompt is required")
	}

	m.mu.RLock()
	rec, ok := m.sessions[strings.TrimSpace(in.SessionID)]
	if !ok {
		m.mu.RUnlock()
		return direct.TurnResult{}, SessionRecord{}, ErrSessionNotFound
	}
	snap := cloneSession(rec)
	needsTailLoad := !rec.entriesLoaded && m.store != nil && rec.EntryCount > 0
	m.mu.RUnlock()

	if needsTailLoad {
		tailLimit := m.maxTranscript
		if tailLimit <= 0 {
			tailLimit = DefaultMaxTranscriptMessages
		}
		// Fetch only the recent tail window needed for LLM context instead of full history.
		tailEntries, _, _, err := m.store.loadEntriesPage(ctx, snap.ID, tailLimit*2, nil)
		if err != nil {
			return direct.TurnResult{}, SessionRecord{}, err
		}
		snap.Entries = tailEntries
		snap.Transcript = deriveMessagesFromEntries(tailEntries)
	}

	if snap.Track != TrackDirect {
		return direct.TurnResult{}, SessionRecord{}, fmt.Errorf("%w: session is currently on track %q", ErrTrackMismatch, snap.Track)
	}

	model := snap.Model
	if ov := strings.TrimSpace(in.ModelOverride); ov != "" {
		model = ov
	}
	if !in.EffectivePolicy.AllowsProvider(snap.ProviderID) {
		return direct.TurnResult{}, SessionRecord{}, fmt.Errorf("%w: provider %q is not permitted", ErrPolicyForbidden, snap.ProviderID)
	}
	if model != "" && !in.EffectivePolicy.AllowsModel(model) {
		return direct.TurnResult{}, SessionRecord{}, fmt.Errorf("%w: model %q is not permitted", ErrPolicyForbidden, model)
	}

	apiKey, baseURL, err := m.decryptDirectAPIKey(ctx, snap.ProfileID, snap.ProviderID)
	if err != nil {
		return direct.TurnResult{}, SessionRecord{}, err
	}

	enableSearch := snap.EnableGoogleSearch
	if in.EnableGoogleSearch != nil {
		enableSearch = *in.EnableGoogleSearch
	}

	messages := append(append([]direct.Message(nil), snap.Transcript...), direct.Message{
		Role: "user",
		Text: prompt,
	})
	if m.maxTranscript > 0 && len(messages) > m.maxTranscript {
		messages = messages[len(messages)-m.maxTranscript:]
	}
	span.SetAttributes(
		attribute.String("chat.provider", snap.ProviderID),
		attribute.String("chat.model", model),
		attribute.Int("chat.history_messages", len(messages)),
	)

	turnStart := m.now().UTC()
	res, err := m.directRegistry.StreamTurn(ctx, direct.TurnRequest{
		ProviderID:         snap.ProviderID,
		Model:              model,
		APIKey:             apiKey,
		BaseURL:            baseURL,
		SystemPrompt:       snap.SystemPrompt,
		Messages:           messages,
		EnableGoogleSearch: enableSearch,
		MaxOutputTokens:    in.MaxOutputTokens,
	}, onDelta)
	if err != nil {
		return direct.TurnResult{}, SessionRecord{}, err
	}
	span.SetAttributes(
		attribute.String("llm.model", res.Model),
		attribute.String("llm.finish_reason", res.FinishReason),
		attribute.Int("llm.usage.input_tokens", res.Usage.InputTokens),
		attribute.Int("llm.usage.output_tokens", res.Usage.OutputTokens),
	)
	turnEnd := m.now().UTC()

	userEntryID, err := randomPrefixedID("ent_")
	if err != nil {
		return direct.TurnResult{}, SessionRecord{}, err
	}
	asstEntryID, err := randomPrefixedID("ent_")
	if err != nil {
		return direct.TurnResult{}, SessionRecord{}, err
	}

	var durPtr *int64
	if durMs := turnEnd.Sub(turnStart).Milliseconds(); durMs >= 0 {
		durPtr = protocol.Int64Ptr(durMs)
	}
	newEntries := []protocol.TranscriptEntry{
		protocol.NewUserPromptEntry(userEntryID, prompt, turnStart),
		protocol.NewAssistantMessageEntry(
			asstEntryID,
			res.Text,
			turnEnd,
			snap.ProviderID,
			res.Model,
			toProtocolUsage(res.Usage),
			durPtr,
		),
	}

	m.mu.Lock()
	live, exists := m.sessions[snap.ID]
	if !exists {
		m.mu.Unlock()
		return direct.TurnResult{}, SessionRecord{}, ErrSessionNotFound
	}
	startSeq := live.EntryCount
	if live.entriesLoaded && len(live.Entries) > startSeq {
		startSeq = len(live.Entries)
	}
	if err := m.store.appendEntries(ctx, live.ID, startSeq, newEntries, res.Model, turnEnd); err != nil {
		m.mu.Unlock()
		return direct.TurnResult{}, SessionRecord{}, err
	}
	live.Model = res.Model
	live.EntryCount = startSeq + len(newEntries)
	if live.entriesLoaded {
		live.Entries = append(live.Entries, newEntries...)
		live.Transcript = deriveMessagesFromEntries(live.Entries)
	}
	live.UpdatedAt = turnEnd
	var updated SessionRecord
	if live.entriesLoaded {
		updated = cloneSession(live)
	} else {
		updated = cloneSessionSummary(live)
		updated.Entries = append(append([]protocol.TranscriptEntry(nil), snap.Entries...), newEntries...)
		updated.Transcript = deriveMessagesFromEntries(updated.Entries)
	}
	m.mu.Unlock()

	m.fireAfterTurnHooks(ctx, updated, prompt, res.Text, "")
	return res, updated, nil
}

// SwitchTrackInput upgrades, downgrades, or hands off a cloud session between execution tracks.
type SwitchTrackInput struct {
	SessionID       string
	TargetTrack     string // "worker" | "direct" | "c2c"
	TargetNodeID    string // required for "c2c"
	TargetProvider  string // optional provider switch
	TargetModel     string // optional model switch
	WorkspacePath   string // optional workspacePath forwarded in session.hydrate
	Requirements    CapabilityRequirements
	EffectivePolicy db.CapabilityPolicy
}

// SwitchTrack performs seamless, policy-verified track switching:
//   - direct -> worker: launches isolated worker + dispatches session.hydrate with transcript & in-memory envOverrides
//   - direct -> c2c: dispatches session.hydrate to the online personal Desktop Node
//   - worker -> direct: verifies official api_key compliance, stops the worker immediately to halt billing, preserves transcript
func (m *Manager) SwitchTrack(ctx context.Context, in SwitchTrackInput) (switched SessionRecord, err error) {
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.switch_track")
	defer func() {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}()

	targetTrack := strings.ToLower(strings.TrimSpace(in.TargetTrack))
	span.SetAttributes(attribute.String("chat.target_track", targetTrack))
	if targetTrack != TrackDirect && targetTrack != TrackWorker && targetTrack != TrackC2C {
		return SessionRecord{}, fmt.Errorf("invalid targetTrack %q (expected direct, worker, or c2c)", targetTrack)
	}

	if err := m.ensureEntriesLoaded(ctx, in.SessionID); err != nil {
		return SessionRecord{}, err
	}
	m.mu.RLock()
	rec, ok := m.sessions[strings.TrimSpace(in.SessionID)]
	if !ok {
		m.mu.RUnlock()
		return SessionRecord{}, ErrSessionNotFound
	}
	snap := cloneSession(rec)
	m.mu.RUnlock()

	providerID := snap.ProviderID
	if p := strings.TrimSpace(in.TargetProvider); p != "" {
		providerID = p
	}
	model := snap.Model
	if mod := strings.TrimSpace(in.TargetModel); mod != "" {
		model = mod
	}

	binding, hasBinding, err := m.findCredentialBinding(ctx, snap.ProfileID, providerID)
	if err != nil {
		return SessionRecord{}, err
	}
	credMode := ""
	credRef := ""
	if hasBinding {
		credMode = binding.Mode
		credRef = binding.Ref
		if credRef == "" {
			credRef = "profiles/" + binding.ProfileID + "/credentials/" + binding.ProviderID
		}
	}

	targetNodeID := strings.TrimSpace(in.TargetNodeID)
	nodeOnline := false
	if targetNodeID != "" && m.hub != nil {
		_, nodeOnline = m.hub.FindNode(targetNodeID)
	}

	// Re-validate RBAC CapabilityPolicy and compliance invariants on every switch/upgrade.
	decision, err := DecideTrack(DecisionInput{
		ModePreference: targetTrack,
		ProviderID:     providerID,
		Model:          model,
		CredentialMode: credMode,
		Policy:         in.EffectivePolicy,
		Requirements:   in.Requirements,
		TargetNodeID:   targetNodeID,
		NodeOnline:     nodeOnline,
		DirectSupports: m.directRegistry.Supports(providerID),
		WorkerEnabled:  m.workers != nil && m.workers.Enabled(),
	})
	if err != nil {
		return SessionRecord{}, err
	}

	prevTrack := snap.Track
	prevWorkerID := snap.WorkerID
	prevNodeID := strings.TrimSpace(snap.NodeID)
	span.SetAttributes(
		attribute.String("chat.from_track", prevTrack),
		attribute.String("chat.routing_reason", decision.Reason),
	)
	var newWorkerID, newNodeID string
	var syncedCount int
	workerSyncedOK := false
	hydrated := false
	now := m.now().UTC()

	// Whenever leaving or re-hydrating an active TrackWorker session, fetch and durably
	// persist any newly produced mainline cloud turns BEFORE calling StopWorker or
	// overwriting worker state. On TrackDirect, validate API key decryption first so an
	// invalid key aborts without tearing down the active sandbox.
	if decision.Track == TrackDirect {
		if _, _, err := m.decryptDirectAPIKey(ctx, snap.ProfileID, providerID); err != nil {
			return SessionRecord{}, err
		}
	}
	if prevTrack == TrackWorker && prevNodeID != "" {
		if remoteEntries, ok := m.fetchWorkerEntriesBeforeStop(ctx, prevNodeID, snap.ID); ok {
			workerSyncedOK = true
			if len(remoteEntries) > 0 {
				updatedSnap, addedCount, err := m.persistSyncedWorkerEntries(ctx, snap.ID, remoteEntries, model, now)
				if err != nil {
					return SessionRecord{}, err
				}
				snap = updatedSnap
				syncedCount = addedCount
			}
		}
	}

	// Reflect the target track/provider/model on the local snapshot before running
	// SessionHydrate hooks or dispatching session.hydrate.
	snap.Track = decision.Track
	snap.ProviderID = providerID
	snap.Model = model

	switch decision.Track {
	case TrackWorker:
		lease, err := m.workers.EnsureWorker(ctx, WorkerEnsureInput{
			UserID:            snap.UserID,
			ProfileID:         snap.ProfileID,
			SessionID:         snap.ID,
			CredentialRef:     credRef,
			CredentialMode:    credMode,
			CapabilityProfile: in.EffectivePolicy,
		})
		if err != nil {
			return SessionRecord{}, err
		}
		newWorkerID = lease.WorkerID
		newNodeID = lease.NodeID
		if prevTrack == TrackWorker && prevNodeID != "" && newNodeID == prevNodeID && !workerSyncedOK {
			// Guard against wiping unsynced turns on the same live worker if snapshot pull timed out.
			hydrated = snap.Hydrated
		} else {
			workerWS := strings.TrimSpace(in.WorkspacePath)
			if workerWS == "" {
				workerWS = "/workspace"
			}
			hookEnv := m.applySessionStartHooks(ctx, &snap, workerWS, true)
			hydrated = m.dispatchSessionHydrate(ctx, newNodeID, snap, providerID, workerWS, hookEnv)
		}

	case TrackC2C:
		newNodeID = targetNodeID
		hookEnv := m.applySessionStartHooks(ctx, &snap, in.WorkspacePath, true)
		hydrated = m.dispatchSessionHydrate(ctx, newNodeID, snap, providerID, in.WorkspacePath, hookEnv)
		if prevWorkerID != "" && m.workers != nil {
			_ = m.workers.StopWorker(ctx, prevWorkerID, "switched_to_c2c")
		}

	case TrackDirect:
		if prevWorkerID != "" && m.workers != nil {
			_ = m.workers.StopWorker(ctx, prevWorkerID, "switched_to_direct")
		}
	}

	now = m.now().UTC()
	m.mu.Lock()
	live, exists := m.sessions[snap.ID]
	if !exists {
		m.mu.Unlock()
		return SessionRecord{}, ErrSessionNotFound
	}
	next := *live
	if prevTrack != decision.Track {
		next.UpgradedFrom = prevTrack
	}
	next.Track = decision.Track
	next.ModePreference = targetTrack
	next.RoutingReason = decision.Reason
	next.ProviderID = providerID
	next.Model = model
	next.WorkerID = newWorkerID
	next.NodeID = newNodeID
	next.Hydrated = hydrated
	next.UpdatedAt = now

	if err := m.store.updateSessionRouting(ctx, &next); err != nil {
		m.mu.Unlock()
		return SessionRecord{}, err
	}
	*live = next
	updated := cloneSession(live)
	m.mu.Unlock()
	span.SetAttributes(
		attribute.Bool("chat.hydrated", hydrated),
		attribute.Int("chat.synced_entries_from_worker", syncedCount),
	)

	return updated, nil
}

// fetchWorkerEntriesBeforeStop fetches the canonical transcript snapshot from an online
// cloud worker node prior to teardown or re-hydration. Errors are logged and recorded on
// the active span without blocking worker teardown.
func (m *Manager) fetchWorkerEntriesBeforeStop(
	ctx context.Context,
	nodeID string,
	sessionID string,
) ([]protocol.TranscriptEntry, bool) {
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.pull_worker_entries")
	defer span.End()
	span.SetAttributes(
		attribute.String("hub.node_id", nodeID),
		attribute.String("chat.session_id", sessionID),
	)

	if m.hub == nil || strings.TrimSpace(nodeID) == "" {
		return nil, false
	}

	syncCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	remoteEntries, err := m.hub.FetchSessionSnapshot(syncCtx, nodeID, sessionID)
	if err != nil {
		span.SetAttributes(attribute.String("chat.worker_sync_error", err.Error()))
		slog.Warn(
			"failed to pull worker transcript snapshot before track switch; proceeding with teardown",
			"nodeId", nodeID,
			"sessionId", sessionID,
			"err", err,
		)
		return nil, false
	}
	span.SetAttributes(attribute.Int("chat.worker_remote_entries", len(remoteEntries)))
	return remoteEntries, true
}

// persistSyncedWorkerEntries deduplicates active mainline entries under m.mu against live
// session state, clears transient streaming flags, persists them to SQLite, and immediately
// updates in-memory state so concurrent track switches cannot duplicate rows and a later
// routing failure never leaves live.EntryCount stale.
func (m *Manager) persistSyncedWorkerEntries(
	ctx context.Context,
	sessionID string,
	remoteEntries []protocol.TranscriptEntry,
	model string,
	now time.Time,
) (SessionRecord, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	live, exists := m.sessions[sessionID]
	if !exists {
		return SessionRecord{}, 0, ErrSessionNotFound
	}

	seen := make(map[string]struct{}, len(live.Entries))
	for _, e := range live.Entries {
		if id := strings.TrimSpace(e.ID); id != "" {
			seen[id] = struct{}{}
		}
	}

	var toAppend []protocol.TranscriptEntry
	for _, e := range remoteEntries {
		if e.Detached || (e.BranchID != nil && strings.TrimSpace(*e.BranchID) != "") {
			continue
		}
		id := strings.TrimSpace(e.ID)
		if id != "" {
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
		}
		if e.Type == protocol.EntryTypeAssistantMessage {
			e.IsStreaming = protocol.BoolPtr(false)
		} else {
			e.IsStreaming = nil
		}
		if e.Timestamp.IsZero() {
			e.Timestamp = now
		}
		toAppend = append(toAppend, e)
	}

	if len(toAppend) == 0 {
		return cloneSession(live), 0, nil
	}

	startSeq := live.EntryCount
	if live.entriesLoaded && len(live.Entries) > startSeq {
		startSeq = len(live.Entries)
	}
	if err := m.store.appendEntries(ctx, live.ID, startSeq, toAppend, model, now); err != nil {
		return SessionRecord{}, 0, err
	}
	live.EntryCount = startSeq + len(toAppend)
	live.Entries = append(live.Entries, toAppend...)
	live.Transcript = deriveMessagesFromEntries(live.Entries)
	live.entriesLoaded = true
	live.UpdatedAt = now
	return cloneSession(live), len(toAppend), nil
}

// dispatchSessionHydrate sends a canonical Hub Protocol v1 `session.hydrate` envelope carrying
// the accumulated conversation transcript (and decrypted in-memory api_key envOverrides when
// applicable) directly to nodeID if that node is currently online on Hub.
func (m *Manager) dispatchSessionHydrate(
	ctx context.Context,
	nodeID string,
	sess SessionRecord,
	providerID string,
	workspacePath string,
	hookEnv map[string]string,
) bool {
	ctx, span := otel.Tracer("polyglot-server/chat").Start(ctx, "chat.dispatch_session_hydrate")
	defer span.End()
	span.SetAttributes(
		attribute.String("chat.provider", providerID),
		attribute.String("hub.node_id", strings.TrimSpace(nodeID)),
	)

	if m.hub == nil || strings.TrimSpace(nodeID) == "" {
		span.SetAttributes(attribute.Bool("chat.hydrated", false))
		return false
	}

	canonicalProvider := m.directRegistry.CanonicalID(providerID)
	if canonicalProvider == "" {
		canonicalProvider = strings.TrimSpace(providerID)
	}

	envOverrides := map[string]string{}
	for k, v := range hookEnv {
		if strings.TrimSpace(k) != "" {
			envOverrides[k] = v
		}
	}
	if apiKey, baseURL, err := m.decryptDirectAPIKey(ctx, sess.ProfileID, providerID); err == nil && apiKey != "" {
		if envKey := direct.EnvVarForProvider(providerID); envKey != "" {
			envOverrides[envKey] = apiKey
		}
		switch canonicalProvider {
		case direct.ProviderOpenAI:
			envOverrides["CODEX_API_KEY"] = apiKey
			if baseURL != "" {
				envOverrides["OPENAI_BASE_URL"] = baseURL
			}
		case direct.ProviderGemini:
			if baseURL != "" {
				envOverrides["GOOGLE_GEMINI_BASE_URL"] = baseURL
			}
		case direct.ProviderAnthropic:
			if baseURL != "" {
				envOverrides["ANTHROPIC_BASE_URL"] = baseURL
			}
		}
	}

	entries := make([]protocol.TranscriptEntry, 0, len(sess.Entries))
	entries = append(entries, sess.Entries...)
	if len(entries) == 0 && len(sess.Transcript) > 0 {
		ts := sess.UpdatedAt
		if ts.IsZero() {
			ts = m.now().UTC()
		}
		for i, msg := range sess.Transcript {
			entryType := protocol.EntryTypeUserPrompt
			if strings.EqualFold(msg.Role, "assistant") {
				entryType = protocol.EntryTypeAssistantMessage
			}
			entries = append(entries, protocol.TranscriptEntry{
				ID:        fmt.Sprintf("hyd_%d", i+1),
				Timestamp: ts,
				Type:      entryType,
				Text:      msg.Text,
			})
		}
	}

	msgs := sess.Transcript
	if len(msgs) == 0 && len(entries) > 0 {
		msgs = deriveMessagesFromEntries(entries)
	}
	history := make([]protocol.SessionHydrateHistoryMessage, 0, len(msgs))
	for _, msg := range msgs {
		history = append(history, protocol.SessionHydrateHistoryMessage{
			Role: msg.Role,
			Text: msg.Text,
		})
	}

	payload := protocol.SessionHydratePayload{
		SessionID:         sess.ID,
		AgentID:           canonicalProvider,
		Title:             sess.Title,
		WorkspacePath:     strings.TrimSpace(workspacePath),
		Entries:           entries,
		History:           history,
		HookSubscriptions: m.collectWorkerHookSubscriptions(),
	}
	if len(envOverrides) > 0 {
		payload.EnvOverrides = envOverrides
	}
	if strings.TrimSpace(sess.SystemPrompt) != "" {
		payload.SystemPrompt = sess.SystemPrompt
	}

	env, err := protocol.NewEnvelope(protocol.TypeSessionHydrate, payload)
	if err != nil {
		return false
	}
	env.NodeID = nodeID
	return m.hub.SendToNode(nodeID, env)
}

func (m *Manager) findCredentialBinding(
	ctx context.Context,
	profileID string,
	providerID string,
) (CredentialBinding, bool, error) {
	if m.creds == nil || strings.TrimSpace(profileID) == "" {
		return CredentialBinding{}, false, nil
	}
	return m.creds.FindBinding(ctx, profileID, providerID, m.directRegistry.CanonicalID)
}

func (m *Manager) decryptDirectAPIKey(ctx context.Context, profileID, providerID string) (string, string, error) {
	if m.creds == nil {
		return "", "", ErrVaultUnconfigured
	}
	return m.creds.DecryptDirectAPIKey(ctx, profileID, providerID, m.directRegistry.CanonicalID)
}

func deriveMessagesFromEntries(entries []protocol.TranscriptEntry) []direct.Message {
	out := make([]direct.Message, 0, len(entries))
	for _, e := range entries {
		if e.Detached || (e.BranchID != nil && strings.TrimSpace(*e.BranchID) != "") {
			continue
		}
		switch e.Type {
		case protocol.EntryTypeUserPrompt:
			out = append(out, direct.Message{Role: "user", Text: e.Text})
		case protocol.EntryTypeAssistantMessage:
			out = append(out, direct.Message{Role: "assistant", Text: e.Text})
		}
	}
	return out
}

func toProtocolUsage(u direct.Usage) *protocol.TokenUsage {
	if u.InputTokens == 0 && u.OutputTokens == 0 && u.TotalTokens == 0 {
		return nil
	}
	out := &protocol.TokenUsage{}
	if u.InputTokens > 0 {
		out.InputTokens = protocol.Int64Ptr(int64(u.InputTokens))
	}
	if u.OutputTokens > 0 {
		out.OutputTokens = protocol.Int64Ptr(int64(u.OutputTokens))
	}
	if u.TotalTokens > 0 {
		out.TotalTokens = protocol.Int64Ptr(int64(u.TotalTokens))
	}
	return out
}

func cloneSession(s *SessionRecord) SessionRecord {
	cp := *s
	cp.Entries = make([]protocol.TranscriptEntry, len(s.Entries))
	copy(cp.Entries, s.Entries)
	cp.Transcript = make([]direct.Message, len(s.Transcript))
	copy(cp.Transcript, s.Transcript)
	if cp.EntryCount < len(cp.Entries) {
		cp.EntryCount = len(cp.Entries)
	}
	return cp
}

func cloneSessionSummary(s *SessionRecord) SessionRecord {
	cp := *s
	if cp.EntryCount < len(s.Entries) {
		cp.EntryCount = len(s.Entries)
	}
	cp.Entries = []protocol.TranscriptEntry{}
	cp.Transcript = []direct.Message{}
	return cp
}

func randomPrefixedID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}
