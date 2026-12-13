package router

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/polyglot-acp/polyglot-server/internal/directllm"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/launcher"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
	"github.com/polyglot-acp/polyglot-server/internal/store"
	"github.com/polyglot-acp/polyglot-server/internal/vault"
)

const (
	TrackDirect = "direct"
	TrackWorker = "worker"
	TrackC2C    = "c2c"

	ModeAuto   = "auto"
	ModeDirect = "direct"
	ModeWorker = "worker"
	ModeC2C    = "c2c"

	// DefaultMaxTranscriptMessages caps in-memory direct conversation history (20 turns)
	// to prevent runaway input-token growth in long-lived family chat sessions.
	DefaultMaxTranscriptMessages = 40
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
	Policy         store.CapabilityPolicy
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
		if credMode == store.CredentialModeOAuthHome {
			return Decision{}, fmt.Errorf("%w: oauth_home subscriptions must execute via official CLIs on c2c or isolated worker tracks", ErrComplianceRejected)
		}
		if credMode != "" && credMode != store.CredentialModeAPIKey {
			return Decision{}, fmt.Errorf("%w: direct track requires official api_key binding (got %q)", ErrComplianceRejected, credMode)
		}
		if !in.DirectSupports {
			return Decision{}, fmt.Errorf("%w: %q", directllm.ErrUnsupportedProvider, in.ProviderID)
		}
		return Decision{Track: TrackDirect, Reason: "explicit_direct_api_key"}, nil

	case ModeC2C:
		if strings.TrimSpace(in.TargetNodeID) == "" || !in.NodeOnline {
			return Decision{}, fmt.Errorf("%w: %q", ErrNodeOffline, in.TargetNodeID)
		}
		return Decision{Track: TrackC2C, Reason: "explicit_c2c_node"}, nil

	case ModeWorker:
		if !in.WorkerEnabled {
			return Decision{}, launcher.ErrBridgeNotConfigured
		}
		return Decision{Track: TrackWorker, Reason: "explicit_isolated_worker"}, nil

	default: // ModeAuto
		if credMode == store.CredentialModeRemoteNode {
			if strings.TrimSpace(in.TargetNodeID) != "" && in.NodeOnline {
				return Decision{Track: TrackC2C, Reason: "auto_remote_node_binding"}, nil
			}
			return Decision{}, fmt.Errorf("%w: remote_node binding target %q is offline", ErrNodeOffline, in.TargetNodeID)
		}

		// Eligible for sandbox-free direct track when no OS tools are needed, official api_key is bound,
		// and a pure-Go stateless HTTP adapter supports the provider.
		if !needsOS && credMode == store.CredentialModeAPIKey && in.DirectSupports {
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
		if credMode == store.CredentialModeOAuthHome {
			return Decision{}, fmt.Errorf("%w: oauth_home cannot use sandbox-free direct track; connect a personal c2c node or configure WORKER_BRIDGE_URL", ErrComplianceRejected)
		}
		return Decision{}, launcher.ErrBridgeNotConfigured
	}
}

// SessionRecord stores the live routing state and canonical transcript of a cloud session.
type SessionRecord struct {
	ID                 string              `json:"id"`
	UserID             string              `json:"userId"`
	ProfileID          string              `json:"profileId,omitempty"`
	Title              string              `json:"title"`
	Track              string              `json:"track"` // "direct" | "worker" | "c2c"
	ModePreference     string              `json:"modePreference"`
	RoutingReason      string              `json:"routingReason,omitempty"`
	ProviderID         string              `json:"providerId"`
	Model              string              `json:"model,omitempty"`
	SystemPrompt       string              `json:"systemPrompt,omitempty"`
	EnableGoogleSearch bool                `json:"enableGoogleSearch"`
	WorkerID           string              `json:"workerId,omitempty"`
	NodeID             string              `json:"nodeId,omitempty"`
	UpgradedFrom       string              `json:"upgradedFrom,omitempty"`
	Hydrated           bool                `json:"hydrated,omitempty"`
	Transcript         []directllm.Message `json:"transcript"`
	CreatedAt          time.Time           `json:"createdAt"`
	UpdatedAt          time.Time           `json:"updatedAt"`
}

// Manager owns cloud session state, execution track routing, direct turns, and track switching/upgrade.
type Manager struct {
	store          store.Store
	vault          *vault.Vault
	directRegistry *directllm.Registry
	workerMgr      *launcher.Manager
	hub            *hub.Hub
	maxTranscript  int
	now            func() time.Time

	mu       sync.RWMutex
	sessions map[string]*SessionRecord
}

// NewManager constructs a dual-track cloud session Manager.
func NewManager(
	st store.Store,
	v *vault.Vault,
	reg *directllm.Registry,
	workerMgr *launcher.Manager,
	h *hub.Hub,
) *Manager {
	if reg == nil {
		reg = directllm.NewDefaultRegistry(nil)
	}
	return &Manager{
		store:          st,
		vault:          v,
		directRegistry: reg,
		workerMgr:      workerMgr,
		hub:            h,
		maxTranscript:  DefaultMaxTranscriptMessages,
		now:            func() time.Time { return time.Now().UTC() },
		sessions:       make(map[string]*SessionRecord),
	}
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
	EffectivePolicy    store.CapabilityPolicy
}

// CreateSession evaluates execution track routing and creates a SessionRecord.
func (m *Manager) CreateSession(ctx context.Context, in CreateSessionInput) (SessionRecord, error) {
	providerID := strings.TrimSpace(in.ProviderID)
	if providerID == "" {
		providerID = directllm.ProviderGemini
	}
	model := strings.TrimSpace(in.Model)
	if model == "" {
		if p, ok := m.directRegistry.Resolve(providerID); ok {
			model = p.DefaultModel()
		}
	}

	binding, hasBinding, err := m.findCredentialBinding(ctx, in.ProfileID, providerID)
	if err != nil {
		return SessionRecord{}, err
	}

	targetNodeID := strings.TrimSpace(in.TargetNodeID)
	credMode := ""
	credRef := ""
	if hasBinding {
		credMode = binding.Mode
		credRef = "profiles/" + binding.ProfileID + "/credentials/" + binding.ProviderID
		if targetNodeID == "" && binding.Mode == store.CredentialModeRemoteNode {
			targetNodeID = extractMetaString(binding.MetaJSON, "nodeId")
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
		WorkerEnabled:  m.workerMgr != nil && m.workerMgr.Enabled(),
	})
	if err != nil {
		return SessionRecord{}, err
	}

	sessID, err := randomSessionID()
	if err != nil {
		return SessionRecord{}, err
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "Cloud Session"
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
		Transcript:         []directllm.Message{},
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	switch decision.Track {
	case TrackC2C:
		rec.NodeID = targetNodeID
	case TrackWorker:
		lease, err := m.workerMgr.EnsureWorker(ctx, launcher.EnsureWorkerInput{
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
	}

	m.mu.Lock()
	m.sessions[rec.ID] = rec
	cp := cloneSession(rec)
	m.mu.Unlock()
	return cp, nil
}

// GetSession returns a copy of sessionID if present.
func (m *Manager) GetSession(sessionID string) (SessionRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.sessions[strings.TrimSpace(sessionID)]
	if !ok {
		return SessionRecord{}, false
	}
	return cloneSession(rec), true
}

// ListSessions lists cloud sessions, optionally filtered to a single userID.
func (m *Manager) ListSessions(filterUserID string) []SessionRecord {
	filter := strings.TrimSpace(filterUserID)
	m.mu.RLock()
	out := make([]SessionRecord, 0, len(m.sessions))
	for _, rec := range m.sessions {
		if filter != "" && rec.UserID != filter {
			continue
		}
		out = append(out, cloneSession(rec))
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

// DirectTurnInput executes one sandbox-free direct turn on an active TrackDirect session.
type DirectTurnInput struct {
	SessionID          string
	UserID             string
	Prompt             string
	ModelOverride      string
	EnableGoogleSearch *bool
	MaxOutputTokens    int
	EffectivePolicy    store.CapabilityPolicy
}

// ExecuteDirectTurn decrypts the user+profile official api_key strictly in memory, calls the
// pure-Go directllm adapter, and appends both messages to the bounded canonical transcript.
func (m *Manager) ExecuteDirectTurn(
	ctx context.Context,
	in DirectTurnInput,
	onDelta directllm.DeltaFunc,
) (directllm.TurnResult, SessionRecord, error) {
	prompt := strings.TrimSpace(in.Prompt)
	if prompt == "" {
		return directllm.TurnResult{}, SessionRecord{}, fmt.Errorf("prompt is required")
	}

	m.mu.RLock()
	rec, ok := m.sessions[strings.TrimSpace(in.SessionID)]
	if !ok {
		m.mu.RUnlock()
		return directllm.TurnResult{}, SessionRecord{}, ErrSessionNotFound
	}
	snap := cloneSession(rec)
	m.mu.RUnlock()

	if snap.Track != TrackDirect {
		return directllm.TurnResult{}, SessionRecord{}, fmt.Errorf("%w: session is currently on track %q", ErrTrackMismatch, snap.Track)
	}

	model := snap.Model
	if ov := strings.TrimSpace(in.ModelOverride); ov != "" {
		model = ov
	}
	if !in.EffectivePolicy.AllowsProvider(snap.ProviderID) {
		return directllm.TurnResult{}, SessionRecord{}, fmt.Errorf("%w: provider %q is not permitted", ErrPolicyForbidden, snap.ProviderID)
	}
	if model != "" && !in.EffectivePolicy.AllowsModel(model) {
		return directllm.TurnResult{}, SessionRecord{}, fmt.Errorf("%w: model %q is not permitted", ErrPolicyForbidden, model)
	}

	apiKey, baseURL, err := m.decryptDirectAPIKey(ctx, snap.ProfileID, snap.ProviderID)
	if err != nil {
		return directllm.TurnResult{}, SessionRecord{}, err
	}

	enableSearch := snap.EnableGoogleSearch
	if in.EnableGoogleSearch != nil {
		enableSearch = *in.EnableGoogleSearch
	}

	messages := append(append([]directllm.Message(nil), snap.Transcript...), directllm.Message{
		Role: "user",
		Text: prompt,
	})
	if m.maxTranscript > 0 && len(messages) > m.maxTranscript {
		messages = messages[len(messages)-m.maxTranscript:]
	}

	res, err := m.directRegistry.StreamTurn(ctx, directllm.TurnRequest{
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
		return directllm.TurnResult{}, SessionRecord{}, err
	}

	now := m.now().UTC()
	m.mu.Lock()
	live, exists := m.sessions[snap.ID]
	if !exists {
		m.mu.Unlock()
		return directllm.TurnResult{}, SessionRecord{}, ErrSessionNotFound
	}
	live.Model = res.Model
	live.Transcript = append(live.Transcript,
		directllm.Message{Role: "user", Text: prompt},
		directllm.Message{Role: "assistant", Text: res.Text},
	)
	if m.maxTranscript > 0 && len(live.Transcript) > m.maxTranscript {
		live.Transcript = append([]directllm.Message(nil), live.Transcript[len(live.Transcript)-m.maxTranscript:]...)
	}
	live.UpdatedAt = now
	updated := cloneSession(live)
	m.mu.Unlock()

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
	EffectivePolicy store.CapabilityPolicy
}

// SwitchTrack performs seamless, policy-verified track switching:
//   - direct -> worker: launches isolated worker + dispatches session.hydrate with transcript & in-memory envOverrides
//   - direct -> c2c: dispatches session.hydrate to the online personal Desktop Node
//   - worker -> direct: verifies official api_key compliance, stops the worker immediately to halt billing, preserves transcript
func (m *Manager) SwitchTrack(ctx context.Context, in SwitchTrackInput) (SessionRecord, error) {
	targetTrack := strings.ToLower(strings.TrimSpace(in.TargetTrack))
	if targetTrack != TrackDirect && targetTrack != TrackWorker && targetTrack != TrackC2C {
		return SessionRecord{}, fmt.Errorf("invalid targetTrack %q (expected direct, worker, or c2c)", targetTrack)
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
		credRef = "profiles/" + binding.ProfileID + "/credentials/" + binding.ProviderID
	}

	targetNodeID := strings.TrimSpace(in.TargetNodeID)
	nodeOnline := false
	if targetNodeID != "" && m.hub != nil {
		_, nodeOnline = m.hub.FindNode(targetNodeID)
	}

	// Re-validate RBAC CapabilityPolicy and compliance invariants on every switch/upgrade!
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
		WorkerEnabled:  m.workerMgr != nil && m.workerMgr.Enabled(),
	})
	if err != nil {
		return SessionRecord{}, err
	}

	prevTrack := snap.Track
	prevWorkerID := snap.WorkerID
	var newWorkerID, newNodeID string
	hydrated := false

	switch decision.Track {
	case TrackWorker:
		lease, err := m.workerMgr.EnsureWorker(ctx, launcher.EnsureWorkerInput{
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
		hydrated = m.dispatchSessionHydrate(ctx, newNodeID, snap, providerID, in.WorkspacePath)

	case TrackC2C:
		newNodeID = targetNodeID
		hydrated = m.dispatchSessionHydrate(ctx, newNodeID, snap, providerID, in.WorkspacePath)
		if prevWorkerID != "" && m.workerMgr != nil {
			_ = m.workerMgr.StopWorker(ctx, prevWorkerID, "switched_to_c2c")
		}

	case TrackDirect:
		// Confirm an official api_key is actually decryptable before downgrading.
		if _, _, err := m.decryptDirectAPIKey(ctx, snap.ProfileID, providerID); err != nil {
			return SessionRecord{}, err
		}
		if prevWorkerID != "" && m.workerMgr != nil {
			_ = m.workerMgr.StopWorker(ctx, prevWorkerID, "switched_to_direct")
		}
	}

	now := m.now().UTC()
	m.mu.Lock()
	live, exists := m.sessions[snap.ID]
	if !exists {
		m.mu.Unlock()
		return SessionRecord{}, ErrSessionNotFound
	}
	if prevTrack != decision.Track {
		live.UpgradedFrom = prevTrack
	}
	live.Track = decision.Track
	live.ModePreference = targetTrack
	live.RoutingReason = decision.Reason
	live.ProviderID = providerID
	live.Model = model
	live.WorkerID = newWorkerID
	live.NodeID = newNodeID
	live.Hydrated = hydrated
	live.UpdatedAt = now
	updated := cloneSession(live)
	m.mu.Unlock()

	return updated, nil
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
) bool {
	if m.hub == nil || strings.TrimSpace(nodeID) == "" {
		return false
	}

	envOverrides := map[string]string{}
	if apiKey, baseURL, err := m.decryptDirectAPIKey(ctx, sess.ProfileID, providerID); err == nil && apiKey != "" {
		if envKey := directllm.EnvVarForProvider(providerID); envKey != "" {
			envOverrides[envKey] = apiKey
		}
		if baseURL != "" && strings.EqualFold(providerID, directllm.ProviderOpenAI) {
			envOverrides["OPENAI_BASE_URL"] = baseURL
		}
	}

	history := make([]map[string]any, 0, len(sess.Transcript))
	for _, msg := range sess.Transcript {
		history = append(history, map[string]any{
			"role": msg.Role,
			"text": msg.Text,
		})
	}

	payload := map[string]any{
		"sessionId":     sess.ID,
		"agentId":       providerID,
		"title":         sess.Title,
		"workspacePath": strings.TrimSpace(workspacePath),
		"history":       history,
	}
	if len(envOverrides) > 0 {
		payload["envOverrides"] = envOverrides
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
) (store.CredentialBindingRecord, bool, error) {
	if m.store == nil || m.store.Driver() == store.DriverFile || strings.TrimSpace(profileID) == "" {
		return store.CredentialBindingRecord{}, false, nil
	}
	bindings, err := m.store.ListCredentialBindings(ctx, profileID)
	if err != nil {
		return store.CredentialBindingRecord{}, false, err
	}
	canonTarget := m.directRegistry.CanonicalID(providerID)
	for _, b := range bindings {
		if strings.EqualFold(b.ProviderID, providerID) || m.directRegistry.CanonicalID(b.ProviderID) == canonTarget {
			return b, true, nil
		}
	}
	return store.CredentialBindingRecord{}, false, nil
}

func (m *Manager) decryptDirectAPIKey(ctx context.Context, profileID, providerID string) (string, string, error) {
	binding, found, err := m.findCredentialBinding(ctx, profileID, providerID)
	if err != nil {
		return "", "", err
	}
	if !found {
		return "", "", directllm.ErrMissingAPIKey
	}
	if binding.Mode == store.CredentialModeOAuthHome {
		return "", "", fmt.Errorf("%w: oauth_home credentials are prohibited on sandbox-free direct track", ErrComplianceRejected)
	}
	if binding.Mode != store.CredentialModeAPIKey {
		return "", "", fmt.Errorf("%w: credential mode %q is not an api_key", ErrComplianceRejected, binding.Mode)
	}
	if m.vault == nil {
		return "", "", vault.ErrVaultUnconfigured
	}
	plaintext, err := m.vault.Open(binding.ProfileID, binding.ProviderID, binding.EncryptedBlob, binding.Nonce)
	if err != nil {
		return "", "", fmt.Errorf("decrypt provider api_key: %w", err)
	}
	return strings.TrimSpace(string(plaintext)), extractMetaString(binding.MetaJSON, "baseUrl"), nil
}

func extractMetaString(raw json.RawMessage, key string) string {
	if len(raw) == 0 {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	if val, ok := obj[key].(string); ok {
		return strings.TrimSpace(val)
	}
	return ""
}

func cloneSession(s *SessionRecord) SessionRecord {
	cp := *s
	cp.Transcript = make([]directllm.Message, len(s.Transcript))
	copy(cp.Transcript, s.Transcript)
	return cp
}

func randomSessionID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "csess_" + hex.EncodeToString(b[:]), nil
}
