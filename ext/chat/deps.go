package chat

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/internal/db"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
)

var (
	// ErrVaultUnconfigured is returned when direct API key decryption requires an active credential vault.
	ErrVaultUnconfigured = errors.New("credential vault master key is not configured (set POLYGLOT_VAULT_KEY)")
	// ErrWorkerUnavailable is returned when isolated worker execution is requested but no worker runner is configured.
	ErrWorkerUnavailable = errors.New("worker bridge is not configured (set --worker-bridge-url or WORKER_BRIDGE_URL)")
)

// CredentialBinding is the normalized non-secret view of a profile provider credential binding.
type CredentialBinding struct {
	ID         string
	ProfileID  string
	ProviderID string
	Mode       string
	NodeID     string
	BaseURL    string
	Ref        string
}

// CredentialResolver decouples ext/chat from ext/credentials via plain Go constructor DI.
// Concrete adapters are wired in cmd/polyglot-server/main.go.
type CredentialResolver interface {
	FindBinding(ctx context.Context, profileID, providerID string, canonical func(string) string) (CredentialBinding, bool, error)
	DecryptDirectAPIKey(ctx context.Context, profileID, providerID string, canonical func(string) string) (apiKey string, baseURL string, err error)
}

// WorkerEnsureInput requests an isolated compute worker lease for a cloud session.
type WorkerEnsureInput struct {
	UserID            string
	ProfileID         string
	SessionID         string
	CredentialRef     string
	CredentialMode    string
	CapabilityProfile db.CapabilityPolicy
}

// WorkerLease identifies an active isolated worker attached to a cloud session.
type WorkerLease struct {
	WorkerID string
	NodeID   string
}

// WorkerRunner decouples ext/chat from ext/workers via plain Go constructor DI.
// Concrete adapters are wired in cmd/polyglot-server/main.go.
type WorkerRunner interface {
	Enabled() bool
	EnsureWorker(ctx context.Context, in WorkerEnsureInput) (WorkerLease, error)
	StopWorker(ctx context.Context, workerID, reason string) error
}

// Deps supplies Core and optional cross-extension dependencies to the chat Manager via constructor DI.
type Deps struct {
	// SQLDB is an optional SQLite handle obtained via (*db.SQLiteStore).SQLDB() in main.go.
	// When non-nil, ext/chat autonomously manages and persists cloud_sessions and cloud_entries.
	// When nil (e.g. --storage-driver=file), sessions operate purely in memory.
	SQLDB         *sql.DB
	Creds         CredentialResolver
	Direct        *direct.Registry
	Workers       WorkerRunner
	Hub           *hub.Hub
	Hooks         *hub.HookPipeline
	ArchiveLimits *ArchiveLimits
	Now           func() time.Time
}
