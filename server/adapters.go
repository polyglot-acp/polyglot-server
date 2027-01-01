package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/polyglot-acp/polyglot-server/ext/chat"
	"github.com/polyglot-acp/polyglot-server/ext/chat/direct"
	"github.com/polyglot-acp/polyglot-server/ext/credentials"
	"github.com/polyglot-acp/polyglot-server/ext/workers"
)

// chatCredentialsAdapter bridges ext/credentials (*credentials.Service) to the narrow
// chat.CredentialResolver DI interface so ext/chat never imports ext/credentials directly.
type chatCredentialsAdapter struct {
	svc *credentials.Service
}

func (a chatCredentialsAdapter) FindBinding(
	ctx context.Context,
	profileID string,
	providerID string,
	canonical func(string) string,
) (chat.CredentialBinding, bool, error) {
	if a.svc == nil {
		return chat.CredentialBinding{}, false, nil
	}
	b, ok, err := a.svc.FindBinding(ctx, profileID, providerID, canonical)
	if err != nil || !ok {
		return chat.CredentialBinding{}, false, err
	}
	return chat.CredentialBinding{
		ID:         b.ID,
		ProfileID:  b.ProfileID,
		ProviderID: b.ProviderID,
		Mode:       b.Mode,
		NodeID:     b.NodeID,
		BaseURL:    b.BaseURL,
		Ref:        b.Ref,
	}, true, nil
}

func (a chatCredentialsAdapter) DecryptDirectAPIKey(
	ctx context.Context,
	profileID string,
	providerID string,
	canonical func(string) string,
) (string, string, error) {
	if a.svc == nil {
		return "", "", chat.ErrVaultUnconfigured
	}
	apiKey, baseURL, err := a.svc.DecryptDirectAPIKey(ctx, profileID, providerID, canonical)
	if err != nil {
		switch {
		case errors.Is(err, credentials.ErrMissingAPIKey):
			return "", "", direct.ErrMissingAPIKey
		case errors.Is(err, credentials.ErrNonAPIKeyBinding):
			return "", "", fmt.Errorf("%w: %v", chat.ErrComplianceRejected, err)
		case errors.Is(err, credentials.ErrVaultUnconfigured):
			return "", "", chat.ErrVaultUnconfigured
		default:
			return "", "", err
		}
	}
	return apiKey, baseURL, nil
}

// chatWorkersAdapter bridges ext/workers (*workers.Manager) to the narrow
// chat.WorkerRunner DI interface so ext/chat never imports ext/workers directly.
type chatWorkersAdapter struct {
	mgr *workers.Manager
}

func (a chatWorkersAdapter) Enabled() bool {
	return a.mgr != nil && a.mgr.Enabled()
}

func (a chatWorkersAdapter) EnsureWorker(ctx context.Context, in chat.WorkerEnsureInput) (chat.WorkerLease, error) {
	if a.mgr == nil {
		return chat.WorkerLease{}, chat.ErrWorkerUnavailable
	}
	lease, err := a.mgr.EnsureWorker(ctx, workers.EnsureWorkerInput{
		UserID:            in.UserID,
		ProfileID:         in.ProfileID,
		SessionID:         in.SessionID,
		CredentialRef:     in.CredentialRef,
		CredentialMode:    in.CredentialMode,
		CapabilityProfile: in.CapabilityProfile,
	})
	if err != nil {
		if errors.Is(err, workers.ErrBridgeNotConfigured) {
			return chat.WorkerLease{}, chat.ErrWorkerUnavailable
		}
		return chat.WorkerLease{}, err
	}
	return chat.WorkerLease{
		WorkerID: lease.WorkerID,
		NodeID:   lease.NodeID,
	}, nil
}

func (a chatWorkersAdapter) StopWorker(ctx context.Context, workerID, reason string) error {
	if a.mgr == nil {
		return nil
	}
	return a.mgr.StopWorker(ctx, workerID, reason)
}
