package chat

import (
	"context"
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

// applySessionStartHooks executes Host-direct SessionStart/SessionHydrate hooks
// (ADR 0008 §4.2) and merges any returned system prompt blocks into rec.SystemPrompt.
// Returned envOverrides are forwarded to worker hydration (without overriding decrypted credentials).
func (m *Manager) applySessionStartHooks(
	ctx context.Context,
	rec *SessionRecord,
	workspacePath string,
	isHydrate bool,
) map[string]string {
	if m == nil || m.hooks == nil || rec == nil {
		return nil
	}
	res := m.hooks.RunSessionStart(ctx, hub.SessionStartHookContext{
		SessionID:     rec.ID,
		UserID:        rec.UserID,
		ProfileID:     rec.ProfileID,
		WorkspacePath: strings.TrimSpace(workspacePath),
		ProviderID:    rec.ProviderID,
		Model:         rec.Model,
		Track:         rec.Track,
		IsHydrate:     isHydrate,
	})
	if len(res.SystemPromptBlocks) > 0 {
		var toPrepend []string
		for _, blk := range res.SystemPromptBlocks {
			if isHydrate && strings.Contains(rec.SystemPrompt, blk) {
				continue
			}
			toPrepend = append(toPrepend, blk)
		}
		if len(toPrepend) > 0 {
			prefix := strings.Join(toPrepend, "\n\n")
			if strings.TrimSpace(rec.SystemPrompt) == "" {
				rec.SystemPrompt = prefix
			} else {
				rec.SystemPrompt = prefix + "\n\n" + rec.SystemPrompt
			}
		}
	}
	return res.EnvOverrides
}

// fireAfterTurnHooks notifies Host-direct AfterTurn hooks after a TrackDirect turn settles.
func (m *Manager) fireAfterTurnHooks(
	ctx context.Context,
	sess SessionRecord,
	userPrompt string,
	assistantText string,
	errMsg string,
) {
	if m == nil || m.hooks == nil {
		return
	}
	m.hooks.RunAfterTurn(ctx, hub.AfterTurnHookContext{
		SessionID:     sess.ID,
		UserID:        sess.UserID,
		ProfileID:     sess.ProfileID,
		ProviderID:    sess.ProviderID,
		Model:         sess.Model,
		Track:         sess.Track,
		UserPrompt:    userPrompt,
		AssistantText: assistantText,
		ErrorMessage:  errMsg,
	})
}

// fireSessionEndHooks notifies Host-direct SessionEnd hooks when a cloud session is deleted.
func (m *Manager) fireSessionEndHooks(ctx context.Context, sess SessionRecord, reason string) {
	if m == nil || m.hooks == nil {
		return
	}
	m.hooks.RunSessionEnd(ctx, hub.SessionEndHookContext{
		SessionID: sess.ID,
		UserID:    sess.UserID,
		ProfileID: sess.ProfileID,
		Track:     sess.Track,
		Reason:    reason,
	})
}

// collectWorkerHookSubscriptions returns deduplicated opt-in protocol subscriptions
// for `session.hydrate` dispatched to TrackWorker / C2C acpd Nodes.
func (m *Manager) collectWorkerHookSubscriptions() []protocol.HookSubscription {
	if m == nil || m.hooks == nil {
		return nil
	}
	return m.hooks.CollectProtocolSubscriptions()
}
