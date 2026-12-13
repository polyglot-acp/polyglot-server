package hub

import (
	"context"
	"time"
)

// Stats captures a point-in-time snapshot of live Hub state for observability gauges.
type Stats struct {
	OnlineNodes      int
	ConnectedPeers   int
	PendingApprovals int
}

// Observer receives Hub lifecycle and frame dispatch telemetry via explicit DI
// without coupling internal/hub to any specific metrics or tracing backend.
type Observer interface {
	OnStatsChanged(stats Stats)
	StartDispatch(ctx context.Context, msgType, peerID, nodeID string) (context.Context, func(duration time.Duration))
}

type noopObserver struct{}

func (noopObserver) OnStatsChanged(Stats) {}

func (noopObserver) StartDispatch(ctx context.Context, _, _, _ string) (context.Context, func(time.Duration)) {
	return ctx, func(time.Duration) {}
}
