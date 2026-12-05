package controlplane

import (
	"context"
	"time"
)

// RunFleetRefresh keeps telemetry identities and the discovery source selection
// current on their own schedule. The per-machine configuration pass can take
// longer than the selection stays fresh (2 × ConfigReconcileInterval), so these
// refreshes must not wait for it.
func (s *Server) RunFleetRefresh(ctx context.Context) {
	runEvery(ctx, s.params.ConfigReconcileInterval, s.fleetRefreshWake, s.refreshFleet)
}

func (s *Server) refreshFleet(ctx context.Context) {
	// Telemetry revocation follows enrollment changes. A failed read keeps the
	// previous identities instead of rejecting the fleet.
	telemetryCtx, stopTelemetry := context.WithTimeout(ctx, 10*time.Second)
	err := s.refreshTelemetry(telemetryCtx)
	stopTelemetry()
	if err != nil && ctx.Err() == nil {
		s.logger.Error("telemetry enrollment refresh failed", "error", err)
	}
	if s.discovery == nil {
		return
	}
	sourceCtx, stopSources := context.WithTimeout(ctx, 30*time.Second)
	err = s.discovery.Reconcile(sourceCtx)
	stopSources()
	if err != nil && ctx.Err() == nil {
		s.logger.Error("fleet discovery reconciliation failed", "reason", "reconcile_failed")
	}
}

// requestFleetRefresh refreshes fleet membership soon without waking the
// per-machine configuration pass.
func (s *Server) requestFleetRefresh() {
	select {
	case s.fleetRefreshWake <- struct{}{}:
	default:
	}
}

// runEvery runs fn now, then after every tick or wake until ctx ends. Ticks and
// wakes that arrive while fn runs, including the first run, collapse into one
// more run.
func runEvery(ctx context.Context, interval time.Duration, wake <-chan struct{}, fn func(context.Context)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	fn(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-wake:
		}
		// Whatever else arrived during the last run is covered by this one.
		select {
		case <-wake:
		default:
		}
		select {
		case <-ticker.C:
		default:
		}
		if ctx.Err() != nil {
			return
		}
		fn(ctx)
	}
}
