package tunnel

import (
	"context"
	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
)

func (l *tunnelLease) desired(ctx context.Context, state Snapshot) machineconfig.Desired {
	return l.observer.Desired(ctx, l.Machine, state.State, state.Exposure())
}
func (l *tunnelLease) desiredDigest(ctx context.Context) string {
	return machineconfig.Digest(l.desired(ctx, l.state))
}

func (l *tunnelLease) gateNodeConfiguration(ctx context.Context) (bool, error) {
	before := l.state.State
	waiting, err := l.s.rollout.Gate(ctx, l.Machine, &l.state.State, l.desired(ctx, l.state))
	if l.state.State != before {
		// A machine that starts to wait goes on serving the same workload.
		if !l.state.Waiting() {
			l.state.Ready = false
		}
		if l.state.RolloutReason != "" {
			l.state.Reason = l.state.RolloutReason
		}
		if e := l.save(ctx); e != nil {
			return waiting, e
		}
	}
	return waiting, err
}

func (l *tunnelLease) stageEndpoints(ctx context.Context, desired Snapshot) (bool, error) {
	if l.state.IngressDigest == "" || l.state.sameClientEndpoints(desired.RoutingState) {
		return false, nil
	}
	candidate := l.state
	candidate.ServiceURL = desired.ServiceURL
	candidate.ProxyURLTemplate = desired.ProxyURLTemplate
	waiting, err := l.s.rollout.StageTarget(ctx, l.Machine, &l.state.State, l.desired(ctx, candidate), desired.ServiceURL)
	l.state.Ready = false
	if l.state.RolloutReason != "" {
		l.state.Reason = l.state.RolloutReason
	}
	if e := l.save(ctx); e != nil {
		return false, e
	}
	return waiting, err
}
