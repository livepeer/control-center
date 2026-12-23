package appreconciler

import (
	"github.com/livepeer/control-center/schema"
	"time"
)

func occupied(i *Instance) bool { return i.Phase != "removed" || !i.RegistrationGone }
func inSource(i *Instance, r *schema.AppReplacement) bool {
	return i.Group.RevisionID == r.RevisionID && i.Group.ActivationGeneration == r.ActivationGeneration
}
func rollingCount(s *State, a schema.AppAssignment) int {
	n := 0
	for _, i := range s.Instances {
		if occupied(i) && (inSource(i, a.Replacement) || (i.Group.RevisionID == a.RevisionID && i.Group.ActivationGeneration == a.ActivationGeneration)) {
			n++
		}
	}
	return n
}

// Retain healthy old siblings until one slot is needed and all prior successors
// have fresh health and Node ready evidence, and working ones while the machine
// has too few GPUs. Existing withdrawals never reverse.
func retainRolling(s *State, i *Instance, c *Controller, now time.Time, view View) bool {
	if c.Secrets != nil && (c.Secrets.Faults[i.Group.RevisionID] == "secrets_denied" || c.Secrets.Faults[i.Group.RevisionID] == "secret_missing") {
		return false
	}
	if i.WithdrawalID != "" {
		return false
	}
	for _, a := range s.Payload.Intent.Entries {
		r := a.Replacement
		if a.Desired != "present" || r == nil || a.StartAfter != nil || !a.StartAllowed || !inSource(i, r) {
			continue
		}
		candidate := ""
		blocked := false
		replacedBefore := func(x, y *Instance) bool {
			// Healthy instances can be held for their GPUs, so a broken one must
			// not wait behind them.
			if a.Revision != nil && a.Revision.Definition.Resources.GPU != nil {
				if broken := c.broken(x, view, now); broken != c.broken(y, view, now) {
					return broken
				}
			}
			return x.Group.Slot > y.Group.Slot
		}
		for _, other := range s.Instances {
			if !occupied(other) {
				continue
			}
			if inSource(other, r) {
				if other.WithdrawalID != "" {
					blocked = true
				}
				if candidate == "" || replacedBefore(other, s.Instances[candidate]) {
					candidate = other.ID
				}
			} else if other.Group.RevisionID == a.RevisionID && other.Group.ActivationGeneration == a.ActivationGeneration {
				c.mu.Lock()
				p, ok := c.proofs[other.ID]
				c.mu.Unlock()
				if other.WithdrawalID != "" || other.Reason == "process_lost" || other.Reason == "unexpected_pod_replacement" || !ok || p.PodUID != other.PodUID || p.Observation.RunnerID != s.Identity.RunnerID || p.Observation.Credential != s.Identity.Credential || p.Observation.At.After(now.Add(time.Second)) || p.App.Status != "ready" || !now.Before(p.Observation.At.Add(p.Observation.TTL)) || c.Probes == nil || !c.Probes.Ready(other.ID, other.PodUID) {
					blocked = true
				}
			}
		}
		if blocked || rollingCount(s, a) < r.Replicas || i.ID != candidate {
			return true
		}
		// An instance beyond the replicas has no successor: the replacement was
		// scaled down, which is how one goes on after the machine lost GPUs.
		if rollingCount(s, a) == r.Replicas && a.Revision != nil && c.keepsGPU(s, i, a.Revision.Definition, view, now) {
			s.AssignmentReasons[a.RevisionID] = "gpu_unavailable"
			return true
		}
		return false
	}
	return false
}
