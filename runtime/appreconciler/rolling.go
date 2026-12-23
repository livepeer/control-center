package appreconciler

import (
	"github.com/livepeer/control-center/schema"
	"time"
)

func occupied(i *Instance) bool { return i.Phase != "removed" || !i.RegistrationGone }
func inSource(i *Instance, r *schema.AppReplacement) bool {
	return i.Group.RevisionID == r.RevisionID && i.Group.ActivationGeneration == r.ActivationGeneration
}

// lost reports whether the instance's Pod is gone or going, so the instance is
// about to be withdrawn.
func lost(i *Instance) bool {
	return i.Reason == "process_lost" || i.Reason == "unexpected_pod_replacement"
}

// serves reports whether callers are known to reach an instance: it has fresh
// health and Node ready evidence. That is unknown right after App Reconciler
// starts.
func (c *Controller) serves(s *State, i *Instance, now time.Time) bool {
	c.mu.Lock()
	p, ok := c.proofs[i.ID]
	c.mu.Unlock()
	return i.WithdrawalID == "" && !lost(i) && ok && p.PodUID == i.PodUID && p.Observation.RunnerID == s.Identity.RunnerID && p.Observation.Credential == s.Identity.Credential &&
		!p.Observation.At.After(now.Add(time.Second)) && p.App.Status == "ready" && now.Before(p.Observation.At.Add(p.Observation.TTL)) && c.Probes != nil && c.Probes.Ready(i.ID, i.PodUID)
}

// evidenceKnown reports whether App Reconciler has seen enough since it started
// to trust that an instance which does not serve really does not: a completed
// probe, and a minute of observations from Node. The first ones report every
// instance as not ready.
func (c *Controller) evidenceKnown(i *Instance, now time.Time) bool {
	c.mu.Lock()
	observed := c.proofs != nil && !now.Before(c.observedSince.Add(time.Minute))
	c.mu.Unlock()
	probe, _ := c.Probes.Status(i.ID, i.PodUID)
	return observed && probe != nil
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
		draining, unready, serving := false, false, 0
		live := 0
		for _, other := range s.Instances {
			current := other.Group.RevisionID == a.RevisionID && other.Group.ActivationGeneration == a.ActivationGeneration && other.Group.Slot < a.Replicas
			if (current || inSource(other, r)) && occupied(other) && other.WithdrawalID == "" && !lost(other) {
				live++
			}
		}
		excess := live > r.Replicas
		replacedBefore := func(x, y *Instance) bool {
			// Healthy instances can be held for their GPUs, so a broken one must
			// not wait behind them.
			if excess || (a.Revision != nil && a.Revision.Definition.Resources.GPU != nil) {
				if broken := c.broken(x, view, now); broken != c.broken(y, view, now) {
					return broken
				}
			}
			// After scaling down, one that serves goes last.
			if serving := c.serves(s, x, now); excess && serving != c.serves(s, y, now) {
				return !serving
			}
			return x.Group.Slot > y.Group.Slot
		}
		for _, other := range s.Instances {
			if !occupied(other) {
				continue
			}
			if inSource(other, r) {
				if other.WithdrawalID != "" || lost(other) {
					draining = true
				} else if other != i && c.serves(s, other, now) {
					serving++
				}
				if candidate == "" || replacedBefore(other, s.Instances[candidate]) {
					candidate = other.ID
				}
			} else if other.Group.RevisionID == a.RevisionID && other.Group.ActivationGeneration == a.ActivationGeneration {
				// A slot beyond the replicas is about to stop too.
				if other.Group.Slot < a.Replicas && c.serves(s, other, now) {
					serving++
				} else {
					unready = true
				}
			}
		}
		if draining || i.ID != candidate {
			return true
		}
		if excess {
			// An instance beyond the replicas stops without a successor: the
			// replacement was scaled down, which is how one goes on after the
			// machine lost GPUs. The last that serves stays, and so does one
			// that may serve while that is not known yet.
			return serving == 0 && !c.broken(i, view, now) && (c.serves(s, i, now) || !c.evidenceKnown(i, now))
		}
		if unready || rollingCount(s, a) < r.Replicas {
			return true
		}
		if a.Revision != nil && c.keepsGPU(s, i, a.Revision.Definition, view, now) {
			s.AssignmentReasons[a.RevisionID] = "gpu_unavailable"
			return true
		}
		return false
	}
	return false
}
