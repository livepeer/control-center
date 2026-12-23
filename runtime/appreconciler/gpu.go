package appreconciler

import (
	"slices"
	"time"

	"github.com/livepeer/control-center/schema"
)

// keepsGPU reports whether a running instance must not stop to be replaced by an
// instance of the definition, which uses GPUs: the machine has too few GPUs,
// such as after one or its driver failed. The instance keeps the GPUs it has,
// but its successor could find none, or lose them to another app that waits.
//
// With GPUs for every assignment and for what is still draining, nothing
// competes, and the successor needs to fit beside the other instances. An
// assignment that cannot start now, such as for a missing secret, still counts:
// it reserves its GPUs, as it does its CPU and memory in Control Center.
//
// This covers changed secrets and rolling replacements, which Runtime times
// itself. It does not cover assignments that Control Center removes, such as
// the source of a replacement with one replica.
func (c *Controller) keepsGPU(s *State, i *Instance, definition schema.DefinitionV1, view View, now time.Time) bool {
	successor := resources(definition.Resources).GPUs
	if successor == 0 || c.broken(i, view, now) {
		return false
	}
	needed, beside := int64(0), successor
	wanted := map[string]bool{}
	for _, g := range s.Payload.Index.Groups {
		wanted[g.Key] = true
	}
	type replacement struct {
		source *schema.AppReplacement
		gpus   int64
	}
	replacements, replacing := []replacement{}, false
	for _, a := range s.Payload.Intent.Entries {
		if a.Desired != "present" || a.Revision == nil {
			continue
		}
		gpus := resources(a.Revision.Definition.Resources).GPUs
		needed += int64(a.Replicas) * gpus
		if a.Replacement != nil {
			replacements = append(replacements, replacement{a.Replacement, gpus})
			replacing = replacing || inSource(i, a.Replacement)
		}
	}
	for _, other := range s.Instances {
		if other == i || !occupied(other) {
			continue
		}
		gpus := resources(other.Definition.Resources).GPUs
		beside += gpus
		n := slices.IndexFunc(replacements, func(r replacement) bool { return inSource(other, r.source) })
		switch {
		case n >= 0:
			// Its successor is counted, which can use fewer GPUs. A changed
			// secret waits for those to be free, but another replacement does
			// not, or two could wait for each other.
			if !replacing {
				needed += max(0, gpus-replacements[n].gpus)
			}
		case !wanted[other.Group.Key]:
			// A removed app or a scaled-down slot that still drains.
			needed += gpus
		}
	}
	return max(needed, beside) > view.Budget.GPUs
}

// broken reports whether an instance serves nothing and is not just starting,
// so that stopping it costs nothing and its successor may be the fix.
func (c *Controller) broken(i *Instance, view View, now time.Time) bool {
	startup, _ := time.ParseDuration(i.Definition.Lifecycle.StartupTimeout)
	overdue := !now.Before(i.CreatedAt.Add(startup))
	pod := view.Pods[i.Name]
	switch {
	case pod.Phase == "Running":
		return c.Probes != nil && c.Probes.Failing(i.ID, i.PodUID, i.Definition.Health.Readiness.FailureThreshold) &&
			(overdue || c.Probes.Started(i.ID, i.PodUID))
	case pod.Reason == "" || pod.Reason == "sandbox_pending":
		// Such as while it pulls a large image.
		return overdue
	}
	return true
}
