package machineapps

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/schema"
)

// Resources are CPU millicores, memory and ephemeral storage bytes, and GPUs.
type Resources = contract.Resources

// Limits returns one instance's resource limits. App Reconciler admits
// instances by their limits, so admission here uses the same numbers. A
// quantity that cannot be read counts as unlimited.
func Limits(d schema.DefinitionV1) Resources {
	l := d.Resources.Limits
	r := Resources{CPU: quantity(l.CPU, "m"), Memory: quantity(l.Memory, "B"), Storage: quantity(l.EphemeralStorage, "B")}
	if g := d.Resources.GPU; g != nil {
		n := int64(g.Count)
		r.GPUs = &n
	}
	return r
}

// GPUs returns how many GPUs r has. Resources without GPUs leave them out.
func GPUs(r Resources) int64 {
	if r.GPUs == nil {
		return 0
	}
	return *r.GPUs
}

func quantity(value, unit string) int64 {
	n, err := strconv.ParseInt(strings.TrimSuffix(value, unit), 10, 64)
	if err != nil || n < 0 || !strings.HasSuffix(value, unit) {
		return math.MaxInt64
	}
	return n
}

func add(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func times(a int64, n int) int64 {
	if n > 0 && a > math.MaxInt64/int64(n) {
		return math.MaxInt64
	}
	return a * int64(n)
}

// Sum adds resources up.
func Sum(all ...Resources) Resources {
	var total Resources
	for _, r := range all {
		total.CPU, total.Memory, total.Storage = add(total.CPU, r.CPU), add(total.Memory, r.Memory), add(total.Storage, r.Storage)
		if n := GPUs(r); n > 0 {
			n = add(GPUs(total), n)
			total.GPUs = &n
		}
	}
	return total
}

// Requested sums the limits of every replica of the present assignments,
// choosing each head's entry as CheckRequestedBudget does, so work masked by
// policy keeps its reservation.
func Requested(heads []Version) Resources {
	var total Resources
	for _, h := range heads {
		a := h.AppAssignment
		if h.Requested != nil && h.Requested.Desired == "present" {
			a = *h.Requested
		}
		if a.Desired != "present" || a.Revision == nil {
			continue
		}
		one := Limits(a.Revision.Definition)
		gpus := times(GPUs(one), a.Replicas)
		total = Sum(total, Resources{CPU: times(one.CPU, a.Replicas), Memory: times(one.Memory, a.Replicas), Storage: times(one.Storage, a.Replicas), GPUs: &gpus})
	}
	return total
}

// PresentHeads reads the heads that Requested counts: those whose assignment
// or requested entry is present, leaving out completed removals.
func PresentHeads(ctx context.Context, q Querier, node string) ([]Version, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+VersionColumns+` FROM lpcc.machine_app_heads v `+VersionJoins+` WHERE v.node_id=$1
 AND (v.intent->>'desired'='present' OR q.intent->>'desired'='present') ORDER BY v.revision_id`, node)
	if err != nil {
		return nil, err
	}
	return ReadVersions(rows)
}

// Budget returns the resources the machine's Runtime reported for app
// instances, from a report of its current enrollment received in the last two
// minutes, the window in which component reports count as fresh. It returns
// nil when there is no such report or the Runtime does not report a budget.
func Budget(ctx context.Context, q Querier, node string) (*Resources, error) {
	var raw []byte
	err := q.QueryRowContext(ctx, `SELECT r.report->'apps'->'budget' FROM lpcc.machine_reports r JOIN lpcc.enrollments e USING(node_id)
 WHERE r.node_id=$1 AND r.component='runner' AND r.credential_version=e.credential_version AND e.retired_at IS NULL
 AND r.received_at>now()-interval '2 minutes'`, node).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (raw == nil || string(raw) == "null")) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b Resources
	if err := json.Unmarshal(raw, &b); err != nil || b.CPU < 0 || b.Memory < 0 || b.Storage < 0 || GPUs(b) < 0 {
		return nil, nil
	}
	return &b, nil
}

// Shortage is a resource whose requested total is above the machine budget.
type Shortage struct {
	Resource  string
	Needed    int64
	Available int64
}

// Shortages lists the resources that a change raises above the budget. A
// total that does not grow is never refused, so a machine whose budget shrank
// can still be scaled down or have assignments removed. GPUs have their own
// check, GPUShortage.
func Shortages(before, after, budget Resources) []Shortage {
	var out []Shortage
	for _, r := range []struct {
		name                  string
		before, after, budget int64
	}{
		{"cpu", before.CPU, after.CPU, budget.CPU},
		{"memory", before.Memory, after.Memory, budget.Memory},
		{"ephemeral_storage", before.Storage, after.Storage, budget.Storage},
	} {
		if r.after > r.budget && r.after > r.before {
			out = append(out, Shortage{Resource: r.name, Needed: r.after, Available: r.budget})
		}
	}
	return out
}

// GPUShortage returns the shortage when the requested total is above the
// budget, or nil. Unlike other resources, a change that starts GPU instances is
// refused for it also when the total does not grow: a replacement stops the old
// instance first, and the new one could find no GPU on a machine that lost some.
func GPUShortage(after, budget Resources) *Shortage {
	if GPUs(after) <= GPUs(budget) {
		return nil
	}
	return &Shortage{Resource: "gpu", Needed: GPUs(after), Available: GPUs(budget)}
}

func (s Shortage) String() string {
	if s.Resource == "gpu" {
		return fmt.Sprintf("GPUs: the assignments need %d and the machine has %d for apps.", s.Needed, s.Available)
	}
	name, needed, available := "Memory", bytes(s.Needed), bytes(s.Available)
	if needed == available {
		needed, available = strconv.FormatInt(s.Needed, 10)+" bytes", strconv.FormatInt(s.Available, 10)+" bytes"
	}
	switch s.Resource {
	case "cpu":
		name, needed, available = "CPU", cpu(s.Needed), cpu(s.Available)
		if needed == available {
			needed, available = strconv.FormatInt(s.Needed, 10)+"m CPU", strconv.FormatInt(s.Available, 10)+"m CPU"
		}
	case "ephemeral_storage":
		name = "Ephemeral storage"
	}
	return fmt.Sprintf("%s: the assignments need %s and the machine has %s for apps.", name, needed, available)
}

func cpu(millicores int64) string {
	if millicores == math.MaxInt64 {
		return "an unlimited amount of CPU"
	}
	return decimal(float64(millicores)/1000) + " CPU"
}

func bytes(n int64) string {
	if n == math.MaxInt64 {
		return "an unlimited amount"
	}
	for _, u := range []struct {
		name string
		size int64
	}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}} {
		if n >= u.size {
			return decimal(float64(n)/float64(u.size)) + " " + u.name
		}
	}
	return strconv.FormatInt(n, 10) + " B"
}

// decimal keeps at most two decimal places, rounding halves up as the UI
// does, and drops trailing zeros.
func decimal(v float64) string {
	return strconv.FormatFloat(math.Round(v*100)/100, 'f', -1, 64)
}
