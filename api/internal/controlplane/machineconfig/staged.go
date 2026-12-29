package machineconfig

import (
	"context"
	"database/sql"
	"errors"
	"slices"
)

var (
	ErrRolloutPaused     = errors.New("the machine rollout is paused")
	ErrMachineNotWaiting = errors.New("a machine does not wait for an update")
)

// The state of a machine that waits in a staged rollout; see State.Waiting.
const waitingMachines = `COALESCE(rollout->>'waiting_digest','')<>'' AND rollout->>'lifecycle'='active' AND rollout->>'drain_requested' IS DISTINCT FROM 'true'`

// UpdateState names where an active machine stands with the workload that
// Control Center wants it to run.
func (s State) UpdateState() string {
	switch {
	case s.Lifecycle != "active":
		return ""
	case s.DrainRequested, s.ApplyingConfigDigest != "", s.RolloutReason == "onchain_startup_pending":
		return "updating"
	case s.Waiting() && s.AdmittedDigest == s.WaitingDigest:
		return "admitted"
	case s.Waiting() && s.PausedDigest != "":
		return "paused"
	case s.Waiting() && s.RolloutReason == "":
		return "waiting"
	case s.HeldOrchestrator != "":
		// The machine does not report, so it may wait for another workload
		// than the one that was last compared.
		return "unverified"
	default:
		return "current"
	}
}

// Admit lets waiting machines update to the workload that each waits for, and
// returns those that were not admitted before. A later workload needs another
// admission, unless the machine has started to drain by then.
func (s *Manager) Admit(ctx context.Context, tx *sql.Tx, nodes []string) ([]string, error) {
	nodes = slices.Clone(nodes)
	slices.Sort(nodes)
	nodes = slices.Compact(nodes)
	rows, err := lockWaiting(ctx, tx)
	if err != nil {
		return nil, err
	}
	admitted := map[string]bool{}
	for _, r := range rows {
		if r.paused {
			return nil, ErrRolloutPaused
		}
		if r.admitted || r.verified {
			admitted[r.node] = r.admitted
		}
	}
	var changed []string
	for _, node := range nodes {
		already, waits := admitted[node]
		if !waits {
			return nil, ErrMachineNotWaiting
		}
		if !already {
			changed = append(changed, node)
		}
	}
	return changed, moveAdmission(ctx, tx, changed, `rollout || jsonb_build_object('admitted_digest',rollout->'waiting_digest')`)
}

// PauseRollout takes back the admissions of machines that have not started to
// drain. Machines that already update finish.
func (s *Manager) PauseRollout(ctx context.Context, tx *sql.Tx) ([]string, error) {
	return s.switchAdmissions(ctx, tx, func(r waitingMachine) bool { return r.admitted },
		`(rollout - 'admitted_digest') || jsonb_build_object('paused_digest',rollout->'admitted_digest')`)
}

// ResumeRollout gives back what PauseRollout took. A machine that waits for
// another workload by now only stops being paused: it needs an admission.
func (s *Manager) ResumeRollout(ctx context.Context, tx *sql.Tx) ([]string, error) {
	return s.switchAdmissions(ctx, tx, func(r waitingMachine) bool { return r.paused },
		`(rollout - 'paused_digest') || CASE WHEN rollout->'paused_digest'=rollout->'waiting_digest'
 THEN jsonb_build_object('admitted_digest',rollout->'paused_digest') ELSE '{}' END`)
}

func (s *Manager) switchAdmissions(ctx context.Context, tx *sql.Tx, match func(waitingMachine) bool, rollout string) ([]string, error) {
	rows, err := lockWaiting(ctx, tx)
	if err != nil {
		return nil, err
	}
	var nodes []string
	for _, r := range rows {
		if match(r) {
			nodes = append(nodes, r.node)
		}
	}
	return nodes, moveAdmission(ctx, tx, nodes, rollout)
}

type waitingMachine struct {
	node                       string
	admitted, paused, verified bool
}

// lockWaiting locks the state of every waiting machine, in node order as the
// other fleet changes do.
func lockWaiting(ctx context.Context, tx *sql.Tx) ([]waitingMachine, error) {
	rows, err := tx.QueryContext(ctx, `SELECT node_id,COALESCE(rollout->>'admitted_digest','')=rollout->>'waiting_digest',COALESCE(rollout->>'paused_digest','')<>'',COALESCE(rollout->>'rollout_reason','')=''
 FROM lpcc.machine_states WHERE `+waitingMachines+` ORDER BY node_id FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var machines []waitingMachine
	for rows.Next() {
		var m waitingMachine
		if err = rows.Scan(&m.node, &m.admitted, &m.paused, &m.verified); err != nil {
			return nil, err
		}
		machines = append(machines, m)
	}
	return machines, rows.Err()
}

// The new revision fences a reconciliation that read the state before.
func moveAdmission(ctx context.Context, tx *sql.Tx, nodes []string, rollout string) error {
	if len(nodes) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE lpcc.machine_states SET rollout=`+rollout+`,revision=revision+1,next_attempt_at=now() WHERE node_id=ANY($1::text[])`, nodes)
	return err
}
