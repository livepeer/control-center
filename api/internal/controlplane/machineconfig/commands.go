package machineconfig

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrNotFound              = errors.New("machine not found")
	ErrDrainChanged          = errors.New("drain intent changed")
	ErrDrainNotExpired       = errors.New("drain deadline has not expired")
	ErrForceDrainUnavailable = errors.New("no pending workload replacement to force")
)

type Change struct {
	NodeID, Lifecycle       string
	Generation              int64
	Changed, AlreadyRemoved bool
}

// Remove participates in the caller's authorization and audit transaction.
func (s *Manager) Remove(ctx context.Context, tx *sql.Tx, node string, force bool) (Change, error) {
	var present int
	result := Change{NodeID: node, Lifecycle: "removed"}
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM lpcc.machines WHERE node_id=$1 FOR UPDATE`, node).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		var retired bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM lpcc.enrollments WHERE node_id=$1 AND retired_at IS NOT NULL)`, node).Scan(&retired)
		if err != nil {
			return result, err
		}
		if !retired {
			return result, ErrNotFound
		}
		result.AlreadyRemoved = true
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if force {
		result.Changed = true
		return result, removeMachines(ctx, tx, []string{node})
	}
	changes, err := drainMachines(ctx, tx, []string{node})
	return changes[node], err
}

// RemoveFleet applies the same drain and deletion paths in batches. The caller
// holds all of the live machine locks in node order.
func (s *Manager) RemoveFleet(ctx context.Context, tx *sql.Tx, drain, immediate []string) error {
	if len(drain) != 0 {
		if _, err := drainMachines(ctx, tx, drain); err != nil {
			return err
		}
	}
	return removeMachines(ctx, tx, immediate)
}

func removeMachines(ctx context.Context, tx *sql.Tx, nodes []string) error {
	if len(nodes) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM lpcc.machines WHERE node_id=ANY($1::text[])`, nodes)
	return err
}

func drainMachines(ctx context.Context, tx *sql.Tx, nodes []string) (map[string]Change, error) {
	rows, err := tx.QueryContext(ctx, `SELECT node_id,rollout FROM lpcc.machine_states WHERE node_id=ANY($1::text[]) ORDER BY node_id FOR UPDATE`, nodes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := make(map[string]State, len(nodes))
	for rows.Next() {
		var node string
		var raw []byte
		if err = rows.Scan(&node, &raw); err != nil {
			return nil, err
		}
		state := InitialState(false)
		if err = json.Unmarshal(raw, &state); err != nil {
			return nil, err
		}
		states[node] = state
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	changes := make(map[string]Change, len(nodes))
	rollouts := make(map[string]State)
	now := time.Now().UTC()
	for _, node := range nodes {
		state, exists := states[node]
		if !exists {
			state = InitialState(false)
		}
		changed := state.Lifecycle != "draining"
		if changed {
			state.Generation++
			state.Lifecycle = "draining"
			state.DrainRequested = true
			state.DrainStartedAt = now
			state.Target = ""
			state.PendingConfigDigest = ""
			state.ForcedDrainTarget = ""
			state.RolloutReason = "drain_pending"
			rollouts[node] = state
		}
		changes[node] = Change{NodeID: node, Lifecycle: "draining", Generation: state.Generation, Changed: changed}
	}
	if len(rollouts) != 0 {
		raw, err := json.Marshal(rollouts)
		if err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO lpcc.machine_states(node_id,state,rollout)
 SELECT key,'{}',value FROM jsonb_each($1::jsonb)
 ON CONFLICT(node_id) DO UPDATE SET rollout=EXCLUDED.rollout,revision=lpcc.machine_states.revision+1,next_attempt_at=now()`, string(raw)); err != nil {
			return nil, err
		}
	}
	_, err = tx.ExecContext(ctx, `SELECT lpcc.remove_machine_apps(node,'system:machine-removal') FROM unnest($1::text[]) n(node)`, nodes)
	return changes, err
}

// RetryDrain starts a fresh drain or authorizes replacement of the held workload.
func (s *Manager) RetryDrain(ctx context.Context, tx *sql.Tx, node string, generation int64, force bool) (Change, error) {
	result := Change{NodeID: node}
	var present int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM lpcc.machines WHERE node_id=$1 FOR UPDATE`, node).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrNotFound
	}
	if err != nil {
		return result, err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT rollout FROM lpcc.machine_states WHERE node_id=$1 FOR UPDATE`, node).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrDrainChanged
	}
	if err != nil {
		return result, err
	}
	var state State
	if err = json.Unmarshal(raw, &state); err != nil {
		return result, err
	}
	if !state.DrainRequested || state.Generation != generation || state.Lifecycle == "removed" {
		return result, ErrDrainChanged
	}
	if !force && !state.DrainStartedAt.IsZero() && !s.drainExpired(state.DrainStartedAt, time.Now()) {
		return result, ErrDrainNotExpired
	}
	if !force && state.Lifecycle == "active" && state.Target == "" && state.ApplyingConfigDigest != "" {
		var bundle []byte
		if err := tx.QueryRowContext(ctx, `SELECT bundle FROM lpcc.machine_configs WHERE node_id=$1`, node).Scan(&bundle); err != nil {
			return result, err
		}
		published, err := readAppliedWorkload(bundle)
		if err != nil {
			return result, err
		}
		if published.ConfigDigest == state.ApplyingConfigDigest {
			return result, ErrDrainChanged
		}
		if state.ForcedDrainTarget == "" {
			state.ApplyingConfigDigest, state.ApplyingUpgradeVersion = "", ""
			published.hold(&state)
		}
	}
	if force {
		if !state.canForceDrain() {
			return result, ErrForceDrainUnavailable
		}
		state.forceDrain(node)
		state.RolloutReason = "rollout_pending"
	} else {
		state.Generation++
		// Keep the revoked marker if Gate might still have to restore the held workload.
		if state.Target != "" || state.ApplyingConfigDigest == "" {
			state.ForcedDrainTarget = ""
		}
		state.DrainStartedAt = time.Now().UTC()
		state.RolloutReason = "drain_pending"
	}
	raw, _ = json.Marshal(state)
	_, err = tx.ExecContext(ctx, `UPDATE lpcc.machine_states SET rollout=$2,revision=revision+1,next_attempt_at=now() WHERE node_id=$1`, node, string(raw))
	result.Changed = true
	result.Lifecycle = state.Lifecycle
	result.Generation = state.Generation
	return result, err
}

// FenceConfigUpdate makes workers recheck the revision after a configuration
// input changes in the enrollment's transaction.
func (s *Manager) FenceConfigUpdate(ctx context.Context, tx *sql.Tx, node string) error {
	_, err := tx.ExecContext(ctx, `UPDATE lpcc.machine_states SET revision=revision+1,next_attempt_at=now() WHERE node_id=$1`, node)
	return err
}
