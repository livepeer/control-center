package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
)

// machineRollout says how machines take the release that this API brings.
type machineRollout struct {
	Mode     string `json:"mode"`
	Revision string `json:"revision"`
	// Checked is whether this process has finished a pass over the machines.
	// Until then, their update states can be those from before its release. A
	// machine that the pass could not compare loses an admission made for the
	// earlier state, so it cannot update by mistake.
	Checked bool `json:"checked"`
}

func (s *Server) machineRollout() *machineRollout {
	mode := s.params.MachineRollout
	if mode == "" {
		mode = "automatic"
	}
	return &machineRollout{Mode: mode, Revision: buildRevision, Checked: s.configPass.last.Load() != nil}
}

// rolloutInput names the release that the administrator saw, so that a page
// from before a deployment cannot admit machines to the release after it.
type rolloutInput struct {
	Revision string   `json:"revision"`
	NodeIDs  []string `json:"node_ids"`
}

func (s *Server) rolloutInput(r *http.Request) (rolloutInput, error) {
	var in rolloutInput
	if err := appInput(r, &in); err != nil {
		return in, err
	}
	if in.Revision != buildRevision {
		return in, problem(409, "rollout_changed", "Control Center runs another release now. Refresh before retrying.")
	}
	return in, nil
}

func (s *Server) prepareRolloutAdmission(r *http.Request, _ UserIdentity) (AdminApply, error) {
	in, err := s.rolloutInput(r)
	if err != nil {
		return nil, err
	}
	if len(in.NodeIDs) == 0 {
		return nil, problem(400, "machines_required", "Choose the machines to update.")
	}
	if !s.machineRollout().Checked {
		return nil, problem(409, "rollout_unchecked", "Control Center is still comparing the machines with this release. Try again in a minute.")
	}
	return s.applyRollout("rollout.admit", func(ctx context.Context, tx *sql.Tx) ([]string, error) {
		return s.configs.Admit(ctx, tx, in.NodeIDs)
	}), nil
}

func (s *Server) prepareRolloutSwitch(action AdminAction, change func(*machineconfig.Manager, context.Context, *sql.Tx) ([]string, error)) func(*http.Request, UserIdentity) (AdminApply, error) {
	return func(r *http.Request, _ UserIdentity) (AdminApply, error) {
		in, err := s.rolloutInput(r)
		if err != nil {
			return nil, err
		}
		if len(in.NodeIDs) != 0 {
			return nil, problem(400, "machines_not_allowed", "Pause and resume apply to the whole rollout.")
		}
		return s.applyRollout(action, func(ctx context.Context, tx *sql.Tx) ([]string, error) {
			return change(s.configs, ctx, tx)
		}), nil
	}
}

// applyRollout audits every machine that changes beside the action itself.
func (s *Server) applyRollout(action AdminAction, change func(context.Context, *sql.Tx) ([]string, error)) AdminApply {
	return func(ctx context.Context, tx *sql.Tx, user UserIdentity) (AdminChange, error) {
		nodes, err := change(ctx, tx)
		switch {
		case errors.Is(err, machineconfig.ErrRolloutPaused):
			return AdminChange{}, problem(409, "rollout_paused", "The rollout is paused. Resume it first.")
		case errors.Is(err, machineconfig.ErrMachineNotWaiting):
			return AdminChange{}, problem(409, "machine_not_waiting", "A chosen machine does not wait for an update. Refresh before retrying.")
		case err != nil:
			return AdminChange{}, err
		}
		if nodes == nil {
			nodes = []string{}
		}
		// One statement: other fleet changes wait for this transaction.
		if _, err = tx.ExecContext(ctx, `INSERT INTO lpcc.admin_audit_events(actor_kind,actor_id,action,target_kind,target_id,revision,outcome,reason)
 SELECT 'user',$1,$2,'machine',node,$3,'success','changed' FROM unnest($4::text[]) n(node)`, user.ID, string(action), buildRevision, nodes); err != nil {
			return AdminChange{}, err
		}
		return AdminChange{Target: AdminTarget{Kind: "rollout", ID: buildRevision, Revision: buildRevision}, Changed: len(nodes) > 0, Status: 202, Body: map[string]any{"node_ids": nodes}}, nil
	}
}

// machineUpdateMetricsText counts the machines by update state. It returns
// nothing when the database cannot answer.
func (s *Server) machineUpdateMetricsText(ctx context.Context) string {
	if s.db == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `SELECT s.rollout FROM lpcc.machines m JOIN lpcc.machine_states s USING(node_id)`)
	if err != nil {
		return ""
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil {
			return ""
		}
		update, err := newMachineUpdate(raw)
		if err != nil {
			return ""
		}
		if update != nil {
			counts[update.State]++
		}
	}
	if rows.Err() != nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("# TYPE control_machine_updates gauge\n")
	for _, state := range []string{"current", "waiting", "admitted", "paused", "updating", "unverified"} {
		fmt.Fprintf(&b, "control_machine_updates{state=%q} %d\n", state, counts[state])
	}
	return b.String()
}
