package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
)

func (s *Server) Reconcile(ctx context.Context) {
	runEvery(ctx, s.params.ConfigReconcileInterval, s.reconcileWake, func(ctx context.Context) {
		passCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := s.reconcilePolicy(passCtx)
		cancel()
		if err == nil {
			// Each machine has its own deadline, so the pass has none.
			started := time.Now()
			err = s.configs.Reconcile(ctx)
			s.configPass.record(started, time.Now())
			var partial *machineconfig.PartialError
			if err == nil || errors.As(err, &partial) {
				s.rolloutChecked.Store(true)
			}
			// Removals finished during the pass leave fleet membership now.
			s.requestFleetRefresh()
		}
		if err != nil && ctx.Err() == nil {
			if diagnosticReason(err) == lockTimeoutReason {
				s.logLimitedAt(slog.LevelError, "configuration reconciliation failed", "reconcile.failure", "", err)
			} else {
				s.logger.Error("configuration reconciliation failed", "error", err)
			}
		}
	})
}

func (s *Server) reconcile(ctx context.Context) error {
	if e := s.reconcilePolicy(ctx); e != nil {
		return e
	}
	return s.configs.Reconcile(ctx)
}

// reconcilePolicy applies operator app policy and onchain settings, which machine
// configuration reconciliation then renders.
func (s *Server) reconcilePolicy(ctx context.Context) error {
	if _, e := s.db.ExecContext(ctx, `DELETE FROM lpcc.revoked_enrollment_grants WHERE expires_at<=$1`, s.currentTime()); e != nil {
		return e
	}
	if err := s.restoreAllowedApps(ctx); err != nil {
		return err
	}
	return s.reconcileOnchain(ctx)
}

type restoreCandidate struct{ node, address, app string }

func (s *Server) findRestorationCandidates(ctx context.Context) ([]restoreCandidate, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, policyLockTimeoutSQL); err != nil {
		return nil, err
	}
	// Every current removal for the app must be complete, and at least one
	// revision must still be requested. A missing state row defaults to active.
	// The ordered lateral join confines head selection to the live machine.
	started := time.Now()
	rows, err := tx.QueryContext(ctx, `SELECT m.node_id,m.orchestrator_address,p.app_name
 FROM lpcc.machines m
 JOIN lpcc.operator_app_policy p ON p.orchestrator_address=m.orchestrator_address
 LEFT JOIN lpcc.machine_states s ON s.node_id=m.node_id
 JOIN LATERAL (SELECT * FROM lpcc.machine_app_heads WHERE node_id=m.node_id ORDER BY revision_id) v ON true
 JOIN lpcc.app_revisions r ON r.revision_id=v.revision_id AND r.app_name=p.app_name
 LEFT JOIN lpcc.machine_app_requests q ON q.node_id=v.node_id AND q.revision_id=v.revision_id
 LEFT JOIN lpcc.machine_app_completions c ON c.node_id=v.node_id AND c.revision_id=v.revision_id AND c.generation=v.generation
 WHERE NOT p.denied AND (s.node_id IS NULL OR s.rollout->>'lifecycle'='active') AND v.intent->>'desired'='absent'
 GROUP BY m.node_id,m.orchestrator_address,p.app_name
 HAVING bool_and(c.revision_id IS NOT NULL) AND bool_or(q.intent->>'desired'='present')
 ORDER BY m.node_id,p.app_name`)
	if err != nil {
		return nil, lockAttemptError(err, "policy_discovery", started)
	}
	defer rows.Close()
	var pending []restoreCandidate
	for rows.Next() {
		var c restoreCandidate
		if err = rows.Scan(&c.node, &c.address, &c.app); err != nil {
			return nil, err
		}
		pending = append(pending, c)
	}
	return pending, lockAttemptError(rows.Err(), "policy_discovery", started)
}

func (s *Server) restoreAllowedApps(ctx context.Context) error {
	pending, err := s.findRestorationCandidates(ctx)
	if err != nil || len(pending) == 0 {
		return err
	}
	tx, err := s.policyTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, c := range pending {
		var allowed bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT FROM lpcc.machines m JOIN lpcc.operator_app_policy p ON p.orchestrator_address=m.orchestrator_address
 WHERE m.node_id=$1 AND m.orchestrator_address=$2 AND p.app_name=$3 AND NOT p.denied)`, c.node, c.address, c.app).Scan(&allowed)
		if err != nil {
			return err
		}
		if !allowed {
			continue
		}
		// Recheck the current heads under the machine and state locks. A
		// concurrent retirement may have removed the live machine in the meantime.
		err = applyOwnerPolicy(ctx, tx, c.node, c.app, false)
		if err != nil && !errors.Is(err, errAppMachineNotFound) && !errors.Is(err, machineapps.ErrRequestedBudget) {
			return err
		}
	}
	return tx.Commit()
}
