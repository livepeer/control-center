package controlplane

import (
	"context"
	"errors"
	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"time"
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
			// Removals finished during the pass leave fleet membership now.
			s.requestFleetRefresh()
		}
		if err != nil && ctx.Err() == nil {
			s.logger.Error("configuration reconciliation failed", "error", err)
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
	tx, e := s.policyTx(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(ctx, `SELECT m.node_id,m.orchestrator_address::text,p.app_name FROM lpcc.machines m JOIN lpcc.operator_app_policy p ON p.orchestrator_address=m.orchestrator_address WHERE NOT p.denied ORDER BY m.node_id,p.app_name`)
	if e != nil {
		return e
	}
	var pending [][3]string
	for rows.Next() {
		var v [3]string
		if e = rows.Scan(&v[0], &v[1], &v[2]); e != nil {
			break
		}
		pending = append(pending, v)
	}
	if e == nil {
		e = rows.Err()
	}
	rows.Close()
	if e != nil {
		return e
	}
	for _, v := range pending {
		if e = applyOwnerPolicy(ctx, tx, v[0], v[1], v[2], false); e != nil && !errors.Is(e, machineapps.ErrRequestedBudget) {
			return e
		}
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	return s.reconcileOnchain(ctx)
}
