package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	protocol "github.com/livepeer/control-center/secrets"
)

type orchestratorRetirement struct {
	Address           string     `json:"address"`
	DisplayName       string     `json:"display_name"`
	Status            string     `json:"status"`
	RequestedAt       *time.Time `json:"requested_at,omitempty"`
	Mode              string     `json:"mode,omitempty"`
	MachineCount      int64      `json:"machine_count"`
	RemainingMachines int64      `json:"remaining_machines"`
}

type adminOrchestrator struct {
	orchestratorRetirement
	RequestedBy      string     `json:"requested_by,omitempty"`
	RequestedByEmail string     `json:"requested_by_email,omitempty"`
	Reason           string     `json:"reason,omitempty"`
	ForcedAt         *time.Time `json:"forced_at,omitempty"`
	ForcedBy         string     `json:"forced_by,omitempty"`
	ForcedByEmail    string     `json:"forced_by_email,omitempty"`
	ForceReason      string     `json:"force_reason,omitempty"`
}

const retirementColumns = `o.address,COALESCE(o.display_name,''),o.retirement_requested_at,COALESCE(o.retirement_mode,''),
 COALESCE(o.retirement_machine_count,m.remaining),m.remaining`

const retirementInventory = `CROSS JOIN LATERAL (SELECT count(*) AS remaining FROM lpcc.machines WHERE orchestrator_address=o.address) m`

func (o *orchestratorRetirement) scan(row scanner, extra ...any) error {
	if err := row.Scan(append([]any{&o.Address, &o.DisplayName, &o.RequestedAt, &o.Mode, &o.MachineCount, &o.RemainingMachines}, extra...)...); err != nil {
		return err
	}
	switch {
	case o.RequestedAt == nil:
		o.Status = "active"
	case o.RemainingMachines > 0:
		o.Status = "retiring"
	default:
		o.Status = "retired"
	}
	return nil
}

func (s *Server) listOrchestratorRetirements(w http.ResponseWriter, r *http.Request) {
	u, err := s.user(r.Context(), bearer(r))
	if err != nil {
		s.respondError(w, err)
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT `+retirementColumns+` FROM lpcc.orchestrators o
 JOIN lpcc.orchestrator_memberships membership ON membership.orchestrator_address=o.address
 JOIN auth.users u ON u.id=membership.user_id `+retirementInventory+`
 WHERE membership.user_id=$1 AND u.deleted_at IS NULL AND o.retirement_requested_at IS NOT NULL
 ORDER BY o.retirement_requested_at DESC,o.address`, u.ID)
	if err != nil {
		s.respondError(w, err)
		return
	}
	defer rows.Close()
	result := []orchestratorRetirement{}
	for rows.Next() {
		var o orchestratorRetirement
		if err = o.scan(rows); err != nil {
			s.respondError(w, err)
			return
		}
		result = append(result, o)
	}
	if err = rows.Err(); err != nil {
		s.respondError(w, err)
		return
	}
	respond(w, 200, map[string]any{"orchestrators": result})
}

func (s *Server) listAdminOrchestrators(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT `+retirementColumns+`,
 COALESCE(o.retirement_requested_by::text,''),COALESCE(requester.email,''),COALESCE(o.retirement_reason,''),
 o.retirement_forced_at,COALESCE(o.retirement_forced_by::text,''),COALESCE(forcer.email,''),COALESCE(o.retirement_force_reason,'')
 FROM lpcc.orchestrators o `+retirementInventory+`
 LEFT JOIN auth.users requester ON requester.id=o.retirement_requested_by AND requester.deleted_at IS NULL
 LEFT JOIN auth.users forcer ON forcer.id=o.retirement_forced_by AND forcer.deleted_at IS NULL
 ORDER BY o.retirement_requested_at DESC NULLS FIRST,o.address`)
	if err != nil {
		s.respondError(w, err)
		return
	}
	defer rows.Close()
	result := []adminOrchestrator{}
	for rows.Next() {
		var o adminOrchestrator
		if err = o.scan(rows, &o.RequestedBy, &o.RequestedByEmail, &o.Reason, &o.ForcedAt, &o.ForcedBy, &o.ForcedByEmail, &o.ForceReason); err != nil {
			s.respondError(w, err)
			return
		}
		result = append(result, o)
	}
	if err = rows.Err(); err != nil {
		s.respondError(w, err)
		return
	}
	respond(w, 200, map[string]any{"orchestrators": result})
}

func (s *Server) retireOrchestrator(adminRoute, force bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var u UserIdentity
		var err error
		action := retirementAction(force)
		if adminRoute {
			u, err = s.administrator(r)
		} else {
			u, err = s.user(ctx, bearer(r))
		}
		if err != nil {
			if adminRoute {
				s.denied(action, u.ID, err)
			}
			s.respondError(w, err)
			return
		}
		address, err := protocol.OrchestratorAddress(r.PathValue("address"))
		reject := func(err error) {
			if adminRoute {
				if errorDetails(err).reason == "administrator_required" {
					s.denied(action, u.ID, err)
				} else {
					s.failedAdmin(ctx, u, action, AdminTarget{Kind: "orchestrator", ID: address}, err)
				}
			}
			s.respondError(w, err)
		}
		if err != nil {
			reject(problem(400, "invalid_orchestrator", "Choose an orchestrator."))
			return
		}
		var mode, reason string
		if force {
			var in struct {
				Reason string `json:"reason"`
			}
			err = boundedInput(r, &in, 4096)
			reason = in.Reason
		} else {
			var in struct {
				Mode   string `json:"mode"`
				Reason string `json:"reason"`
			}
			err = boundedInput(r, &in, 4096)
			mode, reason = in.Mode, in.Reason
		}
		if err != nil {
			reject(err)
			return
		}
		if !force && mode != "graceful" && mode != "immediate" {
			reject(problem(400, "invalid_retirement_mode", "Choose graceful or immediate retirement."))
			return
		}
		reason = strings.TrimSpace(reason)
		if strings.ContainsRune(reason, '\x00') {
			reject(problem(400, "invalid_retirement_reason", "Remove null characters from the reason."))
			return
		}
		if utf8.RuneCountInString(reason) > 500 {
			reject(problem(400, "invalid_retirement_reason", "Use 500 characters or fewer for the reason."))
			return
		}
		// Resolve a pending bootstrap grant before taking the transaction's policy lock.
		if !adminRoute {
			if _, err = s.adminStatus(ctx, u); err != nil {
				reject(err)
				return
			}
		}
		result, changed, err := s.applyOrchestratorRetirement(ctx, u.ID, address, mode, reason, adminRoute, force)
		if err != nil {
			reject(err)
			return
		}
		if changed {
			s.requestReconcile()
		}
		respond(w, 200, result)
	}
}

func retirementAction(force bool) AdminAction {
	if force {
		return "orchestrator.retire.force"
	}
	return "orchestrator.retire"
}

func (s *Server) applyOrchestratorRetirement(ctx context.Context, user, address, mode, reason string, adminRoute, force bool) (result orchestratorRetirement, changed bool, err error) {
	tx, err := s.policyTx(ctx)
	if err != nil {
		return result, false, err
	}
	defer tx.Rollback()
	admin, err := hasAdmin(ctx, tx, user)
	if err != nil {
		return result, false, err
	}
	if adminRoute && !admin {
		return result, false, problem(403, "administrator_required", "Administrator access is required.")
	}
	if err = lockLiveAccount(ctx, tx, user); err != nil {
		return result, false, err
	}
	if err = lockMembershipWriters(ctx, tx, address); err != nil {
		return result, false, err
	}
	if !adminRoute {
		if err = lockMemberRow(ctx, tx, user, address); err != nil {
			return result, false, err
		}
	}
	if admin && reason == "" {
		return result, false, problem(400, "retirement_reason_required", "Administrators must provide a reason.")
	}
	previousMode, err := lockOrchestratorRetirementMode(ctx, tx, address)
	if errors.Is(err, sql.ErrNoRows) {
		return result, false, problem(404, "orchestrator_not_found", "Orchestrator not found.")
	}
	if err != nil {
		return result, false, err
	}
	if force && previousMode == "" {
		return result, false, problem(409, "orchestrator_not_retiring", "Start retirement before forcing machine removal.")
	}
	if !force && previousMode != "" && previousMode != mode {
		return result, false, problem(409, "retirement_mode_conflict", "Retirement has already started. Use the force action to remove remaining machines immediately.")
	}
	if force || previousMode == "" {
		changed, err = s.removeOrchestratorMachines(ctx, tx, user, address, mode, reason, force)
		if err != nil {
			return result, false, err
		}
	}
	err = result.scan(tx.QueryRowContext(ctx, `SELECT `+retirementColumns+` FROM lpcc.orchestrators o `+retirementInventory+` WHERE o.address=$1`, address))
	if err == nil {
		err = tx.Commit()
	}
	return result, changed, err
}

func lockOrchestratorRetirementMode(ctx context.Context, tx *sql.Tx, address string) (string, error) {
	// A non-key lock excludes operational FOR SHARE readers while allowing FK checks.
	var mode string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(retirement_mode,'') FROM lpcc.orchestrators WHERE address=$1 FOR NO KEY UPDATE`, address).Scan(&mode)
	return mode, err
}

func (s *Server) removeOrchestratorMachines(ctx context.Context, tx *sql.Tx, user, address, mode, reason string, force bool) (bool, error) {
	nodes, err := lockOrchestratorMachines(ctx, tx, address)
	if err != nil {
		return false, err
	}
	if force && len(nodes) == 0 {
		return false, nil
	}
	immediate := nodes
	var drain []string
	if !force && mode == "graceful" && len(nodes) != 0 {
		// A new statement sees any contact committed while acquiring the machine locks.
		contacts, err := tx.QueryContext(ctx, `SELECT m.node_id,COALESCE(GREATEST(m.last_config_fetch_at,m.last_config_check_at,m.last_status_at,
 (SELECT max(r.last_contact_at) FROM lpcc.machine_reports r WHERE r.node_id=m.node_id AND r.credential_version=m.credential_version)) >=
 statement_timestamp()-make_interval(secs=>$2),false)
 FROM lpcc.machines m WHERE m.node_id=ANY($1::text[]) ORDER BY m.node_id`, nodes, s.observationTTL().Seconds())
		if err != nil {
			return false, err
		}
		defer contacts.Close()
		immediate = nil
		for contacts.Next() {
			var node string
			var recent bool
			err = contacts.Scan(&node, &recent)
			if err != nil {
				return false, err
			}
			if recent {
				drain = append(drain, node)
			} else {
				immediate = append(immediate, node)
			}
		}
		if err = contacts.Err(); err != nil {
			return false, err
		}
	}
	if err = s.configs.RemoveFleet(ctx, tx, drain, immediate); err != nil {
		return false, err
	}
	target := AdminTarget{Kind: "orchestrator", ID: address, Revision: "1"}
	if force {
		target.Revision = "2"
		_, err = tx.ExecContext(ctx, `UPDATE lpcc.orchestrators SET retirement_forced_at=statement_timestamp(),retirement_forced_by=$2,
 retirement_force_reason=$3 WHERE address=$1`, address, user, reason)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE lpcc.orchestrators SET retirement_requested_at=statement_timestamp(),retirement_requested_by=$2,
 retirement_reason=$3,retirement_mode=$4,retirement_machine_count=$5 WHERE address=$1`, address, user, reason, mode, len(nodes))
	}
	if err != nil {
		return false, err
	}
	if err = writeAudit(ctx, tx, "user", user, retirementAction(force), target, "success", "changed"); err != nil {
		return false, err
	}
	return true, nil
}
