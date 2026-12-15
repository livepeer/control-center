package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"

	protocol "github.com/livepeer/control-center/secrets"
)

// Lock account, membership, orchestrator, then machine. Operational writes hold
// the shared orchestrator lock so retirement includes any enrollment they commit.
func lockMembership(ctx context.Context, tx *sql.Tx, user, address string) error {
	if err := lockLiveAccount(ctx, tx, user); err != nil {
		return err
	}
	if err := lockMemberRow(ctx, tx, user, address); err != nil {
		return err
	}
	var id string
	err := tx.QueryRowContext(ctx, `SELECT address FROM lpcc.orchestrators WHERE address=$1 AND retirement_requested_at IS NULL FOR SHARE`, address).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "orchestrator_access_required", "Orchestrator access is required.")
	}
	return err
}

func lockLiveAccount(ctx context.Context, tx *sql.Tx, user string) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id::text FROM auth.users WHERE id=$1 AND deleted_at IS NULL FOR SHARE`, user).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "orchestrator_access_required", "Orchestrator access is required.")
	}
	return err
}

func lockMemberRow(ctx context.Context, tx *sql.Tx, user, address string) error {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT orchestrator_address FROM lpcc.orchestrator_memberships WHERE user_id=$1 AND orchestrator_address=$2 FOR SHARE`, user, address).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "orchestrator_access_required", "Orchestrator access is required.")
	}
	return err
}

func lockOrchestratorMachines(ctx context.Context, tx *sql.Tx, address string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT node_id FROM lpcc.machines WHERE orchestrator_address=$1 ORDER BY node_id FOR UPDATE`, address)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []string
	for rows.Next() {
		var node string
		if err = rows.Scan(&node); err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

func member(ctx context.Context, q rowQuerier, user, address string) (bool, error) {
	var yes bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM lpcc.orchestrator_memberships m JOIN auth.users u ON u.id=m.user_id JOIN lpcc.orchestrators o ON o.address=m.orchestrator_address WHERE m.user_id=$1 AND m.orchestrator_address=$2 AND u.deleted_at IS NULL AND o.retirement_requested_at IS NULL)`, user, address).Scan(&yes)
	return yes, err
}

func (s *Server) orchestrator(r *http.Request, user string) (string, error) {
	return s.requireOrchestrator(r.Context(), user, r.URL.Query().Get("orchestrator_address"))
}

func (s *Server) requireOrchestrator(ctx context.Context, user, raw string) (string, error) {
	address, err := protocol.OrchestratorAddress(raw)
	if err != nil {
		return "", problem(400, "invalid_orchestrator", "Choose an orchestrator.")
	}
	yes, err := member(ctx, s.db, user, address)
	if err != nil {
		return "", err
	}
	if !yes {
		return "", problem(403, "orchestrator_access_required", "Orchestrator access is required.")
	}
	return address, nil
}

func (s *Server) listOrchestrators(w http.ResponseWriter, r *http.Request) {
	u, err := s.user(r.Context(), bearer(r))
	if err != nil {
		s.respondError(w, err)
		return
	}
	result, err := s.userOrchestrators(r.Context(), u.ID)
	if err != nil {
		s.respondError(w, err)
		return
	}
	respond(w, 200, map[string]any{"orchestrators": result})
}

type operatorOrchestrator struct {
	Address     string `json:"address"`
	DisplayName string `json:"display_name"`
}

func (s *Server) userOrchestrators(ctx context.Context, user string) ([]operatorOrchestrator, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT o.address,COALESCE(o.display_name,'') FROM lpcc.orchestrators o JOIN lpcc.orchestrator_memberships m ON m.orchestrator_address=o.address JOIN auth.users u ON u.id=m.user_id WHERE m.user_id=$1 AND u.deleted_at IS NULL AND o.retirement_requested_at IS NULL ORDER BY o.address`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []operatorOrchestrator{}
	for rows.Next() {
		var o operatorOrchestrator
		if err = rows.Scan(&o.Address, &o.DisplayName); err != nil {
			return nil, err
		}
		result = append(result, o)
	}
	return result, rows.Err()
}

func (s *Server) orchestratorMembership(w http.ResponseWriter, r *http.Request) {
	if !hmacEqual(bearer(r), s.params.SecretsMetadataToken) {
		fail(w, 403, "metadata principal required")
		return
	}
	address, err := protocol.OrchestratorAddress(r.PathValue("address"))
	if err != nil {
		fail(w, 403, "membership refused")
		return
	}
	yes, err := member(r.Context(), s.db, r.PathValue("user_id"), address)
	if err != nil {
		s.respondError(w, err)
		return
	}
	if !yes {
		s.respondError(w, problem(403, "orchestrator_access_required", "Orchestrator access is required."))
		return
	}
	respond(w, 200, map[string]string{"user_id": r.PathValue("user_id"), "orchestrator_address": strings.ToLower(address)})
}
