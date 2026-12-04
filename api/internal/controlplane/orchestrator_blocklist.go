package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	protocol "github.com/livepeer/control-center/secrets"
)

type orchestratorBlock struct {
	BlockID        string    `json:"block_id"`
	Address        string    `json:"address"`
	BlockedAt      time.Time `json:"blocked_at"`
	BlockedBy      string    `json:"blocked_by"`
	BlockedByEmail string    `json:"blocked_by_email,omitempty"`
	Reason         string    `json:"reason"`
}

const activeOrchestratorBlock = `SELECT block_id FROM lpcc.orchestrator_blocks WHERE address=$1 AND unblocked_at IS NULL`

func checkOrchestratorBlock(ctx context.Context, q rowQuerier, address string) error {
	var id int64
	err := q.QueryRowContext(ctx, activeOrchestratorBlock, address).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return problem(http.StatusForbidden, "orchestrator_blocked", "This orchestrator is blocked by a Control Center administrator.")
}

func (s *Server) listOrchestratorBlocks(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT b.block_id::text,b.address,b.blocked_at,b.blocked_by::text,COALESCE(u.email,''),b.block_reason
 FROM lpcc.orchestrator_blocks b LEFT JOIN auth.users u ON u.id=b.blocked_by AND u.deleted_at IS NULL
 WHERE b.unblocked_at IS NULL ORDER BY b.blocked_at DESC,b.address`)
	if err != nil {
		s.respondError(w, err)
		return
	}
	defer rows.Close()
	blocks := []orchestratorBlock{}
	for rows.Next() {
		var b orchestratorBlock
		if err = rows.Scan(&b.BlockID, &b.Address, &b.BlockedAt, &b.BlockedBy, &b.BlockedByEmail, &b.Reason); err != nil {
			s.respondError(w, err)
			return
		}
		blocks = append(blocks, b)
	}
	if err = rows.Err(); err != nil {
		s.respondError(w, err)
		return
	}
	respond(w, http.StatusOK, map[string]any{"blocks": blocks})
}

func (s *Server) prepareOrchestratorBlock(unblock bool) func(*http.Request, UserIdentity) (AdminApply, error) {
	return func(r *http.Request, _ UserIdentity) (AdminApply, error) {
		address, err := protocol.OrchestratorAddress(r.PathValue("address"))
		if err != nil {
			return nil, problem(http.StatusBadRequest, "invalid_orchestrator", "Enter a valid orchestrator address.")
		}
		var in struct {
			BlockID string `json:"block_id"`
			Reason  string `json:"reason"`
		}
		if err = boundedInput(r, &in, 4096); err != nil {
			return nil, err
		}
		reason := strings.TrimSpace(in.Reason)
		if reason == "" || strings.ContainsRune(reason, '\x00') || utf8.RuneCountInString(reason) > 500 {
			return nil, problem(http.StatusBadRequest, "invalid_block_reason", "Provide a reason of 1 to 500 characters without null characters.")
		}
		var reviewedID int64
		if unblock {
			reviewedID, err = strconv.ParseInt(in.BlockID, 10, 64)
			if err != nil || reviewedID <= 0 {
				return nil, problem(http.StatusBadRequest, "invalid_block_id", "Choose a blocklist entry to unblock.")
			}
		}
		return func(ctx context.Context, tx *sql.Tx, user UserIdentity) (AdminChange, error) {
			return s.changeOrchestratorBlock(ctx, tx, user.ID, address, reason, reviewedID)
		}, nil
	}
}

func (s *Server) changeOrchestratorBlock(ctx context.Context, tx *sql.Tx, user, address, reason string, reviewedID int64) (AdminChange, error) {
	change := AdminChange{Target: AdminTarget{Kind: "orchestrator", ID: address}, Status: http.StatusNoContent}
	if err := lockLiveAccount(ctx, tx, user); err != nil {
		return change, err
	}
	if err := lockMembershipWriters(ctx, tx, address); err != nil {
		return change, err
	}
	var id int64
	err := tx.QueryRowContext(ctx, activeOrchestratorBlock, address).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return change, err
	}
	change.Target.Revision = revisionString(id)
	unblock := reviewedID != 0
	if blocked := id != 0; blocked == !unblock {
		return change, nil
	}
	if unblock {
		if id != reviewedID {
			return change, problem(http.StatusConflict, "orchestrator_block_changed", "This address has a newer block. Review it before unblocking.")
		}
		_, err = tx.ExecContext(ctx, `UPDATE lpcc.orchestrator_blocks SET unblocked_at=statement_timestamp(),unblocked_by=$2,unblock_reason=$3 WHERE block_id=$1`, id, user, reason)
	} else {
		err = s.retireBlockedOrchestrator(ctx, tx, user, address, reason)
		if err == nil {
			err = tx.QueryRowContext(ctx, `INSERT INTO lpcc.orchestrator_blocks(address,blocked_by,block_reason) VALUES($1,$2,$3) RETURNING block_id`, address, user, reason).Scan(&id)
		}
	}
	change.Target.Revision = revisionString(id)
	change.Changed = err == nil
	return change, err
}

func (s *Server) retireBlockedOrchestrator(ctx context.Context, tx *sql.Tx, user, address, reason string) error {
	mode, err := lockOrchestratorRetirementMode(ctx, tx, address)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil || mode == "immediate" {
		return err
	}
	_, err = s.removeOrchestratorMachines(ctx, tx, user, address, "immediate", reason, mode == "graceful")
	return err
}
