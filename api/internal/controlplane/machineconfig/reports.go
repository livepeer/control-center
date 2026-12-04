package machineconfig

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/livepeer/control-center/runtime/artifact"
	"github.com/livepeer/control-center/runtime/contract"
)

var ErrStatusAhead = errors.New("status generation is ahead of desired state")
var ErrStaleStatus = errors.New("stale status")
var ErrReportOrder = errors.New("report ordering state must be restored")
var ErrReportBusy = errors.New("status report temporarily busy")

// RecordContact counts accepted reports without making old observations fresh.
// The caller holds an enrollment fence and commits only accepted reports.
func RecordContact(ctx context.Context, tx *sql.Tx, node string) error {
	_, err := tx.ExecContext(ctx, `UPDATE lpcc.machines m SET last_status_at=GREATEST(m.last_status_at,statement_timestamp())
 FROM (SELECT node_id FROM lpcc.machines WHERE node_id=$1 FOR NO KEY UPDATE NOWAIT) contact
 WHERE m.node_id=contact.node_id`, node)
	return err
}

func commitReport(ctx context.Context, tx *sql.Tx, m Machine) error {
	if !m.Terminal {
		if err := RecordContact(ctx, tx, m.NodeID); err != nil {
			return reportDBError(err)
		}
	}
	return tx.Commit()
}

func reportDBError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrStaleStatus
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "55P03" {
		return ErrReportBusy
	}
	return err
}

// RecordReport binds observations to the current enrollment credential and
// rejects observations ahead of the persisted machine rollout. It returns
// whether the observation can advance an outstanding drain.
func (s *Manager) RecordReport(ctx context.Context, m Machine, report Report) (bool, error) {
	receivedAt := time.Now()
	record, err := s.store.Load(ctx, m.NodeID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if report.Generation > max(record.Generation, 1) {
		return false, ErrStatusAhead
	}
	if report.ReportVersion != 1 || report.Sequence == 0 || report.ObservedAt.IsZero() {
		return false, ErrStaleStatus
	}

	if err := s.validateObservations(ctx, m, report); err != nil {
		return false, err
	}

	tx, err := s.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if !m.Terminal {
		// Serialize each component even before it has a report row, without
		// making overlapping requests wait on a database connection.
		var acquired bool
		if err = tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1::text || ':' || $2::text,17242))`, m.NodeID, report.Component).Scan(&acquired); err != nil {
			return false, err
		}
		if !acquired {
			return false, ErrReportBusy
		}
	}
	onchain, onchainErr := prepareOnchainReport(ctx, tx, m, report)
	if onchainErr != nil {
		onchainErr = reportDBError(onchainErr)
		if !errors.Is(onchainErr, ErrStaleStatus) {
			return false, onchainErr
		}
	}

	// Refresh, retirement, publication and grant issuance take the exclusive
	// machine lock. Config fetches only update a non-key column.
	query := `SELECT 1 FROM lpcc.machines WHERE node_id=$1 AND credential_version=$2 FOR KEY SHARE`
	if m.Terminal {
		query = `SELECT 1 FROM lpcc.enrollments WHERE node_id=$1 AND credential_version=$2 AND retired_at IS NOT NULL FOR UPDATE`
	} else if onchain.attemptedGrantLock {
		// A grant lookup can retain a row lock even if it returns no rows.
		// Retirement and issuance may hold the machine while waiting for it.
		query += " NOWAIT"
	}
	var locked int
	if err = tx.QueryRowContext(ctx, query, m.NodeID, m.CredentialVersion).Scan(&locked); err != nil {
		return false, reportDBError(err)
	}
	// Recheck the enrollment on a fresh snapshot after any lock wait.
	var previous Report
	var previousJSON []byte
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(r.report,'{}'::jsonb) FROM lpcc.enrollments e
 LEFT JOIN lpcc.machine_reports r ON r.node_id=e.node_id AND r.credential_version=e.credential_version AND r.component=$2
 WHERE e.node_id=$1 AND e.credential_version=$3 AND (e.retired_at IS NOT NULL)=$4`, m.NodeID, report.Component, m.CredentialVersion, m.Terminal).Scan(&previousJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrStaleStatus
	}
	if err == nil {
		err = json.Unmarshal(previousJSON, &previous)
	}
	if err != nil {
		return false, err
	}
	if report.Sequence == previous.Sequence {
		report.ClockUncertain = report.ClockUncertain || previous.ClockUncertain
	} else {
		report.ClockUncertain = report.ClockUncertain || report.ObservedAt.After(receivedAt.Add(5*time.Second)) || (!previous.ClockUncertain && !previous.ObservedAt.IsZero() && report.ObservedAt.Before(previous.ObservedAt))
	}
	if m.Terminal {
		if (report.Component != "runner" && report.Component != "app-reconciler") || report.Generation != record.Generation || report.Drained || report.Evidence != nil {
			return false, ErrStaleStatus
		}
	}
	reasons := map[string]bool{"onchain_not_ready": true, "ready": true, "applying": true, "offline": true, "failed": true, "drain_pending": true, "removed": true, "tls_pending": true}
	if !reasons[report.Reason] {
		report.Reason = "failed"
	}
	if report.Sequence == previous.Sequence && reflect.DeepEqual(previous, report) {
		return false, commitReport(ctx, tx, m)
	}

	if report.Component == "runner" {
		if report.BundleFormat != contract.BundleFormat || report.Apps == nil {
			return false, ErrStaleStatus
		}
		if report.Drained && (report.ClockUncertain || !validDrainEvidence(m, record.State, report, time.Now())) {
			return false, ErrStaleStatus
		}
	}
	raw, _ := json.Marshal(report)
	result, err := tx.ExecContext(ctx, `INSERT INTO lpcc.machine_reports(node_id,component,generation,credential_version,report)
 SELECT $1,$2,$3,$4,$5 WHERE EXISTS(SELECT FROM lpcc.enrollments e WHERE e.node_id=$1 AND e.credential_version=$4
 AND ((NOT $6 AND e.retired_at IS NULL) OR ($6 AND e.retired_at IS NOT NULL AND e.terminal_sha256 IS NOT NULL)))
 ON CONFLICT(node_id,component) DO UPDATE SET generation=EXCLUDED.generation,credential_version=EXCLUDED.credential_version,report=EXCLUDED.report,received_at=now()
 WHERE lpcc.machine_reports.generation<=EXCLUDED.generation AND lpcc.machine_reports.credential_version<=EXCLUDED.credential_version
 AND ($2<>'runner' OR
 (COALESCE((lpcc.machine_reports.report#>>'{apps,desired_generation}')::bigint,0)<=COALESCE((EXCLUDED.report#>>'{apps,desired_generation}')::bigint,0)
 AND (COALESCE((lpcc.machine_reports.report#>>'{apps,desired_generation}')::bigint,0)<>COALESCE((EXCLUDED.report#>>'{apps,desired_generation}')::bigint,0)
 OR COALESCE(lpcc.machine_reports.report#>>'{apps,desired_digest}','')=COALESCE(EXCLUDED.report#>>'{apps,desired_digest}',''))))
 AND (lpcc.machine_reports.credential_version<EXCLUDED.credential_version OR COALESCE((lpcc.machine_reports.report->>'sequence')::numeric,0)<COALESCE((EXCLUDED.report->>'sequence')::numeric,0))`, m.NodeID, report.Component, report.Generation, m.CredentialVersion, string(raw), m.Terminal)
	if err != nil {
		return false, err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		if report.Component != "runner" && previous.CredentialVersion == report.CredentialVersion && previous.Sequence >= report.Sequence {
			return false, ErrReportOrder
		}
		return false, ErrStaleStatus
	}
	if onchainErr != nil {
		return false, onchainErr
	}
	if err = s.acceptOnchainReport(ctx, tx, m, report, onchain); err != nil {
		return false, reportDBError(err)
	}
	if err = commitReport(ctx, tx, m); err != nil {
		return false, err
	}
	if m.Terminal {
		return false, nil
	}
	drainWake := report.Component == "runner" && report.Drained && record.DrainRequested && report.Generation == record.Generation
	if previous.Drained && previous.Generation == report.Generation && previous.Evidence != nil && report.Evidence != nil && previous.Evidence.Target == report.Evidence.Target && time.Now().Before(previous.Evidence.ExpiresAt) {
		drainWake = false
	}
	onchainWake := report.Component == "runtime" && report.Onchain != nil && (report.Onchain.Mode == "onchain" && record.ApprovedConfigDigest != report.ConfigDigest)
	return onchainWake || drainWake || (report.Component == "runtime" && (report.Ready && record.ApplyingConfigDigest != "" && report.ConfigDigest == record.ApplyingConfigDigest && report.Generation == record.Generation)), nil
}

func validDrainEvidence(m Machine, state State, report Report, now time.Time) bool {
	e := report.Evidence
	if e == nil || !report.Drained || !state.DrainRequested || report.Generation != state.Generation || e.Target != DrainTarget(m.NodeID, state) || e.WithdrawalID == "" || len(e.WithdrawalID) > 64 || e.Kind != "no_owner" {
		return false
	}
	if e.ObservedAt.Before(state.DrainStartedAt) || e.ObservedAt.After(now.Add(5*time.Second)) || !now.Before(e.ExpiresAt) || !e.ExpiresAt.After(e.ObservedAt) || e.ExpiresAt.Sub(e.ObservedAt) > time.Minute {
		return false
	}
	return e.OwnerID == "" || (artifact.HashPattern.MatchString(e.CredentialFingerprint) && e.MutationSequence != nil)
}
