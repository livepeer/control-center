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
	_, err := tx.ExecContext(ctx, `SELECT lpcc.record_machine_contact($1)`, node)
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
		switch pg.Hint {
		case "reading previous machine report", "writing machine report":
			return err
		default:
			return ErrReportBusy
		}
	}
	return err
}

// RecordReport binds observations to the current enrollment credential and
// rejects observations ahead of the persisted machine rollout. It returns
// whether the observation can advance an outstanding drain.
func (s *Manager) RecordReport(ctx context.Context, m Machine, state State, previousJSON []byte, report Report, receivedAt time.Time) (bool, error) {
	if report.Generation > max(state.Generation, 1) {
		return false, ErrStatusAhead
	}
	if report.ReportVersion != 1 || report.Sequence == 0 || report.ObservedAt.IsZero() {
		return false, ErrStaleStatus
	}
	if err := s.validateObservations(ctx, m, report); err != nil {
		return false, err
	}

	if !m.Terminal && report.Onchain == nil && !report.Drained {
		wake, err := s.recordActiveReport(ctx, m, state, report, previousJSON, receivedAt)
		if !errors.Is(err, errReportChanged) {
			return wake, err
		}
		// A concurrent report changed the snapshot. Repeat the checks using
		// the previous report read under the transaction's fence.
	}
	return s.recordReportTransaction(ctx, m, state, report, receivedAt)
}

var errReportChanged = errors.New("previous report changed")

func (s *Manager) recordActiveReport(ctx context.Context, m Machine, state State, report Report, previousJSON []byte, receivedAt time.Time) (bool, error) {
	var previous Report
	if err := json.Unmarshal(previousJSON, &previous); err != nil {
		return false, err
	}
	normalizeReport(&report, previous, receivedAt)
	payload, freshnessOnly, err := reportWritePayload(m, state, previous, report)
	if err != nil {
		return false, err
	}
	var result string
	err = s.store.DB.QueryRowContext(ctx, `SELECT lpcc.record_active_machine_report($1,$2,$3,$4,$5,$6,$7)`,
		m.NodeID, report.Component, report.Generation, m.CredentialVersion, string(previousJSON), payload, freshnessOnly).Scan(&result)
	if err != nil {
		return false, reportDBError(err)
	}
	switch result {
	case "accepted":
		return payload != nil && reportWakesReconcile(state, previous, report), nil
	case "changed":
		return false, errReportChanged
	case "busy":
		return false, ErrReportBusy
	case "stale":
		return false, ErrStaleStatus
	case "rejected":
		return false, reportWriteRejection(m, previous, report)
	default:
		return false, errors.New("unexpected machine report result")
	}
}

func (s *Manager) recordReportTransaction(ctx context.Context, m Machine, state State, report Report, receivedAt time.Time) (bool, error) {
	tx, err := s.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	lockBeforePreparation := !m.Terminal && report.Onchain != nil && report.Onchain.Applied
	if lockBeforePreparation {
		// Applied reports reserve the same component lock as fence_machine_report
		// before preparing the bundle and waiting for a grant.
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

	var busy bool
	var previousJSON []byte
	err = tx.QueryRowContext(ctx, `SELECT busy,previous FROM lpcc.fence_machine_report($1,$2,$3,$4,$5,$6)`,
		m.NodeID, report.Component, m.CredentialVersion, m.Terminal, !m.Terminal && !lockBeforePreparation, onchain.attemptedGrantLock).Scan(&busy, &previousJSON)
	if err != nil {
		return false, reportDBError(err)
	}
	if busy {
		return false, ErrReportBusy
	}
	if previousJSON == nil {
		return false, ErrStaleStatus
	}
	var previous Report
	if err := json.Unmarshal(previousJSON, &previous); err != nil {
		return false, err
	}
	normalizeReport(&report, previous, receivedAt)
	if m.Terminal {
		if (report.Component != "runner" && report.Component != "app-reconciler") || report.Generation != state.Generation || report.Drained || report.Evidence != nil {
			return false, ErrStaleStatus
		}
	}
	payload, freshnessOnly, err := reportWritePayload(m, state, previous, report)
	if err != nil {
		return false, err
	}
	if payload == nil {
		return false, commitReport(ctx, tx, m)
	}
	var written bool
	err = tx.QueryRowContext(ctx, `SELECT lpcc.write_machine_report($1,$2,$3,$4,$5,$6,$7)`,
		m.NodeID, report.Component, report.Generation, m.CredentialVersion, m.Terminal, payload, freshnessOnly).Scan(&written)
	if err != nil {
		return false, err
	}
	if !written {
		return false, reportWriteRejection(m, previous, report)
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
	return reportWakesReconcile(state, previous, report), nil
}

func normalizeReport(report *Report, previous Report, receivedAt time.Time) {
	if report.Sequence == previous.Sequence {
		report.ClockUncertain = report.ClockUncertain || previous.ClockUncertain
	} else {
		report.ClockUncertain = report.ClockUncertain || report.ObservedAt.After(receivedAt.Add(5*time.Second)) || (!previous.ClockUncertain && !previous.ObservedAt.IsZero() && report.ObservedAt.Before(previous.ObservedAt))
	}
	switch report.Reason {
	case "onchain_not_ready", "ready", "applying", "offline", "failed", "drain_pending", "removed", "tls_pending":
	default:
		report.Reason = "failed"
	}
}

// A nil payload marks an exact retry, which only records contact.
func reportWritePayload(m Machine, state State, previous, report Report) (any, bool, error) {
	if report.Sequence == previous.Sequence && reflect.DeepEqual(previous, report) {
		return nil, false, nil
	}
	if report.Component == "runner" {
		if report.BundleFormat != contract.BundleFormat || report.Apps == nil {
			return nil, false, ErrStaleStatus
		}
		if report.Drained && (report.ClockUncertain || !validDrainEvidence(m, state, report, time.Now())) {
			return nil, false, ErrStaleStatus
		}
	}
	if previous.Sequence != 0 && previous.Sequence < report.Sequence {
		probe := previous
		probe.Sequence, probe.ObservedAt = report.Sequence, report.ObservedAt
		if reflect.DeepEqual(probe, report) {
			raw, err := json.Marshal(struct {
				Sequence   uint64    `json:"sequence"`
				ObservedAt time.Time `json:"observed_at"`
			}{report.Sequence, report.ObservedAt})
			return string(raw), true, err
		}
	}
	raw, err := json.Marshal(report)
	return string(raw), false, err
}

func reportWriteRejection(m Machine, previous, report Report) error {
	if report.Component != "runner" && previous.CredentialVersion == m.CredentialVersion && previous.Sequence >= report.Sequence {
		return ErrReportOrder
	}
	return ErrStaleStatus
}

func reportWakesReconcile(state State, previous, report Report) bool {
	drainWake := report.Component == "runner" && report.Drained && state.DrainRequested && report.Generation == state.Generation
	if previous.Drained && previous.Generation == report.Generation && previous.Evidence != nil && report.Evidence != nil && previous.Evidence.Target == report.Evidence.Target && time.Now().Before(previous.Evidence.ExpiresAt) {
		drainWake = false
	}
	onchainWake := report.Component == "runtime" && report.Onchain != nil && report.Onchain.Mode == "onchain" && state.ApprovedConfigDigest != report.ConfigDigest
	return onchainWake || drainWake || (report.Component == "runtime" && report.Ready && state.ApplyingConfigDigest != "" && report.ConfigDigest == state.ApplyingConfigDigest && report.Generation == state.Generation)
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
