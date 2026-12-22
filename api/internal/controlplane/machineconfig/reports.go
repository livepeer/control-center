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

// Rejection names the check that refused a machine report. It matches
// ErrStaleStatus, so the caller can tell the machine which check failed.
type Rejection struct{ Reason string }

func (e *Rejection) Error() string        { return ErrStaleStatus.Error() + ": " + e.Reason }
func (e *Rejection) Is(target error) bool { return target == ErrStaleStatus }

func rejected(reason string) error { return &Rejection{Reason: reason} }

// RejectionReason returns the check that refused a report, or "" when err
// is not a report rejection.
func RejectionReason(err error) string {
	var r *Rejection
	if errors.As(err, &r) {
		return r.Reason
	}
	if errors.Is(err, ErrStatusAhead) {
		return "generation_ahead"
	}
	if errors.Is(err, ErrStaleStatus) {
		return "stale"
	}
	return ""
}

// ReportResult is what recording an accepted report changed.
type ReportResult struct {
	// Wake asks for a configuration pass.
	Wake bool
	// DrainIgnored names the check that refused a drained claim. The rest of
	// the report was recorded as not drained.
	DrainIgnored string
}

// RecordContact counts accepted reports without making old observations fresh.
// The caller holds an enrollment fence and commits only accepted reports.
func RecordContact(ctx context.Context, tx *sql.Tx, node string) error {
	_, err := tx.ExecContext(ctx, `SELECT lpcc.record_machine_contact($1)`, node)
	return err
}

func (s *Manager) commitReport(ctx context.Context, tx *sql.Tx, m Machine, component string, exact bool) error {
	if !m.Terminal && !s.config.ReportRowContact {
		if err := RecordContact(ctx, tx, m.NodeID); err != nil {
			return reportDBError(err, "machine_contact")
		}
	} else if !m.Terminal && exact {
		var touched bool
		if err := tx.QueryRowContext(ctx, `SELECT lpcc.touch_machine_report_contact($1,$2,$3)`, m.NodeID, component, m.CredentialVersion).Scan(&touched); err != nil {
			return reportDBError(err, "report_contact")
		}
		if !touched {
			return rejected("enrollment_changed")
		}
	}
	return tx.Commit()
}

type ReportLockError struct {
	Step string
	Err  error
}

func (e *ReportLockError) Error() string { return ErrReportBusy.Error() }
func (e *ReportLockError) Is(target error) bool {
	return e.Step != "report_read" && e.Step != "report_write" && target == ErrReportBusy
}
func (e *ReportLockError) Unwrap() error { return e.Err }

func reportDBError(err error, step string) error {
	var lock *ReportLockError
	if errors.As(err, &lock) {
		return err
	}
	if errors.Is(err, sql.ErrNoRows) {
		return rejected("enrollment_changed")
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "55P03" {
		switch pg.Hint {
		case "reading previous machine report":
			step = "report_read"
		case "writing machine report":
			step = "report_write"
		case "recording machine contact":
			step = "machine_contact"
		case "recording report contact":
			step = "report_contact"
		}
		return &ReportLockError{Step: step, Err: err}
	}
	return err
}

// RecordReport binds observations to the current enrollment credential and
// rejects observations ahead of the persisted machine rollout. Its result says
// whether the observation can advance an outstanding drain.
//
// A runner's drained claim that does not prove the current drain is dropped,
// and the rest of the report is recorded. Rejecting the whole report would
// also lose the app status it carries, for as long as the node's claim stays
// invalid.
func (s *Manager) RecordReport(ctx context.Context, m Machine, state State, previousJSON []byte, report Report, receivedAt time.Time) (ReportResult, error) {
	if report.Generation > max(state.Generation, 1) {
		return ReportResult{}, ErrStatusAhead
	}
	switch {
	case report.ReportVersion != 1:
		return ReportResult{}, rejected("report_version")
	case report.Sequence == 0:
		return ReportResult{}, rejected("sequence_missing")
	case report.ObservedAt.IsZero():
		return ReportResult{}, rejected("observed_at_missing")
	}
	if err := s.validateObservations(ctx, m, report); err != nil {
		return ReportResult{}, err
	}

	if !m.Terminal && report.Onchain == nil && !report.Drained {
		result, err := s.recordActiveReport(ctx, m, state, report, previousJSON, receivedAt)
		if !errors.Is(err, errReportChanged) {
			return result, err
		}
		// A concurrent report changed the snapshot. Repeat the checks using
		// the previous report read under the transaction's fence.
	}
	return s.recordReportTransaction(ctx, m, state, report, receivedAt)
}

var errReportChanged = errors.New("previous report changed")

func (s *Manager) recordActiveReport(ctx context.Context, m Machine, state State, report Report, previousJSON []byte, receivedAt time.Time) (ReportResult, error) {
	var previous Report
	if err := json.Unmarshal(previousJSON, &previous); err != nil {
		return ReportResult{}, err
	}
	normalizeReport(&report, previous, receivedAt)
	payload, freshnessOnly, err := reportWritePayload(previous, report)
	if err != nil {
		return ReportResult{}, err
	}
	var result string
	err = s.store.DB.QueryRowContext(ctx, `SELECT lpcc.record_active_machine_report($1,$2,$3,$4,$5,$6,$7,$8)`,
		m.NodeID, report.Component, report.Generation, m.CredentialVersion, string(previousJSON), payload, freshnessOnly, !s.config.ReportRowContact).Scan(&result)
	if err != nil {
		return ReportResult{}, reportDBError(err, "enrollment_fence")
	}
	switch result {
	case "accepted":
		return ReportResult{Wake: payload != nil && reportWakesReconcile(state, previous, report)}, nil
	case "changed":
		return ReportResult{}, errReportChanged
	case "busy":
		return ReportResult{}, &ReportLockError{Step: "component_lock"}
	case "stale":
		return ReportResult{}, rejected("enrollment_changed")
	case "rejected":
		return ReportResult{}, writeRejection(ctx, s.store.DB, m, previous, report)
	default:
		return ReportResult{}, errors.New("unexpected machine report result")
	}
}

func (s *Manager) recordReportTransaction(ctx context.Context, m Machine, state State, report Report, receivedAt time.Time) (ReportResult, error) {
	tx, err := s.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return ReportResult{}, err
	}
	defer tx.Rollback()
	lockBeforePreparation := !m.Terminal && report.Onchain != nil && report.Onchain.Applied
	if lockBeforePreparation {
		// Applied reports reserve the same component lock as fence_machine_report
		// before preparing the bundle and waiting for a grant.
		var acquired bool
		if err = tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1::text || ':' || $2::text,17242))`, m.NodeID, report.Component).Scan(&acquired); err != nil {
			return ReportResult{}, err
		}
		if !acquired {
			return ReportResult{}, &ReportLockError{Step: "component_lock"}
		}
	}
	onchain, onchainErr := prepareOnchainReport(ctx, tx, m, report)
	if onchainErr != nil {
		onchainErr = reportDBError(onchainErr, "onchain_prepare")
		if !errors.Is(onchainErr, ErrStaleStatus) {
			return ReportResult{}, onchainErr
		}
	}

	var busy bool
	var previousJSON []byte
	err = tx.QueryRowContext(ctx, `SELECT busy,previous FROM lpcc.fence_machine_report($1,$2,$3,$4,$5,$6)`,
		m.NodeID, report.Component, m.CredentialVersion, m.Terminal, !m.Terminal && !lockBeforePreparation, onchain.attemptedGrantLock).Scan(&busy, &previousJSON)
	if err != nil {
		return ReportResult{}, reportDBError(err, "enrollment_fence")
	}
	if busy {
		return ReportResult{}, &ReportLockError{Step: "component_lock"}
	}
	if previousJSON == nil {
		return ReportResult{}, rejected("enrollment_changed")
	}
	var previous Report
	if err := json.Unmarshal(previousJSON, &previous); err != nil {
		return ReportResult{}, err
	}
	normalizeReport(&report, previous, receivedAt)
	if m.Terminal {
		if (report.Component != "runner" && report.Component != "app-reconciler") || report.Generation != state.Generation || report.Drained || report.Evidence != nil {
			return ReportResult{}, rejected("terminal_report")
		}
	}
	var result ReportResult
	now := time.Now()
	switch {
	case exactRetry(previous, report):
		// An exact retry of a recorded report stays accepted after its
		// evidence expires.
	case report.Component == "runner" && report.Drained && exactRetry(previous, withoutDrainClaim(report)):
		// This report was recorded with its drained claim dropped. Its retry
		// stays accepted, and the claim stays dropped, even if it passes now.
		if result.DrainIgnored = dropInvalidDrainClaim(m, state, &report, now); result.DrainIgnored == "" {
			report, result.DrainIgnored = withoutDrainClaim(report), "drain_claim_recorded_dropped"
		}
	default:
		result.DrainIgnored = dropInvalidDrainClaim(m, state, &report, now)
		if result.DrainIgnored != "" && report.Sequence > previous.Sequence && previous.Drained && !previous.ClockUncertain && validDrainEvidence(m, state, previous, now) {
			// Don't replace a stored proof of the current drain with an
			// unproven claim. It is recorded once that proof expires.
			return ReportResult{}, rejected(result.DrainIgnored)
		}
	}
	payload, freshnessOnly, err := reportWritePayload(previous, report)
	if err != nil {
		return ReportResult{}, err
	}
	if payload == nil {
		return result, s.commitReport(ctx, tx, m, report.Component, true)
	}
	var written bool
	err = tx.QueryRowContext(ctx, `SELECT lpcc.write_machine_report($1,$2,$3,$4,$5,$6,$7)`,
		m.NodeID, report.Component, report.Generation, m.CredentialVersion, m.Terminal, payload, freshnessOnly).Scan(&written)
	if err != nil {
		return ReportResult{}, reportDBError(err, "report_write")
	}
	if !written {
		return ReportResult{}, writeRejection(ctx, tx, m, previous, report)
	}
	if onchainErr != nil {
		return ReportResult{}, onchainErr
	}
	if err = s.acceptOnchainReport(ctx, tx, m, report, onchain); err != nil {
		return ReportResult{}, reportDBError(err, "onchain_accept")
	}
	if err = s.commitReport(ctx, tx, m, report.Component, false); err != nil {
		return ReportResult{}, err
	}
	if !m.Terminal {
		result.Wake = reportWakesReconcile(state, previous, report)
	}
	return result, nil
}

// dropInvalidDrainClaim records a runner's drained claim as not drained when
// it does not prove the current drain, and returns the check that failed.
func dropInvalidDrainClaim(m Machine, state State, report *Report, now time.Time) string {
	if report.Component != "runner" || !report.Drained {
		return ""
	}
	reason := "clock_uncertain"
	if !report.ClockUncertain {
		reason = drainEvidenceProblem(m, state, *report, now)
	}
	if reason != "" {
		*report = withoutDrainClaim(*report)
	}
	return reason
}

func withoutDrainClaim(r Report) Report {
	r.Drained, r.Evidence = false, nil
	return r
}

func normalizeReport(report *Report, previous Report, receivedAt time.Time) {
	if report.Sequence == previous.Sequence {
		report.ClockUncertain = report.ClockUncertain || previous.ClockUncertain
	} else {
		report.ClockUncertain = report.ClockUncertain || report.ObservedAt.After(receivedAt.Add(5*time.Second)) || (!previous.ClockUncertain && !previous.ObservedAt.IsZero() && report.ObservedAt.Before(previous.ObservedAt))
		report.ClockUncertain = report.ClockUncertain || report.CheckInSentAt.After(receivedAt.Add(5*time.Second))
	}
	report.CheckInSentAt = time.Time{}
	switch report.Reason {
	case "onchain_not_ready", "ready", "applying", "offline", "failed", "drain_pending", "removed", "tls_pending":
	default:
		report.Reason = "failed"
	}
}

func exactRetry(previous, report Report) bool {
	return report.Sequence == previous.Sequence && reflect.DeepEqual(previous, report)
}

// A nil payload marks an exact retry, which only records contact.
func reportWritePayload(previous, report Report) (any, bool, error) {
	if exactRetry(previous, report) {
		return nil, false, nil
	}
	if report.Component == "runner" {
		if report.BundleFormat != contract.BundleFormat {
			return nil, false, rejected("bundle_format")
		}
		if report.Apps == nil {
			return nil, false, rejected("apps_missing")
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

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// writeRejection classifies a refused write against the stored row that
// write_machine_report compared it with. After a credential refresh, that row
// belongs to the earlier credential, and the fenced previous report is empty.
func writeRejection(ctx context.Context, q rowQuerier, m Machine, previous, report Report) error {
	if previous.Sequence != 0 {
		// The fence already matched this report to the stored row.
		return reportWriteRejection(m, previous, report)
	}
	var raw []byte
	var stored Report
	err := q.QueryRowContext(ctx, `SELECT report || COALESCE(observation,'{}'::jsonb) FROM lpcc.machine_reports WHERE node_id=$1 AND component=$2`, m.NodeID, report.Component).Scan(&raw)
	if err != nil || json.Unmarshal(raw, &stored) != nil {
		return reportWriteRejection(m, previous, report)
	}
	err = reportWriteRejection(m, stored, report)
	if errors.Is(err, ErrReportOrder) {
		// This read follows the write outside its fence, so a concurrent
		// report cannot prove that ordering state was lost.
		return rejected("sequence_not_newer")
	}
	return err
}

// reportWriteRejection names the write_machine_report condition that refused
// the report, from the stored report it conflicted with. A refusal it cannot
// attribute, such as a changed enrollment, is write_refused.
func reportWriteRejection(m Machine, previous, report Report) error {
	ordering := previous.CredentialVersion == m.CredentialVersion && previous.Sequence >= report.Sequence
	if report.Component != "runner" && ordering {
		return ErrReportOrder
	}
	switch {
	case previous.CredentialVersion > m.CredentialVersion:
		return rejected("credential_behind")
	case previous.Generation > report.Generation:
		return rejected("generation_behind")
	case report.Component == "runner" && appsGeneration(previous) > appsGeneration(report):
		return rejected("apps_generation_behind")
	case report.Component == "runner" && appsGeneration(previous) == appsGeneration(report) && appsDigest(previous) != appsDigest(report):
		return rejected("apps_digest_changed")
	case ordering:
		return rejected("sequence_not_newer")
	}
	return rejected("write_refused")
}

func appsGeneration(r Report) int64 {
	if r.Apps == nil {
		return 0
	}
	return r.Apps.DesiredGeneration
}

func appsDigest(r Report) string {
	if r.Apps == nil {
		return ""
	}
	return r.Apps.DesiredDigest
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
	return drainEvidenceProblem(m, state, report, now) == ""
}

// drainEvidenceProblem names the first check a drained report fails as proof
// of the current drain, or returns "" when it proves it.
func drainEvidenceProblem(m Machine, state State, report Report, now time.Time) string {
	e := report.Evidence
	switch {
	case !report.Drained:
		return "not_drained"
	case e == nil:
		return "drain_evidence_missing"
	case !state.DrainRequested:
		return "drain_not_requested"
	case report.Generation != state.Generation:
		return "drain_generation_mismatch"
	case e.Target != DrainTarget(m.NodeID, state):
		return "drain_target_mismatch"
	case e.WithdrawalID == "" || len(e.WithdrawalID) > 64:
		return "drain_withdrawal_invalid"
	case e.Kind != "no_owner":
		return "drain_evidence_kind"
	case e.ObservedAt.Before(state.DrainStartedAt):
		return "drain_evidence_before_drain"
	case e.ObservedAt.After(now.Add(5 * time.Second)):
		return "drain_evidence_in_future"
	case !now.Before(e.ExpiresAt):
		return "drain_evidence_expired"
	case !e.ExpiresAt.After(e.ObservedAt) || e.ExpiresAt.Sub(e.ObservedAt) > time.Minute:
		return "drain_evidence_lifetime"
	case e.OwnerID != "" && (!artifact.HashPattern.MatchString(e.CredentialFingerprint) || e.MutationSequence == nil):
		return "drain_owner_unproven"
	}
	return ""
}
