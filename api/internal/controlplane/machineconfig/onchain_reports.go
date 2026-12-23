package machineconfig

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
	"uuid"
)

type preparedOnchainReport struct {
	bundleSHA          string
	attemptedGrantLock bool
	issuedSequence     sql.NullInt64
	needsReady         bool
}

// Read the bundle and wait for the reported grant before locking the machine.
func prepareOnchainReport(ctx context.Context, tx *sql.Tx, m Machine, r Report) (preparedOnchainReport, error) {
	var prepared preparedOnchainReport
	p := r.Onchain
	if p == nil {
		return prepared, nil
	}
	if m.Terminal || r.Component != "runtime" || (p.Mode != "onchain" && p.Mode != "offchain") || p.Generation < 0 || len(p.PodUID) > 128 || (p.Handoff != "healthy" && p.Handoff != "degraded" && p.Handoff != "unverified") {
		return prepared, rejected("onchain_observation")
	}
	if !p.Applied {
		return prepared, nil
	}

	// An already recorded sequence can only succeed as an exact retry.
	var recorded bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM lpcc.machine_reports WHERE node_id=$1 AND component=$2
 AND credential_version=$3 AND COALESCE((observation->>'sequence')::numeric,(report->>'sequence')::numeric) >= $4::numeric)`,
		m.NodeID, r.Component, m.CredentialVersion, strconv.FormatUint(r.Sequence, 10)).Scan(&recorded)
	if err != nil {
		return prepared, err
	}
	if recorded {
		return prepared, rejected("onchain_sequence_recorded")
	}

	var bundle []byte
	if err = tx.QueryRowContext(ctx, `SELECT bundle,sha256 FROM lpcc.machine_configs WHERE node_id=$1`, m.NodeID).Scan(&bundle, &prepared.bundleSHA); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = rejected("bundle_missing")
		}
		return prepared, err
	}
	meta, _, err := ReadApplied(bundle)
	if err != nil || meta.NodeID != m.NodeID || meta.CredentialVersion != m.CredentialVersion || meta.ConfigDigest != r.ConfigDigest || meta.Onchain.Generation != p.Generation || meta.Onchain.Mode != p.Mode || p.PodUID == "" {
		return prepared, rejected("onchain_bundle_mismatch")
	}
	if p.Mode == "onchain" {
		id, err := uuid.Parse(p.GrantID)
		if err != nil || id.String() != p.GrantID {
			return prepared, rejected("onchain_grant_id")
		}
		prepared.attemptedGrantLock = true
		err = tx.QueryRowContext(ctx, `SELECT issued_sequence,ready_at IS NULL FROM lpcc.onchain_grants
 WHERE grant_id=$1::uuid AND node_id=$2 AND onchain_generation=$3 AND config_digest=$4 AND pod_uid=$5 AND revoked_at IS NULL
 FOR NO KEY UPDATE`, p.GrantID, m.NodeID, p.Generation, r.ConfigDigest, p.PodUID).Scan(&prepared.issuedSequence, &prepared.needsReady)
		if errors.Is(err, sql.ErrNoRows) {
			err = rejected("onchain_grant_unknown")
		}
		return prepared, reportDBError(err, "onchain_grant")
	}
	return prepared, nil
}

// Apply grant changes with the normalized report in the same transaction.
func (s *Manager) acceptOnchainReport(ctx context.Context, tx *sql.Tx, m Machine, r Report, prepared preparedOnchainReport) error {
	if prepared.bundleSHA == "" {
		return nil
	}
	var present int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM lpcc.machine_configs WHERE node_id=$1 AND sha256=$2 FOR SHARE NOWAIT`, m.NodeID, prepared.bundleSHA).Scan(&present); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = rejected("bundle_changed")
		}
		return reportDBError(err, "onchain_bundle")
	}
	if r.ClockUncertain || time.Since(r.ObservedAt) > s.config.StatusTTL {
		return nil
	}
	p := r.Onchain
	if p.Ready && prepared.needsReady {
		if _, err := tx.ExecContext(ctx, `UPDATE lpcc.onchain_grants SET ready_at=now() WHERE grant_id=$1::uuid`, p.GrantID); err != nil {
			return reportDBError(err, "onchain_ready")
		}
	}
	// Keep the machine lock out of any grant or initialization wait.
	_, err := tx.ExecContext(ctx, `UPDATE lpcc.onchain_grants g SET revoked_at=now()
 FROM (SELECT grant_id FROM lpcc.onchain_grants WHERE node_id=$1 AND revoked_at IS NULL
 AND ($2::bigint IS NULL OR issued_sequence<$2) FOR NO KEY UPDATE NOWAIT) predecessor
 WHERE g.grant_id=predecessor.grant_id`, m.NodeID, prepared.issuedSequence)
	if err != nil {
		return reportDBError(err, "onchain_predecessor")
	}
	if prepared.issuedSequence.Valid && p.Ready {
		_, err = tx.ExecContext(ctx, `UPDATE lpcc.onchain_state s SET initialized=true
 FROM (SELECT fingerprint FROM lpcc.onchain_state
 WHERE fingerprint=(SELECT fingerprint FROM lpcc.enrollments WHERE node_id=$1) AND NOT initialized
 FOR NO KEY UPDATE NOWAIT) uninitialized WHERE s.fingerprint=uninitialized.fingerprint`, m.NodeID)
	}
	return reportDBError(err, "onchain_initialization")
}
