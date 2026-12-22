package machineconfig

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/livepeer/control-center/runtime/contract"
)

var ErrFenced = errors.New("machine lease or generation superseded")

// Record keeps provider state separate from rollout state under one revision.
type Record struct {
	State
	Routing           json.RawMessage
	Revision          int64
	CredentialVersion int64
	Terminal          bool
}

type Store struct{ DB *sql.DB }

func (s Store) Load(ctx context.Context, node string) (Record, error) {
	var r Record
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `SELECT s.rollout,s.state,s.revision,e.credential_version,e.retired_at IS NOT NULL FROM lpcc.machine_states s JOIN lpcc.enrollments e USING(node_id) WHERE s.node_id=$1`, node).Scan(&raw, &r.Routing, &r.Revision, &r.CredentialVersion, &r.Terminal)
	if err == nil {
		err = json.Unmarshal(raw, &r.State)
	}
	return r, err
}

// Lease serializes configuration and provider transitions for one enrollment.
type Lease struct {
	Record
	Machine Machine
	ID      string
	store   Store
}

func (s Store) Claim(ctx context.Context, m Machine, initial json.RawMessage, due bool) (*Lease, error) {
	if len(initial) == 0 {
		initial = json.RawMessage(`{}`)
	}
	state, _ := json.Marshal(InitialState(m.Terminal))
	insert := `INSERT INTO lpcc.machine_states(node_id,state,rollout) SELECT $1,$2,$3 FROM lpcc.machines WHERE node_id=$1 FOR KEY SHARE ON CONFLICT DO NOTHING`
	if m.Terminal {
		insert = `INSERT INTO lpcc.machine_states(node_id,state,rollout) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`
	}
	if _, err := s.DB.ExecContext(ctx, insert, m.NodeID, initial, string(state)); err != nil {
		return nil, err
	}
	l := &Lease{Machine: m, ID: uuid.New().String(), store: s}
	var raw []byte
	err := s.DB.QueryRowContext(ctx, `UPDATE lpcc.machine_states SET lease_id=$2,lease_until=now()+interval '90 seconds' WHERE node_id=$1 AND (NOT $3 OR next_attempt_at<=now()) AND (lease_until IS NULL OR lease_until<now()) RETURNING rollout,state,revision`, m.NodeID, l.ID, due).Scan(&raw, &l.Routing, &l.Revision)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &l.State); err != nil {
		l.Release(ctx)
		return nil, err
	}
	err = s.DB.QueryRowContext(ctx, `SELECT retired_at IS NOT NULL,credential_version FROM lpcc.enrollments WHERE node_id=$1`, m.NodeID).Scan(&l.Machine.Terminal, &l.Machine.CredentialVersion)
	if err != nil {
		l.Release(ctx)
		return nil, err
	}
	l.Record.CredentialVersion = l.Machine.CredentialVersion
	l.Record.Terminal = l.Machine.Terminal
	return l, nil
}

// Write permits a provider to bind its resource and credential in the same
// transaction as the fenced state update. Apply the returned revision on commit.
func (l *Lease) Write(ctx context.Context, tx *sql.Tx, state State, routing json.RawMessage, active bool) (int64, error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return 0, err
	}
	query := `UPDATE lpcc.machine_states SET state=$3,rollout=$5,revision=revision+1,lease_until=now()+interval '90 seconds',
 next_attempt_at=CASE WHEN failures=0 AND ((rollout->'generation',rollout->'approved_config_digest')
 IS DISTINCT FROM ($5::jsonb->'generation',$5::jsonb->'approved_config_digest')
 OR rollout->>'applying_config_digest'=$5::jsonb->>'approved_config_digest' AND NOT ($5::jsonb ? 'applying_config_digest'))
 THEN LEAST(next_attempt_at,now()) ELSE next_attempt_at END
 WHERE node_id=$1 AND lease_id=$2 AND revision=$4 AND lease_until>now() AND (NOT $6 OR rollout->>'lifecycle'='active') AND EXISTS(SELECT FROM lpcc.enrollments e WHERE e.node_id=$1 AND e.credential_version=$7) RETURNING revision`
	args := []any{l.Machine.NodeID, l.ID, routing, l.Revision, string(raw), active, l.Machine.CredentialVersion}
	var row *sql.Row
	if tx == nil {
		row = l.store.DB.QueryRowContext(ctx, query, args...)
	} else {
		row = tx.QueryRowContext(ctx, query, args...)
	}
	var revision int64
	err = row.Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrFenced
	}
	return revision, err
}

func (l *Lease) Save(ctx context.Context) error {
	revision, err := l.Write(ctx, nil, l.State, l.Routing, false)
	if err == nil {
		l.Revision = revision
	}
	return err
}

func (l *Lease) Release(ctx context.Context) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	_, _ = l.store.DB.ExecContext(cleanup, `UPDATE lpcc.machine_states SET lease_id=NULL,lease_until=NULL WHERE node_id=$1 AND lease_id=$2`, l.Machine.NodeID, l.ID)
}

func (l *Lease) Finish(ctx context.Context, failed bool, delay, jitter time.Duration, retryAt *time.Time) {
	_, _ = l.store.DB.ExecContext(ctx, `UPDATE lpcc.machine_states SET lease_id=NULL,lease_until=NULL,
 failures=CASE WHEN revision<>$6 THEN failures WHEN $3 THEN LEAST(failures+1,8) ELSE 0 END,
 next_attempt_at=CASE WHEN revision<>$6 THEN next_attempt_at WHEN NOT $3 THEN COALESCE($7::timestamptz,now()+make_interval(secs=>$4+random()*$5))
 ELSE GREATEST($7::timestamptz,now()+make_interval(secs=>LEAST(300,5*power(2,LEAST(failures,6)))+random())) END
 WHERE node_id=$1 AND lease_id=$2`, l.Machine.NodeID, l.ID, failed, delay.Seconds(), jitter.Seconds(), l.Revision, retryAt)
}

// HostReport is what a runtime report says about the host: its software,
// including host features, and its GPUs.
type HostReport struct {
	Software []contract.SoftwareIdentity `json:"software"`
	GPUs     *contract.GPUs              `json:"gpus"`
}

// LatestHost returns what the machine's runtime report from the current or an
// earlier credential says about the host. Host features and the driver stay
// with the host across credential refreshes, which cannot change them, so
// until the new credential reports, the last report still describes them.
// The current credential's report counts too, since it can arrive after
// Report found none. Re-enrollment creates a new machine.
func (s Store) LatestHost(ctx context.Context, m Machine) (HostReport, error) {
	var raw []byte
	var host HostReport
	err := s.DB.QueryRowContext(ctx, `SELECT jsonb_build_object('software',COALESCE(r->'software','[]'::jsonb),'gpus',r->'gpus') FROM (SELECT report || COALESCE(observation,'{}'::jsonb) AS r FROM lpcc.machine_reports WHERE node_id=$1 AND component='runtime' AND credential_version<=$2) latest`, m.NodeID, m.CredentialVersion).Scan(&raw)
	if err != nil {
		return host, err
	}
	var parts struct {
		Software json.RawMessage `json:"software"`
		GPUs     json.RawMessage `json:"gpus"`
	}
	if err = json.Unmarshal(raw, &parts); err == nil {
		err = json.Unmarshal(parts.Software, &host.Software)
	}
	if err != nil {
		return HostReport{}, fmt.Errorf("%w: %v", ErrUnreadableReport, err)
	}
	// An unreadable inventory only leaves the driver unknown.
	if json.Unmarshal(parts.GPUs, &host.GPUs) != nil {
		host.GPUs = nil
	}
	return host, nil
}

// ErrUnreadableReport is a report row whose host details this API cannot
// decode.
var ErrUnreadableReport = errors.New("unreadable report")

func (s Store) Report(ctx context.Context, m Machine, component string) (Report, time.Time, error) {
	var r Report
	var raw []byte
	var at time.Time
	err := s.DB.QueryRowContext(ctx, `SELECT report || COALESCE(observation,'{}'::jsonb),received_at FROM lpcc.machine_reports WHERE node_id=$1 AND component=$2 AND credential_version=$3`, m.NodeID, component, m.CredentialVersion).Scan(&raw, &at)
	if err == nil {
		err = json.Unmarshal(raw, &r)
		at = ObservationTime(r, at)
		if component == "connector" && (r.ConnectorObservedAt.IsZero() || !time.Now().Before(r.ConnectorExpiresAt)) {
			at = time.Time{}
		}
	}
	return r, at, err
}
