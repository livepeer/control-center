package machineconfig

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/runtime/onchain"
	"github.com/livepeer/control-center/schema"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"
)

type Config struct {
	IngressPublicKeys []byte
	APIURL            string
	Connector         ConnectorConfig
	DrainTimeout      *time.Duration
	StatusTTL         time.Duration
	RuntimeImage      string
	RuntimeDigest     string
	NodeDrainTimeout  *time.Duration
	NodeImage         string
	K3sRelease        string
	K3sUpgradeImage   string
	StopSignals       bool
	// StagedRollout keeps machines on their published workload until an
	// administrator admits them to a newer one.
	StagedRollout    bool
	Telemetry        bool
	TelemetryAppLogs bool
	TelemetryMaxBody int64
}

type Dependencies struct {
	Onchain  func(context.Context, Machine) (onchain.Config, error)
	DB       *sql.DB
	Logger   *slog.Logger
	Exposure func(json.RawMessage) (*Exposure, error)
	Build    func(Desired) ([]byte, string, error)
	Report   func(context.Context, Machine, string) (Report, time.Time, error)
	// LatestHost reads what the last report from the current or an earlier
	// credential says about the host; see Store.LatestHost.
	LatestHost func(context.Context, Machine) (HostReport, error)
}

type Manager struct {
	config Config
	store  Store
	deps   Dependencies
}

func New(config Config, deps Dependencies) *Manager {
	if config.StatusTTL == 0 {
		config.StatusTTL = 2 * time.Minute
	}
	if deps.Build == nil {
		deps.Build = Build
	}
	store := Store{deps.DB}
	if deps.LatestHost == nil {
		deps.LatestHost = store.LatestHost
	}
	if deps.Report == nil {
		deps.Report = store.Report
	}
	return &Manager{config: config, store: store, deps: deps}
}

// Observation is what a machine's desired configuration reads beyond its
// state: the onchain configuration and the latest runtime report.
type Observation struct {
	Onchain      onchain.Config
	OnchainError error
	Report       Report
	ReportAt     time.Time
	// ReportError is the report read's error; sql.ErrNoRows means no report.
	ReportError error
	// Previous is, when the current credential had not reported, what the
	// last report from it or an earlier one says about the host.
	Previous HostReport
}

// Observe reads a machine's Observation. The reads share the caller's
// deadline: they used to have their own 2s limit, which waiting for a pooled
// connection could use up before the query ran.
func (s *Manager) Observe(ctx context.Context, m Machine) Observation {
	o := Observation{Onchain: onchain.Offchain(), ReportError: sql.ErrNoRows}
	if s.deps.Onchain != nil {
		o.Onchain, o.OnchainError = s.deps.Onchain(ctx, m)
	}
	// GPU workloads follow the report's host features whatever the settings.
	if s.store.DB != nil && (o.Onchain.Onchain() || !m.Terminal) {
		o.Report, o.ReportAt, o.ReportError = s.deps.Report(ctx, m, "runtime")
		if errors.Is(o.ReportError, sql.ErrNoRows) && !m.Terminal && m.CredentialVersion > 1 {
			var err error
			o.Previous, err = s.deps.LatestHost(ctx, m)
			if errors.Is(err, ErrUnreadableReport) {
				// It names no host features; the new credential's report replaces it.
				if s.deps.Logger != nil {
					s.deps.Logger.Warn("previous credential's report is unreadable", "node_id", m.NodeID, "error", err)
				}
			} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
				o.ReportError = err
			}
		}
	}
	return o
}

// Desired observes a machine and renders its configuration.
func (s *Manager) Desired(ctx context.Context, m Machine, state State, exposure *Exposure) Desired {
	return s.Render(m, state, exposure, s.Observe(ctx, m))
}

// Observer reuses one Observation while the machine stays the same, so one
// reconciliation reads the onchain configuration and report only once.
type Observer struct {
	manager     *Manager
	machine     Machine
	observation Observation
	loaded      bool
}

func (s *Manager) Observer() *Observer { return &Observer{manager: s} }

// Reset makes the next Desired read again. Call it after loading a newer
// revision: a settings change fences the revision, so settings read before
// that load must not be published under it.
func (o *Observer) Reset() { o.loaded = false }

func (o *Observer) Desired(ctx context.Context, m Machine, state State, exposure *Exposure) Desired {
	if !o.loaded || o.machine != m {
		o.machine, o.observation, o.loaded = m, o.manager.Observe(ctx, m), true
	}
	return o.manager.Render(m, state, exposure, o.observation)
}

// Render builds a machine's desired configuration from an Observation without
// reading the database.
func (s *Manager) Render(m Machine, state State, exposure *Exposure, o Observation) Desired {
	connector := s.config.Connector
	connector.Image = state.ConnectorImage
	if s.config.Connector.Image != "" {
		connector.Image = s.config.Connector.Image
	}
	p := o.Onchain
	d := Desired{IngressPublicKeys: s.config.IngressPublicKeys, Onchain: p, OnchainError: o.OnchainError, Machine: m, State: state, Exposure: exposure, Connector: connector, ControlAPIURL: s.config.APIURL, RuntimeImage: s.config.RuntimeImage, NodeImage: s.config.NodeImage, NodeDrainTimeout: s.config.NodeDrainTimeout, StopSignals: s.config.StopSignals, DrainTimeout: s.drainTimeout(),
		TelemetryEnabled: s.config.Telemetry, TelemetryAppLogs: s.config.TelemetryAppLogs, TelemetryMaxBody: s.config.TelemetryMaxBody}
	r, at, e := o.Report, o.ReportAt, o.ReportError
	if !m.Terminal && s.config.K3sRelease != "" {
		d.HostUpgrade = ValidConnectorImage(d.RuntimeImage) && strings.HasSuffix(d.RuntimeImage, "@"+s.config.RuntimeDigest)
		d.K3sUpgradeImage = s.config.K3sUpgradeImage
		_, validK3sVersion := k3sVersionParts(r.K3sVersion)
		if e == nil && validK3sVersion && !r.ClockUncertain &&
			time.Since(ObservationTime(r, at)) <= s.config.StatusTTL {
			d.K3sObserved = true
			d.K3sVersion, d.K3sUpgrade = planK3sVersion(
				r.K3sVersion, s.config.K3sRelease, state.K3sUpgradeTarget, d.HostUpgrade,
			)
		}
		d.HostReceiptKey = acceptedHostReceipt(d, r.Software, state.HostReceiptKey)
		if d.K3sObserved && d.HostUpgrade {
			d.HostRepairKey = hostRepairKey(d, r)
			d.HostInvalidated = hostInvalidated(r.Software, state.HostReceiptKey)
		}
	}
	// The latest report decides capability regardless of age: host features
	// change only when bootstrap reruns, not when a machine goes offline.
	d.TelemetryCapable = e == nil && TelemetryCapable(r.Software)
	// A credential refresh keeps the GPU workloads until the new credential
	// reports. Telemetry agents restart with the credential anyway. A driver
	// that gVisor does not support withholds them: GPU sandboxes cannot start.
	previous := Report{Software: o.Previous.Software, GPUs: o.Previous.GPUs}
	d.GPUCapable = e == nil && GPUCapable(r.Software) && !GPUWorkloadsWithheld(r) ||
		errors.Is(e, sql.ErrNoRows) && GPUCapable(previous.Software) && !GPUWorkloadsWithheld(previous)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		d.ReportError = e
	}
	if p.Onchain() && s.store.DB != nil {
		// A draining machine is ready once it runs its target. A waiting one
		// serves the workload that it is held on.
		target := d
		if !state.Waiting() {
			target.State.HeldOrchestrator, target.State.HeldUpgradePlan = "", ""
		}
		d.OnchainReady = e == nil && !r.ClockUncertain && time.Since(ObservationTime(r, at)) <= s.config.StatusTTL && r.Ready && r.Onchain != nil && r.Onchain.Ready && r.Onchain.Applied && r.Onchain.Generation == effectiveOnchain(target).Generation && r.ConfigDigest == Digest(target)
	}
	return d
}
func (s *Manager) drainTimeout() time.Duration {
	if s.config.DrainTimeout == nil {
		return nodeDrainTimeout(s.config.NodeDrainTimeout) + 10*time.Minute
	}
	return *s.config.DrainTimeout
}

func (s *Manager) Reconcile(ctx context.Context) error {
	rows, err := s.store.DB.QueryContext(ctx, `SELECT node_id,install_dir,k3s_version,credential_version,retired_at IS NOT NULL FROM lpcc.enrollments ORDER BY node_id`)
	if err != nil {
		return err
	}
	var machines []Machine
	for rows.Next() {
		var m Machine
		if err = rows.Scan(&m.NodeID, &m.InstallDir, &m.K3sVersion, &m.CredentialVersion, &m.Terminal); err != nil {
			rows.Close()
			return err
		}
		machines = append(machines, m)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	return reconcileEach(ctx, machines, machineReconcileTimeout, machineReconcileWorkers, s.reconcile, s.deps.Logger)
}

// machineReconcileTimeout bounds one machine's reconciliation. A pass shares no
// deadline, so slow database round trips or row locks on one machine cannot
// keep the machines after it from ever being reconciled.
const machineReconcileTimeout = 30 * time.Second

// machineReconcileWorkers bounds how many machines reconcile at once. A pass
// over the fleet one machine at a time took 10-12 minutes on prod. Each worker
// uses one database connection at a time, and the pool is shared with machine
// reports and the tunnel workers.
const machineReconcileWorkers = 4

// PartialError is a pass that went over the fleet but failed for some machines.
type PartialError struct {
	Failed, Machines int
	Last             error
}

func (e *PartialError) Error() string {
	return fmt.Sprintf("%d of %d machines failed: %v", e.Failed, e.Machines, e.Last)
}
func (e *PartialError) Unwrap() error { return e.Last }

func reconcileEach(ctx context.Context, machines []Machine, timeout time.Duration, workers int, reconcile func(context.Context, Machine) error, logger *slog.Logger) error {
	failures := make([]error, len(machines))
	var group errgroup.Group
	group.SetLimit(workers)
	for i, m := range machines {
		if ctx.Err() != nil {
			break
		}
		group.Go(func() error {
			if ctx.Err() != nil {
				return nil // Shut down while queued for a worker.
			}
			machineCtx, cancel := context.WithTimeout(ctx, timeout)
			err := reconcile(machineCtx, m)
			cancel()
			if err == nil || errors.Is(err, ErrFenced) || ctx.Err() != nil {
				return nil
			}
			logger.Error("machine configuration reconciliation failed", "node_id", m.NodeID, "error", err)
			failures[i] = err
			return nil
		})
	}
	_ = group.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Retired machines have nothing left to compare, so they do not count as
	// success.
	var failed int
	var last error
	allFailed := true
	for i, err := range failures {
		if err != nil {
			failed++
			last = err
		}
		if !machines[i].Terminal {
			allFailed = allFailed && err != nil
		}
	}
	if failed > 0 && allFailed {
		return fmt.Errorf("%d of %d machines failed, among them every enrolled one: %w", failed, len(machines), last)
	}
	if failed > 0 {
		return &PartialError{Failed: failed, Machines: len(machines), Last: last}
	}
	return nil
}

func (s *Manager) reconcile(ctx context.Context, m Machine) error {
	record, err := s.store.Load(ctx, m.NodeID)
	observer := s.Observer()
	var lease *Lease
	defer func() {
		if lease != nil {
			lease.Release(ctx)
		}
	}()
	if errors.Is(err, sql.ErrNoRows) {
		lease, err = s.store.Claim(ctx, m, nil, false)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return step("claim", err)
		}
		record = lease.Record
	} else if err != nil {
		return step("load", err)
	}
	m.CredentialVersion = record.CredentialVersion
	m.Terminal = record.Terminal
	before := record.State
	s.connectorSettings(m, &record)
	exposure, remove, err := s.planManagement(ctx, m, &record, observer)
	if err != nil {
		return step("plan", err)
	}
	if lease == nil && (record.State != before || remove) {
		lease, err = s.store.Claim(ctx, m, nil, false)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return step("claim", err)
		}
		record = lease.Record
		m = lease.Machine
		observer.Reset() // The claim loaded the current revision; read under it.
		before = record.State
		s.connectorSettings(m, &record)
		exposure, remove, err = s.planManagement(ctx, m, &record, observer)
		if err != nil {
			return step("plan", err)
		}
	}
	if lease != nil {
		lease.State = record.State
		if remove {
			removed, e := s.finishRemoval(ctx, lease)
			if e != nil {
				return step("remove", e)
			}
			if removed {
				m.Terminal = true
				lease.Record, e = s.store.Load(ctx, m.NodeID)
				if e != nil {
					return step("load", e)
				}
				lease.State.Lifecycle = "removed"
			}
		}
		if lease.State != before && !m.Terminal {
			if err = lease.Save(ctx); err != nil {
				return step("save", err)
			}
		}
		record = lease.Record
		// Rendering and publication use the revision fence, not the provider lease.
		lease.Release(ctx)
		lease = nil
	}
	// An enrolled machine with no assignments still needs an authoritative empty intent.
	// Reserve its first generation before delivery, so the first edit advances beyond it.
	var revision int64
	err = s.store.DB.QueryRowContext(ctx, `UPDATE lpcc.machine_states SET apps_generation=1,revision=revision+1 WHERE node_id=$1 AND revision=$2 AND apps_generation=0 AND EXISTS(SELECT FROM lpcc.enrollments WHERE node_id=$1 AND credential_version=$3) RETURNING revision`, m.NodeID, record.Revision, m.CredentialVersion).Scan(&revision)
	if err == nil {
		record.Revision = revision
	} else if !errors.Is(err, sql.ErrNoRows) {
		return step("reserve apps generation", err)
	}
	desired := observer.Desired(ctx, m, record.State, exposure)
	// Telemetry, host updates and GPU workloads follow the report, so a failed
	// read keeps what was published (see Desired.ReportError).
	if desired.ReportError != nil && !m.Terminal {
		s.deps.Logger.Warn("keeping previous configuration", "node_id", m.NodeID, "reason", "report_unavailable", "error", desired.ReportError)
		return nil
	}
	err = s.store.DB.QueryRowContext(ctx, `SELECT managed,encryption_ready FROM lpcc.secret_machines WHERE node_id=$1`, m.NodeID).Scan(&desired.ManagedSecrets, &desired.SecretsEncryptionReady)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return step("read secrets", err)
	}
	desired.Apps, err = machineapps.Snapshot(ctx, s.store.DB, m.NodeID)
	s.prepareApps(ctx, &desired, err)
	if err = s.fenceAppRepair(ctx, &desired, &record.Revision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return step("fence apps", err)
	}
	data, digest, err := s.deps.Build(desired)
	if err != nil {
		s.deps.Logger.Error("keeping previous configuration", "node_id", m.NodeID, "reason", "generation_failed", "error", err)
		_, _ = s.store.DB.ExecContext(ctx, `UPDATE lpcc.machine_states SET apps_error='generation_failed' WHERE node_id=$1 AND revision=$2`, m.NodeID, record.Revision)
		return nil
	}
	return step("publish", s.publish(ctx, m, record.Revision, data, digest, desired.Apps, desired.AppsError))
}

// step names the reconciliation step an error came from, so a deadline in the
// logs says where the time went.
func step(name string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", name, err)
}

func (s *Manager) planManagement(ctx context.Context, m Machine, record *Record, observer *Observer) (*Exposure, bool, error) {
	before := record.State
	exposure, remove, err := s.plan(ctx, m, record, observer)
	if err == nil {
		return exposure, remove, err
	}
	// Lifecycle observations can hold a disruptive target, but cannot veto delivery
	// of a management repair. Reuse the last delivered workload and route identity.
	old, readErr := s.applied(ctx, m)
	if readErr != nil {
		return nil, false, err
	}
	record.State = before
	old.hold(&record.State)
	record.RolloutReason = "lifecycle_observation_failed"
	if old.IngressDigest != "" {
		exposure = &Exposure{IngressVersion: old.IngressVersion, TunnelID: old.TunnelID, ServiceURL: old.ServiceURL, ProxyURLTemplate: old.ProxyURLTemplate, DiscoveryURL: old.DiscoveryURL, IngressDigest: old.IngressDigest, CredentialGeneration: old.TokenGeneration, ProviderVersion: old.ProviderVersion}
	} else {
		exposure = nil
	}
	return exposure, false, nil
}

// Plan from a snapshot first. Mutations are re-planned under a current lease.
func (s *Manager) plan(ctx context.Context, m Machine, record *Record, observer *Observer) (*Exposure, bool, error) {
	var exposure *Exposure
	var err error
	if s.deps.Exposure != nil {
		exposure, err = s.deps.Exposure(record.Routing)
		if err != nil {
			return nil, false, err
		}
	}
	if m.Terminal {
		return exposure, false, nil
	}
	if (record.Lifecycle == "draining" || record.Target != "") && record.HeldOrchestrator == "" {
		old, e := s.applied(ctx, m)
		if e != nil {
			return nil, false, e
		}
		old.hold(&record.State)
	}
	if record.Lifecycle == "draining" {
		done, e := s.removalComplete(ctx, m, &record.State)
		return exposure, done, e
	}
	if record.Target == "" {
		_, err = s.Gate(ctx, m, &record.State, observer.Desired(ctx, m, record.State, exposure))
	}
	return exposure, false, err
}

// Publish skips an unchanged snapshot. Pending writes serialize enrollment and
// artifact changes before rechecking the shared rollout/provider revision.
func (s *Manager) publish(ctx context.Context, m Machine, revision int64, data []byte, digest string, apps *schema.AppAssignmentSetV1, appsError string) error {
	if !m.Terminal {
		current, err := s.publicationCurrent(ctx, m, revision, digest, apps, appsError)
		if err != nil || current {
			return err
		}
	}
	tx, err := s.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var present int
	if m.Terminal {
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM lpcc.enrollments WHERE node_id=$1 AND credential_version=$2 AND retired_at IS NOT NULL FOR UPDATE`, m.NodeID, m.CredentialVersion).Scan(&present)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM lpcc.machines WHERE node_id=$1 AND credential_version=$2 FOR UPDATE`, m.NodeID, m.CredentialVersion).Scan(&present)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !m.Terminal {
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM lpcc.machine_configs WHERE node_id=$1 FOR UPDATE`, m.NodeID).Scan(&present)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM lpcc.machine_states WHERE node_id=$1 FOR SHARE`, m.NodeID).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if current != revision {
		return nil
	}
	if m.Terminal {
		result, e := tx.ExecContext(ctx, `UPDATE lpcc.enrollments SET terminal_bundle=$2,terminal_sha256=$3 WHERE node_id=$1 AND terminal_bundle IS NULL`, m.NodeID, data, digest)
		if e != nil {
			return e
		}
		n, _ := result.RowsAffected()
		if n == 0 {
			return nil
		}
	} else if _, err = tx.ExecContext(ctx, `INSERT INTO lpcc.machine_configs(node_id,bundle,sha256) VALUES($1,$2,$3) ON CONFLICT(node_id) DO UPDATE SET bundle=EXCLUDED.bundle,sha256=EXCLUDED.sha256,generated_at=now() WHERE lpcc.machine_configs.sha256<>EXCLUDED.sha256`, m.NodeID, data, digest); err != nil {
		return err
	}
	if err = machineapps.RecordDelivery(ctx, tx, apps, digest, m.Terminal); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE lpcc.machine_states SET apps_error=NULLIF($2,'') WHERE node_id=$1 AND apps_error IS DISTINCT FROM NULLIF($2,'')`, m.NodeID, appsError); err != nil {
		return err
	}
	return tx.Commit()
}

// Check the whole publication in one snapshot so an unchanged pass needs
// neither the machine-row lock nor the bundle-row lock.
func (s *Manager) publicationCurrent(ctx context.Context, m Machine, revision int64, digest string, apps *schema.AppAssignmentSetV1, appsError string) (bool, error) {
	var appsDigest string
	if apps != nil {
		raw, err := schema.CanonicalAssignmentSet(*apps)
		if err != nil {
			// Let publication validate the assignment after checking the revision.
			return false, nil
		}
		appsDigest = schema.Digest(raw)
	}
	var current bool
	err := s.store.DB.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT FROM lpcc.machines m JOIN lpcc.machine_states s USING(node_id) JOIN lpcc.machine_configs c USING(node_id)
 WHERE m.node_id=$1 AND m.credential_version=$2 AND s.revision=$3 AND c.sha256=$4
 AND s.apps_error IS NOT DISTINCT FROM NULLIF($5,'')
 AND ($6='' OR EXISTS(SELECT FROM lpcc.machine_app_deliveries d
  WHERE d.node_id=m.node_id AND d.apps_digest=$6 AND d.bundle_sha256=c.sha256)))`,
		m.NodeID, m.CredentialVersion, revision, digest, appsError, appsDigest).Scan(&current)
	return current, err
}
