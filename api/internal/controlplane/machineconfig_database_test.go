package controlplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/api/internal/controlplane/tunnel"
	"github.com/livepeer/control-center/runtime/consumer"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/onchain"
)

func TestUnchangedRenderingAllowsProviderProgress(t *testing.T) {
	s, provider := tunnelTestServer(t)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := enroll(t, s, ownerA, strings.Repeat("2", 64))
	reportRuntime(t, s, c, "runtime", false)
	original := s.build
	s.build = func(d machineconfig.Desired) ([]byte, string, error) {
		if err := s.tunnels.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		return original(d)
	}
	for i := 0; i < 5; i++ {
		if err := s.reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(provider.resources) == 0 {
		t.Fatal("aligned provider passes made no progress during configuration rendering")
	}
}

func waitForStateLock(t *testing.T, s *Server, query string, minimum int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var blocked int
		if err := s.db.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE $1`, query).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked >= minimum {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("expected state operation did not wait on lock", query)
}

func TestCredentialRefreshSerializesWithBlockedStateWrite(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("3", 64))
	m, err := s.authenticateMachine(t.Context(), c["node_id"], c["token"], false)
	if err != nil {
		t.Fatal(err)
	}
	store := machineconfig.Store{DB: s.db}
	lease, err := store.Claim(t.Context(), configurationMachine(m), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(t.Context())
	revision := lease.Revision
	blocking, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocking.Rollback()
	if _, err = blocking.Exec(`SELECT FROM lpcc.machine_states WHERE node_id=$1 FOR UPDATE`, m.NodeID); err != nil {
		t.Fatal(err)
	}
	lease.State.ApprovedConfigDigest = "approval"
	written := make(chan error, 1)
	go func() { written <- lease.Save(t.Context()) }()
	waitForStateLock(t, s, "UPDATE lpcc.machine_states SET state=%", 1)
	jwt, _, _ := s.params.signEnrollment(ownerA, testOrchestrator(ownerA), time.Now())
	refreshed := make(chan int, 1)
	go func() {
		refreshed <- request(t, s, "POST", "/v1/nodes/"+m.NodeID+"/credentials/refresh", jwt, map[string]any{"management_proof": s.enrollmentToken(m), "fingerprint": m.Fingerprint, "install_dir": m.InstallDir, "operation_id": uuid.New().String(), "expected_credential_version": 1}).Code
	}()
	waitForStateLock(t, s, "UPDATE lpcc.machine_states SET revision=revision+1%", 1)
	if err = blocking.Rollback(); err != nil {
		t.Fatal(err)
	}
	writeErr := <-written
	if writeErr != nil && !errors.Is(writeErr, machineconfig.ErrFenced) {
		t.Fatal(writeErr)
	}
	if status := <-refreshed; status != 200 {
		t.Fatal("refresh failed", status)
	}
	current, err := store.Load(t.Context(), m.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	want := revision + 1
	if writeErr == nil {
		want++
	}
	if current.CredentialVersion != 2 || current.Revision != want {
		t.Fatal("refresh and approval did not serialize", current, writeErr)
	}
	if err = lease.Save(t.Context()); !errors.Is(err, machineconfig.ErrFenced) {
		t.Fatal("completed refresh did not fence old worker", err)
	}
}

func TestPrivateMachineRolloutAndRemoval(t *testing.T) {
	s := newTestServer(t)
	s.params.RuntimeAppDrainTimeout = 2 * time.Minute
	// Leave StatusTTL unset to cover the private draining freshness default.
	s.configs = s.newConfigurationManager()
	c := enroll(t, s, ownerA, strings.Repeat("7", 64))
	m, previous := priorMachineConfiguration(t, s, c, nil)
	var err error
	if err = s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, _, err := s.loadTunnel(t.Context(), m.NodeID)
	if err != nil || !state.DrainRequested || state.HeldOrchestrator != previous {
		t.Fatal("private replacement was not drain gated", state, err)
	}
	runtime, _ := publishedMachineConfiguration(t, s, m.NodeID)
	if want := runtime.DrainStartedAt.Add(12 * time.Minute); runtime.DrainStartedAt.IsZero() || !runtime.DrainDeadline.Equal(want) {
		t.Fatalf("machine drain deadline = %v, want %v", runtime.DrainDeadline, want)
	}
	if s.tunnels.Enabled() || state.TunnelID != "" {
		t.Fatal("private rollout acquired provider resources")
	}
	s.params.RuntimeAppDrainTimeout = 3 * time.Minute
	s.configs = s.newConfigurationManager()
	requireNoError(t, s.reconcile(t.Context()))
	updated, held := publishedMachineConfiguration(t, s, m.NodeID)
	if held != previous || updated.Generation != runtime.Generation+1 ||
		!updated.DrainStartedAt.Equal(runtime.DrainStartedAt) || !updated.DrainDeadline.Equal(runtime.DrainStartedAt.Add(13*time.Minute)) {
		t.Fatal("changing the app timeout did not preserve the in-flight drain start and fence the old target")
	}
	stale := currentReport(t, s, m.NodeID, machineconfig.Report{NodeID: m.NodeID, CredentialVersion: 1, Component: "runner", Generation: runtime.Generation, BundleFormat: contract.BundleFormat, Apps: &contract.AppStatus{Instances: []contract.InstanceStatus{}}, HTTPS: true})
	for len(s.reconcileWake) > 0 {
		<-s.reconcileWake
	}
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+m.NodeID+"/status", c["token"], stale), 200)
	if len(s.reconcileWake) != 0 {
		t.Fatal("stale report woke the fleet")
	}
	if err = s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, manifest := publishedMachineConfiguration(t, s, m.NodeID)
	if manifest != previous {
		t.Fatal("stale drain report released workload")
	}
	reportRuntime(t, s, c, "runner", true)
	if len(s.reconcileWake) != 1 {
		t.Fatal("matching drained runner did not wake reconciliation")
	}
	if err = s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, manifest = publishedMachineConfiguration(t, s, m.NodeID)
	if manifest == previous {
		t.Fatal("matching drain did not release replacement")
	}
	adminA(t, s)
	requireStatus(t, request(t, s, "DELETE", "/api/admin/machines/"+m.NodeID, "session-a", map[string]any{}), 202)
	if err = s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT count(*) FROM lpcc.machines`) != 1 {
		t.Fatal("removal accepted predecessor rollout report")
	}
	reportRuntime(t, s, c, "runner", true)
	if err = s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT count(*) FROM lpcc.machines`) != 0 || count(t, s, `SELECT count(*) FROM lpcc.enrollments WHERE terminal_bundle IS NOT NULL`) != 1 {
		t.Fatal("private removal did not publish terminal configuration")
	}
}

func TestManualForceOnlyReleasesItsPendingWorkload(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, strings.Repeat("7", 64))
	m, previous := priorMachineConfiguration(t, s, c, nil)
	path := "/api/admin/machines/" + m.NodeID + "/drain/"
	force := func(token string, generation int64, status int) {
		t.Helper()
		requireStatus(t, request(t, s, "POST", path+"force", token, map[string]int64{"generation": generation}), status)
	}
	force("session-a", 1, 409)
	pending := pendingWorkloadDrain(t, s, m.NodeID)
	force("session-b", pending.Generation, 403)
	force("session-a", pending.Generation-1, 409)
	force("session-a", pending.Generation, 202)
	force("session-a", pending.Generation, 409)
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE action='machine.drain.force' AND outcome='success'`) != 1 {
		t.Fatal("expected one audited force operation")
	}

	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat("c", 64)
	s.configs = s.newConfigurationManager()
	next := pendingWorkloadDrain(t, s, m.NodeID)
	held, heldManifest := publishedMachineConfiguration(t, s, m.NodeID)
	if next.PendingConfigDigest == pending.PendingConfigDigest || next.ApplyingConfigDigest != "" || next.ForcedDrainTarget != "" || heldManifest != previous || !held.DrainRequested {
		t.Fatal("force authorized a different workload", next.RolloutReason)
	}
	force("session-a", next.Generation, 202)
	requireNoError(t, s.reconcile(t.Context()))
	published, manifest := publishedMachineConfiguration(t, s, m.NodeID)
	if published.ConfigDigest != next.PendingConfigDigest || published.Generation != next.Generation+1 || manifest == previous || !published.DrainRequested || published.OnchainActive {
		t.Fatal("expected forced replacement in a new generation with admission closed")
	}

	// Retry cannot supersede a replacement once its bundle has been published.
	backdateWorkloadDrain(t, s, m.NodeID)
	for range 2 {
		requireStatus(t, request(t, s, "POST", path+"retry", "session-a", map[string]int64{"generation": published.Generation}), 409)
		requireNoError(t, s.reconcile(t.Context()))
	}
	reportRuntime(t, s, c, "runtime", true)
	requireNoError(t, s.reconcile(t.Context()))
	ready, _ := publishedMachineConfiguration(t, s, m.NodeID)
	if ready.DrainRequested || ready.ConfigDigest != next.PendingConfigDigest {
		t.Fatal("ready replacement did not finish the rollout")
	}
}

func useShortObservationLockTimeout(t *testing.T) {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		return
	}
	dsn, err := url.Parse(raw)
	requireNoError(t, err)
	params := dsn.Query()
	params.Set("lock_timeout", "100ms")
	dsn.RawQuery = params.Encode()
	t.Setenv("TEST_DATABASE_URL", dsn.String())
}

func reconcileWithFailedOnchainObservation(t *testing.T, s *Server) {
	t.Helper()
	ctx := t.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	requireNoError(t, err)
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `LOCK TABLE lpcc.onchain_state IN ACCESS EXCLUSIVE MODE`)
	requireNoError(t, err)
	requireNoError(t, s.configs.Reconcile(ctx))
	requireNoError(t, tx.Rollback())
}

func TestAutomaticForceAndRollback(t *testing.T) {
	useShortObservationLockTimeout(t)
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("7", 64))
	m, _ := priorMachineConfiguration(t, s, c, nil)
	requireNoError(t, s.reconcile(t.Context()))
	reportRuntime(t, s, c, "runner", true)
	requireNoError(t, s.reconcile(t.Context()))
	reportRuntime(t, s, c, "runtime", true)
	requireNoError(t, s.reconcile(t.Context()))
	original, originalManifest := publishedMachineConfiguration(t, s, m.NodeID)
	if original.DrainRequested {
		t.Fatal("original workload was not ready")
	}
	image := s.params.RuntimeNodeImage
	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat("d", 64)
	s.configs = s.newConfigurationManager()
	pending := pendingWorkloadDrain(t, s, m.NodeID)
	requireNoError(t, s.reconcile(t.Context()))
	if _, manifest := publishedMachineConfiguration(t, s, m.NodeID); manifest != originalManifest {
		t.Fatal("published the replacement before the drain deadline")
	}
	backdateWorkloadDrain(t, s, m.NodeID)
	requireNoError(t, s.reconcile(t.Context()))
	replacement, _ := publishedMachineConfiguration(t, s, m.NodeID)
	if replacement.ConfigDigest != pending.PendingConfigDigest || replacement.Generation != pending.Generation+1 || !replacement.DrainRequested {
		t.Fatal("expected forced replacement to be published with admission closed")
	}

	// A failed observation can hold the already-published replacement.
	requireNoError(t, s.reconcile(t.Context()))
	reconcileWithFailedOnchainObservation(t, s)
	state, _, err := s.loadTunnel(t.Context(), m.NodeID)
	requireNoError(t, err)
	if state.HeldOrchestrator == "" || state.ApplyingConfigDigest != replacement.ConfigDigest || state.RolloutReason != "lifecycle_observation_failed" {
		t.Fatal("expected the observation failure to hold the published replacement")
	}

	s.params.RuntimeNodeImage = image
	s.configs = s.newConfigurationManager()
	requireNoError(t, s.reconcile(t.Context()))
	draining, _ := publishedMachineConfiguration(t, s, m.NodeID)
	if draining.ConfigDigest != replacement.ConfigDigest || !draining.DrainStartedAt.After(replacement.DrainStartedAt) {
		t.Fatal("rollback must drain the published replacement with a fresh deadline")
	}
	reportRuntime(t, s, c, "runner", true)
	requireNoError(t, s.reconcile(t.Context()))
	rollback, _ := publishedMachineConfiguration(t, s, m.NodeID)
	if rollback.ConfigDigest != original.ConfigDigest || rollback.Generation <= replacement.Generation || !rollback.DrainRequested {
		t.Fatal("expected rollback to wait for readiness in a new generation")
	}
	reportRuntime(t, s, c, "runtime", true)
	requireNoError(t, s.reconcile(t.Context()))
	if restored, _ := publishedMachineConfiguration(t, s, m.NodeID); restored.DrainRequested || restored.ConfigDigest != original.ConfigDigest {
		t.Fatal("ready rollback did not restore admission")
	}
}

func TestConnectorRotationDuringForcedPublication(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("7", 64))
	node := c["node_id"]
	initial := readyTunnel(t, s, c)
	adminA(t, s)
	pending := forcePendingImageRollout(t, s, node)
	build := s.build
	var rotated atomic.Bool // Machines render on parallel workers.
	s.build = func(desired machineconfig.Desired) ([]byte, string, error) {
		if desired.NodeID == node && desired.State.ApplyingConfigDigest == pending.PendingConfigDigest && rotated.CompareAndSwap(false, true) {
			path := "/api/admin/machines/" + node + "/tunnel/rotate"
			requireStatus(t, request(t, s, "POST", path, "session-a", map[string]string{"kind": "connector"}), 202)
			requireNoError(t, s.tunnels.Reconcile(t.Context()))
		}
		return build(desired)
	}
	// Check both the stale publisher and the next worker that sees the rotation.
	for range 2 {
		requireNoError(t, s.reconcile(t.Context()))
		published, _ := publishedMachineConfiguration(t, s, node)
		if published.ConfigDigest == pending.PendingConfigDigest {
			t.Fatal("published the replacement after its force generation was superseded")
		}
	}
	state, _, err := s.loadTunnel(t.Context(), node)
	requireNoError(t, err)
	if !rotated.Load() || state.Generation <= pending.Generation+1 || state.CredentialGeneration == initial.CredentialGeneration {
		t.Fatal("expected connector rotation to advance the generation")
	}
	if state.ForcedDrainTarget != "" || state.ApplyingConfigDigest != "" || state.HeldOrchestrator == "" {
		t.Fatal("expected the old workload to stay held after rotation")
	}
}

func TestForceAcrossRetryOrObservationFailure(t *testing.T) {
	for _, action := range []string{"ordinary retry", "timeout before publication", "timeout after publication"} {
		t.Run(action, func(t *testing.T) {
			if action != "ordinary retry" {
				useShortObservationLockTimeout(t)
			}
			s, _ := tunnelTestServer(t)
			c := enroll(t, s, ownerA, strings.Repeat("9", 64))
			readyTunnel(t, s, c)
			adminA(t, s)
			node := c["node_id"]
			pending := forcePendingImageRollout(t, s, node)
			path := "/api/admin/machines/" + node + "/drain/"
			requireNoError(t, s.tunnels.Reconcile(t.Context()))
			if action == "timeout after publication" {
				for range 2 {
					requireNoError(t, s.configs.Reconcile(t.Context()))
				}
			}
			state, _, err := s.loadTunnel(t.Context(), node)
			previous, _ := publishedMachineConfiguration(t, s, node)
			published := previous.ConfigDigest == pending.PendingConfigDigest
			if err != nil || state.ApplyingConfigDigest != pending.PendingConfigDigest || published != (action == "timeout after publication") {
				t.Fatal("unexpected publication state for planned force", err)
			}

			switch action {
			case "ordinary retry":
				backdateWorkloadDrain(t, s, node)
				requireStatus(t, request(t, s, "POST", path+"retry", "session-a", map[string]int64{"generation": state.Generation}), 202)
			case "timeout before publication", "timeout after publication":
				reconcileWithFailedOnchainObservation(t, s)
				state, _, err = s.loadTunnel(t.Context(), node)
				if err != nil || state.RolloutReason != "lifecycle_observation_failed" || state.HeldOrchestrator == "" {
					t.Fatal("expected management reconcile to retain the previous workload", err)
				}
			}
			wantPaused := action != "timeout after publication"
			if !wantPaused {
				reportRuntime(t, s, c, "runtime", true)
			}
			for range 2 {
				requireNoError(t, s.reconcile(t.Context()))
			}
			runtime, _ := publishedMachineConfiguration(t, s, node)
			want := pending.PendingConfigDigest
			if action == "ordinary retry" {
				want = previous.ConfigDigest
			}
			if runtime.ConfigDigest != want || runtime.DrainRequested != wantPaused {
				t.Fatal("unexpected workload after reconciliation", runtime.ConfigDigest, runtime.DrainRequested)
			}
		})
	}
}

func TestRolloutRetriesPublicationAfterObservationFailure(t *testing.T) {
	t.Run("automatic recovery", func(t *testing.T) {
		checkRolloutPublicationAfterObservationFailure(t, false)
	})
	t.Run("administrator restarts drain", func(t *testing.T) {
		checkRolloutPublicationAfterObservationFailure(t, true)
	})
}

func checkRolloutPublicationAfterObservationFailure(t *testing.T, retryDrain bool) {
	useShortObservationLockTimeout(t)
	ctx := t.Context()
	s, _, c := onchainMachine(t)
	node := c["node_id"]
	reportOnchainReady(t, s, c)
	requireNoError(t, s.reconcile(ctx))
	previous, previousManifest := publishedMachineConfiguration(t, s, node)
	if !previous.OnchainActive {
		t.Fatal("predecessor did not open admission")
	}

	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat("d", 64)
	s.configs = s.newConfigurationManager()
	pending := pendingWorkloadDrain(t, s, node)
	reportRuntime(t, s, c, "runner", true)

	// Stop the first publication after reconciliation records the completed drain.
	build := s.build
	s.build = func(desired machineconfig.Desired) ([]byte, string, error) {
		if desired.State.ApplyingConfigDigest == pending.PendingConfigDigest {
			return nil, "", errors.New("publication interrupted")
		}
		return build(desired)
	}
	requireNoError(t, s.configs.Reconcile(ctx))
	s.build = build
	store := machineconfig.Store{DB: s.db}
	applying, err := store.Load(ctx, node)
	requireNoError(t, err)
	before, manifest := publishedMachineConfiguration(t, s, node)
	if applying.ApplyingConfigDigest != pending.PendingConfigDigest || applying.HeldOrchestrator != "" ||
		before.ConfigDigest != previous.ConfigDigest || manifest != previousManifest {
		t.Fatal("expected the target to be recorded as applying before publication")
	}

	reconcileWithFailedOnchainObservation(t, s)

	held, err := store.Load(ctx, node)
	requireNoError(t, err)
	before, manifest = publishedMachineConfiguration(t, s, node)
	if held.ApplyingConfigDigest != pending.PendingConfigDigest || held.HeldOrchestrator != previousManifest ||
		held.HeldUpgradePlan == "" || held.RolloutReason != "lifecycle_observation_failed" ||
		before.ConfigDigest != previous.ConfigDigest || manifest != previousManifest || !before.DrainRequested || before.OnchainActive {
		t.Fatal("expected the observation failure to restore the predecessor hold with admission closed")
	}

	generation, drainStartedAt := pending.Generation, pending.DrainStartedAt
	if retryDrain {
		adminA(t, s)
		backdateWorkloadDrain(t, s, node)
		path := "/api/admin/machines/" + node + "/drain/retry"
		requireStatus(t, request(t, s, "POST", path, "session-a", map[string]int64{"generation": generation}), 202)
		requireNoError(t, s.configs.Reconcile(ctx))
		retry, manifest := publishedMachineConfiguration(t, s, node)
		if retry.ConfigDigest != previous.ConfigDigest || manifest != previousManifest || retry.Generation != generation+1 ||
			!retry.DrainStartedAt.After(drainStartedAt) || !retry.DrainRequested || retry.OnchainActive {
			t.Fatal("expected the predecessor to remain published until the new drain completes")
		}
		generation, drainStartedAt = retry.Generation, retry.DrainStartedAt
		reportRuntime(t, s, c, "runner", true)
	}

	requireNoError(t, s.configs.Reconcile(ctx))
	replacement, manifest := publishedMachineConfiguration(t, s, node)
	if replacement.ConfigDigest != pending.PendingConfigDigest || !strings.Contains(manifest, s.params.RuntimeNodeImage) ||
		replacement.Generation != generation || !replacement.DrainStartedAt.Equal(drainStartedAt) ||
		!replacement.DrainRequested || replacement.OnchainActive {
		t.Fatal("expected the replacement to publish in the same drain with admission closed")
	}

	grant := onchainGrant(t, s, c, consumer.Launch{
		PodName: "orchestrator-replacement", PodUID: "replacement-pod",
		LaunchID: strings.Repeat("c", 32), ProcessID: strings.Repeat("d", 64),
	})
	report := currentReport(t, s, node, machineconfig.Report{
		NodeID: node, CredentialVersion: replacement.CredentialVersion, Component: "runtime",
		Generation: replacement.Generation, ConfigDigest: replacement.ConfigDigest,
		K3sVersion: replacement.UpgradeVersion, Ready: true, Reason: "ready",
		Onchain: &onchain.Observation{
			Generation: replacement.Onchain.Generation, Mode: "onchain", PodUID: grant.PodUID,
			GrantID: grant.GrantID, Applied: true, Ready: true, Handoff: "unverified",
		},
	})
	report.ObservedAt = report.ObservedAt.Add(-time.Hour)
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{observed_at}',to_jsonb($2::timestamptz))
 WHERE node_id=$1 AND component='runtime'`, node, report.ObservedAt.Add(-time.Second))
	statusPath := "/v1/nodes/" + node + "/status"
	requireStatus(t, request(t, s, "POST", statusPath, c["token"], report), 200)
	saved, _, err := store.Report(ctx, machineconfig.Machine{NodeID: node, CredentialVersion: replacement.CredentialVersion}, "runtime")
	requireNoError(t, err)
	if saved.ClockUncertain {
		t.Fatal("expected the expired target report to have a trusted clock")
	}
	requireNoError(t, s.configs.Reconcile(ctx))
	if stale := onchainMetadata(t, s, node); !stale.DrainRequested || stale.OnchainActive {
		t.Fatal("stale target report reopened admission")
	}

	report = currentReport(t, s, node, report)
	requireStatus(t, request(t, s, "POST", statusPath, c["token"], report), 200)
	requireNoError(t, s.configs.Reconcile(ctx))
	if ready := onchainMetadata(t, s, node); ready.ConfigDigest != replacement.ConfigDigest || ready.DrainRequested || !ready.OnchainActive {
		t.Fatal("fresh target report did not reopen admission")
	}
}

func TestObservationFailureKeepsReadyWorkloadServing(t *testing.T) {
	useShortObservationLockTimeout(t)
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("6", 64))
	readyTunnel(t, s, c)
	node := c["node_id"]
	before, _ := publishedMachineConfiguration(t, s, node)

	reconcileWithFailedOnchainObservation(t, s)
	held, _, err := s.loadTunnel(t.Context(), node)
	requireNoError(t, err)
	if held.DrainRequested || held.HeldOrchestrator == "" || held.RolloutReason != "lifecycle_observation_failed" {
		t.Fatal("expected the failed observation to hold the workload without draining")
	}
	for pass := range 2 {
		execSQL(t, s.db, `UPDATE lpcc.machine_states SET rollout=jsonb_set(rollout,'{pending_config_digest}',to_jsonb($2::text)) WHERE node_id=$1`, node, strings.Repeat("d", 64))
		requireNoError(t, s.reconcile(t.Context()))
		after, _ := publishedMachineConfiguration(t, s, node)
		if after.DrainRequested || after.Generation != before.Generation || after.ConfigDigest != before.ConfigDigest {
			t.Fatalf("drained an unchanged workload: drain=%t generation %d -> %d, same config=%t", after.DrainRequested, before.Generation, after.Generation, after.ConfigDigest == before.ConfigDigest)
		}
		state, _, err := s.loadTunnel(t.Context(), node)
		requireNoError(t, err)
		if !state.Ready || state.HeldOrchestrator != "" || state.HeldUpgradePlan != "" || state.RolloutReason != "" || state.PendingConfigDigest != "" {
			t.Fatalf("pass %d: expected a ready tunnel with the hold and pending rollout cleared: ready=%t reason=%q pending=%q", pass+1, state.Ready, state.RolloutReason, state.PendingConfigDigest)
		}
	}
}

func TestRemovalDuringForceRetainsUpgradePlan(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("5", 64))
	initial := readyTunnel(t, s, c)
	adminA(t, s)
	node := c["node_id"]
	m, err := s.authenticateMachine(t.Context(), node, c["token"], false)
	if err != nil {
		t.Fatal(err)
	}
	readPlan := func() string {
		t.Helper()
		var data []byte
		if err := s.db.QueryRow(`SELECT bundle FROM lpcc.machine_configs WHERE node_id=$1`, node).Scan(&data); err != nil {
			t.Fatal(err)
		}
		return archiveFiles(t, data)["upgrade-plan/plan.yaml"]
	}
	desired := desiredConfiguration(s, m, &initial)
	pendingPlan := readPlan()
	previousPlan := strings.Replace(pendingPlan, m.K3sVersion, "v1.37.1+k3s1", 1)
	if pendingPlan == previousPlan {
		t.Fatal("fixture did not change the upgrade plan")
	}
	desired.State.HeldUpgradePlan = previousPlan
	data, digest, err := machineconfig.Build(desired)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, s.db, `UPDATE lpcc.machine_configs SET bundle=$2,sha256=$3 WHERE node_id=$1`, node, data, digest)
	_, previousManifest := publishedMachineConfiguration(t, s, node)
	pending := forcePendingImageRollout(t, s, node)
	path := "/api/admin/machines/" + node
	requireNoError(t, s.tunnels.Reconcile(t.Context()))
	state, _, err := s.loadTunnel(t.Context(), node)
	if err != nil || state.ApplyingConfigDigest != pending.PendingConfigDigest || readPlan() != previousPlan {
		t.Fatal("expected an unpublished force", err)
	}
	requireStatus(t, request(t, s, "DELETE", path, "session-a", map[string]any{}), 202)
	requireNoError(t, s.reconcile(t.Context()))
	_, manifest := publishedMachineConfiguration(t, s, node)
	if manifest != previousManifest || readPlan() != previousPlan {
		t.Fatal("ordinary removal changed the published orchestrator or upgrade plan")
	}
}

func TestCancelEndpointChangeWhileForcedWorkloadStarts(t *testing.T) {
	for _, force := range []bool{false, true} {
		t.Run(fmt.Sprintf("force=%t", force), func(t *testing.T) {
			testEndpointChangeWhileForcedWorkloadStarts(t, force)
		})
	}
}

func testEndpointChangeWhileForcedWorkloadStarts(t *testing.T, force bool) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("7", 64))
	node := c["node_id"]
	readyTunnel(t, s, c)
	adminA(t, s)
	pending := forcePendingImageRollout(t, s, node)
	driveTunnels(t, s)
	forced, _ := publishedMachineConfiguration(t, s, node)
	if forced.ConfigDigest != pending.PendingConfigDigest || !forced.DrainRequested {
		t.Fatal("expected published replacement to wait for readiness")
	}

	domain := s.params.CloudflareBaseDomain
	s.params.CloudflareBaseDomain = "replacement.example.invalid"
	configureTestTunnels(t, s)
	driveTunnels(t, s)
	state, _, err := s.loadTunnel(t.Context(), node)
	if err != nil || state.Target == "" {
		t.Fatal("expected pending endpoint change", err)
	}
	if force {
		path := "/api/admin/machines/" + node + "/drain/force"
		requireStatus(t, request(t, s, "POST", path, "session-a", map[string]int64{"generation": state.Generation}), 202)
		driveTunnels(t, s)
		current, _ := publishedMachineConfiguration(t, s, node)
		if current.ConfigDigest != state.PendingConfigDigest || current.ServiceURL != state.Target || !current.DrainRequested {
			t.Fatal("force did not release the new endpoint while keeping admission closed", current)
		}
		return
	}
	s.params.CloudflareBaseDomain = domain
	configureTestTunnels(t, s)
	driveTunnels(t, s)
	state, _, err = s.loadTunnel(t.Context(), node)
	current, _ := publishedMachineConfiguration(t, s, node)
	if err != nil || state.Target != "" || !current.DrainRequested || current.ConfigDigest != forced.ConfigDigest {
		t.Fatal("canceling endpoint change interrupted the readiness check", err)
	}
	reportRuntime(t, s, c, "runtime", true)
	driveTunnels(t, s)
	if current, _ = publishedMachineConfiguration(t, s, node); current.DrainRequested || current.ConfigDigest != forced.ConfigDigest {
		t.Fatal("matching readiness did not complete the forced update")
	}
}

func TestForceRolloutFencesOnchainChangeBeforeRender(t *testing.T) {
	s, _, c := onchainMachine(t)
	node := c["node_id"]
	adminA(t, s)
	next, err := s.loadOnchainTemplate()
	if err != nil {
		t.Fatal(err)
	}
	next.RedeemerURL = "https://api.example/pending"
	writeOnchainTemplate(t, s, next)
	pending := pendingWorkloadDrain(t, s, node)
	previous, _ := publishedMachineConfiguration(t, s, node)
	path := "/api/admin/machines/" + node + "/drain/force"
	requireStatus(t, request(t, s, "POST", path, "session-a", map[string]int64{"generation": pending.Generation}), 202)

	changed := false
	s.db = traceTestQueries(t, s.db, func(query string) {
		if changed || !strings.HasPrefix(query, "UPDATE lpcc.machine_states SET apps_generation=1,revision=") {
			return
		}
		changed = true
		next.TicketFaceValue = "4321"
		writeOnchainTemplate(t, s, next)
		if enrolled := enroll(t, s, ownerA, strings.Repeat("a", 64)); enrolled["node_id"] != node {
			t.Fatal("onchain settings change created a new enrollment")
		}
	})
	s.configs = s.newConfigurationManager()
	requireNoError(t, s.reconcile(t.Context()))
	runtime, _ := publishedMachineConfiguration(t, s, node)
	if !changed || runtime.ConfigDigest != previous.ConfigDigest {
		t.Fatal("published a different configuration after force authorization", changed, runtime.ConfigDigest)
	}
}

func forcePendingImageRollout(t *testing.T, s *Server, node string) machineconfig.State {
	t.Helper()
	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat("d", 64)
	configureTestTunnels(t, s)
	pending := pendingWorkloadDrain(t, s, node)
	path := "/api/admin/machines/" + node + "/drain/force"
	requireStatus(t, request(t, s, "POST", path, "session-a", map[string]int64{"generation": pending.Generation}), 202)
	return pending
}

func pendingWorkloadDrain(t *testing.T, s *Server, node string) machineconfig.State {
	t.Helper()
	requireNoError(t, s.reconcile(t.Context()))
	state, _, err := s.loadTunnel(t.Context(), node)
	if err != nil || !state.DrainRequested || state.HeldOrchestrator == "" || state.PendingConfigDigest == "" {
		t.Fatal("expected a pending workload drain", state.RolloutReason, err)
	}
	return state.State
}

func backdateWorkloadDrain(t *testing.T, s *Server, node string) {
	t.Helper()
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET rollout=jsonb_set(rollout,'{drain_started_at}',to_jsonb($2::text)) WHERE node_id=$1`, node, time.Now().Add(-24*time.Hour).Format(time.RFC3339Nano))
}

func TestMachineRolloutWithdrawsTunnelReadiness(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("9", 64))
	initial := readyTunnel(t, s, c)
	m, prior := priorMachineConfiguration(t, s, c, &initial)
	initial.HeldOrchestrator = prior
	priorDigest := machineconfig.Digest(desiredConfiguration(s, m, &initial))
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET rollout=jsonb_set(rollout,'{approved_config_digest}',to_jsonb($2::text)),revision=revision+1 WHERE node_id=$1`, m.NodeID, priorDigest)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	reportRuntime(t, s, c, "runner", true)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	sources, err := s.tunnels.DiscoverySources(t.Context())
	if err != nil || len(sources) != 1 || sources[0].Ready || sources[0].Reason != "rollout_pending" {
		t.Fatal("prior generation advertised during workload replacement", sources, err)
	}
	state, _, err := s.loadTunnel(t.Context(), m.NodeID)
	if err != nil || state.Ready || state.Reason != "rollout_pending" {
		t.Fatal("prior generation reported ready", state, err)
	}
	reportRuntime(t, s, c, "runtime", true)
	reportRuntime(t, s, c, "connector", true)
	driveTunnels(t, s)
	sources, err = s.tunnels.DiscoverySources(t.Context())
	if err != nil || len(sources) != 1 || !sources[0].Ready {
		t.Fatal("matching observations did not restore readiness", sources, err)
	}
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET state=jsonb_set(state,'{reason}','"ownership_conflict"'),rollout=rollout || '{"drain_requested":true,"rollout_reason":"drain_pending"}' WHERE node_id=$1`, m.NodeID)
	sources, err = s.tunnels.DiscoverySources(t.Context())
	if err != nil || len(sources) != 1 || !sources[0].Blocked || sources[0].Reason != "drain_pending" {
		t.Fatal("drain diagnostic erased provider blocker", sources, err)
	}
}

func desiredConfiguration(s *Server, m Machine, routing *tunnel.Snapshot) machineconfig.Desired {
	state := machineconfig.InitialState(m.Terminal)
	var e *machineconfig.Exposure
	if routing != nil {
		state = routing.State
		e = routing.Exposure()
	}
	return s.configs.Desired(context.Background(), configurationMachine(m), state, e)
}

func priorMachineConfiguration(t *testing.T, s *Server, c map[string]string, routing *tunnel.Snapshot) (Machine, string) {
	t.Helper()
	m, err := s.authenticateMachine(t.Context(), c["node_id"], c["token"], false)
	if err != nil {
		t.Fatal(err)
	}
	desired := desiredConfiguration(s, m, routing)
	data, _, err := machineconfig.Build(desired)
	if err != nil {
		t.Fatal(err)
	}
	prior := strings.Replace(archiveFiles(t, data)["system/node/orchestrator.yaml"], `Network = "offchain"`, `Network = "previous"`, 1)
	desired.State.HeldOrchestrator = prior
	data, digest, err := machineconfig.Build(desired)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, s.db, `UPDATE lpcc.machine_configs SET bundle=$2,sha256=$3 WHERE node_id=$1`, m.NodeID, data, digest)
	return m, prior
}

func publishedMachineConfiguration(t *testing.T, s *Server, node string) (machineconfig.Runtime, string) {
	t.Helper()
	var data []byte
	if err := s.db.QueryRow(`SELECT bundle FROM lpcc.machine_configs WHERE node_id=$1`, node).Scan(&data); err != nil {
		t.Fatal(err)
	}
	runtime, manifest, err := machineconfig.ReadApplied(data)
	if err != nil {
		t.Fatal(err)
	}
	return runtime, manifest
}

func TestRemovalKeepsAppliedWorkload(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("a", 64))
	m, prior := priorMachineConfiguration(t, s, c, nil)
	adminA(t, s)
	requireStatus(t, request(t, s, "DELETE", "/api/admin/machines/"+m.NodeID, "session-a", map[string]any{}), 202)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runtime, manifest := publishedMachineConfiguration(t, s, m.NodeID)
	if !runtime.DrainRequested {
		t.Fatal("removal did not request drain")
	}
	if manifest != prior {
		t.Fatal("published replacement workload during unfinished removal drain, without any runner report")
	}
}

func TestCredentialRefreshFencesRolloutApproval(t *testing.T) {
	s := newTestServer(t)
	s.params.DrainTimeout = new(time.Minute)
	s.params.TunnelStatusTTL = time.Minute
	s.configs = s.newConfigurationManager()
	c := enroll(t, s, ownerA, strings.Repeat("b", 64))
	m, prior := priorMachineConfiguration(t, s, c, nil)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	reportRuntime(t, s, c, "runner", true)
	var refreshed atomic.Bool // Machines plan on parallel workers.
	s.configs = machineconfig.New(machineconfig.Config{RuntimeImage: s.params.RuntimeImage, DrainTimeout: new(time.Minute), StatusTTL: time.Minute, APIURL: s.params.PublicAPIURL}, machineconfig.Dependencies{DB: s.db, Logger: s.logger, Exposure: func(json.RawMessage) (*machineconfig.Exposure, error) {
		if refreshed.CompareAndSwap(false, true) {
			jwt, _, _ := s.params.signEnrollment(ownerA, testOrchestrator(ownerA), time.Now())
			requireStatus(t, request(t, s, "POST", "/v1/nodes/"+m.NodeID+"/credentials/refresh", jwt, map[string]any{"management_proof": s.enrollmentToken(m), "fingerprint": m.Fingerprint, "install_dir": m.InstallDir, "operation_id": uuid.New().String(), "expected_credential_version": 1}), 200)
		}
		return nil, nil
	}})
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runtime, manifest := publishedMachineConfiguration(t, s, m.NodeID)
	if runtime.CredentialVersion != 2 {
		t.Fatalf("not refreshed: %#v", runtime)
	}
	if manifest != prior {
		t.Fatal("published replacement for credential v2 using only a revoked v1 drain report")
	}
}

func TestTerminalBundleUsesRetirementCredential(t *testing.T) {
	s := newTestServer(t)
	one := enroll(t, s, ownerA, strings.Repeat("e", 64))
	two := enroll(t, s, ownerA, strings.Repeat("f", 64))
	if one["node_id"] > two["node_id"] {
		one, two = two, one
	}
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	m, err := s.authenticateMachine(t.Context(), two["node_id"], two["token"], false)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	s.configs = machineconfig.New(machineconfig.Config{RuntimeImage: s.params.RuntimeImage, APIURL: s.params.PublicAPIURL}, machineconfig.Dependencies{DB: s.db, Logger: s.logger, Build: func(d machineconfig.Desired) ([]byte, string, error) {
		if d.NodeID == one["node_id"] && !changed {
			changed = true
			jwt, _, _ := s.params.signEnrollment(ownerA, testOrchestrator(ownerA), time.Now())
			requireStatus(t, request(t, s, "POST", "/v1/nodes/"+m.NodeID+"/credentials/refresh", jwt, map[string]any{"management_proof": s.enrollmentToken(m), "fingerprint": m.Fingerprint, "install_dir": m.InstallDir, "operation_id": uuid.New().String(), "expected_credential_version": 1}), 200)
			if err := s.RetireMachine(t.Context(), m.NodeID); err != nil {
				t.Fatal(err)
			}
		}
		return machineconfig.Build(d)
	}})
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	var data []byte
	var credential int64
	if err := s.db.QueryRow(`SELECT terminal_bundle,credential_version FROM lpcc.enrollments WHERE node_id=$1`, m.NodeID).Scan(&data, &credential); err != nil {
		t.Fatal(err)
	}
	var runtime machineconfig.Runtime
	if err := json.Unmarshal([]byte(archiveFiles(t, data)["runtime.json"]), &runtime); err != nil {
		t.Fatal(err)
	}
	if runtime.CredentialVersion != credential {
		t.Fatalf("permanent terminal bundle credential=%d differs from enrollment/header credential=%d", runtime.CredentialVersion, credential)
	}
}

func TestSharedLeaseRetainsProviderBackoff(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("1", 64))
	m, err := s.authenticateMachine(t.Context(), c["node_id"], c["token"], false)
	if err != nil {
		t.Fatal(err)
	}
	store := machineconfig.Store{DB: s.db}
	l, err := store.Claim(t.Context(), configurationMachine(m), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	l.Finish(t.Context(), true, time.Second, time.Second, nil)
	var failures int
	var due time.Time
	if err := s.db.QueryRow(`SELECT failures,next_attempt_at FROM lpcc.machine_states WHERE node_id=$1`, m.NodeID).Scan(&failures, &due); err != nil {
		t.Fatal(err)
	}
	cLease, err := store.Claim(t.Context(), configurationMachine(m), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Claim(t.Context(), configurationMachine(m), nil, false); err == nil {
		t.Fatal("concurrent claim succeeded")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	cLease.Release(cancelled)
	released, err := store.Claim(t.Context(), configurationMachine(m), nil, false)
	if err != nil {
		t.Fatal("cancelled configuration pass did not release lease", err)
	}
	released.Release(t.Context())
	var afterFailures int
	var afterDue time.Time
	if err := s.db.QueryRow(`SELECT failures,next_attempt_at FROM lpcc.machine_states WHERE node_id=$1`, m.NodeID).Scan(&afterFailures, &afterDue); err != nil {
		t.Fatal(err)
	}
	if failures != afterFailures || !due.Equal(afterDue) {
		t.Fatal("configuration release reset provider backoff")
	}
	if _, err := store.Claim(t.Context(), configurationMachine(m), nil, true); err == nil {
		t.Fatal("provider ignored next_attempt_at")
	}
}

func TestOrdinaryReportDoesNotWakeWholeFleet(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("1", 64))
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	for len(s.reconcileWake) > 0 {
		<-s.reconcileWake
	}
	for _, component := range []string{"runtime", "connector", "runner"} {
		reportRuntime(t, s, c, component, true)
		if len(s.reconcileWake) != 0 {
			t.Fatal("ordinary report queued a full-fleet reconcile", component)
		}
	}
}

func TestConcurrentRemovalDoesNotAbortFleetPass(t *testing.T) {
	s := newTestServer(t)
	s.params.DrainTimeout = new(time.Minute)
	s.configs = s.newConfigurationManager()
	one := enroll(t, s, ownerA, strings.Repeat("2", 64))
	two := enroll(t, s, ownerA, strings.Repeat("3", 64))
	if one["node_id"] > two["node_id"] {
		one, two = two, one
	}
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Machines reconcile in parallel, so the hooks run on worker goroutines.
	var removed, builtSecond atomic.Bool
	s.configs = machineconfig.New(machineconfig.Config{RuntimeImage: s.params.RuntimeImage, DrainTimeout: new(time.Minute)}, machineconfig.Dependencies{DB: s.db, Logger: s.logger, Exposure: func(json.RawMessage) (*machineconfig.Exposure, error) {
		if removed.CompareAndSwap(false, true) {
			if err := s.RetireMachine(t.Context(), one["node_id"]); err != nil {
				t.Error(err)
			}
		}
		return nil, nil
	}, Build: func(d machineconfig.Desired) ([]byte, string, error) {
		if d.NodeID == two["node_id"] {
			builtSecond.Store(true)
		}
		return machineconfig.Build(d)
	}})
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatalf("one concurrent retirement aborted fleet pass: %v", err)
	}
	if !builtSecond.Load() {
		t.Fatal("remaining enrollment was not processed")
	}
}

func TestRotationRejectsConfigOnlyRow(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("5", 64))
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	adminA(t, s)
	for _, kind := range []string{"connector"} {
		w := request(t, s, "POST", "/api/admin/machines/"+c["node_id"]+"/tunnel/rotate", "session-a", map[string]any{"kind": kind, "compromised": true})
		requireStatus(t, w, 404)
	}
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE action='tunnel.rotate' AND outcome='success'`) != 0 {
		t.Fatal("nonexistent rotation was audited as successful")
	}
}

func TestRetirementReasonSurvivesOldDrainReason(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("6", 64))
	readyTunnel(t, s, c)
	adminA(t, s)
	path := "/api/admin/machines/" + c["node_id"]
	requireStatus(t, request(t, s, "DELETE", path, "session-a", map[string]any{}), 202)
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET rollout=jsonb_set(rollout,'{drain_started_at}',to_jsonb($1::text))`, time.Now().Add(-time.Hour).Format(time.RFC3339Nano))
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(t, s, "DELETE", path, "session-a", map[string]any{"force": true}), 202)
	driveTunnels(t, s)
	state, _, err := s.loadTunnel(t.Context(), c["node_id"])
	if err != nil {
		t.Fatal(err)
	}
	if !state.CleanupComplete || state.Lifecycle != "removed" {
		t.Fatal("cleanup did not complete", state)
	}
	if state.Reason != "removed" {
		t.Errorf("completed cleanup surfaced reason %q", state.Reason)
	}
	sources, err := s.tunnels.DiscoverySources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 1 || sources[0].Reason != "removed" {
		t.Errorf("discovery cleanup reason is stale: %#v", sources)
	}
}

func TestCompletedEndpointDrainDoesNotMaskProviderFailure(t *testing.T) {
	s, f := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("7", 64))
	readyTunnel(t, s, c)
	s.params.CloudflareBaseDomain = "replacement.example.invalid"
	configureTestTunnels(t, s)
	driveTunnels(t, s)
	reportRuntime(t, s, c, "runner", true)
	testTunnelDeps(s).Provider = &endpointCreateFailure{f}
	configureTestTunnels(t, s)
	driveTunnels(t, s)
	state, _, err := s.loadTunnel(t.Context(), c["node_id"])
	if err != nil {
		t.Fatal(err)
	}
	if state.Reason != "provisioning_pending" {
		t.Fatalf("completed endpoint drain masked provider failure as %q", state.Reason)
	}
}

type queryTrace func(string)

func (f queryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	f(q.SQL)
	return ctx
}
func (queryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Trace SQL commands without reading their arguments or results.
func traceTestQueries(t *testing.T, db *sql.DB, trace func(string)) *sql.DB {
	t.Helper()
	var database string
	requireNoError(t, db.QueryRow(`SELECT current_database()`).Scan(&database))
	cfg, err := pgx.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	requireNoError(t, err)
	cfg.Database, cfg.DefaultQueryExecMode, cfg.Tracer = database, pgx.QueryExecModeExec, queryTrace(trace)
	traced := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { traced.Close() })
	return traced
}

func TestConfigurationFetchUpdatesTimestamp(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("a", 64))
	other := enroll(t, s, ownerB, strings.Repeat("b", 64))
	node := c["node_id"]
	var bundle []byte
	var digest string
	requireNoError(t, s.db.QueryRow(`SELECT bundle,sha256 FROM lpcc.machine_configs WHERE node_id=$1`, node).Scan(&bundle, &digest))
	var commands int
	db := traceTestQueries(t, s.db, func(string) { commands++ })
	s.db = db
	path := "/v1/nodes/" + node + "/config"
	for _, token := range []string{c["token"], c["token"], other["token"]} {
		before := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)
		if _, err := db.Exec(`UPDATE lpcc.machines SET last_config_fetch_at=$2 WHERE node_id=$1`, node, before); err != nil {
			t.Fatal(err)
		}
		commands = 0
		w := request(t, s, "GET", path, token, nil)
		queries := commands
		var fetched time.Time
		if err := db.QueryRow(`SELECT last_config_fetch_at FROM lpcc.machines WHERE node_id=$1`, node).Scan(&fetched); err != nil {
			t.Fatal(err)
		}
		if token != c["token"] {
			if w.Code != 401 || !fetched.Equal(before) {
				t.Fatal("unauthorized fetch changed timestamp", w.Code, fetched)
			}
			continue
		}
		if w.Code != 200 || queries != 2 || !fetched.After(before) {
			t.Fatal("live fetch must use two commands and refresh timestamp", w.Code, queries, fetched)
		}
		if !bytes.Equal(w.Body.Bytes(), bundle) || digest != fmt.Sprintf("%x", sha256.Sum256(bundle)) || w.Header().Get("ETag") != `"`+digest+`"` || w.Header().Get("Content-Type") != "application/gzip" || w.Header().Get("X-Livepeer-Node-ID") != node || w.Header().Get("X-Livepeer-Credential-Version") != "1" || w.Header().Get("X-Livepeer-Terminal") != "false" || w.Header().Get("X-Livepeer-App-Cleanup-Ready") != "" {
			t.Fatal("configuration content or headers changed")
		}
	}
	if _, err := db.Exec(`DELETE FROM lpcc.machine_configs WHERE node_id=$1`, node); err != nil {
		t.Fatal(err)
	}
	var before, after time.Time
	if err := db.QueryRow(`SELECT last_config_fetch_at FROM lpcc.machines WHERE node_id=$1`, node).Scan(&before); err != nil {
		t.Fatal(err)
	}
	w := request(t, s, "GET", path, c["token"], nil)
	if err := db.QueryRow(`SELECT last_config_fetch_at FROM lpcc.machines WHERE node_id=$1`, node).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if w.Code != 404 || !before.Equal(after) {
		t.Fatal("missing bundle marked a fetch", w.Code, before, after)
	}
}

func TestConfigurationFetchFencedAfterLockWait(t *testing.T) {
	for _, change := range []string{"refresh", "retire"} {
		t.Run(change, func(t *testing.T) {
			s := newTestServer(t)
			c := enroll(t, s, ownerA, strings.Repeat("c", 64))
			node := c["node_id"]
			blocking, err := s.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer blocking.Rollback()
			if _, err := blocking.Exec(`SELECT FROM lpcc.machines WHERE node_id=$1 FOR UPDATE`, node); err != nil {
				t.Fatal(err)
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- request(t, s, "GET", "/v1/nodes/"+node+"/config", c["token"], nil) }()
			waitForStateLock(t, s, "UPDATE lpcc.machines m SET last_config_fetch_at=%", 1)
			if change == "refresh" {
				if _, err := blocking.Exec(`UPDATE lpcc.machines SET credential_version=credential_version+1 WHERE node_id=$1`, node); err != nil {
					t.Fatal(err)
				}
				if _, err := blocking.Exec(`UPDATE lpcc.enrollments SET credential_version=credential_version+1 WHERE node_id=$1`, node); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := blocking.Exec(`DELETE FROM lpcc.machines WHERE node_id=$1`, node); err != nil {
					t.Fatal(err)
				}
			}
			if err := blocking.Commit(); err != nil {
				t.Fatal(err)
			}
			w := <-done
			if w.Code != 404 || w.Header().Get("ETag") != "" {
				t.Fatal("racing fetch returned a bundle", w.Code)
			}
			if change == "refresh" {
				var fetched sql.NullTime
				if err := s.db.QueryRow(`SELECT last_config_fetch_at FROM lpcc.machines WHERE node_id=$1`, node).Scan(&fetched); err != nil {
					t.Fatal(err)
				}
				if fetched.Valid {
					t.Fatal("stale credential marked a fetch")
				}
			}
		})
	}
}

// A claim loads the current revision, which a settings change fences. Settings
// read before the claim must not be rendered under that revision.
func TestClaimedReconciliationReadsSettingsAgain(t *testing.T) {
	s := newTestServer(t)
	var failNext atomic.Bool
	var reads atomic.Int32
	var stale atomic.Bool
	s.configs = machineconfig.New(machineconfig.Config{RuntimeImage: s.params.RuntimeImage, APIURL: s.params.PublicAPIURL}, machineconfig.Dependencies{DB: s.db, Logger: s.logger,
		Onchain: func(context.Context, machineconfig.Machine) (onchain.Config, error) {
			reads.Add(1)
			if failNext.CompareAndSwap(true, false) {
				// What a reader sees just before a settings change commits.
				return onchain.Offchain(), errors.New("settings changed during read")
			}
			return onchain.Offchain(), nil
		},
		Build: func(d machineconfig.Desired) ([]byte, string, error) {
			if d.OnchainError != nil {
				stale.Store(true)
			}
			return machineconfig.Build(d)
		}})
	c := enroll(t, s, ownerA, strings.Repeat("6", 64))
	requireNoError(t, s.reconcile(t.Context()))
	// The failed read holds the workload (lifecycle_observation_failed), which
	// changes state and claims the lease. The replan must read again.
	failNext.Store(true)
	before := reads.Load()
	requireNoError(t, s.reconcile(t.Context()))
	if stale.Load() {
		t.Fatal("rendered settings read before the claimed revision")
	}
	if reads.Load()-before < 2 {
		t.Fatal("claimed reconciliation reused the earlier read", reads.Load()-before)
	}
	var appsError sql.NullString
	if err := s.db.QueryRow(`SELECT apps_error FROM lpcc.machine_states WHERE node_id=$1`, c["node_id"]).Scan(&appsError); err != nil || appsError.String == "generation_failed" {
		t.Fatal("reconciliation kept the stale read", appsError, err)
	}
}

// A credential refresh keeps a GPU host's GPU workloads until the new
// credential reports: the previous credential's last report still names the
// host feature, which stays with the host.
func TestCredentialRefreshKeepsGPUWorkloads(t *testing.T) {
	s := newTestServer(t)
	s.configs = s.newConfigurationManager()
	c := enroll(t, s, ownerA, strings.Repeat("b", 64))
	m, e := s.authenticateMachine(t.Context(), c["node_id"], c["token"], false)
	if e != nil {
		t.Fatal(e)
	}
	if desiredConfiguration(s, m, nil).GPUCapable {
		t.Fatal("GPU workloads without a report")
	}
	execSQL(t, s.db, `INSERT INTO lpcc.machine_reports(node_id,component,generation,credential_version,report) VALUES($1,'runtime',1,$2,$3)
 ON CONFLICT(node_id,component) DO UPDATE SET report=EXCLUDED.report,credential_version=EXCLUDED.credential_version`,
		m.NodeID, m.CredentialVersion, `{"component":"runtime","software":[{"component":"host-gpu","scope":"installed","version":"1"},{"component":"host-telemetry","scope":"installed","version":"1"}]}`)
	if d := desiredConfiguration(s, m, nil); !d.GPUCapable || d.ReportError != nil {
		t.Fatal("GPU feature not read", d.ReportError)
	}
	m.CredentialVersion++
	if d := desiredConfiguration(s, m, nil); !d.GPUCapable || d.TelemetryCapable || d.ReportError != nil {
		t.Fatal("refresh dropped the GPU workloads before the new credential reported", d.GPUCapable, d.TelemetryCapable, d.ReportError)
	}
	// Also after two refreshes, but never a report from a later credential.
	m.CredentialVersion++
	if d := desiredConfiguration(s, m, nil); !d.GPUCapable || d.ReportError != nil {
		t.Fatal("second refresh dropped the GPU workloads", d.GPUCapable, d.ReportError)
	}
	// The fallback also reads a report that the current credential sent
	// after Report found none.
	if host, err := (machineconfig.Store{DB: s.db}).LatestHost(t.Context(), machineconfig.Machine{NodeID: m.NodeID, CredentialVersion: 1}); err != nil || !machineconfig.GPUCapable(host.Software) {
		t.Fatal("current credential's report not read", err)
	}
	m.CredentialVersion = 2
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET credential_version=3 WHERE node_id=$1 AND component='runtime'`, m.NodeID)
	if d := desiredConfiguration(s, m, nil); d.GPUCapable {
		t.Fatal("a later credential's report was used")
	}
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET credential_version=1 WHERE node_id=$1 AND component='runtime'`, m.NodeID)
	// An unreadable inventory leaves the features.
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{gpus}','"bad"') WHERE node_id=$1 AND component='runtime'`, m.NodeID)
	if host, err := (machineconfig.Store{DB: s.db}).LatestHost(t.Context(), configurationMachine(m)); err != nil || host.GPUs != nil || !machineconfig.GPUCapable(host.Software) {
		t.Fatal("unreadable GPUs hid the host features", host, err)
	}
	// A previous report this API cannot read names no features.
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{software}','{"component":"host-gpu"}') WHERE node_id=$1 AND component='runtime'`, m.NodeID)
	if _, err := (machineconfig.Store{DB: s.db}).LatestHost(t.Context(), configurationMachine(m)); !errors.Is(err, machineconfig.ErrUnreadableReport) {
		t.Fatal("unreadable software not reported", err)
	}
	if d := desiredConfiguration(s, m, nil); d.GPUCapable || d.ReportError != nil {
		t.Fatal("unreadable previous report", d.GPUCapable, d.ReportError)
	}
	other := configurationMachine(m)
	other.NodeID = strings.Repeat("z", len(m.NodeID))
	if _, err := (machineconfig.Store{DB: s.db}).LatestHost(t.Context(), other); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("another machine's report was read", err)
	}
}
