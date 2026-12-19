package controlplane

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/runtime/appbundle"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/schema"
)

func TestAppReconcilerReportOrderingAndDuplicateFreshness(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("a", 64))
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	payload := machineconfig.Report{ReportVersion: 1, ObservedAt: time.Now().UTC(), NodeID: c["node_id"], CredentialVersion: 1, Component: "runner", Generation: 1, BundleFormat: contract.BundleFormat, Sequence: 1, Ready: true, Reason: "ready", Apps: &contract.AppStatus{Instances: []contract.InstanceStatus{}}}
	path := "/v1/nodes/" + c["node_id"] + "/status"
	requireStatus(t, request(t, s, "POST", path, c["token"], payload), 200)
	var received time.Time
	if err := s.db.QueryRow(`SELECT received_at FROM lpcc.machine_reports WHERE node_id=$1 AND component='runner'`, c["node_id"]).Scan(&received); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(t, s, "POST", path, c["token"], payload), 200)
	var repeated time.Time
	s.db.QueryRow(`SELECT received_at FROM lpcc.machine_reports WHERE node_id=$1 AND component='runner'`, c["node_id"]).Scan(&repeated)
	if !received.Equal(repeated) {
		t.Fatal("duplicate report renewed old proof age")
	}
	payload.Ready = false
	requireRejection(t, request(t, s, "POST", path, c["token"], payload), "sequence_not_newer")
	payload.Sequence = 2
	requireStatus(t, request(t, s, "POST", path, c["token"], payload), 200)
	payload.Sequence = 1
	requireRejection(t, request(t, s, "POST", path, c["token"], payload), "sequence_not_newer")
	// A drained claim without a drain to prove is dropped, but the rest of
	// the report is still recorded.
	payload.Sequence = 3
	payload.Drained = true
	payload.Apps.Reason = "cleanup_pending"
	w := request(t, s, "POST", path, c["token"], payload)
	requireStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), `"drain_ignored":"drain_evidence_missing"`) {
		t.Fatal("ignored drain claim not explained", w.Body.String())
	}
	stored, _, err := (machineconfig.Store{DB: s.db}).Report(t.Context(), machineconfig.Machine{NodeID: c["node_id"], CredentialVersion: 1}, "runner")
	if err != nil || stored.Drained || stored.Sequence != 3 || stored.Apps.Reason != "cleanup_pending" {
		t.Fatal("report with an unproven drain was not recorded as not drained", stored, err)
	}
}

// requireRejection checks a refused machine report names the failed check.
func requireRejection(t *testing.T, w *httptest.ResponseRecorder, code string) {
	t.Helper()
	requireStatus(t, w, 409)
	var body struct{ Error, Code string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Code != code {
		t.Fatalf("rejection code %q, want %q: %s", body.Code, code, w.Body.String())
	}
}

func TestStaleDrainTargetKeepsAppStatusAndDrainOpen(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("d", 64))
	readyTunnel(t, s, c)
	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat("d", 64)
	configureTestTunnels(t, s)
	state := pendingWorkloadDrain(t, s, c["node_id"])
	path := "/v1/nodes/" + c["node_id"] + "/status"
	now := time.Now().UTC()
	stale := state
	stale.PendingConfigDigest = strings.Repeat("0", 64)
	drained := machineconfig.Report{NodeID: c["node_id"], CredentialVersion: 1, Component: "runner", Generation: state.Generation, BundleFormat: contract.BundleFormat, Drained: true, Reason: "drain_pending",
		Apps:     &contract.AppStatus{Reason: "cleanup_pending", Instances: []contract.InstanceStatus{}},
		Evidence: &contract.Evidence{Kind: "no_owner", Target: machineconfig.DrainTarget(c["node_id"], stale), WithdrawalID: "withdrawal", ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}}
	w := request(t, s, "POST", path, c["token"], currentReport(t, s, c["node_id"], drained))
	requireStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), `"drain_ignored":"drain_target_mismatch"`) {
		t.Fatal("stale drain target not explained", w.Body.String())
	}
	m := machineconfig.Machine{NodeID: c["node_id"], CredentialVersion: 1}
	stored, _, err := (machineconfig.Store{DB: s.db}).Report(t.Context(), m, "runner")
	if err != nil || stored.Drained || stored.Evidence != nil || stored.Apps.Reason != "cleanup_pending" {
		t.Fatal("app status lost with the stale drain claim", stored, err)
	}
	requireNoError(t, s.reconcile(t.Context()))
	if open, _, _ := s.loadTunnel(t.Context(), c["node_id"]); !open.DrainRequested || open.HeldOrchestrator == "" {
		t.Fatal("a stale drain target released the held workload")
	}
	drained.Evidence.Target = machineconfig.DrainTarget(c["node_id"], state)
	requireStatus(t, request(t, s, "POST", path, c["token"], currentReport(t, s, c["node_id"], drained)), 200)
	requireNoError(t, s.reconcile(t.Context()))
	if released, _, _ := s.loadTunnel(t.Context(), c["node_id"]); released.HeldOrchestrator != "" || released.ApplyingConfigDigest == "" {
		t.Fatal("current drain evidence did not release the workload", released.State)
	}
}

func TestForcedRetirementRevokesTunnelBeforeAppCleanup(t *testing.T) {
	s, base := tunnelTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, strings.Repeat("f", 64))
	node, token := c["node_id"], c["token"]
	initial := readyTunnel(t, s, c)
	original := base.tokens[initial.TunnelID]
	provider := &rotationFailures{simulatedCloudflare: base, lose: true}
	testTunnelDeps(s).Provider = provider
	configureTestTunnels(t, s)
	revision := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, c, revision, 0, 1), 202)
	appBundle(t, s, c)

	requireStatus(t, request(t, s, "DELETE", "/api/admin/machines/"+node, "session-a", map[string]any{"force": true}), 202)
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+node+"/tunnel/connector-token", token, map[string]any{}), 401)
	driveTunnels(t, s)
	rules := base.configurations[initial.TunnelID]
	if len(rules) != 1 || rules[0].Hostname != "" || rules[0].Service != "http_status:404" || base.tokens[initial.TunnelID] == original {
		t.Fatal("first teardown pass did not deny ingress and rotate the credential")
	}
	path := "/v1/nodes/" + node + "/config"
	terminal := request(t, s, "GET", path, token, nil)
	requireStatus(t, terminal, 200)
	if terminal.Header().Get("X-Livepeer-App-Cleanup-Ready") == "true" {
		t.Fatal("terminal bundle skipped pending app receipts")
	}
	files := archiveFiles(t, terminal.Body.Bytes())
	var metadata contract.Metadata
	requireNoError(t, json.Unmarshal([]byte(files["runtime.json"]), &metadata))

	driveTunnels(t, s)
	state, _, err := s.loadTunnel(t.Context(), node)
	if err != nil || !state.ConnectorRevoked || !state.CleanupComplete || base.disconnected == 0 || len(base.resources) != 0 || provider.calls != 1 {
		t.Fatal("teardown did not converge before app cleanup", state, provider.calls, err)
	}
	diagnosis := currentReport(t, s, node, machineconfig.Report{NodeID: node, CredentialVersion: metadata.CredentialVersion, Component: "app-reconciler", Generation: metadata.Generation, Reason: "failed", Apps: &contract.AppStatus{Reason: "state_recovery_failed", Instances: []contract.InstanceStatus{}}})
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+node+"/status", token, diagnosis), 200)
	raw := []byte(files[appbundle.IntentFile])
	set, err := schema.DecodeAssignmentSet(raw)
	requireNoError(t, err)
	requireStatus(t, appReport(t, s, c, findApp(t, set, revision.RevisionID), schema.Digest(raw), "removed"), 200)
	final := request(t, s, "GET", path, token, nil)
	requireStatus(t, final, 200)
	if final.Header().Get("X-Livepeer-App-Cleanup-Ready") != "true" || final.Header().Get("ETag") != terminal.Header().Get("ETag") {
		t.Fatal("app receipt did not release final local cleanup with the original bundle")
	}
}

func TestManagementSurvivesUnsupportedAppRendering(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, strings.Repeat("b", 64))
	s.configs = s.newConfigurationManager()
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	supported := machineconfig.Report{NodeID: c["node_id"], CredentialVersion: 1, Component: "runtime", Generation: 1, BundleFormat: contract.BundleFormat, Reason: "ready"}
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+c["node_id"]+"/status", c["token"], currentReport(t, s, c["node_id"], supported)), 200)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := request(t, s, "GET", "/v1/nodes/"+c["node_id"]+"/config", c["token"], nil)
	requireStatus(t, first, 200)
	files := archiveFiles(t, first.Body.Bytes())
	var before machineconfig.Runtime
	json.Unmarshal([]byte(files["runtime.json"]), &before)
	if before.BundleFormat != contract.BundleFormat {
		t.Fatal("unexpected bundle version")
	}
	source := strings.Replace(registryFixture(t), `mode = "reusable"`, `mode = "single-session"`, 1)
	// The shared schema accepts single-session intent; this Runtime explicitly refuses its execution.
	revision := publishAssignmentRevision(t, s, source, "")
	requireStatus(t, putApp(t, s, c, revision, 0, 1), 202)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	next := request(t, s, "GET", "/v1/nodes/"+c["node_id"]+"/config", c["token"], nil)
	requireStatus(t, next, 200)
	files = archiveFiles(t, next.Body.Bytes())
	var after machineconfig.Runtime
	json.Unmarshal([]byte(files["runtime.json"]), &after)
	if after.AppsError == "" || after.AppsDigest != before.AppsDigest || after.AppsGeneration != before.AppsGeneration || files["management/app-reconciler.yaml"] == "" {
		t.Fatal("app failure suppressed management or changed delivered membership", after)
	}
}

func TestMaintenanceAdmissionFreezeEndsOnlyAtActualTarget(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("e", 64))
	const k3sRelease = "v1.37.3+k3s1"
	s.configs = machineconfig.New(machineconfig.Config{
		RuntimeImage:  "registry.invalid/runtime@sha256:" + strings.Repeat("a", 64),
		RuntimeDigest: "sha256:" + strings.Repeat("a", 64),
		NodeImage:     "registry.invalid/node@sha256:" + strings.Repeat("c", 64),
		K3sRelease:    k3sRelease,
		DrainTimeout:  new(time.Hour),
	}, machineconfig.Dependencies{
		DB:     s.db,
		Logger: s.logger,
	})
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	runtime := machineconfig.Report{
		NodeID:            c["node_id"],
		CredentialVersion: 1,
		Component:         "runtime",
		Generation:        1,
		BundleFormat:      contract.BundleFormat,
		Reason:            "ready",
		K3sVersion:        "v1.37.2+k3s1",
	}
	path := "/v1/nodes/" + c["node_id"] + "/status"
	requireStatus(t, request(t, s, "POST", path, c["token"], currentReport(t, s, c["node_id"], runtime)), 200)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, err := (machineconfig.Store{DB: s.db}).Load(t.Context(), c["node_id"])
	if err != nil {
		t.Fatal(err)
	}
	if state.HeldUpgradePlan == "" || strings.Contains(state.HeldUpgradePlan, k3sRelease) {
		t.Fatal("new K3s plan published before the workload drained")
	}
	now := time.Now().UTC()
	drain := machineconfig.Report{NodeID: c["node_id"], CredentialVersion: 1, Component: "runner", Generation: state.Generation, BundleFormat: contract.BundleFormat, Sequence: 1, Drained: true, Reason: "drain_pending", Apps: &contract.AppStatus{Instances: []contract.InstanceStatus{}}, Evidence: &contract.Evidence{Kind: "no_owner", Target: machineconfig.DrainTarget(c["node_id"], state.State), WithdrawalID: "withdrawal", ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}}
	requireStatus(t, request(t, s, "POST", path, c["token"], currentReport(t, s, c["node_id"], drain)), 200)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, err = (machineconfig.Store{DB: s.db}).Load(t.Context(), c["node_id"])
	if err != nil {
		t.Fatal(err)
	}
	if state.HeldOrchestrator != "" || state.ApplyingConfigDigest == "" || !state.DrainRequested {
		t.Fatal("delivery release reopened admission", state.State)
	}
	if state.ApplyingUpgradeVersion != k3sRelease {
		t.Fatalf("applying K3s %q, want %s", state.ApplyingUpgradeVersion, k3sRelease)
	}
	runtime.Generation = state.Generation
	runtime.Ready = true
	runtime.ConfigDigest = state.ApplyingConfigDigest
	runtime.K3sVersion = "wrong-version"
	requireStatus(t, request(t, s, "POST", path, c["token"], currentReport(t, s, c["node_id"], runtime)), 200)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, _ := (machineconfig.Store{DB: s.db}).Load(t.Context(), c["node_id"])
	if !pending.DrainRequested {
		t.Fatal("unobserved K3s target reopened admission")
	}
	runtime.K3sVersion = state.ApplyingUpgradeVersion
	requireStatus(t, request(t, s, "POST", path, c["token"], currentReport(t, s, c["node_id"], runtime)), 200)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending, _ = (machineconfig.Store{DB: s.db}).Load(t.Context(), c["node_id"])
	if !pending.DrainRequested {
		t.Fatal("K3s readiness reopened admission before the host update")
	}
	runtime.Software = []contract.SoftwareIdentity{
		{
			Component:  "host-components",
			Scope:      "installed",
			Version:    strings.Repeat("a", 64),
			RecordedAt: new(time.Now().UTC()),
		},
	}
	requireStatus(t, request(t, s, "POST", path, c["token"], currentReport(t, s, c["node_id"], runtime)), 200)
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	complete, _ := (machineconfig.Store{DB: s.db}).Load(t.Context(), c["node_id"])
	if complete.DrainRequested || complete.ApplyingConfigDigest != "" {
		t.Fatal("verified actual target did not release admission", complete.State)
	}
}

func TestExactRetryOfRecordedDrainClaimStaysAccepted(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("f", 64))
	readyTunnel(t, s, c)
	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat("d", 64)
	configureTestTunnels(t, s)
	state := pendingWorkloadDrain(t, s, c["node_id"])
	path := "/v1/nodes/" + c["node_id"] + "/status"
	now := time.Now().UTC()
	drained := currentReport(t, s, c["node_id"], machineconfig.Report{NodeID: c["node_id"], CredentialVersion: 1, Component: "runner", Generation: state.Generation, BundleFormat: contract.BundleFormat, Drained: true, Reason: "drain_pending",
		Apps:     &contract.AppStatus{Instances: []contract.InstanceStatus{}},
		Evidence: &contract.Evidence{Kind: "no_owner", Target: machineconfig.DrainTarget(c["node_id"], state), WithdrawalID: "withdrawal", ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}})
	requireStatus(t, request(t, s, "POST", path, c["token"], drained), 200)
	// The recorded evidence no longer proves the drain, as after it expires.
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET rollout=jsonb_set(rollout,'{drain_started_at}',to_jsonb($2::text)) WHERE node_id=$1`, c["node_id"], now.Add(time.Hour).Format(time.RFC3339Nano))
	w := request(t, s, "POST", path, c["token"], drained)
	requireStatus(t, w, 200)
	if strings.Contains(w.Body.String(), "drain_ignored") {
		t.Fatal("exact retry of a recorded report was re-judged", w.Body.String())
	}
	drained.Sequence++
	w = request(t, s, "POST", path, c["token"], drained)
	requireStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), `"drain_ignored":"drain_evidence_before_drain"`) {
		t.Fatal("new observation with old evidence not explained", w.Body.String())
	}
}

func TestUnprovenClaimDoesNotReplaceStoredDrainProof(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("9", 64))
	readyTunnel(t, s, c)
	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat("d", 64)
	configureTestTunnels(t, s)
	state := pendingWorkloadDrain(t, s, c["node_id"])
	path := "/v1/nodes/" + c["node_id"] + "/status"
	now := time.Now().UTC()
	drained := currentReport(t, s, c["node_id"], machineconfig.Report{NodeID: c["node_id"], CredentialVersion: 1, Component: "runner", Generation: state.Generation, BundleFormat: contract.BundleFormat, Drained: true, Reason: "drain_pending",
		Apps:     &contract.AppStatus{Instances: []contract.InstanceStatus{}},
		Evidence: &contract.Evidence{Kind: "no_owner", Target: machineconfig.DrainTarget(c["node_id"], state), WithdrawalID: "withdrawal", ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}})
	requireStatus(t, request(t, s, "POST", path, c["token"], drained), 200)
	// The next observation comes from a clock running ahead.
	drained.Sequence++
	drained.ObservedAt = now.Add(time.Minute)
	requireRejection(t, request(t, s, "POST", path, c["token"], drained), "clock_uncertain")
	stored, _, err := (machineconfig.Store{DB: s.db}).Report(t.Context(), machineconfig.Machine{NodeID: c["node_id"], CredentialVersion: 1}, "runner")
	if err != nil || !stored.Drained || stored.Evidence == nil {
		t.Fatal("unproven claim replaced the stored drain proof", stored, err)
	}
	requireNoError(t, s.reconcile(t.Context()))
	if released, _, _ := s.loadTunnel(t.Context(), c["node_id"]); released.HeldOrchestrator != "" {
		t.Fatal("stored drain proof did not release the workload", released.State)
	}
}
