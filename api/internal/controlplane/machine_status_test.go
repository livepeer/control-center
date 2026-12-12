package controlplane

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/api/internal/testdb"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/onchain"
)

func TestMachineReportRoundTrips(t *testing.T) {
	t.Run("offchain", func(t *testing.T) {
		s, c, meta, assignment := observationFixture(t)
		node := meta.NodeID
		var bundleSHA string
		requireNoError(t, s.db.QueryRow(`SELECT sha256 FROM lpcc.machine_configs WHERE node_id=$1`, node).Scan(&bundleSHA))
		base := machineconfig.Report{ReportVersion: 1, Sequence: 1, ObservedAt: time.Now().UTC(), NodeID: node,
			CredentialVersion: meta.CredentialVersion, Generation: meta.Generation, Reason: "ready"}
		runtimeReport := base
		runtimeReport.Component = "runtime"
		runtimeReport = currentReport(t, s, node, runtimeReport)
		check := countMachineReportTrips(t, s, c)
		report := base
		report.Component = "connector"
		check("connector", report, 200, 2, 5)
		check("connector retry", report, 200, 2, 4)
		report.Ready = true
		check("connector ordering rejection", report, 412, 2, 4)

		report = runtimeReport
		check("runtime", report, 200, 2, 5)
		report.Sequence++
		report.Downloaded = &contract.StageIdentity{Generation: meta.AppsGeneration, AppsDigest: meta.AppsDigest, ArtifactDigest: "sha256:" + bundleSHA}
		check("runtime with delivery evidence", report, 200, 3, 5)
		report.Sequence++
		report.ConfigDigest = meta.ConfigDigest
		report.Onchain = &onchain.Observation{Mode: "offchain", Generation: meta.Onchain.Generation, PodUID: "pod", Applied: true, Handoff: "unverified"}
		check("runtime applied offchain", report, 200, 3, 10)
		report.Sequence++
		report.ClockUncertain = true
		check("runtime applied offchain without fresh evidence", report, 200, 3, 9)

		report = observationReport(meta, assignment)
		check("runner", report, 200, 3, 5)
		check("runner retry", report, 200, 3, 4)
		report.Component = "app-reconciler"
		check("app-reconciler", report, 200, 3, 5)
	})

	t.Run("onchain", func(t *testing.T) {
		s, _, c := onchainMachine(t)
		node := c["node_id"]
		report := onchainAdmissionReport(onchainMetadata(t, s, node), issueReportGrant(t, s, c, "a"))
		check := countMachineReportTrips(t, s, c)
		report.Onchain.Ready = false
		check("unready", report, 200, 2, 11)
		report.Sequence++
		report.Onchain.Ready = true
		check("first ready", report, 200, 2, 13)
		check("exact retry", report, 200, 2, 6)
		report.Sequence++
		check("already ready", report, 200, 2, 12)
		report.Sequence++
		report.ClockUncertain = true
		check("without fresh evidence", report, 200, 2, 10)
	})

	t.Run("terminal", func(t *testing.T) {
		s, c, report := terminalMachineReport(t)
		check := countMachineReportTrips(t, s, c)
		check("new", report, 200, 3, 4)
		check("exact retry", report, 200, 3, 3)
	})
}

func TestTerminalMachineReportReadsPreviousAfterFenceWait(t *testing.T) {
	s, c, report := terminalMachineReport(t)
	path := "/v1/nodes/" + report.NodeID + "/status"
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], report), 200)

	gate := holdReportLock(t, s, `SELECT 1 FROM lpcc.enrollments WHERE node_id=$1 FOR UPDATE`, report.NodeID)
	_, err := gate.ExecContext(t.Context(), `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{sequence}','2')
 WHERE node_id=$1 AND component='app-reconciler'`, report.NodeID)
	requireNoError(t, err)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(t, s, http.MethodPost, path, c["token"], report) }()
	waitForStateLock(t, s, "SELECT busy,previous FROM lpcc.fence_machine_report%", 1)
	requireNoError(t, gate.Commit())
	requireStatus(t, awaitReportResult(t, done), 412)
}

func TestMachineReportPreviousReadLockTimeout(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("a", 64))
	node := c["node_id"]
	path := "/v1/nodes/" + node + "/status"
	report := currentReport(t, s, node, machineconfig.Report{NodeID: node, CredentialVersion: 1, Generation: 1, Component: "connector"})
	s.db.SetMaxOpenConns(2)
	gate := holdReportLock(t, s, `LOCK TABLE lpcc.machine_reports IN ACCESS EXCLUSIVE MODE`)
	execSQL(t, s.db, `SET lock_timeout='100ms'`)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(t, s, http.MethodPost, path, c["token"], report) }()
	w := awaitReportResult(t, done)
	requireStatus(t, w, 503)
	if w.Header().Get("Retry-After") != "" || !strings.Contains(w.Body.String(), "database temporarily unavailable") {
		t.Fatalf("previous report lock timeout returned a report contention response: %v %s", w.Header(), w.Body.String())
	}
	requireNoError(t, gate.Commit())
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], report), 200)
}

func TestMachineReportFenceGrantsExistingTableOwner(t *testing.T) {
	db := testdb.Open(t)
	requireNoError(t, Migrate(t.Context(), db))
	requireNoError(t, rollbackMigrationsThrough(t.Context(), db, 18))
	execSQL(t, db, `GRANT CREATE ON SCHEMA lpcc TO pg_database_owner;
 ALTER TABLE lpcc.machine_reports OWNER TO pg_database_owner`)
	requireNoError(t, Migrate(t.Context(), db))
	var canExecute bool
	requireNoError(t, db.QueryRow(`SELECT has_function_privilege('pg_database_owner','lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean)','EXECUTE')`).Scan(&canExecute))
	if !canExecute {
		t.Fatal("the existing report table owner lacks execute after migration")
	}
}

func countMachineReportTrips(t *testing.T, s *Server, c map[string]string) func(string, machineconfig.Report, int, int, int) {
	t.Helper()
	var commands []string
	s.db = traceTestQueries(t, s.db, func(query string) { commands = append(commands, query) })
	s.configs = s.newConfigurationManager()
	path := "/v1/nodes/" + c["node_id"] + "/status"
	return func(name string, report machineconfig.Report, status, preliminary, transaction int) {
		t.Helper()
		commands = nil
		w := request(t, s, http.MethodPost, path, c["token"], report)
		if w.Code != status {
			t.Fatalf("%s: status %d, want %d: %s", name, w.Code, status, w.Body.String())
		}
		begin := slices.Index(commands, "begin")
		if begin != preliminary || len(commands)-begin != transaction {
			t.Fatalf("%s: SQL calls before/in transaction = %d/%d, want %d/%d\n%q", name, begin, len(commands)-begin, preliminary, transaction, commands)
		}
	}
}

func terminalMachineReport(t *testing.T) (*Server, map[string]string, machineconfig.Report) {
	t.Helper()
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("a", 64))
	node := c["node_id"]
	requireNoError(t, s.RetireMachine(t.Context(), node))
	requireNoError(t, s.reconcile(t.Context()))
	w := request(t, s, http.MethodGet, "/v1/nodes/"+node+"/config", c["token"], nil)
	requireStatus(t, w, 200)
	meta, _, err := machineconfig.ReadApplied(w.Body.Bytes())
	requireNoError(t, err)
	return s, c, machineconfig.Report{ReportVersion: 1, Sequence: 1, ObservedAt: time.Now().UTC(), NodeID: node,
		CredentialVersion: meta.CredentialVersion, Generation: meta.Generation, Component: "app-reconciler", Reason: "removed",
		Apps: &contract.AppStatus{DesiredGeneration: meta.AppsGeneration, DesiredDigest: meta.AppsDigest, Instances: []contract.InstanceStatus{}}}
}
