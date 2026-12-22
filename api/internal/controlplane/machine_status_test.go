package controlplane

import (
	"encoding/json"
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
		check("connector", report, 200, 2, 0)
		check("connector retry", report, 200, 2, 0)
		report.Ready = true
		check("connector ordering rejection", report, 412, 2, 0)

		report.Component = "invalid\x00component"
		check("invalid component", report, 409, 1, 0)

		report = runtimeReport
		check("runtime", report, 200, 2, 0)
		report.Sequence++
		report.Downloaded = &contract.StageIdentity{Generation: meta.AppsGeneration, AppsDigest: meta.AppsDigest, ArtifactDigest: "sha256:" + bundleSHA}
		check("runtime with delivery evidence", report, 200, 3, 0)
		report.Sequence++
		report.ConfigDigest = meta.ConfigDigest
		report.Onchain = &onchain.Observation{Mode: "offchain", Generation: meta.Onchain.Generation, PodUID: "pod", Applied: true, Handoff: "unverified"}
		check("runtime applied offchain", report, 200, 2, 10)
		report.Sequence++
		report.ClockUncertain = true
		check("runtime applied offchain without fresh evidence", report, 200, 2, 9)

		report = observationReport(meta, assignment)
		check("runner", report, 200, 3, 0)
		check("runner retry", report, 200, 3, 0)
		report.Component = "app-reconciler"
		check("app-reconciler", report, 200, 3, 0)
	})

	t.Run("onchain", func(t *testing.T) {
		s, _, c := onchainMachine(t)
		node := c["node_id"]
		report := onchainAdmissionReport(onchainMetadata(t, s, node), issueReportGrant(t, s, c, "a"))
		check := countMachineReportTrips(t, s, c)
		report.Onchain.Ready = false
		check("unready", report, 200, 1, 11)
		report.Sequence++
		report.Onchain.Ready = true
		check("first ready", report, 200, 1, 13)
		check("exact retry", report, 200, 1, 6)
		report.Sequence++
		check("already ready", report, 200, 1, 12)
		report.Sequence++
		report.ClockUncertain = true
		check("without fresh evidence", report, 200, 1, 10)
	})

	t.Run("terminal", func(t *testing.T) {
		s, c, report := terminalMachineReport(t)
		check := countMachineReportTrips(t, s, c)
		check("new", report, 200, 2, 4)
		check("exact retry", report, 200, 2, 3)
	})
}

func TestMachineReportFreshnessOnly(t *testing.T) {
	s, c, report := connectorMachineReport(t)
	node := report.NodeID
	path := "/v1/nodes/" + node + "/status"
	report.ConnectorObservedAt = report.ObservedAt
	report.ConnectorExpiresAt = report.ObservedAt.Add(30 * time.Second)
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], report), 200)

	next := report
	next.Sequence++
	next.ObservedAt = next.ObservedAt.Add(time.Second)
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], next), 200)
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], next), 200)
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], report), 412)

	var storedSequence uint64
	requireNoError(t, s.db.QueryRow(`SELECT (report->>'sequence')::numeric FROM lpcc.machine_reports WHERE node_id=$1`, node).
		Scan(&storedSequence))
	if storedSequence != report.Sequence {
		t.Fatalf("freshness-only update rewrote the report payload: sequence %d", storedSequence)
	}
	got, observed, err := (machineconfig.Store{DB: s.db}).Report(t.Context(), machineconfig.Machine{NodeID: node, CredentialVersion: 1}, "connector")
	requireNoError(t, err)
	if got.Sequence != next.Sequence || !observed.Equal(next.ObservedAt) || !got.ConnectorExpiresAt.Equal(report.ConnectorExpiresAt) {
		t.Fatalf("report reader did not preserve evidence and use the latest observation: %+v at %v", got, observed)
	}

	// The previous binary calls this same function to validate its sequence
	// and clock. It must see the compact observation before attempting a write.
	var legacyPrevious []byte
	requireNoError(t, s.db.QueryRow(`SELECT previous FROM lpcc.fence_machine_report($1,'connector',1,false,true,false)`, node).
		Scan(&legacyPrevious))
	var legacyReport machineconfig.Report
	requireNoError(t, json.Unmarshal(legacyPrevious, &legacyReport))
	if legacyReport.Sequence != next.Sequence || !legacyReport.ObservedAt.Equal(next.ObservedAt) {
		t.Fatalf("legacy fence did not return the effective sequence and timestamp: %d at %v", legacyReport.Sequence, legacyReport.ObservedAt)
	}

	// The old upsert checks the sequence in the full JSON and leaves any
	// compact observation alone. The trigger must enforce the effective order.
	legacyWrite := `UPDATE lpcc.machine_reports SET report=jsonb_set(jsonb_set(report,'{sequence}',to_jsonb($2::int)),'{ready}','false')
 WHERE node_id=$1 AND component='connector' AND (report->>'sequence')::numeric<$2::int`
	for _, legacy := range []struct {
		sequence int
		rows     int64
	}{{2, 0}, {3, 1}} {
		result, err := s.db.Exec(legacyWrite, node, legacy.sequence)
		requireNoError(t, err)
		rows, err := result.RowsAffected()
		requireNoError(t, err)
		if rows != legacy.rows {
			t.Fatalf("legacy sequence %d changed %d rows, want %d", legacy.sequence, rows, legacy.rows)
		}
	}
	var hasObservation bool
	requireNoError(t, s.db.QueryRow(`SELECT (report->>'sequence')::int,observation IS NOT NULL
 FROM lpcc.machine_reports WHERE node_id=$1`, node).Scan(&storedSequence, &hasObservation))
	if storedSequence != 3 || hasObservation {
		t.Fatalf("legacy report retained an unrelated observation: sequence %d, observation %t", storedSequence, hasObservation)
	}
}

func TestMachineReportDowngradeWaitsForObservation(t *testing.T) {
	s, c, report := connectorMachineReport(t)
	node := report.NodeID
	requireStatus(t, request(t, s, http.MethodPost, "/v1/nodes/"+node+"/status", c["token"], report), 200)
	gate := holdReportLock(t, s, `SELECT 1 FROM lpcc.machines WHERE node_id=$1 FOR KEY SHARE`, node)
	stamp := report.ObservedAt.Add(time.Second)
	var written bool
	requireNoError(t, gate.QueryRowContext(t.Context(),
		`SELECT lpcc.write_machine_report($1,'connector',1,1,false,jsonb_build_object('sequence',2,'observed_at',$2::text),true)`,
		node, stamp.Format(time.RFC3339Nano)).Scan(&written))
	if !written {
		t.Fatal("the compact observation was not stored")
	}

	done := make(chan error, 1)
	go func() { done <- rollbackMigrationsThrough(t.Context(), s.db, 20) }()
	waitForStateLock(t, s, "%LOCK TABLE lpcc.machines IN ACCESS EXCLUSIVE MODE%", 1)
	requireNoError(t, gate.Commit())
	requireNoError(t, <-done)

	var raw []byte
	requireNoError(t, s.db.QueryRow(`SELECT report FROM lpcc.machine_reports WHERE node_id=$1`, node).Scan(&raw))
	var got machineconfig.Report
	requireNoError(t, json.Unmarshal(raw, &got))
	if got.Sequence != 2 || !got.ObservedAt.Equal(stamp) {
		t.Fatalf("rollback lost the concurrent observation: sequence %d at %v", got.Sequence, got.ObservedAt)
	}
}

func TestMachineReportRereadsConcurrentObservation(t *testing.T) {
	s, c, report := connectorMachineReport(t)
	node := report.NodeID
	path := "/v1/nodes/" + node + "/status"
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], report), 200)

	original := s.db
	changed := false
	s.db = traceTestQueries(t, original, func(query string) {
		if !changed && strings.HasPrefix(query, "SELECT lpcc.record_active_machine_report") {
			changed = true
			execSQL(t, original, `UPDATE lpcc.machine_reports SET observation=jsonb_build_object('sequence',3,'observed_at',$2::text)
 WHERE node_id=$1 AND component='connector'`, node, report.ObservedAt.Add(2*time.Second).Format(time.RFC3339Nano))
		}
	})
	s.configs = s.newConfigurationManager()
	report.Sequence++
	report.ObservedAt = report.ObservedAt.Add(time.Second)
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], report), 412)
	if !changed {
		t.Fatal("the concurrent write did not run")
	}
	got, _, err := (machineconfig.Store{DB: s.db}).Report(t.Context(), machineconfig.Machine{NodeID: node, CredentialVersion: 1}, "connector")
	requireNoError(t, err)
	if got.Sequence != 3 {
		t.Fatalf("stale write replaced sequence 3 with %d", got.Sequence)
	}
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

func TestMachineReportReadAndWriteLockTimeouts(t *testing.T) {
	for _, test := range []struct {
		name, statement string
	}{
		{name: "snapshot read", statement: `LOCK TABLE lpcc.machine_reports IN ACCESS EXCLUSIVE MODE`},
		{name: "report write", statement: `LOCK TABLE lpcc.machine_reports IN SHARE MODE`},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, c, report := connectorMachineReport(t)
			path := "/v1/nodes/" + report.NodeID + "/status"
			s.db.SetMaxOpenConns(2)
			gate := holdReportLock(t, s, test.statement)
			execSQL(t, s.db, `SET lock_timeout='100ms'`)
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- request(t, s, http.MethodPost, path, c["token"], report) }()
			w := awaitReportResult(t, done)
			requireStatus(t, w, 503)
			if w.Header().Get("Retry-After") != "" || !strings.Contains(w.Body.String(), "database temporarily unavailable") {
				t.Fatalf("table lock timeout returned a report contention response: %v %s", w.Header(), w.Body.String())
			}
			key := machineExchangeResult{operation: "status", status: 503, sqlState: "55P03"}
			if test.name == "snapshot read" {
				key.lockStep = "enrollment_snapshot"
			} else {
				key.lockStep, key.component = "report_write", report.Component
			}
			if _, ok := s.machineExchangeCounts.Load(key); !ok {
				t.Fatalf("lock timeout missing from metrics: %+v", key)
			}
			requireNoError(t, gate.Commit())
			requireStatus(t, request(t, s, http.MethodPost, path, c["token"], report), 200)
		})
	}
}

func TestMachineReportFenceGrantsExistingTableOwner(t *testing.T) {
	db := testdb.Open(t)
	requireNoError(t, Migrate(t.Context(), db))
	requireNoError(t, rollbackMigrationsThrough(t.Context(), db, 20))
	execSQL(t, db, `GRANT CREATE ON SCHEMA lpcc TO pg_database_owner;
 ALTER TABLE lpcc.machine_reports OWNER TO pg_database_owner`)
	requireNoError(t, Migrate(t.Context(), db))
	for _, function := range []string{"lpcc.fence_machine_report", "lpcc.fence_machine_report_row"} {
		var canExecute bool
		requireNoError(t, db.QueryRow(`SELECT has_function_privilege('pg_database_owner',$1,'EXECUTE')`,
			function+"(text,text,bigint,boolean,boolean,boolean)").Scan(&canExecute))
		if !canExecute {
			t.Fatalf("the existing report table owner lacks execute on %s after migration", function)
		}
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
		if begin == -1 {
			begin = len(commands)
		}
		if begin != preliminary || len(commands)-begin != transaction {
			t.Fatalf("%s: SQL calls before/in transaction = %d/%d, want %d/%d\n%q", name, begin, len(commands)-begin, preliminary, transaction, commands)
		}
	}
}

func connectorMachineReport(t *testing.T) (*Server, map[string]string, machineconfig.Report) {
	t.Helper()
	s := newTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("a", 64))
	return s, c, machineconfig.Report{NodeID: c["node_id"], CredentialVersion: 1, Generation: 1, Component: "connector",
		ReportVersion: 1, Sequence: 1, ObservedAt: time.Now().UTC().Add(-3 * time.Second), Ready: true, Reason: "ready"}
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
