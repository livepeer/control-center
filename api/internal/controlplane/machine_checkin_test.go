package controlplane

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/runtime/contract"
)

func enableReportRowContact(s *Server) {
	s.params.ReportRowContact = true
	s.configs = s.newConfigurationManager()
}

func TestReportRowContactCommitsAlongsideConfigFetch(t *testing.T) {
	s, c, connector := connectorMachineReport(t)
	node := connector.NodeID
	path := "/v1/nodes/" + node + "/status"
	gate := holdReportLock(t, s, `UPDATE lpcc.machines SET last_config_fetch_at=now() WHERE node_id=$1`, node)

	// The legacy mode remains available for the reader-first rollout.
	legacy := request(t, s, http.MethodPost, path, c["token"], connector)
	requireReportBusy(t, legacy)
	metrics := request(t, s, http.MethodGet, "/metrics", "", nil)
	if !strings.Contains(metrics.Body.String(), `component="connector",status="503",lock_step="machine_contact",sqlstate="55P03",reason=""} 1`) {
		t.Fatalf("legacy lock contention missing from metrics: %s", metrics.Body.String())
	}

	enableReportRowContact(s)
	runtime := connector
	runtime.Component = "runtime"
	got := make(chan *httptest.ResponseRecorder, 2)
	go func() { got <- request(t, s, http.MethodPost, path, c["token"], connector) }()
	go func() { got <- request(t, s, http.MethodPost, path, c["token"], runtime) }()
	for range 2 {
		requireStatus(t, awaitReportResult(t, got), 200)
	}
	var received, contact time.Time
	requireNoError(t, s.db.QueryRow(`SELECT received_at,last_contact_at FROM lpcc.machine_reports WHERE node_id=$1 AND component='connector'`, node).Scan(&received, &contact))
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], connector), 200)
	var retriedAt, retryContact time.Time
	requireNoError(t, s.db.QueryRow(`SELECT received_at,last_contact_at FROM lpcc.machine_reports WHERE node_id=$1 AND component='connector'`, node).Scan(&retriedAt, &retryContact))
	if !retryContact.After(contact) || !retriedAt.Equal(received) {
		t.Fatalf("exact retry changed observation or missed contact: %v %v %v %v", received, retriedAt, contact, retryContact)
	}
	requireNoError(t, gate.Commit())
	if count(t, s, `SELECT count(*) FROM lpcc.machines WHERE node_id=$1 AND last_status_at IS NOT NULL`, node) != 0 {
		t.Fatal("a new status writer touched the machine row")
	}
}

func TestReportRowContactRetirementAndCredentialFence(t *testing.T) {
	s, c, connector := connectorMachineReport(t)
	enableReportRowContact(s)
	path := "/v1/nodes/" + connector.NodeID + "/status"
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], connector), 200)

	replaced := enroll(t, s, ownerA, strings.Repeat("d", 64))
	stale := connector
	stale.NodeID = replaced["node_id"]
	oldPath := "/v1/nodes/" + stale.NodeID + "/status"
	requireStatus(t, request(t, s, http.MethodPost, oldPath, replaced["token"], stale), 200)
	tx, err := s.db.Begin()
	requireNoError(t, err)
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE lpcc.machines SET credential_version=2 WHERE node_id=$1`, stale.NodeID)
	requireNoError(t, err)
	_, err = tx.Exec(`UPDATE lpcc.enrollments SET credential_version=2 WHERE node_id=$1`, stale.NodeID)
	requireNoError(t, err)
	requireNoError(t, tx.Commit())

	requireStatus(t, request(t, s, http.MethodPost, oldPath, replaced["token"], stale), 401)
	w := request(t, s, http.MethodPost, "/api/orchestrators/"+orchA+"/retirement", "session-a", map[string]string{"mode": "graceful"})
	assertRetirement(t, w, "retiring", 2, 1)
	if count(t, s, `SELECT count(*) FROM lpcc.machines WHERE node_id=$1`, stale.NodeID) != 0 {
		t.Fatal("contact from an old credential kept the machine in the drain set")
	}
}

func TestReportRowContactDowngradePreservesCurrentContact(t *testing.T) {
	s, c, connector := connectorMachineReport(t)
	enableReportRowContact(s)
	path := "/v1/nodes/" + connector.NodeID + "/status"
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], connector), 200)
	var contact, legacy time.Time
	requireNoError(t, s.db.QueryRow(`SELECT last_contact_at FROM lpcc.machine_reports WHERE node_id=$1`, connector.NodeID).Scan(&contact))
	requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 22))
	requireNoError(t, s.db.QueryRow(`SELECT last_status_at FROM lpcc.machines WHERE node_id=$1`, connector.NodeID).Scan(&legacy))
	if !legacy.Equal(contact) {
		t.Fatalf("downgrade lost report contact: %v vs %v", contact, legacy)
	}
}

func readCheckInResponse(t *testing.T, w *httptest.ResponseRecorder) contract.CheckInResponse {
	t.Helper()
	requireStatus(t, w, 200)
	var result contract.CheckInResponse
	requireNoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	return result
}

func TestMachineCheckInPartialResultsAndConfigContact(t *testing.T) {
	s, c, connector := connectorMachineReport(t)
	enableReportRowContact(s)
	s.params.MachineCheckIn = contract.CheckInReportsAndConfig
	node := connector.NodeID
	path := "/v1/nodes/" + node
	var sha string
	requireNoError(t, s.db.QueryRow(`SELECT sha256 FROM lpcc.machine_configs WHERE node_id=$1`, node).Scan(&sha))
	runtime := connector
	runtime.Component = "runtime"
	gate := holdReportLock(t, s, `SELECT pg_advisory_xact_lock(hashtextextended($1::text || ':runtime',17242))`, node)
	w := request(t, s, http.MethodPost, path+"/check-in", c["token"], map[string]any{
		"connector": connector, "runtime": runtime, "sent_at": time.Now(), "budget_ms": 500, "config": contract.CheckInConfig{PublishedSHA256: sha},
	})
	result := readCheckInResponse(t, w)
	if result.Connector == nil || result.Connector.HTTPStatus != 200 || result.Runtime == nil ||
		result.Runtime.HTTPStatus != 503 || result.Runtime.Code != "report_busy" ||
		result.Config == nil || result.Config.HTTPStatus != 200 || result.Config.Changed {
		t.Fatalf("independent check-in results: %s", w.Body.String())
	}
	requireNoError(t, gate.Commit())
	var lastCheck, lastFetch sql.NullTime
	requireNoError(t, s.db.QueryRow(`SELECT last_config_check_at,last_config_fetch_at FROM lpcc.machines WHERE node_id=$1`, node).Scan(&lastCheck, &lastFetch))
	if !lastCheck.Valid || lastFetch.Valid {
		t.Fatal("digest check did not preserve fetch timestamp semantics")
	}

	w = request(t, s, http.MethodPost, path+"/check-in", c["token"], map[string]any{
		"runtime": runtime, "sent_at": time.Now(), "config": contract.CheckInConfig{PublishedSHA256: strings.Repeat("b", 64)},
	})
	result = readCheckInResponse(t, w)
	if result.Runtime == nil || result.Runtime.HTTPStatus != 200 || result.Config == nil || !result.Config.Changed {
		t.Fatalf("config change or runtime retry was lost: %s", w.Body.String())
	}
	if w := request(t, s, http.MethodGet, path+"/config", c["token"], nil); w.Header().Get(contract.CheckInHeader) != contract.CheckInReportsAndConfig {
		t.Fatalf("GET did not advertise check-ins: %v", w.Header())
	}
	requireNoError(t, s.RetireMachine(t.Context(), node))
	w = request(t, s, http.MethodPost, path+"/check-in", c["token"], map[string]any{"connector": connector})
	result = readCheckInResponse(t, w)
	if !result.Terminal || result.Connector != nil {
		t.Fatalf("terminal check-in did not direct the machine back to GET: %s", w.Body.String())
	}
}

func TestMachineCheckInConfigValidationAndReportClockAreIndependent(t *testing.T) {
	s, c, report := connectorMachineReport(t)
	enableReportRowContact(s)
	s.params.MachineCheckIn = contract.CheckInReportsAndConfig
	path := "/v1/nodes/" + report.NodeID + "/check-in"
	report.ObservedAt = time.Now().Add(3 * time.Second)
	input := map[string]any{
		"connector": report, "config": map[string]any{"published_sha256": 1},
		"sent_at": time.Now().Add(7 * time.Second), "reason": "scheduled",
	}
	w := request(t, s, http.MethodPost, path, c["token"], input)
	result := readCheckInResponse(t, w)
	if result.Connector == nil || result.Connector.HTTPStatus != 200 || result.Config == nil || result.Config.Code != "invalid_config_check" {
		t.Fatalf("malformed config rejected a valid report: %s", w.Body.String())
	}
	var uncertain bool
	requireNoError(t, s.db.QueryRow(`SELECT (report->>'clock_uncertain')::boolean FROM lpcc.machine_reports WHERE node_id=$1 AND component='connector'`, report.NodeID).Scan(&uncertain))
	if !uncertain {
		t.Fatal("queueing hid the advancing node clock")
	}
	input["sent_at"] = time.Now()
	w = request(t, s, http.MethodPost, path, c["token"], input)
	result = readCheckInResponse(t, w)
	if result.Connector == nil || result.Connector.HTTPStatus != 200 {
		t.Fatalf("retry changed the stored observation: %s", w.Body.String())
	}
	w = request(t, s, http.MethodPost, path, strings.Repeat("b", 64), input)
	key := machineExchangeResult{operation: "check_in", status: w.Code}
	if _, ok := s.machineExchangeCounts.Load(key); !ok || w.Code != 401 {
		t.Fatalf("check-in authentication failure was not counted: %d", w.Code)
	}
}

func TestMachineCheckInTimesOutOnchainGrantWithoutLosingSiblingItems(t *testing.T) {
	s, _, c := onchainMachine(t)
	enableReportRowContact(s)
	s.params.MachineCheckIn = contract.CheckInReportsAndConfig
	node := c["node_id"]
	grant := issueReportGrant(t, s, c, "a")
	runtime := onchainAdmissionReport(onchainMetadata(t, s, node), grant)
	connector := runtime
	connector.Component, connector.Onchain = "connector", nil
	var sha string
	requireNoError(t, s.db.QueryRow(`SELECT sha256 FROM lpcc.machine_configs WHERE node_id=$1`, node).Scan(&sha))
	gate := holdReportLock(t, s, `SELECT 1 FROM lpcc.onchain_grants WHERE grant_id=$1::uuid FOR NO KEY UPDATE`, grant.GrantID)
	started := time.Now()
	w := request(t, s, http.MethodPost, "/v1/nodes/"+node+"/check-in", c["token"], map[string]any{
		"connector": connector, "runtime": runtime, "sent_at": time.Now(), "budget_ms": 1200,
		"config": contract.CheckInConfig{PublishedSHA256: sha},
	})
	if elapsed := time.Since(started); elapsed >= 2500*time.Millisecond {
		t.Fatalf("grant wait outlasted the shortened check-in deadline: %v", elapsed)
	}
	result := readCheckInResponse(t, w)
	if result.Connector == nil || result.Connector.HTTPStatus != 200 ||
		result.Runtime == nil || result.Runtime.HTTPStatus != 503 || result.Runtime.Code != "report_timeout" ||
		result.Config == nil || result.Config.HTTPStatus != 200 || result.Config.Changed {
		t.Fatalf("grant wait suppressed sibling results or lost its timeout classification: %s", w.Body.String())
	}
	var reportContact, configContact, readyAt sql.NullTime
	requireNoError(t, s.db.QueryRow(`SELECT last_contact_at FROM lpcc.machine_reports WHERE node_id=$1 AND component='connector'`, node).Scan(&reportContact))
	requireNoError(t, s.db.QueryRow(`SELECT last_config_check_at FROM lpcc.machines WHERE node_id=$1`, node).Scan(&configContact))
	requireNoError(t, gate.QueryRow(`SELECT ready_at FROM lpcc.onchain_grants WHERE grant_id=$1::uuid`, grant.GrantID).Scan(&readyAt))
	if !reportContact.Valid || !configContact.Valid || readyAt.Valid {
		t.Fatal("grant wait rolled back sibling commits or changed the grant")
	}
	requireNoError(t, gate.Commit())
}

func TestReportRowContactLetsAppliedOnchainReportCommitWhileConfigFetchHoldsRow(t *testing.T) {
	s, _, c := onchainMachine(t)
	node := c["node_id"]
	report := onchainAdmissionReport(onchainMetadata(t, s, node), issueReportGrant(t, s, c, "a"))
	enableReportRowContact(s)
	gate := holdReportLock(t, s, `UPDATE lpcc.machines SET last_config_fetch_at=now() WHERE node_id=$1`, node)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(t, s, http.MethodPost, "/v1/nodes/"+node+"/status", c["token"], report) }()
	requireStatus(t, awaitReportResult(t, done), 200)
	if count(t, s, `SELECT count(*) FROM lpcc.machine_reports WHERE node_id=$1 AND component='runtime' AND last_contact_at IS NOT NULL`, node) != 1 ||
		count(t, s, `SELECT count(*) FROM lpcc.onchain_grants WHERE node_id=$1 AND ready_at IS NOT NULL`, node) != 1 {
		t.Fatal("applied report did not commit evidence, contact, and grant readiness together")
	}
	requireNoError(t, gate.Commit())
}

func TestGracefulRetirementSeesReportContactCommittedWhileWaiting(t *testing.T) {
	s, c, connector := connectorMachineReport(t)
	enableReportRowContact(s)
	node := connector.NodeID
	requireStatus(t, request(t, s, http.MethodPost, "/v1/nodes/"+node+"/status", c["token"], connector), 200)
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET last_contact_at=now()-interval '3 minutes' WHERE node_id=$1`, node)
	gate := holdReportLock(t, s, `SELECT 1 FROM lpcc.machines WHERE node_id=$1 FOR KEY SHARE`, node)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- request(t, s, http.MethodPost, "/api/orchestrators/"+orchA+"/retirement", "session-a", map[string]string{"mode": "graceful"})
	}()
	waitForStateLock(t, s, "SELECT node_id FROM lpcc.machines WHERE orchestrator_address=%FOR UPDATE", 1)
	var touched bool
	requireNoError(t, gate.QueryRow(`SELECT lpcc.touch_machine_report_contact($1,'connector',1)`, node).Scan(&touched))
	if !touched {
		t.Fatal("expected an existing connector report")
	}
	requireNoError(t, gate.Commit())
	assertRetirement(t, awaitReportResult(t, done), "retiring", 1, 1)
}

func TestLegacyReportWriterReplacesContactWhenCredentialChanges(t *testing.T) {
	s, c, connector := connectorMachineReport(t)
	enableReportRowContact(s)
	node := connector.NodeID
	path := "/v1/nodes/" + node + "/status"
	requireStatus(t, request(t, s, http.MethodPost, path, c["token"], connector), 200)
	var prior time.Time
	requireNoError(t, s.db.QueryRow(`UPDATE lpcc.machine_reports SET last_contact_at=now()+interval '1 hour' WHERE node_id=$1 RETURNING last_contact_at`, node).Scan(&prior))

	tx, err := s.db.Begin()
	requireNoError(t, err)
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE lpcc.machines SET credential_version=2,last_status_at=NULL WHERE node_id=$1`, node)
	requireNoError(t, err)
	_, err = tx.Exec(`UPDATE lpcc.enrollments SET credential_version=2 WHERE node_id=$1`, node)
	requireNoError(t, err)
	requireNoError(t, tx.Commit())
	machine, err := s.machineEnrollment(t.Context(), node)
	requireNoError(t, err)

	// The seven-argument fast path is the entry point a schema-020 API uses.
	// Its shared write function must replace the old version's contact even
	// when the old API continues to touch the machine timestamp.
	var result string
	connector.CredentialVersion = 2
	payload, err := json.Marshal(connector)
	requireNoError(t, err)
	requireNoError(t, s.db.QueryRow(`SELECT lpcc.record_active_machine_report($1,'connector',1,$2,'{}'::jsonb,$3,false)`,
		node, machine.CredentialVersion, string(payload)).Scan(&result))
	if result != "accepted" {
		t.Fatalf("legacy report writer returned %q", result)
	}
	var current, machineContact time.Time
	requireNoError(t, s.db.QueryRow(`SELECT r.last_contact_at,m.last_status_at
 FROM lpcc.machine_reports r JOIN lpcc.machines m USING(node_id)
 WHERE r.node_id=$1 AND r.credential_version=m.credential_version`, node).Scan(&current, &machineContact))
	if !current.Before(prior) || machineContact.Before(current) {
		t.Fatalf("unexpected prior/current/legacy contact after rotation: %v %v %v", prior, current, machineContact)
	}
}
