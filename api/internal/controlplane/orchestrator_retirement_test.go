package controlplane

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"
)

func assertRetirement(t *testing.T, w *httptest.ResponseRecorder, status string, total, remaining int64) orchestratorRetirement {
	t.Helper()
	requireStatus(t, w, 200)
	var result orchestratorRetirement
	requireNoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	if result.Status != status || result.MachineCount != total || result.RemainingMachines != remaining || result.RequestedAt == nil {
		t.Fatalf("unexpected retirement progress: %s", w.Body.String())
	}
	return result
}

func TestImmediateOrchestratorRetirement(t *testing.T) {
	s, provider := tunnelTestServer(t)
	a := enroll(t, s, ownerA, strings.Repeat("a", 64))
	readyTunnel(t, s, a)
	enroll(t, s, ownerA, strings.Repeat("c", 64))
	b := enroll(t, s, ownerB, strings.Repeat("b", 64))
	execSQL(t, s.db, `INSERT INTO lpcc.orchestrator_memberships VALUES($1,$2)`, ownerB, orchA)
	path := "/api/orchestrators/" + orchA + "/retirement"
	input := map[string]string{"mode": "immediate", "reason": "Fleet replaced"}
	w := request(t, s, "POST", path, "session-b", input)
	assertRetirement(t, w, "retired", 2, 0)
	if retry := request(t, s, "POST", path, "session-b", map[string]string{"mode": "immediate"}); retry.Body.String() != w.Body.String() || retry.Code != 200 {
		t.Fatal("retry changed the retirement", retry.Body.String())
	}
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE action='orchestrator.retire' AND actor_id=$1 AND target_id=$2`, ownerB, orchA) != 1 {
		t.Fatal("expected one retirement audit event from the member")
	}
	active := request(t, s, "GET", "/api/orchestrators", "session-b", nil)
	if !strings.Contains(active.Body.String(), orchB) || strings.Contains(active.Body.String(), orchA) {
		t.Fatal(active.Body.String())
	}
	for _, session := range []string{"session-a", "session-b"} {
		history := request(t, s, "GET", "/api/orchestrators/retirements", session, nil)
		requireStatus(t, history, 200)
		if !strings.Contains(history.Body.String(), orchA) || strings.Contains(history.Body.String(), "Fleet replaced") || strings.Contains(history.Body.String(), "requested_by") {
			t.Fatal(history.Body.String())
		}
	}
	if count(t, s, `SELECT count(*) FROM lpcc.machines WHERE node_id=$1`, b["node_id"]) != 1 {
		t.Fatal("another orchestrator lost its machine")
	}
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+a["node_id"]+"/tunnel/connector-token", a["token"], map[string]any{}), 401)
	requireStatus(t, request(t, s, "POST", "/api/orchestrators", "session-a", map[string]string{"address": orchA}), 409)
	requireStatus(t, request(t, s, "POST", "/api/bootstrap-token", "session-a", map[string]string{"orchestrator_address": orchA}), 403)
	requireStatus(t, request(t, s, "GET", "/api/operator/apps?orchestrator_address="+orchA, "session-a", nil), 403)
	requireStatus(t, request(t, s, "PUT", "/api/operator/apps/example/policy?orchestrator_address="+orchA, "session-a", map[string]any{"denied": true, "expected_generation": 0}), 403)
	requireStatus(t, request(t, s, "GET", "/internal/users/"+ownerA+"/orchestrators/"+orchA, s.params.SecretsMetadataToken, nil), 403)
	requireStatus(t, request(t, s, "POST", "/api/orchestrators/"+orchA+"/invitations", "session-a", nil), 403)
	driveTunnels(t, s)
	if len(provider.resources) != 0 || count(t, s, `SELECT count(*) FROM lpcc.machine_states WHERE node_id=$1 AND state->>'cleanup_complete'='true'`, a["node_id"]) != 1 {
		t.Fatal("provider cleanup did not finish")
	}
	terminal := request(t, s, "GET", "/v1/nodes/"+a["node_id"]+"/config", a["token"], nil)
	requireStatus(t, terminal, 200)
	if terminal.Header().Get("X-Livepeer-Terminal") != "true" {
		t.Fatal("retired machine did not receive terminal configuration")
	}
}

func TestGracefulOrchestratorRetirement(t *testing.T) {
	s := newTestServer(t)
	fetched := enroll(t, s, ownerA, strings.Repeat("a", 64))
	reported := enroll(t, s, ownerA, strings.Repeat("b", 64))
	offline := enroll(t, s, ownerA, strings.Repeat("c", 64))
	requireStatus(t, request(t, s, "GET", "/v1/nodes/"+fetched["node_id"]+"/config", fetched["token"], nil), 200)
	reportRuntime(t, s, reported, "runtime", false)
	var retry json.RawMessage
	execSQL(t, s.db, `UPDATE lpcc.machines SET last_status_at=NULL WHERE node_id=$1`, reported["node_id"])
	requireNoError(t, s.db.QueryRow(`UPDATE lpcc.machine_reports SET received_at=now()-interval '3 minutes' WHERE node_id=$1 RETURNING report`, reported["node_id"]).Scan(&retry))
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+reported["node_id"]+"/status", reported["token"], retry), 200)
	if count(t, s, `SELECT count(*) FROM lpcc.machine_reports WHERE node_id=$1 AND received_at < now()-interval '2 minutes'`, reported["node_id"]) != 1 {
		t.Fatal("accepted retry refreshed the original observation")
	}
	execSQL(t, s.db, `UPDATE lpcc.machines SET last_config_fetch_at=now()-interval '3 minutes',last_status_at=now()-interval '3 minutes' WHERE node_id=$1`, offline["node_id"])
	path := "/api/orchestrators/" + orchA + "/retirement"
	mode := map[string]string{"mode": "graceful"}
	// The contact window uses the database clock even when the API host is ahead.
	s.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	assertRetirement(t, request(t, s, "POST", path, "session-a", mode), "retiring", 3, 2)
	s.now = nil
	if count(t, s, `SELECT count(*) FROM lpcc.enrollments WHERE node_id=$1 AND retired_at IS NOT NULL`, offline["node_id"]) != 1 {
		t.Fatal("stale contact kept an offline machine enrolled")
	}
	requireStatus(t, request(t, s, "POST", path, "session-a", map[string]string{"mode": "immediate"}), 409)
	grant, _, err := s.params.signEnrollment(ownerA, orchA, s.currentTime())
	requireNoError(t, err)
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+fetched["node_id"]+"/credentials/refresh", grant, map[string]any{
		"fingerprint": strings.Repeat("a", 64), "install_dir": "/opt/livepeer", "operation_id": uuid.New().String(), "expected_credential_version": 1, "management_proof": fetched["token"],
	}), 403)
	requireNoError(t, s.reconcile(t.Context()))
	reportRuntime(t, s, fetched, "runner", true)
	requireNoError(t, s.reconcile(t.Context()))
	assertRetirement(t, request(t, s, "POST", path, "session-a", mode), "retiring", 3, 1)
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET rollout=jsonb_set(rollout,'{drain_started_at}',to_jsonb(now()-interval '1 day')) WHERE node_id=$1`, reported["node_id"])
	requireNoError(t, s.reconcile(t.Context()))
	assertRetirement(t, request(t, s, "POST", path, "session-a", mode), "retiring", 3, 1)
	adminA(t, s)
	requireStatus(t, request(t, s, "POST", path+"/force", "session-a", map[string]string{"reason": "  "}), 400)
	force := map[string]string{"reason": "Drain deadline expired"}
	w := request(t, s, "POST", path+"/force", "session-a", force)
	assertRetirement(t, w, "retired", 3, 0)
	if count(t, s, `SELECT count(*) FROM lpcc.orchestrators WHERE address=$1 AND retirement_forced_at >= retirement_requested_at`, orchA) != 1 {
		t.Fatal("force date preceded the request date")
	}
	assertRetirement(t, request(t, s, "POST", path+"/force", "session-a", map[string]string{"reason": "Already handled"}), "retired", 3, 0)
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE action='orchestrator.retire.force' AND target_id=$1`, orchA) != 1 {
		t.Fatal("force retry duplicated audit")
	}
	history := request(t, s, "GET", "/api/admin/orchestrators", "session-a", nil)
	requireStatus(t, history, 200)
	if !strings.Contains(history.Body.String(), `"forced_by":"`+ownerA+`"`) || !strings.Contains(history.Body.String(), `"force_reason":"Drain deadline expired"`) {
		t.Fatal(history.Body.String())
	}
}

func TestOrchestratorRetirementAuthorization(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	b := enroll(t, s, ownerB, strings.Repeat("b", 64))
	requireStatus(t, request(t, s, "GET", "/v1/nodes/"+b["node_id"]+"/config", b["token"], nil), 200)
	memberPath := "/api/orchestrators/" + orchB + "/retirement"
	adminPath := "/api/admin/orchestrators/" + orchB + "/retirement"
	memberOwnPath := "/api/orchestrators/" + orchA + "/retirement"
	adminOwnPath := "/api/admin/orchestrators/" + orchA + "/retirement"
	mode := map[string]string{"mode": "immediate"}
	reason := map[string]string{"mode": "graceful", "reason": "  Account closed  "}
	for _, suffix := range []string{"", "/force"} {
		body := reason
		if suffix != "" {
			body = map[string]string{"reason": "Account closed"}
		}
		requireStatus(t, request(t, s, "POST", memberPath+suffix, "session-a", body), 403)
		requireStatus(t, request(t, s, "POST", adminPath+suffix, "session-b", body), 403)
		requireStatus(t, request(t, s, "POST", memberOwnPath+suffix, "session-b", body), 403)
		requireStatus(t, request(t, s, "POST", adminOwnPath+suffix, "session-b", body), 403)
	}
	requireStatus(t, request(t, s, "POST", memberOwnPath, "session-a", mode), 400)
	requireStatus(t, request(t, s, "POST", adminOwnPath, "session-a", mode), 400)
	requireStatus(t, request(t, s, "POST", adminPath, "session-a", mode), 400)
	requireStatus(t, request(t, s, "POST", adminPath+"/force", "session-a", map[string]string{"reason": "Account closed"}), 409)
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE action='orchestrator.retire.force' AND actor_id=$1 AND target_id=$2 AND outcome='failure' AND reason='orchestrator_not_retiring'`, ownerA, orchB) != 1 {
		t.Fatal("administrator failure did not produce an audit event")
	}
	assertRetirement(t, request(t, s, "POST", adminPath, "session-a", reason), "retiring", 1, 1)
	requireStatus(t, request(t, s, "POST", adminPath+"/force", "session-a", map[string]string{}), 400)
	requireStatus(t, request(t, s, "GET", "/api/admin/orchestrators", "session-b", nil), 403)
	assertRetirement(t, request(t, s, "POST", adminPath+"/force", "session-a", map[string]string{"reason": "Host disconnected"}), "retired", 1, 0)
	assertRetirement(t, request(t, s, "POST", adminOwnPath, "session-a", map[string]string{"mode": "immediate", "reason": "Unused"}), "retired", 0, 0)
	history := request(t, s, "GET", "/api/admin/orchestrators", "session-a", nil)
	requireStatus(t, history, 200)
	if !strings.Contains(history.Body.String(), `"requested_by":"`+ownerA+`"`) || !strings.Contains(history.Body.String(), `"reason":"Account closed"`) ||
		!strings.Contains(history.Body.String(), `"force_reason":"Host disconnected"`) {
		t.Fatal(history.Body.String())
	}
	if w := request(t, s, "GET", "/api/orchestrators/retirements", "session-a", nil); w.Code != 200 || strings.Contains(w.Body.String(), orchB) {
		t.Fatal("nonmember saw retirement via workspace route", w.Body.String())
	}
}

func TestOrchestratorRetirementCountsAcceptedAppStatus(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	a := enroll(t, s, ownerB, strings.Repeat("a", 64))
	revision := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, a, revision, 0, 1), 202)
	set, digest, _ := appBundle(t, s, a)
	execSQL(t, s.db, `UPDATE lpcc.machines SET last_config_fetch_at=NULL WHERE node_id=$1`, a["node_id"])
	requireStatus(t, appReport(t, s, a, set.Entries[0], digest, "applied"), 200)
	execSQL(t, s.db, `UPDATE lpcc.machines SET last_status_at=NULL WHERE node_id=$1`, a["node_id"])
	requireStatus(t, appReport(t, s, a, set.Entries[0], digest, "applied"), 200)
	assertRetirement(t, request(t, s, "POST", "/api/orchestrators/"+orchB+"/retirement", "session-b", map[string]string{"mode": "graceful"}), "retiring", 1, 1)
}

func TestOrchestratorRetirementRollsBackWithAudit(t *testing.T) {
	s := newTestServer(t)
	a := enroll(t, s, ownerA, strings.Repeat("a", 64))
	path := "/api/orchestrators/" + orchA + "/retirement"
	requireStatus(t, request(t, s, "POST", path, "session-a", map[string]string{"mode": "immediate", "reason": "Invalid\x00reason"}), 400)
	execSQL(t, s.db, `ALTER TABLE lpcc.admin_audit_events ADD CHECK (action<>'orchestrator.retire')`)
	requireStatus(t, request(t, s, "POST", path, "session-a", map[string]string{"mode": "immediate"}), 503)
	if count(t, s, `SELECT count(*) FROM lpcc.machines WHERE node_id=$1`, a["node_id"]) != 1 ||
		count(t, s, `SELECT count(*) FROM lpcc.orchestrators WHERE address=$1 AND retirement_requested_at IS NULL`, orchA) != 1 ||
		count(t, s, `SELECT count(*) FROM lpcc.enrollments WHERE node_id=$1 AND retired_at IS NULL`, a["node_id"]) != 1 {
		t.Fatal("failed audit committed part of the retirement")
	}
}

func TestOrchestratorRetirementFencesEnrollmentAndInvitation(t *testing.T) {
	s := newTestServer(t)
	a := enroll(t, s, ownerA, strings.Repeat("a", 64))
	invite := invitation(t, s, "session-a", orchA)
	grant, _, err := s.params.signEnrollment(ownerA, orchA, s.currentTime())
	requireNoError(t, err)
	block, err := s.db.Begin()
	requireNoError(t, err)
	defer block.Rollback()
	_, err = block.Exec(`SELECT 1 FROM lpcc.machines WHERE node_id=$1 FOR UPDATE`, a["node_id"])
	requireNoError(t, err)
	retiring := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		retiring <- request(t, s, "POST", "/api/orchestrators/"+orchA+"/retirement", "session-a", map[string]string{"mode": "immediate"})
	}()
	waitForStateLock(t, s, "%", 1)
	registering := make(chan *httptest.ResponseRecorder, 1)
	accepting := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		registering <- request(t, s, "POST", "/v1/nodes/register", grant, registrationBody(ownerA, strings.Repeat("d", 64), grant))
	}()
	go func() {
		accepting <- request(t, s, "POST", "/api/orchestrator-invitations/accept", "session-b", map[string]string{"token": invite})
	}()
	waitForStateLock(t, s, "%", 3)
	requireNoError(t, block.Commit())
	assertRetirement(t, <-retiring, "retired", 1, 0)
	requireStatus(t, <-registering, 403)
	requireStatus(t, <-accepting, 403)
	if count(t, s, `SELECT count(*) FROM lpcc.machines WHERE orchestrator_address=$1`, orchA) != 0 ||
		count(t, s, `SELECT count(*) FROM lpcc.orchestrator_memberships WHERE orchestrator_address=$1`, orchA) != 1 {
		t.Fatal("a machine or membership was added after retirement")
	}
}

func TestOrchestratorRetirementIncludesConcurrentEnrollment(t *testing.T) {
	s := newTestServer(t)
	grant, _, err := s.params.signEnrollment(ownerA, orchA, s.currentTime())
	requireNoError(t, err)
	claim, err := s.params.enrollmentGrant(grant, s.currentTime(), false)
	requireNoError(t, err)
	block, err := s.db.Begin()
	requireNoError(t, err)
	defer block.Rollback()
	requireNoError(t, lockEnrollmentGrant(t.Context(), block, claim.ID))
	registering := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		registering <- request(t, s, "POST", "/v1/nodes/register", grant, registrationBody(ownerA, strings.Repeat("a", 64), grant))
	}()
	waitForStateLock(t, s, "%", 1)
	retiring := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		retiring <- request(t, s, "POST", "/api/orchestrators/"+orchA+"/retirement", "session-a", map[string]string{"mode": "immediate"})
	}()
	waitForStateLock(t, s, "%", 2)
	requireNoError(t, block.Commit())
	requireStatus(t, <-registering, 200)
	assertRetirement(t, <-retiring, "retired", 1, 0)
}

func TestOrchestratorRetirementMigration(t *testing.T) {
	s := newTestServer(t)
	active := enroll(t, s, ownerA, strings.Repeat("a", 64))
	rotated := enroll(t, s, ownerA, strings.Repeat("b", 64))
	requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 14))
	execSQL(t, s.db, `UPDATE lpcc.machines SET credential_version=2 WHERE node_id=$1`, rotated["node_id"])
	execSQL(t, s.db, `UPDATE lpcc.enrollments SET credential_version=2 WHERE node_id=$1`, rotated["node_id"])
	execSQL(t, s.db, `INSERT INTO lpcc.machine_reports(node_id,component,generation,credential_version,report,received_at) VALUES
 ($1,'runtime',1,1,'{}',now()-interval '3 minutes'),($1,'connector',1,1,'{}',now()),
 ($2,'runtime',1,1,'{}',now()),($2,'connector',1,2,'{}',now()-interval '3 minutes')`, active["node_id"], rotated["node_id"])
	requireNoError(t, Migrate(t.Context(), s.db))
	assertRetirement(t, request(t, s, "POST", "/api/orchestrators/"+orchA+"/retirement", "session-a", map[string]string{"mode": "graceful"}), "retiring", 2, 1)
	requireStatus(t, request(t, s, "GET", "/v1/nodes/"+active["node_id"]+"/config", active["token"], nil), 200)
	if err := rollbackMigrationsThrough(t.Context(), s.db, 14); err == nil || !strings.Contains(err.Error(), "orchestrator retirement records must be retained") {
		t.Fatalf("expected rollback protection, got %v", err)
	}
}
