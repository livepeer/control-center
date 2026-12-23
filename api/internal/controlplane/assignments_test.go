package controlplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/gvisor"
	"github.com/livepeer/control-center/schema"
)

func publishAssignmentRevision(t *testing.T, s *Server, source, parent string) CatalogRevision {
	t.Helper()
	r, status := revisionResponse(t, s, source, parent, parent == "")
	if status != 201 {
		t.Fatal(status)
	}
	return r
}
func appPath(c map[string]string, r CatalogRevision) string {
	return "/api/admin/machines/" + c["node_id"] + "/apps/" + r.RevisionID
}
func putApp(t *testing.T, s *Server, c map[string]string, r CatalogRevision, g int64, n int) *httptest.ResponseRecorder {
	t.Helper()
	return request(t, s, "PUT", appPath(c, r), "session-a", map[string]any{"digest": r.Digest, "expected_generation": g, "replicas": n})
}
func appBundle(t *testing.T, s *Server, c map[string]string) (schema.AppAssignmentSetV1, string, map[string]string) {
	t.Helper()
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := request(t, s, "GET", "/v1/nodes/"+c["node_id"]+"/config", c["token"], nil)
	requireStatus(t, w, 200)
	files := archiveFiles(t, w.Body.Bytes())
	intent := []byte(files["app-desired/intent.json"])
	if len(intent) == 0 {
		t.Fatalf("missing app intent: runtime metadata %s", files["runtime.json"])
	}
	set, err := schema.DecodeAssignmentSet(intent)
	if err != nil {
		t.Fatal(err)
	}
	return set, schema.Digest(intent), files
}
func appReport(t *testing.T, s *Server, c map[string]string, a schema.AppAssignment, digest, phase string) *httptest.ResponseRecorder {
	t.Helper()
	reason := ""
	if phase == "failed" {
		reason = "reconcile_failed"
	}
	return request(t, s, "POST", "/v1/nodes/"+c["node_id"]+"/apps/"+a.RevisionID+"/status", c["token"], assignmentReport{NodeID: c["node_id"], CredentialVersion: 1, Generation: a.Generation, ActivationGeneration: a.ActivationGeneration, AppsDigest: digest, Phase: phase, Reason: reason})
}
func findApp(t *testing.T, set schema.AppAssignmentSetV1, id string) schema.AppAssignment {
	t.Helper()
	for _, a := range set.Entries {
		if a.RevisionID == id {
			return a
		}
	}
	t.Fatal("assignment missing", id)
	return schema.AppAssignment{}
}
func TestMachineAssignmentsDeliveryAndSequentialReplacement(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, strings.Repeat("a", 64))
	other := enroll(t, s, ownerB, strings.Repeat("b", 64))
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := request(t, s, "GET", "/v1/nodes/"+other["node_id"]+"/config", other["token"], nil).Header().Get("ETag")
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, c, r, 0, 2), 202)
	set, digest, files := appBundle(t, s, c)
	initial := findApp(t, set, r.RevisionID)
	var runtime machineconfig.Runtime
	json.Unmarshal([]byte(files["runtime.json"]), &runtime)
	if runtime.Generation != 1 || initial.Generation != 1 || initial.ActivationGeneration != 1 || !initial.StartAllowed {
		t.Fatal("invalid initial generation")
	}
	unchanged := request(t, s, "GET", "/v1/nodes/"+other["node_id"]+"/config", other["token"], nil).Header().Get("ETag")
	if unchanged != before {
		t.Fatal("cross-machine config changed")
	}
	audits := count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events`)
	requireStatus(t, putApp(t, s, c, r, 0, 2), 200)
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events`) != audits {
		t.Fatal("retry audited twice")
	}
	next := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `app_version = "1"`, `app_version = "2"`, 1), r.RevisionID)
	_, sameDigest, _ := appBundle(t, s, c)
	if sameDigest != digest {
		t.Fatal("catalog publish mutated placement")
	}
	beta := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `name = "whoami"`, `name = "beta"`, 1), "")
	requireStatus(t, putApp(t, s, c, beta, 0, 1), 202)
	replace := map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 0, "replicas": 3}}
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", replace), 202)
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", replace), 200)
	implicitRetry := map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 0}}
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", implicitRetry), 409)
	currentReplacement := map[string]any{"expected_generation": 2, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 1}}
	auditsBeforeNoop := count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events`)
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", currentReplacement), 200)
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events`) != auditsBeforeNoop {
		t.Fatal("replacement no-op changed audit history")
	}
	blocked, blockedDigest, _ := appBundle(t, s, c)
	target := findApp(t, blocked, next.RevisionID)
	source := findApp(t, blocked, r.RevisionID)
	if target.StartAllowed || target.StartAfter == nil || source.Desired != "absent" || source.Generation != 2 {
		t.Fatal("replacement not sequential")
	}
	requireStatus(t, appReport(t, s, c, target, blockedDigest, "applied"), 409)
	requireStatus(t, putApp(t, s, c, r, 2, 2), 409)
	requireStatus(t, appReport(t, s, c, source, blockedDigest, "removed"), 200)
	unblocked, unblockedDigest, afterFiles := appBundle(t, s, c)
	target = findApp(t, unblocked, next.RevisionID)
	if !target.StartAllowed || target.Generation != 1 || target.ActivationGeneration != 1 {
		t.Fatal("cleanup did not release target")
	}
	status := request(t, s, "GET", "/api/machines/"+c["node_id"]+"/status", "session-a", nil)
	requireStatus(t, status, 200)
	var observed machineObservation
	if err := json.Unmarshal(status.Body.Bytes(), &observed); err != nil {
		t.Fatal(err)
	}
	released := false
	for _, a := range observed.Assignments {
		if a.RevisionID == target.RevisionID {
			health := target.Revision.Definition.Health.Readiness
			released = a.StartAllowed && a.Health.Type == health.Type && a.Health.Timeout == health.Timeout &&
				a.Health.FailureThreshold == health.FailureThreshold
		}
	}
	if !released {
		t.Fatalf("status missed released replacement: %+v", observed.Assignments)
	}
	if files["system/node/orchestrator.yaml"] != afterFiles["system/node/orchestrator.yaml"] {
		t.Fatal("assignment edit replaced Node")
	}
	requireStatus(t, appReport(t, s, c, source, blockedDigest, "removed"), 200)
	requireStatus(t, putApp(t, s, c, beta, 1, 2), 202)
	appBundle(t, s, c)
	requireStatus(t, appReport(t, s, c, target, unblockedDigest, "applied"), 200)
	requireStatus(t, appReport(t, s, c, target, unblockedDigest, "failed"), 200)
	requireStatus(t, putApp(t, s, c, r, 2, 2), 202)
	requireStatus(t, appReport(t, s, c, source, blockedDigest, "removed"), 200)
	requireStatus(t, putApp(t, s, c, r, 3, 3), 202)
	requireStatus(t, putApp(t, s, c, r, 3, 3), 200)
	head, err := machineapps.Head(t.Context(), s.db, c["node_id"], r.RevisionID)
	if err != nil || head.Generation != 4 || head.ActivationGeneration != 3 {
		t.Fatal(head, err)
	}
	requireStatus(t, putApp(t, s, c, r, 4, 2), 202)
	requireStatus(t, putApp(t, s, c, r, 3, 3), 409)
	requireStatus(t, appReport(t, s, c, initial, digest, "applied"), 409)
	requireStatus(t, request(t, s, "GET", appPath(c, r), "session-a", nil), 200)
	s.db.SetMaxOpenConns(1)
	defer s.db.SetMaxOpenConns(0)
	listing := request(t, s, "GET", "/api/admin/machines/"+c["node_id"]+"/apps?limit=1", "session-a", nil)
	requireStatus(t, listing, 200)
	var page struct {
		Assignments []machineapps.Version `json:"assignments"`
		Next        *string               `json:"next_after_revision_id"`
	}
	if err := json.Unmarshal(listing.Body.Bytes(), &page); err != nil || len(page.Assignments) != 1 || page.Next == nil {
		t.Fatal("assignment pagination", err, listing.Body.String())
	}
	requireStatus(t, request(t, s, "GET", appPath(c, r)+"?before_generation=bad", "session-a", nil), 400)
}
func TestListAssignmentsCleanupPrerequisitesAndPagination(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	machine := enroll(t, s, ownerA, strings.Repeat("1", 64))
	other := enroll(t, s, ownerB, strings.Repeat("2", 64))
	node := machine["node_id"]
	path := "/api/admin/machines/" + node + "/apps"
	var page struct {
		Assignments []machineapps.Version `json:"assignments"`
		Next        *string               `json:"next_after_revision_id"`
		Generation  int64                 `json:"apps_generation"`
		Published   int64                 `json:"published_generation"`
		Failure     *string               `json:"delivery_error"`
		LastFetch   *time.Time            `json:"last_config_fetch_at"`
	}
	read := func(url string) {
		t.Helper()
		w := request(t, s, "GET", url, "session-a", nil)
		requireStatus(t, w, 200)
		page.Assignments = nil
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
	}
	read(path)
	if page.Assignments == nil || len(page.Assignments) != 0 || page.Next != nil || page.Generation != 0 || page.Published != 0 || page.Failure != nil || page.LastFetch != nil {
		t.Fatal("empty machine", page)
	}
	requireStatus(t, request(t, s, "GET", "/api/admin/machines/missing/apps?limit=bad", "session-a", nil), 404)
	requireStatus(t, request(t, s, "GET", path+"?limit=bad", "session-a", nil), 400)
	requireStatus(t, request(t, s, "GET", path+"?after_revision_id=bad", "session-a", nil), 400)

	parent := ""
	revision := 0
	publish := func() CatalogRevision {
		t.Helper()
		revision++
		r := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `app_version = "1"`, fmt.Sprintf(`app_version = "%d"`, revision), 1), parent)
		parent = r.RevisionID
		return r
	}
	appendVersion := func(n string, a schema.AppAssignment) {
		t.Helper()
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		execSQL(t, s.db, `INSERT INTO lpcc.machine_app_versions(node_id,revision_id,generation,intent,actor_id) VALUES($1,$2,$3,$4,$5)`, n, a.RevisionID, a.Generation, string(raw), ownerA)
	}
	complete := func(n string, a schema.AppAssignment, phase string) {
		t.Helper()
		execSQL(t, s.db, `INSERT INTO lpcc.machine_app_completions(node_id,revision_id,generation,activation_generation,phase,apps_digest) VALUES($1,$2,$3,$4,$5,'fixture')`, n, a.RevisionID, a.Generation, a.ActivationGeneration, phase)
	}
	source := publish()
	a := schema.AppAssignment{RevisionRef: schema.RevisionRef{RevisionID: source.RevisionID, Digest: source.Digest}, Generation: 1, ActivationGeneration: 1, Desired: "present", StartAllowed: true}
	appendVersion(node, a)
	complete(node, a, "applied")
	a = a.Absent()
	a.Generation = 2
	appendVersion(node, a)
	complete(node, a, "removed")
	a.Generation = 3 // The exact historical removal still releases its dependent.
	appendVersion(node, a)
	crossNode := publish()
	a.RevisionRef = schema.RevisionRef{RevisionID: crossNode.RevisionID, Digest: crossNode.Digest}
	a.Generation = 2
	appendVersion(node, a)
	appendVersion(other["node_id"], a)
	complete(other["node_id"], a, "removed")
	completed := publish()
	a.RevisionRef = schema.RevisionRef{RevisionID: completed.RevisionID, Digest: completed.Digest}
	appendVersion(node, a)
	complete(node, a, "removed")

	want := map[string]bool{source.RevisionID: false, crossNode.RevisionID: false, completed.RevisionID: false}
	for _, tc := range []struct {
		prerequisite *schema.AppStartAfter
		allowed      bool
	}{
		{nil, true},
		{&schema.AppStartAfter{RevisionID: source.RevisionID, Generation: 2}, true},
		{&schema.AppStartAfter{RevisionID: source.RevisionID, Generation: 1}, false}, // Applied is not removed.
		{&schema.AppStartAfter{RevisionID: source.RevisionID, Generation: 3}, false}, // Another generation was removed.
		{&schema.AppStartAfter{RevisionID: crossNode.RevisionID, Generation: 2}, false},
	} {
		r := publish()
		a := schema.AppAssignment{RevisionRef: schema.RevisionRef{RevisionID: r.RevisionID, Digest: r.Digest}, Generation: 1, ActivationGeneration: 1, Desired: "present", StartAfter: tc.prerequisite, StartAllowed: !tc.allowed}
		if tc.prerequisite == nil {
			a.StartAllowed = true
		}
		appendVersion(node, a)
		execSQL(t, s.db, `INSERT INTO lpcc.machine_app_requests(node_id,revision_id,intent) SELECT node_id,revision_id,intent FROM lpcc.machine_app_heads WHERE node_id=$1 AND revision_id=$2`, node, r.RevisionID)
		want[r.RevisionID] = tc.allowed
	}
	last := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	execSQL(t, s.db, `UPDATE lpcc.machines SET last_config_fetch_at=$2 WHERE node_id=$1`, node, last)
	execSQL(t, s.db, `INSERT INTO lpcc.machine_states(node_id,state,apps_generation,apps_error) VALUES($1,'{}',9,'render_failed') ON CONFLICT(node_id) DO UPDATE SET apps_generation=9,apps_error='render_failed'`, node)
	execSQL(t, s.db, `INSERT INTO lpcc.machine_app_deliveries(node_id,apps_digest,bundle_sha256,apps_generation,entries,terminal) VALUES($1,$2,$3,4,'[]',false),($1,$4,$3,7,'[]',false)`, node, "sha256:"+strings.Repeat("a", 64), strings.Repeat("b", 64), "sha256:"+strings.Repeat("c", 64))

	s.db.SetMaxOpenConns(1)
	previous, seen := "", 0
	for url := path + "?limit=2"; ; {
		read(url)
		if page.Generation != 9 || page.Published != 7 || page.Failure == nil || *page.Failure != "render_failed" || page.LastFetch == nil || !page.LastFetch.Equal(last) {
			t.Fatal("delivery metadata", page)
		}
		for _, v := range page.Assignments {
			allowed, ok := want[v.RevisionID]
			if !ok || v.RevisionID <= previous || v.StartAllowed != allowed {
				t.Fatal("assignment order or prerequisite", v)
			}
			if v.RevisionID == completed.RevisionID && v.CompletedAt == nil {
				t.Fatal("completed removal omitted")
			}
			if v.StartAfter != nil && (v.Requested == nil || v.Requested.StartAllowed == v.StartAllowed) {
				t.Fatal("derived permission changed requested intent", v)
			}
			previous = v.RevisionID
			seen++
		}
		if page.Next == nil {
			break
		}
		if len(page.Assignments) != 2 || *page.Next != previous {
			t.Fatal("invalid next cursor", page)
		}
		url = path + "?limit=2&after_revision_id=" + *page.Next
	}
	if seen != len(want) {
		t.Fatal("incomplete listing", seen, len(want))
	}
	read(path + "?after_revision_id=" + previous)
	if page.Assignments == nil || len(page.Assignments) != 0 || page.Next != nil {
		t.Fatal("cursor beyond last head", page)
	}
}

func TestAssignmentAuthorizationPolicyAndInvalidChanges(t *testing.T) {
	s := newTestServer(t)
	grant := adminA(t, s)
	c := enroll(t, s, ownerB, strings.Repeat("c", 64))
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	body := map[string]any{"digest": r.Digest, "expected_generation": 0}
	for _, token := range []string{"", "invalid", c["token"]} {
		requireStatus(t, request(t, s, "PUT", appPath(c, r), token, body), 401)
	}
	requireStatus(t, request(t, s, "PUT", appPath(c, r), "session-b", body), 403)
	requireStatus(t, putApp(t, s, c, r, 0, 0), 400)
	requireStatus(t, putApp(t, s, c, r, 0, 101), 400)
	bad := r
	bad.Digest = "sha256:" + strings.Repeat("0", 64)
	requireStatus(t, putApp(t, s, c, bad, 0, 1), 409)
	requireStatus(t, putApp(t, s, c, r, 0, 1), 202)
	requireStatus(t, request(t, s, "POST", "/api/admin/apps/whoami/revisions/"+r.RevisionID+"/retire", "session-a", map[string]int{"expected_state_version": 1}), 200)
	requireStatus(t, putApp(t, s, c, r, 1, 2), 202)
	set, _, _ := appBundle(t, s, c)
	findApp(t, set, r.RevisionID)
	requireStatus(t, request(t, s, "DELETE", appPath(c, r), "session-a", map[string]any{"expected_generation": 2}), 202)
	set, digest, _ := appBundle(t, s, c)
	a := findApp(t, set, r.RevisionID)
	requireStatus(t, appReport(t, s, c, a, digest, "removed"), 200)
	requireStatus(t, putApp(t, s, c, r, 3, 1), 409)
	execSQL(t, s.db, `UPDATE lpcc.administrator_grants SET revoked_at=now(),revision=revision+1 WHERE grant_id=$1`, grant)
	requireStatus(t, putApp(t, s, c, r, 3, 1), 403)
}
func TestAssignmentGenerationFailureAndPublicationFence(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, strings.Repeat("d", 64))
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, c, r, 0, 1), 202)
	_, first, _ := appBundle(t, s, c)
	requireStatus(t, putApp(t, s, c, r, 1, 2), 202)
	s.build = func(machineconfig.Desired) ([]byte, string, error) { return nil, "", errors.New("private error") }
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := request(t, s, "GET", "/v1/nodes/"+c["node_id"]+"/config", c["token"], nil)
	if !strings.Contains(archiveFiles(t, w.Body.Bytes())["runtime.json"], first) {
		t.Fatal("failure replaced previous bundle")
	}
	s.build = func(d machineconfig.Desired) ([]byte, string, error) {
		// A committed edit while rendering makes this candidate obsolete.
		requireStatus(t, putApp(t, s, c, r, 2, 3), 202)
		return machineconfig.Build(d)
	}
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count(t, s, `SELECT count(*) FROM lpcc.machine_app_deliveries WHERE node_id=$1 AND apps_generation>1`, c["node_id"]) != 0 {
		t.Fatal("stale render published")
	}
	s.build = machineconfig.Build
	latest, _, _ := appBundle(t, s, c)
	if latest.Entries[0].Generation != 3 || latest.Entries[0].Replicas != 3 {
		t.Fatal("did not recover latest intent")
	}
}
func TestMachineRemovalWaitsForAppsAndRetainsTerminalCleanup(t *testing.T) {
	for _, mode := range []string{"normal", "forced", "direct-retirement"} {
		t.Run(mode, func(t *testing.T) {
			s := newTestServer(t)
			adminA(t, s)
			s.params.DrainTimeout = new(time.Minute)
			s.configs = s.newConfigurationManager()
			c := enroll(t, s, ownerB, fmt.Sprintf("%064x", 21))
			r := publishAssignmentRevision(t, s, registryFixture(t), "")
			requireStatus(t, putApp(t, s, c, r, 0, 1), 202)
			appBundle(t, s, c)
			if mode == "direct-retirement" {
				if err := s.RetireMachine(t.Context(), c["node_id"]); err != nil {
					t.Fatal(err)
				}
			} else {
				requireStatus(t, request(t, s, "DELETE", "/api/admin/machines/"+c["node_id"], "session-a", map[string]any{"force": mode == "forced"}), 202)
			}
			if mode == "normal" {
				reportRuntime(t, s, c, "runner", true)
				set, digest, _ := appBundle(t, s, c)
				if count(t, s, `SELECT count(*) FROM lpcc.machines WHERE node_id=$1`, c["node_id"]) != 1 {
					t.Fatal("retired before app cleanup")
				}
				var state machineconfig.State
				var raw []byte
				if err := s.db.QueryRow(`SELECT rollout FROM lpcc.machine_states WHERE node_id=$1`, c["node_id"]).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(raw, &state); err != nil || state.DrainedGeneration != state.Generation || state.RolloutReason != "app_cleanup_pending" {
					t.Fatal("timely drain was not retained while waiting for apps", state, err)
				}
				// Cleanup outlasts both the Node deadline and the runner report TTL.
				execSQL(t, s.db, `UPDATE lpcc.machine_states SET rollout=jsonb_set(rollout,'{drain_started_at}',to_jsonb($1::text))`, time.Now().Add(-time.Hour).Format(time.RFC3339Nano))
				execSQL(t, s.db, `UPDATE lpcc.machine_reports SET received_at=now()-interval '1 hour'`)
				head, err := machineapps.Head(t.Context(), s.db, c["node_id"], r.RevisionID)
				if err != nil || head.Revision != nil || head.AppName != "whoami" || head.RevisionNumber != 1 {
					t.Fatal("compact removal lost administrative identity", head, err)
				}
				requireStatus(t, appReport(t, s, c, set.Entries[0], digest, "removed"), 200)
				if err := s.reconcile(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				set, digest, _ := appBundle(t, s, c)
				a := set.Entries[0]
				requireStatus(t, appReport(t, s, c, a, digest, "applied"), 403)
				requireStatus(t, appReport(t, s, c, a, digest, "removed"), 200)
				requireStatus(t, appReport(t, s, c, a, digest, "removed"), 200)
			}
			if count(t, s, `SELECT count(*) FROM lpcc.machines WHERE node_id=$1`, c["node_id"]) != 0 {
				t.Fatal("machine still active")
			}
			if count(t, s, `SELECT count(*) FROM lpcc.machine_app_versions WHERE node_id=$1`, c["node_id"]) != 2 {
				t.Fatal("lost history")
			}
		})
	}
}

func TestAssignmentConcurrentEditsAndAuditFailure(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, strings.Repeat("e", 64))
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	results := make(chan int, 2)
	for _, n := range []int{2, 3} {
		go func(n int) { results <- putApp(t, s, c, r, 0, n).Code }(n)
	}
	first, second := <-results, <-results
	if first+second != 202+409 {
		t.Fatal(first, second)
	}
	before := count(t, s, `SELECT count(*) FROM lpcc.machine_app_versions`)
	execSQL(t, s.db, `CREATE FUNCTION lpcc.fail_assignment_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='assignment.put' AND NEW.outcome='success' THEN RAISE EXCEPTION 'audit failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER fail_assignment_audit BEFORE INSERT ON lpcc.admin_audit_events FOR EACH ROW EXECUTE FUNCTION lpcc.fail_assignment_audit()`)
	requireStatus(t, putApp(t, s, c, r, 1, 5), 503)
	if count(t, s, `SELECT count(*) FROM lpcc.machine_app_versions`) != before {
		t.Fatal("audit failure committed intent")
	}
}
func TestAssignmentSizeAdmissionStillAllowsRemoval(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, strings.Repeat("f", 64))
	args := []string{}
	for i := 0; i < 15; i++ {
		args = append(args, `"`+strings.Repeat("<", 4000)+`"`)
	}
	var first CatalogRevision
	for i := 0; i < 3; i++ {
		source := strings.Replace(registryFixture(t), `name = "whoami"`, fmt.Sprintf(`name = "large%d"`, i), 1)
		source = strings.Replace(source, "[container]\n", "[container]\nentrypoint = ["+strings.Join(args, ",")+"]\n", 1)
		r := publishAssignmentRevision(t, s, source, "")
		expected := 202
		if i == 2 {
			expected = 400
		}
		requireStatus(t, putApp(t, s, c, r, 0, 1), expected)
		if i == 0 {
			first = r
		}
	}
	if count(t, s, `SELECT count(*) FROM lpcc.machine_app_versions`) != 2 {
		t.Fatal("oversized intent persisted")
	}
	appBundle(t, s, c)
	requireStatus(t, request(t, s, "DELETE", appPath(c, first), "session-a", map[string]any{"expected_generation": 1}), 202)
	set, _, _ := appBundle(t, s, c)
	if findApp(t, set, first.RevisionID).Desired != "absent" {
		t.Fatal("removal failed at boundary")
	}
}
func TestAssignmentTerminalCleanupCannotAffectReenrollment(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	fingerprint := fmt.Sprintf("%064x", 31)
	old := enroll(t, s, ownerA, fingerprint)
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, old, r, 0, 1), 202)
	appBundle(t, s, old)
	requireStatus(t, request(t, s, "DELETE", "/api/admin/machines/"+old["node_id"], "session-a", map[string]any{"force": true}), 202)
	terminal, oldDigest, _ := appBundle(t, s, old)
	removal := terminal.Entries[0]
	fresh := enroll(t, s, ownerA, fingerprint)
	if old["node_id"] == fresh["node_id"] {
		t.Fatal("node reused")
	}
	requireStatus(t, putApp(t, s, fresh, r, 0, 1), 202)
	appBundle(t, s, fresh)
	requireStatus(t, appReport(t, s, old, removal, oldDigest, "removed"), 200)
	requireStatus(t, appReport(t, s, old, removal, oldDigest, "removed"), 200)
	head, err := machineapps.Head(t.Context(), s.db, fresh["node_id"], r.RevisionID)
	if err != nil || head.CompletedAt != nil || head.Generation != 1 {
		t.Fatal("old cleanup modified new assignment", head, err)
	}
}
func TestAssignmentsPreserveTunnelReadiness(t *testing.T) {
	s, _ := tunnelTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 32))
	ready := readyTunnel(t, s, c)
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, c, r, 0, 2), 202)
	_, _, files := appBundle(t, s, c)
	after, _, err := s.loadTunnel(t.Context(), c["node_id"])
	if err != nil || !after.Ready || after.Generation != ready.Generation || after.SourceGeneration != ready.SourceGeneration {
		t.Fatal("app assignment invalidated tunnel", after, err)
	}
	if strings.Contains(files["system/connector/tunnel.yaml"], "apps_generation") {
		t.Fatal("app metadata leaked into connector config")
	}
	sources, err := s.tunnels.DiscoverySources(t.Context())
	if err != nil || len(sources) != 1 || !sources[0].Ready {
		t.Fatal("app edit invalidated discovery", sources, err)
	}
}

func TestAssignmentBlockedTargetEditsAndCancellation(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 33))
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	next := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `app_version = "1"`, `app_version = "2"`, 1), r.RevisionID)
	requireStatus(t, putApp(t, s, c, r, 0, 1), 202)
	replace := map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 0}}
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", replace), 202)
	requireStatus(t, request(t, s, "PUT", appPath(c, next), "session-a", map[string]any{"digest": next.Digest, "expected_generation": 0}), 409)
	requireStatus(t, putApp(t, s, c, next, 1, 3), 202)
	impossibleRetry := map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 1, "replicas": 3}}
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", impossibleRetry), 409)
	currentNoop := map[string]any{"expected_generation": 2, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 2}}
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", currentNoop), 200)
	set, _, _ := appBundle(t, s, c)
	target := findApp(t, set, next.RevisionID)
	if target.StartAllowed || target.StartAfter == nil || target.Generation != 2 || target.ActivationGeneration != 1 {
		t.Fatal("replica edit cleared prerequisite")
	}
	chain := map[string]any{"expected_generation": 2, "target": map[string]any{"revision_id": r.RevisionID, "digest": r.Digest, "expected_generation": 2}}
	requireStatus(t, request(t, s, "POST", appPath(c, next)+"/replace", "session-a", chain), 409)
	requireStatus(t, request(t, s, "DELETE", appPath(c, next), "session-a", map[string]any{"expected_generation": 2}), 202)
	set, digest, _ := appBundle(t, s, c)
	requireStatus(t, appReport(t, s, c, findApp(t, set, r.RevisionID), digest, "removed"), 200)
	requireStatus(t, appReport(t, s, c, findApp(t, set, next.RevisionID), digest, "removed"), 200)
	empty, _, _ := appBundle(t, s, c)
	if len(empty.Entries) != 0 {
		t.Fatal("cancelled replacement started")
	}
}

func TestAssignmentOmittedReplicasUseExpectedIntent(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 41))
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	implicit := func(expected int64) *httptest.ResponseRecorder {
		return request(t, s, "PUT", appPath(c, r), "session-a", map[string]any{"digest": r.Digest, "expected_generation": expected})
	}
	requireStatus(t, putApp(t, s, c, r, 0, 3), 202)
	requireStatus(t, implicit(0), 409) // Creation requested the definition default, two.
	requireStatus(t, putApp(t, s, c, r, 0, 3), 200)
	requireStatus(t, implicit(1), 200) // Current-version omission retains three.
	requireStatus(t, putApp(t, s, c, r, 1, 4), 202)
	requireStatus(t, implicit(1), 409) // A stale omission retains the expected version's three.
	requireStatus(t, putApp(t, s, c, r, 1, 4), 200)
	requireStatus(t, implicit(2), 200)
	head, err := machineapps.Head(t.Context(), s.db, c["node_id"], r.RevisionID)
	if err != nil || head.Generation != 2 || head.Replicas != 4 || head.ActivationGeneration != 1 {
		t.Fatal(head, err)
	}
}

func TestAssignmentCompletionRetriesSurviveRetirementAndDeliveryChanges(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 42))
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, c, r, 0, 2), 202)
	set, firstDigest, _ := appBundle(t, s, c)
	applied := findApp(t, set, r.RevisionID)
	requireStatus(t, appReport(t, s, c, applied, firstDigest, "applied"), 200)
	beta := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `name = "whoami"`, `name = "beta"`, 1), "")
	requireStatus(t, putApp(t, s, c, beta, 0, 1), 202)
	_, secondDigest, _ := appBundle(t, s, c)
	requireStatus(t, appReport(t, s, c, applied, secondDigest, "applied"), 200)
	requireStatus(t, request(t, s, "DELETE", "/api/admin/machines/"+c["node_id"], "session-a", map[string]any{"force": true}), 202)
	terminal, terminalDigest, _ := appBundle(t, s, c)
	for _, digest := range []string{firstDigest, secondDigest} {
		requireStatus(t, appReport(t, s, c, applied, digest, "applied"), 200)
	}
	requireStatus(t, appReport(t, s, c, findApp(t, terminal, r.RevisionID), terminalDigest, "applied"), 403)
	requireStatus(t, appReport(t, s, c, findApp(t, terminal, r.RevisionID), terminalDigest, "failed"), 403)
	requireStatus(t, appReport(t, s, c, findApp(t, terminal, r.RevisionID), terminalDigest, "removed"), 200)
	if count(t, s, `SELECT count(*) FROM lpcc.machine_app_completions WHERE phase='applied'`) != 1 {
		t.Fatal("completion retries wrote new state")
	}
}

func TestAssignmentReportValidationAndProviderBackoff(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 43))
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET next_attempt_at=now()+interval '1 hour',failures=3`)
	requireStatus(t, putApp(t, s, c, r, 0, 2), 202)
	set, digest, _ := appBundle(t, s, c)
	a := set.Entries[0]
	for _, phase := range []string{"applied", "removed", "failed"} {
		reasons := []string{"free form diagnostics", strings.Repeat("x", 100), "reconcile_failed"}
		if phase == "failed" {
			reasons[2] = ""
		}
		for _, reason := range reasons {
			report := assignmentReport{NodeID: c["node_id"], CredentialVersion: 1, Generation: a.Generation, ActivationGeneration: a.ActivationGeneration, AppsDigest: digest, Phase: phase, Reason: reason}
			path := "/v1/nodes/" + c["node_id"] + "/apps/" + r.RevisionID + "/status"
			requireStatus(t, request(t, s, "POST", path, c["token"], report), 400)
		}
	}
	wrongVersion := assignmentReport{NodeID: c["node_id"], CredentialVersion: 2, Generation: a.Generation, ActivationGeneration: a.ActivationGeneration, AppsDigest: digest, Phase: "applied"}
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+c["node_id"]+"/apps/"+r.RevisionID+"/status", c["token"], wrongVersion), 409)
	requireStatus(t, appReport(t, s, c, a, digest, "failed"), 200)
	requireStatus(t, appReport(t, s, c, a, digest, "applied"), 200)
	requireStatus(t, request(t, s, "DELETE", appPath(c, r), "session-a", map[string]any{"expected_generation": 1}), 202)
	set, digest, _ = appBundle(t, s, c)
	// A provider write holds state before checking its enrollment foreign key.
	// The receipt must not take a conflicting enrollment key lock while waiting.
	provider, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Rollback()
	if _, err := provider.Exec(`SELECT 1 FROM lpcc.machine_states FOR UPDATE; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	receipt := make(chan *httptest.ResponseRecorder, 1)
	go func() { receipt <- appReport(t, s, c, set.Entries[0], digest, "removed") }()
	deadline := time.Now().Add(5 * time.Second)
	for count(t, s, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'UPDATE lpcc.machine_states SET apps_generation=%'`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("receipt did not reach state lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := provider.Exec(`SELECT 1 FROM lpcc.enrollments WHERE node_id=$1 FOR KEY SHARE`, c["node_id"]); err != nil {
		t.Fatal("receipt blocked enrollment key-share check", err)
	}
	if err := provider.Commit(); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, <-receipt, 200)
	if count(t, s, `SELECT count(*) FROM lpcc.machine_states WHERE failures=3 AND next_attempt_at>now()+interval '55 minutes'`) != 1 {
		t.Fatal("app changes reset provider backoff")
	}
}

func TestReplacementLockTimeoutDiagnostics(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		step, query string
		argCount    int
	}{
		{step: "policy_advisory", query: `SELECT pg_advisory_xact_lock(1129073483, 2)`},
		{step: "machine_row", query: `SELECT FROM lpcc.machines WHERE node_id=$1 FOR UPDATE`, argCount: 1},
		{step: "machine_state_init", query: `LOCK TABLE lpcc.machine_states IN SHARE MODE`},
		{step: "machine_state_row", query: `SELECT FROM lpcc.machine_states WHERE node_id=$1 FOR UPDATE`, argCount: 1},
		{step: "assignment_intent_write", query: `SELECT FROM lpcc.machine_app_requests WHERE node_id=$1 AND revision_id=$2 FOR UPDATE`, argCount: 2},
	} {
		t.Run(tc.step, func(t *testing.T) {
			t.Parallel()
			s := newTestServer(t)
			adminA(t, s)
			c := enroll(t, s, ownerA, strings.Repeat("c", 64))
			old := publishAssignmentRevision(t, s, registryFixture(t), "")
			requireStatus(t, putApp(t, s, c, old, 0, 1), 202)
			next := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `app_version = "1"`, `app_version = "2"`, 1), old.RevisionID)
			path := appPath(c, old) + "/replace"
			body := map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 0}}

			var logs bytes.Buffer
			s.logger = slog.New(slog.NewJSONHandler(&logs, nil))
			s.logLimited("control plane operation failed", "request.failure", "", errors.New("prior unrelated error"))
			// Cases use separate servers so that the locks can overlap. Occupy
			// another step's log bucket on this server before testing this step.
			s.logLimited("control plane operation failed", "request.failure", "", &lockTimeoutError{
				error: &pgconn.PgError{Code: lockTimeoutSQLState},
				step:  "other_lock_step",
			})
			logs.Reset()
			args := []any{c["node_id"], old.RevisionID}
			lock := holdReportLock(t, s, tc.query, args[:tc.argCount]...)
			requireStatus(t, request(t, s, "POST", path, "session-a", body), 503)
			requireNoError(t, lock.Rollback())
			var event struct {
				Reason    string `json:"reason"`
				LockStep  string `json:"lock_step"`
				ElapsedMS int64  `json:"elapsed_ms"`
			}
			requireNoError(t, json.Unmarshal(logs.Bytes(), &event))
			if event.Reason != "postgres_55P03" || event.LockStep != tc.step || event.ElapsedMS < 1900 {
				t.Fatal("unexpected lock diagnostic", logs.String())
			}
			if count(t, s, `SELECT count(*) FROM lpcc.machine_app_versions WHERE node_id=$1`, c["node_id"]) != 1 {
				t.Fatal("failed replacement changed assignment history")
			}
			requireStatus(t, request(t, s, "POST", path, "session-a", body), 202)
		})
	}
}

// reportReason sends a Runtime report that gives an assignment this reason.
func reportReason(t *testing.T, s *Server, c map[string]string, a schema.AppAssignment, reason string, budget *contract.Resources) {
	t.Helper()
	requireNoError(t, s.reconcile(t.Context()))
	w := request(t, s, "GET", "/v1/nodes/"+c["node_id"]+"/config", c["token"], nil)
	requireStatus(t, w, 200)
	var m contract.Metadata
	requireNoError(t, json.Unmarshal([]byte(archiveFiles(t, w.Body.Bytes())["runtime.json"]), &m))
	report := currentReport(t, s, c["node_id"], machineconfig.Report{NodeID: m.NodeID, CredentialVersion: m.CredentialVersion, Component: "runner", Generation: m.Generation, BundleFormat: contract.BundleFormat, Ready: true, Reason: "ready",
		Apps: &contract.AppStatus{Budget: budget, Instances: []contract.InstanceStatus{}, Assignments: []contract.AssignmentStatus{{RevisionID: a.RevisionID, Generation: a.Generation, ActivationGeneration: a.ActivationGeneration, Reason: reason}}}})
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+c["node_id"]+"/status", c["token"], report), 200)
}

// A rolling replacement that waits for resources may never finish, such as on a
// machine that lost a GPU. Making it smaller ends it instead.
func TestScaleDownReplacementThatWaitsForResources(t *testing.T) {
	for _, tc := range []struct {
		reason   string
		replicas int
		change   string
		allowed  bool
	}{
		{"gpu_unavailable", 2, "", true},
		{"gpu_unavailable", 1, "", true},
		{"resource_refused", 2, "", true},
		{"gpu_unavailable", 4, "", false},
		{"", 2, "", false},
		{"cleanup_pending", 1, "", false},
		// The report must be about now.
		{"gpu_unavailable", 2, `UPDATE lpcc.machine_reports SET received_at=now()-interval '3 minutes' WHERE node_id=$1`, false},
		{"gpu_unavailable", 2, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{observed_at}',to_jsonb(now()-interval '3 minutes')),observation=NULL WHERE node_id=$1`, false},
		{"gpu_unavailable", 2, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{clock_uncertain}','true') WHERE node_id=$1`, false},
		{"gpu_unavailable", 2, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{apps,assignments,0,generation}','7') WHERE node_id=$1`, false},
	} {
		t.Run(fmt.Sprint(tc.reason, " to ", tc.replicas, " ", tc.change), func(t *testing.T) {
			s := newTestServer(t)
			adminA(t, s)
			c := enroll(t, s, ownerA, strings.Repeat("d", 64))
			old := publishAssignmentRevision(t, s, registryFixture(t), "")
			requireStatus(t, putApp(t, s, c, old, 0, 3), 202)
			next := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `app_version = "1"`, `app_version = "2"`, 1), old.RevisionID)
			requireStatus(t, request(t, s, "POST", appPath(c, old)+"/replace", "session-a", map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 0, "replicas": 3}}), 202)
			set, _, _ := appBundle(t, s, c)
			before := findApp(t, set, next.RevisionID)
			reportReason(t, s, c, before, tc.reason, &contract.Resources{CPU: 64000, Memory: 256 << 30, Storage: 500 << 30})
			if tc.change != "" {
				execSQL(t, s.db, tc.change, c["node_id"])
			}
			if !tc.allowed {
				requireCode(t, putApp(t, s, c, next, 1, tc.replicas), 409, "replacement_blocked")
				return
			}
			requireStatus(t, putApp(t, s, c, next, 1, tc.replicas), 202)
			set, digest, _ := appBundle(t, s, c)
			target, source := findApp(t, set, next.RevisionID), findApp(t, set, old.RevisionID)
			// Instances of the target that already run stay.
			if target.Replicas != tc.replicas || target.ActivationGeneration != before.ActivationGeneration || !target.StartAllowed || target.StartAfter != nil || target.Replacement != nil || source.Desired != "absent" {
				t.Fatal("scaled replacement", target, source)
			}
			// The same request still succeeds later.
			reportReason(t, s, c, target, "", nil)
			requireStatus(t, putApp(t, s, c, next, 1, tc.replicas), 200)
			requireStatus(t, appReport(t, s, c, source, digest, "removed"), 200)
			requireStatus(t, putApp(t, s, c, next, 1, tc.replicas), 200)
			requireStatus(t, putApp(t, s, c, next, 2, 3), 202)
		})
	}
}

// The source stops when the replacement ends, so the smaller target must fit.
func TestScaledDownReplacementMustFit(t *testing.T) {
	listed := gvisor.NVIDIADrivers()[0]
	roomy := contract.Resources{CPU: 64000, Memory: 256 << 30, Storage: 500 << 30}
	for _, tc := range []struct {
		name string
		gpus int
		// What is left when the replacement waits.
		cpu, left int64
		refused   map[int]string
		fits      int
	}{
		{"one GPU left", 1, 64000, 1, map[int]string{2: "insufficient_resources"}, 1},
		{"two GPUs left", 1, 64000, 2, nil, 2},
		{"no GPU left", 1, 64000, 0, map[int]string{2: "gpu_unusable", 1: "gpu_unusable"}, 0},
		// The fixture's instances use 1 CPU each.
		{"one CPU left", 0, 1999, 3, map[int]string{2: "insufficient_resources"}, 1},
		// GPUs that other apps miss are not this app's.
		{"without GPUs", 0, 2000, 0, nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			adminA(t, s)
			c := enroll(t, s, ownerA, strings.Repeat("d", 64))
			source := registryFixture(t)
			if tc.gpus > 0 {
				source += fmt.Sprintf("\n[resources.gpu]\ncount = %d\n", tc.gpus)
			}
			reportGPUs(t, s, c, 3, listed)
			old := publishAssignmentRevision(t, s, source, "")
			requireStatus(t, putApp(t, s, c, old, 0, 3), 202)
			next := publishAssignmentRevision(t, s, strings.Replace(source, `app_version = "1"`, `app_version = "2"`, 1), old.RevisionID)
			requireStatus(t, request(t, s, "POST", appPath(c, old)+"/replace", "session-a", map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 0, "replicas": 3}}), 202)
			set, _, _ := appBundle(t, s, c)
			reportGPUs(t, s, c, int(tc.left), listed)
			budget := roomy
			budget.CPU, budget.GPUs = tc.cpu, &tc.left
			reportReason(t, s, c, findApp(t, set, next.RevisionID), "gpu_unavailable", &budget)
			// Without a budget nobody knows whether it fits.
			if tc.gpus == 0 {
				reportReason(t, s, c, findApp(t, set, next.RevisionID), "resource_refused", nil)
				requireCode(t, putApp(t, s, c, next, 1, 1), 409, "replacement_blocked")
				reportReason(t, s, c, findApp(t, set, next.RevisionID), "resource_refused", &budget)
			}
			for replicas, code := range tc.refused {
				requireCode(t, putApp(t, s, c, next, 1, replicas), 409, code)
			}
			if tc.fits > 0 {
				requireStatus(t, putApp(t, s, c, next, 1, tc.fits), 202)
			}
		})
	}
}

func TestReplacementSelectsCleanupPolicyAndPreservesLineage(t *testing.T) {
	for _, counts := range [][2]int{{1, 1}, {2, 2}, {2, 3}, {3, 2}} {
		t.Run(fmt.Sprintf("%dto%d", counts[0], counts[1]), func(t *testing.T) {
			s := newTestServer(t)
			adminA(t, s)
			c := enroll(t, s, ownerA, strings.Repeat("c", 64))
			old := publishAssignmentRevision(t, s, registryFixture(t), "")
			requireStatus(t, putApp(t, s, c, old, 0, counts[0]), 202)
			next := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `app_version = "1"`, `app_version = "2"`, 1), old.RevisionID)
			body := map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 0, "replicas": counts[1]}}
			requireStatus(t, request(t, s, "POST", appPath(c, old)+"/replace", "session-a", body), 202)
			audits := count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events`)
			requireStatus(t, request(t, s, "POST", appPath(c, old)+"/replace", "session-a", body), 200)
			if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events`) != audits {
				t.Fatal("replacement retry duplicated audit")
			}
			set, digest, _ := appBundle(t, s, c)
			target := findApp(t, set, next.RevisionID)
			source := findApp(t, set, old.RevisionID)
			if counts[0] != counts[1] || counts[0] == 1 {
				if target.StartAllowed || target.StartAfter == nil || target.StartAfter.RevisionID != source.RevisionID || target.StartAfter.Generation != source.Generation || target.Replacement != nil {
					t.Fatal("replacement not sequential", target)
				}
				return
			}
			if !target.StartAllowed || target.StartAfter != nil || target.Replacement == nil || target.Replacement.Replicas != 2 || target.Replacement.ActivationGeneration != source.ActivationGeneration {
				t.Fatal("rolling lineage lost", target)
			}
			requireStatus(t, putApp(t, s, c, next, 1, 3), 409)
			requireStatus(t, appReport(t, s, c, source, digest, "removed"), 200)
			requireStatus(t, putApp(t, s, c, next, 1, 3), 202)
			scaled, _, _ := appBundle(t, s, c)
			if findApp(t, scaled, next.RevisionID).Replacement != nil {
				t.Fatal("completed lineage prevented scale change")
			}
		})
	}
}
