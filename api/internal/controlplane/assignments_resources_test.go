package controlplane

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/runtime/contract"
)

// reportBudget sends the Runtime report that carries the machine's app budget.
func reportBudget(t *testing.T, s *Server, c map[string]string, b *contract.Resources) {
	t.Helper()
	if err := s.reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := request(t, s, "GET", "/v1/nodes/"+c["node_id"]+"/config", c["token"], nil)
	requireStatus(t, w, 200)
	var m contract.Metadata
	requireNoError(t, json.Unmarshal([]byte(archiveFiles(t, w.Body.Bytes())["runtime.json"]), &m))
	if !m.AppBudget {
		t.Fatal("runtime metadata does not advertise apps.budget")
	}
	report := currentReport(t, s, c["node_id"], machineconfig.Report{NodeID: m.NodeID, CredentialVersion: m.CredentialVersion, Component: "runner", Generation: m.Generation, BundleFormat: contract.BundleFormat, Ready: true, Reason: "ready", Apps: &contract.AppStatus{Instances: []contract.InstanceStatus{}, Budget: b}})
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+c["node_id"]+"/status", c["token"], report), 200)
}

type capacityListing struct {
	Capacity struct {
		Budget    *contract.Resources `json:"budget"`
		Requested contract.Resources  `json:"requested"`
	} `json:"capacity"`
	Assignments []struct {
		RevisionID string `json:"revision_id"`
		Generation int64  `json:"generation"`
		Replicas   int    `json:"replicas"`
		Desired    string `json:"desired"`
	} `json:"assignments"`
}

func listCapacity(t *testing.T, s *Server, c map[string]string) capacityListing {
	t.Helper()
	w := request(t, s, "GET", "/api/admin/machines/"+c["node_id"]+"/apps", "session-a", nil)
	requireStatus(t, w, 200)
	var l capacityListing
	requireNoError(t, json.Unmarshal(w.Body.Bytes(), &l))
	return l
}

func requireShortage(t *testing.T, w *httptest.ResponseRecorder, path string) {
	t.Helper()
	requireStatus(t, w, 409)
	var body struct {
		Code   string `json:"code"`
		Error  string `json:"error"`
		Fields []struct {
			Path string `json:"path"`
		} `json:"fields"`
	}
	requireNoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	if body.Code != "insufficient_resources" || len(body.Fields) != 1 || body.Fields[0].Path != path || !strings.Contains(body.Error, "for apps") {
		t.Fatalf("unexpected refusal: %s", w.Body.String())
	}
}

// The whoami fixture limits each instance to 1 CPU, 1 GiB of memory and
// 2 GiB of ephemeral storage.
func TestAssignmentResourceAdmission(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 121))
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	versions := func() int { return count(t, s, `SELECT count(*) FROM lpcc.machine_app_versions`) }

	// Without a budget report the API cannot know, and Runtime decides.
	requireStatus(t, putApp(t, s, c, r, 0, 1), 202)
	if l := listCapacity(t, s, c); l.Capacity.Budget != nil || l.Capacity.Requested != (contract.Resources{CPU: 1000, Memory: 1 << 30, Storage: 2 << 30}) {
		t.Fatalf("capacity before a report: %+v", l.Capacity)
	}

	reportBudget(t, s, c, &contract.Resources{CPU: 2500, Memory: 3 << 30, Storage: 100 << 30})
	if l := listCapacity(t, s, c); l.Capacity.Budget == nil || *l.Capacity.Budget != (contract.Resources{CPU: 2500, Memory: 3 << 30, Storage: 100 << 30}) {
		t.Fatalf("reported budget not listed: %+v", l.Capacity)
	}

	// Three replicas need 3 CPU of 2.5. The refusal leaves the assignment as it was.
	n := versions()
	requireShortage(t, putApp(t, s, c, r, 1, 3), "resources.cpu")
	if l := listCapacity(t, s, c); versions() != n || len(l.Assignments) != 1 || l.Assignments[0].Generation != 1 || l.Assignments[0].Replicas != 1 {
		t.Fatalf("refused change was saved: %+v", l.Assignments)
	}
	requireStatus(t, putApp(t, s, c, r, 1, 2), 202)

	// A revision change is checked like a new assignment: two 3 GiB replicas
	// need 6 GiB of 3, and the rolling source stays assigned.
	larger := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `memory = "1GiB"`, `memory = "3GiB"`, 1), r.RevisionID)
	n = versions()
	replace := map[string]any{"expected_generation": 2, "target": map[string]any{"revision_id": larger.RevisionID, "digest": larger.Digest, "expected_generation": 0}}
	requireShortage(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", replace), "resources.memory")
	if versions() != n {
		t.Fatal("refused replacement was saved")
	}

	// When the budget shrinks, changes that do not add work still go through.
	reportBudget(t, s, c, &contract.Resources{CPU: 500, Memory: 3 << 30, Storage: 100 << 30})
	other := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `name = "whoami"`, `name = "other"`, 1), "")
	requireShortage(t, putApp(t, s, c, other, 0, 1), "resources.cpu")
	requireStatus(t, putApp(t, s, c, r, 2, 1), 202)
	requireStatus(t, request(t, s, "DELETE", appPath(c, r), "session-a", map[string]any{"expected_generation": 3}), 202)

	// A stale budget is not used; Runtime remains the check.
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET received_at=now()-interval '3 minutes' WHERE node_id=$1`, c["node_id"])
	requireStatus(t, putApp(t, s, c, other, 0, 4), 202)
	if l := listCapacity(t, s, c); l.Capacity.Budget != nil {
		t.Fatal("stale budget listed")
	}
}

func TestAssignmentResourceAdmissionConcurrent(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 1210))
	reportBudget(t, s, c, &contract.Resources{CPU: 1500, Memory: 8 << 30, Storage: 100 << 30})
	first := publishAssignmentRevision(t, s, registryFixture(t), "")
	second := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `name = "whoami"`, `name = "second"`, 1), "")
	// Each fits alone; together they need 2 CPU of 1.5.
	results := make(chan int, 2)
	for _, r := range []CatalogRevision{first, second} {
		go func(r CatalogRevision) { results <- putApp(t, s, c, r, 0, 1).Code }(r)
	}
	if a, b := <-results, <-results; a+b != 202+409 {
		t.Fatal(a, b)
	}
	if l := listCapacity(t, s, c); len(l.Assignments) != 1 || l.Capacity.Requested.CPU != 1000 {
		t.Fatalf("both assignments claimed the same CPU: %+v", l)
	}
}

// An app the operator denied keeps its requested resources, since allowing it
// again restores the assignment without another admission check.
func TestAssignmentResourceAdmissionKeepsDeniedReservation(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 1211))
	reportBudget(t, s, c, &contract.Resources{CPU: 1500, Memory: 8 << 30, Storage: 100 << 30})
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, c, r, 0, 1), 202)
	requireStatus(t, request(t, s, "PUT", "/api/operator/apps/"+r.Name+"/policy?orchestrator_address="+orchA, "session-a", map[string]any{"denied": true, "expected_generation": 0}), 200)
	other := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `name = "whoami"`, `name = "other"`, 1), "")
	requireShortage(t, putApp(t, s, c, other, 0, 1), "resources.cpu")
}

// A budget reported under an earlier credential may describe other hardware.
func TestAssignmentResourceAdmissionIgnoresEarlierCredential(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 1212))
	reportBudget(t, s, c, &contract.Resources{CPU: 500, Memory: 8 << 30, Storage: 100 << 30})
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireShortage(t, putApp(t, s, c, r, 0, 1), "resources.cpu")
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET credential_version=credential_version-1 WHERE node_id=$1`, c["node_id"])
	requireStatus(t, putApp(t, s, c, r, 0, 1), 202)
}

// A replacement releases its source, and an identical retry saves nothing new,
// so neither is refused for resources the change does not add.
func TestAssignmentResourceAdmissionReplacementAndRetry(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 1213))
	reportBudget(t, s, c, &contract.Resources{CPU: 2500, Memory: 8 << 30, Storage: 100 << 30})
	r := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, putApp(t, s, c, r, 0, 2), 202)
	next := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `memory = "1GiB"`, `memory = "2GiB"`, 1), r.RevisionID)
	replace := map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": next.RevisionID, "digest": next.Digest, "expected_generation": 0, "replicas": 2}}
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", replace), 202)
	reportBudget(t, s, c, &contract.Resources{CPU: 500, Memory: 8 << 30, Storage: 100 << 30})
	requireStatus(t, request(t, s, "POST", appPath(c, r)+"/replace", "session-a", replace), 200)
	requireStatus(t, putApp(t, s, c, next, 1, 2), 200)
	other := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `name = "whoami"`, `name = "other"`, 1), "")
	requireShortage(t, putApp(t, s, c, other, 0, 1), "resources.cpu")
}

// Until admission checks a machine's GPUs, an app that uses them can be
// published but not assigned (#211).
func TestGPUAppsCannotBeAssignedYet(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 211))
	gpus := int64(4)
	reportBudget(t, s, c, &contract.Resources{CPU: 8000, Memory: 8 << 30, Storage: 100 << 30, GPUs: &gpus})
	if l := listCapacity(t, s, c); l.Capacity.Budget == nil || l.Capacity.Budget.GPUs == nil || *l.Capacity.Budget.GPUs != 4 {
		t.Fatalf("GPU budget not kept: %+v", l.Capacity)
	}
	cpu := publishAssignmentRevision(t, s, registryFixture(t), "")
	gpu := publishAssignmentRevision(t, s, registryFixture(t)+"\n[resources.gpu]\ncount = 1\n", cpu.RevisionID)
	if gpu.Definition.Resources.GPU == nil || gpu.Definition.Resources.GPU.Count != 1 {
		t.Fatalf("published definition lost its GPUs: %+v", gpu.Definition.Resources)
	}
	refused := func(w *httptest.ResponseRecorder) {
		t.Helper()
		requireStatus(t, w, 409)
		if !strings.Contains(w.Body.String(), `"code":"gpu_assignment_unavailable"`) {
			t.Fatal(w.Body.String())
		}
	}
	refused(putApp(t, s, c, gpu, 0, 1))
	requireStatus(t, putApp(t, s, c, cpu, 0, 1), 202)
	refused(request(t, s, "POST", "/api/admin/machines/"+c["node_id"]+"/apps/"+cpu.RevisionID+"/replace", "session-a", map[string]any{"expected_generation": 1, "target": map[string]any{"revision_id": gpu.RevisionID, "digest": gpu.Digest, "expected_generation": 0}}))
	if l := listCapacity(t, s, c); len(l.Assignments) != 1 || l.Assignments[0].RevisionID != cpu.RevisionID || l.Assignments[0].Generation != 1 || l.Assignments[0].Desired != "present" {
		t.Fatalf("a refused GPU app changed the assignments: %+v", l.Assignments)
	}
}

func TestNegativeGPUBudgetIsRejected(t *testing.T) {
	s := newTestServer(t)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 212))
	requireNoError(t, s.reconcile(t.Context()))
	gpus := int64(-1)
	report := currentReport(t, s, c["node_id"], machineconfig.Report{NodeID: c["node_id"], CredentialVersion: 1, Component: "runner", Generation: 1, BundleFormat: contract.BundleFormat, Ready: true, Reason: "ready", Apps: &contract.AppStatus{Instances: []contract.InstanceStatus{}, Budget: &contract.Resources{GPUs: &gpus}}})
	requireRejection(t, request(t, s, "POST", "/v1/nodes/"+c["node_id"]+"/status", c["token"], report), "apps_budget")
}
