package controlplane

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/gvisor"
)

// reportBudget sends the Runtime report that carries the machine's app budget.
func reportBudget(t *testing.T, s *Server, c map[string]string, b *contract.Resources) contract.Metadata {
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
	return m
}

// reportGPUs sends both reports that GPU admission reads: a budget with plenty
// of everything but GPUs, and Runtime's own with the driver.
func reportGPUs(t *testing.T, s *Server, c map[string]string, allocatable int, driver string) {
	t.Helper()
	gpus := int64(allocatable)
	m := reportBudget(t, s, c, &contract.Resources{CPU: 64000, Memory: 256 << 30, Storage: 500 << 30, GPUs: &gpus})
	report := currentReport(t, s, c["node_id"], machineconfig.Report{NodeID: m.NodeID, CredentialVersion: m.CredentialVersion, Component: "runtime", Generation: m.Generation, Reason: "applying",
		Software: gpuSoftware(gvisor.Version(), machineconfig.GPUHostFeature), GPUs: gpuInventory(driver), GPUSupport: &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &allocatable}})
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+c["node_id"]+"/status", c["token"], report), 200)
}

type capacityListing struct {
	Capacity struct {
		Budget    *contract.Resources `json:"budget"`
		Requested contract.Resources  `json:"requested"`
		GPUs      *gpuAdmission       `json:"gpus"`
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

// publishGPU publishes a revision of the fixture whose instances use GPUs.
func publishGPU(t *testing.T, s *Server, name string, count int, parent string) CatalogRevision {
	t.Helper()
	source := strings.Replace(registryFixture(t), `name = "whoami"`, `name = "`+name+`"`, 1)
	return publishAssignmentRevision(t, s, source+fmt.Sprintf("\n[resources.gpu]\ncount = %d\n", count), parent)
}

func TestGPUAdmissionNeedsUsableGPUs(t *testing.T) {
	listed := gvisor.NVIDIADrivers()[0]
	for _, tc := range []struct {
		name   string
		report func(*testing.T, *Server, map[string]string)
		code   string
		usable *bool
		reason string
	}{
		{"no report", func(*testing.T, *Server, map[string]string) {}, "gpu_capacity_unknown", nil, ""},
		// Such a Runtime cannot run GPU apps, and one would stop its app changes.
		{"a Runtime without GPU apps", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, listed)
			reportBudget(t, s, c, &contract.Resources{CPU: 64000, Memory: 256 << 30, Storage: 500 << 30})
		}, "gpu_capacity_unknown", nil, ""},
		{"stale budget", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET received_at=now()-interval '3 minutes' WHERE node_id=$1 AND component='runner'`, c["node_id"])
		}, "gpu_capacity_unknown", nil, ""},
		{"stale inventory", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET received_at=now()-interval '3 minutes' WHERE node_id=$1 AND component='runtime'`, c["node_id"])
		}, "gpu_capacity_unknown", nil, ""},
		// These arrived just now, but tell of earlier.
		{"old inventory", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{observed_at}',to_jsonb(now()-interval '3 minutes')),observation=NULL WHERE node_id=$1 AND component='runtime'`, c["node_id"])
		}, "gpu_capacity_unknown", nil, ""},
		{"old budget", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{observed_at}',to_jsonb(now()-interval '3 minutes')),observation=NULL WHERE node_id=$1 AND component='runner'`, c["node_id"])
		}, "gpu_capacity_unknown", nil, ""},
		{"uncertain clock", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{clock_uncertain}','true') WHERE node_id=$1 AND component='runtime'`, c["node_id"])
		}, "gpu_capacity_unknown", nil, ""},
		{"an earlier enrollment's inventory", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET credential_version=credential_version-1 WHERE node_id=$1 AND component='runtime'`, c["node_id"])
		}, "gpu_capacity_unknown", nil, ""},
		{"unsupported driver", func(t *testing.T, s *Server, c map[string]string) { reportGPUs(t, s, c, 1, unlistedDriver) }, "gpu_unusable", new(false), machineconfig.GPUReasonDriverUnsupported},
		// The machine still runs another gVisor release, so its GPUs work now.
		{"driver unsupported after the next update", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, unlistedDriver)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{software,0,version}','"release-20200101.0"') WHERE node_id=$1 AND component='runtime'`, c["node_id"])
		}, "gpu_unusable", new(false), machineconfig.GPUReasonDriverUnsupported},
		// Control Center knows only the drivers of the release it installs.
		{"host update pending", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 1, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{software,0,version}','"release-20200101.0"') WHERE node_id=$1 AND component='runtime'`, c["node_id"])
		}, "gpu_unusable", new(false), gpuUpdatePending},
		{"unknown driver", func(t *testing.T, s *Server, c map[string]string) { reportGPUs(t, s, c, 1, "") }, "gpu_unusable", new(false), gpuDriverUnknown},
		{"no GPU allocatable", func(t *testing.T, s *Server, c map[string]string) { reportGPUs(t, s, c, 0, listed) }, "gpu_unusable", new(false), machineconfig.GPUReasonNoneAllocatable},
		// The host withdrew GPU support, and the device plugin is about to go.
		{"support withdrawn", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 2, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(jsonb_set(report-'gpu_support','{software,1,version}','"0"'),'{gpus,devices}','[]') WHERE node_id=$1 AND component='runtime'`, c["node_id"])
		}, "gpu_unusable", new(false), machineconfig.GPUReasonSupportOff},
		// The runner's budget still counts a GPU that Runtime's report has lost.
		{"reports that disagree", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 2, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=jsonb_set(report,'{gpu_support,allocatable}','1') WHERE node_id=$1 AND component='runtime'`, c["node_id"])
			if l := listCapacity(t, s, c); *l.Capacity.Budget.GPUs != 1 {
				t.Fatal("listed GPUs", *l.Capacity.Budget.GPUs)
			}
		}, "insufficient_resources", new(true), ""},
		{"too few GPUs", func(t *testing.T, s *Server, c map[string]string) { reportGPUs(t, s, c, 1, listed) }, "insufficient_resources", new(true), ""},
		{"no GPUs at all", func(t *testing.T, s *Server, c map[string]string) {
			reportGPUs(t, s, c, 0, listed)
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET report=report-'gpus'-'gpu_support'-'software' WHERE node_id=$1 AND component='runtime'`, c["node_id"])
		}, "insufficient_resources", new(true), ""},
		{"enough GPUs", func(t *testing.T, s *Server, c map[string]string) { reportGPUs(t, s, c, 2, listed) }, "", new(true), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			adminA(t, s)
			c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 211))
			tc.report(t, s, c)
			l := listCapacity(t, s, c)
			if got := l.Capacity.GPUs; (got == nil) != (tc.usable == nil) || (got != nil && (got.Usable != *tc.usable || got.Reason != tc.reason)) {
				t.Fatalf("listed GPU state: %+v", got)
			}
			gpu := publishGPU(t, s, "gpu", 2, "")
			w := putApp(t, s, c, gpu, 0, 1)
			if tc.code == "" {
				requireStatus(t, w, 202)
				if l := listCapacity(t, s, c); l.Capacity.Requested.GPUs == nil || *l.Capacity.Requested.GPUs != 2 {
					t.Fatalf("assigned GPUs not listed: %+v", l.Capacity.Requested)
				}
				return
			}
			requireCode(t, w, 409, tc.code)
			if tc.code == "insufficient_resources" {
				requireShortage(t, w, "resources.gpu")
			}
			if tc.reason != "" && !strings.Contains(w.Body.String(), tc.reason) {
				t.Fatal("reason not named", w.Body.String())
			}
			// These have no explanation on the status page, or an incomplete one.
			for reason, text := range map[string]string{gpuDriverUnknown: "nvidia-smi", gpuUpdatePending: "pending host update", machineconfig.GPUReasonDriverUnsupported: "Install and hold a supported driver"} {
				if reason == tc.reason && !strings.Contains(w.Body.String(), text) {
					t.Fatal("refusal does not say what to do", w.Body.String())
				}
			}
			if l := listCapacity(t, s, c); len(l.Assignments) != 0 {
				t.Fatalf("refused app was saved: %+v", l.Assignments)
			}
			// CPU apps do not depend on any of this.
			requireStatus(t, putApp(t, s, c, publishAssignmentRevision(t, s, registryFixture(t), ""), 0, 1), 202)
		})
	}
}

func TestGPUAdmissionCountsEveryGPUApp(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 2110))
	listed := gvisor.NVIDIADrivers()[0]
	reportGPUs(t, s, c, 3, listed)
	first, second := publishGPU(t, s, "first", 1, ""), publishGPU(t, s, "whoami", 1, "")
	requireStatus(t, putApp(t, s, c, first, 0, 2), 202)
	requireStatus(t, putApp(t, s, c, second, 0, 1), 202)
	requireShortage(t, putApp(t, s, c, second, 1, 2), "resources.gpu")
	next := publishGPU(t, s, "whoami", 2, second.RevisionID)
	replace := func(from, to CatalogRevision, generation int64, replicas int) *httptest.ResponseRecorder {
		t.Helper()
		return request(t, s, "POST", appPath(c, from)+"/replace", "session-a", map[string]any{"expected_generation": generation, "target": map[string]any{"revision_id": to.RevisionID, "digest": to.Digest, "expected_generation": 0, "replicas": replicas}})
	}
	requireShortage(t, replace(second, next, 1, 1), "resources.gpu")

	// The machine loses a GPU. A replacement with the same GPUs would stop an
	// instance that may not come back.
	reportGPUs(t, s, c, 2, listed)
	same := publishAssignmentRevision(t, s, strings.Replace(registryFixture(t), `app_version = "1"`, `app_version = "2"`, 1)+"\n[resources.gpu]\ncount = 1\n", next.RevisionID)
	requireShortage(t, replace(second, same, 1, 1), "resources.gpu")
	// Leaving GPUs is always possible, and so is using fewer.
	cpu := publishAssignmentRevision(t, s, registryFixture(t), same.RevisionID)
	requireStatus(t, putApp(t, s, c, first, 1, 1), 202)
	requireStatus(t, replace(second, cpu, 1, 1), 202)
	if l := listCapacity(t, s, c); l.Capacity.Requested.GPUs == nil || *l.Capacity.Requested.GPUs != 1 {
		t.Fatalf("GPUs of a replaced app still counted: %+v", l.Capacity.Requested)
	}
	// Without any fresh report too.
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET received_at=now()-interval '3 minutes' WHERE node_id=$1`, c["node_id"])
	requireCode(t, putApp(t, s, c, first, 2, 2), 409, "gpu_capacity_unknown")
	requireStatus(t, request(t, s, "DELETE", appPath(c, first), "session-a", map[string]any{"expected_generation": 2}), 202)
}

func TestGPUAdmissionConcurrent(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	c := enroll(t, s, ownerA, fmt.Sprintf("%064x", 2111))
	reportGPUs(t, s, c, 1, gvisor.NVIDIADrivers()[0])
	first, second := publishGPU(t, s, "first", 1, ""), publishGPU(t, s, "second", 1, "")
	results := make(chan int, 2)
	for _, r := range []CatalogRevision{first, second} {
		go func(r CatalogRevision) { results <- putApp(t, s, c, r, 0, 1).Code }(r)
	}
	if a, b := <-results, <-results; a+b != 202+409 {
		t.Fatal(a, b)
	}
	if l := listCapacity(t, s, c); len(l.Assignments) != 1 || *l.Capacity.Requested.GPUs != 1 {
		t.Fatalf("both apps claimed the GPU: %+v", l)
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
