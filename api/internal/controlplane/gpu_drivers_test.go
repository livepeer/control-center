package controlplane

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/gvisor"
)

// unlistedDriver is an NVIDIA driver version no gVisor release lists.
const unlistedDriver = "999.99.99"

func gpuInventory(driver string) *contract.GPUs {
	return &contract.GPUs{DriverVersion: driver, Devices: []contract.GPUDevice{{PCIAddress: "0000:41:00.0", DeviceID: "27b8", KernelDriver: "nvidia", UUID: "GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"}}}
}

func gpuSoftware(gvisorRelease string, features ...string) []contract.SoftwareIdentity {
	at := time.Now().Add(-time.Hour).UTC()
	software := []contract.SoftwareIdentity{{Component: "gvisor", Scope: "installed", Version: gvisorRelease, RecordedAt: &at}}
	for _, feature := range features {
		software = append(software, contract.SoftwareIdentity{Component: feature, Scope: "installed", Version: "1", RecordedAt: &at})
	}
	return software
}

// The machine lists select part of each report, so they must reach the same
// GPU conclusions as the machine's status, which reads all of it.
func TestMachineListsShowGPUDriver(t *testing.T) {
	s, c, m, _ := observationFixture(t)
	listed := gvisor.NVIDIADrivers()[0]
	if gvisor.SupportsNVIDIADriver(unlistedDriver) {
		t.Fatal("test driver became supported")
	}
	one, none := 1, 0
	offered := &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &one}
	withFeature := func(release string) []contract.SoftwareIdentity {
		return gpuSoftware(release, machineconfig.GPUHostFeature)
	}
	path := "/v1/nodes/" + m.NodeID + "/status"
	for _, test := range []struct {
		name     string
		gpus     *contract.GPUs
		support  *contract.GPUSupport
		software []contract.SoftwareIdentity
		driver   string
		listed   bool
		usable   bool
		reason   string
	}{
		{"supported", gpuInventory(listed), offered, withFeature(gvisor.Version()), listed, true, true, ""},
		{"unsupported", gpuInventory(unlistedDriver), offered, withFeature(gvisor.Version()), unlistedDriver, false, false, machineconfig.GPUReasonDriverUnsupported},
		// The next host update installs a release without this driver.
		{"unsupported after the update", gpuInventory(unlistedDriver), offered, withFeature("release-20200101.0"), unlistedDriver, false, true, ""},
		{"none allocatable", gpuInventory(listed), &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &none}, withFeature(gvisor.Version()), listed, true, false, machineconfig.GPUReasonNoneAllocatable},
		{"withdrawn", gpuInventory(unlistedDriver), &contract.GPUSupport{State: contract.GPUSupportWithdrawn, Reason: contract.GPUCheckFailed}, gpuSoftware(gvisor.Version()), unlistedDriver, false, false, machineconfig.GPUReasonCheckFailed},
		{"support off", gpuInventory(unlistedDriver), &contract.GPUSupport{State: contract.GPUSupportOff}, gpuSoftware(gvisor.Version()), unlistedDriver, false, false, machineconfig.GPUReasonSupportOff},
		{"unreadable inventory", &contract.GPUs{Error: "pci_unavailable", Devices: []contract.GPUDevice{}}, offered, withFeature(gvisor.Version()), "", false, true, machineconfig.GPUReasonInventoryUnreadable},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Entries the lists leave out.
			software := append([]contract.SoftwareIdentity{{Component: "runtime", Scope: "running", Version: "v1"}, {Component: "gvisor", Scope: "running", Version: "release-running"}}, test.software...)
			report := currentReport(t, s, m.NodeID, machineconfig.Report{NodeID: m.NodeID, CredentialVersion: m.CredentialVersion, Component: "runtime", Generation: m.Generation, Reason: "applying", Software: software, GPUs: test.gpus, GPUSupport: test.support})
			requireStatus(t, request(t, s, "POST", path, c["token"], report), 200)
			w := request(t, s, "GET", "/api/machines/"+m.NodeID+"/status", "session-a", nil)
			requireStatus(t, w, 200)
			var view machineObservation
			requireNoError(t, json.Unmarshal(w.Body.Bytes(), &view))
			status := view.component("runtime")
			if status.GPUStatus == nil || status.GPUStatus.Usable != test.usable || status.GPUStatus.Reason != test.reason {
				t.Fatalf("GPU status %+v", status.GPUStatus)
			}
			for _, path := range []string{"/api/machines?orchestrator_address=" + orchA, "/api/admin/machines", "/api/admin/overview"} {
				w := request(t, s, "GET", path, "session-a", nil)
				requireStatus(t, w, 200)
				var list struct {
					Machines []observedMachineSummary `json:"machines"`
				}
				requireNoError(t, json.Unmarshal(w.Body.Bytes(), &list))
				if len(list.Machines) != 1 {
					t.Fatal(path, w.Body.String())
				}
				got := list.Machines[0]
				if got.GPUDriverVersion != test.driver || !reflect.DeepEqual(got.GPUSandbox, status.GPUSandbox) || !reflect.DeepEqual(got.GPUStatus, status.GPUStatus) {
					t.Fatalf("%s: list and status differ: %s", path, w.Body.String())
				}
				if (got.GPUSandbox == nil) != (test.driver == "") || got.GPUSandbox != nil && (got.GPUSandbox.DriverSupported != test.listed || (len(got.GPUSandbox.SupportedDrivers) == 0) != test.listed) {
					t.Fatalf("%s: driver support %+v", path, got.GPUSandbox)
				}
				if strings.Contains(w.Body.String(), "GPU-0f1e2d3c") || strings.Contains(w.Body.String(), `"software"`) {
					t.Fatal("list exposes the inventory", w.Body.String())
				}
			}
		})
	}
}

// gpuHost drives a machine with an assigned CPU app through reports and
// reconciliations.
type gpuHost struct {
	t       *testing.T
	s       *Server
	token   string
	node    string
	runtime machineconfig.Report
}

func (h *gpuHost) post(report machineconfig.Report) {
	h.t.Helper()
	requireStatus(h.t, request(h.t, h.s, "POST", "/v1/nodes/"+h.node+"/status", h.token, currentReport(h.t, h.s, h.node, report)), 200)
}

// reconcile returns the saved state and the published files.
func (h *gpuHost) reconcile() (machineconfig.Record, map[string]string) {
	h.t.Helper()
	requireNoError(h.t, h.s.reconcile(h.t.Context()))
	record, err := (machineconfig.Store{DB: h.s.db}).Load(h.t.Context(), h.node)
	requireNoError(h.t, err)
	w := request(h.t, h.s, "GET", "/v1/nodes/"+h.node+"/config", h.token, nil)
	requireStatus(h.t, w, 200)
	return record, archiveFiles(h.t, w.Body.Bytes())
}

func deliversGPUs(files map[string]string) bool {
	return files["system/gpu/kustomization.yaml"] != "" && strings.Contains(files["management/system.yaml"], "name: livepeer-gpu\n")
}

// appFiles are the files that carry the machine's assigned apps.
func appFiles(t *testing.T, files map[string]string) map[string]string {
	t.Helper()
	apps := maps.Clone(files)
	maps.DeleteFunc(apps, func(name, _ string) bool { return !strings.HasPrefix(name, "app-desired/groups/") })
	if len(apps) == 0 {
		t.Fatal("no app files in", slices.Sorted(maps.Keys(files)))
	}
	return apps
}

// updatedGPUHost takes a machine with an assigned CPU app and the given driver
// from an older gVisor release through a host update to the pinned one.
func updatedGPUHost(t *testing.T, driver string) (*gpuHost, machineconfig.Record, map[string]string) {
	t.Helper()
	s, c, m, _ := observationFixture(t)
	release := strings.Repeat("b", 64)
	s.configs = machineconfig.New(machineconfig.Config{
		RuntimeImage:  "registry.invalid/runtime@sha256:" + release,
		RuntimeDigest: "sha256:" + release,
		K3sRelease:    "v1.37.3+k3s1",
		DrainTimeout:  new(time.Hour),
		StopSignals:   true,
	}, machineconfig.Dependencies{DB: s.db, Logger: s.logger})
	one := 1
	h := &gpuHost{t: t, s: s, token: c["token"], node: m.NodeID, runtime: machineconfig.Report{
		NodeID: m.NodeID, CredentialVersion: 1, Component: "runtime", Generation: m.Generation, BundleFormat: contract.BundleFormat, Reason: "ready", K3sVersion: "v1.37.2+k3s1",
		Software: gpuSoftware("release-20200101.0", machineconfig.GPUHostFeature), GPUs: gpuInventory(driver),
		GPUSupport: &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &one}}}
	h.post(h.runtime)
	state, before := h.reconcile()
	if !state.DrainRequested || state.HeldUpgradePlan == "" || !deliversGPUs(before) {
		t.Fatal("the host update did not start with a drain", state.State)
	}
	now := time.Now().UTC()
	h.post(machineconfig.Report{NodeID: h.node, CredentialVersion: 1, Component: "runner", Generation: state.Generation, BundleFormat: contract.BundleFormat, Drained: true, Reason: "drain_pending",
		Apps:     &contract.AppStatus{Instances: []contract.InstanceStatus{}},
		Evidence: &contract.Evidence{Kind: "no_owner", Target: machineconfig.DrainTarget(h.node, state.State), WithdrawalID: "withdrawal", ObservedAt: now, ExpiresAt: now.Add(30 * time.Second)}})
	state, files := h.reconcile()
	if state.ApplyingConfigDigest == "" || !strings.Contains(files["upgrade-plan/plan.yaml"], release) {
		t.Fatal("the drained machine got no host update", state.State)
	}
	// The update Job finished: its receipt and the new gVisor arrive together.
	h.runtime.Generation, h.runtime.Ready = state.Generation, true
	h.runtime.ConfigDigest, h.runtime.K3sVersion = state.ApplyingConfigDigest, state.ApplyingUpgradeVersion
	receipt := time.Now().UTC()
	h.runtime.Software = append(gpuSoftware(gvisor.Version(), machineconfig.GPUHostFeature),
		contract.SoftwareIdentity{Component: "host-components", Scope: "installed", Version: release, RecordedAt: &receipt})
	h.post(h.runtime)
	state, after := h.reconcile()
	if !maps.Equal(appFiles(t, before), appFiles(t, after)) {
		t.Fatal("the host update changed the assigned apps")
	}
	return h, state, after
}

// A machine takes a host update whether or not the new gVisor release lists
// its NVIDIA driver. An unlisted driver costs it only the GPU workloads.
func TestHostUpdateFinishesWhateverTheGPUDriver(t *testing.T) {
	for _, driver := range []string{gvisor.NVIDIADrivers()[0], unlistedDriver} {
		t.Run(driver, func(t *testing.T) {
			t.Parallel()
			_, state, files := updatedGPUHost(t, driver)
			if state.DrainRequested || state.ApplyingConfigDigest != "" || state.HeldOrchestrator != "" || state.RolloutReason != "" {
				t.Fatal("the host update did not finish", state.State)
			}
			if deliversGPUs(files) != gvisor.SupportsNVIDIADriver(driver) {
				t.Fatal("GPU workloads do not follow the driver")
			}
		})
	}
}

// After an operator changes the driver, GPU workloads follow it without a
// drain, and nothing else that is delivered changes.
func TestGPUDriverChangeDoesNotDrain(t *testing.T) {
	listed := gvisor.NVIDIADrivers()[0]
	h, settled, original := updatedGPUHost(t, listed)
	others := func(files map[string]string) map[string]string {
		rest := maps.Clone(files)
		maps.DeleteFunc(rest, func(name, _ string) bool {
			return strings.HasPrefix(name, "system/gpu/") || name == "management/system.yaml"
		})
		return rest
	}
	for _, driver := range []string{unlistedDriver, listed} {
		h.runtime.GPUs = gpuInventory(driver)
		h.post(h.runtime)
		state, files := h.reconcile()
		if state.DrainRequested || state.Generation != settled.Generation || state.ApprovedConfigDigest != settled.ApprovedConfigDigest {
			t.Fatal("a driver change started a rollout", state.State)
		}
		if deliversGPUs(files) != (driver == listed) {
			t.Fatal("GPU workloads do not follow driver", driver)
		}
		if !maps.Equal(others(files), others(original)) {
			t.Fatal("a driver change altered other workloads")
		}
	}
}
