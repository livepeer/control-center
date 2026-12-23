package machineconfig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/gvisor"
	"github.com/livepeer/control-center/runtime/onchain"
	"go.yaml.in/yaml/v3"
)

func gpuDesired() Desired {
	m := telemetryDesired()
	m.TelemetryEnabled, m.TelemetryCapable, m.GPUCapable = false, false, true
	return m
}

func TestGPUCapabilityFromInstalledSoftware(t *testing.T) {
	for _, tc := range []struct {
		software []contract.SoftwareIdentity
		want     bool
	}{
		{nil, false},
		{[]contract.SoftwareIdentity{{Component: TelemetryHostFeature, Scope: "installed", Version: "1"}}, false},
		{[]contract.SoftwareIdentity{{Component: GPUHostFeature, Scope: "running", Version: "1"}}, false},
		{[]contract.SoftwareIdentity{{Component: GPUHostFeature, Scope: "installed", Version: "0"}}, false},
		{[]contract.SoftwareIdentity{{Component: GPUHostFeature, Scope: "installed", Version: "x"}}, false},
		{[]contract.SoftwareIdentity{{Component: "runtime", Scope: "running"}, {Component: GPUHostFeature, Scope: "installed", Version: "1"}}, true},
	} {
		if got := GPUCapable(tc.software); got != tc.want {
			t.Fatalf("%+v: got %v", tc.software, got)
		}
	}
}

func TestGPUBundleIsGatedAndNeverDrainsNode(t *testing.T) {
	m := gpuDesired()
	files := bundleFiles(t, m)
	system := string(files["management/system.yaml"])
	// Losing the feature removes the GPU workloads, and Flux waits for the
	// device plugin to be ready.
	found := false
	for _, doc := range strings.Split(system, "---\n") {
		if strings.Contains(doc, "name: livepeer-gpu\n") {
			found = true
			for _, want := range []string{"path: ./system/gpu\n", "deletionPolicy: Delete\n", "wait: true\n", "dependsOn: [{name: livepeer}]\n"} {
				if !strings.Contains(doc, want) {
					t.Fatal("GPU Kustomization lacks", want, doc)
				}
			}
		} else if !strings.Contains(doc, "deletionPolicy: Orphan") {
			t.Fatal("deletion policy", doc)
		}
	}
	if !found {
		t.Fatal("GPU Kustomization missing", system)
	}

	var plugin struct {
		Spec struct {
			Template struct {
				Spec struct {
					HostNetwork                  bool              `yaml:"hostNetwork"`
					HostPID                      bool              `yaml:"hostPID"`
					AutomountServiceAccountToken *bool             `yaml:"automountServiceAccountToken"`
					ServiceAccountName           string            `yaml:"serviceAccountName"`
					NodeSelector                 map[string]string `yaml:"nodeSelector"`
					Containers                   []struct {
						Image string
						Env   []struct{ Name, Value string }
					}
					Volumes []struct {
						Name     string
						HostPath *struct{ Path string } `yaml:"hostPath"`
					}
				}
			}
		}
	}
	if err := yaml.Unmarshal(files["system/gpu/device-plugin.yaml"], &plugin); err != nil {
		t.Fatal(err)
	}
	spec := plugin.Spec.Template.Spec
	// The plugin is privileged, so it gets no API token, host network or PIDs.
	if spec.HostNetwork || spec.HostPID || spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken ||
		spec.ServiceAccountName != "" || spec.NodeSelector["livepeer.io/node-id"] != m.NodeID || len(spec.Containers) != 1 {
		t.Fatal("device plugin Pod", spec)
	}
	c := spec.Containers[0]
	if !strings.HasPrefix(c.Image, "nvcr.io/nvidia/k8s-device-plugin:v") || !strings.Contains(c.Image, "@sha256:") {
		t.Fatal("device plugin image not pinned", c.Image)
	}
	env := map[string]string{}
	for _, e := range c.Env {
		env[e.Name] = e.Value
	}
	if env["DEVICE_LIST_STRATEGY"] != "cdi-cri" || env["DEVICE_ID_STRATEGY"] != "uuid" || env["NVIDIA_CDI_HOOK_PATH"] != "/opt/livepeer/bin/nvidia-cdi-hook" {
		t.Fatal("device plugin settings", env)
	}
	mounts := map[string]string{}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			mounts[v.Name] = v.HostPath.Path
		}
	}
	if len(mounts) != 3 || mounts["device-plugins"] != "/var/lib/kubelet/device-plugins" || mounts["driver-root"] != "/" || mounts["cdi"] != "/var/run/cdi" {
		t.Fatal("device plugin host paths", mounts)
	}
	network := string(files["system/gpu/network.yaml"])
	if !strings.Contains(network, "podSelector: {}\n  policyTypes: [Ingress, Egress]\n") || strings.Contains(network, "ingress:") || strings.Contains(network, "egress:") {
		t.Fatal("device plugin network policy", network)
	}

	without := m
	without.GPUCapable = false
	if Digest(m) != Digest(without) {
		t.Fatal("GPU support changed the Node drain digest")
	}
	for name, change := range map[string]func(*Desired){
		"incapable": func(d *Desired) { d.GPUCapable = false },
		"terminal":  func(d *Desired) { d.Terminal = true },
	} {
		d := gpuDesired()
		change(&d)
		if gpuActive(d) {
			t.Fatal("GPU workloads active when", name)
		}
		if d.Terminal {
			continue // Terminal bundles need retained cleanup inputs; activity alone gates them.
		}
		files := bundleFiles(t, d)
		for path, data := range files {
			if strings.Contains(path, "gpu") || strings.Contains(string(data), "livepeer-gpu") || strings.Contains(string(data), "nvcr.io") {
				t.Fatal("GPU workloads delivered when", name, path)
			}
		}
	}
}

// Kubernetes rejects a Pod whose runtime class is missing, and one Flux apply
// carries all of a machine's app Pods. A machine that stops offering GPUs
// therefore keeps the GPU classes, beside the app Pod policy.
func TestEveryMachineHasGPURuntimeClasses(t *testing.T) {
	for name, change := range map[string]func(*Desired){
		"GPUs":     func(*Desired) {},
		"no GPUs":  func(d *Desired) { d.GPUCapable = false },
		"terminal": func(d *Desired) { d.Terminal = true },
	} {
		m := gpuDesired()
		change(&m)
		handlers := map[string]string{}
		for path, data := range bundleFiles(t, m) {
			if !strings.HasSuffix(path, ".yaml") || strings.HasPrefix(path, "terminal-cleanup/") {
				continue
			}
			for _, doc := range strings.Split(string(data), "\n---\n") {
				var class struct {
					Kind     string
					Handler  string
					Metadata struct{ Name string }
				}
				if err := yaml.Unmarshal([]byte(doc), &class); err != nil || class.Kind != "RuntimeClass" {
					continue
				}
				if path != "management/app-reconciler.yaml" || handlers[class.Metadata.Name] != "" {
					t.Fatal("GPU class delivered elsewhere, where losing GPUs could remove it", name, path)
				}
				handlers[class.Metadata.Name] = class.Handler
			}
		}
		if len(handlers) != 2 || handlers["gvisor-gpu"] != "runsc-gpu" || handlers["gvisor-gpu-video"] != "runsc-gpu-video" {
			t.Fatal("GPU runtime classes", name, handlers)
		}
	}
}

// kubectl's embedded Kustomize validates the resource list.
func TestGPUKustomizationBuilds(t *testing.T) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl is unavailable")
	}
	dir := t.TempDir()
	for path, data := range bundleFiles(t, gpuDesired()) {
		if !strings.HasPrefix(path, "system/gpu/") {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, strings.TrimPrefix(path, "system/gpu/")), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(kubectl, "kustomize", dir).CombinedOutput()
	if err != nil {
		t.Fatal(string(out))
	}
	for _, want := range []string{"kind: Namespace", "kind: NetworkPolicy", "kind: DaemonSet", "name: livepeer-gpu-device-plugin\n  namespace: livepeer-gpu"} {
		if !strings.Contains(string(out), want) {
			t.Fatal("rendered GPU workloads missing", want)
		}
	}
}

func gpuReport(driver string, support *contract.GPUSupport, features ...string) Report {
	r := Report{GPUs: &contract.GPUs{DriverVersion: driver, Devices: []contract.GPUDevice{
		{PCIAddress: "0000:41:00.0", DeviceID: "27b8", KernelDriver: "nvidia"}, {PCIAddress: "0000:42:00.0", DeviceID: "27b8", KernelDriver: "nvidia"}}},
		GPUSupport: support, Software: []contract.SoftwareIdentity{{Component: "gvisor", Scope: "installed", Version: gvisor.Version()}}}
	for _, f := range features {
		r.Software = append(r.Software, contract.SoftwareIdentity{Component: f, Scope: "installed", Version: "1"})
	}
	return r
}

func TestGPUStateSaysWhyGPUsCannotRunApps(t *testing.T) {
	supported := gvisor.NVIDIADrivers()[0]
	if gvisor.SupportsNVIDIADriver("999.99.99") {
		t.Fatal("test driver became supported")
	}
	two, one, none := 2, 1, 0
	offered := &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &two}
	for _, tc := range []struct {
		name   string
		report Report
		want   *GPUStatus
	}{
		{"no inventory", Report{}, nil},
		{"no GPU", Report{GPUs: &contract.GPUs{Devices: []contract.GPUDevice{}}}, nil},
		{"detection failed", Report{GPUs: &contract.GPUs{Error: "pci_unavailable"}}, nil},
		{"detection failed on a GPU host", Report{GPUs: &contract.GPUs{Error: "pci_unavailable"}, GPUSupport: offered,
			Software: []contract.SoftwareIdentity{{Component: GPUHostFeature, Scope: "installed", Version: "1"}}},
			&GPUStatus{Usable: true, Reason: GPUReasonInventoryUnreadable, Allocatable: &two}},
		{"detection failed, none allocatable", Report{GPUs: &contract.GPUs{Error: "pci_unavailable"},
			GPUSupport: &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &none},
			Software:   []contract.SoftwareIdentity{{Component: GPUHostFeature, Scope: "installed", Version: "1"}}},
			&GPUStatus{Reason: GPUReasonNoneAllocatable, Allocatable: &none}},
		{"none detected on a GPU host", Report{GPUs: &contract.GPUs{Devices: []contract.GPUDevice{}}, GPUSupport: offered,
			Software: []contract.SoftwareIdentity{{Component: GPUHostFeature, Scope: "installed", Version: "1"}}},
			&GPUStatus{Reason: GPUReasonNoneDetected, Allocatable: &two}},
		{"no inventory on a GPU host", Report{Software: []contract.SoftwareIdentity{{Component: GPUHostFeature, Scope: "installed", Version: "1"}}}, nil},
		{"bound to another driver", func() Report {
			r := gpuReport(supported, offered, GPUHostFeature)
			for i := range r.GPUs.Devices {
				r.GPUs.Devices[i].KernelDriver = "vfio-pci"
			}
			return r
		}(), &GPUStatus{Reason: GPUReasonDriverNotLoaded, Allocatable: &two}},
		{"offered without the feature, inventory unreadable", Report{GPUs: &contract.GPUs{Error: "pci_unavailable"}, GPUSupport: offered},
			&GPUStatus{Reason: GPUReasonFeatureMissing, Allocatable: &two}},
		{"unsupported driver, GPUs bound elsewhere", func() Report {
			r := gpuReport("999.99.99", offered, GPUHostFeature)
			for i := range r.GPUs.Devices {
				r.GPUs.Devices[i].KernelDriver = "vfio-pci"
			}
			return r
		}(), &GPUStatus{Reason: GPUReasonDriverUnsupported, Allocatable: &two}},
		{"withdrawn with an unreadable inventory", Report{GPUs: &contract.GPUs{Error: "pci_unavailable"},
			GPUSupport: &contract.GPUSupport{State: contract.GPUSupportWithdrawn, Reason: contract.GPUSmokeFailed}}, &GPUStatus{Reason: GPUReasonSmokeFailed}},
		{"unsupported driver with no GPU listed", func() Report {
			r := gpuReport("999.99.99", offered, GPUHostFeature)
			r.GPUs.Devices = []contract.GPUDevice{}
			return r
		}(), &GPUStatus{Reason: GPUReasonNoneDetected, Allocatable: &two}},
		{"usable", gpuReport(supported, offered, GPUHostFeature), &GPUStatus{Usable: true, Allocatable: &two}},
		{"older Runtime", gpuReport(supported, nil, GPUHostFeature), &GPUStatus{Usable: true}},
		{"one unhealthy", gpuReport(supported, &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &one}, GPUHostFeature),
			&GPUStatus{Usable: true, Reason: GPUReasonSomeUnallocatable, Allocatable: &one}},
		{"omitted GPUs are not compared", func() Report {
			r := gpuReport(supported, &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &one}, GPUHostFeature)
			r.GPUs.Omitted = 3
			return r
		}(), &GPUStatus{Usable: true, Allocatable: &one}},
		{"plugin pending", gpuReport(supported, &contract.GPUSupport{State: contract.GPUSupportOffered, Allocatable: &none}, GPUHostFeature),
			&GPUStatus{Reason: GPUReasonNoneAllocatable, Allocatable: &none}},
		{"off", gpuReport(supported, &contract.GPUSupport{State: contract.GPUSupportOff}), &GPUStatus{Reason: GPUReasonSupportOff}},
		{"offered without the feature", gpuReport(supported, offered), &GPUStatus{Reason: GPUReasonFeatureMissing, Allocatable: &two}},
		{"older bootstrap without the feature", gpuReport(supported, nil), &GPUStatus{Reason: GPUReasonSupportOff}},
		{"check failed", gpuReport(supported, &contract.GPUSupport{State: contract.GPUSupportWithdrawn, Reason: contract.GPUCheckFailed}),
			&GPUStatus{Reason: GPUReasonCheckFailed}},
		{"smoke failed", gpuReport(supported, &contract.GPUSupport{State: contract.GPUSupportWithdrawn, Reason: contract.GPUSmokeFailed}),
			&GPUStatus{Reason: GPUReasonSmokeFailed}},
		{"driver version unknown", gpuReport("", offered, GPUHostFeature), &GPUStatus{Usable: true, Allocatable: &two}},
		{"driver not loaded", func() Report {
			r := gpuReport("", offered, GPUHostFeature)
			for i := range r.GPUs.Devices {
				r.GPUs.Devices[i].KernelDriver = ""
			}
			return r
		}(), &GPUStatus{Reason: GPUReasonDriverNotLoaded, Allocatable: &two}},
		// While the feature is reported, the workloads are delivered, whatever
		// the host's record says.
		{"record behind the feature", gpuReport(supported, &contract.GPUSupport{State: contract.GPUSupportOff, Allocatable: &two}, GPUHostFeature),
			&GPUStatus{Usable: true, Allocatable: &two}},
		{"withdrawal recorded before the feature goes", gpuReport(supported, &contract.GPUSupport{State: contract.GPUSupportWithdrawn, Reason: contract.GPUSmokeFailed, Allocatable: &two}, GPUHostFeature),
			&GPUStatus{Usable: true, Allocatable: &two}},
		{"driver unsupported", gpuReport("999.99.99", offered, GPUHostFeature), &GPUStatus{Reason: GPUReasonDriverUnsupported, Allocatable: &two}},
	} {
		got := GPUState(tc.report)
		if (got == nil) != (tc.want == nil) || got != nil && (got.Usable != tc.want.Usable || got.Reason != tc.want.Reason ||
			(got.Allocatable == nil) != (tc.want.Allocatable == nil) || got.Allocatable != nil && *got.Allocatable != *tc.want.Allocatable) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// GPU sandboxes cannot start on a driver that gVisor does not support, so the
// GPU workloads are withheld until the driver changes; CPU workloads stay.
func TestUnsupportedDriverWithholdsGPUWorkloads(t *testing.T) {
	supported := gvisor.NVIDIADrivers()[0]
	manager := New(Config{}, Dependencies{})
	render := func(r Report) Desired {
		return manager.Render(Machine{NodeID: "a", CredentialVersion: 1}, State{}, nil, Observation{Onchain: onchain.Offchain(), Report: r})
	}
	if !render(gpuReport(supported, nil, GPUHostFeature)).GPUCapable {
		t.Fatal("supported driver withheld")
	}
	unsupported := gpuReport("999.99.99", nil, GPUHostFeature)
	if !UnsupportedGPUDriver(unsupported) || render(unsupported).GPUCapable {
		t.Fatal("unsupported driver delivered")
	}
	// A machine still on another gVisor release was not checked.
	unsupported.Software[0].Version = "release-20200101.0"
	if UnsupportedGPUDriver(unsupported) || !render(unsupported).GPUCapable {
		t.Fatal("unchecked gVisor release withheld")
	}
	// An unloaded driver says nothing about support, and the device plugin
	// can be what loads it; an unreadable inventory says nothing either.
	unloaded := gpuReport("", nil, GPUHostFeature)
	for i := range unloaded.GPUs.Devices {
		unloaded.GPUs.Devices[i].KernelDriver = ""
	}
	if UnsupportedGPUDriver(unloaded) || !render(unloaded).GPUCapable {
		t.Fatal("GPUs without a loaded driver withheld")
	}
	if !render(gpuReport("", nil, GPUHostFeature)).GPUCapable {
		t.Fatal("bound GPUs with an unknown driver version withheld")
	}
	failed := gpuReport(supported, nil, GPUHostFeature)
	failed.GPUs = &contract.GPUs{Error: "pci_unavailable"}
	if !render(failed).GPUCapable {
		t.Fatal("unreadable inventory withheld")
	}
	withheld := gpuDesired()
	withheld.GPUCapable = false
	if Digest(withheld) != Digest(gpuDesired()) {
		t.Fatal("withholding GPU workloads changed the Node drain digest")
	}
}
