package machineconfig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/livepeer/control-center/runtime/contract"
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

	var classes []map[string]any
	for _, doc := range strings.Split(string(files["system/gpu/runtimeclass.yaml"]), "---\n") {
		var class map[string]any
		if err := yaml.Unmarshal([]byte(doc), &class); err != nil {
			t.Fatal(err)
		}
		classes = append(classes, class)
	}
	if len(classes) != 2 || classes[0]["handler"] != "runsc-gpu" || classes[1]["handler"] != "runsc-gpu-video" ||
		classes[0]["metadata"].(map[string]any)["name"] != "gvisor-gpu" || classes[1]["metadata"].(map[string]any)["name"] != "gvisor-gpu-video" {
		t.Fatal("GPU runtime classes", classes)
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
			if strings.Contains(path, "gpu") || strings.Contains(string(data), "livepeer-gpu") || strings.Contains(string(data), "nvidia") {
				t.Fatal("GPU workloads delivered when", name, path)
			}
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
	for _, want := range []string{"kind: Namespace", "kind: RuntimeClass", "kind: NetworkPolicy", "kind: DaemonSet", "name: livepeer-gpu-device-plugin\n  namespace: livepeer-gpu"} {
		if !strings.Contains(string(out), want) {
			t.Fatal("rendered GPU workloads missing", want)
		}
	}
}
