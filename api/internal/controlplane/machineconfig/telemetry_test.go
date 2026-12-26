package machineconfig

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/livepeer/control-center/runtime/artifact"
	"github.com/livepeer/control-center/runtime/contract"
	"go.yaml.in/yaml/v3"
)

func telemetryDesired() Desired {
	return Desired{IngressPublicKeys: []byte(`{"1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`), Machine: Machine{NodeID: "vkvkvkvkvkvkuaaaaaaaaaaaaa", CredentialVersion: 1, InstallDir: "/opt/livepeer", K3sVersion: "v1.37.2+k3s1"},
		RuntimeImage: "registry.invalid/runtime@sha256:" + strings.Repeat("a", 64), ControlAPIURL: "https://api.example", State: State{Lifecycle: "active"},
		TelemetryEnabled: true, TelemetryCapable: true, TelemetryAppLogs: true}
}

type telemetryProbe struct {
	HTTPGet          struct{ Path, Port string } `yaml:"httpGet"`
	PeriodSeconds    int                         `yaml:"periodSeconds"`
	FailureThreshold int                         `yaml:"failureThreshold"`
}

type telemetryContainer struct {
	Name         string
	Image        string
	Command      []string
	Args         []string
	Ports        []map[string]any
	VolumeMounts []struct {
		Name     string
		ReadOnly bool `yaml:"readOnly"`
	} `yaml:"volumeMounts"`
	StartupProbe    telemetryProbe `yaml:"startupProbe"`
	LivenessProbe   telemetryProbe `yaml:"livenessProbe"`
	SecurityContext struct {
		Privileged               bool  `yaml:"privileged"`
		RunAsUser                *int  `yaml:"runAsUser"`
		AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
		ReadOnlyRootFilesystem   bool  `yaml:"readOnlyRootFilesystem"`
		Capabilities             struct{ Drop, Add []string }
	} `yaml:"securityContext"`
}

type telemetryPod struct {
	HostNetwork                  bool  `yaml:"hostNetwork"`
	HostPID                      bool  `yaml:"hostPID"`
	AutomountServiceAccountToken *bool `yaml:"automountServiceAccountToken"`
	SecurityContext              struct {
		RunAsNonRoot       *bool `yaml:"runAsNonRoot"`
		RunAsUser          *int  `yaml:"runAsUser"`
		FSGroup            *int  `yaml:"fsGroup"`
		SupplementalGroups []int `yaml:"supplementalGroups"`
	} `yaml:"securityContext"`
	InitContainers []telemetryContainer `yaml:"initContainers"`
	Containers     []telemetryContainer
	Volumes        []struct {
		Name     string
		HostPath *struct{ Path string } `yaml:"hostPath"`
	}
}

func telemetryPodSpec(t *testing.T, data []byte) telemetryPod {
	t.Helper()
	var deployment struct {
		Spec struct {
			Template struct{ Spec telemetryPod }
		}
	}
	if err := yaml.Unmarshal(data, &deployment); err != nil {
		t.Fatal(err)
	}
	return deployment.Spec.Template.Spec
}

func restricted(t *testing.T, c telemetryContainer) {
	t.Helper()
	sc := c.SecurityContext
	if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation || !sc.ReadOnlyRootFilesystem || len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" || len(sc.Capabilities.Add) != 0 {
		t.Fatal("container not restricted", c.Name)
	}
	if c.Name != "relay" && !strings.Contains(c.Image, "@sha256:") {
		t.Fatal("unpinned image", c.Image)
	}
}

func bundleFiles(t *testing.T, m Desired) map[string][]byte {
	t.Helper()
	data, _, err := Build(m)
	if err != nil {
		t.Fatal(err)
	}
	files, err := artifact.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestTelemetryCapabilityFromInstalledSoftware(t *testing.T) {
	for _, tc := range []struct {
		software []contract.SoftwareIdentity
		want     bool
	}{
		{nil, false},
		{[]contract.SoftwareIdentity{{Component: "gvisor", Scope: "installed", Version: "1"}}, false},
		{[]contract.SoftwareIdentity{{Component: TelemetryHostFeature, Scope: "running", Version: "1"}}, false},
		{[]contract.SoftwareIdentity{{Component: TelemetryHostFeature, Scope: "installed", Version: "0"}}, false},
		{[]contract.SoftwareIdentity{{Component: TelemetryHostFeature, Scope: "installed", Version: "x"}}, false},
		{[]contract.SoftwareIdentity{{Component: "runtime", Scope: "running"}, {Component: TelemetryHostFeature, Scope: "installed", Version: "1"}}, true},
		{[]contract.SoftwareIdentity{{Component: TelemetryHostFeature, Scope: "installed", Version: "2"}}, true},
	} {
		if got := TelemetryCapable(tc.software); got != tc.want {
			t.Fatalf("%+v: got %v", tc.software, got)
		}
	}
}

func TestTelemetryBundleIsGatedAndNeverDrainsNode(t *testing.T) {
	m := telemetryDesired()
	files := bundleFiles(t, m)
	system := string(files["management/system.yaml"])
	if !strings.Contains(system, "name: livepeer-telemetry\n") || !strings.Contains(system, "path: ./system/telemetry\n") {
		t.Fatal("telemetry Kustomization missing", system)
	}
	// Only telemetry removes its workloads when the Kustomization goes away.
	for _, doc := range strings.Split(system, "---\n") {
		want := "deletionPolicy: Orphan"
		if strings.Contains(doc, "name: livepeer-telemetry\n") {
			want = "deletionPolicy: Delete"
		}
		if !strings.Contains(doc, want) {
			t.Fatal("deletion policy", doc)
		}
	}
	if !strings.Contains(string(files["system/node/network.yaml"]), "kubernetes.io/metadata.name: livepeer-telemetry") {
		t.Fatal("telemetry agent cannot reach Node metrics")
	}
	agent := string(files["system/telemetry/agent.yaml"])
	for _, want := range []string{"image: 'registry.invalid/runtime@sha256:", "livepeer.io/node-id: 'vkvkvkvkvkvkuaaaaaaaaaaaaa'", "path: '/opt/livepeer/volumes/management-sockets/telemetry'",
		"path: '/opt/livepeer/volumes/telemetry'", "--transport, 'https'", "--node-id, 'vkvkvkvkvkvkuaaaaaaaaaaaaa'",
		"-remoteWrite.tmpDataPath=/buffer/vkvkvkvkvkvkuaaaaaaaaaaaaa\n", "-remoteWrite.maxDiskUsagePerURL=536871040\n"} {
		if !strings.Contains(agent, want) {
			t.Fatal("agent missing", want)
		}
	}
	spec := telemetryPodSpec(t, files["system/telemetry/agent.yaml"])
	if spec.HostNetwork || spec.HostPID || len(spec.Containers) != 4 {
		t.Fatal("telemetry Pod must stay on the Pod network", spec.HostNetwork, spec.HostPID, len(spec.Containers))
	}
	// The host's root, /proc and /sys are visible only to node_exporter.
	for _, v := range spec.Volumes {
		if v.HostPath != nil && (v.HostPath.Path == "/" || v.HostPath.Path == "/proc" || v.HostPath.Path == "/sys") {
			t.Fatal("agent Pod mounts host", v.HostPath.Path)
		}
	}
	for _, c := range spec.Containers {
		restricted(t, c)
		if len(c.Ports) != 0 {
			t.Fatal("agent container exposes a port", c.Name)
		}
		// Only the log reader runs as UID 0, and it has no capabilities.
		sc := c.SecurityContext
		if (sc.RunAsUser != nil && *sc.RunAsUser == 0) != (c.Name == "fluent-bit") {
			t.Fatal("unexpected root container", c.Name)
		}
		// Agents listen only on the Pod loopback.
		for i, arg := range c.Args {
			value := ""
			if arg == "--listen" && i+1 < len(c.Args) {
				value = c.Args[i+1]
			} else if name, v, ok := strings.Cut(arg, "="); ok && (strings.Contains(strings.ToLower(name), "listen") || strings.HasSuffix(name, "host")) {
				value = v
			}
			if value != "" && value != "127.0.0.1" && !strings.HasPrefix(value, "127.0.0.1:") {
				t.Fatal("non-loopback listener", c.Name, arg, value)
			}
		}
	}
	exporter := telemetryPodSpec(t, files["system/telemetry/node-exporter.yaml"])
	// node_exporter shares no UID, group, token or loopback with management
	// workloads, so host paths owned by 65532 stay out of its reach.
	es := exporter.SecurityContext
	if exporter.HostNetwork || exporter.HostPID || exporter.AutomountServiceAccountToken == nil || *exporter.AutomountServiceAccountToken ||
		es.RunAsUser == nil || *es.RunAsUser != 65533 || es.FSGroup != nil || len(es.SupplementalGroups) != 0 || len(exporter.Containers) != 1 {
		t.Fatal("node_exporter Pod not isolated", exporter)
	}
	restricted(t, exporter.Containers[0])
	if c := exporter.Containers[0]; c.SecurityContext.RunAsUser != nil || !strings.Contains(strings.Join(c.Args, " "), "--web.listen-address=:9100 ") ||
		!strings.Contains(strings.Join(c.Args, " "), "/opt/livepeer/(k3s|kubelet))") {
		t.Fatal("node_exporter container", c.Args)
	}
	network := string(files["system/telemetry/network.yaml"])
	if !strings.Contains(network, "ingress: []") || !strings.Contains(network, "podSelector: {matchLabels: {app: livepeer-telemetry-node-exporter}}") ||
		!strings.Contains(network, "- podSelector: {matchLabels: {app: livepeer-telemetry-agent}}\n    ports: [{protocol: TCP, port: 9100}]") {
		t.Fatal("telemetry network policy", network)
	}
	if !strings.Contains(string(files["system/telemetry/vmagent.yaml"]), "label: app=livepeer-telemetry-node-exporter, field: 'spec.nodeName=%{NODE_NAME}'") {
		t.Fatal("vmagent does not scrape this node's node_exporter")
	}
	logs := string(files["system/telemetry/fluent-bit.conf"])
	// Log buffers and tail positions belong to this enrollment.
	if strings.Contains(logs, "/buffer/fluent-bit") || strings.Count(logs, "/buffer/vkvkvkvkvkvkuaaaaaaaaaaaaa") != 6 {
		t.Fatal("log buffers not scoped to the enrollment", logs)
	}
	if !strings.Contains(logs, "tag                 pod.app") || !strings.Contains(logs, "/opt/livepeer/logs/pods/livepeer-apps_*/*/*.log") || files["system/telemetry/app-logs.conf"] != nil {
		t.Fatal("app log input missing", logs)
	}
	quiet := telemetryDesired()
	quiet.TelemetryAppLogs = false
	logs = string(bundleFiles(t, quiet)["system/telemetry/fluent-bit.conf"])
	// System logs still exclude app output when app logs are disabled.
	if strings.Contains(logs, "pod.app\n    path") || strings.Count(logs, "livepeer-apps_") != 1 || !strings.Contains(logs, "exclude_path        /opt/livepeer/logs/pods/livepeer-apps_*/*/*.log") {
		t.Fatal("app logs collected while disabled", logs)
	}

	without := m
	without.TelemetryEnabled, without.TelemetryCapable = false, false
	if Digest(m) != Digest(without) {
		t.Fatal("telemetry changed the Node drain digest")
	}
	for name, change := range map[string]func(*Desired){
		"disabled":  func(d *Desired) { d.TelemetryEnabled = false },
		"incapable": func(d *Desired) { d.TelemetryCapable = false },
		"terminal":  func(d *Desired) { d.Terminal = true },
	} {
		d := telemetryDesired()
		change(&d)
		if telemetryActive(d) {
			t.Fatal("telemetry active when", name)
		}
		if d.Terminal {
			continue // Terminal bundles need retained cleanup inputs; activity alone gates them.
		}
		files := bundleFiles(t, d)
		for path := range files {
			if strings.Contains(path, "telemetry") {
				t.Fatal("telemetry delivered when", name, path)
			}
		}
		if strings.Contains(string(files["management/system.yaml"]), "livepeer-telemetry") || strings.Contains(string(files["system/node/network.yaml"]), "livepeer-telemetry") {
			t.Fatal("telemetry referenced when", name)
		}
	}
}

func TestGPUMetricsOnlyOnGPUMachines(t *testing.T) {
	m := telemetryDesired()
	m.GPUCapable = true
	files := bundleFiles(t, m)
	spec := telemetryPodSpec(t, files["system/telemetry/gpu-exporter.yaml"])
	s := spec.SecurityContext
	if spec.HostNetwork || spec.HostPID || spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken ||
		s.RunAsNonRoot == nil || !*s.RunAsNonRoot || s.RunAsUser == nil || *s.RunAsUser != 65531 || s.FSGroup != nil || len(s.SupplementalGroups) != 0 ||
		len(spec.InitContainers) != 1 || len(spec.Containers) != 2 {
		t.Fatal("GPU exporter Pod not isolated", spec)
	}
	hostPaths := map[string]string{}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			hostPaths[v.Name] = v.HostPath.Path
		}
	}
	for path, data := range files {
		if path != "system/telemetry/gpu-exporter.yaml" && strings.Contains(string(data), "65531") {
			t.Fatal("shares the GPU exporter's UID", path)
		}
	}
	// The init container sees the host's files but is not privileged.
	driver := spec.InitContainers[0]
	if driver.Image != m.RuntimeImage || driver.SecurityContext.Privileged {
		t.Fatal("init container", driver)
	}
	restricted(t, driver)
	for _, mount := range driver.VolumeMounts {
		if hostPaths[mount.Name] != "" && !mount.ReadOnly {
			t.Fatal("init container can write to the host", mount.Name)
		}
	}
	// The privileged containers do not run as root and see none of its files.
	for _, c := range spec.Containers {
		sc := c.SecurityContext
		if !sc.Privileged || sc.RunAsUser != nil || !sc.ReadOnlyRootFilesystem || len(sc.Capabilities.Add) != 0 || !strings.Contains(c.Image, "@sha256:") {
			t.Fatal("GPU metrics container", c)
		}
		for _, mount := range c.VolumeMounts {
			if hostPaths[mount.Name] != "" {
				t.Fatal("privileged container mounts the host's", hostPaths[mount.Name])
			}
		}
	}
	// dcgm-exporter serves /healthz only on the port its configuration names; a
	// probe that it does not answer would have the kubelet restart it forever.
	var config struct {
		Metrics []struct{ File string }
		Outputs struct{ Prometheus struct{ Listen string } }
		Server  struct {
			ListenHealth string `yaml:"listen_health"`
		}
	}
	if err := yaml.Unmarshal(files["system/telemetry/gpu-exporter-config.yaml"], &config); err != nil {
		t.Fatal(err)
	}
	ports := map[any]string{}
	for _, p := range spec.Containers[0].Ports {
		ports[p["name"]] = fmt.Sprintf(":%v", p["containerPort"])
	}
	if p := spec.Containers[0].StartupProbe; p.HTTPGet != spec.Containers[0].LivenessProbe.HTTPGet || p.PeriodSeconds*p.FailureThreshold < 300 {
		t.Fatal("dcgm-exporter gets too little time to start", p)
	}
	if p := spec.Containers[0].LivenessProbe.HTTPGet; p.Path != "/healthz" || p.Port != "health" || ports["health"] != config.Server.ListenHealth ||
		ports["metrics"] != config.Outputs.Prometheus.Listen || len(config.Metrics) != 1 || config.Metrics[0].File != "/etc/telemetry/gpu-counters.csv" ||
		!slices.Contains(spec.Containers[0].Args, "/etc/telemetry/gpu-exporter-config.yaml") {
		t.Fatal("dcgm-exporter configuration", p, ports, config)
	}
	if spec.Containers[0].Image != spec.Containers[1].Image || !slices.Equal(driver.Args, []string{"gpu-driver-files", "/cdi", "/host", "/driver"}) ||
		len(spec.Containers[1].Command) == 0 || spec.Containers[1].Command[0] != "/driver/livepeer-runtime" {
		t.Fatal("encoder statistics need the exporter's image and Runtime's binary")
	}
	if n := strings.Count(string(files["system/telemetry/vmagent.yaml"]), "job_name: gpu\n"); n != 1 {
		t.Fatal("GPU scrape jobs", n)
	}
	var scrape struct {
		ScrapeConfigs []struct {
			JobName string `yaml:"job_name"`
		} `yaml:"scrape_configs"`
	}
	if err := yaml.Unmarshal(files["system/telemetry/vmagent.yaml"], &scrape); err != nil {
		t.Fatal(err)
	}
	// Every metric that the counters file requests passes the scrape job's filter.
	keep := regexp.MustCompile(`^(?:DCGM_(FI|EXP)_.+|livepeer_gpu_encoder_.+)$`)
	if !strings.Contains(string(files["system/telemetry/vmagent.yaml"]), "regex: 'DCGM_(FI|EXP)_.+|livepeer_gpu_encoder_.+'") {
		t.Fatal("GPU metric filter changed; update this test")
	}
	counters := 0
	for line := range strings.Lines(string(files["system/telemetry/gpu-counters.csv"])) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(strings.TrimSpace(line), ", ")
		if len(fields) != 3 || !keep.MatchString(fields[0]) || (fields[1] != "gauge" && fields[1] != "counter") {
			t.Fatal("GPU counter", line)
		}
		counters++
	}
	if counters < 10 {
		t.Fatal("GPU counters", counters)
	}

	without := telemetryDesired()
	if Digest(m) != Digest(without) {
		t.Fatal("GPU metrics changed the Node drain digest")
	}
	disabled := m
	disabled.TelemetryEnabled = false
	for name, d := range map[string]Desired{"no GPU": without, "no telemetry": disabled} {
		files := bundleFiles(t, d)
		for path, data := range files {
			if strings.HasPrefix(path, "system/telemetry/gpu") || (strings.HasPrefix(path, "system/telemetry/") && (strings.Contains(string(data), "gpu-exporter") || strings.Contains(string(data), "dcgm"))) {
				t.Fatal("GPU metrics delivered with", name, path)
			}
		}
	}
}

// kubectl's embedded Kustomize validates generator and resource structure.
func TestTelemetryKustomizationBuilds(t *testing.T) {
	for _, gpu := range []bool{false, true} {
		t.Run(fmt.Sprintf("gpu=%v", gpu), func(t *testing.T) { testTelemetryKustomizationBuilds(t, gpu) })
	}
}

func testTelemetryKustomizationBuilds(t *testing.T, gpu bool) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl is unavailable")
	}
	dir := t.TempDir()
	m := telemetryDesired()
	m.GPUCapable = gpu
	for path, data := range bundleFiles(t, m) {
		if !strings.HasPrefix(path, "system/telemetry/") {
			continue
		}
		target := filepath.Join(dir, strings.TrimPrefix(path, "system/telemetry/"))
		if err := os.WriteFile(target, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(kubectl, "kustomize", dir).CombinedOutput()
	if err != nil {
		t.Fatal(string(out))
	}
	rendered := string(out)
	for _, want := range []string{"name: livepeer-telemetry-config-", "kind: ClusterRole", "kind: NetworkPolicy", "kind: Deployment", "-remoteWrite.url=http://127.0.0.1:20244/metrics/write", "name: livepeer-telemetry-node-exporter\n  namespace: livepeer-telemetry"} {
		if !strings.Contains(rendered, want) {
			t.Fatal("rendered telemetry missing", want)
		}
	}
	if got := strings.Contains(rendered, "name: livepeer-telemetry-gpu-exporter-"); got != gpu {
		t.Fatal("rendered GPU exporter configuration", got)
	}
}

// Agents never send a body larger than Control Center accepts, so vmagent's
// single queue cannot stall on a 413.
func TestTelemetryWriteLimitsFollowIngestLimit(t *testing.T) {
	for _, tc := range []struct {
		max, body, block int64
	}{{0, 8 << 20, 4_000_000}, {8 << 20, 8 << 20, 4_000_000}, {64 << 20, 64 << 20, 4_000_000}, {1 << 20, 1 << 20, 1<<20 - 64<<10}, {4 << 20, 4 << 20, 4_000_000}} {
		body, block := telemetryWriteLimits(tc.max)
		if body != tc.body || block != tc.block || block > body-telemetryBlockMargin {
			t.Fatal(tc.max, body, block)
		}
		m := telemetryDesired()
		m.TelemetryMaxBody = tc.max
		agent := string(bundleFiles(t, m)["system/telemetry/agent.yaml"])
		if !strings.Contains(agent, fmt.Sprintf("--max-body-bytes, '%d'", tc.body)) || !strings.Contains(agent, fmt.Sprintf("-remoteWrite.maxBlockSize=%d\n", tc.block)) {
			t.Fatal("rendered limits", tc.max, agent)
		}
		without := m
		without.TelemetryEnabled = false
		if Digest(m) != Digest(without) {
			t.Fatal("ingest limit changed the Node drain digest")
		}
	}
}

// The App Reconciler is a scrape target of its own, so an unreachable one shows
// as up == 0 and stale heartbeats as an old timestamp.
func TestTelemetryScrapesAppReconciler(t *testing.T) {
	m := telemetryDesired()
	files := bundleFiles(t, m)
	var workload struct {
		Spec struct {
			Template struct {
				Metadata struct{ Labels map[string]string }
				Spec     struct {
					Containers []struct {
						Ports []struct {
							ContainerPort int `yaml:"containerPort"`
						}
					}
				}
			}
		}
	}
	decoder := yaml.NewDecoder(bytes.NewReader(files["system/app-reconciler/workload.yaml"]))
	if err := decoder.Decode(&workload); err != nil {
		t.Fatal(err)
	}
	pod := workload.Spec.Template
	if len(pod.Spec.Containers) != 1 || len(pod.Spec.Containers[0].Ports) != 1 {
		t.Fatal("App Reconciler ports", pod)
	}
	port := pod.Spec.Containers[0].Ports[0].ContainerPort

	var scrape struct {
		ScrapeConfigs []struct {
			JobName        string `yaml:"job_name"`
			RelabelConfigs []struct {
				SourceLabels []string `yaml:"source_labels"`
				Regex        string
				Action       string
				Replacement  string
				TargetLabel  string `yaml:"target_label"`
			} `yaml:"relabel_configs"`
		} `yaml:"scrape_configs"`
	}
	if err := yaml.Unmarshal(files["system/telemetry/vmagent.yaml"], &scrape); err != nil {
		t.Fatal(err)
	}
	// relabel returns the target's job, or "" when a rule drops it.
	relabel := func(app string, port int) string {
		labels := map[string]string{"__meta_kubernetes_namespace": "flux-system", "__meta_kubernetes_pod_label_app": app,
			"__meta_kubernetes_pod_container_port_number": fmt.Sprint(port), "__meta_kubernetes_pod_phase": "Running"}
		for _, config := range scrape.ScrapeConfigs {
			if config.JobName != "system-pods" {
				continue
			}
			for _, rule := range config.RelabelConfigs {
				values := make([]string, len(rule.SourceLabels))
				for i, name := range rule.SourceLabels {
					values[i] = labels[name]
				}
				pattern := regexp.MustCompile("^(?:" + rule.Regex + ")$")
				match := pattern.FindStringSubmatchIndex(strings.Join(values, ";"))
				if rule.Action == "keep" && match == nil {
					return ""
				}
				if rule.TargetLabel == "job" && match != nil {
					labels["job"] = string(pattern.ExpandString(nil, rule.Replacement, strings.Join(values, ";"), match))
				}
			}
		}
		return labels["job"]
	}
	app := pod.Metadata.Labels["app"]
	if job := relabel(app, port); app == "" || job != app {
		t.Fatalf("App Reconciler job %q, want %q", job, app)
	}
	if job := relabel("livepeer-http-source", 8080); job != "" {
		t.Fatal("the HTTP source has no metrics", job)
	}

	// Its own policy admits only Flux, with or without telemetry. Telemetry
	// brings another that admits only the agent, and takes it away again.
	flux := "  ingress:\n  - from: [{podSelector: {matchLabels: {app: kustomize-controller}}}]\n    ports: [{protocol: TCP, port: 8080}]\n"
	agent := fmt.Sprintf(`metadata: {name: livepeer-app-reconciler-telemetry, namespace: flux-system}
spec:
  podSelector: {matchLabels: {app: %s}}
  policyTypes: [Ingress]
  ingress:
  - from:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: livepeer-telemetry}}
      podSelector: {matchLabels: {app: livepeer-telemetry-agent}}
    ports: [{protocol: TCP, port: %d}]
`, app, port)
	if !strings.HasSuffix(string(files["system/telemetry/network.yaml"]), agent) {
		t.Fatal("the telemetry agent cannot reach the App Reconciler", string(files["system/telemetry/network.yaml"]))
	}
	off := telemetryDesired()
	off.TelemetryEnabled = false
	for _, bundle := range []map[string][]byte{files, bundleFiles(t, off)} {
		if !strings.HasSuffix(string(bundle["system/app-reconciler/workload.yaml"]), flux) {
			t.Fatal("the App Reconciler's own policy must admit only Flux")
		}
	}
	if bundleFiles(t, off)["system/telemetry/network.yaml"] != nil {
		t.Fatal("telemetry policies without telemetry")
	}
}
