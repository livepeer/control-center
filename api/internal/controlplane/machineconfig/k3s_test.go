package machineconfig

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestPublishedK3sPlan(t *testing.T) {
	const release = "v1.37.3+k3s1"
	pinned := "rancher/k3s-upgrade@sha256:" + strings.Repeat("c", 64)
	manager := New(Config{
		K3sRelease:      release,
		K3sUpgradeImage: pinned,
		RuntimeImage:    "registry.invalid/runtime@sha256:" + strings.Repeat("a", 64),
		RuntimeDigest:   "sha256:" + strings.Repeat("a", 64),
	}, Dependencies{})
	for _, tc := range []struct {
		name      string
		enrolled  string
		observed  string
		issued    string
		want      string
		automatic bool
	}{
		{"existing host", "v1.37.2+k3s1", "v1.37.2+k3s1", "", release, true},
		{"offline host", "v1.37.2+k3s1", "", "", "v1.37.2+k3s1", false},
		{"finished upgrade", "v1.37.2+k3s1", release, release, release, true},
		{"manual upgrade", "v1.37.2+k3s1", release, "", release, false},
		{"fresh install", release, "", "", release, false},
		{"host ahead of release", "v1.37.2+k3s1", "v1.37.3+k3s10", "", "v1.37.3+k3s10", false},
		{"adjacent minor", "v1.36.7+k3s1", "v1.36.7+k3s1", "", release, true},
		{"restored older minor", "v1.36.7+k3s1", "v1.35.11+k3s1", "", "v1.35.11+k3s1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			machine := Machine{NodeID: strings.Repeat("a", 26), InstallDir: "/opt/livepeer", K3sVersion: tc.enrolled, CredentialVersion: 1}
			state := InitialState(false)
			state.K3sUpgradeTarget = tc.issued
			now := time.Now()
			observation := Observation{Report: Report{K3sVersion: tc.observed, ObservedAt: now}, ReportAt: now}
			desired := manager.Render(machine, state, nil, observation)
			plan := upgradePlan(desired)
			if DesiredRuntime(desired).UpgradeVersion != tc.want || !strings.Contains(plan, "version: '"+tc.want+"'") {
				t.Fatal("plan and metadata must agree on the upgrade version")
			}
			k3sPlan, _, _ := strings.Cut(plan, "\n---\n")
			if auto := !strings.Contains(k3sPlan, "operator: DoesNotExist"); auto != tc.automatic {
				t.Fatalf("automatic plan = %t, want %t", auto, tc.automatic)
			}
			if strings.Contains(k3sPlan, "livepeer.io/allow-upgrade:") ||
				(strings.Contains(k3sPlan, pinned) != tc.automatic) ||
				(strings.Contains(plan, "plan.upgrade.cattle.io/livepeer-k3s: '"+upgradeCompletionHash(release)+"'") != tc.automatic) {
				t.Fatal("plan must use the pinned image and require K3s completion only for automatic upgrades")
			}
			var rendered struct {
				Spec struct {
					Prepare *struct {
						Image   string
						Command []string
						Args    []string
					}
					Upgrade struct {
						Command []string
						Args    []string
					}
				}
			}
			if err := yaml.Unmarshal([]byte(k3sPlan), &rendered); err != nil {
				t.Fatal(err)
			}
			prepare := rendered.Spec.Prepare
			if (prepare != nil) != tc.automatic {
				t.Fatal("only a paired automatic K3s plan should check the installation in its prepare container")
			}
			if prepare != nil && (prepare.Image != desired.RuntimeImage ||
				!slices.Equal(prepare.Command, []string{"/usr/local/bin/livepeer-runtime", "host-upgrade"}) ||
				!slices.Equal(prepare.Args, []string{machine.InstallDir})) {
				t.Fatalf("wrong K3s prepare container: %+v", prepare)
			}
			upgrade := rendered.Spec.Upgrade
			if tc.automatic && (!slices.Equal(upgrade.Command, []string{"/bin/sh", "-ec"}) ||
				!slices.Equal(upgrade.Args, []string{k3sUpgradeCommand, "livepeer-k3s", machine.InstallDir})) {
				t.Fatal("automatic K3s upgrades must verify the selected process before replacing its binary")
			}
			if !tc.automatic && (len(upgrade.Command) != 0 || len(upgrade.Args) != 0) {
				t.Fatal("a non-automatic K3s plan should keep the upstream image entrypoint")
			}
			if tc.automatic && tc.observed != release {
				observation.Report.K3sVersion = release
				state.K3sUpgradeTarget = release
				finished := manager.Render(machine, state, nil, observation)
				if Digest(finished) != Digest(desired) {
					t.Fatal("observing the completed upgrade changed the workload digest")
				}
			}
		})
	}
}

func TestK3sUpdaterUsesEnrolledService(t *testing.T) {
	const install = "/opt/livepeer"
	const binary = install + "/bin/k3s"
	const updater = `
get_k3s_process_info() { K3S_PID=42; K3S_BIN_PATH=$TEST_BINARY; }
grep() { printf '%s\n' "$TEST_CGROUP" | command grep -Eq "$2"; }
fatal() { echo "$*" >&2; exit 1; }
chroot() {
  [ "$*" = '/host /usr/bin/flock -n 9' ] && [ -e /dev/fd/9 ] && [ "$TEST_MODE" != locked ]
}
replace_binary() {
  case "$TEST_MODE" in
    matched) exit 0 ;;
    failed) fatal 'binary replacement failed' ;;
  esac
  echo replaced
}
kill_k3s_process() { echo restarted; }
`
	updaterPath := filepath.Join(t.TempDir(), "upgrade.sh")
	if err := os.WriteFile(updaterPath, []byte(updater), 0600); err != nil {
		t.Fatal(err)
	}
	script := strings.NewReplacer(". /bin/upgrade.sh", `. "$TEST_UPDATER"`,
		"/host/run/lock/livepeer-bootstrap.lock", `"$TEST_LOCK_FILE"`).Replace(k3sUpgradeCommand)
	const managedService = "0::/system.slice/livepeer-k3s.service"
	const unexpectedService = "unexpected K3s service or binary\n"
	for _, tc := range []struct {
		name       string
		selected   string
		cgroup     string
		mode       string
		wantOutput string
		wantError  bool
	}{
		{"enrolled service", binary, managedService, "", "replaced\nrestarted\n", false},
		{"installation locked", binary, managedService, "locked", "another Livepeer bootstrap is running\n", true},
		{"already copied", binary, managedService, "matched", "restarted\n", false},
		{"replacement failed", binary, managedService, "failed", "binary replacement failed\n", true},
		{"different selected path", "/srv/legacy/bin/k3s", managedService, "", unexpectedService, true},
		{"different service", binary, "0::/system.slice/k3s.service", "", unexpectedService, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-ec", script, "livepeer-k3s", install)
			cmd.Env = append(os.Environ(), "TEST_UPDATER="+updaterPath, "TEST_BINARY="+tc.selected,
				"TEST_CGROUP="+tc.cgroup, "TEST_MODE="+tc.mode, "TEST_LOCK_FILE="+filepath.Join(t.TempDir(), "install.lock"))
			output, err := cmd.CombinedOutput()
			if (err != nil) != tc.wantError || string(output) != tc.wantOutput {
				t.Fatalf("updater returned %q, %v; want %q, error=%t", output, err, tc.wantOutput, tc.wantError)
			}
		})
	}
}

func TestUnpairedRuntimeDoesNotIssueAutomaticK3sPlan(t *testing.T) {
	current := "v1.37.2+k3s1"
	manager := New(Config{
		K3sRelease:      "v1.37.3+k3s1",
		K3sUpgradeImage: "rancher/k3s-upgrade@sha256:" + strings.Repeat("c", 64),
		RuntimeImage:    "registry.invalid/runtime@sha256:" + strings.Repeat("a", 64),
		RuntimeDigest:   "sha256:" + strings.Repeat("b", 64),
	}, Dependencies{})
	machine := Machine{NodeID: strings.Repeat("a", 26), K3sVersion: current}
	now := time.Now()
	desired := manager.Render(machine, InitialState(false), nil, Observation{
		Report: Report{K3sVersion: current, ObservedAt: now}, ReportAt: now,
	})
	if !desired.K3sObserved || desired.K3sVersion != current || desired.K3sUpgrade || desired.HostUpgrade ||
		!strings.Contains(upgradePlan(desired), "operator: DoesNotExist") {
		t.Fatal("an unpaired Runtime must keep the observed version and disable the automatic plan")
	}

	pairedConfig := manager.config
	pairedConfig.RuntimeDigest = "sha256:" + strings.Repeat("a", 64)
	paired := New(pairedConfig, Dependencies{}).Render(machine, InitialState(false), nil, Observation{
		Report: Report{K3sVersion: current, ObservedAt: now}, ReportAt: now,
	})
	if !paired.K3sUpgrade {
		t.Fatal("the paired release must issue the automatic plan")
	}
	plan := upgradePlan(paired)
	previousPlan := strings.Replace(plan,
		"metadata:\n  name: livepeer-host-components\n  namespace: system-upgrade\n",
		"metadata: {name: livepeer-host-components, namespace: system-upgrade}\n", 1)
	if previousPlan == plan {
		t.Fatal("could not construct the previously rendered plan format")
	}
	unpairedConfig := manager.config
	unpairedConfig.RuntimeImage = "registry.invalid/runtime@sha256:" + strings.Repeat("c", 64)
	for _, tc := range []struct {
		name string
		plan string
	}{
		{"block metadata", plan},
		{"flow metadata", previousPlan},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := InitialState(false)
			state.HeldUpgradePlan = tc.plan
			held := New(unpairedConfig, Dependencies{}).Render(machine, state, nil, Observation{})
			data, _, err := Build(held)
			if err != nil {
				t.Fatal(err)
			}
			files := archiveFiles(t, data)
			controller := files["system/upgrade-controller/kustomization.yaml"]
			if files["upgrade-plan/plan.yaml"] != state.HeldUpgradePlan ||
				!strings.Contains(controller, "image: \""+paired.RuntimeImage+"\"") ||
				!strings.Contains(controller, "node.kubernetes.io/unschedulable") ||
				strings.Contains(controller, held.RuntimeImage) {
				t.Fatal("a held plan must retain the verified retry image and cordon toleration")
			}
		})
	}
}

// A drain runs before K3s is replaced, against the minor that the host upgrades
// from, and kubectl supports API servers at most one minor away. Hosts upgrade
// within the pinned minor or from the one before it.
func TestK3sDrainClientSupportsUpgradePath(t *testing.T) {
	pin, err := os.ReadFile("../../../../runtime/config/k3s-upgrade-image")
	if err != nil {
		t.Fatal(err)
	}
	const key = "SYSTEM_UPGRADE_JOB_KUBECTL_IMAGE"
	type configMap struct {
		Kind     string
		Metadata struct{ Name, Namespace string }
		Data     map[string]string
	}
	files := bundleFiles(t, telemetryDesired())
	var controller struct {
		Patches []struct {
			Target struct{ Kind, Name string }
			Patch  string
		}
	}
	if err := yaml.Unmarshal(files["system/upgrade-controller/kustomization.yaml"], &controller); err != nil {
		t.Fatal(err)
	}
	var pinned configMap
	for _, patch := range controller.Patches {
		if patch.Target.Kind != "ConfigMap" {
			continue
		}
		if err := yaml.Unmarshal([]byte(patch.Patch), &pinned); err != nil {
			t.Fatal(err)
		}
		if patch.Target.Name != pinned.Metadata.Name {
			t.Fatal("the patch names another ConfigMap than its target", patch.Target.Name, pinned.Metadata.Name)
		}
	}
	// Kustomize ignores a patch without a target, which would leave the
	// upstream manifest's image in place.
	upstream := 0
	decoder := yaml.NewDecoder(bytes.NewReader(files["system/upgrade-controller/suc.yaml"]))
	for {
		var object configMap
		if err := decoder.Decode(&object); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if object.Kind == "ConfigMap" && object.Metadata == pinned.Metadata && object.Data[key] != "" {
			upstream++
		}
	}
	if upstream != 1 {
		t.Fatalf("the kubectl image is patched into %d ConfigMaps of the controller, want 1", upstream)
	}
	client := regexp.MustCompile(`^rancher/kubectl:v1\.(\d+)\.\d+@sha256:[0-9a-f]{64}$`).FindStringSubmatch(pinned.Data[key])
	target := regexp.MustCompile(`^v1\.(\d+)\.`).FindStringSubmatch(string(pin))
	if client == nil || target == nil {
		t.Fatal("cannot read the pinned releases", pinned.Data[key], string(pin))
	}
	kubectl, _ := strconv.Atoi(client[1])
	k3s, _ := strconv.Atoi(target[1])
	for _, server := range []int{k3s - 1, k3s} {
		if kubectl < server-1 || kubectl > server+1 {
			t.Errorf("kubectl 1.%d cannot drain a 1.%d host that upgrades to 1.%d", kubectl, server, k3s)
		}
	}
}
