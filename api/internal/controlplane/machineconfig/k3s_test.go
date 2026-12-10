package machineconfig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublishedK3sPlan(t *testing.T) {
	const release = "v1.37.3+k3s1"
	pinned := "rancher/k3s-upgrade@sha256:" + strings.Repeat("c", 64)
	manager := New(Config{K3sRelease: release, K3sUpgradeImage: pinned, RuntimeImage: "registry.invalid/runtime@sha256:" + strings.Repeat("a", 64), RuntimeDigest: "sha256:" + strings.Repeat("a", 64)}, Dependencies{})
	for _, tc := range []struct {
		name, enrolled, observed, issued, want string
		automatic                              bool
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
			if strings.Contains(k3sPlan, "  prepare:") != tc.automatic ||
				tc.automatic && (!strings.Contains(k3sPlan, "prepare: {image: \""+desired.RuntimeImage+"\",") ||
					!strings.Contains(k3sPlan, "command: [/usr/local/bin/livepeer-runtime, host-upgrade], args: [\""+machine.InstallDir+"\"]")) {
				t.Fatal("only a paired automatic K3s plan should check the installation in its prepare container")
			}
			if strings.Contains(k3sPlan, "command: [/bin/sh, -ec]") != tc.automatic {
				t.Fatal("automatic K3s upgrades must verify the selected process before replacing its binary")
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
	for _, tc := range []struct {
		name, selected, cgroup, mode, wantOutput string
		wantError                                bool
	}{
		{"enrolled service", binary, "0::/system.slice/livepeer-k3s.service", "", "replaced\nrestarted\n", false},
		{"installation locked", binary, "0::/system.slice/livepeer-k3s.service", "locked", "another Livepeer bootstrap is running\n", true},
		{"already copied", binary, "0::/system.slice/livepeer-k3s.service", "matched", "restarted\n", false},
		{"replacement failed", binary, "0::/system.slice/livepeer-k3s.service", "failed", "binary replacement failed\n", true},
		{"different selected path", "/srv/legacy/bin/k3s", "0::/system.slice/livepeer-k3s.service", "", "unexpected K3s service or binary\n", true},
		{"different service", binary, "0::/system.slice/k3s.service", "", "unexpected K3s service or binary\n", true},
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
	state := InitialState(false)
	state.HeldUpgradePlan = upgradePlan(paired)
	unpairedConfig := manager.config
	unpairedConfig.RuntimeImage = "registry.invalid/runtime@sha256:" + strings.Repeat("c", 64)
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
}
