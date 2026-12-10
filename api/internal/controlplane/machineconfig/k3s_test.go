package machineconfig

import (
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
