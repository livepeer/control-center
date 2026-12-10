package machineconfig

import (
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/runtime/contract"
)

func TestHostUpgradePlanRetainsAdmissionFreezeUntilReceipt(t *testing.T) {
	const k3sRelease = "v1.37.2+k3s1"
	release := strings.Repeat("a", 64)
	image := "registry.invalid/runtime@sha256:" + release
	manager := New(Config{K3sRelease: k3sRelease, RuntimeImage: image, RuntimeDigest: "sha256:" + release}, Dependencies{})
	machine := Machine{NodeID: strings.Repeat("a", 26), InstallDir: "/opt/livepeer", K3sVersion: k3sRelease}
	state := InitialState(false)
	pending := manager.Render(machine, state, nil, Observation{})
	if !DesiredRuntime(pending).DrainRequested {
		t.Fatal("new enrollment can admit work before applying its host release")
	}
	plan := upgradePlan(pending)
	if !strings.Contains(plan, "name: livepeer-host-components") || !strings.Contains(plan, "image: '"+image+"'") {
		t.Fatal("host job must use the release's Runtime image")
	}
	mismatched := New(Config{K3sRelease: k3sRelease, RuntimeImage: image, RuntimeDigest: "sha256:" + strings.Repeat("b", 64)}, Dependencies{})
	if DesiredRuntime(mismatched.Render(machine, state, nil, Observation{})).DrainRequested {
		t.Fatal("mismatched release Runtime must not start a host update")
	}
	previous := pending
	previous.HostUpgrade = false
	pending.State.HeldUpgradePlan = upgradePlan(previous)
	if strings.Contains(upgradePlan(pending), "livepeer-host-components") {
		t.Fatal("host job was released while the previous plan was held")
	}
	if DesiredRuntime(pending).DrainRequested {
		t.Fatal("holding a previously admitted workload started a new drain")
	}
	pending.State.HeldDrainRequested = true
	if !DesiredRuntime(pending).DrainRequested {
		t.Fatal("holding a previously drained workload reopened admission")
	}
	pending.State.HeldUpgradePlan = ""
	now := time.Now().UTC()
	observation := Observation{Report: Report{Software: []contract.SoftwareIdentity{{Component: "host-components", Scope: "installed", Version: release, RecordedAt: &now}}}}
	applied := manager.Render(machine, state, nil, observation)
	if DesiredRuntime(applied).DrainRequested || Digest(applied) != Digest(pending) {
		t.Fatal("receipt must release admission without changing the plan digest")
	}
	observation.Report.ObservedAt, observation.ReportAt = now, now
	observation.Report.K3sVersion = k3sRelease
	observation.Report.Software[0].Component = "host-components-repair"
	observation.Report.Software[0].RecordedAt = &now
	state.HostRepairKey = manager.Render(machine, state, nil, observation).HostRepairKey
	observation.Report.Software[0].Component = "host-components"
	repair := manager.Render(machine, state, nil, observation)
	if !DesiredRuntime(repair).DrainRequested || upgradePlan(repair) == upgradePlan(applied) {
		t.Fatal("repair must schedule a new job and reject the old receipt")
	}
	observation.Report.Software[0].RecordedAt = new(now.Add(time.Second))
	if DesiredRuntime(manager.Render(machine, state, nil, observation)).DrainRequested {
		t.Fatal("repair must accept a fresh receipt for the same release")
	}
	state.HostRepairKey = ""
	state.HostReceiptKey = hostReceiptKey(applied, observation.Report.Software, "host-components")
	observation.Report.Software = nil
	if manager.Render(machine, state, nil, observation).HostRepairKey != "" {
		t.Fatal("omitted receipt observation should not create a repair")
	}
	observation.Report.Software = []contract.SoftwareIdentity{{Component: "host-components-missing", Scope: "installed"}}
	if manager.Render(machine, state, nil, observation).HostRepairKey != state.HostReceiptKey {
		t.Fatal("lost receipt must schedule repair using the last accepted receipt")
	}
	state.HostReceiptKey = ""
	if manager.Render(machine, state, nil, observation).HostRepairKey != "" {
		t.Fatal("a missing first receipt must wait until the job completes")
	}
	observation.Report.HostUpgradeHash = upgradeCompletionHash(hostJobVersion(applied))
	repair = manager.Render(machine, state, nil, observation)
	if repair.HostRepairKey == "" {
		t.Fatal("completed job with missing first receipt must schedule a repair")
	}
	state.HostRepairKey = repair.HostRepairKey
	observation.Report.ObservedAt = now.Add(time.Second)
	observation.ReportAt = observation.Report.ObservedAt
	if next := manager.Render(machine, state, nil, observation); next.HostRepairKey != "" {
		t.Fatal("reports for the previous completion hash must keep the current repair")
	}
}
