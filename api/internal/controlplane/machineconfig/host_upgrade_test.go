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
	mismatched := New(Config{
		K3sRelease:    k3sRelease,
		RuntimeImage:  image,
		RuntimeDigest: "sha256:" + strings.Repeat("b", 64),
	}, Dependencies{})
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
	receipt := contract.SoftwareIdentity{
		Component:  "host-components",
		Scope:      "installed",
		Version:    release,
		RecordedAt: &now,
	}
	observation := Observation{Report: Report{Software: []contract.SoftwareIdentity{receipt}}}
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
	unknown := manager.Render(machine, state, nil, observation)
	if unknown.HostRepairKey != "" || unknown.HostReceiptKey != state.HostReceiptKey || DesiredRuntime(unknown).DrainRequested {
		t.Fatal("omitted receipt observation must preserve verified admission")
	}
	if acceptedHostReceipt(unknown, nil, "") != "" {
		t.Fatal("a rollout awaiting confirmation still needs a reported receipt")
	}
	for _, tc := range []struct {
		name   string
		state  State
		report []contract.SoftwareIdentity
	}{
		{"repair cutoff", State{HostReceiptKey: state.HostReceiptKey, HostRepairKey: state.HostReceiptKey}, nil},
		{"different cached release", State{HostReceiptKey: strings.Repeat("b", 64) + state.HostReceiptKey[64:]}, nil},
		{
			name:  "explicit repair",
			state: state,
			report: []contract.SoftwareIdentity{
				{
					Component:  "host-components-repair",
					Scope:      "installed",
					Version:    release,
					RecordedAt: &now,
				},
			},
		},
		{
			name:  "different observed release",
			state: state,
			report: []contract.SoftwareIdentity{
				{
					Component:  "host-components",
					Scope:      "installed",
					Version:    strings.Repeat("b", 64),
					RecordedAt: new(now.Add(time.Second)),
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := observation
			o.Report.Software = tc.report
			invalid := manager.Render(machine, tc.state, nil, o)
			if !DesiredRuntime(invalid).DrainRequested {
				t.Fatal("invalidated receipt reopened admission")
			}
			if len(tc.report) == 0 {
				return
			}
			if invalid.HostRepairKey != state.HostReceiptKey || invalid.HostRepairKey == "" {
				t.Fatal("explicit evidence must invalidate the newer cached receipt")
			}
			next := tc.state
			next.HostRepairKey = invalid.HostRepairKey
			if !DesiredRuntime(manager.Render(machine, next, nil, observation)).DrainRequested {
				t.Fatal("a later omitted observation restored an invalidated receipt")
			}
			freshReceipt := receipt
			freshReceipt.RecordedAt = new(now.Add(2 * time.Second))
			o.Report.Software = []contract.SoftwareIdentity{freshReceipt}
			if DesiredRuntime(manager.Render(machine, next, nil, o)).DrainRequested {
				t.Fatal("a newer matching receipt must reopen admission")
			}
		})
	}
	observation.Report.Software = []contract.SoftwareIdentity{{Component: "host-components-missing", Scope: "installed"}}
	missing := manager.Render(machine, state, nil, observation)
	if missing.HostRepairKey != state.HostReceiptKey || !DesiredRuntime(missing).DrainRequested {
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
