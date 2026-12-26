package machineconfig

import (
	"strings"
	"testing"

	"github.com/livepeer/control-center/runtime/contract"
)

// The published manifest comes from an earlier release. What a later one
// cannot find in it must not let the fleet past a staged rollout.
func TestChangedForMachineReadsEarlierManifests(t *testing.T) {
	desired := telemetryDesired()
	desired.CredentialVersion = 2
	service, proxy := workloadEndpoints(desired)
	manifest := "        livepeer.io/credential-version: '2'\n    ServiceURL = \"" + service + "\"\n    ProxyURLTemplate = \"" + proxy + "\"\n"
	if rendered := string(bundleFiles(t, desired)["system/node/orchestrator.yaml"]); changedForMachine(rendered, desired) ||
		!changedForMachine(strings.Replace(rendered, "livepeer.io/credential-version: '2'", "livepeer.io/credential-version: '1'", 1), desired) {
		t.Fatal("the current manifest is not recognised")
	}
	for _, tc := range []struct {
		name, old, new string
		changed        bool
	}{
		{"same", "", "", false},
		{"other credential", "'2'", "'1'", true},
		{"longer credential", "'2'", "'21'", true},
		{"other address", service, "https://other.example", true},
		{"other proxy", "ProxyURLTemplate = \"" + proxy, "ProxyURLTemplate = \"https://other.example/{id}", true},
		{"unquoted credential", "'2'", "2", false},
		{"double quotes", "'2'", `"2"`, false},
		{"other spacing", "ServiceURL = ", "ServiceURL=", false},
		{"renamed credential", "credential-version", "credential", false},
		{"renamed address", "ServiceURL", "PublicURL", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := changedForMachine(strings.Replace(manifest, tc.old, tc.new, 1), desired); got != tc.changed {
				t.Fatalf("changed = %t, want %t", got, tc.changed)
			}
		})
	}
}

func TestHoldKeepsOnlyTheDrainOfAHostUpdate(t *testing.T) {
	for _, tc := range []struct {
		drain  bool
		target string
		want   bool
	}{{false, "", false}, {true, "", true}, {true, "sha256:target", false}} {
		var state State
		appliedWorkload{Runtime: contract.Metadata{DrainRequested: tc.drain, DrainTarget: tc.target}, manifest: "m", upgradePlan: "p"}.hold(&state)
		if state.HeldDrainRequested != tc.want {
			t.Fatalf("drain %t with target %q: held drain %t", tc.drain, tc.target, state.HeldDrainRequested)
		}
	}
}

func TestUpdateStates(t *testing.T) {
	waiting := State{Lifecycle: "active", HeldOrchestrator: "m", WaitingDigest: "d"}
	with := func(change func(*State)) State { s := waiting; change(&s); return s }
	for want, states := range map[string][]State{
		"":           {{Lifecycle: "draining", DrainRequested: true}, {Lifecycle: "removed"}},
		"current":    {{Lifecycle: "active"}},
		"waiting":    {waiting, with(func(s *State) { s.AdmittedDigest = "earlier" })},
		"admitted":   {with(func(s *State) { s.AdmittedDigest = "d" }), with(func(s *State) { s.AdmittedDigest, s.RolloutReason = "d", "lifecycle_observation_failed" })},
		"paused":     {with(func(s *State) { s.PausedDigest = "d" }), with(func(s *State) { s.PausedDigest = "earlier" })},
		"unverified": {with(func(s *State) { s.RolloutReason = "lifecycle_observation_failed" }), {Lifecycle: "active", HeldOrchestrator: "m"}},
		"updating": {{Lifecycle: "active", DrainRequested: true}, {Lifecycle: "active", ApplyingConfigDigest: "d"},
			{Lifecycle: "active", RolloutReason: "onchain_startup_pending"}},
	} {
		for _, state := range states {
			if got := state.UpdateState(); got != want {
				t.Errorf("%+v is %q, want %q", state, got, want)
			}
		}
	}
}

func TestHostInvalidated(t *testing.T) {
	item := func(component, scope, version string) []contract.SoftwareIdentity {
		return []contract.SoftwareIdentity{{Component: "gvisor", Scope: "installed", Version: "v"}, {Component: component, Scope: scope, Version: version}}
	}
	for name, tc := range map[string]struct {
		software []contract.SoftwareIdentity
		key      string
		want     bool
	}{
		"verified release":      {item("host-components", "installed", "r1"), "r1@2026", false},
		"other release":         {item("host-components", "installed", "r0"), "r1@2026", true},
		"nothing verified yet":  {item("host-components", "installed", "r0"), "", false},
		"missing":               {item("host-components-missing", "installed", ""), "", true},
		"needs repair":          {item("host-components-repair", "installed", "r1"), "r1@2026", true},
		"not about the host":    {item("host-components-repair", "running", "r0"), "r1@2026", false},
		"report without a host": {nil, "r1@2026", false},
	} {
		if got := hostInvalidated(tc.software, tc.key); got != tc.want {
			t.Errorf("%s: %t, want %t", name, got, tc.want)
		}
	}
}
