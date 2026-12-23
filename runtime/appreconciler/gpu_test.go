package appreconciler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/runtime/appbundle"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/internal/testutil"
	"github.com/livepeer/control-center/runtime/transport"
	"github.com/livepeer/control-center/schema"
	protocol "github.com/livepeer/control-center/secrets"
)

// gpuAssignment is the fixture as a second app, whose replicas use GPUs.
func gpuAssignment(t *testing.T, count, replicas int) schema.AppAssignment {
	t.Helper()
	a := testutil.Assignment(t).Entries[0]
	a.RevisionID = "22222222-2222-4222-8222-222222222222"
	a.Revision.Name, a.Revision.Definition.Name = "gpu", "gpu"
	a.Revision.Definition.Resources.GPU = &schema.GPU{Count: count}
	a.Replicas = replicas
	testutil.Refresh(&a)
	return a
}

func TestGPUBudgetIsReadFromTheNode(t *testing.T) {
	for allocatable, want := range map[string]int64{``: 0, `,"nvidia.com/gpu":"0"`: 0, `,"nvidia.com/gpu":"3"`: 3} {
		client := transport.HTTPClient()
		client.Transport = reviewRoundTripper(func(r *http.Request) (*http.Response, error) {
			body := `{}`
			if r.URL.Path == "/api/v1/nodes" {
				body = `{"items":[{"status":{"allocatable":{"cpu":"4","memory":"8Gi","ephemeral-storage":"20Gi"` + allocatable + `}}}]}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		view, err := (Kubernetes{Client: &transport.Kube{Base: "http://kube.invalid", Client: client}, NodeID: "machine"}).Read(t.Context())
		if err != nil || view.Budget != (Resources{3000, 7 << 30, 19 << 30, want}) {
			t.Fatalf("%q: %+v, %v", allocatable, view.Budget, err)
		}
	}
}

func TestRefusalNamesGPUsOnlyWhenTheyAreWhatIsMissing(t *testing.T) {
	gpu := gpuAssignment(t, 2, 1).Revision.Definition
	cpu := testutil.Assignment(t).Entries[0].Revision.Definition
	one := resources(gpu.Resources)
	if one.GPUs != 2 || resources(cpu.Resources).GPUs != 0 {
		t.Fatal("GPU cost", one)
	}
	running := map[string]*Instance{"gpu": {Definition: gpu, Phase: "running"}}
	roomy := Resources{one.CPU * 8, one.Memory * 8, one.Storage * 8, 0}
	for _, tc := range []struct {
		name      string
		instances map[string]*Instance
		app       schema.DefinitionV1
		gpus      int64
		want      string
	}{
		{"enough", nil, gpu, 2, ""},
		{"too few on the machine", nil, gpu, 1, "gpu_unavailable"},
		{"none", nil, gpu, 0, "gpu_unavailable"},
		{"held by another instance", running, gpu, 3, "gpu_unavailable"},
		{"enough for both", running, gpu, 4, ""},
		{"CPU app beside lost GPUs", running, cpu, 0, ""},
	} {
		budget := roomy
		budget.GPUs = tc.gpus
		if got := refusal(tc.instances, tc.app, budget); got != tc.want {
			t.Fatalf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := refusal(nil, gpu, Resources{one.CPU - 1, one.Memory, one.Storage, 0}); got != "resource_refused" {
		t.Fatal("GPUs hid a shortage of CPU", got)
	}
}

// A machine can lose its GPUs while it runs GPU apps, such as when a driver
// update leaves gVisor without support. Its CPU apps must not notice.
func TestLosingGPUsStopsOnlyGPUApps(t *testing.T) {
	c, input, k, _, r, now := fixtureController(t)
	set := *input.value.Payload.Intent
	set.Entries[0].Replicas = 1
	cpuApp := set.Entries[0].RevisionID
	gpu := gpuAssignment(t, 1, 1)
	set.Entries = append(set.Entries, gpu)
	input.set(t, set)
	k.view.Budget.GPUs = 1
	registerApps(t, c, k)
	instance := func(revision string) *Instance {
		var found *Instance
		for _, i := range c.Journal.View().Instances {
			if i.Group.RevisionID == revision && i.Phase != "removed" {
				if found != nil {
					t.Fatal("two instances of", revision)
				}
				found = i
			}
		}
		return found
	}
	cpuBefore, gpuBefore := instance(cpuApp), instance(gpu.RevisionID)
	if cpuBefore == nil || gpuBefore == nil || cpuBefore.PodUID == "" || gpuBefore.PodUID == "" {
		t.Fatal("both apps should run", cpuBefore, gpuBefore)
	}

	// Losing the GPU does not stop the app that still holds it.
	k.view.Budget.GPUs = 0
	tick(t, c)
	if i := instance(gpu.RevisionID); i == nil || i.ID != gpuBefore.ID || i.WithdrawalID != "" {
		t.Fatal("a running GPU app was withdrawn", i)
	}
	pod := k.view.Pods[gpuBefore.Name]
	pod.Phase = "Failed"
	k.view.Pods[gpuBefore.Name] = pod
	for n := 0; n < 20 && instance(gpu.RevisionID) != nil; n++ {
		*now = now.Add(10 * time.Second)
		tick(t, c)
		k.apply(c)
	}
	tick(t, c)
	if i := instance(gpu.RevisionID); i != nil {
		t.Fatal("GPU app has an instance without a GPU", i)
	}
	if i := instance(cpuApp); i == nil || i.ID != cpuBefore.ID || i.WithdrawalID != "" {
		t.Fatal("the CPU app was disturbed", i)
	}
	reason := func() map[string]string {
		reasons := map[string]string{}
		for _, a := range r.reports[len(r.reports)-1].Apps.Assignments {
			reasons[a.RevisionID] = a.Reason
		}
		return reasons
	}
	if got := reason(); got[gpu.RevisionID] != "gpu_unavailable" || got[cpuApp] != "" {
		t.Fatal("reported reasons", got)
	}
	if last := r.reports[len(r.reports)-1]; !last.Ready || last.Reason != "ready" || last.Apps.Reason != "" {
		t.Fatal("a missing GPU failed the machine's report", last.Ready, last.Reason, last.Apps.Reason)
	}
	// What Flux applies: only the CPU app.
	s := c.Journal.View()
	if included := s.Snapshots[k.published].Included; len(included) != 1 || !included[cpuBefore.ID] {
		t.Fatal("published instances", included)
	}

	// The GPU app returns with the GPU.
	k.view.Budget.GPUs = 1
	tick(t, c)
	k.apply(c)
	tick(t, c)
	if i := instance(gpu.RevisionID); i == nil || i.ID == gpuBefore.ID || i.PodUID == "" {
		t.Fatal("GPU app did not return", i)
	}
	if got := reason(); got[gpu.RevisionID] == "gpu_unavailable" {
		t.Fatal("stale refusal", got)
	}
}

// An app keeps its GPU when the machine loses it, so nothing may stop the app
// to replace it until the replacement could start.
func TestSecretRotationWaitsForLostGPU(t *testing.T) {
	c, input, k, _, r, _ := fixtureController(t)
	set, _ := regressionSecretFixture(t)
	a := &set.Entries[0]
	a.Revision.Definition.Resources.GPU = &schema.GPU{Count: 1}
	testutil.Refresh(a)
	input.set(t, set)
	input.value.Metadata.ManagedSecrets = true
	resolver := &fakeSecretResolver{identityReady: true, set: regressionVersion(t, set, "v1", 1)}
	c.Secrets = &SecretDelivery{Client: resolver, Kube: secretKube(nil)}
	k.view.Budget.GPUs = 1
	secretTicks(t, c, k, 6)
	running := func() []*Instance {
		var found []*Instance
		for _, i := range c.Journal.View().Instances {
			if i.Phase != "removed" && i.WithdrawalID == "" && i.PodUID != "" {
				found = append(found, i)
			}
		}
		return found
	}
	before := running()
	if len(before) != 1 || before[0].SecretVersion != resolver.set.Digest {
		t.Fatal("GPU app did not start", before)
	}
	k.view.Budget.GPUs = 0
	resolver.set = regressionVersion(t, set, "v2", 2)
	c.Secrets.Next = time.Time{}
	secretTicks(t, c, k, 10)
	// App Reconciler forgets probe results when it restarts.
	c.Probes = NewProbes()
	secretTicks(t, c, k, 2)
	if got := running(); len(got) != 1 || got[0].ID != before[0].ID {
		t.Fatal("a secret change stopped an app that could not start again", got)
	}
	if s := c.Journal.View(); len(s.SecretSuccessors) != 1 {
		t.Fatal("fixture did not reach the rotation", s.SecretSuccessors)
	}
	if last := r.reports[len(r.reports)-1].Apps; len(last.Assignments) != 1 || last.Assignments[0].Reason != "gpu_unavailable" || last.SecretRollouts[a.RevisionID].Applied != "" {
		t.Fatal("waiting rotation not reported", last.Assignments, last.SecretRollouts)
	}
	k.view.Budget.GPUs = 1
	secretTicks(t, c, k, 20)
	if got := running(); len(got) != 1 || got[0].ID == before[0].ID || got[0].SecretVersion != resolver.set.Digest {
		t.Fatal("rotation did not resume with the GPU", got)
	}
}

// While another app waits for a GPU, a restart for a new secret could lose the
// GPU to it.
func TestSecretRotationWaitsWhileAnotherAppNeedsAGPU(t *testing.T) {
	c, input, k, _, r, now := fixtureController(t)
	set, _ := regressionSecretFixture(t)
	set.Entries[0].Revision.Definition.Resources.GPU = &schema.GPU{Count: 1}
	testutil.Refresh(&set.Entries[0])
	rotating := set.Entries[0]
	versions := func(id string, revision int64) protocol.VersionSet {
		return regressionVersion(t, schema.AppAssignmentSetV1{NodeID: set.NodeID, Entries: []schema.AppAssignment{rotating}}, id, revision)
	}
	// The other app comes first in the payload, which is in revision order.
	other := gpuAssignment(t, 1, 1)
	other.RevisionID = "01111111-1111-4111-8111-111111111111"
	testutil.Refresh(&other)
	set.Entries = []schema.AppAssignment{other, rotating}
	input.set(t, set)
	input.value.Metadata.ManagedSecrets = true
	resolver := &fakeSecretResolver{identityReady: true, set: versions("v1", 1)}
	c.Secrets = &SecretDelivery{Client: resolver, Kube: secretKube(nil)}
	k.view.Budget.GPUs = 2
	secretTicks(t, c, k, 6)
	running := func(revision string) *Instance {
		for _, i := range c.Journal.View().Instances {
			if i.Group.RevisionID == revision && i.Phase != "removed" && i.WithdrawalID == "" && i.PodUID != "" {
				return i
			}
		}
		return nil
	}
	if running(other.RevisionID) == nil || running(rotating.RevisionID) == nil {
		t.Fatal("both GPU apps should run")
	}
	k.view.Budget.GPUs = 1
	name := running(other.RevisionID).Name
	pod := k.view.Pods[name]
	pod.Phase = "Failed"
	k.view.Pods[name] = pod
	for range 10 {
		*now = now.Add(10 * time.Second)
		secretTicks(t, c, k, 1)
	}
	before := running(rotating.RevisionID)
	if before == nil || running(other.RevisionID) != nil {
		t.Fatal("fixture should leave one app waiting for the lost GPU")
	}
	resolver.set = versions("v2", 2)
	c.Secrets.Next = time.Time{}
	secretTicks(t, c, k, 10)
	if i := running(rotating.RevisionID); i == nil || i.ID != before.ID || running(other.RevisionID) != nil {
		t.Fatal("a secret change put the running app's GPU at risk", i)
	}
	for _, a := range r.reports[len(r.reports)-1].Apps.Assignments {
		if a.Reason != "gpu_unavailable" {
			t.Fatal("both apps wait for a GPU", a.RevisionID, a.Reason)
		}
	}
	// With the GPU back, the waiting app starts and the secret is applied.
	k.view.Budget.GPUs = 2
	secretTicks(t, c, k, 20)
	if i := running(rotating.RevisionID); i == nil || i.ID == before.ID || i.SecretVersion != resolver.set.Digest || running(other.RevisionID) == nil {
		t.Fatal("apps did not recover with the GPU", i)
	}
}

func TestKeepsGPU(t *testing.T) {
	app := func(revision string, count, replicas int) schema.AppAssignment {
		a := gpuAssignment(t, max(count, 1), replicas)
		a.RevisionID = revision
		if count == 0 {
			a.Revision.Definition.Resources.GPU = nil
		}
		return a
	}
	const (
		first  = "33333333-3333-4333-8333-333333333333"
		second = "44444444-4444-4444-8444-444444444444"
		third  = "55555555-5555-4555-8555-555555555555"
		fourth = "66666666-6666-4666-8666-666666666666"
		fifth  = "77777777-7777-4777-8777-777777777777"
	)
	replacing := func(a schema.AppAssignment, source string) schema.AppAssignment {
		a.Replacement = &schema.AppReplacement{RevisionID: source, ActivationGeneration: 1, Generation: 2, Replicas: a.Replicas}
		return a
	}
	type running struct {
		revision string
		gpus     int
	}
	// The first running instance is the one that would stop, for an instance of
	// the first assignment.
	for _, tc := range []struct {
		name        string
		assignments []schema.AppAssignment
		running     []running
		enough      int64
	}{
		{"alone", []schema.AppAssignment{app(first, 2, 1)}, []running{{first, 2}}, 2},
		{"beside another app", []schema.AppAssignment{app(first, 1, 1), app(second, 2, 1)}, []running{{first, 1}, {second, 2}}, 3},
		{"another app waits", []schema.AppAssignment{app(first, 1, 1), app(second, 1, 1)}, []running{{first, 1}}, 2},
		{"a missing replica waits", []schema.AppAssignment{app(first, 2, 3)}, []running{{first, 2}, {first, 2}}, 6},
		{"beside a CPU app", []schema.AppAssignment{app(first, 1, 1), app(second, 0, 5)}, []running{{first, 1}, {second, 0}}, 1},
		{"a scaled-down app drains", []schema.AppAssignment{app(first, 1, 1), app(second, 1, 1), app(third, 1, 1)}, []running{{first, 1}, {second, 1}, {second, 1}}, 4},
		{"a removed app drains", []schema.AppAssignment{app(first, 1, 1), app(third, 1, 1)}, []running{{first, 1}, {second, 1}}, 3},
		{"replacement with the same GPUs", []schema.AppAssignment{replacing(app(first, 1, 2), second)}, []running{{second, 1}, {second, 1}}, 2},
		{"replacement with fewer GPUs", []schema.AppAssignment{replacing(app(first, 1, 2), second)}, []running{{second, 2}, {second, 2}}, 3},
		// The app that waits needs what the replacement frees, so it must go on.
		{"an app waits for a replacement with fewer GPUs", []schema.AppAssignment{replacing(app(first, 1, 2), second), app(third, 2, 1)}, []running{{second, 2}, {second, 2}}, 4},
		{"another app is replaced to use fewer GPUs", []schema.AppAssignment{app(first, 1, 1), replacing(app(second, 1, 2), third), app(fourth, 1, 1)}, []running{{first, 1}, {third, 2}, {third, 2}}, 6},
		// Neither may wait for the other, or the app that waits for both to use
		// fewer GPUs would block them on a machine with enough.
		{"two replacements with fewer GPUs", []schema.AppAssignment{replacing(app(first, 1, 2), second), replacing(app(third, 1, 2), fourth), app(fifth, 4, 1)}, []running{{second, 2}, {second, 2}, {fourth, 2}, {fourth, 2}}, 8},
		{"replacement with more GPUs", []schema.AppAssignment{replacing(app(first, 2, 2), second)}, []running{{second, 1}, {second, 1}}, 4},
		{"replacement that starts to use GPUs", []schema.AppAssignment{replacing(app(first, 1, 2), second)}, []running{{second, 0}, {second, 0}}, 2},
		{"replacement that stops using GPUs", []schema.AppAssignment{replacing(app(first, 0, 2), second)}, []running{{second, 1}, {second, 1}}, 0},
	} {
		c := &Controller{Probes: NewProbes()}
		s := initialState()
		s.Payload.Intent = &schema.AppAssignmentSetV1{Entries: tc.assignments}
		for _, a := range tc.assignments {
			for slot := range a.Replicas {
				s.Payload.Index.Groups = append(s.Payload.Index.Groups, appbundle.Group{Key: fmt.Sprint(a.RevisionID, slot)})
			}
		}
		slots := map[string]int{}
		var stopping *Instance
		for n, r := range tc.running {
			i := &Instance{ID: string(rune('a' + n)), PodUID: "pod", Phase: "running", Definition: app(r.revision, r.gpus, 1).Revision.Definition}
			i.Group.RevisionID, i.Group.ActivationGeneration, i.Group.Key = r.revision, 1, fmt.Sprint(r.revision, slots[r.revision])
			slots[r.revision]++
			s.Instances[i.ID] = i
			if n == 0 {
				stopping = i
			}
		}
		gone := &Instance{ID: "gone", Phase: "removed", RegistrationGone: true, Definition: app(second, 8, 1).Revision.Definition}
		s.Instances[gone.ID] = gone
		next := tc.assignments[0].Revision.Definition
		threshold := stopping.Definition.Health.Readiness.FailureThreshold
		startup, err := time.ParseDuration(stopping.Definition.Lifecycle.StartupTimeout)
		if err != nil {
			t.Fatal(err)
		}
		created := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
		stopping.Name, stopping.CreatedAt = "app", created
		for _, state := range []struct {
			name   string
			phase  string
			reason string
			health *health
			age    time.Duration
			broken bool
		}{
			{"unknown", "Running", "", nil, startup, false},
			{"first probe", "Running", "", &health{uid: "pod", pending: true}, startup, false},
			{"ready", "Running", "", &health{uid: "pod", ready: true, started: true}, startup, false},
			{"one failure", "Running", "", &health{uid: "pod", started: true, failures: threshold - 1}, startup, false},
			{"failing", "Running", "", &health{uid: "pod", started: true, failures: threshold}, 0, true},
			{"loading", "Running", "", &health{uid: "pod", failures: threshold}, startup - time.Second, false},
			{"never started", "Running", "", &health{uid: "pod", failures: threshold}, startup, true},
			{"an earlier Pod failed", "Running", "", &health{uid: "earlier", started: true, failures: threshold}, startup, false},
			{"no Pod yet", "", "", nil, startup - time.Second, false},
			{"pulling its image", "Pending", "", nil, startup - time.Second, false},
			{"setting up its sandbox", "Pending", "sandbox_pending", nil, startup - time.Second, false},
			{"pending too long", "Pending", "", nil, startup, true},
			{"image cannot be pulled", "Pending", "image_pull_failed", nil, 0, true},
			{"no GPU to schedule on", "Pending", "scheduling_refused", nil, 0, true},
		} {
			delete(c.Probes.values, stopping.ID)
			if state.health != nil {
				c.Probes.values[stopping.ID] = state.health
			}
			for gpus := range int64(9) {
				view := View{Budget: Resources{GPUs: gpus}, Pods: map[string]Pod{"app": {UID: "pod", Phase: state.phase, Reason: state.reason}}}
				if got := c.keepsGPU(&s, stopping, next, view, created.Add(state.age)); got != (gpus < tc.enough && !state.broken) {
					t.Fatalf("%s, %s: %d GPUs: keeps=%v", tc.name, state.name, gpus, got)
				}
			}
		}
	}
}

func TestRollingReplacementWaitsForLostGPU(t *testing.T) {
	for _, gpuTarget := range []bool{true, false} {
		c, input, k, _, r, _ := fixtureController(t)
		set := *input.value.Payload.Intent
		set.Entries[0].Revision.Definition.Resources.GPU = &schema.GPU{Count: 1}
		testutil.Refresh(&set.Entries[0])
		input.set(t, set)
		k.view.Budget.GPUs = 2
		registerApps(t, c, k)
		k.view.Budget.GPUs = 1
		source, target := stageReplacement(t, input, 2, true)
		if !gpuTarget {
			target.Revision.Definition.Resources.GPU = nil
			testutil.Refresh(&target)
			next := *input.value.Payload.Intent
			next.Entries[1] = target
			input.set(t, next)
		}
		sources := func() int {
			n := 0
			for _, i := range c.Journal.View().Instances {
				if i.Group.RevisionID == source.RevisionID && i.WithdrawalID == "" {
					n++
				}
			}
			return n
		}
		tick(t, c)
		if !gpuTarget {
			// A successor without GPUs can take over at once.
			if sources() != 1 {
				t.Fatal("a replacement without GPUs waited for one", sources())
			}
			continue
		}
		if sources() != 2 {
			t.Fatal("stopped an instance whose successor has no GPU", sources())
		}
		found := false
		for _, a := range r.reports[len(r.reports)-1].Apps.Assignments {
			found = found || (a.RevisionID == target.RevisionID && a.Reason == "gpu_unavailable")
		}
		if !found {
			t.Fatal("missing GPU not reported", r.reports[len(r.reports)-1].Apps.Assignments)
		}
		k.view.Budget.GPUs = 2
		tick(t, c)
		if sources() != 1 {
			t.Fatal("replacement did not resume with the GPU", sources())
		}
	}
}

// A fixed revision reaches a broken replica even while a healthy one keeps its
// GPU because another app waits.
func TestRollingReplacementFixesBrokenReplicaFirst(t *testing.T) {
	const source = "33333333-3333-4333-8333-333333333333"
	for _, tc := range []struct {
		name                    string
		gpu, broken             bool
		retainsLow, retainsHigh bool
	}{
		{"broken replica", true, true, false, true},
		{"healthy replicas", true, false, true, true},
		// Apps without GPUs are never held, and go in slot order.
		{"without GPUs", false, true, true, false},
	} {
		target := gpuAssignment(t, 1, 2)
		if !tc.gpu {
			target.Revision.Definition.Resources.GPU = nil
		}
		target.Replacement = &schema.AppReplacement{RevisionID: source, ActivationGeneration: 1, Generation: 2, Replicas: 2}
		waiting := gpuAssignment(t, 2, 1)
		waiting.RevisionID = "44444444-4444-4444-8444-444444444444"
		s := initialState()
		s.AssignmentReasons = map[string]string{}
		s.Payload.Intent = &schema.AppAssignmentSetV1{Entries: []schema.AppAssignment{target, waiting}}
		c := &Controller{Probes: NewProbes(), proofs: map[string]proof{}}
		view := View{Budget: Resources{GPUs: 3}, Pods: map[string]Pod{}}
		now := time.Now()
		slots := []*Instance{}
		for slot := range 2 {
			i := &Instance{ID: fmt.Sprint(slot), Name: fmt.Sprint(slot), PodUID: "pod", Phase: "running", CreatedAt: now, Definition: target.Revision.Definition}
			i.Group.RevisionID, i.Group.ActivationGeneration, i.Group.Slot = source, 1, slot
			s.Instances[i.ID], view.Pods[i.Name] = i, Pod{UID: "pod", Phase: "Running"}
			c.Probes.values[i.ID] = &health{uid: "pod", ready: true, started: true}
			slots = append(slots, i)
		}
		if tc.broken {
			c.Probes.values["0"] = &health{uid: "pod", started: true, failures: slots[0].Definition.Health.Readiness.FailureThreshold}
		}
		low, high := retainRolling(&s, slots[0], c, now, view), retainRolling(&s, slots[1], c, now, view)
		if low != tc.retainsLow || high != tc.retainsHigh {
			t.Fatalf("%s: retains slot 0: %v, slot 1: %v", tc.name, low, high)
		}
	}
}

// Control Center can make a rolling replacement smaller when the machine lost
// GPUs, which is how one that waits for them goes on, also when every replica is
// broken. One replica cannot roll, so the source stops and frees its GPU.
func TestScalingDownFreesReplacementHeldForGPUs(t *testing.T) {
	for _, tc := range []struct {
		replicas, left int
		broken         bool
	}{{3, 2, false}, {3, 2, true}, {2, 1, false}, {2, 1, true}} {
		t.Run(fmt.Sprintf("%d to %d, broken: %v", tc.replicas, tc.left, tc.broken), func(t *testing.T) {
			c, input, k, _, r, now := fixtureController(t)
			set := *input.value.Payload.Intent
			set.Entries[0].Revision.Definition.Resources.GPU = &schema.GPU{Count: 1}
			set.Entries[0].Replicas = tc.replicas
			testutil.Refresh(&set.Entries[0])
			input.set(t, set)
			k.view.Budget.GPUs = int64(tc.replicas)
			registerApps(t, c, k)
			ready := func() {
				for _, i := range c.Journal.View().Instances {
					if i.PodUID == "" || i.WithdrawalID != "" {
						continue
					}
					h := &health{uid: i.PodUID, ready: true, started: true, next: now.Add(24 * time.Hour)}
					if tc.broken && i.Group.RevisionID == set.Entries[0].RevisionID {
						h.ready, h.failures = false, i.Definition.Health.Readiness.FailureThreshold
					}
					c.Probes.values[i.ID] = h
					s := c.Journal.View()
					if h.ready {
						c.proofs[i.ID] = proof{PodUID: i.PodUID, Observation: Observation{RunnerID: s.Identity.RunnerID, Credential: s.Identity.Credential, Accepted: true, At: *now, TTL: time.Hour}, App: AppObservation{ID: i.AppID, Status: "ready", SessionIDs: []string{}}}
					}
				}
			}
			ready()
			k.view.Budget.GPUs = int64(tc.left)
			source, target := stageReplacement(t, input, tc.replicas, true)
			running := func(revision string) int {
				n := 0
				for _, i := range c.Journal.View().Instances {
					if i.Group.RevisionID == revision && i.Phase != "removed" && i.WithdrawalID == "" && i.PodUID != "" {
						n++
					}
				}
				return n
			}
			for range 10 {
				tick(t, c)
				k.apply(c)
			}
			if n := running(target.RevisionID); n != 0 {
				t.Fatal("fixture should wait for a GPU", n)
			}

			next := *input.value.Payload.Intent
			next.Generation++
			target.Generation++
			target.Replicas = tc.left
			if tc.left > 1 {
				rolling := *target.Replacement
				rolling.Replicas = tc.left
				target.Replacement = &rolling
			} else {
				target.Replacement = nil
			}
			next.Entries[1] = target
			input.set(t, next)
			for range 60 {
				ready()
				tick(t, c)
				k.apply(c)
			}
			if old, fixed := running(source.RevisionID), running(target.RevisionID); old != 0 || fixed != tc.left {
				t.Fatal("replacement did not finish", old, fixed, r.reports[len(r.reports)-1].Apps.Assignments)
			}
		})
	}
}

// After scaling down, instances too many stop even when the new revision is not
// ready: one at a time, broken ones first, and never the last that serves.
func TestScaledDownReplacementStopsExcessSource(t *testing.T) {
	const source = "33333333-3333-4333-8333-333333333333"
	for _, tc := range []struct {
		name string
		// Each instance's state, by slot.
		sources, targets []string
		// The sources that stop, in order, when nothing else changes.
		stops []string
	}{
		{"one too many", []string{"ready", "ready"}, []string{"starting"}, []string{"source 1"}},
		{"new revision fails", []string{"ready", "ready"}, []string{"broken", "broken"}, []string{"source 1"}},
		{"broken source first", []string{"broken", "ready"}, []string{"broken"}, []string{"source 0"}},
		{"starting source first", []string{"starting", "ready"}, []string{"broken"}, []string{"source 0"}},
		// Healthy, but callers cannot reach it.
		{"unregistered source first", []string{"unregistered", "ready"}, []string{"starting"}, []string{"source 0"}},
		{"only one source serves", []string{"broken", "ready", "unregistered"}, nil, []string{"source 0", "source 2"}},
		// These stop by themselves, and do not count until then.
		{"source with a lost Pod", []string{"lost", "ready"}, []string{"starting"}, nil},
		{"draining target", []string{"ready", "ready"}, []string{"draining"}, nil},
		{"target with a lost Pod", []string{"ready", "ready"}, []string{"lost"}, nil},
		{"ready target beyond the replicas", []string{"ready"}, []string{"broken", "broken", "ready"}, nil},
		// Node's first observations report every instance as not ready.
		{"just restarted", []string{"unregistered", "broken"}, []string{"broken", "broken"}, []string{"source 1"}},
		{"target slot beyond the replicas", []string{"ready"}, []string{"starting", "", "ready"}, nil},
		{"only broken sources", []string{"broken", "broken"}, []string{"broken", "broken"}, []string{"source 1", "source 0"}},
		{"last ready source of three", []string{"broken", "ready", "broken"}, []string{"broken", "broken"}, []string{"source 2", "source 0"}},
		// Nobody serves, so there is nothing to protect.
		{"only starting sources", []string{"starting", "starting"}, []string{"broken"}, []string{"source 1"}},
		{"only unregistered sources", []string{"unregistered", "unregistered"}, []string{"broken"}, []string{"source 1"}},
		// App Reconciler just started.
		{"unknown states", []string{"unknown", "unknown", "unknown"}, nil, nil},
		{"unknown states beside a broken one", []string{"broken", "unknown"}, []string{"unknown"}, []string{"source 0"}},
		// Without one too many, the replacement rolls on.
		{"no successor yet", []string{"ready", "ready", "ready"}, nil, []string{"source 2", "source 1"}},
		{"new revision works", []string{"ready", "ready"}, []string{"ready", "ready"}, []string{"source 1", "source 0"}},
		{"one of the new revision works", []string{"ready"}, []string{"ready", "broken"}, []string{"source 0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			target := testutil.Assignment(t).Entries[0]
			target.Replicas = 2
			target.Replacement = &schema.AppReplacement{RevisionID: source, ActivationGeneration: 1, Generation: 2, Replicas: 2}
			s := initialState()
			s.AssignmentReasons = map[string]string{}
			s.Payload.Intent = &schema.AppAssignmentSetV1{Entries: []schema.AppAssignment{target}}
			// Without an observation from Node since App Reconciler started.
			c := &Controller{Probes: NewProbes()}
			view := View{Pods: map[string]Pod{}}
			if !strings.Contains(tc.name, "unknown") {
				c.proofs, c.observedSince = map[string]proof{}, now.Add(-time.Minute)
			}
			if tc.name == "just restarted" {
				c.observedSince = now.Add(time.Second - time.Minute)
			}
			for kind, works := range map[string][]string{"source": tc.sources, "target": tc.targets} {
				for slot, state := range works {
					if state == "" {
						continue
					}
					i := &Instance{ID: fmt.Sprint(kind, " ", slot), PodUID: "pod", Phase: "running", CreatedAt: now, Definition: target.Revision.Definition}
					i.Name, i.Group.Slot, i.Group.RevisionID, i.Group.ActivationGeneration = i.ID, slot, source, 1
					if kind == "target" {
						i.Group.RevisionID, i.Group.ActivationGeneration = target.RevisionID, target.ActivationGeneration
					}
					s.Instances[i.ID], view.Pods[i.Name] = i, Pod{UID: "pod", Phase: "Running"}
					h := &health{uid: "pod", observedAt: now}
					switch state {
					case "ready":
						h.ready, h.started = true, true
						c.proofs[i.ID] = proof{PodUID: "pod", Observation: Observation{At: now, TTL: time.Minute}, App: AppObservation{Status: "ready"}}
					case "broken":
						h.started, h.failures = true, i.Definition.Health.Readiness.FailureThreshold
					case "starting":
						h.failures = i.Definition.Health.Readiness.FailureThreshold
					case "unregistered":
						h.ready, h.started = true, true
					case "lost", "draining":
						h.ready, h.started = true, true
						c.proofs[i.ID] = proof{PodUID: "pod", Observation: Observation{At: now, TTL: time.Minute}, App: AppObservation{Status: "ready"}}
						if state == "lost" {
							i.Reason = "process_lost"
						} else {
							i.WithdrawalID = "withdrawn"
						}
					case "unknown":
						continue
					}
					c.Probes.values[i.ID] = h
				}
			}
			stopping := func() []string {
				var ids []string
				for id, i := range s.Instances {
					if i.Group.RevisionID == source && i.WithdrawalID == "" && !retainRolling(&s, i, c, now, view) {
						ids = append(ids, id)
					}
				}
				return ids
			}
			for _, want := range tc.stops {
				if got := stopping(); len(got) != 1 || got[0] != want {
					t.Fatalf("stops %q, want %q", got, want)
				}
				i := s.Instances[want]
				i.WithdrawalID = "withdrawn"
				if got := stopping(); len(got) != 0 {
					t.Fatalf("%q stops while %q drains", got, want)
				}
				i.Phase, i.RegistrationGone = "removed", true
				delete(view.Pods, i.Name)
			}
			if got := stopping(); len(got) != 0 {
				t.Fatalf("%q stops too", got)
			}
		})
	}
}

// Reports from a Runtime without GPU apps carry no GPU count at all, which is
// how Control Center tells them from a machine without GPUs.
func TestBudgetWithoutGPUsIsLeftOut(t *testing.T) {
	b, err := json.Marshal(contract.Resources{CPU: 1})
	if err != nil || strings.Contains(string(b), "gpu") {
		t.Fatal(string(b), err)
	}
	b, err = json.Marshal(contract.Resources{CPU: 1, GPUs: new(int64)})
	if err != nil || !strings.Contains(string(b), `"gpus":0`) {
		t.Fatal(string(b), err)
	}
}
