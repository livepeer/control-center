package appreconciler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/livepeer/control-center/runtime/internal/testutil"
	"github.com/livepeer/control-center/runtime/transport"
	"github.com/livepeer/control-center/schema"
	runner "github.com/livepeer/golang-runner"
	discovery "github.com/livepeer/node/discovery/shared"
)

func TestGPUModelIsReadFromTheNode(t *testing.T) {
	long := strings.Repeat("x", 97)
	for _, tc := range []struct {
		annotation string
		want       *runner.GPU
	}{
		{`{"name":"NVIDIA L4","memory_mib":23034}`, &runner.GPU{Name: "NVIDIA L4", VRAMMB: 23034}},
		{`{"name":"NVIDIA L4"}`, &runner.GPU{Name: "NVIDIA L4"}},
		// Only the name and the memory leave the machine.
		{`{"name":"NVIDIA L4","uuid":"GPU-2dac94d7","id":"0"}`, &runner.GPU{Name: "NVIDIA L4"}},
		{`{"name":"NVIDIA L4","memory_mib":-1}`, &runner.GPU{Name: "NVIDIA L4"}},
		{`{"name":"NVIDIA L4","memory_mib":99999999999}`, &runner.GPU{Name: "NVIDIA L4"}},
		{`{"name":"","memory_mib":23034}`, nil},
		{`{"name":"` + long + `"}`, nil},
		{`{"name":"NVIDIA\nL4"}`, nil},
		{`NVIDIA L4`, nil},
		{``, nil},
	} {
		client := transport.HTTPClient()
		client.Transport = reviewRoundTripper(func(r *http.Request) (*http.Response, error) {
			body := `{}`
			if r.URL.Path == "/api/v1/nodes" {
				annotation, _ := json.Marshal(tc.annotation)
				body = `{"items":[{"metadata":{"annotations":{"livepeer.io/gpu-model":` + string(annotation) +
					`}},"status":{"allocatable":{"cpu":"4","memory":"8Gi","ephemeral-storage":"20Gi"}}}]}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		view, err := (Kubernetes{Client: &transport.Kube{Base: "http://kube.invalid", Client: client}, NodeID: "machine"}).Read(t.Context())
		if err != nil || !reflect.DeepEqual(view.GPU, tc.want) {
			t.Errorf("%q: %+v, %v", tc.annotation, view.GPU, err)
		}
	}
}

func TestOnlyGPUAppsAdvertiseTheGPU(t *testing.T) {
	c, input, base, owner, _, _ := fixtureController(t)
	k := &readFailCluster{testCluster: base}
	c.Cluster = k
	set := *input.value.Payload.Intent
	set.Entries[0].Replicas = 1
	cpuApp := set.Entries[0].Revision.Name
	set.Entries = append(set.Entries, gpuAssignment(t, 1, 1))
	input.set(t, set)
	k.view.Budget.GPUs = 1
	// The model can be recorded after the apps have started.
	registerApps(t, c, base)
	check := func(when string, want *runner.GPU) {
		t.Helper()
		seen := map[string]bool{}
		for _, e := range owner.accepted.Entries {
			seen[e.Options.App] = true
			expected := want
			if e.Options.App == cpuApp {
				expected = nil
			}
			if !reflect.DeepEqual(e.Options.GPU, expected) {
				t.Errorf("%s: %s advertises %+v, want %+v", when, e.Options.App, e.Options.GPU, expected)
			}
		}
		if !seen[cpuApp] || !seen["gpu"] {
			t.Fatalf("%s: registered apps %v", when, seen)
		}
	}
	check("before the model is known", nil)
	l4 := &runner.GPU{Name: "NVIDIA L4", VRAMMB: 23034}
	k.view.GPU = l4
	tick(t, c)
	check("once it is recorded", l4)
	// A Kubernetes outage says nothing about the GPU.
	k.readErr = errors.New("kubernetes_down")
	owner.accepted.Entries = nil
	if err := c.Tick(t.Context()); !errors.Is(err, k.readErr) {
		t.Fatal(err)
	}
	check("during an outage", l4)
	k.readErr, k.view.GPU = nil, nil
	tick(t, c)
	check("after it is removed", nil)
}

func TestSameOptionsComparesGPUsByValue(t *testing.T) {
	options := func(gpu *runner.GPU) runner.AppOptions {
		return runner.AppOptions{App: "app", Capacity: 1, GPU: gpu}
	}
	l4 := runner.GPU{Name: "NVIDIA L4", VRAMMB: 23034}
	same, other := l4, runner.GPU{Name: "NVIDIA L40S", VRAMMB: 46068}
	changed := options(&l4)
	changed.Status = "ready"
	for _, tc := range []struct {
		a, b runner.AppOptions
		want bool
	}{
		{options(&l4), options(&same), true},
		{options(nil), options(nil), true},
		{options(&l4), options(&other), false},
		{options(&l4), options(nil), false},
		{options(nil), options(&l4), false},
		{options(&l4), changed, false},
	} {
		if got := sameOptions(tc.a, tc.b); got != tc.want {
			t.Errorf("%+v, %+v: %v", tc.a, tc.b, got)
		}
	}
	if a := options(&l4); !sameOptions(a, options(&same)) || a.GPU != &l4 {
		t.Error("comparing changed the options")
	}
}

// The real Node lists the GPU of a registration that gains one later, and its
// clients' filter selects it.
func TestNativeNodeListsGPUs(t *testing.T) {
	base := realNode(t, "750ms")
	app := httptest.NewServer(http.NotFoundHandler())
	defer app.Close()
	cpu := testutil.Assignment(t).Entries[0].Revision.Definition
	cpu.Name = "cpu"
	gpu := gpuAssignment(t, 1, 1).Revision.Definition
	gpu.Apps = []schema.App{{Name: "gpu-one", Path: "/one", Capacity: 1, Price: gpu.Price}, {Name: "gpu-two", Path: "/two", Capacity: 1, Price: gpu.Price}}
	request := func(model *runner.GPU) OwnerRequest {
		r := OwnerRequest{Identity: Identity{RunnerID: "owner"}}
		for _, i := range []*Instance{{ID: "cpu", AppID: "cpu", Definition: cpu, PodUID: "cpu"}, {ID: "gpu", AppID: "gpu", Definition: gpu, PodUID: "gpu"}} {
			entries, err := AppRegistrations(i, true, model)
			if err != nil {
				t.Fatal(err)
			}
			for n := range entries {
				entries[n].Options.RunnerURL = app.URL + "/" + entries[n].Options.App
			}
			r.Entries = append(r.Entries, entries...)
		}
		r.Tracked = r.Entries
		return r
	}
	owner, err := NewSDKOwner(base, "bootstrap", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(t.Context())
	observations := make(chan Observation, 1024)
	hooks := OwnerHooks{Observe: func(o Observation) error { observations <- o; return nil }}
	listed := func() map[string]string {
		response, err := http.Get(base + "/discovery")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var listing []struct {
			Runners []struct {
				App string          `json:"app"`
				GPU json.RawMessage `json:"gpu"`
			} `json:"runners"`
		}
		if err := json.NewDecoder(response.Body).Decode(&listing); err != nil {
			t.Fatal(err)
		}
		gpus := map[string]string{}
		for _, entry := range listing {
			for _, r := range entry.Runners {
				gpus[r.App] = string(r.GPU)
			}
		}
		return gpus
	}
	for _, step := range []struct {
		model *runner.GPU
		gpu   string
	}{
		{nil, ""},
		{&runner.GPU{Name: "NVIDIA L4", VRAMMB: 23034}, `{"name":"NVIDIA L4","vram_mb":23034}`},
		{nil, ""},
	} {
		if err := owner.Sync(t.Context(), request(step.model), hooks); err != nil {
			t.Fatal(err)
		}
		awaitObservation(t, observations, func(o Observation) bool {
			return o.Accepted && len(o.Request.Apps) == 3 && reflect.DeepEqual(o.Request.Apps[2].GPU, step.model) && o.Apps[2].Status == "ready"
		})
		if got, want := listed(), map[string]string{"cpu": "", "gpu-one": step.gpu, "gpu-two": step.gpu}; !reflect.DeepEqual(got, want) {
			t.Fatalf("discovery lists GPUs %v, want %v", got, want)
		}
		if step.model != nil && (!discovery.NewGPUFilter([]string{"l4"}).Selects(step.model.Name) || discovery.NewGPUFilter([]string{"L40S"}).Selects(step.model.Name)) {
			t.Fatal("clients cannot select the GPU by its short name")
		}
	}
}
