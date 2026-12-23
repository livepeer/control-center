package appreconciler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/livepeer/control-center/runtime/internal/testutil"
)

func TestCanceledProbeDoesNotBlockReadinessRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		definition := testutil.Assignment(t).Entries[0].Revision.Definition
		instances := map[string]*Instance{"i": {ID: "i", Name: "one", Definition: definition}}
		view := View{Pods: map[string]Pod{"one": {UID: "uid", Phase: "Running"}}, Endpoints: map[string]map[string]bool{"one": {"uid": true}}}
		p := NewProbes()
		p.results = make(chan probeResult, 1)
		started := make(chan struct{})
		calls := 0
		p.Client.Transport = regressionTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				close(started)
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return httptest.NewRecorder().Result(), nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		p.Poll(ctx, instances, view, time.Now())
		<-started
		// A completed old probe occupies the result queue when this tick ends.
		p.results <- probeResult{id: "old-pod"}
		cancel()
		synctest.Wait()
		time.Sleep(10 * time.Second)
		p.Poll(t.Context(), instances, view, time.Now())
		synctest.Wait()
		if !p.Poll(t.Context(), instances, view, time.Now())["i"] {
			t.Fatal("canceled probe prevented a later successful readiness check")
		}
	})
}

func TestCanceledProbeDoesNotRecordFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		definition := testutil.Assignment(t).Entries[0].Revision.Definition
		definition.Health.Readiness.FailureThreshold = 1
		instances := map[string]*Instance{"i": {ID: "i", Name: "one", Definition: definition}}
		view := View{Pods: map[string]Pod{"one": {UID: "uid", Phase: "Running"}}, Endpoints: map[string]map[string]bool{"one": {"uid": true}}}
		p := NewProbes()
		var block atomic.Bool
		started := make(chan struct{}, 1)
		p.Client.Transport = regressionTransport(func(r *http.Request) (*http.Response, error) {
			if !block.Load() {
				return httptest.NewRecorder().Result(), nil
			}
			started <- struct{}{}
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		p.Poll(t.Context(), instances, view, time.Now())
		synctest.Wait()
		if !p.Poll(t.Context(), instances, view, time.Now())["i"] {
			t.Fatal("initial readiness probe did not succeed")
		}
		block.Store(true)
		for range 20 {
			time.Sleep(10 * time.Second)
			ctx, cancel := context.WithCancel(t.Context())
			p.Poll(ctx, instances, view, time.Now())
			<-started
			cancel()
			synctest.Wait()
			if !p.Poll(t.Context(), instances, view, time.Now())["i"] {
				t.Fatal("canceled probe dropped readiness")
			}
			status, ready := p.Status("i", "uid")
			if !ready || status == nil || status.Failures != 0 || !status.Success {
				t.Fatalf("canceled probe recorded failure: ready=%v status=%+v", ready, status)
			}
		}
	})
}

func TestStaleProbeAfterEndpointRecoveryDoesNotAffectReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		definition := testutil.Assignment(t).Entries[0].Revision.Definition
		definition.Health.Readiness.Timeout = "30s"
		instances := map[string]*Instance{"i": {ID: "i", Name: "one", Definition: definition}}
		view := View{Pods: map[string]Pod{"one": {UID: "uid", Phase: "Running"}}, Endpoints: map[string]map[string]bool{"one": {"uid": true}}}
		p := NewProbes()

		releaseFirst := make(chan struct{})
		releaseSecond := make(chan struct{})
		var calls atomic.Int64
		p.Client.Transport = regressionTransport(func(r *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				select {
				case <-releaseFirst:
					return httptest.NewRecorder().Result(), nil
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			case 2:
				select {
				case <-releaseSecond:
					return httptest.NewRecorder().Result(), nil
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			default:
				return httptest.NewRecorder().Result(), nil
			}
		})

		p.Poll(t.Context(), instances, view, time.Now())
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("expected 1 initial probe, got %d", calls.Load())
		}

		// Endpoint disappears, dropping the health record while probe 1 stays in flight.
		view.Endpoints["one"] = map[string]bool{}
		if p.Poll(t.Context(), instances, view, time.Now())["i"] {
			t.Fatal("instance remained ready after endpoint loss")
		}

		// Endpoint returns with the same Pod UID; replacement probe 2 stays open.
		view.Endpoints["one"] = map[string]bool{"uid": true}
		if p.Poll(t.Context(), instances, view, time.Now())["i"] {
			t.Fatal("replacement record became ready before its probe completed")
		}
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatalf("expected replacement probe 2, got %d", calls.Load())
		}

		// Stale probe 1 finishes with 200 OK while probe 2 is still held open.
		close(releaseFirst)
		synctest.Wait()
		if p.Poll(t.Context(), instances, view, time.Now())["i"] {
			t.Fatal("stale probe marked replacement health record ready")
		}
		if status, ok := p.Status("i", "uid"); ok {
			t.Fatalf("stale probe populated replacement status: %+v", status)
		}

		// Advancing past the probe interval must not start a third probe while probe 2 is pending.
		time.Sleep(10 * time.Second)
		p.Poll(t.Context(), instances, view, time.Now())
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatalf("stale probe cleared replacement pending flag: calls=%d want=2", calls.Load())
		}

		close(releaseSecond)
		synctest.Wait()
		if !p.Poll(t.Context(), instances, view, time.Now())["i"] {
			t.Fatal("replacement probe did not mark instance ready after completing")
		}
	})
}

func TestProbesHonorThresholdAndOneSuccessRecovery(t *testing.T) {
	var code atomic.Int64
	code.Store(200)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(code.Load())) }))
	defer server.Close()
	synctest.Test(t, func(t *testing.T) {
		set := testutil.Assignment(t)
		d := set.Entries[0].Revision.Definition
		d.Health.Readiness.Interval = "1s"
		d.Health.Readiness.Timeout = "1s"
		d.Health.Readiness.FailureThreshold = 2
		i := &Instance{ID: "i", Name: "one", Definition: d}
		instances := map[string]*Instance{"i": i}
		view := View{Pods: map[string]Pod{"one": {UID: "uid", Phase: "Running"}}, Endpoints: map[string]map[string]bool{"one": {"uid": true}}}
		p := NewProbes()
		p.Address = func(*Instance) string { return server.URL }
		p.Client.Transport = &http.Transport{DisableKeepAlives: true}
		poll := func(want bool) {
			t.Helper()
			p.Poll(t.Context(), instances, view, time.Now())
			synctest.Wait()
			if got := p.Poll(t.Context(), instances, view, time.Now())["i"]; got != want {
				t.Fatalf("ready=%v want=%v", got, want)
			}
			time.Sleep(10 * time.Second)
		}
		poll(true)
		code.Store(503)
		poll(true)
		poll(false)
		if !p.Started("i", "uid") {
			t.Fatal("readiness loss erased successful startup")
		}
		code.Store(200)
		poll(true)
		view.Pods["one"] = Pod{UID: "replacement", Phase: "Running"}
		view.Endpoints["one"] = map[string]bool{"replacement": true}
		if p.Poll(t.Context(), instances, view, time.Now())["i"] {
			t.Fatal("health crossed Pod UID")
		}
		if p.Started("i", "replacement") {
			t.Fatal("startup proof crossed Pod UID")
		}
	})
}
func TestBudgetIncludesRetainedInstancesAndRejectsMalformedCapacity(t *testing.T) {
	set := testutil.Assignment(t)
	d := set.Entries[0].Revision.Definition
	one := resources(d.Resources)
	budget := Resources{one.CPU, one.Memory, one.Storage, 0}
	instances := map[string]*Instance{"old": {Definition: d, Phase: "retired"}}
	if refusal(instances, d, budget) != "resource_refused" {
		t.Fatal("retained resources treated as free")
	}
	instances["old"].Phase = "removed"
	instances["old"].RegistrationGone = true
	if refusal(instances, d, budget) != "" {
		t.Fatal("absent resources not reusable")
	}
	for raw, want := range map[string]int64{"8": 8000, "750m": 750, "1000000000n": 1000} {
		if got, err := quantity(raw, true); err != nil || got != want {
			t.Fatal(raw, got, err)
		}
	}
	if _, err := quantity("unknown", false); err == nil {
		t.Fatal("unknown node capacity accepted")
	}
}
