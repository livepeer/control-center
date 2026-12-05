package controlplane

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	fleet "github.com/livepeer/control-center/api/internal/controlplane/discovery"
)

func TestRunEveryRunsOnTicksAndWakesUntilCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		wake := make(chan struct{}, 1)
		var runs atomic.Int32
		release := make(chan struct{})
		done := make(chan struct{})
		go func() {
			runEvery(ctx, time.Minute, wake, func(context.Context) {
				switch runs.Add(1) {
				case 1:
					time.Sleep(3 * time.Minute) // A slow startup run.
				case 4:
					<-release // Hold a run while more work arrives.
				}
			})
			close(done)
		}()
		synctest.Wait()
		if runs.Load() != 1 {
			t.Fatal("first run did not start immediately", runs.Load())
		}
		// Ticks during the slow first run queue one run right after it.
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if runs.Load() != 2 {
			t.Fatal("a slow first run did not catch up", runs.Load())
		}
		wake <- struct{}{}
		synctest.Wait()
		if runs.Load() != 3 {
			t.Fatal("wake did not run promptly", runs.Load())
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if runs.Load() != 4 {
			t.Fatal("tick did not run", runs.Load())
		}
		// A tick and a wake during a slow run collapse into one more run.
		wake <- struct{}{}
		time.Sleep(time.Minute)
		close(release)
		synctest.Wait()
		if runs.Load() != 5 {
			t.Fatal("queued work did not collapse into one run", runs.Load())
		}
		cancel()
		<-done
	})
}

func TestRequestReconcileAlsoWakesFleetRefresh(t *testing.T) {
	s := &Server{reconcileWake: make(chan struct{}, 1), fleetRefreshWake: make(chan struct{}, 1)}
	s.requestReconcile()
	s.requestReconcile() // Never blocks while a wake is pending.
	if len(s.reconcileWake) != 1 || len(s.fleetRefreshWake) != 1 {
		t.Fatal("committed change did not wake both workers")
	}
	<-s.fleetRefreshWake
	<-s.reconcileWake
	s.requestFleetRefresh()
	s.requestFleetRefresh()
	if len(s.reconcileWake) != 0 || len(s.fleetRefreshWake) != 1 {
		t.Fatal("membership refresh woke the configuration pass")
	}
}

// The discovery selection must stay fresh while no configuration pass runs,
// and committed changes must reach it without waiting for the next tick.
func TestFleetRefreshKeepsDiscoverySelectionWithoutConfigurationPass(t *testing.T) {
	s, _ := tunnelTestServer(t)
	readyTunnel(t, s, enroll(t, s, ownerA, strings.Repeat("a", 64)))
	s.params.DiscoveryParams = DiscoveryParams{DiscoveryEnabled: true, DiscoveryRefreshInterval: time.Second, DiscoveryMaxFailedRefreshes: 6}
	manager, err := fleet.New(s.discoveryConfig(), fleet.Dependencies{Store: discoveryStore{s}, Logger: s.logger,
		SignToken: func(source fleet.Source) (string, error) { return s.signDiscovery(source.NodeID) },
		Transport: fleetRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 404, Body: http.NoBody}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	s.discovery = manager
	t.Cleanup(manager.Close)
	for len(s.reconcileWake) > 0 {
		<-s.reconcileWake // Enrollment and tunnel setup already woke it.
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.RunFleetRefresh(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	reconciled := func(after time.Time) time.Time {
		t.Helper()
		for deadline := time.Now().Add(4 * time.Second); ; {
			status := s.DiscoveryStatus()
			if status.ReconciledAt != nil && status.ReconciledAt.After(after) && !status.SelectionStale && len(status.Sources) == 1 && status.Sources[0].Selected {
				return *status.ReconciledAt
			}
			if time.Now().After(deadline) {
				t.Fatal("discovery selection was not refreshed", status)
			}
			time.Sleep(time.Millisecond)
		}
	}
	first := reconciled(time.Time{})
	if len(s.reconcileWake) != 0 {
		t.Fatal("membership refresh woke the configuration pass")
	}
	s.requestReconcile() // A committed change, e.g. a verified tunnel.
	reconciled(first)
}
