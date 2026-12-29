package machineconfig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestReconcileEachGivesEveryMachineItsOwnDeadline(t *testing.T) {
	machines := []Machine{{NodeID: "slow"}, {NodeID: "broken"}, {NodeID: "fenced"}, {NodeID: "last"}}
	var logs bytes.Buffer
	var mu sync.Mutex
	var visited []string
	err := reconcileEach(t.Context(), machines, 50*time.Millisecond, 2, func(ctx context.Context, m Machine) error {
		mu.Lock()
		visited = append(visited, m.NodeID)
		mu.Unlock()
		switch m.NodeID {
		case "slow":
			// Uses up its whole budget, as a machine stuck behind row locks does.
			<-ctx.Done()
			return ctx.Err()
		case "broken":
			return errors.New("database unavailable")
		case "fenced":
			return ErrFenced
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) < 25*time.Millisecond {
			t.Error("a later machine inherited an earlier machine's spent deadline")
		}
		return nil
	}, slog.New(slog.NewTextHandler(&logs, nil)))
	slices.Sort(visited)
	if strings.Join(visited, ",") != "broken,fenced,last,slow" {
		t.Fatal("a failed machine stopped the pass", visited)
	}
	if err == nil || !strings.Contains(err.Error(), "2 of 4 machines failed") || !strings.Contains(err.Error(), "database unavailable") {
		t.Fatal("unexpected pass result", err)
	}
	for _, node := range []string{"node_id=slow", "node_id=broken"} {
		if !strings.Contains(logs.String(), node) {
			t.Fatal("failed machine was not logged", node, logs.String())
		}
	}
	if strings.Contains(logs.String(), "node_id=fenced") {
		t.Fatal("a fenced machine was logged as failed")
	}
}

func TestReconcileEachBoundsConcurrencyAndIsolatesSlowMachines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var machines []Machine
		for i := range 10 {
			machines = append(machines, Machine{NodeID: fmt.Sprint(i)})
		}
		var running, peak, done atomic.Int32
		start := time.Now()
		var mu sync.Mutex
		finished := map[string]time.Duration{}
		err := reconcileEach(t.Context(), machines, 30*time.Second, 4, func(ctx context.Context, m Machine) error {
			n := running.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			defer running.Add(-1)
			if m.NodeID == "0" {
				<-ctx.Done() // A machine stuck for its whole budget.
				return ctx.Err()
			}
			time.Sleep(time.Second)
			done.Add(1)
			mu.Lock()
			finished[m.NodeID] = time.Since(start)
			mu.Unlock()
			return nil
		}, slog.New(slog.DiscardHandler))
		if err == nil || !strings.Contains(err.Error(), "1 of 10 machines failed") {
			t.Fatal("unexpected pass result", err)
		}
		if peak.Load() != 4 || done.Load() != 9 {
			t.Fatal("pass did not use exactly the worker bound", peak.Load(), done.Load())
		}
		// Three workers carry the other nine machines while one is stuck.
		for node, at := range finished {
			if at > 3*time.Second {
				t.Fatal("a stuck machine delayed another", node, at)
			}
		}
	})
}

func TestReconcileEachStopsWhenTheServiceStops(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var visited int
	err := reconcileEach(ctx, []Machine{{NodeID: "a"}, {NodeID: "b"}}, time.Minute, 1, func(ctx context.Context, m Machine) error {
		visited++
		cancel()
		return ctx.Err()
	}, slog.New(slog.DiscardHandler))
	if !errors.Is(err, context.Canceled) || visited != 1 {
		t.Fatal("reconciliation continued after shutdown", err, visited)
	}
}

// Only a pass in which some machine succeeded says anything about the fleet.
func TestReconcileEachTellsAPartialPassFromAFailedOne(t *testing.T) {
	broken := errors.New("broken")
	for name, tc := range map[string]struct {
		failing       string
		failed, whole bool
	}{"none fail": {"", false, false}, "one fails": {"a", true, false}, "all fail": {"ab", true, true},
		"all fail, also a retired one": {"abr", true, true}, "a retired one fails": {"r", true, false}} {
		err := reconcileEach(t.Context(), []Machine{{NodeID: "a"}, {NodeID: "b"}, {NodeID: "r", Terminal: true}}, time.Minute, 1, func(_ context.Context, m Machine) error {
			if strings.Contains(tc.failing, m.NodeID) {
				return broken
			}
			return nil
		}, slog.New(slog.DiscardHandler))
		var partial *PartialError
		if errors.Is(err, broken) != tc.failed || errors.As(err, &partial) != (tc.failed && !tc.whole) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
