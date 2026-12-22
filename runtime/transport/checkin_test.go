package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/livepeer/control-center/runtime/contract"
)

func TestCheckInRetriesOneSequencedReportAndPreservesOrderingRefusal(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		var requests []contract.CheckInRequest
		upstream := requestFunc(func(ctx context.Context, endpoint string, payload any, _ int64) ([]byte, http.Header, error) {
			if endpoint != "check-in" {
				t.Fatalf("unexpected endpoint %q", endpoint)
			}
			requests = append(requests, payload.(contract.CheckInRequest))
			switch len(requests) {
			case 1:
				return []byte(`{"mode":"reports_and_config","connector":{"http_status":200},"runtime":{"http_status":503,"code":"report_busy"},"config":{"http_status":[]}}`), nil, nil
			case 2:
				<-ctx.Done()
				return []byte(`{"mode":"reports_and_config","runtime":{"http_status":412,"code":{}}}`), nil, nil
			default:
				t.Fatal("blocked sequence was sent again")
				return nil, nil, nil
			}
		})
		checkIn := NewCheckIn(upstream)
		checkIn.SetMode(contract.CheckInReports)
		connector := checkIn.Reporter("connector", &Reports{Client: upstream, Directory: dir})
		runtime := checkIn.Reporter("runtime", &Reports{Client: upstream, Directory: dir})
		sample := func(component string) map[string]any {
			return map[string]any{"node_id": "machine", "credential_version": 1, "component": component,
				"observed_at": time.Now().UTC(), "connector_expires_at": time.Now().Add(30 * time.Second).UTC()}
		}
		for component, reporter := range map[string]Requester{"connector": connector, "runtime": runtime} {
			if _, _, err := reporter.Request(t.Context(), "status", sample(component), 1024); err != nil {
				t.Fatal(err)
			}
		}
		checkIn.exchange(t.Context(), "scheduled")
		time.Sleep(checkInRetryDelay / 2)
		if _, _, err := runtime.Request(t.Context(), "status", sample("runtime"), 1024); err != nil {
			t.Fatal(err)
		}
		checkIn.exchange(t.Context(), "config")
		if len(requests) != 1 {
			t.Fatal("an unrelated exchange sent the retry before it was due")
		}
		time.Sleep(checkInRetryDelay / 2)
		checkIn.exchange(t.Context(), "retry")
		synctest.Wait()
		if len(requests) != 2 || len(requests[0].Connector) == 0 || len(requests[1].Connector) != 0 ||
			!slices.Equal(requests[0].Runtime, requests[1].Runtime) {
			t.Fatalf("successful item was resent or runtime retry changed its sequence: %+v", requests)
		}
		checkIn.exchange(t.Context(), "scheduled")
		if len(requests) != 2 {
			t.Fatal("an HTTP 412 nested in the batch did not block further reports")
		}
	})
}

func TestCheckInConnectorRenewalAllowsRetryBeforeExpiry(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		expires := time.Now().Add(8 * time.Second)
		var first json.RawMessage
		firstStarted := make(chan struct{})
		upstream := requestFunc(func(ctx context.Context, _ string, payload any, _ int64) ([]byte, http.Header, error) {
			in := payload.(contract.CheckInRequest)
			if first == nil {
				if in.Reason != "connector_expiry" {
					t.Fatalf("reason = %q", in.Reason)
				}
				first = in.Connector
				close(firstStarted)
				<-ctx.Done()
				return nil, nil, errors.New("control_timeout")
			}
			if !slices.Equal(first, in.Connector) || in.Reason != "retry" || len(in.Config) == 0 {
				t.Fatalf("connector retry and config check were not coalesced: %+v", in)
			}
			if !time.Now().Before(expires) {
				t.Error("connector renewal missed the existing proof expiry")
			}
			return []byte(`{"mode":"reports_and_config","connector":{"http_status":200},"config":{"http_status":200}}`), nil, nil
		})
		checkIn := NewCheckIn(upstream)
		checkIn.SetMode(contract.CheckInReportsAndConfig)
		checkIn.connectorExpiry = expires
		checkIn.latest["connector"] = checkInSample{signature: []byte(`{"component":"connector","credential_version":1,"node_id":"machine"}`)}
		reporter := checkIn.Reporter("connector", &Reports{Client: upstream, Directory: dir})
		nextProof := time.Now().Add(30 * time.Second)
		if _, _, err := reporter.Request(t.Context(), "status", map[string]any{
			"node_id": "machine", "credential_version": 1, "component": "connector", "connector_observed_at": time.Now(), "connector_expires_at": nextProof,
		}, 1024); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go checkIn.Run(ctx)
		configDone := make(chan error, 1)
		go func() {
			<-firstStarted
			time.Sleep(checkInRetryDelay / 4)
			_, err := checkIn.CheckConfig(ctx, "digest")
			configDone <- err
		}()
		select {
		case err := <-configDone:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(9 * time.Second):
			t.Fatal("connector renewal never completed")
		}
	})
}

func TestCheckInConnectorRecoveryWaitsForTransitionCoalescing(t *testing.T) {
	upstream := requestFunc(func(_ context.Context, _ string, _ any, _ int64) ([]byte, http.Header, error) {
		return []byte(`{"mode":"reports","connector":{"http_status":200}}`), nil, nil
	})
	c := NewCheckIn(upstream)
	c.SetMode(contract.CheckInReports)
	reporter := c.Reporter("connector", &Reports{Client: upstream, Directory: t.TempDir()})
	sample := map[string]any{"node_id": "machine", "credential_version": 1, "component": "connector",
		"ready": false, "connector_observed_at": time.Time{}, "connector_expires_at": time.Time{}.Add(30 * time.Second)}
	if _, _, err := reporter.Request(t.Context(), "status", sample, 1024); err != nil {
		t.Fatal(err)
	}
	c.exchange(t.Context(), "scheduled")
	sample["ready"], sample["connector_observed_at"], sample["connector_expires_at"] = true, time.Now(), time.Now().Add(30*time.Second)
	start := time.Now()
	if _, _, err := reporter.Request(t.Context(), "status", sample, 1024); err != nil {
		t.Fatal(err)
	}
	next, reason := c.nextSend(start.Add(checkInInterval))
	if reason != "transition" || next.Before(start.Add(checkInCoalesce)) {
		t.Fatalf("connector recovery bypassed transition coalescing: %v %s", next, reason)
	}
}

func TestCheckInReservesConnectorRetryWhileWorkerFinishes(t *testing.T) {
	c := NewCheckIn(nil)
	now := time.Now()
	due := now.Add(checkInRetryDelay)
	c.connectorExpiry = now.Add(3 * time.Second)
	c.retries["connector"] = checkInRetry{due: due}
	c.preparing["connector"] = true
	c.config = &checkInConfigRequest{due: now.Add(-checkInBudget)}
	next, reason := c.nextSend(now.Add(checkInInterval))
	if !next.Equal(due) || reason != "retry" {
		t.Fatalf("overdue config check could consume the retry window: %v %s", next, reason)
	}
}

func TestCheckInSendsReadyComponentWhileAnotherPrepares(t *testing.T) {
	dir := t.TempDir()
	var sent contract.CheckInRequest
	upstream := requestFunc(func(_ context.Context, _ string, payload any, _ int64) ([]byte, http.Header, error) {
		sent = payload.(contract.CheckInRequest)
		return []byte(`{"mode":"reports","connector":{"http_status":200}}`), nil, nil
	})
	c := NewCheckIn(upstream)
	c.SetMode(contract.CheckInReports)
	slow := &Reports{Client: upstream, Directory: dir}
	slow.mu.Lock()
	defer slow.mu.Unlock()
	for component, reports := range map[string]*Reports{
		"runtime": slow, "connector": {Client: upstream, Directory: dir},
	} {
		if _, _, err := c.Reporter(component, reports).Request(t.Context(), "status", map[string]any{
			"node_id": "machine", "credential_version": 1, "component": component,
		}, 1024); err != nil {
			t.Fatal(err)
		}
	}
	c.exchange(t.Context(), "scheduled")
	if len(sent.Connector) == 0 || len(sent.Runtime) != 0 || c.retries["runtime"].sample.reporter != slow {
		t.Fatalf("ready connector or deferred runtime lost: %+v", sent)
	}
}

func TestCheckInUnsupportedUsesLegacyOnNextSend(t *testing.T) {
	var calls []string
	upstream := requestFunc(func(_ context.Context, endpoint string, _ any, _ int64) ([]byte, http.Header, error) {
		calls = append(calls, endpoint)
		if endpoint == "check-in" {
			return nil, nil, &HTTPError{Status: 404, Code: "check_in_disabled"}
		}
		return nil, nil, nil
	})
	checkIn := NewCheckIn(upstream)
	checkIn.SetMode(contract.CheckInReportsAndConfig)
	reporter := checkIn.Reporter("runtime", &Reports{Client: upstream, Directory: t.TempDir()})
	sample := map[string]any{"node_id": "machine", "credential_version": 1, "component": "runtime"}
	if _, _, err := reporter.Request(t.Context(), "status", sample, 1024); err != nil {
		t.Fatal(err)
	}
	checkIn.exchange(t.Context(), "scheduled")
	if !slices.Equal(calls, []string{"check-in"}) {
		t.Fatalf("failed batch immediately resent through legacy routes: %v", calls)
	}
	if _, err := checkIn.CheckConfig(t.Context(), "old"); !errors.Is(err, ErrConfigCheckDisabled) {
		t.Fatalf("config checks stayed enabled: %v", err)
	}
	if _, _, err := reporter.Request(t.Context(), "status", sample, 1024); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"check-in", "status"}) {
		t.Fatalf("next report did not take the legacy route: %v", calls)
	}
}

func TestCheckInQuietMachineSendsFiveBatchesInAMinute(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		var sent, runtimeSent int
		upstream := requestFunc(func(_ context.Context, _ string, payload any, _ int64) ([]byte, http.Header, error) {
			in := payload.(contract.CheckInRequest)
			sent++
			response := contract.CheckInResponse{Mode: contract.CheckInReports}
			if len(in.Connector) != 0 {
				response.Connector = &contract.CheckInResult{HTTPStatus: 200}
			}
			if len(in.Runtime) != 0 {
				runtimeSent++
				response.Runtime = &contract.CheckInResult{HTTPStatus: 200}
			}
			raw, err := json.Marshal(response)
			return raw, nil, err
		})
		checkIn := NewCheckIn(upstream)
		checkIn.SetMode(contract.CheckInReports)
		connector := checkIn.Reporter("connector", &Reports{Client: upstream, Directory: dir})
		runtime := checkIn.Reporter("runtime", &Reports{Client: upstream, Directory: dir})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go checkIn.Run(ctx)

		started := time.Now()
		for elapsed := 0; elapsed < 60; elapsed += 5 {
			var sample = map[string]any{"node_id": "machine", "credential_version": 1, "component": "connector",
				"observed_at": time.Now(), "connector_observed_at": started.Add(time.Duration(elapsed/10*10) * time.Second),
				"connector_expires_at": started.Add(time.Duration(elapsed/10*10+30) * time.Second)}
			if _, _, err := connector.Request(ctx, "status", sample, 1024); err != nil {
				t.Fatal(err)
			}
			if elapsed%20 == 0 {
				if _, _, err := runtime.Request(ctx, "status", map[string]any{
					"node_id": "machine", "credential_version": 1, "component": "runtime", "observed_at": time.Now(),
				}, 1024); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(5 * time.Second)
		}
		synctest.Wait()
		if sent != 5 || runtimeSent != 3 {
			t.Fatalf("sent %d batches with %d runtime reports, want 5 batches and 3 runtime reports", sent, runtimeSent)
		}
	})
}
