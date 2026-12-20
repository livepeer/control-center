package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/livepeer/control-center/runtime/appreconciler"
	"github.com/livepeer/control-center/runtime/transport"
)

func TestRunAppReconciliationSchedulesNextTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		elapsed := []time.Duration{}
		wake := make(chan struct{}, 1)
		go func() {
			time.Sleep(3 * time.Second)
			wake <- struct{}{}
		}()
		runAppReconciliation(ctx, wake, func(context.Context) time.Duration {
			elapsed = append(elapsed, time.Since(start))
			switch len(elapsed) {
			case 1:
				time.Sleep(100 * time.Millisecond)
				return time.Second
			case 2, 3:
				time.Sleep(200 * time.Millisecond)
				return 10 * time.Second
			default:
				cancel()
				return time.Second
			}
		})
		if len(elapsed) != 4 || elapsed[0] != 0 || elapsed[1] != time.Second || elapsed[2] != 3*time.Second || elapsed[3] != 13*time.Second {
			t.Fatalf("unexpected tick times: %v", elapsed)
		}
	})
}

func TestErrorCodesKeepOnlyFixedCodes(t *testing.T) {
	err := errors.Join(
		appreconciler.ErrClock,
		&transport.HTTPError{Status: 409, Code: "drain_target_mismatch"},
		fmt.Errorf("read /var/lib/secret-path: %w", errors.New("input_regression")),
		errors.New("open /var/lib/state: permission denied"),
	)
	if got := strings.Join(errorCodes(err), ","); got != "clock_uncertain,http_status_409,input_regression,unclassified" {
		t.Fatal("unexpected codes", got)
	}
	if errorCodes(nil) != nil {
		t.Fatal("codes for no error")
	}
}
