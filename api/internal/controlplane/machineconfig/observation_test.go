package machineconfig

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/onchain"
)

func TestObserverReadsOncePerMachineWithTheCallersDeadline(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://example@localhost/test") // Never connects; reads are faked.
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	capable := []contract.SoftwareIdentity{{Component: TelemetryHostFeature, Scope: "installed", Version: "1"}, {Component: GPUHostFeature, Scope: "installed", Version: "1"}}
	var onchainReads, reportReads int
	var reportErr error
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	callerDeadline, _ := ctx.Deadline()
	checkDeadline := func(ctx context.Context) {
		if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(callerDeadline) {
			t.Error("read did not use the caller's deadline", deadline, ok)
		}
	}
	manager := New(Config{Telemetry: true}, Dependencies{DB: db,
		Onchain: func(ctx context.Context, m Machine) (onchain.Config, error) {
			onchainReads++
			checkDeadline(ctx)
			return onchain.Offchain(), nil
		},
		Report: func(ctx context.Context, m Machine, component string) (Report, time.Time, error) {
			reportReads++
			checkDeadline(ctx)
			return Report{Software: capable}, time.Now(), reportErr
		},
		LatestSoftware: func(ctx context.Context, m Machine) ([]contract.SoftwareIdentity, error) {
			checkDeadline(ctx)
			return nil, sql.ErrNoRows
		}})
	m := Machine{NodeID: "a", CredentialVersion: 1}
	observer := manager.Observer()
	for range 3 {
		if d := observer.Desired(ctx, m, State{}, nil); !d.TelemetryCapable || !d.GPUCapable || d.ReportError != nil {
			t.Fatal("reused observation lost the report", d.TelemetryCapable, d.GPUCapable, d.ReportError)
		}
	}
	if onchainReads != 1 || reportReads != 1 {
		t.Fatal("one reconciliation read more than once", onchainReads, reportReads)
	}
	// A refreshed credential selects a different report, so it is read again.
	m.CredentialVersion = 2
	reportErr = errors.New("connection busy")
	if d := observer.Desired(ctx, m, State{}, nil); d.TelemetryCapable || d.GPUCapable || d.ReportError == nil {
		t.Fatal("failed report read was not surfaced", d.TelemetryCapable, d.GPUCapable, d.ReportError)
	}
	reportErr = sql.ErrNoRows
	if d := manager.Desired(ctx, m, State{}, nil); d.TelemetryCapable || d.ReportError != nil {
		t.Fatal("a machine without a report was treated as a failed read", d.TelemetryCapable, d.ReportError)
	}
	if onchainReads != 3 || reportReads != 3 {
		t.Fatal("changed machine reused a stale observation", onchainReads, reportReads)
	}
	// Terminal machines skip the telemetry report read, as before.
	m.Terminal = true
	if d := manager.Desired(ctx, m, State{}, nil); d.ReportError != nil || reportReads != 3 {
		t.Fatal("terminal offchain machine read its report", reportReads)
	}
	// Rendering a supplied observation never reads.
	d := manager.Render(Machine{NodeID: "b"}, InitialState(false), nil, Observation{Onchain: onchain.Offchain(), ReportError: sql.ErrNoRows})
	if d.TelemetryCapable || d.ReportError != nil || d.OnchainError != nil || onchainReads != 4 || reportReads != 3 {
		t.Fatal("render read the database or invented a report", onchainReads, reportReads)
	}
}

// GPU workloads follow the report even where telemetry and host updates are
// off, and stay through a credential refresh until the new credential reports.
func TestObserverReadsTheReportForGPUs(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://example@localhost/test") // Never connects; reads are faked.
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	features := []contract.SoftwareIdentity{{Component: TelemetryHostFeature, Scope: "installed", Version: "1"}, {Component: GPUHostFeature, Scope: "installed", Version: "1"}}
	reads, previousReads := 0, 0
	var reportErr, previousErr error
	manager := New(Config{}, Dependencies{DB: db,
		Report: func(ctx context.Context, m Machine, component string) (Report, time.Time, error) {
			reads++
			if reportErr != nil {
				return Report{}, time.Time{}, reportErr
			}
			return Report{Software: features}, time.Now(), nil
		},
		LatestSoftware: func(ctx context.Context, m Machine) ([]contract.SoftwareIdentity, error) {
			previousReads++
			if previousErr != nil {
				return nil, previousErr
			}
			return features, nil
		}})
	m := Machine{NodeID: "a", CredentialVersion: 2}
	if d := manager.Desired(t.Context(), m, State{}, nil); !d.GPUCapable || !d.TelemetryCapable || reads != 1 || previousReads != 0 {
		t.Fatal("GPU feature not read", d.GPUCapable, reads, previousReads)
	}
	// The refreshed credential has not reported yet: the previous
	// credential's report keeps the GPU workloads, but not telemetry.
	reportErr = sql.ErrNoRows
	if d := manager.Desired(t.Context(), m, State{}, nil); !d.GPUCapable || d.TelemetryCapable || d.ReportError != nil || previousReads != 1 {
		t.Fatal("GPU workloads dropped before the new credential reported", d.GPUCapable, d.TelemetryCapable, d.ReportError)
	}
	previousErr = sql.ErrNoRows
	if d := manager.Desired(t.Context(), m, State{}, nil); d.GPUCapable || d.ReportError != nil {
		t.Fatal("a machine without any report offered GPUs", d.GPUCapable, d.ReportError)
	}
	// A failed previous report read leaves capability unknown.
	previousErr = errors.New("connection busy")
	if d := manager.Desired(t.Context(), m, State{}, nil); d.GPUCapable || d.ReportError == nil {
		t.Fatal("failed previous report read was not surfaced", d.GPUCapable, d.ReportError)
	}
	// A previous report this API cannot decode names no features.
	previousErr = fmt.Errorf("%w: bad", ErrUnreadableSoftware)
	if d := manager.Desired(t.Context(), m, State{}, nil); d.GPUCapable || d.ReportError != nil {
		t.Fatal("unreadable previous report", d.GPUCapable, d.ReportError)
	}
	// A first credential has no previous one to read.
	previousErr, previousReads = nil, 0
	if d := manager.Desired(t.Context(), Machine{NodeID: "a", CredentialVersion: 1}, State{}, nil); d.GPUCapable || previousReads != 0 {
		t.Fatal("first credential read a previous report", d.GPUCapable, previousReads)
	}
	// A failed current read never falls back.
	reportErr, previousErr, previousReads = errors.New("connection busy"), nil, 0
	if d := manager.Desired(t.Context(), m, State{}, nil); d.GPUCapable || d.ReportError == nil || previousReads != 0 {
		t.Fatal("failed report read fell back", d.GPUCapable, d.ReportError, previousReads)
	}
	reportErr = sql.ErrNoRows
	m.Terminal = true
	if d := manager.Desired(t.Context(), m, State{}, nil); d.GPUCapable || reads != 7 || previousReads != 0 {
		t.Fatal("terminal machine read its report", d.GPUCapable, reads, previousReads)
	}
}
