package machineconfig

import (
	"context"
	"database/sql"
	"errors"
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
	capable := []contract.SoftwareIdentity{{Component: TelemetryHostFeature, Scope: "installed", Version: "1"}}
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
		}})
	m := Machine{NodeID: "a", CredentialVersion: 1}
	observer := manager.Observer()
	for range 3 {
		if d := observer.Desired(ctx, m, State{}, nil); !d.TelemetryCapable || d.ReportError != nil {
			t.Fatal("reused observation lost the report", d.TelemetryCapable, d.ReportError)
		}
	}
	if onchainReads != 1 || reportReads != 1 {
		t.Fatal("one reconciliation read more than once", onchainReads, reportReads)
	}
	// A refreshed credential selects a different report, so it is read again.
	m.CredentialVersion = 2
	reportErr = errors.New("connection busy")
	if d := observer.Desired(ctx, m, State{}, nil); d.TelemetryCapable || d.ReportError == nil {
		t.Fatal("failed report read was not surfaced", d.TelemetryCapable, d.ReportError)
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
