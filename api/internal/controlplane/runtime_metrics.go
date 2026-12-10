package controlplane

import (
	"database/sql"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

// passTimer remembers the duration and end of the latest per-machine
// configuration pass for /metrics, published together so a scrape never
// mixes two passes.
type passTimer struct{ last atomic.Pointer[passSample] }

type passSample struct {
	duration time.Duration
	ended    time.Time
}

func (p *passTimer) record(started, ended time.Time) {
	p.last.Store(&passSample{duration: ended.Sub(started), ended: ended})
}

func (p *passTimer) metricsText() string {
	last := p.last.Load()
	if last == nil {
		return ""
	}
	return fmt.Sprintf("# TYPE control_config_reconcile_last_pass_seconds gauge\ncontrol_config_reconcile_last_pass_seconds %g\n"+
		"# TYPE control_config_reconcile_last_pass_end_timestamp_seconds gauge\ncontrol_config_reconcile_last_pass_end_timestamp_seconds %g\n",
		last.duration.Seconds(), float64(last.ended.UnixNano())/1e9)
}

// databasePoolMetricsText exposes the API's connection pool, whose waits count
// against every query deadline.
func databasePoolMetricsText(s sql.DBStats) string {
	var b strings.Builder
	metric := func(name, kind string, value any) {
		fmt.Fprintf(&b, "# TYPE control_db_%s %s\ncontrol_db_%s %v\n", name, kind, name, value)
	}
	metric("max_open_connections", "gauge", s.MaxOpenConnections)
	metric("open_connections", "gauge", s.OpenConnections)
	metric("in_use_connections", "gauge", s.InUse)
	metric("idle_connections", "gauge", s.Idle)
	metric("wait_count_total", "counter", s.WaitCount)
	metric("wait_duration_seconds_total", "counter", s.WaitDuration.Seconds())
	metric("max_idle_closed_total", "counter", s.MaxIdleClosed)
	metric("max_idle_time_closed_total", "counter", s.MaxIdleTimeClosed)
	metric("max_lifetime_closed_total", "counter", s.MaxLifetimeClosed)
	return b.String()
}
