package controlplane

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
)

func TestReportWarnKeepsActiveWindowsWhenFull(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	r := machineconfig.Report{Component: "runner"}
	const message, reason = "machine report rejected", "drain_target_mismatch"
	warn := func(node string) int {
		before := strings.Count(logs.String(), "\n")
		s.reportWarn(message, node, r, machineconfig.State{}, reason)
		return strings.Count(logs.String(), "\n") - before
	}
	for n := range reportLogKeys {
		if warn(fmt.Sprintf("node-%d", n)) != 1 {
			t.Fatal("first report of a machine not logged", n)
		}
	}
	if warn("node-0") != 0 {
		t.Fatal("tracked machine logged twice within a minute")
	}
	// Machines past the limit share one window per message and reason.
	if warn("overflow-1") != 1 || warn("overflow-2") != 0 {
		t.Fatal("overflow not limited per reason")
	}
	if last := logs.String()[strings.LastIndex(strings.TrimSuffix(logs.String(), "\n"), "\n")+1:]; !strings.Contains(last, "node_id=overflow-1") || !strings.Contains(last, "window=all_machines") {
		t.Fatal("shared window not named", last)
	}
	if warn("node-1") != 0 || len(s.reportLogs) > reportLogKeys+1 {
		t.Fatal("overflow dropped active windows", len(s.reportLogs))
	}
	// Finished windows make room for machines again.
	for k, w := range s.reportLogs {
		w.start = w.start.Add(-2 * time.Minute)
		s.reportLogs[k] = w
	}
	s.reportLogsSwept = time.Time{}
	if warn("node-new") != 1 {
		t.Fatal("new machine not logged after windows finished")
	}
	if _, ok := s.reportLogs[reportLogKey{message: message, node: "node-new", component: "runner", reason: reason}]; !ok || len(s.reportLogs) != 1 {
		t.Fatal("finished windows not evicted", len(s.reportLogs))
	}
}
