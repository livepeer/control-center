package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/runtime/contract"
)

const maxMachineReportBytes = 128 << 10

type reportSnapshot struct {
	rollout, reports []byte
	previous         map[string]json.RawMessage
}

func reportComponent(component string) bool {
	switch component {
	case "runtime", "connector", "runner", "app-reconciler":
		return true
	default:
		return false
	}
}

func (s *Server) authenticateReport(r *http.Request, token string, components []string) (Machine, reportSnapshot, error) {
	var snapshot reportSnapshot
	m, err := s.authenticateEnrollment(r.Context(), r.PathValue("node_id"), token, true, func(ctx context.Context, node string) (Machine, error) {
		return scanMachineEnrollment(s.db.QueryRowContext(ctx, `SELECT `+machineEnrollmentColumns+`,
 COALESCE(s.rollout,'{}'::jsonb),
 COALESCE((SELECT jsonb_object_agg(p.component,p.report || COALESCE(p.observation,'{}'::jsonb))
 FROM lpcc.machine_reports p WHERE p.node_id=e.node_id AND p.credential_version=e.credential_version
 AND e.retired_at IS NULL AND p.component=ANY($2::text[])),'{}'::jsonb)
 FROM lpcc.enrollments e LEFT JOIN lpcc.machines m USING(node_id)
 LEFT JOIN lpcc.machine_states s USING(node_id) WHERE e.node_id=$1`, node, components), &snapshot.rollout, &snapshot.reports)
	})
	if err == nil {
		err = json.Unmarshal(snapshot.reports, &snapshot.previous)
	}
	return m, snapshot, err
}

func (s *Server) reportAuthenticationError(w *machineExchangeWriter, err error) {
	w.result.recordDBError("enrollment_snapshot", err)
	if diagnosticReason(err) == lockTimeoutReason {
		s.logLimitedAt(slog.LevelError, "machine report snapshot busy", "machine.report", "", err)
		s.respondError(w, problem(503, "database_unavailable", "database temporarily unavailable"))
	} else if errors.Is(err, context.DeadlineExceeded) {
		s.respondError(w, problem(503, "report_timeout", "Machine report enrollment timed out."))
	} else {
		s.respondError(w, err)
	}
}

func (s *Server) acceptMachineReport(ctx context.Context, m Machine, snapshot reportSnapshot, report machineconfig.Report, validComponent bool, receivedAt time.Time, metric *machineExchangeResult) contract.CheckInResult {
	if !validComponent {
		report.Component = "invalid"
	}
	metric.component = report.Component
	if mismatch := enrollmentMismatch(report, m, validComponent); mismatch != "" {
		s.reportWarn("machine report rejected", m.NodeID, report, machineconfig.State{}, mismatch)
		return contract.CheckInResult{HTTPStatus: 409, Error: "status does not match enrollment", Code: mismatch}
	}
	if (report.BundleSHA256 != "" && !fingerprintPattern.MatchString(report.BundleSHA256)) || (report.ConfigDigest != "" && !fingerprintPattern.MatchString(report.ConfigDigest)) || (report.IngressConfigDigest != "" && !fingerprintPattern.MatchString(report.IngressConfigDigest)) {
		return contract.CheckInResult{HTTPStatus: 400, Error: "invalid status digest", Code: "invalid_status_digest"}
	}
	var state machineconfig.State
	if err := json.Unmarshal(snapshot.rollout, &state); err != nil {
		s.logLimitedAt(slog.LevelError, "machine report operation failed", "machine.report", "", err)
		return reportUnavailable()
	}
	previous := snapshot.previous[report.Component]
	if previous == nil {
		previous = json.RawMessage("{}")
	}
	result, err := s.configs.RecordReport(ctx, configurationMachine(m), state, previous, report, receivedAt)
	if err != nil {
		var lock *machineconfig.ReportLockError
		if errors.As(err, &lock) {
			metric.lockStep = lock.Step
		}
		var pg *pgconn.PgError
		if errors.As(err, &pg) && sqlStatePattern.MatchString(pg.Code) {
			metric.sqlState = pg.Code
		}
		switch {
		case errors.Is(err, machineconfig.ErrReportOrder):
			return contract.CheckInResult{HTTPStatus: 412, Error: err.Error(), Code: "report_order_unavailable"}
		case errors.Is(err, machineconfig.ErrReportBusy):
			reason := metric.lockStep
			if metric.sqlState != "" {
				reason += "_" + metric.sqlState
			}
			s.reportWarn("machine report busy", m.NodeID, report, state, reason)
			return contract.CheckInResult{HTTPStatus: 503, Error: machineconfig.ErrReportBusy.Error(), Code: "report_busy", RetryAfter: 1}
		case errors.Is(err, context.DeadlineExceeded):
			return contract.CheckInResult{HTTPStatus: 503, Error: "status report timed out", Code: "report_timeout", RetryAfter: 1}
		default:
			if reason := machineconfig.RejectionReason(err); reason != "" {
				s.reportWarn("machine report rejected", m.NodeID, report, state, reason)
				message := machineconfig.ErrStaleStatus.Error()
				if errors.Is(err, machineconfig.ErrStatusAhead) {
					message = machineconfig.ErrStatusAhead.Error()
				}
				return contract.CheckInResult{HTTPStatus: 409, Error: message, Code: reason}
			}
			s.logLimitedAt(slog.LevelError, "machine report operation failed", "machine.report", "", err)
			return reportUnavailable()
		}
	}
	if result.Wake {
		s.requestReconcile()
	}
	if result.DrainIgnored != "" {
		s.reportWarn("machine drain claim ignored", m.NodeID, report, state, result.DrainIgnored)
	}
	return contract.CheckInResult{HTTPStatus: 200, DrainIgnored: result.DrainIgnored}
}

func reportUnavailable() contract.CheckInResult {
	return contract.CheckInResult{HTTPStatus: 503, Error: "database temporarily unavailable", Code: "database_unavailable"}
}

func (s *Server) checkInMode(node string) string {
	if node != "" && len(s.params.MachineCheckInNodes) != 0 && !slices.Contains(s.params.MachineCheckInNodes, node) {
		return ""
	}
	if s.params.ReportRowContact {
		switch s.params.MachineCheckIn {
		case contract.CheckInReports, contract.CheckInReportsAndConfig:
			return s.params.MachineCheckIn
		}
	}
	return ""
}

func (s *Server) machineCheckIn(w *machineExchangeWriter, r *http.Request) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if deadline, ok := ctx.Deadline(); ok {
		_ = http.NewResponseController(w).SetReadDeadline(deadline)
		defer http.NewResponseController(w).SetReadDeadline(time.Time{})
	}
	mode := s.checkInMode("")
	if mode == "" {
		s.respondError(w, problem(404, "check_in_disabled", "Machine check-in is unavailable."))
		return
	}
	var input contract.CheckInRequest
	var inputErr error
	token := bearer(r)
	if fingerprintPattern.MatchString(token) {
		inputErr = boundedInput(r, &input, 2*maxMachineReportBytes+2048)
	}
	if input.BudgetMS > 0 && input.BudgetMS < 3500 {
		budget := time.Duration(input.BudgetMS) * time.Millisecond
		reserve := min(500*time.Millisecond, budget/4)
		var cancelEarly context.CancelFunc
		ctx, cancelEarly = context.WithDeadline(ctx, started.Add(budget-reserve))
		defer cancelEarly()
		r = r.WithContext(ctx)
	}
	receivedAt := time.Now()
	connector, connectorOK := decodeCheckInReport(input.Connector, "connector")
	runtime, runtimeOK := decodeCheckInReport(input.Runtime, "runtime")
	connector.CheckInSentAt, runtime.CheckInSentAt = input.SentAt, input.SentAt
	var components []string
	if connectorOK {
		components = append(components, "connector")
	}
	if runtimeOK && runtime.Onchain == nil {
		components = append(components, "runtime")
	}
	m, snapshot, err := s.authenticateReport(r, token, components)
	if err != nil {
		s.reportAuthenticationError(w, err)
		return
	}
	if inputErr != nil {
		s.respondError(w, inputErr)
		return
	}
	if s.checkInMode(m.NodeID) == "" {
		s.respondError(w, problem(404, "check_in_disabled", "Machine check-in is unavailable."))
		return
	}
	switch input.Reason {
	case "scheduled", "transition", "retry", "connector_expiry", "config":
		w.result.reason = input.Reason
	}
	response := contract.CheckInResponse{Mode: mode, Terminal: m.Terminal}
	if m.Terminal {
		respond(w, 200, response)
		return
	}
	if len(input.Config) == 0 && len(input.Connector) == 0 && len(input.Runtime) == 0 {
		s.respondError(w, problem(400, "empty_check_in", "Supply an observation or a config check."))
		return
	}

	// Each operation gets its own transaction and a bounded budget. A stalled
	// Runtime grant lookup cannot roll back connector evidence or a config check.
	var work sync.WaitGroup
	report := func(raw json.RawMessage, value machineconfig.Report, valid bool, result **contract.CheckInResult) {
		if len(raw) == 0 {
			return
		}
		metric := machineExchangeResult{operation: "check_in_report", component: value.Component}
		if !valid || input.SentAt.IsZero() {
			*result = &contract.CheckInResult{HTTPStatus: 400, Error: "invalid component report", Code: "invalid_report"}
			metric.component, metric.status = "invalid", 400
			s.countMachineExchange(metric)
			return
		}
		work.Go(func() {
			out := s.acceptMachineReport(ctx, m, snapshot, value, true, receivedAt, &metric)
			metric.status = out.HTTPStatus
			s.countMachineExchange(metric)
			*result = &out
		})
	}
	report(input.Connector, connector, connectorOK, &response.Connector)
	report(input.Runtime, runtime, runtimeOK, &response.Runtime)
	if len(input.Config) != 0 {
		work.Go(func() {
			result := s.checkMachineConfig(ctx, m, mode, input.Config)
			response.Config = &result
		})
	}
	work.Wait()
	respond(w, 200, response)
}

func decodeCheckInReport(raw json.RawMessage, component string) (machineconfig.Report, bool) {
	var report machineconfig.Report
	if len(raw) == 0 || len(raw) > maxMachineReportBytes {
		return report, false
	}
	err := jsonv2.Unmarshal(raw, &report, jsonv2.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false))
	return report, err == nil && report.Component == component && !report.Drained
}

func (s *Server) checkMachineConfig(ctx context.Context, m Machine, mode string, raw json.RawMessage) (out contract.CheckInConfigResult) {
	metric := machineExchangeResult{operation: "config_check"}
	defer func() {
		metric.status = out.HTTPStatus
		s.countMachineExchange(metric)
	}()
	var in contract.CheckInConfig
	switch {
	case mode != contract.CheckInReportsAndConfig:
		out.CheckInResult = contract.CheckInResult{HTTPStatus: 404, Error: "config checks are disabled", Code: "config_check_disabled"}
	case len(raw) > 1024 || jsonv2.Unmarshal(raw, &in, jsonv2.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false)) != nil:
		out.CheckInResult = contract.CheckInResult{HTTPStatus: 400, Error: "invalid configuration check", Code: "invalid_config_check"}
	case !fingerprintPattern.MatchString(in.PublishedSHA256):
		out.CheckInResult = contract.CheckInResult{HTTPStatus: 400, Error: "invalid archive digest", Code: "invalid_config_digest"}
	default:
		var sha string
		err := s.db.QueryRowContext(ctx, `UPDATE lpcc.machines m SET last_config_check_at=GREATEST(m.last_config_check_at,clock_timestamp())
 FROM lpcc.machine_configs c WHERE m.node_id=$1 AND m.credential_version=$2
 AND m.orchestrator_address=$3 AND c.node_id=m.node_id RETURNING c.sha256`, m.NodeID, m.CredentialVersion, m.OrchestratorAddress).Scan(&sha)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			out.CheckInResult = contract.CheckInResult{HTTPStatus: 404, Error: "machine configuration not found", Code: "config_not_found"}
		case errors.Is(err, context.DeadlineExceeded):
			out.CheckInResult = contract.CheckInResult{HTTPStatus: 503, Error: "configuration check timed out", Code: "config_timeout"}
		case err != nil:
			metric.recordDBError("config_contact", err)
			s.logLimitedAt(slog.LevelError, "machine config check failed", "machine.config_check", "", err)
			out.CheckInResult = reportUnavailable()
		default:
			out.HTTPStatus = 200
			out.Changed = sha != in.PublishedSHA256
		}
	}
	return out
}

type machineExchangeResult struct {
	operation, component, lockStep, sqlState, reason string
	status                                           int
}

type machineExchangeWriter struct {
	http.ResponseWriter
	result machineExchangeResult
}

func (w *machineExchangeWriter) WriteHeader(status int) {
	w.result.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *machineExchangeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (m *machineExchangeResult) recordDBError(step string, err error) {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && sqlStatePattern.MatchString(pg.Code) {
		m.lockStep, m.sqlState = step, pg.Code
	}
}

func (s *Server) machineExchange(operation string, handler func(*machineExchangeWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		exchange := &machineExchangeWriter{ResponseWriter: w, result: machineExchangeResult{operation: operation, status: 200}}
		handler(exchange, r)
		s.countMachineExchange(exchange.result)
	}
}

func (s *Server) countMachineExchange(key machineExchangeResult) {
	counter, ok := s.machineExchangeCounts.Load(key)
	if !ok {
		counter, _ = s.machineExchangeCounts.LoadOrStore(key, new(atomic.Uint64))
	}
	counter.(*atomic.Uint64).Add(1)
}

func (s *Server) writeMachineExchangeMetrics(w io.Writer) {
	s.machineExchangeCounts.Range(func(k, v any) bool {
		key := k.(machineExchangeResult)
		fmt.Fprintf(w, "control_machine_exchange_total{operation=%q,component=%q,status=%q,lock_step=%q,sqlstate=%q,reason=%q} %d\n",
			key.operation, key.component, fmt.Sprint(key.status), key.lockStep, key.sqlState, key.reason, v.(*atomic.Uint64).Load())
		return true
	})
}
