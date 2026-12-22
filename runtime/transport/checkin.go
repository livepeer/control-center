package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/livepeer/control-center/runtime/contract"
)

const (
	checkInInterval   = 12 * time.Second
	checkInBudget     = 4 * time.Second
	checkInCoalesce   = 100 * time.Millisecond
	checkInRetryDelay = time.Second
	checkInPrepare    = 250 * time.Millisecond
	checkInMargin     = 500 * time.Millisecond
	connectorRenewal  = 6 * time.Second
)

var ErrConfigCheckDisabled = errors.New("config_check_disabled")

type CheckIn struct {
	control         Requester
	wake            chan struct{}
	mu              sync.Mutex
	mode            string
	epoch           uint64
	pending         map[string]checkInSample
	latest          map[string]checkInSample
	retries         map[string]checkInRetry
	preparing       map[string]bool
	config          *checkInConfigRequest
	connectorExpiry time.Time
}

type checkInSample struct {
	payload   json.RawMessage
	signature []byte
	expiresAt time.Time
	urgentAt  time.Time
	reporter  *Reports
}

type checkInRetry struct {
	sample checkInSample
	due    time.Time
}

type checkInConfigRequest struct {
	sha    string
	due    time.Time
	result chan configCheckResult
}

type configCheckResult struct {
	changed bool
	err     error
}

func NewCheckIn(control Requester) *CheckIn {
	return &CheckIn{
		control: control, wake: make(chan struct{}, 1),
		pending: make(map[string]checkInSample), latest: make(map[string]checkInSample),
		retries: make(map[string]checkInRetry), preparing: make(map[string]bool),
	}
}

func (c *CheckIn) SetMode(mode string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setMode(mode)
}

func (c *CheckIn) setMode(mode string) {
	if mode != contract.CheckInReports && mode != contract.CheckInReportsAndConfig {
		mode = ""
	}
	if c.mode == mode {
		return
	}
	c.mode = mode
	if mode == "" {
		c.epoch++
		clear(c.pending)
		clear(c.latest)
		clear(c.retries)
		c.connectorExpiry = time.Time{}
	}
	if mode != contract.CheckInReportsAndConfig && c.config != nil {
		c.config.result <- configCheckResult{err: ErrConfigCheckDisabled}
		c.config = nil
	}
}

func (c *CheckIn) ConfigEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mode == contract.CheckInReportsAndConfig
}

func (c *CheckIn) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Reporter queues observations before sequencing them. The producers can keep
// sampling during an API wait, while Reports retains its existing counter lock
// and processes the result for each submitted observation.
func (c *CheckIn) Reporter(component string, reports *Reports) Requester {
	return requestFunc(func(ctx context.Context, endpoint string, payload any, limit int64) ([]byte, http.Header, error) {
		if endpoint != "status" {
			return reports.Request(ctx, endpoint, payload, limit)
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		c.mu.Lock()
		enabled := c.mode != ""
		c.mu.Unlock()
		if !enabled {
			return reports.Request(ctx, endpoint, payload, limit)
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, errors.New("report_payload")
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			return nil, nil, errors.New("report_payload")
		}
		sample := checkInSample{payload: raw, reporter: reports}
		var observedAt time.Time
		if json.Unmarshal(fields["connector_observed_at"], &observedAt) == nil && !observedAt.IsZero() {
			_ = json.Unmarshal(fields["connector_expires_at"], &sample.expiresAt)
		}
		delete(fields, "observed_at")
		delete(fields, "connector_observed_at")
		delete(fields, "connector_expires_at")
		sample.signature, _ = json.Marshal(fields)
		c.mu.Lock()
		if c.mode == "" {
			c.mu.Unlock()
			return reports.Request(ctx, endpoint, payload, limit)
		}
		changed := !bytes.Equal(c.latest[component].signature, sample.signature)
		if changed {
			delete(c.retries, component)
			sample.urgentAt = time.Now().Add(checkInCoalesce)
		} else {
			sample.urgentAt = c.pending[component].urgentAt
		}
		c.latest[component], c.pending[component] = sample, sample
		c.mu.Unlock()
		c.signal()
		return nil, nil, nil
	})
}

func (c *CheckIn) CheckConfig(ctx context.Context, sha string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*checkInBudget)
	defer cancel()
	request := &checkInConfigRequest{sha: sha, due: time.Now().Add(checkInCoalesce), result: make(chan configCheckResult, 1)}
	c.mu.Lock()
	if c.mode != contract.CheckInReportsAndConfig {
		c.mu.Unlock()
		return false, ErrConfigCheckDisabled
	}
	// The config worker is serial. Replacing an abandoned request also allows
	// recovery if its local deadline expired while another check-in was active.
	c.config = request
	c.mu.Unlock()
	c.signal()
	select {
	case result := <-request.result:
		return result.changed, result.err
	case <-ctx.Done():
		c.mu.Lock()
		if c.config == request {
			c.config = nil
		}
		c.mu.Unlock()
		return false, ctx.Err()
	}
}

func (c *CheckIn) Run(ctx context.Context) {
	regular := time.Now().Add(checkInInterval)
	timer := time.NewTimer(checkInInterval)
	defer timer.Stop()
	for {
		next, reason := c.nextSend(regular)
		timer.Reset(time.Until(next))
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		case <-timer.C:
			start := time.Now()
			c.exchange(ctx, reason)
			if reason == "scheduled" || reason == "transition" || reason == "connector_expiry" {
				regular = start.Add(checkInInterval)
			}
		}
	}
}

func (c *CheckIn) nextSend(regular time.Time) (time.Time, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	next, reason := regular, "scheduled"
	offer := func(due time.Time, why string) {
		if !due.IsZero() && due.Before(next) {
			next, reason = due, why
		}
	}
	for _, component := range []string{"connector", "runtime"} {
		if c.preparing[component] {
			continue
		}
		if retry, ok := c.retries[component]; ok {
			offer(retry.due, "retry")
			continue
		}
		sample := c.pending[component]
		offer(sample.urgentAt, "transition")
		if component == "connector" && !c.connectorExpiry.IsZero() && sample.expiresAt.After(c.connectorExpiry) {
			offer(c.connectorExpiry.Add(-connectorRenewal), "connector_expiry")
		}
	}
	if c.config != nil {
		offer(c.config.due, "config")
	}
	dispatch := next
	if now := time.Now(); now.After(dispatch) {
		dispatch = now
	}
	if retry, ok := c.retries["connector"]; ok && dispatch.Before(retry.due) &&
		retry.due.Sub(dispatch) < checkInBudget &&
		retry.due.Before(c.connectorExpiry) {
		// A separate exchange could consume the connector's retry window.
		// Include the other items when the connector retry becomes eligible.
		return retry.due, "retry"
	}
	return next, reason
}

type requestFunc func(context.Context, string, any, int64) ([]byte, http.Header, error)

func (f requestFunc) Request(ctx context.Context, endpoint string, payload any, limit int64) ([]byte, http.Header, error) {
	return f(ctx, endpoint, payload, limit)
}

type checkInPrepared struct {
	component string
	body      json.RawMessage
	reply     chan error
	err       error
}

func (c *CheckIn) exchange(ctx context.Context, reason string) {
	c.mu.Lock()
	mode, epoch := c.mode, c.epoch
	config, expiry := c.config, c.connectorExpiry
	c.config = nil
	pending := make(map[string]checkInSample)
	failures := make(map[string]checkInRetry)
	now := time.Now()
	for component, retry := range c.retries {
		if !c.preparing[component] && !now.Before(retry.due) {
			pending[component] = retry.sample
			failures[component] = retry
			delete(c.retries, component)
		}
	}
	for component, sample := range c.pending {
		if _, waiting := c.retries[component]; waiting || c.preparing[component] {
			continue
		}
		if _, retry := pending[component]; !retry {
			pending[component] = sample
			delete(c.pending, component)
		}
	}
	for component := range pending {
		c.preparing[component] = true
	}
	c.mu.Unlock()
	if mode == "" || len(pending) == 0 && config == nil {
		return
	}

	budget := checkInBudget
	if sample, ok := pending["connector"]; ok && sample.expiresAt.After(expiry) && expiry.After(now) {
		// Leave time for a second attempt when the server's current proof
		// is nearing expiry. A local upload never extends that proof.
		remaining := expiry.Sub(now) - checkInMargin
		if _, retry := failures["connector"]; !retry {
			remaining = (remaining - checkInRetryDelay) / 2
		}
		budget = min(budget, max(checkInPrepare+checkInMargin, remaining))
	}
	requestCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	prepareCtx, preparedCancel := context.WithTimeout(requestCtx, checkInPrepare)
	defer preparedCancel()
	ready := make(chan checkInPrepared)
	for component, sample := range pending {
		go c.prepareReport(prepareCtx, ready, component, sample)
	}

	request := contract.CheckInRequest{Reason: reason}
	if config != nil {
		request.Config, _ = json.Marshal(contract.CheckInConfig{PublishedSHA256: config.sha})
	}
	prepared := make([]checkInPrepared, 0, len(pending))
	outcomes := make(map[string]error)
prepare:
	for range len(pending) {
		select {
		case item := <-ready:
			if item.err != nil {
				outcomes[item.component] = item.err
				continue
			}
			prepared = append(prepared, item)
			if item.component == "connector" {
				request.Connector = item.body
			} else {
				request.Runtime = item.body
			}
		case <-prepareCtx.Done():
			break prepare
		}
	}
	preparedCancel()
	request.SentAt = time.Now().UTC()
	if deadline, ok := requestCtx.Deadline(); ok {
		request.BudgetMS = max(1, time.Until(deadline).Milliseconds())
	}
	response, status := c.send(requestCtx, request, mode, epoch)
	for _, item := range prepared {
		raw := response.Runtime
		if item.component == "connector" {
			raw = response.Connector
		}
		result := decodeCheckInResult(raw, status)
		var err error
		if result.HTTPStatus != http.StatusOK {
			err = &HTTPError{Status: result.HTTPStatus, Code: result.Code, RetryAfter: result.RetryAfter}
		}
		item.reply <- err
		if result.HTTPStatus != http.StatusPreconditionFailed {
			c.releaseReport(item.component)
		}
		outcomes[item.component] = err
	}
	if config != nil {
		config.result <- checkInConfigOutcome(response.Config, status)
	}
	for component, sample := range pending {
		err, completed := outcomes[component]
		switch {
		case !completed || errors.Is(err, context.DeadlineExceeded):
			err = &HTTPError{Status: 503, Code: "report_prepare_timeout"}
		case err == nil:
			if component == "connector" {
				c.mu.Lock()
				if c.epoch == epoch {
					c.connectorExpiry = sample.expiresAt
				}
				c.mu.Unlock()
			}
			continue
		}
		reason := ReportErrorCode(err)
		var remote *HTTPError
		if errors.As(err, &remote) {
			slog.Error("Runtime observation report unavailable", "component", component, "reason", reason, "http_status", remote.Status)
			if _, retried := failures[component]; remote.Status == 503 && !retried && remote.RetryAfter <= int(checkInInterval/time.Second) {
				c.retrySample(epoch, component, sample, time.Duration(max(1, remote.RetryAfter))*time.Second)
			}
		} else {
			slog.Error("Runtime observation report unavailable", "component", component, "reason", reason)
		}
	}
}

func (c *CheckIn) prepareReport(ctx context.Context, ready chan<- checkInPrepared, component string, sample checkInSample) {
	item := checkInPrepared{component: component, reply: make(chan error, 1)}
	handedOff := false
	send := requestFunc(func(ctx context.Context, _ string, payload any, _ int64) ([]byte, http.Header, error) {
		item.body = payload.(json.RawMessage)
		select {
		case ready <- item:
			handedOff = true
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		// Once handed off, the exchange always sends an outcome, even
		// after the HTTP deadline. Reports must persist an observed 412.
		return nil, nil, <-item.reply
	})
	_, _, err := sample.reporter.request(ctx, send, "status", sample.payload, 16384)
	if handedOff {
		if IsStatus(err, http.StatusPreconditionFailed) {
			c.releaseReport(component)
		}
		return
	}
	c.releaseReport(component)
	item.err = err
	select {
	case ready <- item:
	case <-ctx.Done():
	}
}

func (c *CheckIn) releaseReport(component string) {
	c.mu.Lock()
	delete(c.preparing, component)
	c.mu.Unlock()
	c.signal()
}

type checkInResponse struct {
	Mode      string          `json:"mode"`
	Terminal  bool            `json:"terminal"`
	Connector json.RawMessage `json:"connector"`
	Runtime   json.RawMessage `json:"runtime"`
	Config    json.RawMessage `json:"config"`
}

func decodeCheckInResult(raw json.RawMessage, fallback contract.CheckInResult) contract.CheckInResult {
	var item struct {
		HTTPStatus int             `json:"http_status"`
		Code       json.RawMessage `json:"code"`
		RetryAfter json.RawMessage `json:"retry_after_seconds"`
	}
	if Decode(raw, &item) != nil || item.HTTPStatus < 200 || item.HTTPStatus > 599 {
		return fallback
	}
	out := contract.CheckInResult{HTTPStatus: item.HTTPStatus}
	if len(item.Code) != 0 && (json.Unmarshal(item.Code, &out.Code) != nil || !ValidCode(out.Code)) {
		out.Code = "check_in_response"
	}
	_ = json.Unmarshal(item.RetryAfter, &out.RetryAfter)
	return out
}

func checkInConfigOutcome(raw json.RawMessage, fallback contract.CheckInResult) configCheckResult {
	out := decodeCheckInResult(raw, fallback)
	switch {
	case out.Code == "config_check_disabled":
		return configCheckResult{err: ErrConfigCheckDisabled}
	case out.HTTPStatus != http.StatusOK:
		return configCheckResult{err: &HTTPError{Status: out.HTTPStatus, Code: out.Code}}
	default:
		var config struct {
			Changed bool `json:"changed"`
		}
		if Decode(raw, &config) != nil {
			return configCheckResult{err: &HTTPError{Status: 503, Code: "check_in_response"}}
		}
		return configCheckResult{changed: config.Changed}
	}
}

func (c *CheckIn) send(ctx context.Context, request contract.CheckInRequest, mode string, epoch uint64) (checkInResponse, contract.CheckInResult) {
	var response checkInResponse
	status := contract.CheckInResult{HTTPStatus: 503, Code: "check_in_response"}
	if len(request.Connector) == 0 && len(request.Runtime) == 0 && len(request.Config) == 0 {
		return response, status
	}
	setMode := func(value string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.mode == mode && c.epoch == epoch {
			c.setMode(value)
		}
	}
	raw, _, err := c.control.Request(ctx, "check-in", request, 16384)
	switch {
	case err != nil:
		var remote *HTTPError
		if errors.As(err, &remote) {
			status.HTTPStatus, status.Code, status.RetryAfter = remote.Status, remote.Code, remote.RetryAfter
			if remote.Status == 404 && (remote.Code == "" || remote.Code == "check_in_disabled") {
				setMode("")
				status.HTTPStatus, status.Code = 503, "check_in_unsupported"
			} else if status.Code == "" {
				status.Code = "upstream_http_error"
			}
		} else if err.Error() != "control_response_size" {
			status.Code = ReportErrorCode(err)
		}
	case Decode(raw, &response) != nil || (response.Mode != contract.CheckInReports && response.Mode != contract.CheckInReportsAndConfig):
		response = checkInResponse{}
	case response.Terminal:
		setMode("")
		response = checkInResponse{}
		status.HTTPStatus, status.Code = 409, "enrollment_changed"
	default:
		setMode(response.Mode)
	}
	return response, status
}

func (c *CheckIn) retrySample(epoch uint64, component string, sample checkInSample, delay time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epoch != epoch {
		return
	}
	latest := c.latest[component]
	if !bytes.Equal(latest.signature, sample.signature) {
		return
	}
	if component == "connector" && latest.expiresAt.After(sample.expiresAt) &&
		time.Until(sample.expiresAt) <= delay+checkInBudget {
		// New proof takes precedence when the old proof would expire during
		// the retry. Keep its deadline so an unrelated wake cannot send early.
		sample = latest
		delete(c.pending, component)
	}
	c.retries[component] = checkInRetry{sample: sample, due: time.Now().Add(delay)}
}
