package contract

import (
	"encoding/json"
	"time"
)

const (
	CheckInHeader           = "X-Livepeer-Check-In"
	CheckInReports          = "reports"
	CheckInReportsAndConfig = "reports_and_config"
)

type CheckInRequest struct {
	Connector json.RawMessage `json:"connector,omitempty"`
	Runtime   json.RawMessage `json:"runtime,omitempty"`
	Config    json.RawMessage `json:"config,omitempty"`
	SentAt    time.Time       `json:"sent_at"`
	Reason    string          `json:"reason,omitempty"`
	BudgetMS  int64           `json:"budget_ms,omitempty"`
}

type CheckInConfig struct {
	PublishedSHA256 string `json:"published_sha256"`
}

type CheckInResponse struct {
	Mode      string               `json:"mode"`
	Terminal  bool                 `json:"terminal,omitempty"`
	Connector *CheckInResult       `json:"connector,omitempty"`
	Runtime   *CheckInResult       `json:"runtime,omitempty"`
	Config    *CheckInConfigResult `json:"config,omitempty"`
}

type CheckInResult struct {
	HTTPStatus   int    `json:"http_status"`
	Code         string `json:"code,omitempty"`
	Error        string `json:"error,omitempty"`
	RetryAfter   int    `json:"retry_after_seconds,omitempty"`
	DrainIgnored string `json:"drain_ignored,omitempty"`
}

type CheckInConfigResult struct {
	CheckInResult
	Changed bool `json:"changed,omitempty"`
}
