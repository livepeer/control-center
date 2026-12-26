// Package machineconfig plans, renders and publishes machine configuration.
package machineconfig

import (
	"github.com/livepeer/control-center/runtime/appbundle"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/onchain"
	"github.com/livepeer/control-center/schema"
	"regexp"
	"time"
)

const PrivateOrchestrator = contract.PrivateOrchestrator

type Machine struct {
	NodeID, Fingerprint, InstallDir, K3sVersion string
	CredentialVersion                           int64
	Terminal                                    bool
}

// State is the enrollment's workload rollout, independent of any provider.
type State struct {
	ConnectorImage          string    `json:"connector_image,omitempty"`
	HeldUpgradePlan         string    `json:"held_upgrade_plan,omitempty"`
	HeldDrainRequested      bool      `json:"held_drain_requested,omitempty"`
	K3sUpgradeTarget        string    `json:"k3s_upgrade_target,omitempty"`
	HostRepairKey           string    `json:"host_repair_key,omitempty"`
	HostReceiptKey          string    `json:"host_receipt_key,omitempty"`
	ApplyingConfigDigest    string    `json:"applying_config_digest,omitempty"`
	ApplyingUpgradeVersion  string    `json:"applying_upgrade_version,omitempty"`
	Lifecycle               string    `json:"lifecycle"`
	Generation              int64     `json:"generation"`
	DrainRequested          bool      `json:"drain_requested,omitempty"`
	DrainStartedAt          time.Time `json:"drain_started_at,omitempty"`
	DrainedGeneration       int64     `json:"drained_generation,omitempty"`
	Target                  string    `json:"target,omitempty"`
	HeldOnchain             string    `json:"held_onchain,omitempty"`
	HeldOrchestrator        string    `json:"held_orchestrator,omitempty"`
	PendingConfigDigest     string    `json:"pending_config_digest,omitempty"`
	ForcedDrainTarget       string    `json:"forced_drain_target,omitempty"`
	UnconfirmedForcedDigest string    `json:"unconfirmed_forced_digest,omitempty"`
	ApprovedConfigDigest    string    `json:"approved_config_digest,omitempty"`
	RolloutReason           string    `json:"rollout_reason,omitempty"`
	// WaitingDigest is the workload that a machine waits to be admitted to in
	// a staged rollout. The Held fields then keep the published workload, which
	// goes on serving.
	WaitingDigest string `json:"waiting_digest,omitempty"`
	// AdmittedDigest is the workload that an administrator let the machine
	// update to. It outlives a release that wants the same workload, and no
	// other. PausedDigest is an admission that a pause took back; the machine
	// stays paused until the rollout resumes, also when it waits for another
	// workload by then.
	AdmittedDigest string `json:"admitted_digest,omitempty"`
	PausedDigest   string `json:"paused_digest,omitempty"`
}

// Waiting reports whether the machine serves its published workload until an
// administrator admits it to a newer one. Unlike a drain, this leaves it ready.
func (s State) Waiting() bool {
	return s.WaitingDigest != "" && s.HeldOrchestrator != "" && !s.DrainRequested && s.Lifecycle == "active"
}

func InitialState(terminal bool) State {
	lifecycle := "active"
	if terminal {
		lifecycle = "removed"
	}
	return State{Lifecycle: lifecycle, Generation: 1}
}

// Exposure contains only the routing facts consumed by configuration rendering.
type Exposure struct {
	IngressVersion                                                      int
	TunnelID, ServiceURL, ProxyURLTemplate, DiscoveryURL, IngressDigest string
	CredentialGeneration, ProviderVersion                               int64
}

type ConnectorConfig struct {
	Image         string
	NodeAddresses []string
}

type Desired struct {
	IngressPublicKeys      []byte
	ManagedSecrets         bool
	SecretsEncryptionReady bool
	Onchain                onchain.Config
	OnchainError           error
	OnchainReady           bool
	Machine
	Apps             *schema.AppAssignmentSetV1
	State            State
	Exposure         *Exposure
	Connector        ConnectorConfig
	ControlAPIURL    string
	RuntimeImage     string
	NodeDrainTimeout *time.Duration
	NodeImage        string
	K3sUpgrade       bool
	K3sUpgradeImage  string
	K3sObserved      bool
	HostUpgrade      bool
	HostRepairKey    string
	HostReceiptKey   string
	// HostInvalidated is whether the machine reports that its host components
	// are missing or no longer verified.
	HostInvalidated         bool
	StopSignals             bool
	AppPayload              *appbundle.Payload
	AppsError               string
	RequestedAppsGeneration int64
	DrainTimeout            time.Duration
	TelemetryEnabled        bool
	TelemetryAppLogs        bool
	TelemetryCapable        bool
	// GPUCapable is whether the GPU workloads are delivered: the machine
	// offers its GPUs, and its driver is not one that gVisor does not support.
	GPUCapable bool
	// TelemetryMaxBody is Control Center's ingest body limit; agents size
	// their writes below it.
	TelemetryMaxBody int64
	// ReportError is a failed runtime report read. Capability is then
	// unknown, so the published bundle is kept.
	ReportError error
}

var imageDigestPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9./:_-]*@sha256:[0-9a-f]{64}$`)

func ValidConnectorImage(image string) bool { return imageDigestPattern.MatchString(image) }

type Report struct {
	IngressConfigDigest string                      `json:"ingress_config_digest,omitempty"`
	IngressReady        bool                        `json:"ingress_ready,omitempty"`
	Software            []contract.SoftwareIdentity `json:"software,omitempty"`
	GPUs                *contract.GPUs              `json:"gpus,omitempty"`
	GPUSupport          *contract.GPUSupport        `json:"gpu_support,omitempty"`

	Onchain             *onchain.Observation    `json:"onchain,omitempty"`
	ObserverID          string                  `json:"observer_id,omitempty"`
	ObserverStartedAt   time.Time               `json:"observer_started_at,omitempty"`
	ClockUncertain      bool                    `json:"clock_uncertain,omitempty"`
	DownloadedAt        time.Time               `json:"downloaded_at,omitempty"`
	DeliveryReason      string                  `json:"delivery_reason,omitempty"`
	ConnectorObservedAt time.Time               `json:"connector_observed_at,omitempty"`
	ConnectorExpiresAt  time.Time               `json:"connector_expires_at,omitempty"`
	ReportVersion       int                     `json:"report_version,omitempty"`
	ObservedAt          time.Time               `json:"observed_at,omitempty"`
	CheckInSentAt       time.Time               `json:"-"`
	Downloaded          *contract.StageIdentity `json:"downloaded,omitempty"`
	NodeID              string                  `json:"node_id"`
	CredentialVersion   int64                   `json:"credential_version"`
	Component           string                  `json:"component"`
	Generation          int64                   `json:"generation"`
	BundleSHA256        string                  `json:"bundle_sha256,omitempty"`
	ConfigDigest        string                  `json:"config_digest,omitempty"`
	K3sVersion          string                  `json:"k3s_version,omitempty"`
	HostUpgradeHash     string                  `json:"host_upgrade_hash,omitempty"`
	ProviderVersion     int64                   `json:"provider_version,omitempty"`
	TokenGeneration     int64                   `json:"token_generation,omitempty"`
	Ready               bool                    `json:"ready"`
	Drained             bool                    `json:"drained"`
	HTTPS               bool                    `json:"https"`
	ConnectorAbsent     bool                    `json:"connector_absent"`
	Reason              string                  `json:"reason,omitempty"`
	BundleFormat        int                     `json:"bundle_format,omitempty"`
	AppsError           string                  `json:"apps_error,omitempty"`
	AppsErrorDigest     string                  `json:"apps_error_bundle_digest,omitempty"`
	Sequence            uint64                  `json:"sequence,omitempty"`
	Evidence            *contract.Evidence      `json:"evidence,omitempty"`
	Apps                *contract.AppStatus     `json:"apps,omitempty"`
}
