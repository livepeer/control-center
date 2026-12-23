// Package contract contains the machine wire contract shared by delivery and Runtime.
package contract

import (
	"github.com/livepeer/control-center/runtime/onchain"
	"time"
)

const BundleFormat = 3

type Metadata struct {
	IngressVersion          int            `json:"ingress_version,omitempty"`
	IngressConfigDigest     string         `json:"ingress_config_digest,omitempty"`
	ManagedSecrets          bool           `json:"managed_secrets,omitempty"`
	SecretsEncryptionReady  bool           `json:"secrets_encryption_ready,omitempty"`
	SecretsProtocol         int            `json:"secrets_protocol,omitempty"`
	Onchain                 onchain.Config `json:"onchain"`
	OnchainCredentialsRef   string         `json:"onchain_credentials_ref,omitempty"`
	OnchainActive           bool           `json:"onchain_active"`
	NodeID                  string         `json:"node_id"`
	CredentialVersion       int64          `json:"credential_version"`
	Generation              int64          `json:"generation"`
	Terminal                bool           `json:"terminal"`
	TerminalCleanup         bool           `json:"terminal_cleanup,omitempty"`
	TerminalInputDigest     string         `json:"terminal_input_digest,omitempty"`
	DrainRequested          bool           `json:"drain_requested"`
	ConfigDigest            string         `json:"config_digest"`
	ServiceURL              string         `json:"service_url"`
	TunnelID                string         `json:"tunnel_id"`
	TokenGeneration         int64          `json:"credential_generation"`
	ProviderVersion         int64          `json:"provider_version"`
	APIURL                  string         `json:"api_url"`
	RunnerServiceURL        string         `json:"runner_service_url"`
	ProxyURLTemplate        string         `json:"proxy_url_template"`
	DiscoveryURL            string         `json:"discovery_url"`
	IngressDigest           string         `json:"ingress_digest"`
	AppsGeneration          int64          `json:"apps_generation,omitempty"`
	AppsDigest              string         `json:"apps_digest,omitempty"`
	ConnectorTokenRef       string         `json:"connector_token_ref"`
	BundleFormat            int            `json:"bundle_format,omitempty"`
	AppsPayloadDigest       string         `json:"apps_payload_digest,omitempty"`
	AppsError               string         `json:"apps_error,omitempty"`
	RequestedAppsGeneration int64          `json:"requested_apps_generation,omitempty"`
	DrainTarget             string         `json:"drain_target,omitempty"`
	DrainStartedAt          time.Time      `json:"drain_started_at,omitempty"`
	DrainDeadline           time.Time      `json:"drain_deadline,omitempty"`
	UpgradeDigest           string         `json:"upgrade_digest,omitempty"`
	// AppBudget says Control Center accepts apps.budget in status reports.
	// Older APIs refuse reports with unknown fields.
	AppBudget bool `json:"app_budget,omitempty"`
	// AppGPUs says Control Center accepts gpus in apps.budget.
	AppGPUs bool `json:"app_gpus,omitempty"`
	// MachineGPUs says Control Center accepts gpus in Runtime status reports.
	MachineGPUs bool `json:"machine_gpus,omitempty"`
	// MachineGPUSupport says Control Center accepts gpu_support in Runtime
	// status reports.
	MachineGPUSupport bool   `json:"machine_gpu_support,omitempty"`
	UpgradeVersion    string `json:"upgrade_version,omitempty"`
}

type Evidence struct {
	Target                string    `json:"target"`
	OwnerID               string    `json:"owner_id"`
	CredentialFingerprint string    `json:"credential_fingerprint"`
	WithdrawalID          string    `json:"withdrawal_id"`
	MutationSequence      *uint64   `json:"mutation_sequence"`
	ObservedAt            time.Time `json:"observed_at"`
	ExpiresAt             time.Time `json:"expires_at"`
	Kind                  string    `json:"kind"`
}

type InstanceStatus struct {
	RevisionID           string       `json:"revision_id"`
	Generation           int64        `json:"generation"`
	ActivationGeneration int64        `json:"activation_generation"`
	InstanceID           string       `json:"instance_id"`
	PodUID               string       `json:"pod_uid,omitempty"`
	AppID                string       `json:"app_id,omitempty"`
	Phase                string       `json:"phase"`
	Ready                bool         `json:"ready"`
	Registered           bool         `json:"registered"`
	Capacity             int          `json:"capacity"`
	Sessions             int          `json:"sessions"`
	Reason               string       `json:"reason,omitempty"`
	Deadline             time.Time    `json:"deadline,omitempty"`
	Forced               bool         `json:"forced,omitempty"`
	RemovalPublishedAt   time.Time    `json:"removal_published_at,omitempty"`
	TerminatedAt         time.Time    `json:"terminated_at,omitempty"`
	RunnerID             string       `json:"runner_id,omitempty"`
	WithdrawalID         string       `json:"withdrawal_id,omitempty"`
	DrainExpiredAt       time.Time    `json:"drain_expired_at,omitempty"`
	RegistrationGone     bool         `json:"registration_gone,omitempty"`
	NodeObservedAt       time.Time    `json:"node_observed_at,omitempty"`
	NodeExpiresAt        time.Time    `json:"node_expires_at,omitempty"`
	AdmissionExpiresAt   time.Time    `json:"admission_expires_at,omitzero"`
	AcceptedSequence     *uint64      `json:"accepted_sequence,omitempty"`
	StartupDeadline      time.Time    `json:"startup_deadline,omitempty"`
	Probe                *ProbeStatus `json:"probe,omitempty"`
	WorkloadReason       string       `json:"workload_reason,omitempty"`
}

const MaxStatusBytes = 128 << 10

// StageIdentity keeps an artifact's original intent independent of newer input.
// Generation zero means the source generation is unknown.
type StageIdentity struct {
	Generation     int64  `json:"generation"`
	AppsDigest     string `json:"apps_digest,omitempty"`
	ArtifactDigest string `json:"artifact_digest,omitempty"`
}

type ProbeStatus struct {
	ObservedAt time.Time `json:"observed_at"`
	DueAt      time.Time `json:"due_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Success    bool      `json:"success"`
	Failures   int       `json:"failures"`
	Started    bool      `json:"started"`
}

type AssignmentStatus struct {
	NodeExpiresAt        time.Time         `json:"node_expires_at,omitempty"`
	ProbeExpiresAt       time.Time         `json:"probe_expires_at,omitempty"`
	RevisionID           string            `json:"revision_id"`
	Generation           int64             `json:"generation"`
	ActivationGeneration int64             `json:"activation_generation"`
	Reason               string            `json:"reason,omitempty"`
	Instances            int               `json:"instances"`
	Ready                int               `json:"ready"`
	Registered           int               `json:"registered"`
	CleanupPending       int               `json:"cleanup_pending"`
	Admission            *ReplicaAdmission `json:"admission,omitempty"`
}

// ReplicaAdmission counts replicas with fresh health and matching Node-ready
// registration evidence. ExpiresAt is the earliest expiry in that set.
// LastExpiresAt is present when at least one replica expires later.
type ReplicaAdmission struct {
	Ready         int       `json:"ready"`
	ExpiresAt     time.Time `json:"expires_at,omitzero"`
	LastExpiresAt time.Time `json:"last_expires_at,omitzero"`
}

func (a *ReplicaAdmission) Add(expires time.Time) {
	a.Ready++
	if a.ExpiresAt.IsZero() {
		a.ExpiresAt = expires
		return
	}
	if expires.Before(a.ExpiresAt) {
		a.ExpiresAt, expires = expires, a.ExpiresAt
	}
	if expires.After(a.ExpiresAt) && expires.After(a.LastExpiresAt) {
		a.LastExpiresAt = expires
	}
}

type SecretRollout struct {
	Generation int64  `json:"generation"`
	Desired    string `json:"desired"`
	Applied    string `json:"applied,omitempty"`
	Reason     string `json:"reason,omitempty"`
}
type AppStatus struct {
	ManagedSecrets         bool                     `json:"managed_secrets,omitempty"`
	SecretsIdentityReady   bool                     `json:"secrets_identity_ready,omitempty"`
	SecretsEncryptionReady bool                     `json:"secrets_encryption_ready,omitempty"`
	SecretsProtocol        int                      `json:"secrets_protocol,omitempty"`
	SecretRollouts         map[string]SecretRollout `json:"secret_rollouts,omitempty"`
	Secrets                map[string]string        `json:"secret_versions,omitempty"`
	DesiredGeneration      int64                    `json:"desired_generation"`
	DesiredDigest          string                   `json:"desired_digest,omitempty"`
	StagedDigest           string                   `json:"staged_digest,omitempty"`
	PublishedDigest        string                   `json:"published_digest,omitempty"`
	AppliedDigest          string                   `json:"applied_digest,omitempty"`
	Reason                 string                   `json:"reason,omitempty"`
	Instances              []InstanceStatus         `json:"instances"`
	OwnerRecreatedAt       time.Time                `json:"owner_recreated_at,omitempty"`
	Staged                 *StageIdentity           `json:"staged,omitempty"`
	Published              *StageIdentity           `json:"published,omitempty"`
	Applied                *StageIdentity           `json:"applied,omitempty"`
	Assignments            []AssignmentStatus       `json:"assignments,omitempty"`
	InstancesTotal         int                      `json:"instances_total,omitempty"`
	InstancesOmitted       int                      `json:"instances_omitted,omitempty"`
	// Budget is what App Reconciler lets app instances' resource limits use
	// on this node: its allocatable resources less the management reservation.
	// It is absent when the node could not be read.
	Budget *Resources `json:"budget,omitempty"`
}

// Resources are CPU millicores and memory and ephemeral storage bytes.
type Resources struct {
	CPU     int64 `json:"cpu_millicores"`
	Memory  int64 `json:"memory_bytes"`
	Storage int64 `json:"ephemeral_storage_bytes"`
	// GPUs is how many NVIDIA GPUs Kubernetes can allocate, zero on a machine
	// without any. A Runtime that reports it can run apps that use GPUs; an
	// older one does not, and stops applying app changes when it is sent one.
	GPUs *int64 `json:"gpus,omitempty"`
}

// Scope distinguishes live observations from facts recorded during installation.
type SoftwareIdentity struct {
	Component   string     `json:"component"`
	Scope       string     `json:"scope"`
	Version     string     `json:"version,omitempty"`
	Commit      string     `json:"commit,omitempty"`
	ImageID     string     `json:"image_id,omitempty"`
	PodUID      string     `json:"pod_uid,omitempty"`
	ContainerID string     `json:"container_id,omitempty"`
	RecordedAt  *time.Time `json:"recorded_at,omitempty"`
}
