package machineconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/livepeer/control-center/runtime/contract"
	"regexp"
	"strings"
	"time"
)

func routeEnabled(m Desired) bool {
	return !m.Terminal && m.Exposure != nil && m.Exposure.IngressDigest != "" && (m.State.Lifecycle == "active" || m.State.Lifecycle == "draining")
}
func workloadEndpoints(m Desired) (service, proxy string) {
	if routeEnabled(m) {
		return m.Exposure.ServiceURL, m.Exposure.ProxyURLTemplate
	}
	return PrivateOrchestrator, ""
}

func sameWorkloadEndpoints(heldManifest string, desired Desired) bool {
	service, proxy := workloadEndpoints(desired)
	// Read the endpoints from the held orchestrator ConfigMap. The bundle's
	// Runtime metadata can already describe routes the held workload has not applied.
	return strings.Contains(heldManifest, fmt.Sprintf("\n    ServiceURL = %q\n", service)) &&
		strings.Contains(heldManifest, fmt.Sprintf("\n    ProxyURLTemplate = %q\n", proxy))
}

var (
	manifestCredential = regexp.MustCompile(`(?m)^\s*livepeer\.io/credential-version:\s*['"]?(\d+)`)
	manifestServiceURL = regexp.MustCompile(`(?m)^\s*ServiceURL\s*=\s*"([^"]*)"`)
	manifestProxyURL   = regexp.MustCompile(`(?m)^\s*ProxyURLTemplate\s*=\s*"([^"]*)"`)
)

// changedForMachine reports whether the machine's own credential or addresses
// differ from those in its published manifest. An earlier release rendered that
// manifest, so a value that cannot be found there says nothing: taking it for a
// change would let every machine past a staged rollout at once. The bundle's
// metadata can already name values that the workload has not applied.
func changedForMachine(manifest string, desired Desired) bool {
	service, proxy := workloadEndpoints(desired)
	for _, value := range []struct {
		pattern *regexp.Regexp
		want    string
	}{
		{manifestCredential, fmt.Sprint(desired.CredentialVersion)},
		{manifestServiceURL, service},
		{manifestProxyURL, proxy},
	} {
		if found := value.pattern.FindStringSubmatch(manifest); found != nil && found[1] != value.want {
			return true
		}
	}
	return false
}

func templateValues(m Desired) *strings.Replacer {
	service, proxy := workloadEndpoints(m)
	mode := "https"
	if strings.HasPrefix(m.ControlAPIURL, "http://") {
		mode = "development-http"
	}
	upgradeSelector := "livepeer.io/allow-upgrade: 'true'"
	upgradeImage := "rancher/k3s-upgrade"
	upgradeGuard := ""
	if m.K3sUpgrade {
		upgradeSelector = fmt.Sprintf("livepeer.io/node-id: '%s'", m.NodeID)
		if m.K3sUpgradeImage != "" {
			upgradeImage = m.K3sUpgradeImage
		}
	} else if m.K3sUpgradeImage != "" {
		upgradeSelector = fmt.Sprintf("livepeer.io/node-id: '%s'", m.NodeID)
		upgradeGuard = "\n    - {key: livepeer.io/node-id, operator: DoesNotExist}"
	}
	return strings.NewReplacer(
		"@RUNTIME_IMAGE@", m.RuntimeImage,
		"@CONTROL_TRANSPORT@", mode,
		"@NODE_ID@", m.NodeID,
		"@MANAGEMENT_CREDENTIAL_VERSION@", fmt.Sprint(m.CredentialVersion),
		"@INSTALL_DIR@", m.InstallDir,
		"@K3S_VERSION@", m.K3sVersion,
		"@K3S_UPGRADE_SELECTOR@", upgradeSelector,
		"@K3S_UPGRADE_IMAGE@", upgradeImage,
		"@K3S_UPGRADE_GUARD@", upgradeGuard,
		"@SERVICE_URL@", service,
		"@PROXY_URL_TEMPLATE@", proxy,
	)
}
func Digest(m Desired) string {
	b, _ := templates.ReadFile("templates/system/node/orchestrator.yaml")
	manifest := specializeNode(templateValues(m).Replace(string(b)), m)
	if m.State.HeldOrchestrator != "" {
		manifest = m.State.HeldOrchestrator
	}
	manifest = regexp.MustCompile(`livepeer.io/config-sha256: '[^']*'`).ReplaceAllString(manifest, "livepeer.io/config-sha256: '@ORCHESTRATOR_DIGEST@'")
	h := sha256.Sum256([]byte(manifest + "\n" + upgradePlan(m)))
	return hex.EncodeToString(h[:])
}
func upgradeVersion(m Desired) string {
	match := regexp.MustCompile(`(?m)^  version: '([^']+)'$`).FindStringSubmatch(upgradePlan(m))
	if len(match) != 2 {
		return ""
	}
	return match[1]
}
func nodeDrainTimeout(timeout *time.Duration) time.Duration {
	if timeout == nil {
		return 12 * time.Hour
	}
	return *timeout
}
func specializeNode(raw string, m Desired) string {
	raw = specializeOnchain(raw, m)
	raw = strings.ReplaceAll(raw, "@NODE_DRAIN_TIMEOUT@", nodeDrainTimeout(m.NodeDrainTimeout).String())
	if m.NodeImage != "" {
		raw = regexp.MustCompile(`(?m)^        image: ghcr.io/livepeer/node:[^\n]+`).ReplaceAllString(raw, "        image: "+m.NodeImage)
	}
	return raw
}
func renderMachineTemplateWithoutDigest(raw string, m Desired) string {
	return specializeNode(templateValues(m).Replace(raw), m)
}
func renderMachineTemplate(raw string, m Desired) string {
	return strings.ReplaceAll(renderMachineTemplateWithoutDigest(raw, m), "@ORCHESTRATOR_DIGEST@", Digest(m))
}

type Runtime = contract.Metadata

func DesiredRuntime(m Desired) Runtime {
	d := Runtime{NodeID: m.NodeID, CredentialVersion: m.CredentialVersion, Generation: 1, Terminal: m.Terminal, ConfigDigest: Digest(m), ServiceURL: PrivateOrchestrator, APIURL: m.ControlAPIURL}
	d.IngressConfigDigest = m.IngressConfigDigest()
	d.ManagedSecrets = m.ManagedSecrets
	d.SecretsEncryptionReady = m.SecretsEncryptionReady
	if m.ManagedSecrets {
		d.SecretsProtocol = 1
	}
	d.Onchain = effectiveOnchain(m)
	hostPending := m.HostUpgrade && m.HostReceiptKey == ""
	if m.State.HeldUpgradePlan != "" {
		hostPending = m.State.HeldDrainRequested
	}
	d.DrainRequested = m.State.DrainRequested || hostPending
	d.OnchainActive = !m.Terminal &&
		!d.DrainRequested &&
		m.State.ApplyingConfigDigest == "" &&
		(!d.Onchain.Onchain() || (m.OnchainReady && m.State.ApprovedConfigDigest == d.ConfigDigest))
	if d.Onchain.Onchain() && !m.Terminal {
		d.OnchainCredentialsRef = "/v1/nodes/" + m.NodeID + "/onchain/credentials"
	}
	d.RunnerServiceURL = PrivateOrchestrator
	d.AppBudget = true
	d.AppGPUs = true
	d.MachineGPUs = true
	d.MachineGPUSupport = true
	d.Generation = max(m.State.Generation, 1)
	d.BundleFormat = contract.BundleFormat
	d.UpgradeVersion = upgradeVersion(m)
	d.AppsError = m.AppsError
	d.RequestedAppsGeneration = m.RequestedAppsGeneration
	d.DrainStartedAt = m.State.DrainStartedAt
	if m.State.DrainRequested {
		d.DrainTarget = DrainTarget(m.NodeID, m.State)
		if !m.State.DrainStartedAt.IsZero() {
			d.DrainDeadline = m.State.DrainStartedAt.Add(m.DrainTimeout)
		}
	}
	if routeEnabled(m) {
		r := m.Exposure
		d.IngressVersion = r.IngressVersion
		d.ServiceURL = r.ServiceURL
		d.TunnelID = r.TunnelID
		d.TokenGeneration = r.CredentialGeneration
		d.ProviderVersion = r.ProviderVersion
		d.ProxyURLTemplate = r.ProxyURLTemplate
		d.DiscoveryURL = r.DiscoveryURL
		d.IngressDigest = r.IngressDigest
		d.ConnectorTokenRef = "/v1/nodes/" + m.NodeID + "/tunnel/connector-token"
	}
	return d
}
func addRoutingBundle(files map[string][]byte, m Desired) error {
	if !m.Terminal && m.State.HeldOrchestrator != "" {
		files["system/node/orchestrator.yaml"] = []byte(m.State.HeldOrchestrator)
	}
	if m.Terminal {
		docs := strings.Split(string(files["system/node/orchestrator.yaml"]), "\n---\n")
		if len(docs) < 3 {
			return fmt.Errorf("missing retained orchestrator storage")
		}
		files["system/node/orchestrator.yaml"] = []byte(strings.Join(docs[:3], "\n---\n") + "\n")
		files["upgrade-plan/kustomization.yaml"] = []byte("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: []\n")
		delete(files, "upgrade-plan/plan.yaml")
		return nil
	}
	if !routeEnabled(m) {
		return nil
	}
	if !ValidConnectorImage(m.Connector.Image) {
		return fmt.Errorf("connector image is not pinned")
	}
	files["system/connector/tunnel.yaml"] = []byte(managedTunnelManifest(m))
	files["system/connector/network.yaml"] = []byte(tunnelNetwork(m))
	return nil
}
