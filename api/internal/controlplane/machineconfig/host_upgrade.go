package machineconfig

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"github.com/livepeer/control-center/runtime/contract"
)

const hostReceiptTimeLayout = "2006-01-02T15:04:05.000000000Z"

const k3sUpgradeCommand = `expected=$1/bin/k3s
shift
. /bin/upgrade.sh
exec 9>>/host/run/lock/livepeer-bootstrap.lock
chroot /host /usr/bin/flock -n 9 || fatal 'another Livepeer bootstrap is running'
get_k3s_process_info
if [ "$K3S_BIN_PATH" != "$expected" ] ||
  ! grep -Eq '/livepeer-k3s\.service(/|$)' "/host/proc/$K3S_PID/cgroup"; then
  fatal 'unexpected K3s service or binary'
fi
# A matching binary exits the upstream replacement early.
(replace_binary)
kill_k3s_process`

func hostRepairAfter(m Desired) string {
	release, at, _ := strings.Cut(m.State.HostRepairKey, "@")
	if strings.HasSuffix(m.RuntimeImage, "@sha256:"+release) {
		return at
	}
	return ""
}

func hostReceiptKey(m Desired, software []contract.SoftwareIdentity, component string) string {
	_, release, _ := strings.Cut(m.RuntimeImage, "@sha256:")
	for _, item := range software {
		if item.Component == component &&
			item.Scope == "installed" &&
			item.Version == release &&
			item.RecordedAt != nil &&
			!item.RecordedAt.IsZero() {
			return release + "@" + item.RecordedAt.UTC().Format(hostReceiptTimeLayout)
		}
	}
	return ""
}

func hostRepairKey(m Desired, report Report) string {
	_, release, _ := strings.Cut(m.RuntimeImage, "@sha256:")
	key := hostReceiptKey(m, report.Software, "host-components-repair")
	missing := slices.ContainsFunc(report.Software, func(item contract.SoftwareIdentity) bool {
		if item.Scope != "installed" {
			return false
		}
		switch item.Component {
		case "host-components-missing":
			return true
		case "host-components", "host-components-repair":
			return item.Version != release
		default:
			return false
		}
	})
	if (key != "" || missing) && strings.HasPrefix(m.State.HostReceiptKey, release+"@") {
		key = max(key, m.State.HostReceiptKey)
	}
	if missing &&
		report.HostUpgradeHash == upgradeCompletionHash(hostJobVersion(m)) &&
		!report.ObservedAt.IsZero() {
		cutoff := report.ObservedAt.UTC().Format(hostReceiptTimeLayout)
		key = max(key, release+"@"+cutoff)
	}
	_, at, _ := strings.Cut(key, "@")
	if at > hostRepairAfter(m) {
		return key
	}
	return ""
}

func acceptedHostReceipt(m Desired, software []contract.SoftwareIdentity, cached string) string {
	key := hostReceiptKey(m, software, "host-components")
	if key == "" && cached != "" {
		hasHostObservation := slices.ContainsFunc(software, func(item contract.SoftwareIdentity) bool {
			return item.Scope == "installed" &&
				(item.Component == "host-components" ||
					item.Component == "host-components-missing" ||
					item.Component == "host-components-repair")
		})
		if !hasHostObservation {
			key = cached
		}
	}
	release, at, _ := strings.Cut(key, "@")
	if m.HostUpgrade && at > hostRepairAfter(m) && strings.HasSuffix(m.RuntimeImage, "@sha256:"+release) {
		return key
	}
	return ""
}

// hostInvalidated reports whether the host needs its components verified again:
// they are missing or changed, or belong to another release than the one last
// verified there, such as on a disk restored from a backup. The release that
// the machine should run says nothing here, since a machine can wait for it.
func hostInvalidated(software []contract.SoftwareIdentity, receiptKey string) bool {
	verified, _, _ := strings.Cut(receiptKey, "@")
	return slices.ContainsFunc(software, func(item contract.SoftwareIdentity) bool {
		if item.Scope != "installed" {
			return false
		}
		switch item.Component {
		case "host-components-missing", "host-components-repair":
			return true
		case "host-components":
			return verified != "" && item.Version != verified
		default:
			return false
		}
	})
}

func upgradeCompletionHash(version string) string {
	// SUC v0.21.0 hashes the normalized version followed by the service account.
	return fmt.Sprintf("%x", sha256.Sum224([]byte(strings.ReplaceAll(version, "+", "-")+"system-upgrade")))
}

func hostJobVersion(m Desired) string {
	_, release, _ := strings.Cut(m.RuntimeImage, "@sha256:")
	return fmt.Sprintf("%x", sha256.Sum224([]byte(release+" "+hostRepairAfter(m))))
}

func upgradePlan(m Desired) string {
	if m.State.HeldUpgradePlan != "" {
		return m.State.HeldUpgradePlan
	}
	template, _ := templates.ReadFile("templates/upgrade-plan/plan.yaml")
	plan := renderMachineTemplateWithoutDigest(string(template), m)
	if !m.HostUpgrade {
		return plan
	}
	// SUC hashes spec.version to select nodes once per release. The job and
	// receipt use the full Runtime image digest.
	k3sDependency := ""
	if m.K3sUpgrade {
		k3sDependency = fmt.Sprintf("\n      plan.upgrade.cattle.io/livepeer-k3s: '%s'", upgradeCompletionHash(m.K3sVersion))
		script := "      " + strings.ReplaceAll(k3sUpgradeCommand, "\n", "\n      ")
		plan += fmt.Sprintf(`    command:
    - /bin/sh
    - -ec
    args:
    - |-
%s
    - livepeer-k3s
    - %q
  prepare:
    image: %q
    securityContext:
      privileged: true
      runAsUser: 0
    command:
    - /usr/local/bin/livepeer-runtime
    - host-upgrade
    args:
    - %q
`, script, m.InstallDir, m.RuntimeImage, m.InstallDir)
	}
	return plan + fmt.Sprintf(`---
apiVersion: upgrade.cattle.io/v1
kind: Plan
metadata:
  name: livepeer-host-components
  namespace: system-upgrade
spec:
  concurrency: 1
  jobActiveDeadlineSecs: 3600
  version: '%s'
  serviceAccountName: system-upgrade
  nodeSelector:
    matchLabels:
      livepeer.io/node-id: '%s'%s
    matchExpressions:
    - key: node-role.kubernetes.io/control-plane
      operator: Exists
  upgrade:
    image: '%s'
    command:
    - /usr/local/bin/livepeer-runtime
    - host-upgrade
    args:
    - '%s'
    - '%s'
    - '%s'
    - '%s'
    - '%s'
    envs:
    - name: LIVEPEER_UPGRADE_JOB
      valueFrom:
        fieldRef:
          fieldPath: "metadata.labels['batch.kubernetes.io/job-name']"
    securityContext:
      privileged: true
      runAsUser: 0
`,
		hostJobVersion(m),
		m.NodeID, k3sDependency,
		m.RuntimeImage,
		m.InstallDir,
		m.NodeID,
		m.K3sVersion,
		m.RuntimeImage,
		hostRepairAfter(m),
	)
}
