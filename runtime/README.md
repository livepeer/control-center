# Livepeer host bootstrap

The installer prepares a single-node Debian or Ubuntu amd64 systemd host with
K3s, gVisor, Flux, Runtime and a Livepeer Node orchestrator in offchain mode.
Control Center assigns apps to isolated Pods. Node handles sessions, capacity
and proxying. Managed ingress provides external access. See the
[machine tunnel guide](../docs/machine-tunnels.md) for ingress setup and recovery.

## Prerequisites

Use Debian 12+ or Ubuntu 22.04+ with at least 2 CPUs, 4 GiB RAM, 10 GiB free,
Linux 5.4+, enabled cgroups and namespaces, and no active swap. The output of
`hostname` must be at most 63 bytes. The host and Pods need HTTPS access to the
Control Center API, GitHub releases and configured image registries.

Install the host packages first.

```sh
sudo apt-get update
sudo apt-get install -y ca-certificates openssl curl jq tar bzip2 gzip coreutils \
  gawk iproute2 kmod procps util-linux systemd nftables diffutils findutils
```

The installer checks kernel modules, ports and routes, including the fixed
`10.42.0.0/16` Pod, `10.43.0.0/16` Service and `10.44.0.0/16` gVisor
networks. It requires nftables support and `CAP_NET_ADMIN`, and stops on a
conflicting Kubernetes installation. Existing host firewall policies still apply.

## Enrollment and desired configuration

Sign in to Control Center and copy the enrollment command. Run it as root after
preparing the host. The POSIX loader downloads and verifies a versioned bundle
before invoking the Bash installer.

```sh
set +x
curl -fsSL https://controlcenter.livepeer.live/bootstrap.sh | LIVEPEER_ENROLLMENT_TOKEN='<TOKEN>' sh -s --
```

For a non-root shell, pass the token on the sudo side of the pipe.

```sh
set +x
curl -fsSL https://controlcenter.livepeer.live/bootstrap.sh |
  LIVEPEER_ENROLLMENT_TOKEN='<TOKEN>' sudo --preserve-env=LIVEPEER_ENROLLMENT_TOKEN sh -s --
```

The one-hour enrollment command can enroll multiple machines. The installer saves
service credentials in owner-only files and uses them for reruns. See [operator
secrets](../docs/operator-secrets.md#enroll-a-runtime) for managed identity
setup and recovery. Runtime polls Control Center every minute and delivers the
last valid configuration to Flux.

The default installation root is `/opt/livepeer`. To choose another root on
first enrollment, add `--install-dir /srv/livepeer` after `sh -s --` and reuse
the same path on reruns. Choose a new or empty directory whose path and
ancestors are owned by root, with write access restricted to root. Use an
absolute path containing letters, digits, `_`, `.`, `-` and `/`, without
symlinks, repeated or trailing slashes, or `.` and `..` path components.

`--check-only` checks host eligibility before enrollment.

```sh
# Run as root, or place sudo before sh.
curl -fsSL https://controlcenter.livepeer.live/bootstrap.sh | sh -s -- --check-only
```

### API and image overrides

The default API is `https://controlcenter-api.livepeer.live` and the bundle
provides a digest-pinned Runtime image. Set these variables for a custom API or
image before enrollment.

```sh
export LIVEPEER_API_URL='https://your-control-center-api.example'
export LIVEPEER_RUNTIME_IMAGE='your-registry/livepeer-runtime@sha256:<published-digest>'
```

The API URL must match the backend `PublicAPIURL` and be reachable from the
host and Pods. With sudo, add exported override names to `--preserve-env`, for
example `--preserve-env=LIVEPEER_ENROLLMENT_TOKEN,LIVEPEER_API_URL,LIVEPEER_RUNTIME_IMAGE`.
Image selection uses the explicit override, then the saved image, then the
bundle default. Reruns retain the saved selection and print a notice when this
release ships a different image. Add `--upgrade-runtime` to switch to the
release's image instead. The explicit override still wins. An invalid explicit
or saved image causes installation to fail.

### Checked download for automation

A shell pipeline reports the last command's status, so automation should check
the initial loader download separately. The loader then checks its bundle and
returns the installer status.

```sh
(
  set +x
  set -eu
  umask 077
  loader_dir=$(mktemp -d)
  trap 'rm -rf -- "$loader_dir"' 0
  curl -fsSL https://controlcenter.livepeer.live/bootstrap.sh -o "$loader_dir/bootstrap.sh"
  LIVEPEER_ENROLLMENT_TOKEN='<TOKEN>' sh "$loader_dir/bootstrap.sh"
)
```

## System workload delivery

Runtime delivers management and app workloads separately, allowing management
updates during app reconciliation failures. Node reports its applied revision
and workload status. See the [app lifecycle contract](../docs/app-registry.md#runtime-delivery-drain-and-removal)
and [machine status guide](../docs/machine-status.md).

## Credential refresh and re-enrollment

To refresh credentials, the host administrator uses a fresh owner enrollment
command with the original HTTPS API origin and installation root.
For a custom deployment, export the
original `LIVEPEER_API_URL` first. Run bootstrap as root or use sudo as shown
for enrollment.

```sh
set +x
curl -fsSL https://controlcenter.livepeer.live/bootstrap.sh |
  LIVEPEER_ENROLLMENT_TOKEN='<FRESH_TOKEN>' sh -s -- --refresh-credentials --install-dir /opt/livepeer
```

If interrupted, repeat with a fresh token. Refresh retains the enrollment and
tunnel identity.

After the backend removes an enrollment and confirms app cleanup, the host
administrator can use
`--reenroll` with a fresh owner token, the original API override for custom
deployments, and the same root to create a new enrollment while retaining local
data.

```sh
set +x
curl -fsSL https://controlcenter.livepeer.live/bootstrap.sh |
  LIVEPEER_ENROLLMENT_TOKEN='<FRESH_TOKEN>' sh -s -- --reenroll --install-dir /opt/livepeer
```

Forced removal stops Node and preserves its database. Keep the Control Center
API reachable so Runtime can fetch its terminal bundle, report app cleanup, and
acknowledge removal. Public Trickle is unsupported.

## Host operation and recovery

The following maintenance and recovery steps are for the host administrator.

The installation root contains `credentials/`, `state/`, K3s data in `k3s/`,
persistent data in `volumes/`, configuration, binaries and logs. Host integration
also uses systemd units, runtime sockets, network interfaces and firewall rules.
Arrange rotation for `logs/bootstrap.log` and `logs/k3s.log`.

`livepeer-firewall.service` protects cluster management ports and networks.
Reload it after host network changes or a global nftables ruleset flush. Keep
installation credentials private.

To resume an interrupted installation, rerun with the same installation root
and API override. Saved credentials are reused. Provide a fresh enrollment token
if registration has not completed.

Back up `credentials/`, K3s state and persistent volumes, including
`volumes/app-reconciler/`. Quiesce workloads and take a consistent snapshot
before manual host maintenance or a rollback. Restore matching binaries, database,
credentials, configuration and recorded version together. If cluster data
exists but `state/k3s-version` is missing, restore that record or a full backup
before repair. Missing or corrupt App Reconciler state requires a consistent
backup. `state_recovery_failed` stops app actions until recovery.
A stopped managed cluster can retain its Flannel UDP socket. Repair recognizes
it only when the saved release and generated host configuration still verify.

To uninstall, suspend reconciliation, drain workloads and detach storage. Disable
and stop K3s, terminate this installation's remaining processes and unmount its
kubelet mounts. Remove its systemd links and reload systemd. Keep the firewall
until cluster listeners are gone, then disable and stop it and remove only
`table inet livepeer_bootstrap`.
Retain the installation root until deciding how to handle data and backups.

## GPU support

The host administrator can prepare a host's NVIDIA GPUs for apps by turning GPU
support on. Control Center then assigns apps that use GPUs to it; see
[GPU capacity](../docs/app-registry.md#gpu-capacity).

Only a machine with a single NVIDIA L4 was tested. Machines with more than one
GPU are untested, and so are consumer cards (GeForce). NVIDIA also limits those to
[12 video encoding sessions](https://docs.nvidia.com/video-technologies/video-codec-sdk/13.1/nvenc-application-note/index.html)
on a whole machine, which all its apps and cards share. See
[what was not covered](../docs/gpu-validation.md#not-covered).

Apps run in gVisor, whose GPU support accepts only the NVIDIA driver versions
listed for its release in
[`gvisor/nvidia-drivers.json`](gvisor/nvidia-drivers.json). Before turning it
on, install a listed driver with its NVENC and NVDEC libraries. On Ubuntu, for
example:

```sh
sudo ubuntu-drivers install --gpgpu nvidia:580-server
sudo apt-get install -y nvidia-utils-580-server libnvidia-encode-580-server libnvidia-decode-580-server dbus
```

`dbus`, which only minimal installations lack, lets the installer run
`nvidia-smi` through systemd to read the GPU's name for discovery.

Hold the driver's packages, including its kernel module packages, so that
unattended upgrades do not change the driver: list them with
`dpkg -l '*nvidia*'` and hold each with `apt-mark hold`.

To change the driver later, such as when the machine status page says that
gVisor does not support it:

1. Pick a version that the page lists as supported. Some listed versions exist
   only for ARM64, so check that your distribution offers it.
2. Release the held packages with `apt-mark unhold`, install that version with
   its NVENC and NVDEC libraries, and hold them again.
3. Reboot. Until then the libraries do not match the loaded kernel module, and
   Control Center still sees the old version.
4. Check the host with `--check-only --gpu`, which changes nothing. A full
   bootstrap run makes Control Center repeat the host update, which drains the
   machine; it is needed only if the host stopped offering GPUs, which
   `--status` shows.

Reboot, then check the host with `--check-only --gpu`. Add `--gpu` to the
enrollment command, or rerun bootstrap on an enrolled host with `--gpu`; a rerun
needs no enrollment token. Reruns and host updates keep the choice. `--no-gpu`
turns it off; stop GPU apps first, because it refuses to remove the GPU handlers
while GPU Pods run. GPU sandboxes can outlive their Pods and a stopped K3s, so
it also refuses while any still run; stop those processes or reboot first.
`--status` shows whether GPU support is on and offered to Control Center.

```sh
curl -fsSL https://controlcenter.livepeer.live/bootstrap.sh | sudo sh -s -- --gpu
```

The checks require:

- the NVIDIA kernel module loaded, with GPUs using it and libraries
  (`libcuda`, `libnvidia-ml`, `libnvidia-encode`, `libnvcuvid`) of the same
  version, so a driver update takes effect only after a reboot;
- that version on the gVisor list;
- `nvidia-uvm` loaded, with `/dev/nvidiactl`, `/dev/nvidia-uvm` and a
  `/dev/nvidiaN` node for each GPU;
- 40 GiB of free disk for GPU app images when GPU support is turned on, and
  `dpkg-deb`.

Runtime needs none of NVIDIA's container toolkit packages. If
`nvidia-container-runtime` is installed, K3s adds an `nvidia` handler that runs
Pods outside gVisor, so the check warns about it.

Once the GPU handlers are in place, a failed GPU check is a warning, so reruns
and credential refreshes still work. An installation run then withdraws the
`gpu` host feature until a later one passes the check. A run with `--gpu`, or
the run that turns GPU support on, checks strictly: if the check fails, it
withdraws the feature and stops. `--check-only` changes nothing.

With GPU support on, bootstrap installs `bin/nvidia-cdi-hook` from NVIDIA's
container toolkit release, checked against a pinned SHA-256. It adds two runsc
handlers that share the gVisor network: `runsc-gpu` allows the `compute` and
`utility` driver capabilities, and `runsc-gpu-video` adds `video` for NVENC and
NVDEC. Adding or removing the handlers restarts K3s. Bootstrap then records the
`gpu` host feature for Control Center; `--no-gpu` withdraws it first. Host
updates refresh the hook and the handlers' runsc settings, but only bootstrap
adds or removes the handlers.

For hosts with the `gpu` feature, Control Center delivers the `livepeer-gpu`
Flux Kustomization with NVIDIA's device plugin, which the host pulls from
`nvcr.io`. The plugin runs privileged with the host's root read-only, so that
it can read the GPUs, and has no network or Kubernetes API access. It writes
CDI specs to `/var/run/cdi` that run `bin/nvidia-cdi-hook`. When the host
withdraws the feature, Control Center removes the plugin; running Pods keep
their GPUs.

Every host has the `gvisor-gpu` and `gvisor-gpu-video` runtime classes, with or
without GPUs. Kubernetes rejects a Pod whose runtime class is missing, and one
Flux Kustomization applies all of a host's app Pods, so a missing class could
also hold up its CPU apps. App Reconciler starts a GPU app only while enough
GPUs are allocatable, and otherwise reports `gpu_unavailable` for it. While a
host has fewer GPUs than its apps need, such as after one failed, healthy GPU
apps keep theirs: App Reconciler does not restart them for a changed secret or
a rolling replacement until there are enough, and reports `gpu_unavailable`.

Bootstrap then waits up to 10 minutes for the device plugin to register the
GPUs, and runs its GPU smoke test: `nvidia-smi` on one GPU under each GPU
runtime class, unprivileged, as an app runs. It records the outcome in
`logs/gpu-smoke.log`, and `--status` shows it. The test is skipped with a
warning, and the host keeps offering GPUs, when:

- the plugin has not been delivered or started in time;
- the test Pod cannot be scheduled, such as when apps hold every GPU;
- the Kubernetes API fails.

Rerun bootstrap later to run it. A failed test withdraws the `gpu` feature;
a run that checks strictly then stops, and other runs warn. CPU apps keep
running either way. After a failure, plain reruns no longer offer GPUs; rerun
with `--gpu` once the cause is fixed.

Host updates repeat the test while apps are stopped, since they can replace
gVisor, and finish whatever its outcome. They skip it when the new gVisor
release does not support the driver, or when Kubernetes has no GPU to allocate
after 2 minutes.

Bootstrap and host updates also record the GPU's name and memory, as the host's
`nvidia-smi` prints them, in the node annotation `livepeer.io/gpu-model`, from
which discovery lists GPU apps. A host with several GPU models gets none. After
replacing the GPUs with another model, rerun bootstrap; until then discovery
lists the old one.

Bootstrap records whether GPU support is off, offered or withdrawn, why it was
withdrawn, and the last smoke test in `volumes/installed-software/gpu.json`,
and Runtime reports it with the GPUs that the device plugin registered. The
machine status page says whether apps can use the GPUs, and why not; see
[reading the GPU inventory](../docs/machine-status.md#read-the-gpu-inventory).
If the machine later reports an NVIDIA driver that its gVisor release does not
support, such as after a driver update and reboot, Control Center stops
delivering the GPU device plugin until it reports a supported driver. It checks
only machines on the gVisor release it installs; a machine still on another
release keeps its GPU workloads.

## Updates and telemetry

Control Center maintains enrolled hosts and delivers managed workload updates.
Host updates drain app workloads before applying changes and resume admission
once the host update is verified. A release that changes the Runtime image can
trigger a drain and repeat host update work even when dependency versions have
not changed. App workloads restart during the update. If an update or Runtime
fails, view status in Control Center. See the
[machine status guide](../docs/machine-status.md).

Control Center collects machine metrics and logs when telemetry is enabled. See
[machine telemetry](../docs/telemetry.md). To add telemetry support to a host that
lacks it, the host administrator can rerun bootstrap with `--upgrade-runtime`.

```sh
curl -fsSL https://controlcenter.livepeer.live/bootstrap.sh | sudo sh -s -- --upgrade-runtime
```

Use the original `--install-dir` and API override if the installation uses them.
Telemetry buffers data locally while Control Center is unreachable. Re-enrollment
discards the previous enrollment's telemetry buffers.

## Verification

On Linux, run `bash tests/run.sh` from `runtime/` and `go test -race ./runtime/...`
from the repository root. See the [remote-test guide](../docs/development.md#remote-runtime-tests)
for dependencies, remote execution and cleanup.

Bootstrap and host updates must pass the gVisor smoke test, recorded in
`logs/gvisor-smoke.log`. From a gVisor Pod, it requests `/healthz` of the
enrolled API and checks the certificate. gVisor Pods resolve names with
`1.1.1.1` and reach only public addresses on TCP `443`. Public DNS must answer,
as apps depend on it, but it need not have the API's name: the test then uses
the address that the host finds. For an API over HTTP, on another port, or at an
address that is private or on one of the host's own networks, the test requests
`https://example.com/` instead.
On GPU hosts, the GPU smoke test is recorded in `logs/gpu-smoke.log`.

See the [end-to-end harness](../docs/development.md#end-to-end-tests) for host and fleet checks.
