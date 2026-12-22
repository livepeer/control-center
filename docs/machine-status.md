# Machine and app status

The machine and app status view shows whether an enrolled machine and its assigned apps are ready to receive work and where rollout, startup, registration, or cleanup got stuck.

Open **View status** on your machine or **Runtime status** in **Administration → Machine fleet**. Only the enrollment owner and administrators can read status. Catalog access and assignment changes require an administrator. Retired enrollments stay visible until cleanup acknowledgement. Replacement enrollments have separate diagnostics. The machine's metrics and logs follow its status; see [operator views](telemetry.md#operator-views).

## Read work readiness

Machine lists and **Work readiness** share identical criteria. Fleet polls make one HTTP request, and detailed status fetches for the selected machine only.

| Badge | Criteria |
| --- | --- |
| **Green** — Ready to receive work | Node is ready, including onchain admission when configured. All active assignments have fresh health evidence and Node confirms that the requested replicas are ready. Managed tunnels need verified ingress and a ready connector. When enabled, discovery must show a current admitted replica. |
| **Amber** — Pending, partially ready, or unverified | Evidence is missing or expired, rollout is in progress, or only some replicas are ready. Older Runtime reports can show health or registration while admission remains pending. |
| **Amber** — Offline since … | The Runtime has sent no report within `TunnelStatusTTL` (default `2m`). The time is its last report. Readiness stays unverified until reports resume. |
| **Red** — Not ready or not accepting work | Confirmed blocker, no active assignments, or enrollment draining or retired. |

| Evidence | Establishes |
| --- | --- |
| Applied receipt | Resource reconciliation done (app health separate) |
| Configured health | Local HTTP/TCP check result, threshold, and startup deadline |
| Registered | Node confirmed runner and app within observation window |
| Discovery | Fleet inventory held exact public endpoint and version at snapshot |

Work readiness reflects control-plane evidence only (verify client sessions separately). Reports expire after `TunnelStatusTTL` (default `2m`), while probes, Node/connector observations, and discovery snapshots track independent deadlines.

Only fresh discovery matching current source and credentials verifies membership. Reports list up to `128` instances and flag omissions.

## Read the GPU inventory

**GPUs** lists the NVIDIA display and 3D controllers that Runtime finds on the
host's PCI bus, up to 16, with a count of any others. For each GPU it shows the
PCI address and the kernel driver bound to it. When the NVIDIA driver is loaded,
it shows the driver version, and for GPUs bound to it, the model and the GPU
UUID once the driver has read it. Runtime reads sysfs and
`/proc/driver/nvidia`, which an unprivileged management Pod can read, so it
needs no extra privileges or host mounts. GPUs, kernel drivers and the driver
version come from sysfs on each report. The driver's `/proc` files take driver
locks, and some drivers wake the GPU to answer them, so Runtime reads a GPU's
model and UUID there without delaying the report: when the GPU appears or is
bound to the NVIDIA driver again, when the NVIDIA driver changes, then while
the UUID is still missing, at intervals doubling from 10 minutes up to about 21
hours. They
normally appear by the next report. SR-IOV virtual functions
are not listed.

| Shown | Meaning |
| --- | --- |
| None detected | No NVIDIA GPU on the PCI bus. |
| NVIDIA driver not loaded | GPUs are present, but the NVIDIA kernel module is not loaded. |
| Driver version unknown | The NVIDIA driver is bound, but its version could not be read. |
| Kernel driver | What each GPU is bound to: NVIDIA, another driver such as `nouveau` or `vfio-pci`, or none. |
| Unnamed NVIDIA device | The GPU is not bound to the NVIDIA driver, Runtime has not read the model yet, or the driver's model table does not name this board. The PCI vendor and device ID, such as `10de:2684`, identify it. |
| Detection failed | Runtime could not list PCI devices. |
| Not reported | Runtime has not sent an inventory. Runtimes before this release do not. |
| Stale or clock uncertain | The last runtime report has expired or has an uncertain clock, so the inventory may be out of date. |

**gVisor driver support** says whether the gVisor release that this Control
Center installs supports the machine's NVIDIA driver. Apps run in gVisor, whose
GPU support accepts only listed driver versions, and the list changes between
gVisor releases. The list for the pinned release is in
[`runtime/gvisor/nvidia-drivers.json`](../runtime/gvisor/nvidia-drivers.json);
it also contains some ARM64-only driver builds, and machines are x86_64. A
machine that has not been updated yet can still run an older gVisor release,
which the line names but does not check. The line is shown only when the
machine reports a driver version. Sandboxes do not use GPUs yet; this shows
which machines would need a different driver.

The host administrator controls these files, so the inventory is the machine's
claim, not a measurement. The driver names the model from its own table, which
can differ from the name NVML and `nvidia-smi` print.

## Diagnose failures

| Symptom | Check |
| --- | --- |
| App input fails to reach the machine | Delivery errors and Runtime adapter logs (retained last-good input keeps original identity) |
| No instance exists | Resource refusal or cleanup prerequisites. Fresh reports for current input/generation/activation show startup blockers before retained diagnostics. Secret outages leave secret presence unconfirmed. Applied artifacts keep original identities and leave reconciliation failures intact. Other assignments can stay healthy. |
| Image, startup, isolation, or probe failure | Failure reason, Pod UID, configured check, and startup deadline in instance details |
| Node registration or protocol failure | Request error and Node/SDK revisions ([Runtime protocol](../runtime/README.md#system-workload-delivery)) |
| Node work unknown | Node connectivity and status (missing/expired observations leave active sessions unknown) |
| Cleanup pending | Drain deadline, workload config, Pod/Service deletion, and registration cleanup (maintenance deadlines trigger removal offline, and Flux/K8s outages delay deletion) |
| Auth or collection failed | Connector status, tunnel verification, and source transport separately ([tunnels](machine-tunnels.md), [discovery](fleet-discovery.md)) |

Inspect Flux, app workloads, and Node on the host.

```sh
kubectl -n flux-system get kustomizations,externalartifacts
kubectl -n livepeer-apps get pods,services
kubectl -n livepeer-apps describe pod <instance-pod-name>
kubectl -n livepeer logs deployment/orchestrator
```

Correlate enrollment, app generation/revision, activation, instance, Pod UID, runner/app IDs, artifact digest, and observation time. Keep session IDs in authorized logs/events and omit credentials, bearer URLs, env values, and sensitive app output from issue reports.

## Upgrade order and HTTP 412 recovery

Deploy an API accepting new status fields before upgrading Runtime. Roll back Runtime before reverting to an older API.

If the status API returns HTTP `503` with `Retry-After: 1`, retry the same report and sequence after one second.

HTTP `412` signals lost or regressed report ordering state (process restarts preserve ordering). Restore trustworthy state and never delete counters or bump them repeatedly to force acceptance.

HTTP `409` refuses a report that does not match the enrollment. The body's `code` names the failed check, such as `sequence_not_newer`, `generation_behind` or `assignment_not_delivered`. Control Center logs `machine report rejected`. The app reconciler logs `Control Center report delivery failed` with `operation`, `code` and `http_status`.

A runner's drained claim that does not prove the current drain is recorded as not drained, and the rest of the report is kept. The response names the failed check in `drain_ignored`, such as `drain_target_mismatch` while the node still runs an older bundle. Control Center logs it as `machine drain claim ignored`. The drain stays open until valid evidence arrives or the drain deadline passes. While the stored report still proves the drain, Control Center refuses the newer claim with HTTP `409` and the same code, until that proof expires.

Active enrollments recover scope via authorized credential recovery. Retired enrollments have no recovery protocol and remain unconfirmed if ordering state is lost.

For test suites, see [checks](development.md#run-checks-and-ci) and [end-to-end tests](development.md#end-to-end-tests).

## Machine check-in rollout

1. Deploy the API everywhere with `ReportRowContact = false` and `MachineCheckIn = "off"`. Record a baseline in `control_machine_exchange_total`. The labels `lock_step="machine_contact",sqlstate="55P03"` identify the legacy contact lock failure.
2. After all retirement readers support report contact, set `ReportRowContact = true` everywhere. An exact retry updates only the contact timestamp.
3. Canary `MachineCheckIn = "reports"` with `MachineCheckInNodes = ["<node-id>"]`. Compare total POSTs from `operation="status"` and `operation="check_in"`. Expect about five scheduled check-ins per minute on settled machines. Break down sends by `reason` and batch item results by `operation="check_in_report"`. Check connector readiness gaps, latency, and rollout and drain completion.
4. After testing batching, lost responses and cache repair, canary `MachineCheckIn = "reports_and_config"`. Compare `operation="config_get"` and `operation="config_check"`. GET serves changed bundles, terminal cleanup and repair. An empty `MachineCheckInNodes` enables all nodes.

For rollback, set `MachineCheckIn = "off"` everywhere, then set
`ReportRowContact = false` to restore legacy status writes. Before starting an
API binary that predates migration 022, drain API requests and workers. Run
`controlcenter migrate status` with the newer binary and database configuration.
If 022 is the latest applied migration, run `controlcenter migrate down` to
merge contact into the legacy timestamp. Verify the migration status before
starting the old API.
