# Machine and app status

The machine and app status view shows whether an enrolled machine and its assigned apps are ready to receive work and where rollout, startup, registration, or cleanup got stuck.

Open **View status** on your machine or **Runtime status** in **Administration → Machine fleet**. Only the enrollment owner and administrators can read status. Catalog access and assignment changes require an administrator. Retired enrollments stay visible until cleanup acknowledgement. Replacement enrollments have separate diagnostics. The machine's metrics and logs follow its status; see [operator views](telemetry.md#operator-views).

## Read work readiness

Machine lists and **Work readiness** share identical criteria. Fleet polls make one HTTP request, and detailed status fetches for the selected machine only.

For machines that report an NVIDIA driver, machine lists also show its version, and say when the gVisor release that this Control Center installs does not support it; see [the GPU inventory](#read-the-gpu-inventory). They leave that out for hosts with GPU support off.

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
which the line names but does not check; its next host update installs the
release that the line describes. The line is shown only when the machine
reports a driver version. For an unsupported driver it lists the supported
versions of the same branch, such as 580, or, when there are none, the newest
of each branch.

A machine takes host updates whether or not the new gVisor release supports
its driver. If it does not, CPU apps keep running, and Control Center stops
delivering the GPU workloads once the update finishes. They return when the
machine reports a supported driver, with no drain or bootstrap run, unless the
host itself has stopped offering GPUs.

The driver version is the loaded kernel module's, so a driver package change
shows only after a reboot. Until then, new GPU Pods can fail because the
libraries no longer match the module, while the status still says usable.

**GPU apps** says whether apps can use the machine's GPUs, and why not. It
combines the inventory with the GPU support that bootstrap records on the host
and the GPUs that the device plugin registered with Kubernetes (`allocatable`).
It follows what Control Center delivers: while the host reports the `gpu`
feature, the device plugin is delivered, unless the driver is unsupported, and
the host's record only says why GPUs are not offered. CPU apps keep running
whatever it says. Control Center assigns apps that use GPUs only while it says
usable, and the driver is supported; see
[GPU capacity](app-registry.md#gpu-capacity).

| Shown | Meaning |
| --- | --- |
| Usable | The host offers its GPUs and Control Center delivers the GPU workloads. An allocatable count, when shown, confirms that the device plugin registered the GPUs. |
| Some GPUs cannot be allocated | Fewer GPUs are allocatable than use the NVIDIA driver; the device plugin can mark a GPU unhealthy, such as after a GPU error. |
| GPU support is off, or the host's bootstrap does not report it | The host administrator has not turned GPU support on with `--gpu`, or the host's bootstrap is too old to report it. |
| The host's GPU record says it offers GPUs, but its host features do not include them | Runtime could not read the host feature record, or an older bootstrap stopped offering GPUs without updating the GPU record. Control Center does not deliver GPU workloads; rerunning bootstrap writes both again. |
| The host stopped offering GPUs because its GPU check failed | A bootstrap run's GPU check failed; the host's bootstrap log says why. |
| The host stopped offering GPUs because its GPU smoke test failed | The test runs with bootstrap and with each host update, such as to a new gVisor release. It stays off until a run with `--gpu` passes the test; `logs/gpu-smoke.log` on the host says why. |
| No GPU uses the NVIDIA driver | The kernel module is not loaded, or the GPUs are bound to another driver such as `vfio-pci`. The GPU workloads stay delivered, because on some hosts the device plugin is what loads the module. |
| The host offers GPUs, but its report lists none | Such as after a GPU fell off the bus; the GPU workloads stay delivered. |
| The GPU inventory could not be read | The host offers GPUs, but this report's inventory failed, so the status is unverified; the GPU workloads stay delivered. |
| gVisor does not support this NVIDIA driver | The machine runs the gVisor release this Control Center installs, which does not support its driver. Control Center stops delivering the GPU device plugin until the machine reports a supported driver, as after a driver update and reboot. |
| No GPU is allocatable | GPU support is on, but the device plugin has not registered any GPU yet, such as right after it is delivered, or has marked them all unhealthy. |

Machines being removed show no GPU status. Like the inventory, the line says
when the report is stale or its clock uncertain.

**Last GPU smoke test** is the outcome of the last GPU smoke test, by bootstrap
or a host update, and when it ran: passed, failed, or did not run (skipped). It
is a past check by the host, not proof that the GPUs work now.

The host administrator controls these files, so the inventory is the machine's
claim, not a measurement. The driver names the model from its own table, which
can differ from the name NVML and `nvidia-smi` print. Discovery lists
[GPU apps](app-registry.md#gpu-apps) under the latter.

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

1. Stop the old API before deploying the new API. Startup applies migration 022. The new API records status contact in report rows and uses it for graceful retirement.
2. Deploy the compatible Runtime. Its first config GET discovers check-in support. GET also serves changed bundles, terminal cleanup and repair.
3. Compare POSTs from `operation="status"` and `operation="check_in"`. Expect about five scheduled check-ins per minute on settled machines. Use `reason` for send counts and `operation="check_in_report"` for item results. Compare `operation="config_get"` with `operation="config_check"` and check connector readiness gaps, latency, and rollout and drain completion.

For rollback to an API binary that predates migration 022, stop the new API before
downgrading the database. Run
`controlcenter migrate status` with the newer binary and database configuration.
If 022 is the latest applied migration, run `controlcenter migrate down` to
merge contact into the legacy timestamp. Verify the migration status before
starting the old API.
