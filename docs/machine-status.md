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

HTTP `409` refuses a report that does not match what Control Center delivered to the enrollment. The body's `code` names the check that failed, such as `sequence_not_newer`, `generation_behind` or `assignment_not_delivered`. Control Center logs it as `machine report rejected`, and the app reconciler logs it with `App reconciliation pending`.

A runner's drained claim that does not prove the current drain is recorded as not drained, and the rest of the report is kept. The response names the failed check in `drain_ignored`, such as `drain_target_mismatch` while the node still runs an older bundle. Control Center logs it as `machine drain claim ignored`. The drain stays open until valid evidence arrives or the drain deadline passes. While the stored report still proves the drain, Control Center refuses the newer claim with HTTP `409` and the same code, until that proof expires.

Active enrollments recover scope via authorized credential recovery. Retired enrollments have no recovery protocol and remain unconfirmed if ordering state is lost.

For test suites, see [checks](development.md#run-checks-and-ci) and [end-to-end tests](development.md#end-to-end-tests).
