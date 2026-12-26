# Machine telemetry

Managed machines push metrics and logs to Control Center. Orchestrator members see their own machines' telemetry in the console ([operator views](#operator-views)) and in Grafana, and administrators see the whole fleet in Grafana. Telemetry is enabled fleet-wide by default with no per-machine opt-out.

```mermaid
flowchart LR
    subgraph machine["Machine (Runtime)"]
        agents["vmagent and Fluent Bit"]
        relay["Telemetry relay"]
        agent["Management agent"]
        agents --> relay
        relay -->|Token request| agent
    end
    subgraph cc["Control Center"]
        api["API ingest and reads"]
        vm[(VictoriaMetrics)]
        vl[(VictoriaLogs)]
        grafana["Grafana"]
        vmauth["vmauth"]
        api --> vm
        api --> vl
        grafana -->|Each person's own token| vmauth
        vmauth --> vm
        vmauth --> vl
    end
    agent -->|Machine credential| api
    relay -->|Telemetry token| api
    console["Console"] -->|Member session| api
```

## Machine collection and buffering

Control Center delivers the `livepeer-telemetry` Flux Kustomization when `TelemetryEnabled` is `true` and the latest report lists installed `host-telemetry`. Bootstrap creates the telemetry socket, management agent RBAC, and host feature record.

Older Runtime images need a telemetry-capable bootstrap rerun with `--upgrade-runtime` (plain reruns keep saved images). `deletionPolicy: Delete` removes agents when disabled, and telemetry never changes Node's drain digest.

Both Deployments in `livepeer-telemetry` use the Pod network without host ports.

- `livepeer-telemetry-agent` runs the collecting agents and relay on Pod loopback.
- `livepeer-telemetry-node-exporter` reads host `/proc`, `/sys`, and `/` as UID `65533`. Read-only mounts, no shared group, and no service-account token restrict access to world-readable paths. Only the agent Pod can connect on TCP `9100`.

- `livepeer-telemetry-agent` hosts every container except `node-exporter` on Pod loopback only with zero inbound traffic.
- `livepeer-telemetry-gpu-exporter` runs only on machines that offer GPUs ([GPU metrics](#gpu-metrics)), and only the agent Pod can connect to it, on TCP `9400` and `9401`.
- `livepeer-telemetry-node-exporter` mounts host `/proc`, `/sys`, `/` read-only as UID `65533` with no service-account token or shared group (world-readable paths only, isolated from `65532`-owned sockets/state), admitting only the agent Pod on TCP `9100`.

| Container | Collects |
| --- | --- |
| `node-exporter` | Host CPU, memory, disk, filesystems, pressure, sensors |
| `kube-state-metrics` | Pod, Deployment, DaemonSet, ReplicaSet, node state |
| `vmagent` | Scrapes above, kubelet, cAdvisor (`id="/"` host network), Node, the App Reconciler, Traefik, CoreDNS, Flux every `30s` |
| `fluent-bit` | System/app logs, `logs/k3s.log`, `logs/bootstrap.log`, kernel/Runtime journals, K8s events |
| `relay` | Holds telemetry token and forwards streams |
| `dcgm-exporter` | On machines that offer GPUs: use, memory, encoder and decoder use, temperature, power, slowdowns and errors of each GPU |
| `encoder-metrics` | On the same machines: video encoder sessions, frame rate and latency of each GPU |

`vmagent` drops labels that mention sessions, tokens, tickets, secrets, passwords, or credentials. Fluent Bit caps lines at 16 KiB and app output at 200 lines/s per machine. It reads root-owned `0640` logs as UID 0 with all capabilities dropped and a read-only root. The other containers in `livepeer-telemetry-agent` run as UID `65532`.

During outages, `vmagent` buffers ~`512 MiB` (smallest supported queue) in `volumes/telemetry/<NODE_ID>` and Fluent Bit buffers `128 MiB` in `volumes/telemetry-logs/<NODE_ID>` (about 22 minutes at 100 KiB/s growth). Full buffers drop oldest data and resend within budget after recovery. Buffers are enrollment-scoped, and re-enrollment stops agents and deletes prior buffers before issuing new credentials.

### GPU metrics

Control Center adds `livepeer-telemetry-gpu-exporter` and its scrape job, `job="gpu"`, while a machine has the GPU workloads ([GPU support](../runtime/README.md#gpu-support)). Other machines get neither.

- NVIDIA's `dcgm-exporter` serves the DCGM fields in `gpu-counters.csv` as `DCGM_*`. It cannot export DCGM's encoder statistics, so Runtime's `gpu-encoder-metrics` reads those from `nvidia-smi` and serves them as `livepeer_gpu_encoder_*`. NVIDIA drivers report no decoder sessions.
- Series carry the GPU's index (`gpu`), `UUID` and `modelName` (`DCGM_*` only).
- **Access:** Kubernetes gives a container GPUs only by reserving them, which would take them from apps. So both containers are privileged. They run as UID `65531`, which no other system workload has, without capabilities, mount nothing of the host, and have no egress and no service-account token, so beside the GPUs they reach only devices that every user of the host can open. An unprivileged init container copies `nvidia-smi` and the driver's NVML library from the host, read-only.
- **Errors:** `DCGM_EXP_XID_ERRORS_TOTAL` counts the driver's XID errors by code since the exporter started, and has no series before the first one.
- DCGM serves the last values it read, so charts that stop changing can mean that the driver hangs.
- The console charts the first eight GPUs of a machine.

## Credentials and identity

The relay requests tokens over `volumes/management-sockets/telemetry` from the management agent (sole machine credential holder), which calls `POST /v1/nodes/<NODE_ID>/telemetry/token` and returns the token plus URLs under its approved `/v1/nodes/<NODE_ID>/` origin (HTTPS only, HTTP on dev installs). The relay pins to its bundle's node ID and renews at half lifetime.

Tokens are Ed25519 JWTs signed with the [shared signing key](discovery-auth.md) (`aud=livepeer-telemetry`, `scope=telemetry:write`, `sub=<node_id>`, orchestrator address, credential version, lifetime `TelemetryTokenTTL`). Machine ingress rejects telemetry tokens and ingest rejects discovery tokens.

Retired enrollments get zero tokens, and replicas reload active enrollments every `ConfigReconcileInterval` to revoke tokens after refresh, retirement, or removal within ~1 interval (DB errors keep the prior list, initial load returns `503`). The API builds upstream URLs directly, drops client query params, sets upstream `Content-Type`, and stamps `node_id` and `orchestrator` from token claims.

## Ingest contract

| Endpoint | Accepts | Upstream |
| --- | --- | --- |
| `POST /v1/nodes/<NODE_ID>/telemetry/metrics` | Prometheus/VictoriaMetrics remote write (`application/x-protobuf`, `snappy`/`zstd`) | VictoriaMetrics `/api/v1/write` (`extra_label` identity) |
| `POST /v1/nodes/<NODE_ID>/telemetry/logs` | JSON lines (`application/json` or `application/x-ndjson`, optional `gzip`/`zstd`) | VictoriaLogs `/insert/jsonline` (`extra_fields` identity) |

Log lines carry `time` and `message`, and VictoriaLogs streams key on `node_id`, `source`, `namespace`, `pod`, `container`.

Requests need `Content-Length <= TelemetryMaxBodyBytes`. Bundles size relay to that limit and `vmagent` uncompressed blocks to `TelemetryMaxBodyBytes - 64 KiB` (max `4 MB`), restarting only the agent Pod on change. Separate per-replica metrics and logs budgets enforce `TelemetryNodeRateBytes`/s with burst `2 × TelemetryMaxBodyBytes`.

| Status | Meaning | `vmagent` (via relay) | Fluent Bit |
| --- | --- | --- | --- |
| `204` | Stored | Continue | Continue |
| `400` | Empty body or parse error | Drop block | Drop chunk |
| `401` | Missing, invalid, expired, or revoked token | Relay drops the token and returns `503`. Agent retries with a fresh token. | Same |
| `403` | Disabled or wrong machine | Retry | Drop chunk |
| `411`, `415` | Missing length or unsupported encoding | Retry | Drop chunk |
| `413` | Oversized buffered body after limit reduction | Relay returns `409` so `vmagent` drops the block | Drop chunk |
| `429` | Rate limit exceeded (`Retry-After`) | Retry after delay | Same |
| `503` | Loading enrollments or storage unavailable | Retry from disk | Same |

## Configure telemetry

| Setting | Default | Purpose |
| --- | --- | --- |
| `TelemetryEnabled` | `true` | Enable tokens and ingest (`false` stops fleet-wide) |
| `TelemetryMetricsURL` | `http://victoriametrics:8428` | Private VictoriaMetrics origin |
| `TelemetryLogsURL` | `http://victorialogs:9428` | Private VictoriaLogs origin |
| `TelemetryTokenTTL` | `1h` | Token lifetime (`1m`–`1h`) |
| `TelemetryMaxBodyBytes` | `8388608` | Max request body (`1 MiB`–`64 MiB`) |
| `TelemetryNodeRateBytes` | `1048576` | Sustained bytes/s per machine and kind (min `64 KiB`/s) |
| `TelemetryAppLogsEnabled` | `true` | Collect app logs (`false` keeps them local) |

Storage, retention, and Grafana access live in [telemetry storage](../deploy/README.md#telemetry-storage).

## Dashboards

Grafana provisions read-only dashboards from `deploy/grafana/dashboards` into **Telemetry**, filterable by `node_id` and `orchestrator`. People sign in with their console account. The dashboards and a person's own queries show an administrator every machine, and a member the machines of their orchestrators.

Dashboards of Control Center's own components come from `deploy/grafana/admin-dashboards` and go into **Administrators**. Their series carry no orchestrator address, so only administrators see data in them. Provisioning leaves the folder open to everyone; [restrict it](../deploy/README.md#administrators-folder) to hide it from members.

| Dashboard | Contents |
| --- | --- |
| **Fleet overview** | Reporting machines, silent `>= 5m` (seen in `7d`), restarts, OOM kills, per-machine CPU/memory/disk/network; GPU machines with their GPU model, use, memory, temperature and driver errors |
| **Machine detail** | Host stats, per-Pod usage, restarts, Node app calls, ingress requests, GPUs, log volume, recent logs |
| **Machine logs** | Logs filtered by machine, source, and regex |
| **Apps and sessions** | Calls, failed calls and latency by orchestrator; Node app calls, failures, latency, load, sessions, runner requests, payments and runners by app and runner; the Node's runner and session events; a **Session ID** lookup |
| **Telemetry pipeline** | Ingest rates/rejections, relay errors, token expiry, buffers, storage size |
| **Secrets host** (Administrators) | The operator secrets service on its own host: health, requests, errors and latency by route, calls to the sign-in service, Control Center and Vault, data keys by direction and KEM with the X25519 count over 13 days, dependency checks, Vault token TTL, enrollment grants, clean-up, tunnel connections, backups, host CPU/memory/disk; its logs: volume, errors and warnings, SSH logins, and a filterable log view ([below](#secrets-host-telemetry)) |
| **Control plane** (Administrators) | The API's own `/metrics`: whether the scrape succeeds, the revision and the images it deploys, the database pool (connections in use, idle and open, waits for a connection, connections closed by pool limits), the configuration pass (duration and time since it ended), the tunnel reconcile (queue delay, oldest verification), MCP requests by result, and enrollment grants and telemetry credentials issued |

**Apps and sessions** is filterable by app and runner too, and **Machine detail** links to it. Its **By orchestrator** row compares the selected orchestrators side by side; operators see the same measures for their own orchestrator in the console's [app performance](#app-performance). Its panels use the Node's own metrics and logs; Node metrics never carry session IDs, so a session is traced through logs:

- **Node events** parses the Node's log lines (`unpack_logfmt`) and keeps `runner_*`, `session_*`, `proxy_*` and `payment_*` events, plus `payment` events that did not succeed.
- **Session lookup** shows every log line on the selected machines that contains the entered session ID: Node lines, app output while `TelemetryAppLogsEnabled` is on, host logs and Kubernetes events. The Node logs a session's end and its failures, not each stage of a job.

Query telemetry with [Control Center MCP](mcp.md).

## Secrets host telemetry

The operator secrets service can run on a host of its own, outside the fleet. That host pushes its own metrics and logs with a static token, `SecretsHostTelemetryTokenFile` (at least 32 bytes, different from the secrets metadata token; unset disables it). Mount the file into the `api` service as a Compose secret, like `secrets-metadata-token`, owned by `65532:65532` with mode `0600`; the API does not start if a configured file is missing.

| Endpoint | Accepts | Upstream |
| --- | --- | --- |
| `POST /internal/telemetry/secrets-host/metrics` | As the machine metrics endpoint | VictoriaMetrics `/api/v1/write` |
| `POST /internal/telemetry/secrets-host/logs` | As the machine logs endpoint | VictoriaLogs `/insert/jsonline` |

- **Reach:** the public listener admits these two routes, like the secrets service's metadata callbacks, so the host reaches them over HTTPS on the API hostname. Restrict `/internal/*` on that hostname to the host's addresses at the edge.
- **Identity:** the API stamps `node_id="secrets-host"` and `orchestrator="secrets-host"` on every series and log line, replacing any labels or fields the host sends. Neither value is a node ID or an orchestrator address, so operator views, which scope every read by those two labels, never show the host's data, and the host cannot write data they would show. Grafana's **Machine logs** and **Apps and sessions** leave out `node_id="secrets-host"` when every machine is selected.
- **Limits:** bodies up to 1 MiB, and 64 KiB/s for each of metrics and logs with a 2 MiB burst, separate from every machine's budget. Its counters are separate too.
- **Labels the dashboard expects:** `job="secrets-service"` for the service's own metrics, `job="cloudflared"` for the tunnel connector's, and `job="host"` for host metrics (never `node-exporter`, which the fleet dashboards select). The host also writes `secrets_host_backup_last_success_timestamp_seconds` and `secrets_host_filesystem_avail_bytes` / `secrets_host_filesystem_size_bytes{mountpoint}`.
- **Log fields the dashboard expects:** log lines carry `source="service"` with `container` (`secrets` or `cloudflared`) for the containers' output, or `source="host"` for the rest of the host's journal, and the journal's `SYSTEMD_UNIT`, `UNIT`, `SYSLOG_IDENTIFIER`, `PRIORITY` and `TRANSPORT`. The host's agent sends only these, and keeps lines that hold credentials or SSH command lines to itself.

## Operator views

The console shows a machine's metrics and logs below its status (**View status**, and **Runtime status** in **Administration → Machine fleet**). **Fleet metrics**, below the machine list, compares every machine of the selected orchestrator. **View app performance** opens [app performance](#app-performance) for the orchestrator. The charts load only when one of these views opens.

| Endpoint | Readers | Returns |
| --- | --- | --- |
| `GET /api/machines/<NODE_ID>/telemetry/metrics?range=` | Members of the enrolling orchestrator, and administrators | Host CPU, memory, root disk, network, load and stalled time; the 20 busiest pods by CPU and memory; container restarts; app calls; ingress requests; on machines with GPUs, each GPU's use, memory, video encoder and decoder, temperature, power and errors. `range` is `1h`, `6h` (default), `24h` or `7d`. |
| `GET /api/machines/<NODE_ID>/telemetry/logs?range=&source=&q=&limit=` | Same | The newest matching lines (`limit`, 200 by default, at most 500) and line counts by source. `range` is `15m`, `1h` (default), `6h` or `24h`. |
| `GET /api/machines/telemetry?orchestrator_address=&range=` | Members of that orchestrator | Per machine, for up to 100 machines: CPU, memory and root disk over `range`; and, as of now, seconds since it last reported, network receive and send rates (5-minute average), and container restarts and OOM kills in the last hour |
| `GET /api/machines/telemetry/performance?orchestrator_address=&range=&app=` | Same | [App performance](#app-performance): calls, failed calls and latency over `range` and over the same span before it, in total, by app and by machine, with charts. `range` as for the fleet. |
| `GET /api/machines/telemetry/events?orchestrator_address=&range=&app=&problems=` | Same | The newest 200 [Node events](#app-performance) of the orchestrator's machines. `range` is `15m`, `1h` (default), `6h` or `24h`; `problems=true` keeps only warnings and errors. |
| `GET /api/machines/telemetry/session?orchestrator_address=&session_id=&at=` | Same | Up to 500 log lines that name a session, oldest first, in the 6 hours around `at` (Unix seconds, in the last 31 days) or, without it, the 6 hours up to now |

Anyone else gets the same `404` as for an unknown machine, or `403` for another orchestrator's fleet. With `TelemetryEnabled = false` the endpoints return `404` `telemetry_disabled`.

- **Scoping:** the API runs fixed queries built from the Grafana dashboards. The machine and orchestrator come from the enrollment record, never from the request. VictoriaMetrics (`extra_filters[]`) and VictoriaLogs (`extra_stream_filters`, `extra_filters`) enforce them on every query. The fleet view also drops series of machines the orchestrator did not enroll.
- **Log filters:** `source` is `system`, `app`, `host` or `event`. `q` is matched literally, ignoring case: at most 256 characters on one line, with ranges up to `6h`.
- **Machine text:** machines control the labels and lines they push. Responses keep only each chart's own labels, remove terminal escape sequences, control characters and bidirectional formatting, and cap each chart at 20 series and each message at 4096 characters. The console renders this text only as plain text.
- **Limits:** each user may make up to 10 reads in a burst, then one every 2 seconds (`429` with `Retry-After`). Each API replica runs 4 reads at a time (`503` `telemetry_busy`), and each read makes at most 4 storage queries at a time, with a 10-second storage timeout and a 10 MiB response cap.
- **Audit:** API logs record each read as `telemetry read`, with the view, user, machine or orchestrator, range, log source, and whether there was a search or an app filter. The search text, app names and session IDs are never logged.

### App performance

The page at `/orchestrators/<ADDRESS>/performance` shows how an orchestrator's apps served calls, as counted by the Node on each of its machines, and what was failing behind them.

- **Measures:** calls; failed calls; and the 95th percentile (p95) of the time to the first response and of the call's duration. Each is read for the whole range and for the same span just before it, so a week is compared with the week before. Metrics retention must cover twice the longest range. The Node measures times in steps: the first step ends at 5 ms for the first response and at 1 s for the call's duration, so calls faster than that read as just under those values.
- **Failed calls:** calls that ended as `error`, `transport_error` or `stream_error`, as a share of all calls. Calls that were refused, awaited payment or were cancelled by the client count as calls, not as failures. Grafana's **Apps and sessions** uses the same rule.
- **Marked changes:** the console marks a change better or worse when the failed share moves by a percentage point or more (with at least 5 failed calls in either period), or a p95 time moves by a quarter or more and by at least 50 ms. Smaller changes are shown unmarked.
- **By app and by machine:** up to 50 apps, busiest first, and every listed machine that served a call in either period. Choosing an app narrows the totals, machines, charts and events to it; the app list always shows every app. An app whose stored name is not the text shown, because cleaning changed it, is listed with `selectable: false` and cannot be chosen.
- **Charts:** calls, failed share and latency by app; calls by outcome; stream traffic; and, per minute, failed requests to runners, session ends by reason, stream errors and failed payments. Each point counts what happened in the time before it: one chart step on the 24-hour and 7-day ranges, and five or six minutes on the shorter ones, where the chart is a moving average over several steps. Runners that lived for a few minutes and failures that happened once count in full. The 24-hour and 7-day charts add up to the totals above them to within one step at each end: a chart ends on its last whole step, and its first point covers the step before the range. On the shorter ranges an event is spread over the minutes after it, so the newest few minutes are only partly drawn and the minutes just before the range still show at its start. Every per-app chart draws the same eight apps: those with the most calls in any one of those spans. The calls of the others are summed into one series, and their shares and times are left out, with a note.
- **Node events:** the Node's `runner_*`, `session_*`, `proxy_*` and `payment_*` log events and payments that did not succeed, newest first, with the machine, app, runner and session. An app's events are matched by its name and by the app IDs its runners registered under in the range, because a failed request to a runner names only the app ID. If those IDs cannot all be used (the read failed or took more than a quarter of the read's time, an ID was unusable, or there were more than 100), the response carries `app_ids_incomplete` and the console says that some events may be missing. The response also says which range, app and filter it answers, and the console labels the list from that. The Node logs an event when it cannot reach a runner or a stream breaks, not when a runner answers with a server error: such a call counts as failed and shows in the charts, under failed requests to runners, without an event.
- **Session log:** every log line of the orchestrator's machines that holds the session ID as a whole word: the Node's lines, app output while `TelemetryAppLogsEnabled` is on, host logs and Kubernetes events. A session ID is whatever the Node accepts: 1 to 128 letters, digits, hyphens or underscores. A very short ID is also an ordinary word, so its lines can include unrelated ones. The Node logs a session's end and its failures, not each stage of a job.
- **Scoping:** storage limits every query to the orchestrator and to the node IDs of the machines the console lists for it, so data from machines it no longer lists is left out. As in the fleet view, that is at most the 100 newest machines; past that, each response carries `machines_truncated` and the console says so. An app name is matched exactly as a quoted label value: printable text of up to 128 characters.
- **Changing filters:** while another range or app loads, the console keeps the last view, dimmed and labelled with its own range and app. If that load fails, it shows the error without the old numbers.

## Diagnose telemetry

VictoriaMetrics scrapes the private API's `/metrics`. Telemetry counters use only `kind` and `reason` labels.

- `control_telemetry_tokens_issued_total`
- `control_telemetry_ingest_requests_total`
- `control_telemetry_ingest_bytes_total`
- `control_telemetry_ingest_rejected_total`
- `control_telemetry_secrets_host_requests_total`, `control_telemetry_secrets_host_bytes_total` and `control_telemetry_secrets_host_rejected_total`, when `SecretsHostTelemetryTokenFile` is set

Storage errors log once per minute per kind and reason, with a count of suppressed events. Tokens stay out of logs and labels.

| Symptom | Check |
| --- | --- |
| `401` single machine | Credential refresh/retirement and management agent token fetches |
| `401` all machines | Signing key ID and public keys after [key rotation](discovery-auth.md#rotate-signing-keys) |
| `503` `upstream_unavailable` | `victoriametrics` and `victorialogs` running on `telemetry` network |
| `upstream_rejected` | API logs for storage error response |
| Operator charts or logs unavailable | API logs `telemetry storage read failed` with kind `metrics_read`, `logs_read`, `fleet_read`, `performance_read`, `events_read` or `session_read` and a reason (`timeout`, `status_<code>`, `too_large`, `decode`, `connection`); then `victoriametrics` and `victorialogs` health |
| No telemetry | `host-telemetry` in installed software on status page, or rerun bootstrap with `--upgrade-runtime` (plain reruns keep older images), then inspect Pod and pipeline dashboard |

```sh
kubectl -n flux-system get kustomization livepeer-telemetry
kubectl -n livepeer-telemetry get pods
kubectl -n livepeer-telemetry logs deployment/livepeer-telemetry-agent -c relay
```
