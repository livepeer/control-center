# App registry

The app registry is Control Center's catalog of HTTP applications. App authors use TOML to define HTTP apps. Administrators publish immutable catalog revisions and assign them to machines.

## Write a definition

Definitions are UTF-8 TOML up to `256 KiB` with case-sensitive keys. Normalized JSON must fit within `512 KiB`. Unknown keys, duplicate keys, and wrong types fail validation. Values are literal without env expansion or file loading, and exclude secrets.

```toml
name = "my-app"
schema_version = 1

[container]
image = "traefik/whoami@sha256:c4717a8d1f0134a7444e24f881160e033991f23027c6c5a9a3f8fd22e70d1d44"
user = "10001:10001"

[container.environment]
WHOAMI_PORT_NUMBER = "8080"

[resources.limits]
memory = "1GiB"

[http]
port = 8080
```

Run images as a non-root user. If the image defaults to root, set `container.user` to a nonzero numeric `UID:GID`. Test pulls and startup during deployment. Onchain apps require a positive price. See [the full example](../runtime/tests/fixtures/whoami.toml).

### Definition settings

| Setting | Default and rules |
| --- | --- |
| `name` | **Required.** 1–128 ASCII letters, digits, `.`, `_`, `-`, starting with letter/digit |
| `schema_version` | **Required.** Integer `1` |
| `container.image` | **Required.** OCI/Docker ref pinned with `@sha256:` + 64 lowercase hex |
| `resources.limits.memory` | **Required.** Quoted limit, e.g. `"1GiB"` |
| `http.port` | **Required.** Integer `1`–`65535` |
| `app_version` | Empty, max `128` bytes, duplicates allowed |
| `openapi_url` | URL to an OpenAPI JSON document. Optional, omitted when empty. |
| `container.platform` | Image default or `"linux/amd64"` |
| `container.entrypoint`, `container.command`, `container.working_dir`, `container.user` | Image defaults. Nonempty literal string arrays for entrypoint/command. Absolute path for working dir. |
| `container.environment` | Empty nonsecret string table |
| `container.secrets` | Up to `16` `{name, secret, key}` refs to `lp-app-*` Secrets |
| `resources.limits.cpu` | `1` CPU (integer cores or quoted `"0.5"`, `"500m"`) |
| `resources.limits.ephemeral_storage` | `"100MB"` |
| `resources.requests` | Defaults to limits (`<=` limits) |
| `resources.gpu` | None. Whole NVIDIA GPUs for each instance: `count` is `1`–`64`, and `video = true` adds the video encoder and decoder (NVENC, NVDEC). See [GPU apps](#gpu-apps). |
| `health.readiness` | Omitted -> TCP on `http.port`. Table defaults to HTTP (`path` required) or `type = "tcp"`. Defaults `interval = "10s"`, `timeout = "2s"`, `failure_threshold = 3` (Runtime enforces `>= 10s` interval). |
| `filesystem.read_only_root` | `true` (required) |
| `filesystem.shm_size` | `"64MiB"` memory-backed |
| `filesystem.scratch` | None. Each `[[filesystem.scratch]]` needs `path`, defaults `size = "64MiB"`, memory-backed. |
| `network.egress` | `"deny"` or `"public-https"` (DNS + public TCP `443`) |
| `lifecycle.startup_timeout`, `lifecycle.stop_grace_period` | `"120s"`, `"30s"` |
| `lifecycle.stop_signal` | Image default or catchable Linux signal, e.g. `"SIGTERM"` |
| `instances.mode` | `"reusable"` (default) or `"single-session"` |
| `instances.replicas` | `1` (`1`–`100`) |
| `instances.capacity_per_instance` | `1` (`1`–`10,000`, `"single-session"` requires `1`) |
| `runner.mode` | `"persistent"` (default) or `"single-shot"` |
| `price.amount`, `price.currency`, `price.unit` | `"0"`, `"usd"`, `"hour"`. Nonnegative decimal string, `"usd"`, `"hour"` or `"fixed"`. |

### Value and path rules

Quote case-sensitive byte units (`"100MB"`, `"1GiB"`), whole-second durations (`"5s"`, `"12h"`), fractional CPUs, and prices (TOML floats rejected). Combined `shm_size` and scratch mounts must fit inside `resources.limits.memory`.

Working dir and scratch paths start with `/` without repeated/trailing slashes or `.`/`..` segments. Working dir allows `/`, and scratch forbids `/` and overlaps with other mounts or system/secret paths. HTTP readiness paths are local absolute paths without query, fragment, or traversal.

Shared deployments allow up to `1024` public `[[apps]]` entries with `name`, private `path`, `capacity`, and `price` (unique, nonnested paths).

Catalog prices stay generic and immutable. Assignment and registration check compatibility against the machine's desired and observed Node onchain settings. Publishing a price leaves Node onchain activation unchanged ([onchain payments](operations.md#operate-onchain-payments)).

### GPU apps

```toml
[resources.gpu]
count = 1
video = true # only for apps that use NVENC or NVDEC
```

Each instance gets its own GPUs, which no other app uses. The app runs in gVisor and can use CUDA and `nvidia-smi`, and with `video` also NVENC and NVDEC. Graphics is not available. The machine provides the driver's libraries, so the image needs only its CUDA libraries.

Runtime sets `NVIDIA_VISIBLE_DEVICES`, so a GPU app cannot set it, and ignores `NVIDIA_DRIVER_CAPABILITIES`. The definition cannot ask for a GPU model or an amount of GPU memory. An app that needs more memory than the GPU has fails when it runs.

Discovery lists a GPU app with its machine's GPU, such as `"gpu": {"name": "NVIDIA L4", "vram_mb": 23034}`, so clients can find it with a `gpu` filter. The name is the one `nvidia-smi` prints, and `vram_mb` is the memory of one GPU in MiB. No UUID or serial number is listed. The machine reads both in its GPU smoke test. The app runs without them while the host has not passed one since it was updated to record them, or if its GPUs are of different models. Apps that use no GPU list none.

See [GPU capacity](#gpu-capacity) for the machines it can be assigned to.

## Publish and retire revisions

1. Sign in as admin, open **Administration → App catalog**, and select **Create app**.
2. Paste TOML, select **Validate definition**, fix field errors, review normalized output, and select **Publish definition**.
3. For updates, select the app and choose **Publish new revision** (refresh base and revalidate on conflicts).

Open an app to inspect history, original TOML, normalized settings, and publication details. **Retire revision** permanently retires a revision while keeping history.

The catalog stores app `name` in lowercase and matches it case-insensitively. Different catalog entries can expose the same public `[[apps]]` name.

Publishing a definition that matches an active revision returns that revision, including after formatting-only edits. A match to a retired revision returns `409 revision_retired`. Change the definition to publish a new revision. The latest revision can be retired.

### Catalog API

JSON routes require administrator authorization, and machine credentials are denied.

| Route | Purpose | Body |
| --- | --- | --- |
| `POST /api/admin/apps/validate` | Validate only | `source_toml` |
| `GET /api/admin/apps` | List apps | — |
| `GET /api/admin/apps/{name}` | View app and revisions | — |
| `GET /api/admin/apps/{name}/revisions/{id}` | View revision and TOML | — |
| `POST /api/admin/apps` | Publish new app | `source_toml` |
| `POST /api/admin/apps/{name}/revisions` | Publish revision | `source_toml`, `expected_head_revision_id` |
| `POST /api/admin/apps/{name}/revisions/{id}/retire` | Retire revision | `expected_state_version` |

List routes accept `limit` (default `50`, max `100`) and exclusive cursors `after_name` and `before_revision`. Mutations return the revision and `changed`, stale preconditions return `409`, and validation errors report fields.

## Assign revisions to machines

Open **Administration → Machine fleet**, choose **Manage apps**, pick an app, explicit revision, and replicas, and assign it.

Multiple revisions coexist with one assignment per revision and enrollment. New catalog revisions keep existing assignments unchanged, and scaling keeps the pinned definition and digest. New assignments reject retired revisions and policy-incompatible prices, while existing ones can scale or recover. Rollback assigns or replaces with an eligible prior revision.

**Machine capacity.** Runtime reports the resources it gives apps: the node's allocatable CPU, memory and ephemeral storage, less 1 CPU, 1 GiB of memory and 1 GiB of storage for management. An assignment, replica change or replacement is refused with `409` `insufficient_resources` when the resource limits of all present assignments, each times its replicas, would exceed that budget. The refusal names each resource, with the total needed and the budget, and saves nothing. Apps an operator denied keep their reservation. A change that does not raise a resource's total is always accepted, so a machine whose budget shrank can still be scaled down. Changes to one machine are serialized, so concurrent requests cannot claim the same capacity. The page shows the assigned limits against the budget and disables changes that do not fit. Removals free their resources at once here, but Runtime counts instances until their cleanup completes, so new work can wait as `resource_refused` until then. Without a report from the current enrollment in the last two minutes, the capacity is unknown: changes are accepted, and Runtime refuses work that does not fit when it applies the assignment.

### GPU capacity

Starting instances that use GPUs needs a machine that observed and reported all of this in the last two minutes, whether the change assigns an app, adds replicas or replaces a revision:

- how many GPUs apps can use. Only a Runtime that can run GPU apps reports it. Without it the change is refused with `409` `gpu_capacity_unknown`, unlike other resources;
- GPUs that apps can use, with an NVIDIA driver that the gVisor release Control Center installs supports. The machine must have taken the host update that installs that release. Otherwise it is refused with `409` `gpu_unusable` and the reason, which the [machine status](machine-status.md#read-the-gpu-inventory) explains;
- enough GPUs for every present assignment. Otherwise it is refused with `409` `insufficient_resources` on `resources.gpu`. A replacement is refused for this also when it needs no more GPUs than before, since it stops the old instance first.

A machine can lose GPUs later. Running apps keep the GPUs they have, and an app that cannot get one waits as `gpu_unavailable`. Healthy instances are then not restarted for a changed secret or a rolling replacement. **Manage apps** says that the machine has too few GPUs. Scale down or remove apps that use GPUs until the rest fit, or restore the GPU.

Do not roll the Runtime image back to a release that cannot run GPU apps while any is assigned, also one that an operator denied. That Runtime cannot read them, and stops applying any app change. After such a rollback, assign none for two minutes, until the last report of the newer Runtime has expired.

### Check a GPU machine

[`gpu-check/app.toml`](gpu-check/app.toml) is a small app that uses one GPU. It runs on the public Python image, so there is nothing to build. Publish it, assign it to the machine, and call `POST /run` on it like any other app. It fills 64 MiB of GPU memory, reads it back, and returns the GPU's name, UUID and memory. It is ready only once CUDA can use the GPU. It does not test video encoding.

### Replace a revision

**Replace revision** drains the source and stages the target.

- Matching replica limits above one roll within the shared limit. Each successor must be ready and registered before the next source is withdrawn. Target failure pauses replacement.
- A limit of one or differing limits requires source cleanup first.
- Rolling cleanup blocks replica edits and replacement chains. While Runtime reports that the target waits for GPUs or other resources, its replicas can be reduced. That ends the rolling replacement: the source stops, and the target starts on what that frees, so the fewer replicas must fit. A blocked sequential target cannot be replaced. Removing the target continues source removal. Wait for cleanup acknowledgement before reassigning a removed revision.

- Equal replica limits `> 1` roll within that combined limit, waiting for each successor to become ready and registered before withdrawing another source and pausing on target failure.
- Limit `1` or differing limits complete source cleanup first.
- Replica edits and replacement chains are blocked during rolling cleanup, except for reducing a target that waits for resources. Blocked sequential targets cannot be replaced again.
- Removing a target keeps source removal active, and reassigning a removing revision waits for acknowledged cleanup.

**Applied — health unverified** confirms replica reconciliation and safe scale-down only. Health, registration, capacity, and discoverability are tracked separately, and bundle delivery alone leaves completion unconfirmed. Assignment details show pinned settings, actor, time, and paginated desired history.

### Assignment API

Server-verified administrator authority is required (machine owners, bootstrap JWTs, and machine credentials denied). Let `M = /api/admin/machines/{node_id}/apps`.

| Route | Body or query |
| --- | --- |
| `GET M` | `limit` (default `50`, max `100`), exclusive `after_revision_id` |
| `GET M/{revision_id}` | History `limit`, exclusive `before_generation` |
| `PUT M/{revision_id}` | `digest`, `expected_generation`, optional `replicas` |
| `DELETE M/{revision_id}` | `expected_generation` |
| `POST M/{revision_id}/replace` | `expected_generation`, `target: {revision_id, digest, expected_generation, replicas?}` |

Writes need an active enrollment (`expected_generation: 0` creates an assignment), and `replicas` accepts `1`–`100` (omitted uses definition default on create and keeps count on scale). Changes return `202`, identical completed retries return `200`, and conflicts return `409`. `GET M` also returns `capacity: {budget, requested}`, in `cpu_millicores`, `memory_bytes` and `ephemeral_storage_bytes`; `budget` is `null` when capacity is unknown. A change that does not fit returns `409` `insufficient_resources`, with one `fields` entry per resource (`resources.cpu`, `resources.memory`, `resources.ephemeral_storage`). At most `100` assignments can be pending (including unacknowledged removals), and oversized changes keep the last valid bundle.

## Runtime delivery, drain, and removal

Runtime runs CPU `"reusable"` instances in `"persistent"` and `"single-shot"` modes (`"single-session"` unsupported). Each instance runs in a gVisor Pod with a private Service. Node advertises ready instances and checks capacity, and Control Center collects Node discovery responses.

| Setting | Default | Behavior |
| --- | --- | --- |
| `RuntimeAppDrainTimeout` | `12h` | `0s`–`12h` for sessions to finish after withdrawal (`0s` ends immediately) |
| `DrainTimeout` | `RuntimeAppDrainTimeout + 10m` (`12h10m`) | `>= RuntimeAppDrainTimeout` for machine drain confirmation (both `0s` expires immediately) |

After Node confirms registration removal, Runtime deletes the Pod and Service and reports cleanup. Node restarts or expired registrations can end sessions early.

Normal removal withdraws assignments and waits for app cleanup and machine drain. Forced removal stops Node early and preserves its volumes. Public access can end before app cleanup finishes.

Registration cleanup requires Node Deployment absent and zero Node Pods remaining. Retired enrollments fetch terminal cleanup bundles and acknowledge cleanup, which re-enrollment requires. See [machine status](machine-status.md) and [tunnel removal](machine-tunnels.md#rotate-connectors-drain-and-remove-machines).
