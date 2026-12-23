# App registry

The app registry holds immutable revisions of HTTP workloads. Administrators manage the registry and assign revisions to machines.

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

[[apps]]
name = "my-app"
path = "/my-app"
```

Run images as a non-root user. If the image defaults to root, set `container.user` to a nonzero numeric `UID:GID`. Test pulls and startup during deployment. Onchain apps require a positive price.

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

## Publish and retire revisions

Publishing requires membership in an active orchestrator, including for administrators.

1. Sign in as an administrator, open **Administration → App catalog**, and select **Create app**. Choose the slug of an existing catalog you can publish to. The default is `control-center`.
2. Paste TOML, select **Validate definition**, fix field errors, review normalized output, and select **Publish definition**.
3. For updates, select the app and choose **Publish new revision** (refresh base and revalidate on conflicts).

Open an app to inspect history, original TOML, normalized settings, and publication details. **Retire revision** permanently retires a revision while keeping history.

Every workload belongs to one catalog. Administrators can publish and retire revisions for catalogs with no active members; otherwise, catalog members have those rights. Catalog membership is separate from orchestrator membership. Catalog paths are lowercase and match case-insensitively. Different workloads in one catalog can expose the same public `[[apps]]` name.

Publishing a definition that matches an active revision returns that revision, including after formatting-only edits. A match to a retired revision returns `409 revision_retired`. Change the definition to publish a new revision. The latest revision can be retired.

### Publish from a publisher catalog

1. Sign in, open **Publisher catalogs**, and create a catalog with an available slug. The slug is lowercased and your account becomes the first member.
2. Select **Create app** in your catalog and provide TOML with one or more `[[apps]]`. Use a local workload key for the top-level `name`. For example, `music` in catalog `acme` has the catalog path `acme/music`, and a public entry named `visualizer` or `Acme/Visualizer` becomes `acme/visualizer`. New public names use the catalog prefix. An update can retain public names from its publication base. Names within a definition that collide case-insensitively after normalization invalidate the definition. Public names already reserved by another catalog remain with the workloads that use them.
3. Validate and publish the definition. All catalog members have equal rights to publish or retire any revision in the catalog. Revisions are attributed to the publisher. An administrator assigns a revision and replica count to serve it. Discovery matches public app names case-insensitively and can return multiple registered endpoints with the same name.

Open **Members** in the catalog to invite a teammate, remove a member, or leave. An invitation link expires after 24 hours and one signed-in account can accept it while the inviter still has access. The last active member must wait until someone else joins before leaving.

You must belong to an active orchestrator to create or join a catalog. Each account can belong to three catalogs, including those it creates. You can add named workloads until a catalog has 20, including in `control-center` and migrated catalogs. You can publish new revisions of existing workloads at the limit. Retiring a revision keeps the workload slot and its history. One TOML workload can expose up to 1,024 public `[[apps]]` entries, such as separate FFmpeg endpoints.

For a publisher catalog with no active members, open **Administration → Recover publisher membership**. The `control-center` catalog is managed by administrators. An administrator can restore access to a verified account that belongs to an active orchestrator and has a free catalog slot. The catalog keeps its revisions and assignments.

### Catalog API

Routes under `/api/admin/apps` require administrator authorization.

| Route | Purpose | Body |
| --- | --- | --- |
| `POST /api/admin/apps/validate` | Validate a new app | `source_toml`, optional `catalog` |
| `POST /api/admin/apps/{name}/validate` | Validate an update within the app's catalog | `source_toml`, optional `expected_head_revision_id` |
| `GET /api/admin/apps` | List apps | — |
| `GET /api/admin/apps/{name}` | View app and revisions | — |
| `GET /api/admin/apps/{name}/revisions/{id}` | View revision and TOML | — |
| `POST /api/admin/apps` | Publish a new app | `source_toml`, optional `catalog` |
| `POST /api/admin/apps/{name}/revisions` | Publish revision | `source_toml`, `expected_head_revision_id` |
| `POST /api/admin/apps/{name}/revisions/{id}/retire` | Retire revision | `expected_state_version` |

For new administrator submissions, `catalog` defaults to `control-center`. New definitions include at least one explicit `[[apps]]` entry.

List routes accept `limit` (default `50`, max `100`) and exclusive cursors `after_name` and `before_revision`. Mutations return the revision and `changed`, stale preconditions return `409`, and validation errors report fields.

Use a single URL-encoded path segment for `{name}` in admin routes, such as `acme%2Fmusic`. A revision's `catalog_path` is its lookup path. The revision's `name` is the local workload key used by Runtime.

Signed-in users can list their catalogs with `GET /api/publisher/catalogs` (`limit`, `after_slug`). Those who belong to an active orchestrator can create one with `POST /api/publisher/catalogs` (`slug`). Catalog members can use `/api/publisher/catalogs/{slug}/apps` for the same app operations and pagination as `/api/admin/apps`, using the unqualified workload key for `{name}`. Publish and retire requests use the same fields shown above. Publisher writes are audited with the actor that performed them.

| Publisher team route | Purpose | Body |
| --- | --- | --- |
| `GET /api/publisher/catalogs/{slug}/members` | List active members | — |
| `POST /api/publisher/catalogs/{slug}/invitations` | Issue a link token and expiration | — |
| `POST /api/publisher-invitations/preview` | Show the catalog and expiration | `token` |
| `POST /api/publisher-invitations/accept` | Join the catalog | `token` |
| `DELETE /api/publisher/catalogs/{slug}/members/{user_id}` | Remove a member or leave | — |
| `POST /api/admin/publisher/catalogs/{slug}/recover` | Restore access for an existing verified account when no active members remain | `email` |

### Publish from CI

Upgrade all API replicas to a version that supports service accounts before issuing or using their credentials.

A publisher team can create a service account scoped to its catalog. Its token can list and inspect apps, validate TOML, and publish revisions; set `can_retire` at creation to also allow permanent retirement. Publication requires a current team member to belong to an active orchestrator.

Use a team member’s human session for these routes, relative to `/api/publisher/catalogs/{slug}/service-accounts`. To create or rotate credentials, the caller must belong to an active orchestrator.

| Route | Purpose | Body |
| --- | --- | --- |
| `GET` on the collection | List accounts and active credential IDs with `limit` and `after_id` | — |
| `POST` on the collection | Create an account and issue its first credential | `name`, optional `can_retire` |
| `POST /{account_id}/credentials` | Rotate credentials | — |
| `DELETE /{account_id}/credentials/{credential_id}` | Revoke a credential | — |
| `DELETE /{account_id}` | Disable the account and all its credentials | — |

Store the returned token in CI secrets. Tokens expire after 30 days. Rotation limits existing tokens to at most one more hour: update CI, then revoke the old token. Each account allows three live credentials; at the limit, revoke one or wait for expiry before rotating. After an administrator recovers a catalog with no live members, the new team must issue fresh credentials.

For an existing workload, set `CONTROL_CENTER_URL` and supply `PUBLISHER_TOKEN` from CI secrets. This job reads the head, validates TOML, and publishes against that revision:

```bash
set -euo pipefail
app="$CONTROL_CENTER_URL/api/publisher/catalogs/acme/apps/music"
auth="Authorization: Bearer $PUBLISHER_TOKEN"

head=$(curl -fsS -H "$auth" "$app" | jq -er '.app.head.revision_id')
jq -n --rawfile source app.toml '{source_toml: $source}' |
  curl -fsS -H "$auth" -H 'Content-Type: application/json' --data-binary @- "$app/validate"
jq -n --rawfile source app.toml --arg head "$head" \
  '{source_toml: $source, expected_head_revision_id: $head}' |
  curl -fsS -H "$auth" -H 'Content-Type: application/json' --data-binary @- "$app/revisions"
```

For a new workload, validate at the catalog's `/apps/validate` route and submit the same draft to `/apps`.

## Assign revisions to machines

Open **Administration → Machine fleet**, choose **Manage apps**, and pick an app, revision, and replica count. Review the listed secret names and keys before assigning or replacing the revision. Placement lets the workload receive those operator secrets under the orchestrator's app policy.

Multiple revisions coexist with one assignment per revision and enrollment. New catalog revisions keep existing assignments unchanged, and scaling keeps the pinned definition and digest. New assignments reject retired revisions and policy-incompatible prices, while existing ones can scale or recover. Rollback assigns or replaces with an eligible prior revision.

**Machine capacity.** Runtime reports the resources it gives apps: the node's allocatable CPU, memory and ephemeral storage, less 1 CPU, 1 GiB of memory and 1 GiB of storage for management. An assignment, replica change or replacement is refused with `409` `insufficient_resources` when the resource limits of all present assignments, each times its replicas, would exceed that budget. The refusal names each resource, with the total needed and the budget, and saves nothing. Apps an operator denied keep their reservation. A change that does not raise a resource's total is always accepted, so a machine whose budget shrank can still be scaled down. Changes to one machine are serialized, so concurrent requests cannot claim the same capacity. The page shows the assigned limits against the budget and disables changes that do not fit. Removals free their resources at once here, but Runtime counts instances until their cleanup completes, so new work can wait as `resource_refused` until then. Without a report from the current enrollment in the last two minutes, the capacity is unknown: changes are accepted, and Runtime refuses work that does not fit when it applies the assignment.

**Replace revision** drains the source and stages the target.

- Matching replica limits above one roll within the shared limit. Each successor must be ready and registered before the next source is withdrawn. Target failure pauses replacement.
- A limit of one or differing limits requires source cleanup first.
- Rolling cleanup blocks replica edits and replacement chains. A blocked sequential target cannot be replaced. Removing the target continues source removal. Wait for cleanup acknowledgement before reassigning a removed revision.

- Equal replica limits `> 1` roll within that combined limit, waiting for each successor to become ready and registered before withdrawing another source and pausing on target failure.
- Limit `1` or differing limits complete source cleanup first.
- Replica edits and replacement chains are blocked during rolling cleanup, and blocked sequential targets cannot be replaced again.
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
