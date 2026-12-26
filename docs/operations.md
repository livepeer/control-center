# Operations

For production Compose, registry, UI, and bootstrap releases, see [production deployment](../deploy/README.md).

## Initial setup

1. Copy `api/config.example.toml` to `api/config.toml` and create its secret files.
2. Publish the Runtime image and set `RuntimeImage` to its digest. [Runtime prerequisites](../runtime/README.md#prerequisites)
3. In your Supabase project's authentication settings, enable sign-in methods, enable the OAuth server when connecting apps, and allow the redirect URL `http://localhost:5173/auth/callback`.

Supabase Auth and the database must belong to the same trusted project. `make api` loads `api/config.toml`.

When someone signs in to another app with a console account, Supabase Auth issues a session with that app's client ID. The REST API rejects those sessions with `403` `app_session_refused`, and the secrets service rejects them with `401`. Control Center MCP uses a dedicated OAuth client and tokens for the unified `/mcp` endpoint. [Control Center MCP](mcp.md)

Once other apps sign people in, configure `lpcc.app_session_claims` as the Supabase project's Custom Access Token hook under **Authentication → Hooks** (a Postgres function in schema `lpcc`). The hook binds Control Center MCP tokens to the unified `/mcp` endpoint. For other app sessions, it adds the person's Grafana role (`grafana_role`) and telemetry filters (`vm_access`). Administrators can read all telemetry, and members can read telemetry for their orchestrators. Switch the hook off before rolling back the migration that introduced it, because Auth requires the configured hook to issue tokens.

Set the Supabase OAuth server's authorization path to `/oauth/consent` so people approve app sign-ins in the console. The consent page names the app and its redirect destination, and it follows Supabase Auth only to an HTTPS address or to a helper on the person's own computer. Building the console with `VITE_CONTROLCENTER_GRAFANA_URL` links each orchestrator and machine to its Grafana dashboards.

## Manage orchestrators and members

An orchestrator's canonical owner is its lowercase recipient Ethereum address, independent of network or payment settings. Members share machines, secrets, and app policies. Administration is global.

### Claim an orchestrator

1. In onchain mode, select **Add orchestrator**, enter an active Arbitrum One address, and wait for the activity check.
2. Download the challenge JWT (no trailing newline) and sign its exact bytes.

   ```sh
   livepeer chain sign message --message-file ./orchestrator-claim.jwt \
     --keystore-file <file> --keystore-password-file <file> --output json
   ```

   Any [EIP-191](https://eips.ethereum.org/EIPS/eip-191) `personal_sign` signer, like [`cast wallet sign`](https://www.getfoundry.sh/reference/cast/wallet/sign), also works. Pass the file's contents, not its path:

   ```sh
   cast wallet sign --keystore <file> "$(cat orchestrator-claim.jwt)"
   ```

   Safe (multisig) addresses are not supported.

3. Paste `signature` into the console.

Claiming adds membership, selects the orchestrator, and displays its enrollment command. One claim enrolls multiple machines, and each address is claimable once.

In offchain mode, **Add orchestrator** creates the zero-address workspace by default, or enter a distinct Ethereum address for another workspace. The shared [Vault policy](operator-secrets.md#deploy-the-secrets-service-and-vault) covers new orchestrators.

### Retire an orchestrator

A current member can select **Retire orchestrator** in the workspace. Global administrators can also retire any address under **Administration → Orchestrators**. Administrators must give a reason on either page.

**Graceful** drains machines that checked in within `TunnelStatusTTL` (default two minutes). Recent contact can come from a status report under the current credential, an app receipt, a configuration fetch, or a configuration digest check. Other machines retire immediately. **Immediate** retires all machines at once and can interrupt active sessions. If a graceful drain stalls, select **Retire remaining machines**.

Retirement immediately closes enrollment and operational access and permanently reserves the address. Members can track removal under **Retired orchestrators**. Administrators can also see who retired the orchestrator or forced machine removal, and why. Host and provider cleanup can continue after history shows **Retired**. [Machine cleanup](machine-tunnels.md#rotate-connectors-drain-and-remove-machines)

Once a retirement is recorded, its migration protects the history and address reservation against rollback.

### Block an orchestrator address

Global administrators can use **Administration → Blocklist** to select an active workspace or enter an orchestrator address. A reason is required to block or unblock an address.

Blocking immediately retires any existing workspace and removes its machines, including machines with pending drains. This can interrupt active sessions. Cleanup continues in the background. A blocked address cannot be claimed or used to enroll machines. After unblocking, a retired workspace remains permanently retired and an unclaimed address is eligible for the normal claim process.

Deploy the API to every replica before publishing the blocklist page or adding entries. In environments that publish UI changes automatically, deploy the API separately first. Keep blocklist enforcement on every replica serving claims while entries are active.

### Membership and migrations

Stateless invitations expire in `24h` and work once. Member removals and departures log to `lpcc.admin_audit_events`. Removing a member preserves orchestrators and machines, and the last member cannot leave.

Ownership migrations need fresh Control Center and secrets databases and refuse populated ownership tables. Ciphertext authenticates ownership metadata, so editing owner fields cannot reassign secrets.

## Manage administrator access

In the sign-in project's settings, open **Authentication → Sign In / Providers → Email** and enable **Confirm Email**. Verify administrator email addresses. Admins initiate signup themselves and ignore unsolicited confirmations. Losing email confirmation blocks new grants while active admins remain.

`DefaultAdminEmail` (`DEFAULT_ADMIN_EMAIL`) seeds one pending grant only when zero active grants exist. Recipients claim grants by signing in with a confirmed account. Use **Administration** to grant by exact email or revoke another admin.

Changing `DefaultAdminEmail` keeps pending and deleted-account grants, and new accounts cannot inherit claimed grants. Revoke a grant before reassigning a mailbox because account recovery or linked identities can keep access.

### Recover administrator access

If the sole admin is inaccessible, deleted, or mistyped, inspect `lpcc.administrator_grants` over a trusted DB connection and run this transaction with real values. Keep history and account associations intact.

```sql
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL lock_timeout = '2s';
SELECT pg_advisory_xact_lock(1129073483, 2);
WITH revoked AS (
  UPDATE lpcc.administrator_grants
  SET revoked_at = now(), revision = revision + 1
  WHERE grant_id = '<STALE_GRANT_UUID>'::uuid AND revoked_at IS NULL
  RETURNING grant_id, revision
)
INSERT INTO lpcc.admin_audit_events
  (actor_kind, actor_id, action, target_kind, target_id, revision, outcome,
   reason)
SELECT 'system', 'operator:<YOUR_OPERATOR_ID>', 'administrator.revoke',
       'administrator_grant', grant_id::text, revision::text, 'success',
       'recovery'
FROM revoked;
COMMIT;
```

Confirm one row was inserted. Correct `DefaultAdminEmail` and restart. A fresh grant is seeded only if no active grants remain.

## Update machines in stages

A release can change what runs on machines: the Node, K3s, or the host components. A machine then drains, updates and takes work again. `MachineRollout` in `config.toml` decides when:

- `"automatic"` (default): every machine drains as soon as the release is deployed.
- `"staged"`: machines keep their workload and go on taking work until an administrator admits them.

With `"staged"`, under **Administration**, **Machine fleet**:

1. Tick a few machines and select **Update selected**. **Select next** ticks the first machines in the list that wait and report. It updates nothing by itself.
2. Wait until they are up to date, ready, and run their apps.
3. Tick and update the others in groups.
4. **Pause** takes back admitted machines that have not started to drain. That is a short time for a machine that is online. Machines that already update finish. Nothing can be updated until **Resume**, also after a newer release. With no admitted machine, there is nothing to pause: no other machine starts by itself.

| State | Meaning |
| --- | --- |
| Up to date | Runs the workload of this release |
| Waiting | Serves its previous workload until it is admitted |
| Admitted | Drains with the next configuration pass, or when it is online again |
| Paused | Was admitted before the pause |
| Updating | Drains or installs the release. Sessions can keep a machine draining up to `DrainTimeout` |
| Unverified | Does not report, so it is unknown which workload it should get. It can be admitted once it reports |

After a start, the API first goes over the machines to compare them with its release. Until that pass ends, the states are those from before, and no machine can be admitted.

- **What waits:** a release, and changed fleet settings such as the onchain template. Keep the RPC secret files that the previous template names until every machine is up to date: a machine that waits, drains or does not report can still need them.
- **What does not wait:** a change that concerns one machine and drains it anyway. These are a credential refresh, a new tunnel address, and host components that must be verified before the machine serves again: after an installer run, an incomplete host update, or when they belong to another release than the one last verified there, such as on a restored disk. The machine takes the release at the same time.
- **`CloudflareBaseDomain`** gives every machine a new address, so changing it drains the whole fleet at once, also with `"staged"`, and takes the release along.
- **Restoring the database** from a backup made before the last finished updates drains the machines that were updated since, also with `"staged"`, because it no longer knows their host release.
- **A newer release** that changes what a machine runs needs a new admission, also for a machine that was admitted and does not report: it waits when it is back. A release that changes nothing for the machine keeps its admission. A paused rollout stays paused until **Resume**, which gives back only admissions to what the machines still wait for, or until none of the paused machines waits any more, such as after its removal. Machines that already update go on, to the newest release.
- **What a stage does not cover:** a release with new machine images restarts the App Reconciler, the connector and the telemetry agents on all machines at once, without a drain.
- **A release that changes nothing on machines,** such as one for the console only, reuses the Runtime, connector and Node images of an earlier commit. Then no machine drains or restarts anything, and none waits.
- **Changing to `"automatic"`,** or removing the setting, drains every machine that waits, at once.
- **Rollback:** the rollout state needs no database migration. To go back to a release without `MachineRollout`, remove the setting in the same deployment that changes the images, not before. Machines that still wait keep running, because that is the workload they serve. Machines that were already updated drain back, all at once.

The API behind it, for administrators. `revision` is `rollout.revision` in `GET /api/admin/overview`, where every machine has its `update` state:

```text
POST /api/admin/rollout/admit   {"revision":"<REVISION>","node_ids":["<NODE_ID>"]}
POST /api/admin/rollout/pause   {"revision":"<REVISION>"}
POST /api/admin/rollout/resume  {"revision":"<REVISION>"}
```

`control_machine_updates{state}` in `/metrics` counts the machines in each state. Machines that stay in `waiting` run an older release than Control Center, so do not leave a rollout unfinished.

## Operate onchain payments

Onchain is the default ([deployment install](../deploy/README.md#install)). Control Center fills in each claimed address as recipient on registration and reconciles template updates automatically. Advertised onchain apps require a positive USD `hour` or `fixed` price ([app registry](app-registry.md#write-a-definition)).

### RPC rotation and runtime grants

To rotate RPC endpoints and process-scoped grants, add an immutable `rpc_secret` file named by the SHA-256 of its exact bytes (including trailing newline) and update template `rpc_secret`. The API rehashes the owner-only file on every read. Keep referenced RPC versions for held workloads and rollback, and let changes follow normal app and session drain.

Grant requests need a fresh signature from the enrolled runtime key after Pod checks. That key installs with management credentials before secrets setup. Onchain grants bypass the secrets service, and registrations without a runtime key fail.

### Monitoring, backups, and removal

**Runtime status** shows the configured onchain address and local admission. For remote handoff health, check `onchain.handoff` on the `runtime` component in `GET /api/machines/<NODE_ID>/status`. Redeemer confirms tickets. See [machine status](machine-status.md).

The API's `/metrics` also reports the database connection pool (`control_db_*`) and the latest per-machine configuration pass (`control_config_reconcile_last_pass_seconds`, `control_config_reconcile_last_pass_end_timestamp_seconds`). Rising `control_db_wait_duration_seconds_total` means queries wait for a connection, which shows up as `keeping previous configuration` warnings and slow rollouts. Grafana's **Control plane** dashboard charts these with the API's other metrics.

Machine removal can leave pending tickets unredeemed, and forced removal revokes submission grants and stops Node early. Keep consistent backups of `/data/onchain.sqlite` with sidecars, plus separate redeemer DB and wallet backups. Recipient, chain, and controller stay immutable across re-enrollment.

Private endpoints need exact `IP:port` `rpc_grants` and `redeemer_grants` for the orchestrator only (apps receive zero RPC or redemption grants or credentials). Losing onchain readiness keeps the private Node Service reachable for management and cleanup.
