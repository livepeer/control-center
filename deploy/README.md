# Self-hosted deployment

Livepeer's hosted staging and production environments release the backend and
UI together through the hosted release pipeline.
Use the configuration below to operate a separate installation.

Docker Compose runs the Go API, persistent image registry and its read-only
proxy, payment redeemer, operator secrets service, Vault, machine telemetry
storage (VictoriaMetrics, VictoriaLogs and Grafana), and Cloudflare Tunnel
connector. The web UI and bootstrap files are served separately by Cloudflare
Workers; see [UI hosting](#ui-hosting).
Set the PostgreSQL and sign-in service endpoints in the private `config.toml`.
Both must belong to the same project.

| Hostname | Origin | Routes |
| --- | --- | --- |
| `controlcenter.livepeer.live` | Cloudflare Worker `controlcenter-ui-production` (route `controlcenter.livepeer.live/*`) | UI with SPA routes such as `/auth/callback` and `/invite`, `/bootstrap.sh`, versioned `/bootstrap/releases/*` from R2 |
| `controlcenter-api.livepeer.live` | `http://localhost:43811` | API public listener: `/api/*` (CORS for `AllowedOrigins`), `/v1/*`, `/discovery`, `POST /redemption/tickets`, `/healthz` (machines request it at installation and at host updates), and configured MCP endpoints |
| `controlcenter-registry.livepeer.live` | `http://localhost:53812` | Read-only OCI registry `/v2/*` |
| `controlcenter-secrets.livepeer.live` | `http://localhost:23812` | Operator secrets API |
| `controlcenter-grafana.livepeer.live` | `http://localhost:13812` | Telemetry dashboards; sign-in with a console account |

The application ports and the registry upload port `63812` bind only to
`127.0.0.1`. The cloudflared container uses host networking so the configured
`localhost` origins resolve to the host. Its token is mounted as a private file
and selected with `TUNNEL_TOKEN_FILE`.

The API listens twice. `Listen` (`43812`) serves every route, including the
`/internal/*` callbacks used by the redeemer and the secrets service, and is
reachable only on the Compose networks. `PublicListen` (`43811`) is the tunnel
origin: it omits `/metrics` and `/internal/*`, except the secrets-service
metadata and membership callbacks that a secrets service on another host
reaches over HTTPS with the shared metadata token, and that host's telemetry
endpoints, which take `SecretsHostTelemetryTokenFile`
([secrets host telemetry](../docs/telemetry.md#secrets-host-telemetry)). It forwards
`POST /redemption/tickets` to `RedeemerUpstreamURL` as `/tickets`. Keep the
redeemer URL in Node configurations (`redeemer_url` in `onchain.json`) on the
API hostname.

`GET /internal/deployment` on `Listen` reports the API's baked Git revision and
the `RuntimeImage`, `RuntimeConnectorImage` and `RuntimeNodeImage` it loaded at
startup. It needs no credential, but answers only loopback peers without
forwarding headers, so query it from inside the API container. Other
containers, the host port and the tunnel get `403` or `404`.

## Install

Place the source checkout in `/opt/controlcenter`, install Docker Engine with
Compose and Buildx, and enable `docker.service`. Copy `config.example.toml` to
`config.toml` in this directory and supply the real values. Place the secret
files named in `compose.yaml` in `secrets/`. Keep the directory mode `0700`,
secret file mode `0600`, and deployed secret ownership `65532:65532` so the
non-root API and cloudflared processes can read their respective mounts.
Keep the configuration readable by UID 65532 as well.

Create `compose.env` in this directory for Compose interpolation settings.
For an existing deployment, rename its current Compose interpolation file to
`compose.env` and update your Compose commands to pass `--env-file compose.env`.

Generate `secrets/jwt-signing-key.pem` as an Ed25519 PKCS#8 PEM key; see the
[discovery authentication guide](../docs/discovery-auth.md). Preserve this key
and machine credential secrets across upgrades. The registry uses the persistent
`controlcenter_registry-data` Docker volume.

Allow `https://controlcenter.livepeer.live/auth/callback` in the sign-in
service's redirect URLs and keep the Site URL on the same origin. Keep
email confirmation enabled. The initial administrator signs in using the
verified address in `DefaultAdminEmail`. The UI origin must also appear in
`AllowedOrigins` in `config.toml` and in `SECRETS_ALLOWED_ORIGIN` in
`secrets-service.env`; browsers are refused any other origin.

The Compose network enables IPv6 because direct database endpoints can
be IPv6-only. The host needs working IPv6 egress for such an endpoint.

Prepare the required [operator secrets service and Vault](../docs/operator-secrets.md#deploy-the-secrets-service-and-vault)
before starting the complete deployment. They use the same Compose file.

Deployment mode and chain identity are fixed at first startup. For local
development, set `Mode = "offchain"`. [API configuration](../api/config.example.toml)

Copy `redeemer.example.toml` to `redeemer.toml` and `onchain.example.json` to
`onchain.json`. Create these owner-only files, readable by UID 65532:

- `secrets/onchain-rpc/<sha256>`: HTTPS RPC URL. Name the file with the SHA-256
  of its exact bytes (`shasum -a 256 <rpc-file>`) and set `rpc_secret` in
  `onchain.json` to that hash.
- `secrets/onchain-webhook-auth`: random secret of at least 32 bytes.
- `secrets/redeemer/keystore.json`, `password`, and `rpc`: redeemer wallet inputs.
- `secrets/redeemer/auth-url`: `http://api:43812/internal/redemption/authorize`.
- `secrets/redeemer/auth-headers`: `Authorization: Bearer <onchain-webhook-auth>`.

Every `main` commit also has published linux/amd64 images in GHCR, listed in the
[Publish images](../docs/development.md#run-checks-and-ci) run summary.
The runtime, connector and node digests there can be used for `RuntimeImage`,
`RuntimeConnectorImage` and `RuntimeNodeImage` instead of local builds; machines
pull them anonymously. To build and publish images from this directory instead,
set `NODE_IMAGE` to the compatible upstream Node release digest. The first
command starts only the registry:

```sh
LIVEPEER_REDEEMER_IMAGE="$NODE_IMAGE" docker compose --env-file compose.env up -d registry
docker build -f ../runtime/Dockerfile -t 127.0.0.1:63812/controlcenter/runtime:staging ..
docker push 127.0.0.1:63812/controlcenter/runtime:staging
docker build -f ../runtime/services/Dockerfile.tunnel \
  --build-arg RUNTIME_IMAGE=<registry/runtime@sha256:digest> \
  -t 127.0.0.1:63812/controlcenter/connector:staging ../runtime/services
docker push 127.0.0.1:63812/controlcenter/connector:staging
docker build -f ../runtime/services/Dockerfile.node \
  --build-arg NODE_IMAGE="$NODE_IMAGE" \
  --build-arg RUNTIME_IMAGE=<registry/runtime@sha256:digest> \
  -t 127.0.0.1:63812/controlcenter/node:staging ../runtime/services
docker push 127.0.0.1:63812/controlcenter/node:staging
```

Use the public registry hostname and returned digests for `RuntimeImage`,
`RuntimeConnectorImage`, and `RuntimeNodeImage` in `config.toml`. Set
`LIVEPEER_REDEEMER_IMAGE` in `compose.env` to the same managed Node digest as
`RuntimeNodeImage`. Start the complete deployment, then
[publish a bootstrap release](#bootstrap-releases):

```sh
docker compose --env-file compose.env up -d --build --wait
```

Onchain is the default; startup requires valid payment settings. Control Center
configures each machine automatically. The redeemer retains its wallet and
`redeemer-data` volume.

Production requires Cloudflare. Configure the account, zone, certificate permissions,
and every public and management address in `TunnelNodeAddresses` before enrollment.
Follow the [machine tunnel runbook](../docs/machine-tunnels.md) for setup and cutover.

## Telemetry storage

Machines push metrics and logs to the API, which checks each machine's
telemetry token and stamps its identity before writing to VictoriaMetrics and
VictoriaLogs. Both stores are on the internal `telemetry` network and are not
published. Grafana is not on that network: it reads the stores only through
vmauth. See [machine telemetry](../docs/telemetry.md).

Create the data directories, owned by UID 65532, before the first start:

```sh
sudo install -d -m 0700 -o 65532 -g 65532 /opt/controlcenter-telemetry \
  /opt/controlcenter-telemetry/victoriametrics \
  /opt/controlcenter-telemetry/victorialogs \
  /opt/controlcenter-telemetry/grafana
```

Retention defaults to 30 days for metrics and 14 days for logs, with logs also
capped at 50 GiB. Override them in `compose.env` with `TELEMETRY_METRICS_RETENTION`,
`TELEMETRY_LOGS_RETENTION` and `TELEMETRY_LOGS_MAX_DISK`. Plan about 6 MB of
metrics per machine per day; log volume depends mostly on app output. Back up
`/opt/controlcenter-telemetry/grafana` with the deployment; the stores can be
rebuilt from new data if lost.

Each store stops a query after 30 seconds and runs at most 8 at a time; further
queries wait up to 10 seconds for a turn. VictoriaMetrics also refuses a query
that it estimates would need more than 512 MiB.

Do not move VictoriaMetrics back to a release before v1.158.0: an older release
cannot search the metrics that v1.158.0 or later has written.

People sign in to Grafana with their Control Center account, and in no other
way. Administrators get the Admin role and see everything. Members of an
orchestrator get the Editor role and see that orchestrator's metrics and logs.
Anyone else can sign in but sees nothing. Grafana does not decide this: it
sends each person's own token with every query to vmauth (`vmauth.yaml`), which
checks the token and adds the filters it carries, written by
`lpcc.app_session_claims` ([operations](../docs/operations.md#initial-setup)).

1. Add the `controlcenter-grafana.livepeer.live` public hostname to the
   deployment tunnel with origin `http://localhost:13812`. Put no Cloudflare
   Access application in front of it: people have to reach Grafana to sign in.
2. In the sign-in settings, enable the OAuth server with authorization path
   `/oauth/consent`, register Grafana as a confidential client with redirect
   address `<GRAFANA_ROOT_URL>/login/generic_oauth`, and set
   `lpcc.app_session_claims` as the Custom Access Token hook.
3. Set `TELEMETRY_TOKEN_ISSUER` (`https://<sign-in-host>/auth/v1`),
   `GRAFANA_OAUTH_CLIENT_ID`, `GRAFANA_SIGNOUT_URL` (the console's address)
   and, for another hostname, `GRAFANA_ROOT_URL` in `compose.env`.
4. Put the client secret in `secrets/grafana-oauth-client-secret`.

Without these settings the Grafana container exits instead of starting.

Alerting, snapshots and public dashboards are off, because people who are not
administrators can edit, and Grafana's own proxy goes only to vmauth.
The dashboards in the Telemetry folder come from `deploy/grafana/dashboards`
and cannot be changed in the UI; administrators and members can add their own
beside them. The [Administrators folder](#administrators-folder) comes from
`deploy/grafana/admin-dashboards` the same way. Set `TelemetryEnabled = false`
in `config.toml` to stop telemetry fleet-wide.

Grafana once signed administrators in through Cloudflare Access instead. That
mode is gone, and `GRAFANA_SIGN_IN`, `CF_ACCESS_TEAM_DOMAIN` and
`CF_ACCESS_AUD` are no longer read. An account that mode created cannot sign
in with the console: start Grafana on an empty
`/opt/controlcenter-telemetry/grafana` when moving over.

### Administrators folder

The Administrators folder holds the dashboards of Control Center's own
components, **Control plane** and **Secrets host**. Their series carry no
orchestrator address, so members see no data in them, but Grafana creates the
folder open to everyone. To hide it, an administrator does this once for each
Grafana database:

1. In Grafana, open **Dashboards**, then the **Administrators** folder.
2. Choose **Folder actions**, then **Manage permissions**.
3. Remove the **Editor** and **Viewer** roles, and keep **Admin**.

Members (Editor) and people with no orchestrator (Viewer) then can neither open
nor find these dashboards; for someone already signed in this can take a
minute. Restarts and dashboard changes keep the restriction; check it after a
Grafana upgrade. Repeat the steps whenever Grafana creates the folder again,
for example on an empty `/opt/controlcenter-telemetry/grafana` or after
someone deletes the folder.

<a name="assistant-access"></a>

## MCP

MCP is available at `<PublicAPIURL>/mcp` and uses one OAuth sign-in.

When upgrading, publish the console with the new OAuth consent screen before
enabling the new client. Share the connection details after every API replica
serves the unified endpoint with the new client ID.

1. In Supabase, enable the OAuth server and configure the
   `lpcc.app_session_claims` custom access token hook. [Operations](../docs/operations.md#initial-setup)
2. Register a new public OAuth client named `Control Center MCP` so people
   authorize the unified tools, including app policy updates. Add the redirect
   URIs for the clients you use.

   | Client | Redirect URI |
   | --- | --- |
   | Claude connector | `https://claude.ai/api/mcp/auth_callback` |
   | Claude Code | `http://localhost:3118/callback` |
   | Codex | Register the exact callback URL the setup command prints on port 3118, including any server-specific suffix. [Codex callbacks](https://learn.chatgpt.com/docs/extend/mcp?surface=cli#oauth-client-registration-and-callbacks) |
   | Antigravity App, CLI, or IDE | `https://antigravity.google/oauth-callback`. [Antigravity redirect URIs](https://antigravity.google/docs/mcp/#redirect-uris-and-dynamic-client-registration) |

3. Set `CONTROL_CENTER_MCP_OAUTH_CLIENT_ID` in `compose.env` and
   [redeploy the full stack](#operate) so the API, vmauth, and both telemetry
   backends join the MCP network. Use the same client ID, signing key, and
   HTTPS `PublicAPIURL` on all API replicas. An empty setting disables MCP.
   For TOML, use `ControlCenterMCPOAuthClientID` and remove the legacy
   `AssistantClientID` setting or CLI flag.

For custom backends, set `MCPMetricsURL` and `MCPLogsURL` in `config.toml`.
Outside Compose, use `MCP_METRICS_URL` and `MCP_LOGS_URL` in place of the old
`ASSISTANT_METRICS_URL` and `ASSISTANT_LOGS_URL`. If you use a custom issuer
URL, set `MCPTelemetryIssuer` in `config.toml` and override vmauth's
`MCP_TELEMETRY_ISSUER` in Compose to match. The URL must end in
`/internal/mcp-telemetry`.

Clients that read `GET /api/operator/config` should use `mcp_client_id` in
place of `assistant_client_id`.

For client commands and sign-in steps, see the [Control Center MCP guide](../docs/mcp.md).

### Permissions and rates

See the [MCP guide](../docs/mcp.md#permissions) for permissions. Telemetry is
enabled by default. To opt out on a self-hosted installation, set
`TelemetryEnabled = false`; the connector still serves operator tools.

The API signs a 45-second telemetry credential with ES256 using a key derived
from the shared Ed25519 deployment seed. vmauth verifies the credential and
applies the user's read filters. After rotation, vmauth can take up to five
minutes to refresh the verification key. Moving to an independently rotatable
ML-DSA key requires a compatible verifier. The pinned vmauth release rejected
ML-DSA-65 tokens in local testing.

MCP allows two requests per second per person with a burst of 60. vmauth allows
up to four concurrent MCP queries. Update monitoring to use
`control_mcp_requests_total`.

## UI hosting

The UI is a Workers Static Assets project configured in
[`ui/wrangler.jsonc`](../ui/wrangler.jsonc). Static files come from the Vite
build, with SPA fallback for unknown paths. `/bootstrap*` and `/api*` always run
[`ui/worker`](../ui/worker/index.ts) instead, so they never return the UI's
HTML. Response headers and caching for static files are in
[`ui/public/_headers`](../ui/public/_headers): fingerprinted `/assets/*` are
immutable and HTML revalidates on every load, so clients pick up a release on
their next navigation.

Cloudflare account prerequisites:

- An R2 bucket named `controlcenter-bootstrap` (no public access; the Worker
  reads it through its binding).
- A proxied DNS record for `controlcenter.livepeer.live` in the `livepeer.live`
  zone. With no other origin, use `AAAA 100::`; the Worker route serves every
  request.
The hosted release pipeline publishes the Worker alongside the backend. The
build reads the API, secrets service, and sign-in service origins from the
[production](../ui/production.env) or [staging](../ui/staging.env) settings,
or from the build environment. The browser's Content Security Policy only
allows requests to those origins. The secrets and sign-in origins must match
the corresponding API settings in [the configuration example](config.example.toml).
Publish only browser-safe values in these files.

The build renders [`ui/_headers.template`](../ui/_headers.template) into
`_headers` with an enforced Content-Security-Policy
([`ui/security-headers.ts`](../ui/security-headers.ts)). Browser tests run
under that policy and fail on any violation. After changing it, check sign-in,
machines, administration and secrets on staging with the browser console open
before proposing it for production.

## Bootstrap releases

The UI Worker serves bootstrap files from the `controlcenter-bootstrap` R2
bucket. `/bootstrap.sh` is the object `bootstrap.sh` and is never cached;
`/bootstrap/releases/<id>/<file>` is `releases/<id>/<file>` and is immutable.
Missing files return a plain-text `404` with `no-store`. Every loader embeds its
release's bundle URL under `https://controlcenter.livepeer.live/bootstrap/releases/`,
so published releases must stay in the bucket.

From the repository root, package the checked-out commit under a new release
ID, then publish it. Use one release ID per commit:

```sh
NEW_RELEASE_ID="$(date -u +%Y%m%dT%H%M%SZ)-$(git rev-parse --short=12 HEAD)"
python3 tools/package-bootstrap.py --release-id "$NEW_RELEASE_ID" --output deploy/bootstrap
python3 tools/publish-bootstrap.py --release-id "$NEW_RELEASE_ID"
python3 tools/publish-bootstrap.py --activate "$NEW_RELEASE_ID"
```

The build machine needs Python 3.10+, Git, and R2 write access in one of two
ways:

- **R2's S3 API:** set `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` and
  `CLOUDFLARE_ACCOUNT_ID`. This takes an API token limited to Workers R2
  Storage Bucket Item Read and Write on the one bucket: the key ID is the
  token's ID, and the secret is the SHA-256 of its value. Automated deploys use
  this.
- **wrangler:** install Node.js 22.12+ and run `npm --prefix ui ci`, then use
  `npx wrangler login --env-file /dev/null` or set `CLOUDFLARE_API_TOKEN` and
  `CLOUDFLARE_ACCOUNT_ID`. wrangler refuses bucket-limited tokens, so this needs
  account-wide R2 access.

`python3 tools/publish-bootstrap.py --bucket <bucket> --check` only reads the
active loader. Target hosts need none of these. By default the
packager uses `RuntimeImage` in `staging-images.json` and the public
`https://controlcenter.livepeer.live` origin. Supply `--runtime-image` with
another compatible published digest and `--public-origin https://your-host` for
a custom deployment. Confirm anonymous Linux amd64 pulls and compatibility with
the deployed API, Node and connector before activation.

Each release retains the complete bundle, `SHA256SUMS`, its exact `bootstrap.sh`,
and `release.json` containing checksums, source revision/dirty-state evidence,
asset hashes and recorded image metadata when available. Only tracked
installer assets are packaged; add any newly required helpers/templates to Git
before packaging. The loader includes the bundle checksum. The packager stages
the complete local release and refuses reused IDs. The publisher checks that
the release's files agree, uploads the loader last, and reads every object
back. It skips identical objects and refuses to replace a published file with
different content. `--activate` switches `/bootstrap.sh` only after the whole
release reads back intact.

Activation only moves forward. The candidate's `source_commit` must be the
active release's commit or descend from it in the local Git history, so a slow
publish of an older commit cannot replace a newer loader. Packaging and
publishing runs that share `deploy/bootstrap` take the same lock, but the lock
is local: publish from one machine. Automation should activate only releases
built from the current tip of its deployment branch. Never put credentials in a
release. Keep
`deploy/bootstrap` and the activation and validation records with the
deployment artifacts.

To roll back or switch branches, set `RETAINED_RELEASE_ID` to the ID of the
retained release to restore.

```sh
python3 tools/publish-bootstrap.py --activate "$RETAINED_RELEASE_ID" --rollback
```

`--all` publishes every release under `deploy/bootstrap/releases`, which
restores a bucket from the retained directory.

Check the public script content type/body, its referenced bundle/checksum,
anonymous image pulls, and a prepared disposable Debian/Ubuntu host. Check both
the initial loader download and shell exit status in automated acceptance; a
plain POSIX pipeline can mask failure of an empty initial download. Reruns must
retain saved credentials and image selection. Record focused evidence with the
release; broader host lifecycle and application acceptance remain separate gates.

## Operate

```sh
cd /opt/controlcenter/deploy
docker compose --env-file compose.env ps
docker compose --env-file compose.env logs --tail=100 api registry-proxy cloudflared
curl --fail http://127.0.0.1:43811/readyz
curl --fail http://127.0.0.1:43811/api/config
docker compose --env-file compose.env exec api wget -q -O - http://127.0.0.1:43812/internal/deployment
curl --fail http://127.0.0.1:13812/api/health
curl --fail http://127.0.0.1:23813/ready
curl --fail http://127.0.0.1:23814/metrics
docker compose --env-file compose.env up -d --build --wait
curl --fail --head https://controlcenter.livepeer.live/bootstrap.sh
```

Docker restarts the services after host reboot. Public registry requests allow
only GET and HEAD; publish images through the loopback port on the SSH host.
Use digest-pinned image references for enrolled machines and retain referenced
images when updating production. Only pass `--volumes` to
`docker compose --env-file compose.env down` if you intend to delete the stored
images.
