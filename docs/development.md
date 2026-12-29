# Development

Run commands from the repository root. The Go API, web UI, and host bootstrap live in `api/`, `ui/`, and `runtime/`.

## Run locally

Use Go 1.27.5+, Node.js 22.12+, and TLS-enabled PostgreSQL 15+. Configure Supabase using [the API config example](../api/config.example.toml) and [initial setup](operations.md#initial-setup).

```sh
go mod download
npm --prefix ui ci
make api
# Second terminal
make ui
```

Open [http://localhost:5173](http://localhost:5173). Migrations run on startup.

The local example sets `DevelopmentHTTP = true` with a separate DB and fresh enrollments. For local enrollment tests, bind the API on the private dev network, set `PublicAPIURL` to the HTTP URL reachable by hosts and Pods, and run bootstrap with matching `LIVEPEER_API_URL` and `LIVEPEER_ALLOW_DEVELOPMENT_HTTP=1`.

Vite proxies `/api` to the local API. Production builds use `VITE_CONTROLCENTER_API_URL`, `VITE_CONTROLCENTER_SECRETS_URL` and `VITE_SUPABASE_URL` from [`ui/production.env`](../ui/production.env) by default, and the generated `_headers` Content-Security-Policy allows the browser to fetch only those origins. Add the **UI origin** to the API's `AllowedOrigins`.

To test the deployed SPA fallback, generated `_headers`, and bootstrap routes with local R2, build the UI and run `npx wrangler dev --env-file /dev/null` in `ui/`.

## Run checks and CI

```sh
make test
make build
npm --prefix ui run test:browser
npm --prefix ui run test:worker
```

- **Database tests** — need `TEST_DATABASE_URL` for a disposable PostgreSQL with DB and test-role creation privileges (skipped when unset).
- **Browser tests** — run Chrome with mocks against a test build served by `vite preview` on port `4173` with its generated `_headers`. Any Content-Security-Policy violation fails the test.
- **Real-process tests** — set `NODE_BINARY` and `LIVEPEER_NODE_TEST_BINARY` to the compatible Node binary (Flux/gVisor cluster tests are opt-in).
- **App Pod policy test** — only Kubernetes evaluates the policy. Set `LIVEPEER_KUBE_TEST_API` to a disposable cluster's API without authentication, such as `kubectl proxy`, and run `go test ./api/internal/controlplane/machineconfig -run TestAppPodPolicyConfinesGPUs`.

[CI](../.github/workflows/ci.yml) runs on PRs, `main` pushes, and manual dispatch. Hidden-file checks allow `.github/`, `.gitignore`, and `.dockerignore` and reject other dot-prefixed tracked paths, including inside `.github/`.

CI runs `gofmt`, race tests (PostgreSQL, Node, cloudflared, Traefik, VictoriaMetrics, VictoriaLogs, vmagent fixtures), `go vet`, Staticcheck, Govulncheck, UI build/browser/Worker tests, Wrangler production dry-run, and bootstrap/remote-runner/Runtime tests.

After changing `GVISOR_VERSION` in [the installer](../runtime/bootstrap-livepeer.sh), run `python3 tools/gvisor-nvidia-drivers.py`. It downloads that gVisor release, checks it against the release's checksums, and writes the NVIDIA driver versions its `nvproxy` supports to [`runtime/gvisor/nvidia-drivers.json`](../runtime/gvisor/nvidia-drivers.json). Control Center compares machines' drivers with that list. CI fails when the file and the pinned release disagree.

If the file's diff removes driver versions, check the machine list in **Administration** for machines that use them before merging. Machines take the update anyway, and their GPUs stay unusable until the operator installs a supported driver. Control Center learns the new list in the same deploy that starts the host updates, so it cannot warn operators before that.

[Vulnerability scan](../.github/workflows/security.yml) runs daily at 08:23 UTC and on manual dispatch. It runs Govulncheck, checks third-party components that Dependabot does not update (such as K3s, Flux and what K3s bundles), and scans the API image with [Trivy](../.github/scripts/scan-api-image.sh). The job pulls the image by digest from the latest successful publish to `main`. The image scan fails when Trivy does not finish, does not see the image's Alpine packages and Go modules, or finds a high or critical vulnerability with a fixed release. The upstream check uses [`tools/upstream-check.py`](../tools/upstream-check.py). Run `python3 tools/upstream-check.py --help` for details.

- **Results** — upstream advisories and API image findings are in Security > Code scanning (categories `upstream-components` and `api-image`) and in the run summary. One open `security` issue collects a comment per failed run and closes when all three scans pass (set `SECURITY_ISSUE_ASSIGNEES` to assign it). Newer upstream releases are listed in one open `dependencies` issue, with the files each update changes.
- **Run the upstream check locally** — it needs PyYAML from `tools/requirements.txt`, in a virtual environment: `python3 -m venv /tmp/upstream-check && . /tmp/upstream-check/bin/activate && pip install -r tools/requirements.txt`. Then `python3 tools/upstream-check.py` (it uses `GITHUB_TOKEN`, `GH_TOKEN` or `gh auth token`). Without PyYAML, `make test` skips the tool's tests.
- **Exceptions** — an upstream advisory checked by hand that does not apply goes in `IGNORED` in the tool, with the reason. The entry stops matching when the pin moves, so the next version is checked again. An API image advisory goes in [`.github/trivyignore.yaml`](../.github/trivyignore.yaml) with the reason and an expiry date, after which it is checked again.

[Build](../.github/workflows/build.yml) validates API, secrets, Runtime, and Grafana images on Linux `amd64`/`arm64` for PRs, `main`, and manual runs. Trivy scans both final API images, Alpine packages and the Go modules compiled into `controlcenter`, and lists the findings in the run summary. On `main` pushes a high or critical finding with a fixed release in the `amd64` image (the published architecture) blocks publishing; on other runs, and for `arm64`, it is a warning. The API image build upgrades its Alpine packages for each new commit, because the Alpine base image changes only with point releases. Govulncheck separately checks for reachable Go vulnerabilities in the source. After checks pass on a `main` push, [Publish images](../.github/workflows/publish.yml) builds each deployable `linux/amd64` image once and pushes it to GHCR as `ghcr.io/livepeer/controlcenter-<name>:sha-<commit>` (`api`, `secrets`, `grafana`, `runtime`, `connector`, `node`). The managed Node image uses the Node release in `go.mod`; CI checks that its binary reports that release and carries the runtime image's wrapper before pushing it. The run summary and `release` artifact list the digests. Machines pull runtime, connector, and node anonymously; the other packages are private. Published tags are never replaced, so reruns reuse existing images. The Runtime, connector and Node images of an earlier commit are tagged again when nothing in them changed (`.github/scripts/image-inputs.sh`), so that such a release leaves machines alone; raise `recipe` in that script to rebuild them anyway.

After a successful `main` build, [Notify staging](../.github/workflows/deploy-dispatch.yml)
signals the deployment repository through its GitHub App. The deployment repo
releases the backend and UI together to staging. A maintainer manually starts
**Deploy prod** there for production.

Set the repository variable `DEPLOYER_APP_CLIENT_ID` and the
`DEPLOYER_APP_PRIVATE_KEY` and `DEPLOYER_REPOSITORY` secrets in the main-only
`deploy-dispatch` environment. Use the destination's repository name without its
owner for `DEPLOYER_REPOSITORY`. Install the App on that destination with
`Actions: write` so the notifier can start staging.

## Run Runtime and end-to-end tests

### Unit and host tests

```sh
python3 -m unittest discover -s runtime/tests
```

macOS runs host-safe tests with system Bash, GNU fixtures, Python 3, `jq`, and Ed25519 `openssl` (Secrets signature tests). Run Linux host checks and the firewall container via `make test-runtime`.

### Remote Runtime tests

```sh
make test-runtime REMOTE=<ssh-host>
make test-runtime REMOTE=<ssh-host> REF=<commit>
```

The first command tests current `runtime/` files (including uncommitted changes). `REF` selects a commit. Only `runtime/` is transferred.

- **Local** — Git, Python `3.10+`, OpenSSH configured for `<ssh-host>`.
- **Remote Linux** — Bash, Python `3.10+`, ShellCheck, `jq`, `bzip2`, standard shell/archive/checksum utilities, sudo-less Docker socket access, network access for images/packages (`kubectl`/PyYAML skip if absent).

Find logs and `result.json` in `.remote-test-results/<run-id>/`. The command exits nonzero on test, transport, or cleanup failure. After interruption, inspect the printed IDs for leftover remote containers or directories before cleanup or retry.

### End-to-end tests

Use the separate `e2e-clankery` harness per its `README.txt`.
