# Fleet discovery

Control Center polls enrolled machines through their protected routes and publishes a cached, fleet-wide list of the app runners they advertise, along with their endpoints, at public, read-only `GET /discovery`. It serves this Node-compatible JSON inventory through Cloudflare Tunnel, and fleet discovery is disabled by default.

## Enable fleet discovery

1. Run [end-to-end tests](development.md#end-to-end-tests).
2. Share the [Ed25519 signing configuration](discovery-auth.md#configure-the-signing-key) and source database across API replicas.
3. Set `CloudflareIngressApproved = true` and `DiscoveryEnabled = true`, expose read-only `GET /discovery` via HTTPS proxy, and restrict the API origin. Add `DiscoveryGrants` only for explicit private destinations.

The aggregate is public. Each machine's `/discovery` requires a machine-bound bearer token. Public app hosts and direct origins deny discovery and management paths.

`GET /discovery` returns `503` when disabled and cached JSON when enabled. An unfiltered `200 []` means no advertised runners. Check collection separately. `/healthz` and `/readyz` report API and database health.

`orchestrator` is the orchestrator's Ethereum address when Node advertises it. `address` is its public HTTPS base URL. Use `GET /discovery?orchestrator=0x…` to filter by address. Matching ignores case, and repeated values match any supplied address. Malformed query strings return `400`.

Use `GET /discovery?app=example` to return runners whose app name matches regardless of case. Repeat `app` to match any supplied name.

Use `GET /discovery?gpu=H100` to return runners with a matching GPU name. It matches as Node's [GPU filters](https://github.com/livepeer/node/blob/main/docs/http-api.md#gpu-filters) do: `H100` and `h100 80gb` match `NVIDIA H100 80GB HBM3`, and `L4` does not match `NVIDIA L40S`. Repeat `gpu` to match any supplied name. An empty value matches runners without a GPU name.

Combine filters to apply all of them. The response omits orchestrators with no matching runners. [GPU apps](app-registry.md#gpu-apps) says which runners name a GPU.

## Source selection and polling

A fleet refresh worker derives sources from the tunnel ledger at startup, on committed changes, and every `ConfigReconcileInterval` (default `1m`), with no manual list. It runs apart from the per-machine configuration pass, so a slow pass doesn't leave the selection stale. Failed DB reads keep the prior selection, confirmed removals drop the source and cache immediately, and empty selections are valid.

Selection excludes unverified provisioning generations, removed enrollments, and blocked ingress. Approved offline generations stay selected across restarts, and draining sources stay selected to observe withdrawals. Follow [tunnel cleanup order](machine-tunnels.md#rotate-connectors-drain-and-remove-machines) before retirement.

Each poll signs a local discovery token ([verify ingress](discovery-auth.md#verify-discovery-ingress)), and signing failures deny that poll while healthy sources continue. Polling enforces verified HTTPS, `3s` timeout, zero env proxies/cookies/redirects, Node's destination policy and shared response body limit.

Control Center ignores peer metadata and never polls its own discovery endpoint. Credential updates apply on the next poll, and HTTP reads never trigger polls.

## Caching, merging, and diagnosis

`DiscoveryRefreshInterval` defaults to `5m` and `DiscoveryMaxFailedRefreshes` to `6` (`0` evicts on first failure). Failures keep prior records and timestamps until eviction while polling continues, and valid empty responses clear that source immediately. In-memory cache clears on restart, so replicas can temporarily serve different snapshots during rolling restarts.

Node decodes envelopes, identities, and timestamps, then merges complete runner records with extensions, exact JSON numbers, and original observation times. The newest record wins, with deterministic source ordering on ties. The aggregate omits protected hostnames and peer metadata, blocks records from unexpected owners, and filters unsafe runner URLs individually. Fix public routes in Node's `ServiceURL`, `ProxyURLTemplate`, or proxy registration. The aggregate leaves published records unchanged.

Admins inspect `GET /api/admin/discovery` for selection freshness, source lifecycle/generation, collection state (`uninitialized`, `healthy`, `retained`, `evicted`), last success, failures, cached records, bounded transport outcomes, signer availability, and blocked publication. Collection turns stale after `2 × DiscoveryRefreshInterval` and selection after `2 × ConfigReconcileInterval` without eviction. Fleet responses over Node's shared body limit log a warning without truncation and may be rejected by consumers.

Status correlates with assignment, bundle, and registration reports, while applied deployments and external reachability need separate checks. Status and logs omit credentials and source URLs, and metric labels omit session and credential identities.

| Failure | Action |
| --- | --- |
| Stale selection or failed reconciliation | Restore DB access and treat failed reads as stale selection |
| Auth failure | Check signing key ID, node ID, public keys, and ingress digest ([key rotation](discovery-auth.md#rotate-signing-keys)) |
| Wrong public routes | Fix Node route config and wait for next poll |
