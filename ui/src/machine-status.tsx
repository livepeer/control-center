import { useEffect, useState } from 'react'
import type { Session } from '@supabase/supabase-js'
import { CircleAlert, CircleCheck, CircleHelp, Minus } from 'lucide-react'
import { api, APIError } from './api'
import { appEvidenceAt, classifyReadiness, nextReadinessExpiry, observationState, type ReadinessSnapshot, type ReadinessState } from './readiness'

type AppInput = { generation: number; apps_digest?: string }
type Probe = { observed_at: string; due_at: string; expires_at: string; success: boolean; failures: number; started: boolean }
type Instance = { revision_id: string; generation: number; activation_generation: number; instance_id: string; pod_uid?: string; runner_id?: string; app_id?: string; phase: string; ready: boolean; registered: boolean; capacity: number; sessions: number; reason?: string; workload_reason?: string; deadline?: string; withdrawal_id?: string; drain_expired_at?: string; forced?: boolean; removal_published_at?: string; terminated_at?: string; registration_gone?: boolean; node_observed_at?: string; node_expires_at?: string; accepted_sequence?: number; startup_deadline?: string; probe?: Probe }
type AssignmentObservation = { revision_id: string; generation: number; activation_generation: number; reason?: string; instances: number; ready: number; registered: number; cleanup_pending: number; node_expires_at?: string; probe_expires_at?: string }
type Apps = { managed_secrets?: boolean; secrets_identity_ready?: boolean; secrets_encryption_ready?: boolean; secrets_protocol?: number; secret_rollouts?: Record<string,{generation:number;desired:string;applied?:string;reason?:string}>; desired_generation: number; desired_digest?: string; reason?: string; instances: Instance[]; assignments?: AssignmentObservation[]; instances_total?: number; instances_omitted?: number; owner_recreated_at?: string }
type GPUDevice = { pci_address: string; device_id: string; kernel_driver?: string; model?: string; uuid?: string }
type GPUs = { error?: string; driver_version?: string; devices: GPUDevice[] | null; omitted?: number }
type GPUSandbox = { gvisor: string; driver_supported: boolean; supported_drivers?: string[]; installed?: string }
type GPUSupport = { state: string; reason?: string; smoke?: string; smoke_at?: string; allocatable?: number }
type GPUStatus = { usable: boolean; reason?: string; allocatable?: number }
type Component = { gpus?: GPUs; gpu_sandbox?: GPUSandbox; gpu_support?: GPUSupport; gpu_status?: GPUStatus; observer_id?: string; observer_started_at?: string; component: string; observed_at?: string; received_at?: string; expires_at?: string; fresh: boolean; current: boolean; ready: boolean; reason: string; clock_uncertain: boolean; delivery_reason?: string; apps_error?: string; apps?: Apps; connector_observed_at?: string; connector_expires_at?: string }
type Assignment = { revision_id: string; digest: string; name: string; version: string; revision: number; generation: number; activation_generation: number; desired: string; replicas: number; start_allowed: boolean; completed_at: string | null; failure?: string; health: { type: string; interval: string; timeout: string; failure_threshold: number } }
type Membership = { state: string; queried_at?: string; observed_at?: string; expires_at?: string }
export type MachineObservation = ReadinessSnapshot & { onchain?: { desired: { recipient?: string } }; node_id: string; hostname: string; lifecycle: string; requested: AppInput; delivered?: AppInput; delivery_reason?: string; assignments: Assignment[]; assignments_omitted: boolean; components: Component[]; tunnel: { enabled: boolean; ready: boolean; reason: string; verified_at?: string; expires_at?: string; cleanup_complete: boolean }; discovery_enabled: boolean; discovery_initialized: boolean; discovery_selection_stale: boolean; discovery_selection_expires_at?: string; discovery_source?: { state: string; selection_reason: string; stale: boolean; expires_at?: string; failures: number; transport_outcome?: string; last_attempt?: string; last_success?: string; publication_blocked: boolean }; membership: Record<string, Membership>; server_time: string }

const readinessLabels = {
  ready: 'Ready to receive work',
  pending: 'Readiness pending',
  partial: 'Partially ready to receive work',
  unverified: 'Readiness unverified',
  blocked: 'Not ready to receive work',
  inactive: 'Not accepting work',
}
export type MachineReadinessSummary = ReadinessSnapshot & { report_state?: string; last_observed_at?: string | null; last_config_fetch_at?: string | null; gpu_driver_version?: string; gpu_sandbox?: GPUSandbox; gpu_status?: GPUStatus }

function useReadiness(snapshot: ReadinessSnapshot) {
  const { readiness_evidence: evidence, readinessRequestedAt: started } = snapshot
  const [, setTick] = useState(0)
  const now = performance.now()
  const age = now - (started ?? -Infinity)
  const expiresAt = evidence && started !== undefined ? started + nextReadinessExpiry(evidence, age) : Infinity
  useEffect(() => {
    if (!Number.isFinite(expiresAt)) return
    const timer = window.setTimeout(() => setTick(tick => tick + 1), Math.max(0, Math.ceil(expiresAt - performance.now())))
    return () => window.clearTimeout(timer)
  }, [expiresAt])
  return { state: classifyReadiness(snapshot, now), age }
}

// The time of the last runtime report, for a machine whose reports stopped.
function since(value?: string | null) { return value && Date.parse(value) > 0 ? `since ${new Date(value).toLocaleString()}` : '' }

function machineStatusSummary(machine: MachineReadinessSummary) {
  const labels: Record<string, string> = { observed: 'Runtime reporting', stale: `Offline ${since(machine.last_observed_at)}`.trim(), clock_uncertain: 'Clock uncertain' }
  return machine.terminal ? 'Cleanup pending' : labels[machine.report_state || ''] || (machine.last_config_fetch_at ? 'Config requested' : 'Enrolled')
}

export function MachineReadinessBadge({ machine }: { machine: MachineReadinessSummary }) {
  const { state } = useReadiness(machine)
  // A stale runtime report means the machine stopped reporting; say so instead
  // of the readiness label, which can only read unverified without reports.
  const offline = state !== 'inactive' && !machine.terminal && machine.report_state === 'stale'
  const summary = offline ? since(machine.last_observed_at) : machineStatusSummary(machine)
  // Without reports any readiness, even a blocker, is unverified: show amber.
  const tone = offline ? 'unverified' : state
  return <div className="machine-readiness"><span className={`machine-status ${tone}`}><span className="status-dot" />{offline ? 'Offline' : readinessLabels[state]}</span>{summary && <span className="machine-report-state">{summary}</span>}</div>
}

// The machine's NVIDIA driver, and whether the gVisor release that host updates
// install supports it. A host with GPU support off does not need it to.
export function MachineGPUDriver({ machine }: { machine: MachineReadinessSummary }) {
  const { gpu_driver_version: driver, gpu_sandbox: sandbox, gpu_status: status } = machine
  if (!driver) return null
  const unsupported = sandbox && !sandbox.driver_supported && status && status.reason !== 'gpu_support_off'
  return <span className={`machine-gpu-driver${unsupported ? ' unsupported' : ''}`}>NVIDIA driver {driver}{unsupported && `, not supported by gVisor ${sandbox.gvisor}`}</span>
}

const reasons: Record<string, string> = {
  runtime_pending: 'Waiting for Node deployment to become ready',
  certificate_pending: 'Waiting for tunnel certificates',
  tls_or_route_pending: 'Waiting for tunnel endpoints to pass verification',
  discovery_excluded: 'This node is excluded from fleet discovery',
  secrets_unavailable: 'Secret delivery is unavailable; startup is waiting for secret preflight', secrets_denied: 'Secret delivery was denied; check assignment access', secret_missing: 'A required secret or key is missing', secret_invalid: 'Delivered secret data could not be validated',
  pci_unavailable: 'PCI devices could not be read',
  startup_pending: 'Waiting for app startup', onchain_startup_pending: 'Waiting for the onchain Node to start',
  onchain_not_ready: 'Onchain Node is not ready; inspect credential delivery, retained onchain state, RPC and rate source', sandbox_pending: 'Sandbox or Pod network setup is pending', invalid_app_payload: 'Downloaded app input is invalid',
  onchain_pending: 'Waiting for the target onchain configuration', onchain_incompatible: 'App price is incompatible with the target onchain mode', resource_refused: 'Insufficient resources for this assignment', gpu_unavailable: 'Waiting for a GPU: the machine has too few for its apps. Scale down or remove apps that use GPUs, or restore the GPU', cleanup_prerequisite: 'Waiting for previous revision cleanup', cleanup_pending: 'Waiting for earlier instance cleanup', generation_failed: 'App configuration could not be rendered', invalid_definition: 'App definition is invalid', unsupported_instance_mode: 'Instance lifetime is not supported', unsupported_stop_signal: 'Configured stop signal is not supported', image_pull_failed: 'Container image could not be pulled', container_start_failed: 'Container could not start', startup_failed: 'Startup deadline expired', readiness_failed: 'Configured readiness check failed', memory_limit: 'Container exceeded its memory limit', scheduling_refused: 'Kubernetes refused scheduling', isolation_failed: 'Sandbox isolation could not start', state_recovery_failed: 'App Reconciler state recovery failed; management repair remains available', registration_reset: 'Node registration was lost or expired', node_registration_recreated: 'Node registration was recreated; previous work is unconfirmed', clock_uncertain: 'Observation clock is uncertain', process_lost: 'App process disappeared', process_failed: 'App process failed', observation_pending: 'App state could not be observed', fetch_or_publication_failed: 'Configuration fetch or artifact publication failed', access_denied: 'Discovery bearer authentication was denied', credential_unavailable: 'Discovery credential is unavailable', unreported: 'No observation received', input_regression: 'Older app input was refused', registration_failed: 'Node registration failed', registration_pending: 'Node registration is pending', node_unavailable: 'Node registration service is unreachable', node_request_failed: 'Node rejected the registration request', heartbeat_response: 'Node registration response is invalid', heartbeat_ttl: 'Node registration expiry is invalid', registration_auth_failed: 'Node rejected registration credentials', tls_pending: 'Waiting for TLS', drain_pending: 'Drain or cleanup is pending', runtime_offline: 'Runtime has no fresh report', reconcile_failed: 'Flux resource reconciliation failed', cleanup_failed: 'Resource cleanup failed', ownership_conflict: 'Tunnel resource ownership conflicts', provisioning_pending: 'Tunnel provisioning is pending', ingress_pending: 'Waiting for ingress authentication configuration', denied_destination: 'Discovery destination was refused', dns: 'Discovery DNS lookup failed', timeout: 'Discovery collection timed out', http_error: 'Discovery source returned an error', redirect: 'Discovery source redirected the request', transport_error: 'Discovery source could not be reached', unsupported_stop_signal_field: 'Host does not support the requested stop signal', stop_signal_unverified: 'The configured stop signal could not be verified; admission is withheld', process_failed_to_start: 'App process failed to start', registration_cleanup_failed: 'Registration cleanup failed', clock_state_unavailable: 'Clock state is unavailable', app_cleanup_pending: 'App cleanup remains pending', drain_timeout: 'Drain deadline expired', input_unavailable: 'App input is unavailable', publication_failed: 'App artifact publication failed', serving_failed: 'App artifact serving failed', failed: 'Component reported failure', offline: 'Component has no ready observation', connector_observation_stale: 'No fresh connector readiness observation', applying: 'Resource reconciliation is pending', ready: 'Ready', removed: 'Removed', rollout_pending: 'Waiting for the new configuration to apply', cleanup_unconfirmed: 'Cleanup is unconfirmed',
}
function reason(code?: string) { return code ? reasons[code] || code.replaceAll('_', ' ') : '' }

export const gpuReasons: Record<string, string> = {
  gpu_support_off: "GPU support is off, or the host's bootstrap does not report it. The host administrator turns it on by rerunning bootstrap with --gpu.",
  gpu_feature_missing: "The host's GPU record says it offers GPUs, but its host features do not include them, so Control Center does not deliver GPU workloads. Rerun bootstrap on the host.",
  gpu_check_failed: "The host stopped offering GPUs because its GPU check failed. The host's bootstrap log says why; once it is fixed, rerun bootstrap with --gpu.",
  gpu_smoke_failed: "The host stopped offering GPUs because its GPU smoke test failed. logs/gpu-smoke.log on the host says why; once it is fixed, rerun bootstrap with --gpu.",
  gpu_driver_not_loaded: 'No GPU uses the NVIDIA driver: it is not loaded, or the GPUs are bound to another driver.',
  gpu_none_detected: 'The host offers GPUs, but its report lists none, such as after a GPU fell off the bus.',
  gpu_inventory_unreadable: 'The GPU inventory could not be read, so this is unverified; Control Center keeps delivering GPU workloads.',
  gpu_driver_unsupported: 'gVisor does not support this NVIDIA driver, so Control Center stopped delivering GPU workloads. Install and hold a supported driver.',
  gpu_none_allocatable: 'No GPU is allocatable: the GPU device plugin has not registered any yet, or has marked them all unhealthy.',
  gpu_driver_unknown: "The machine did not report its NVIDIA driver version, so it is unknown whether gVisor supports it. Check on the host that the driver is loaded, such as with nvidia-smi.",
  gpu_host_update_pending: 'The machine still has to take a host update, which installs the gVisor release that Control Center checked its driver against.',
  gpu_some_unallocatable: 'Some GPUs cannot be allocated; the device plugin may have marked them unhealthy.',
}
const smokeOutcomes: Record<string, string> = { passed: 'passed', skipped: 'did not run', failed: 'failed' }

// Whether apps can use the GPUs, and why not. CPU apps are unaffected.
function GPUUsability({ status, support, note }: { status?: GPUStatus; support?: GPUSupport; note: string }) {
  if (!status) return null
  const why = status.reason ? ` ${gpuReasons[status.reason] || reason(status.reason)}` : ''
  const allocatable = status.allocatable === undefined ? '' : ` · ${status.allocatable} allocatable`
  return <>
    <p><strong>GPU apps:</strong> {status.usable ? `Usable${allocatable}` : `Not usable${allocatable}`}{note ? ` · ${note}` : ''}.{why}</p>
    {support?.smoke && <p><strong>Last GPU smoke test:</strong> {smokeOutcomes[support.smoke] || support.smoke} · {date(support.smoke_at)}. <span className="muted">A past check by the host, not current proof.</span></p>}
  </>
}

// Which drivers an unsupported one can be changed to.
function supportedDrivers(driver: string, supported: string[] = []) {
  if (supported.length === 0) return ''
  const branch = driver.split('.')[0]
  return supported[0].startsWith(`${branch}.`)
    ? ` Supported ${branch} drivers: ${supported.join(', ')}.`
    : ` It supports no ${branch} driver; the newest it supports in each branch: ${supported.join(', ')}.`
}

// GPUs come from files the host administrator controls: a claim, not a measurement.
function GPUInventory({ gpus, sandbox, status, support, note }: { gpus?: GPUs; sandbox?: GPUSandbox; status?: GPUStatus; support?: GPUSupport; note: string }) {
  const devices = gpus?.devices ?? [], total = devices.length + (gpus?.omitted ?? 0)
  const driver = gpus?.driver_version ? `driver ${gpus.driver_version}` : devices.some(d => d.kernel_driver === 'nvidia') ? 'driver version unknown' : 'NVIDIA driver not loaded'
  const summary = !gpus ? 'Not reported' : gpus.error ? `Detection failed: ${reason(gpus.error)}` : total === 0 ? 'None detected' : `${total} NVIDIA GPU${total === 1 ? '' : 's'} · ${driver}`
  return <section aria-label="GPUs">
    <p><strong>GPUs:</strong> {summary}{gpus && note ? ` · ${note}` : ''}. <span className="muted">Reported by the machine, not measured.</span></p>
    <GPUUsability status={status} support={support} note={note} />
    {sandbox && gpus?.driver_version && <p><strong>gVisor driver support:</strong> gVisor {sandbox.gvisor}, which this Control Center installs, {sandbox.driver_supported ? 'supports' : 'does not support'} NVIDIA driver {gpus.driver_version}.{sandbox.driver_supported ? '' : ` It accepts only listed driver versions.${supportedDrivers(gpus.driver_version, sandbox.supported_drivers)}`}{sandbox.installed && sandbox.installed !== sandbox.gvisor ? ` This machine still runs gVisor ${sandbox.installed}, which was not checked.` : ''}</p>}
    {devices.length > 0 && <div className="table-scroll"><table><thead><tr><th>MODEL</th><th>PCI ADDRESS</th><th>KERNEL DRIVER</th></tr></thead><tbody>{devices.map(d => <tr key={d.pci_address}>
      <td>{d.model || `Unnamed NVIDIA device 10de:${d.device_id}`}{d.uuid && <><br /><code className="muted">{d.uuid}</code></>}</td>
      <td><code>{d.pci_address}</code></td>
      <td>{d.kernel_driver === 'nvidia' ? 'NVIDIA' : d.kernel_driver ? `${d.kernel_driver} (not the NVIDIA driver)` : 'None bound'}</td>
    </tr>)}</tbody></table></div>}
    {!!gpus?.omitted && <p className="muted">{gpus.omitted} more not listed.</p>}
  </section>
}
function date(value?: string | null) { return value && Date.parse(value) > 0 ? new Date(value).toLocaleString() : 'Unobserved' }
function alive(value: string | undefined, now: number) { return !!value && Date.parse(value) > now }
function freshObservation(c: Component | undefined, clock: number) { return !!c?.received_at && c.fresh && !c.clock_uncertain && alive(c.expires_at, clock) }

function currentAssignment(view: MachineObservation, runner: Component | undefined, a: Assignment, clock: number) {
  const apps = runner?.apps
  if (!freshObservation(runner, clock) || !runner?.current || apps?.desired_generation !== view.requested.generation) return undefined
  if (view.delivered?.generation === view.requested.generation && view.delivered.apps_digest && apps.desired_digest !== view.delivered.apps_digest) return undefined
  // Assignment preflight describes desired input; artifact stages retain their
  // original identities and cannot establish that an old Flux failure cleared.
  return apps.assignments?.find(o => o.revision_id === a.revision_id && o.generation === a.generation && o.activation_generation === a.activation_generation)
}

function WorkReadiness({ view, offlineSince }: { view: MachineObservation; offlineSince?: string }) {
  const { state, age } = useReadiness(view)
  const evidence = view.readiness_evidence
  const inactive = state === 'inactive'
  const offline = offlineSince !== undefined && !inactive
  const title = offline ? `Offline ${since(offlineSince)}`.trim() : state === 'unverified' ? 'Work readiness unverified' : readinessLabels[state]
  // The heading reads unverified while offline; the checks below keep their states.
  const tone = offline ? 'unverified' : state
  const HeadingIcon = tone === 'ready' ? CircleCheck : inactive || tone === 'blocked' ? CircleAlert : CircleHelp

  type Check = { label: string; state: Exclude<ReadinessState, 'inactive'> | 'disabled'; detail?: string }
  const checks: Check[] = []
  if (evidence) {
    const add = (label: string, observation: typeof evidence.node | undefined) => {
      const state = observation ? observationState(observation, age) : 'disabled'
      checks.push({ label, state, detail: state !== 'unverified' ? reason(observation?.reason) : undefined })
    }
    add('Node deployment', evidence.node)
    if (evidence.onchain) add('Onchain admission', evidence.onchain)
    const { apps } = evidence
    const { state, admitted, blocker, pending } = appEvidenceAt(apps, age)
    const appIssue = reason((blocker ? apps.blocker : pending ? apps.pending : undefined)?.reason)
    checks.push({
      label: 'Apps', state,
      detail: apps.complete && apps.requested === 0 ? 'No apps assigned.' :
        `${admitted > 0 && admitted < apps.requested ? 'At least ' : ''}${admitted} of ${apps.requested} requested replicas have current Node admission evidence.${appIssue ? ` ${appIssue}.` : ''}`,
    })
    add('Tunnel provisioning', evidence.ingress)
    add('Discovery inventory', evidence.discovery)
  }

  const status = { ready: 'Ready', partial: 'Partially ready', pending: 'Pending', blocked: 'Blocked', unverified: 'Unverified', disabled: 'Disabled' }
  return <section className={`work-readiness ${tone}`} aria-label="Work readiness">
    <div className="readiness-heading"><HeadingIcon size={23} aria-hidden="true" /><div><h4>{title}</h4>{offline && <p>The runtime has no fresh report, so work readiness is unverified.</p>}{inactive && <p>{view.lifecycle === 'draining' ? 'This node is draining for removal.' : 'This enrollment is retired. Cleanup evidence is shown below.'}</p>}</div></div>
    {checks.length > 0 && <ul className="readiness-checks">{checks.map(check => {
      const Icon = check.state === 'ready' ? CircleCheck : check.state === 'blocked' ? CircleAlert : check.state === 'disabled' ? Minus : CircleHelp
      return <li className={`readiness-check ${check.state}`} key={check.label}><Icon size={18} aria-hidden="true" /><div><div className="readiness-check-heading"><strong>{check.label}</strong><span>{status[check.state]}</span></div>{check.detail && <p>{check.detail}</p>}</div></li>
    })}</ul>}
    <p className="readiness-note">External app reachability remains unverified.</p>
  </section>
}

export function MachineStatus({ session, machine, authorityFailure, standalone = false }: { session: Session; machine: { node_id: string; hostname: string }; authorityFailure?: (error: APIError) => void; standalone?: boolean }) {
  const [view, setView] = useState<MachineObservation | null>(null)
  const [problem, setProblem] = useState('')
  const [now, setNow] = useState(Date.now())
  const [offset, setOffset] = useState(0)
  useEffect(() => {
    let current = true, pending = false
    const controller = new AbortController()
    setView(null); setProblem('')
    const load = async () => {
      if (!current || pending || document.hidden) return
      pending = true
      const started = performance.now()
      try {
        const data = await api<MachineObservation>(session, `/api/machines/${encodeURIComponent(machine.node_id)}/status`, { signal: controller.signal })
        if (!current || controller.signal.aborted) return
        if (data.node_id !== machine.node_id) { setView(null); setProblem('Machine enrollment changed. Select the machine again.'); return }
        const arrived = Date.now()
        setOffset(Date.parse(data.server_time) + performance.now() - started - arrived)
        setNow(arrived); setView({ ...data, readinessRequestedAt: started }); setProblem('')
      } catch (error) {
        if (!current || controller.signal.aborted) return
        if (error instanceof APIError && [401, 403, 404].includes(error.status)) { setView(null); if (error.status !== 404) authorityFailure?.(error) }
        setProblem(error instanceof Error ? error.message : 'Status could not be refreshed. Last observations continue to expire.')
      } finally { pending = false }
    }
    void load()
    const poll = window.setInterval(load, 5000), tick = window.setInterval(() => setNow(Date.now()), 1000)
    document.addEventListener('visibilitychange', load)
    return () => { current = false; controller.abort(); window.clearInterval(poll); window.clearInterval(tick); document.removeEventListener('visibilitychange', load) }
    // The caller keys this panel by account and enrollment.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.user.id, session.access_token, machine.node_id])
  const clock = now + offset
  const fresh = (c?: Component) => freshObservation(c, clock)
  const runner = view?.components.find(c => c.component === 'runner'), apps = runner?.apps
  const runtime = view?.components.find(c => c.component === 'runtime')
  // Offline is the API's verdict that the runtime report is stale, not a
  // status refresh that failed locally; it dates from the last report.
  const offlineSince = runtime?.received_at && !runtime.fresh && !runtime.clock_uncertain
    ? [runtime.observed_at, runtime.received_at].filter((t): t is string => !!t && Date.parse(t) > 0).sort((a, b) => Date.parse(a) - Date.parse(b))[0] ?? ''
    : undefined
  const diagnosis = view?.components.find(c => c.component === 'app-reconciler')
  const status = (c: Component) => !c.received_at ? 'Unreported' : c.clock_uncertain ? 'Clock uncertain' : !fresh(c) ? 'Stale — no fresh report' : !c.current ? 'Earlier rollout' : c.component === 'connector' && !alive(c.connector_expires_at, clock) ? reason('connector_observation_stale') : c.ready ? c.component === 'runner' ? 'Reporting — see assignment evidence' : 'Ready' : reason(c.reason) || 'Pending'
  function discovered(i: Instance) {
    const m = view?.membership[i.instance_id]
    if (!view?.discovery_enabled) return 'Disabled'
    if (!m) return 'Unverified'
    if (view.discovery_selection_stale || !alive(view.discovery_selection_expires_at, clock)) return 'Source selection stale'
    if (m.state === 'present' && alive(m.expires_at, clock)) return 'Present in published inventory'
    if (m.expires_at && !alive(m.expires_at, clock)) return 'Stale inventory'
    return m.state === 'absent' ? 'Absent from last successful inventory' : reason(m.state)
  }
  const Heading = standalone ? 'h1' : 'h3'
  const onchainAddress = view?.onchain?.desired.recipient
  return <section className="machine-observation" aria-label={`Runtime status for ${machine.hostname}`}>
    <div className="section-heading"><div>
      <Heading>Runtime status on {machine.hostname}</Heading>
      <div className="machine-observation-identifiers">
        <code>{machine.node_id}</code>
        {onchainAddress && <span>Onchain address <code>{onchainAddress}</code></span>}
      </div>
    </div></div>
    {problem && <div className="notice error" role="alert">{problem}</div>}
    {!view && !problem && <p role="status">Loading observed state…</p>}
    {view && <>
      <WorkReadiness view={view} offlineSince={offlineSince} />
      {view.delivery_reason && <div className="notice error" role="alert">{reason(view.delivery_reason)}. Retained app input keeps its original identity.</div>}
      {runtime?.delivery_reason && <p className="muted">{reason(runtime.delivery_reason)}.</p>}
      {runtime?.apps_error && <div className="notice error" role="alert">App input validation: {reason(runtime.apps_error)}. Management status is reported separately.</div>}
      {diagnosis && fresh(diagnosis) && !diagnosis.ready && <div className="notice error" role="alert">{reason(diagnosis.apps?.reason || diagnosis.reason)}</div>}
      <div className="table-scroll"><table><thead><tr><th>COMPONENT</th><th>OBSERVED STATE</th><th>OBSERVED / RECEIVED</th></tr></thead><tbody>{view.components.map(c => <tr key={c.component}><td>{c.component === 'runtime' ? 'Management / Node deployment' : c.component === 'app-reconciler' ? 'App Reconciler diagnostics' : c.component === 'runner' ? 'App lifecycle / registration' : 'Tunnel connector'}</td><td>{status(c)}{c.apps?.reason && <p>{reason(c.apps.reason)}</p>}</td><td>{date(c.observed_at)}<br /><span className="muted">Received {date(c.received_at)}</span>{c.observer_id && <p className="muted">Reporter <code>{c.observer_id}</code><br />Started {date(c.observer_started_at)}</p>}</td></tr>)}</tbody></table></div>
      <div className="status-path"><p><strong>Tunnel provisioning:</strong> {!view.tunnel.enabled ? 'Disabled' : view.tunnel.ready && alive(view.tunnel.expires_at, clock) ? 'Verified' : reason(view.tunnel.reason) || 'Unverified'} · {date(view.tunnel.verified_at)}</p><p><strong>Discovery collection:</strong> {!view.discovery_enabled ? 'Disabled' : !view.discovery_initialized ? 'Uninitialized / cache lost' : view.discovery_selection_stale || !alive(view.discovery_selection_expires_at, clock) ? 'Source selection stale' : view.discovery_source ? `${view.discovery_source.state}${view.discovery_source.stale || !alive(view.discovery_source.expires_at, clock) ? ' · stale' : ''} · ${reason(view.discovery_source.transport_outcome)} · last success ${date(view.discovery_source.last_success)}` : 'Source excluded'}{view.discovery_source?.publication_blocked ? ' · Some records were blocked from publication' : ''}</p></div>
      <GPUInventory gpus={runtime?.gpus} sandbox={runtime?.gpu_sandbox} status={runtime?.gpu_status} support={runtime?.gpu_support} note={runtime?.clock_uncertain ? 'clock uncertain' : fresh(runtime) ? '' : 'stale'} />
      <p><strong>Secret delivery:</strong> {!fresh(runner)?'Status unverified':apps?.secrets_protocol!==1?'Runtime capability unverified':!apps.managed_secrets?'Activation pending':`Managed · identity ${apps.secrets_identity_ready?'ready':'pending'} · cluster encryption ${apps.secrets_encryption_ready?'verified':'pending'}`}.</p>
      {apps?.secret_rollouts && Object.keys(apps.secret_rollouts).length>0 && <section aria-label="Secret rollout status"><h3>Secret rollouts</h3><div className="table-scroll"><table><thead><tr><th>APP REVISION</th><th>ROLLOUT</th><th>STATE</th></tr></thead><tbody>{Object.entries(apps.secret_rollouts).map(([id,r])=><tr key={id}><td>{view.assignments.find(a=>a.revision_id===id)?.name||id}</td><td>{r.generation}</td><td>{!fresh(runner)?'Status stale':r.reason?reason(r.reason):r.applied===r.desired?'Applied — ready and registered':'Pending rotation'}</td></tr>)}</tbody></table></div></section>}
      {(apps?.instances_omitted || view.assignments_omitted) ? <div className="notice error" role="status">Diagnostics are incomplete: {apps?.instances_omitted || 0} of {apps?.instances_total || 0} instance details omitted{view.assignments_omitted ? '; additional assignment records omitted' : ''}. Counts below describe the full reported assignment, not just visible instances.</div> : null}
      {apps?.owner_recreated_at && Date.parse(apps.owner_recreated_at) > 0 && <p role="status">Node registration was recreated at {date(apps.owner_recreated_at)}. This does not confirm survival of earlier sessions.</p>}
      {view.assignments.map(a => {
        const observed = apps?.assignments?.find(o => o.revision_id === a.revision_id && o.activation_generation === a.activation_generation)
        const current = currentAssignment(view, runner, a, clock)
        const instances = apps?.instances.filter(i => i.revision_id === a.revision_id) || []
        return <article className="observed-assignment" key={a.revision_id} aria-label={`Observed ${a.name} revision ${a.revision}`}>
          <h4>{a.name} / revision {a.revision} <span className="muted">{a.version}</span></h4>
          <p>Desired {a.desired === 'absent' ? 'removal' : `${a.replicas} replicas`} · generation {a.generation} · activation {a.activation_generation}. Observed generation {observed?.generation || 'unknown'}.</p>
          <p><strong>Applied:</strong> {a.completed_at ? a.desired === 'absent' ? 'Removed — cleanup confirmed' : 'Resource reconciliation confirmed' : a.failure ? 'Resource reconciliation unconfirmed' : 'Pending resource reconciliation'} · <strong>Configured health:</strong> {current && alive(current.probe_expires_at, clock) ? `${current.ready} ready` : 'Unverified / stale'} · <strong>Registered:</strong> {current && alive(current.node_expires_at, clock) ? `${current.registered} confirmed` : 'Unverified / stale'}</p>
          <p className="muted">{a.health.type.toUpperCase()} readiness · every {a.health.interval} · timeout {a.health.timeout} · {a.health.failure_threshold} failures to withdraw readiness</p>
          {current?.reason && <p className="notice error" role="alert">Current assignment blocker: {reason(current.reason)}</p>}
          {a.failure && a.failure !== current?.reason && <p className={current?.reason ? 'muted' : 'notice error'} role={current?.reason ? undefined : 'alert'}>Last reconciliation diagnostic: {reason(a.failure)}</p>}
          {!!observed?.cleanup_pending && <p role="status">{observed.cleanup_pending} instance cleanup operations remain pending.</p>}
          <details><summary>Instance evidence and correlation ({instances.length})</summary>{instances.length === 0 && <p>No instance observation. Startup may not have been permitted.</p>}{instances.map(i => <div className="instance-evidence" key={i.instance_id}>
            <code>Instance {i.instance_id} · generation {i.generation} · activation {i.activation_generation}{i.activation_generation !== a.activation_generation ? ' · retained activation' : ''} · Pod {i.pod_uid || 'unobserved'} · runner {i.runner_id || 'unconfirmed'} · app {i.app_id || 'unconfirmed'}</code>
            <p>{reason(i.phase)}{i.reason ? ` · ${reason(i.reason)}` : ''}{i.workload_reason ? ` · ${reason(i.workload_reason)}` : ''}. Configured capacity {i.capacity}; Node work: {i.registration_gone ? 'registration cleanup confirmed' : !fresh(runner) || !alive(i.node_expires_at, clock) || i.sessions < 0 ? 'unknown' : `${i.sessions} sessions`}.</p>
            <p>Probe: {i.probe ? `${alive(i.probe.expires_at, clock) && fresh(runner) ? i.probe.success ? 'passed' : 'failed' : 'stale'} · ${i.probe.failures} consecutive failures · ${date(i.probe.observed_at)}` : 'unobserved'} · startup deadline {date(i.startup_deadline)}</p>
            <p>Discovery: {discovered(i)} · snapshot {date(view.membership[i.instance_id]?.queried_at)}</p>
            {i.withdrawal_id && <p>Withdrawal {i.withdrawal_id} · drain deadline {date(i.deadline)} · expired {date(i.drain_expired_at)}</p>}
            {(i.withdrawal_id || i.forced) && <p>Removal published: {date(i.removal_published_at)} · actual termination: {date(i.terminated_at)} · registration cleanup: {i.registration_gone ? 'confirmed' : 'unconfirmed'}</p>}
          </div>)}</details>
        </article>
      })}
      {view.assignments.length === 0 && <p>No active or unfinished app assignments.</p>}
      <p className="muted">Use the enrollment, revision, instance, Pod, runner and app identifiers above to correlate existing Runtime, Flux and Node logs. Session identifiers stay in authorized logs and events.</p>
    </>}
  </section>
}
