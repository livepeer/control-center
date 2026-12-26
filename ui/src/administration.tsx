import { Suspense, useEffect, useRef, useState } from 'react'
import type { Session } from '@supabase/supabase-js'
import { ArrowLeft } from 'lucide-react'
import { api, APIError } from './api'
import { Catalog } from './catalog'
import { MachineApps } from './machine-apps'
import { MachineStatus, MachineGPUDriver, MachineReadinessBadge, type MachineReadinessSummary } from './machine-status'
import { MachineTelemetry } from './telemetry-lazy'
import { adminOrchestratorsPath } from './orchestrator-retirement'
import { orchestratorBlocklistPath } from './orchestrator-blocklist'
import { SectionHeading } from './section-link'
import { MachineRolloutPanel, MachineUpdateState, canUpdate, type MachineRollout, type MachineUpdate, type RolloutNotice } from './machine-rollout'

type Grant = { grant_id: string; email: string; user_id: string | null; current_email: string | null; revision: number; state: 'pending' | 'bound' | 'account_missing' }
type FleetMachine = MachineReadinessSummary & { node_id: string; hostname: string; orchestrator_address: string; k3s_version: string; created_at: string; update?: MachineUpdate }
type Capability = 'loading' | 'admin' | 'ordinary' | 'unavailable'

export function fleetMachineView(pathname: string) {
  const match = /^\/admin\/machines\/([a-z2-7]+)\/(apps|status)\/?$/.exec(pathname)
  return match ? { nodeID: match[1], showApps: match[2] === 'apps' } : null
}

// Keyed by account in Dashboard. Request versions reject obsolete successes
// after a newer failure in the same session.
export function Administration({ session, machineView }: { session: Session; machineView: ReturnType<typeof fleetMachineView> }) {
  const [capability, setCapability] = useState<Capability>('loading')
  const [grants, setGrants] = useState<Grant[]>([])
  const [machines, setMachines] = useState<FleetMachine[]>([])
  const [rollout, setRollout] = useState<MachineRollout | null>(null)
  const [selected, setSelected] = useState<string[]>([])
  const [rolloutNotice, setRolloutNotice] = useState<RolloutNotice | null>(null)
  const shownRevision = useRef('')
  const selection = useRef(selected)
  selection.current = selected
  const [email, setEmail] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const [accessProblem, setAccessProblem] = useState('')
  const [message, setMessage] = useState('')
  const version = useRef(0)
  const requests = useRef(new Set<AbortController>())
  const mutating = useRef(false)
  const refreshing = useRef(false)
  const mounted = useRef(true)
  const refresh = useRef<() => void>(() => {})

  function invalidate(next: Capability) {
    version.current++
    requests.current.forEach(controller => controller.abort()); requests.current.clear()
    refreshing.current = false
    setCapability(next); setGrants([]); setMachines([]); setRollout(null); setSelected([]); setRolloutNotice(null); setMessage(''); setEmail(''); setBusy(false); mutating.current = false
  }

  useEffect(() => {
    let alive = true
    mounted.current = true
    refreshing.current = false
    mutating.current = false; setBusy(false)
    refresh.current = async () => {
      if (!alive || document.hidden || mutating.current || refreshing.current) return
      refreshing.current = true
      const ticket = ++version.current
      const controller = new AbortController()
      requests.current.add(controller)
      const current = () => alive && ticket === version.current && !controller.signal.aborted
      const readinessRequestedAt = performance.now()
      try {
        const overview = await api<{ user_id: string; is_admin: boolean; administrators: Grant[]; machines: FleetMachine[]; rollout?: MachineRollout }>(session, '/api/admin/overview', { signal: controller.signal })
        if (!current()) return
        if (overview.user_id !== session.user.id) throw new APIError(401, 'Sign in again to verify your account.')
        if (!overview.is_admin) { invalidate('ordinary'); return }
        setCapability('admin'); setGrants(overview.administrators); setMachines(overview.machines.map(machine => ({ ...machine, readinessRequestedAt }))); showRollout(overview.rollout ?? null, overview.machines); setAccessProblem('')
      } catch (error) {
        if (!current()) return
        invalidate(error instanceof APIError && [401, 403].includes(error.status) ? 'ordinary' : 'unavailable')
        setAccessProblem(error instanceof APIError ? error.message : 'Administrator access is unavailable. Retrying automatically.')
      } finally {
        requests.current.delete(controller)
        if (ticket === version.current) refreshing.current = false
      }
    }
    refresh.current()
    const timer = window.setInterval(() => refresh.current(), 5000)
    const visible = () => refresh.current()
    document.addEventListener('visibilitychange', visible)
    return () => {
      alive = false; mounted.current = false; version.current++
      requests.current.forEach(controller => controller.abort()); requests.current.clear()
      window.clearInterval(timer); document.removeEventListener('visibilitychange', visible)
    }
  }, [session.access_token, session.user.id])

  // The selection is for the machines and the release that the page showed.
  function showRollout(next: MachineRollout | null, fleet: FleetMachine[]) {
    const changed = shownRevision.current !== '' && next !== null && next.revision !== shownRevision.current
    if (next) shownRevision.current = next.revision
    const waiting = new Set(fleet.filter(canUpdate).map(machine => machine.node_id))
    setRollout(next)
    setSelected(nodes => changed ? [] : nodes.every(node => waiting.has(node)) ? nodes : nodes.filter(node => waiting.has(node)))
    if (changed) setRolloutNotice({ kind: 'success', text: `Control Center was updated.${selection.current.length ? ' The selection was cleared.' : ''}` })
  }

  // finished and failed show the result where the person acted.
  async function change(path: string, method: string, body: unknown, finished: () => void, failed: (text: string) => void) {
    if (mutating.current || capability !== 'admin') return
    version.current++
    requests.current.forEach(controller => controller.abort()); requests.current.clear()
    refreshing.current = false
    mutating.current = true; setBusy(true); setProblem(''); setMessage('')
    const ticket = version.current
    const controller = new AbortController()
    requests.current.add(controller)
    try {
      await api(session, path, { method, signal: controller.signal, headers: { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) })
      if (ticket !== version.current || controller.signal.aborted) return
      finished()
    } catch (error) {
      if (ticket !== version.current || controller.signal.aborted) return
      if (error instanceof APIError && [401, 403, 503].includes(error.status)) invalidate(error.status === 503 ? 'unavailable' : 'ordinary')
      failed(error instanceof APIError ? error.message : 'Could not confirm the change. Check the list before you try again.')
    } finally {
      requests.current.delete(controller)
      if (ticket !== version.current || controller.signal.aborted) return
      mutating.current = false
      if (mounted.current) { setBusy(false); refresh.current() }
    }
  }

  const accessUnavailable = accessProblem || problem || 'Administrator access is unavailable. Retrying automatically.'
  if (machineView) {
    const machine = capability === 'admin' ? machines.find(machine => machine.node_id === machineView.nodeID) : undefined
    const statusAuthorityFailure = (error: APIError) => { invalidate('ordinary'); setAccessProblem(error.message) }
    return <>
      <a href="/#machine-fleet" className="button fleet-action"><ArrowLeft size={15} aria-hidden="true" />Back to machine fleet</a>
      {machine ? (
        machineView.showApps && !machine.terminal
          ? <MachineApps session={session} machine={machine} authorityFailure={error => { invalidate(error.status === 503 ? 'unavailable' : 'ordinary'); setAccessProblem(error.message) }} />
          : <>
            <MachineStatus standalone session={session} machine={machine} authorityFailure={statusAuthorityFailure} />
            <Suspense fallback={<p className="muted" role="status">Loading metrics and logs…</p>}>
              <MachineTelemetry session={session} machine={machine} authorityFailure={statusAuthorityFailure} />
            </Suspense>
          </>
      ) : capability === 'loading' ? <p className="notice" role="status">Loading machine…</p> : <div className="notice error" role="alert">
        {capability === 'unavailable' ? accessUnavailable : capability === 'ordinary' ? 'Administrator access is required.' : 'This enrollment is no longer in the machine fleet.'}
      </div>}
    </>
  }

  if (capability !== 'admin') return capability === 'unavailable' ? <div className="notice error" role="alert">{accessUnavailable}</div> : null
  const staged = rollout?.mode === 'staged' && rollout.checked
  const waiting = machines.filter(canUpdate).map(machine => machine.node_id)
  return <section className="administration" aria-labelledby="administration-title">
    <div className="section-heading"><div><SectionHeading id="administration-title" level="h2">Administration</SectionHeading><p className="muted">Manage administrator access and view the machine fleet.</p></div><div className="administration-links"><a className="button fleet-action" href={adminOrchestratorsPath}>Orchestrators</a><a className="button fleet-action" href={orchestratorBlocklistPath}>Blocklist</a></div></div>
    {problem && <div className="notice error" role="alert">{problem}</div>}
    {message && <div className="notice success" role="status">{message}</div>}
    <div className="admin-access">
      <h3>Administrators</h3>
      <form className="admin-grant" onSubmit={event => { event.preventDefault(); void change('/api/admin/administrators', 'POST', { email }, () => { setEmail(''); setMessage('Administrator access granted.') }, setProblem) }}>
        <div><label htmlFor="admin-email">Existing account email</label><input id="admin-email" type="email" required value={email} onChange={event => setEmail(event.target.value)} placeholder="person@example.com" disabled={busy} /></div>
        <button className="button lime" type="submit" disabled={busy}>Grant access</button>
      </form>
      <p className="table-note">Grant access only after the account’s email verification history has been established.</p>
      <ul className="admin-list">{grants.map(grant => <li key={grant.grant_id}><div><strong>{grant.current_email || grant.email}</strong><span className="muted">{grant.user_id === session.user.id ? 'You' : grant.state === 'pending' ? 'Pending verified sign-in' : grant.state === 'account_missing' ? 'Account deleted or unavailable' : 'Administrator'}</span>{grant.user_id && <code>{grant.user_id}</code>}</div><button className="button" disabled={busy || grant.user_id === session.user.id} title={grant.user_id === session.user.id ? 'Another administrator must revoke your access.' : undefined} onClick={() => void change(`/api/admin/administrators/${grant.grant_id}`, 'DELETE', undefined, () => setMessage('Administrator access revoked.'), setProblem)}>Revoke</button></li>)}</ul>
    </div>
    <Catalog session={session} authorityFailure={error => { invalidate(error.status === 503 ? 'unavailable' : 'ordinary'); setAccessProblem(error.message) }} />
    <SectionHeading id="machine-fleet" level="h3">Machine fleet <span className="count">{machines.length}</span></SectionHeading>
    {rollout && <MachineRolloutPanel rollout={rollout} machines={machines} selected={selected} select={setSelected} busy={busy} notice={rolloutNotice}
      act={(action, body, done) => { setRolloutNotice(null); void change(`/api/admin/rollout/${action}`, 'POST', body, () => { if (action === 'admit') setSelected([]); setRolloutNotice({ kind: 'success', text: done }) }, text => setRolloutNotice({ kind: 'error', text })) }} />}
    <div className="machine-panel table-scroll">
      <table><thead><tr>{staged && <th><input type="checkbox" aria-label="Select every waiting machine" disabled={busy || !waiting.length} checked={waiting.length > 0 && selected.length === waiting.length} onChange={event => setSelected(event.target.checked ? waiting : [])} /></th>}<th>MACHINE</th>{rollout && <th>UPDATE</th>}<th>ORCHESTRATOR</th><th>K3S VERSION</th><th>LAST BUNDLE REQUEST</th><th>APPS</th><th>RUNTIME</th></tr></thead>
        <tbody>{machines.map(machine => {
          const machinePath = `/admin/machines/${machine.node_id}`
          const appsAction = machine.terminal ? 'Inspect cleanup' : 'Manage apps'
          return <tr key={machine.node_id}>
            {staged && <td>{canUpdate(machine) && <input type="checkbox" aria-label={`Select ${machine.hostname}, ${machine.node_id}`} disabled={busy} checked={selected.includes(machine.node_id)} onChange={event => setSelected(event.target.checked ? [...selected, machine.node_id] : selected.filter(node => node !== machine.node_id))} />}</td>}
            <td><strong>{machine.hostname}</strong><code>{machine.node_id}</code></td>
            {rollout && <td><MachineUpdateState update={machine.update} /></td>}
            <td><code>{machine.orchestrator_address}</code></td>
            <td>{machine.k3s_version}</td>
            <td>{machine.last_config_fetch_at ? new Date(machine.last_config_fetch_at).toLocaleString() : 'Awaiting first bundle request'}</td>
            <td><a className="button fleet-action" href={`${machinePath}/${machine.terminal ? 'status' : 'apps'}`} aria-label={`${appsAction} for ${machine.hostname}`}>{appsAction}</a>{machine.terminal && <p>Retired — cleanup pending</p>}</td>
            <td><a className="button fleet-action" href={`${machinePath}/status`} aria-label={`Runtime status for ${machine.hostname}`}>Runtime status</a><MachineReadinessBadge machine={machine} /><MachineGPUDriver machine={machine} /></td>
          </tr>
        })}</tbody>
      </table>
      {machines.length === 0 && <p className="admin-empty muted">No machines enrolled.</p>}
    </div>
  </section>
}
