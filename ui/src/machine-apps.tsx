import { useEffect, useRef, useState } from 'react'
import type { Session } from '@supabase/supabase-js'
import { api, APIError } from './api'
import { gpuReasons } from './machine-status'

export type GPU = { count: number; video: boolean }
type Quantities = { cpu: string; memory: string; ephemeral_storage: string }
type Revision = { revision_id: string; digest: string; name: string; revision: number; app_version: string; lifecycle: { retired_at: string | null }; definition: { name: string; instances: { replicas: number }; resources?: { limits: Quantities; gpu?: GPU } } }
type Summary = Pick<Revision, 'revision_id' | 'digest' | 'revision' | 'app_version' | 'lifecycle'>
type App = { name: string; head: Summary }
type Selection = Summary & { name: string; definition?: Revision['definition'] }
type Assignment = { revision_id: string; digest: string; app_name: string; revision_number: number; generation: number; activation_generation: number; desired: 'present' | 'absent'; replicas?: number; revision?: Revision; requested?: { desired: 'present' | 'absent'; replicas?: number }; start_after?: unknown; replacement?: { source_revision_id: string; source_removal_generation: number }; start_allowed: boolean; completed_at: string | null; failure?: string; observed_at: string | null; created_at: string; actor_id: string }
type Resources = { cpu_millicores: number; memory_bytes: number; ephemeral_storage_bytes: number; gpus?: number }
type Listing = { assignments: Assignment[]; apps_generation: number; published_generation: number; delivery_error: string | null; next_after_revision_id: string | null; last_config_fetch_at: string | null; capacity?: { budget: Resources | null; requested: Resources; gpus?: { usable: boolean; reason?: string } | null } }

// App Reconciler admits instances by their limits; the API checks the same
// totals. A quantity that cannot be read counts as unlimited, as in the API.
function quantity(value: string | undefined, unit: string) { return value?.endsWith(unit) && /^\d+$/.test(value.slice(0, -unit.length)) ? Number(value.slice(0, -unit.length)) : Infinity }
function limits(definition: Revision['definition'] | undefined, replicas: number): Resources | null {
  const l = definition?.resources?.limits
  return l ? { cpu_millicores: quantity(l.cpu, 'm') * replicas, memory_bytes: quantity(l.memory, 'B') * replicas, ephemeral_storage_bytes: quantity(l.ephemeral_storage, 'B') * replicas, gpus: (definition?.resources?.gpu?.count ?? 0) * replicas } : null
}
export function gpuNeed(gpu: GPU) { return `Each instance uses ${gpu.count} ${gpu.count === 1 ? 'GPU' : 'GPUs'}${gpu.video ? ', with its video encoder and decoder' : ''}.` }
// Rounds halves up, as the API's messages do.
function decimal(v: number) { return String(Math.round(v * 100) / 100) }
function cpu(m: number) { return Number.isFinite(m) ? `${decimal(m / 1000)} CPU` : 'an unlimited amount of CPU' }
function size(n: number) {
  if (!Number.isFinite(n)) return 'an unlimited amount'
  for (const [unit, bytes] of [['TiB', 2 ** 40], ['GiB', 2 ** 30], ['MiB', 2 ** 20], ['KiB', 2 ** 10]] as const) if (n >= bytes) return `${decimal(n / bytes)} ${unit}`
  return `${n} B`
}
// What an assignment already reserves: its requested entry, which the API
// counts even while operator policy masks it, or else its present head.
function reserved(a: Assignment | undefined, definition: Revision['definition'] | undefined) {
  if (a?.requested) return a.requested.desired === 'present' ? limits(definition, a.requested.replicas ?? 1) : null
  return a?.desired === 'present' ? limits(definition, a.replicas ?? 1) : null
}
// Why instances with GPUs cannot start, as the API decides it. A replacement
// starts them even when it needs no more GPUs than before.
function gpuProblem(capacity: Listing['capacity'], add: Resources, delta: number, replaces: boolean) {
  if (!capacity || capacity.gpus === undefined || !add.gpus || (delta <= 0 && !replaces)) return ''
  if (!capacity.gpus) return 'the machine has not reported its GPUs in the last two minutes, so apps that use GPUs cannot start on it.'
  if (capacity.gpus.usable) return ''
  const { reason = '' } = capacity.gpus
  return `apps cannot use this machine's GPUs now. ${reason === 'gpu_driver_unsupported' ? "The gVisor release that Control Center installs does not support the machine's NVIDIA driver. Install and hold a supported driver." : gpuReasons[reason] || reason.replaceAll('_', ' ')}`
}
// What a change adds over what it releases, refused like the API: a resource
// that grows past the budget, or GPUs that cannot all be there. When a change
// ends a stuck replacement, all that is left must fit.
function shortages(capacity: Listing['capacity'], kind: 'edit' | 'replace' | 'end', add: Resources | null, ...release: (Resources | null)[]) {
  if (!capacity || !add) return []
  const gpus = release.reduce((n, r) => n - (r?.gpus ?? 0), add.gpus ?? 0), replaces = kind !== 'edit', problem = gpuProblem(capacity, add, gpus, replaces)
  if (problem) return [problem]
  const budget = capacity.budget
  if (!budget) return kind === 'end' ? ['Runtime has not reported this machine\'s resources in the last two minutes, so it is unknown whether the fewer replicas fit.'] : []
  const out: string[] = []
  for (const [name, key, format] of [['CPU', 'cpu_millicores', cpu], ['Memory', 'memory_bytes', size], ['Ephemeral storage', 'ephemeral_storage_bytes', size]] as const) {
    const delta = release.reduce((n, r) => n - (r?.[key] ?? 0), add[key]), after = capacity.requested[key] + delta
    // When rounding hides the difference, show exact units, as the API does.
    const [needed, available] = format(after) === format(budget[key]) ? (key === 'cpu_millicores' ? [`${after}m CPU`, `${budget[key]}m CPU`] : [`${after} bytes`, `${budget[key]} bytes`]) : [format(after), format(budget[key])]
    if ((delta > 0 || kind === 'end') && after > budget[key]) out.push(`${name}: the assignments need ${needed} and the machine has ${available} for apps.`)
  }
  const needed = (capacity.requested.gpus ?? 0) + gpus, available = budget.gpus ?? 0
  if (add.gpus && (gpus > 0 || replaces) && needed > available) out.push(`GPUs: the assignments need ${needed} and the machine has ${available} for apps.`)
  return out.length ? ['not enough resources on this machine.', ...out] : []
}
function Shortage({ id, action, messages }: { id: string; action: string; messages: string[] }) { return <p id={id} role="note" aria-live="polite" className={messages.length ? 'notice error' : 'shortage-empty'}>{messages.length ? `${action}: ${messages.join(' ')}` : ''}</p> }
type Detail = { assignment: Assignment; revision: Revision; history: Assignment[]; next_before_generation: number | null }

export function MachineApps({ session, machine, authorityFailure }: { session: Session; machine: { node_id: string; hostname: string; }; authorityFailure: (error: APIError) => void }) {
  const base = `/api/admin/machines/${machine.node_id}/apps`
  const [listing, setListing] = useState<Listing | null>(null)
  const [apps, setApps] = useState<App[]>([])
  const [moreApps, setMoreApps] = useState<string | null>(null)
  const [appName, setAppName] = useState('')
  const [revisions, setRevisions] = useState<Summary[]>([])
  const [moreRevisions, setMoreRevisions] = useState<number | null>(null)
  const [selected, setSelected] = useState<Selection | null>(null)
  const [replicas, setReplicas] = useState<number | undefined>()
  const [counts, setCounts] = useState<Record<string, { value: number; activation: number }>>({})
  const [detail, setDetail] = useState<Detail | null>(null)
  const [problem, setProblem] = useState('')
  const [fields, setFields] = useState<APIError['fields']>([])
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const requestGeneration = useRef(0), serial = useRef<Record<string, number>>({}), changing = useRef(false)
  const controllers = useRef(new Set<AbortController>())
  const loadedPages = useRef(1), listingRequest = useRef<Promise<void> | null>(null)
  const failure = useRef(authorityFailure); failure.current = authorityFailure

  function cancel() { requestGeneration.current++; controllers.current.forEach(c => c.abort()); controllers.current.clear(); changing.current = false; listingRequest.current = null }
  async function run<T>(key: string, operation: (signal: AbortSignal) => Promise<T>, apply: (value: T) => void) {
    const e = requestGeneration.current, ticket = (serial.current[key] || 0) + 1; serial.current[key] = ticket
    const controller = new AbortController(); controllers.current.add(controller)
    const current = () => e === requestGeneration.current && ticket === serial.current[key] && !controller.signal.aborted
    try { const value = await operation(controller.signal); if (current()) apply(value) }
    catch (error) {
      if (!current()) return
      if (error instanceof APIError && [401, 403, 503].includes(error.status)) { cancel(); failure.current(error); return }
      setProblem(error instanceof Error ? error.message : 'Assignment request failed.')
      setFields(error instanceof APIError ? error.fields : [])
    } finally { controllers.current.delete(controller); if (current() && key === 'mutation') { changing.current = false; setBusy(false) } }
  }
  function load(after?: string) {
    if (changing.current) return
    const request = run('list', async signal => {
      const page = (cursor?: string) => api<Listing>(session, base + '?limit=100' + (cursor ? `&after_revision_id=${cursor}` : ''), { signal })
      let data = await page(after)
      const assignments = [...data.assignments]
      for (let i = 1; !after && i < loadedPages.current && data.next_after_revision_id; i++) {
        data = await page(data.next_after_revision_id)
        assignments.push(...data.assignments)
      }
      return { ...data, assignments }
    }, data => {
      if (after) loadedPages.current++
      else setCounts(old => Object.fromEntries(Object.entries(old).filter(([id, draft]) => data.assignments.some(a => a.revision_id === id && a.desired === 'present' && a.activation_generation === draft.activation))))
      setListing(old => after && old ? { ...data, assignments: [...old.assignments, ...data.assignments.filter(a => !old.assignments.some(b => a.revision_id === b.revision_id))] } : data)
    })
    listingRequest.current = request
    void request.finally(() => { if (listingRequest.current === request) listingRequest.current = null })
  }
  function loadApps(after?: string) {
    void run('apps', signal => api<{ apps: App[]; next_after_name: string | null }>(session, '/api/admin/apps' + (after ? `?after_name=${encodeURIComponent(after)}` : ''), { signal }), data => { setApps(old => after ? [...old, ...data.apps] : data.apps); setMoreApps(data.next_after_name) })
  }
  function chooseApp(name: string, before?: number) {
    const head = apps.find(a => a.name === name)?.head
    setAppName(name)
    if (!before) {
      serial.current.revision = (serial.current.revision || 0) + 1
      setSelected(null); setReplicas(undefined); setRevisions(head ? [head] : []); setMoreRevisions(null)
    }
    if (!name) { serial.current.revisions = (serial.current.revisions || 0) + 1; return }
    if (!before && head) chooseRevision(head.revision_id, name, head)
    const selectionTicket = serial.current.revision
    void run('revisions', signal => api<{ revisions: Summary[]; next_before_revision: number | null }>(session, `/api/admin/apps/${encodeURIComponent(name)}` + (before ? `?before_revision=${before}` : ''), { signal }), data => {
      setRevisions(old => before ? [...old, ...data.revisions] : [...data.revisions, ...old.filter(r => !data.revisions.some(next => next.revision_id === r.revision_id))]); setMoreRevisions(data.next_before_revision)
      if (!before && selectionTicket === serial.current.revision && data.revisions.length && data.revisions[0].revision_id !== head?.revision_id) chooseRevision(data.revisions[0].revision_id, name, data.revisions[0])
    })
  }
  function chooseRevision(id: string, name = appName, revision = revisions.find(r => r.revision_id === id)) {
    setSelected(revision ? { ...revision, name } : null); setReplicas(undefined)
    if (!id) { serial.current.revision = (serial.current.revision || 0) + 1; return }
    void run('revision', signal => api<Revision>(session, `/api/admin/apps/${encodeURIComponent(name)}/revisions/${id}`, { signal }), data => { setSelected(data); setReplicas(old => old ?? data.definition.instances.replicas) })
  }
  function inspect(id: string, before?: number) {
    if (!before) setDetail(null)
    void run('detail', signal => api<Detail>(session, `${base}/${id}` + (before ? `?before_generation=${before}` : ''), { signal }), data => setDetail(old => before && old ? { ...data, history: [...old.history, ...data.history] } : data))
  }
  useEffect(() => {
    setBusy(false); load(); loadApps()
    const timer = window.setInterval(() => { if (!document.hidden && !changing.current && !listingRequest.current) load() }, 5000)
    return () => { window.clearInterval(timer); cancel() }
    // The parent keys this component by account, machine and enrollment.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.access_token, machine.node_id])

  function mutate(path: string, method: string, body: unknown) {
    if (changing.current || !listing) return
    changing.current = true; setBusy(true); setProblem(''); setFields([]); setMessage('')
    listingRequest.current = null
    serial.current.list = (serial.current.list || 0) + 1; serial.current.detail = (serial.current.detail || 0) + 1
    void run('mutation', signal => api<{ assignments: Assignment[] }>(session, path, { method, signal, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }), data => {
      setCounts(old => Object.fromEntries(Object.entries(old).filter(([id]) => !data.assignments.some(a => a.revision_id === id))))
      changing.current = false; setMessage('Desired assignment saved. Runtime completion is pending.'); setDetail(null); load()
    })
  }
  function present(a: Assignment) { return a.desired === 'present' }
  function count(a: Assignment) { return counts[a.revision_id]?.activation === a.activation_generation ? counts[a.revision_id].value : a.replicas ?? 1 }
  function label(a: Assignment) {
    if (a.desired === 'absent') return a.completed_at ? 'Removed' : 'Removing — waiting for cleanup'
    if (a.start_after && !a.start_allowed) return 'Waiting for previous revision cleanup'
    if (a.failure && !a.completed_at) return `Failed: ${a.failure}`
    if (a.replacement && !a.completed_at) return 'Rolling replacement in progress'
    if (a.completed_at) return 'Applied — health unverified'
    return 'Pending Runtime completion'
  }
  const selectedAssignment = listing?.assignments.find(a => a.revision_id === selected?.revision_id)
  const validCount = (n: number | undefined) => n === undefined || Number.isInteger(n) && n >= 1 && n <= 100
  const selectedLimits = validCount(replicas) && selected?.definition ? limits(selected.definition, replicas ?? selected.definition.instances.replicas) : null
  // Assignments are listed by revision ID, so a revision after the last loaded
  // one may have its reservation on a page not loaded yet. Then the UI cannot
  // tell what the change releases and leaves the check to the API.
  const next = listing?.next_after_revision_id
  const selectedUnknown = !selectedAssignment && !!next && !!selected && selected.revision_id > next
  const assignShortage = selectedUnknown ? [] : shortages(listing?.capacity, 'edit', selectedLimits, reserved(selectedAssignment, selected?.definition))
  // Scaling down ends a replacement that is stuck, which stops its source.
  // Undefined while the source is on a page not loaded yet.
  const sourceRemoved = (a: Assignment) => {
    const source = listing?.assignments.find(s => s.revision_id === a.replacement?.source_revision_id), removal = a.replacement?.source_removal_generation ?? 0
    return source && (source.generation > removal || source.generation === removal && !!source.completed_at)
  }
  const stopsSource = (a: Assignment) => !!a.replacement && !(sourceRemoved(a) ?? !!a.completed_at) && validCount(count(a)) && count(a) < (a.replicas ?? 1)
  const replicaShortage = (a: Assignment) => validCount(count(a)) ? shortages(listing?.capacity, stopsSource(a) && sourceRemoved(a) === false ? 'end' : 'edit', limits(a.revision?.definition, count(a)), reserved(a, a.revision?.definition)) : []
  const replaceable = (a: Assignment) => !!selected && selected.revision_id !== a.revision_id && selected.name === a.revision?.name
  // Shown only when resources are what stops the replacement.
  const replaceShortage = (a: Assignment) => replaceable(a) && !selectedUnknown && !selected?.lifecycle.retired_at && !(a.start_after && !a.start_allowed) && !(selectedAssignment && (present(selectedAssignment) || !selectedAssignment.completed_at)) ? shortages(listing?.capacity, 'replace', selectedLimits, reserved(a, a.revision?.definition), reserved(selectedAssignment, selected?.definition)) : []
  const capacity = listing?.capacity
  // With a known budget, wait for the selected definition so its limits are checked.
  const limitsPending = !!capacity?.budget && !selected?.definition
  return <section className="machine-apps" aria-labelledby="machine-apps-title">
    <div className="section-heading"><div><h1 id="machine-apps-title">Apps on {machine.hostname}</h1><code>{machine.node_id}</code></div><button className="button" disabled={busy} onClick={() => { load(); loadApps(); if (appName) chooseApp(appName) }}>Refresh assignments</button></div>
    <p className="muted">Revisions stay pinned. Equal replica limits above one roll within the combined limit; other replacements wait for full cleanup. Applied means replica reconciliation completed; health, registration and discoverability are separate.</p>
    {problem && <div role="alert" className="notice error">{problem}{fields.length > 0 && <ul>{fields.map((f, i) => <li key={i}><code>{f.path}</code>: {f.message}</li>)}</ul>}</div>}{message && <div role="status" className="notice success">{message}</div>}
    {listing && <p className="muted">Desired app generation {listing.apps_generation}; published {listing.published_generation}. Last bundle request: {listing.last_config_fetch_at ? new Date(listing.last_config_fetch_at).toLocaleString() : 'None'}{listing.delivery_error ? ` · Delivery failed: ${listing.delivery_error}` : ''}</p>}
    {capacity && <p className="muted">{capacity.budget
      ? `App resource limits assigned: ${cpu(capacity.requested.cpu_millicores)} of ${cpu(capacity.budget.cpu_millicores)}, ${size(capacity.requested.memory_bytes)} of ${size(capacity.budget.memory_bytes)} memory, ${size(capacity.requested.ephemeral_storage_bytes)} of ${size(capacity.budget.ephemeral_storage_bytes)} ephemeral storage${capacity.budget.gpus || capacity.requested.gpus ? `, ${capacity.requested.gpus ?? 0} of ${capacity.budget.gpus ?? 0} GPUs` : ''}.`
      : 'Machine capacity unknown: Runtime has not reported its resources in the last two minutes, so it checks them when it applies an assignment.'}</p>}
    {capacity?.budget && (capacity.requested.gpus ?? 0) > (capacity.budget.gpus ?? 0) && <p role="note" className="notice error">This machine has fewer GPUs than its apps need. Running apps keep theirs, and the others wait. Scale down or remove apps that use GPUs, or restore the GPU.</p>}
    <div className="catalog-actions">
      <label>Catalog app <select aria-label="Catalog app for machine" value={appName} disabled={busy} onChange={e => chooseApp(e.target.value)}><option value="">Choose an app</option>{apps.map(a => <option key={a.name}>{a.name}</option>)}</select></label>
      <label>Revision <select aria-label="Catalog revision for machine" value={selected?.revision_id || ''} disabled={busy || !appName} onChange={e => chooseRevision(e.target.value)}><option value="">Choose a revision</option>{revisions.map(r => <option key={r.revision_id} value={r.revision_id}>Revision {r.revision} · version {r.app_version || '(unversioned)'}{r.lifecycle.retired_at ? ' (retired)' : ''}</option>)}</select></label>
      <label>Replicas <input aria-label="New assignment replicas" type="number" min="1" max="100" value={replicas ?? ''} placeholder="App default" disabled={busy} onChange={e => setReplicas(e.target.value === '' ? undefined : Number(e.target.value))} /></label>
      <button className="button lime" disabled={busy || !listing || !selected || !!selected.lifecycle.retired_at || !validCount(replicas) || assignShortage.length > 0 || limitsPending || !!(selectedAssignment && (present(selectedAssignment) || !selectedAssignment.completed_at))} aria-describedby="assign-shortage" onClick={() => selected && mutate(`${base}/${selected.revision_id}`, 'PUT', { digest: selected.digest, expected_generation: selectedAssignment?.generation || 0, replicas })}>Assign selected revision</button>
      {moreApps && <button className="button" disabled={busy} onClick={() => loadApps(moreApps)}>More catalog apps</button>}{moreRevisions && <button className="button" disabled={busy} onClick={() => chooseApp(appName, moreRevisions)}>Older catalog revisions</button>}
    </div>
    <Shortage id="assign-shortage" action="Assigning the selected revision" messages={selectedAssignment && present(selectedAssignment) ? [] : assignShortage} />
    {selected?.definition?.resources?.gpu && <p className="muted">{gpuNeed(selected.definition.resources.gpu)}</p>}
    {selected?.definition && <details><summary>Inspect selected revision</summary><code>{selected.digest}</code><pre>{JSON.stringify(selected.definition, null, 2)}</pre></details>}
    <ul className="catalog-list">{listing?.assignments.map(a => <li key={a.revision_id}>
      <div><strong>{a.app_name} / revision {a.revision_number}</strong><p>{label(a)}</p><code>{a.revision_id}</code><p className="muted">Desired {a.generation} · activation {a.activation_generation}{a.observed_at ? ` · last observation ${new Date(a.observed_at).toLocaleString()}` : ''}</p></div>
      <div className="catalog-actions"><button className="button" disabled={busy} onClick={() => inspect(a.revision_id)}>Inspect assignment {a.revision_id}</button>
        {present(a) && <><label>Replicas <input aria-label={`Replicas for ${a.revision_id}`} type="number" min="1" max="100" value={count(a)} disabled={busy} onChange={e => setCounts(old => ({ ...old, [a.revision_id]: { value: Number(e.target.value), activation: a.activation_generation } }))} /></label><button className="button" disabled={busy || !validCount(count(a)) || replicaShortage(a).length > 0} aria-describedby={`replicas-shortage-${a.revision_id} replicas-outage-${a.revision_id}`} onClick={() => mutate(`${base}/${a.revision_id}`, 'PUT', { digest: a.digest, expected_generation: a.generation, replicas: count(a) })}>Save replicas</button>
        <button className="button" disabled={busy} onClick={() => mutate(`${base}/${a.revision_id}`, 'DELETE', { expected_generation: a.generation })}>Remove revision {a.revision?.revision}</button>
        <button className="button" disabled={busy || !selected || selected.revision_id === a.revision_id || selected.name !== a.revision?.name || !!selected.lifecycle.retired_at || !validCount(replicas) || !!(a.start_after && !a.start_allowed) || replaceShortage(a).length > 0 || limitsPending || !!(selectedAssignment && (present(selectedAssignment) || !selectedAssignment.completed_at))} aria-describedby={`replace-shortage-${a.revision_id}`} onClick={() => selected && mutate(`${base}/${a.revision_id}/replace`, 'POST', { expected_generation: a.generation, target: { revision_id: selected.revision_id, digest: selected.digest, expected_generation: selectedAssignment?.generation || 0, replicas } })}>Replace revision {a.revision?.revision}</button></>}
      </div>
      {present(a) && <p id={`replicas-outage-${a.revision_id}`} role="note" aria-live="polite" className={stopsSource(a) ? 'notice error' : 'shortage-empty'}>{stopsSource(a) ? 'Saving fewer replicas is possible only while this replacement waits for resources. It stops the previous revision before this one can take over. If this revision does not start, the app stays down.' : ''}</p>}
      {present(a) && <><Shortage id={`replicas-shortage-${a.revision_id}`} action={`Saving ${count(a)} replicas`} messages={replicaShortage(a)} /><Shortage id={`replace-shortage-${a.revision_id}`} action={`Replacing revision ${a.revision?.revision}`} messages={replaceShortage(a)} /></>}
    </li>)}</ul>
    {listing?.assignments.length === 0 && <p>No app assignments.</p>}{listing?.next_after_revision_id && <button className="button" disabled={busy} onClick={() => load(listing.next_after_revision_id!)}>More assignments</button>}
    {detail && <div className="catalog-detail"><h4>Assignment history: {detail.revision.name} / revision {detail.revision.revision}</h4><pre>{JSON.stringify(detail.revision.definition, null, 2)}</pre><ul>{detail.history.map(a => <li key={a.generation}>Generation {a.generation} · {a.desired} · {a.replicas || 0} replicas · {a.actor_id} · {new Date(a.created_at).toLocaleString()} · {a.completed_at ? 'Completed' : 'Uncompleted'}</li>)}</ul>{detail.next_before_generation && <button className="button" onClick={() => inspect(detail.assignment.revision_id, detail.next_before_generation!)}>Older assignment changes</button>}</div>}
  </section>
}
