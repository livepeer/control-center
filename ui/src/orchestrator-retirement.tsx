import { useEffect, useId, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import type { Session } from '@supabase/supabase-js'
import { api, APIError } from './api'

export const retiredOrchestratorsPath = '/orchestrators/retired'
export const adminOrchestratorsPath = '/admin/orchestrators'

type OrchestratorIdentity = { address: string; display_name: string }
type Retirement = OrchestratorIdentity & {
  status: 'active' | 'retiring' | 'retired'
  requested_at?: string
  mode?: 'graceful' | 'immediate'
  machine_count: number
  remaining_machines: number
}
type AdminRetirement = Retirement & {
  requested_by?: string
  requested_by_email?: string
  reason?: string
  forced_at?: string
  forced_by?: string
  forced_by_email?: string
  force_reason?: string
}

export function retirementRecordURL(address: string) {
  return `${retiredOrchestratorsPath}?address=${encodeURIComponent(address)}`
}

export function RetirementDialog({ session, orchestrator, admin = false, force = false, close, retired, authorityFailure }: {
  session: Session
  orchestrator: OrchestratorIdentity
  admin?: boolean
  force?: boolean
  close: () => void
  retired: (record: Retirement) => void
  authorityFailure?: (error: unknown) => void
}) {
  const titleId = useId()
  const dialog = useRef<HTMLDialogElement>(null)
  const mutation = useRef<AbortController | null>(null)
  const latestSession = useRef(session)
  latestSession.current = session
  const [mode, setMode] = useState<'graceful' | 'immediate'>('graceful')
  const [reason, setReason] = useState('')
  const [isAdmin, setIsAdmin] = useState<boolean | null>(admin ? true : null)
  const [accessCheck, setAccessCheck] = useState(0)
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    const modal = dialog.current!
    modal.showModal()
    return () => { modal.close(); mutation.current?.abort() }
  }, [])

  useEffect(() => {
    if (admin) return
    const controller = new AbortController()
    void api<{ is_admin: boolean }>(latestSession.current, '/api/me', { signal: controller.signal }).then(result => {
      if (!controller.signal.aborted) setIsAdmin(result.is_admin)
    }).catch(error => {
      if (!controller.signal.aborted) setProblem(error instanceof Error ? error.message : 'Could not check your access.')
    })
    return () => controller.abort()
  }, [admin, accessCheck])

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (mutation.current || isAdmin === null || (isAdmin && !reason.trim())) return
    const controller = new AbortController()
    mutation.current = controller
    setBusy(true); setProblem('')
    const prefix = admin ? '/api/admin/orchestrators' : '/api/orchestrators'
    const path = `${prefix}/${encodeURIComponent(orchestrator.address)}/retirement${force ? '/force' : ''}`
    try {
      const result = await api<Retirement>(session, path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify(force ? { reason: reason.trim() } : { mode, reason: reason.trim() }),
      })
      if (!controller.signal.aborted) retired(result)
    } catch (error) {
      if (controller.signal.aborted) return
      if (error instanceof APIError && error.code === 'retirement_reason_required') setIsAdmin(true)
      setProblem(error instanceof Error ? error.message : 'Could not retire this orchestrator.')
      authorityFailure?.(error)
    } finally {
      mutation.current = null
      if (!controller.signal.aborted) setBusy(false)
    }
  }

  const title = force ? 'Retire remaining machines' : 'Retire orchestrator'
  return <dialog ref={dialog} className="retirement-dialog" aria-labelledby={titleId} onCancel={event => { event.preventDefault(); if (!busy) close() }}>
    <form onSubmit={submit}>
      <h2 id={titleId}>{title}</h2>
      <p className="retirement-identity"><strong>{orchestrator.display_name}</strong><code>{orchestrator.address}</code></p>
      {force ? <p>Retire the remaining machines immediately. Active sessions can be interrupted.</p> : <>
        <p>The address will stay reserved and its machines will be removed from Control Center.</p>
        <fieldset disabled={busy}>
          <legend>Machine removal</legend>
          <label><input type="radio" name="mode" checked={mode === 'graceful'} onChange={() => setMode('graceful')} /><span><strong>Graceful</strong><span>Drain machines with recent contact. Retire offline machines immediately.</span></span></label>
          <label><input type="radio" name="mode" checked={mode === 'immediate'} onChange={() => setMode('immediate')} /><span><strong>Immediate</strong><span>Retire all machines now. Active sessions can be interrupted.</span></span></label>
        </fieldset>
      </>}
      {isAdmin !== null && <label className="retirement-reason">{isAdmin ? 'Reason' : 'Reason (optional)'}<input required={isAdmin} maxLength={500} value={reason} disabled={busy} onChange={event => setReason(event.target.value)} /></label>}
      {problem && <p className="notice error" role="alert">{problem}{isAdmin === null && <> <button type="button" className="button" onClick={() => { setProblem(''); setAccessCheck(n => n + 1) }}>Retry</button></>}</p>}
      <div className="retirement-actions">
        <button type="button" className="button" disabled={busy} onClick={close}>Cancel</button>
        <button type="submit" className="button retirement-confirm" disabled={busy || isAdmin === null || (isAdmin && !reason.trim())}>{busy ? 'Retiring…' : title}</button>
      </div>
    </form>
  </dialog>
}

export function OrchestratorRetirementPage({ session, admin }: { session: Session; admin: boolean }) {
  const [records, setRecords] = useState<AdminRetirement[] | null>(null)
  const [problem, setProblem] = useState('')
  const [refresh, setRefresh] = useState(0)
  const [target, setTarget] = useState<AdminRetirement | null>(null)
  const inventory = useRef<AbortController | null>(null)
  const address = admin ? null : new URLSearchParams(window.location.search).get('address')

  useEffect(() => {
    const controller = new AbortController()
    inventory.current = controller
    const path = admin ? '/api/admin/orchestrators' : '/api/orchestrators/retirements'
    let pending = false
    async function load() {
      if (pending || document.hidden) return
      pending = true
      try {
        const data = await api<{ orchestrators: AdminRetirement[] }>(session, path, { signal: controller.signal })
        if (!controller.signal.aborted) { setRecords(data.orchestrators); setProblem('') }
      } catch (error) {
        if (controller.signal.aborted) return
        if (admin || (error instanceof APIError && [401, 403].includes(error.status))) { setRecords(null); setTarget(null) }
        setProblem(error instanceof Error ? error.message : 'Could not load orchestrators.')
      } finally { pending = false }
    }
    void load()
    const interval = window.setInterval(load, 5000)
    document.addEventListener('visibilitychange', load)
    return () => { controller.abort(); window.clearInterval(interval); document.removeEventListener('visibilitychange', load) }
  }, [session, admin, refresh])

  const active = records?.filter(o => o.status === 'active') ?? []
  const history = records?.filter(o => o.status !== 'active' && (!address || o.address === address)) ?? []
  const date = (value: string) => new Date(value).toLocaleString()
  const name = (o: Retirement) => o.display_name || o.address
  const back = admin ? '/#administration-title' : address ? retiredOrchestratorsPath : '/'
  return <section className="orchestrator-retirement-page" aria-labelledby="retirement-page-title">
    <a className="button fleet-action" href={back}>{admin ? 'Back to Administration' : address ? 'All retired orchestrators' : 'Back to workspace'}</a>
    <h1 id="retirement-page-title">{admin ? 'Orchestrators' : address ? 'Orchestrator retirement' : 'Retired orchestrators'}</h1>
    {problem && <div className="notice error" role="alert">{problem} <button className="button" onClick={() => setRefresh(n => n + 1)}>Retry</button></div>}
    {records === null && !problem && <p role="status">Loading orchestrators…</p>}
    {records !== null && <>
      {admin && <section aria-labelledby="active-orchestrators-title">
        <h2 id="active-orchestrators-title">Active orchestrators</h2>
        {active.length === 0 ? <p className="muted">No active orchestrators.</p> : <ul className="retirement-list">
          {active.map(o => <li key={o.address}>
            <div className="retirement-identity">{o.display_name && <strong>{o.display_name}</strong>}<code>{o.address}</code><p>{o.machine_count} {o.machine_count === 1 ? 'machine' : 'machines'}</p></div>
            <button className="button" aria-label={`Retire ${name(o)}`} onClick={() => setTarget(o)}>Retire orchestrator</button>
          </li>)}
        </ul>}
      </section>}
      {admin && <h2>Retirement history</h2>}
      {history.length === 0 ? <p className="muted">{address ? 'This retirement record is unavailable.' : 'No orchestrators have entered retirement.'}</p> : <ul className="retirement-list">
        {history.map(o => <li key={o.address}>
          <div className="retirement-identity">
            {!admin && !address ? <a className="text-link" href={retirementRecordURL(o.address)}>{name(o)}</a> : o.display_name && <strong>{o.display_name}</strong>}
            {(admin || address || o.display_name) && <code>{o.address}</code>}
            <p><strong>{o.status === 'retiring' ? 'Retiring' : 'Retired'}</strong> · {o.machine_count - o.remaining_machines} of {o.machine_count} machines retired</p>
            {o.requested_at && <p>Requested {date(o.requested_at)}{admin && o.requested_by && ` by ${o.requested_by_email || o.requested_by}`}</p>}
            {admin && o.reason && <p>Reason — {o.reason}</p>}
            {admin && o.forced_at && <p>Forced {date(o.forced_at)} by {o.forced_by_email || o.forced_by}</p>}
            {admin && o.force_reason && <p>Force reason — {o.force_reason}</p>}
          </div>
          {o.status === 'retiring' && <button className="button" aria-label={`Retire remaining machines for ${name(o)}`} onClick={() => setTarget(o)}>Retire remaining machines</button>}
        </li>)}
      </ul>}
    </>}
    {target && <RetirementDialog session={session} admin={admin} force={target.status === 'retiring'} orchestrator={target} close={() => setTarget(null)}
      authorityFailure={error => {
        const denied = error instanceof APIError && [401, 403].includes(error.status)
        if (!denied && (!admin || (error instanceof APIError && error.status < 500))) return
        inventory.current?.abort()
        setRecords(null); setTarget(null)
        setProblem(error instanceof Error ? error.message : 'Could not verify retirement access.')
        setRefresh(n => n + 1)
      }}
      retired={record => {
        setTarget(null)
        setRecords(current => current?.map(o => o.address === record.address ? { ...o, ...record } : o) ?? null)
        setRefresh(n => n + 1)
      }} />}
  </section>
}
