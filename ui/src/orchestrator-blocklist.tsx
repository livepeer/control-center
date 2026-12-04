import { useCallback, useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import type { Session } from '@supabase/supabase-js'
import { api, APIError } from './api'
import { adminOrchestratorsPath } from './orchestrator-retirement'

export const orchestratorBlocklistPath = `${adminOrchestratorsPath}/blocklist`
const apiPath = `/api${orchestratorBlocklistPath}`

type Block = { block_id: string; address: string; blocked_at: string; blocked_by: string; blocked_by_email?: string; reason: string }
type Workspace = { address: string; display_name: string; status: string }
type Target = { address: string; blockID?: string }
type Notice = { message: string; uncertain?: boolean }

function accessDenied(error: unknown) {
  return error instanceof APIError && (error.status === 401 || error.status === 403)
}

export function OrchestratorBlocklistPage({ session }: { session: Session }) {
  const [inventory, setInventory] = useState<{ blocks: Block[]; active: Workspace[] } | null>(null)
  const [address, setAddress] = useState('')
  const [target, setTarget] = useState<Target | null>(null)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const [mutationProblem, setMutationProblem] = useState('')
  const [pageNotice, setPageNotice] = useState<Notice | null>(null)
  const request = useRef<AbortController | null>(null)
  const mutation = useRef<AbortController | null>(null)
  const dialog = useRef<HTMLDialogElement>(null)
  const latestSession = useRef(session)
  latestSession.current = session

  const clearAccess = useCallback((message: string, denied: boolean) => {
    setInventory(null); setTarget(null); setReason(''); setAddress('')
    setMutationProblem(''); setProblem(message)
    setPageNotice(notice => !denied && notice?.uncertain ? notice : null)
  }, [])

  const load = useCallback(async () => {
    if (request.current || mutation.current || document.hidden) return
    const controller = new AbortController()
    request.current = controller
    const currentSession = latestSession.current
    try {
      const [blocks, workspaces] = await Promise.all([
        api<{ blocks: Block[] }>(currentSession, apiPath, { signal: controller.signal }),
        api<{ orchestrators: Workspace[] }>(currentSession, `/api${adminOrchestratorsPath}`, { signal: controller.signal }),
      ])
      if (controller.signal.aborted) return
      setInventory({ blocks: blocks.blocks, active: workspaces.orchestrators.filter(o => o.status === 'active') })
      setProblem('')
    } catch (error) {
      if (controller.signal.aborted) return
      clearAccess(error instanceof Error ? error.message : 'Could not load the blocklist.', accessDenied(error))
    } finally {
      controller.abort()
      if (request.current === controller) request.current = null
    }
  }, [clearAccess])

  useEffect(() => {
    void load()
    const timer = window.setInterval(load, 5000)
    document.addEventListener('visibilitychange', load)
    return () => {
      request.current?.abort(); request.current = null
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', load)
    }
  }, [load, session.access_token])

  useEffect(() => () => mutation.current?.abort(), [])

  useEffect(() => {
    const modal = dialog.current
    if (!modal) return
    modal.showModal()
    return () => modal.close()
  }, [target])

  function confirm(next: Target) {
    setReason(''); setMutationProblem(''); setPageNotice(null); setTarget(next)
  }

  function closeConfirmation() {
    setTarget(null); setReason(''); setMutationProblem('')
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!target || mutation.current || !reason.trim()) return
    request.current?.abort(); request.current = null
    const controller = new AbortController()
    mutation.current = controller
    setBusy(true); setMutationProblem('')
    try {
      await api(session, `${apiPath}/${encodeURIComponent(target.address)}`, {
        method: target.blockID ? 'DELETE' : 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: reason.trim(), block_id: target.blockID }),
        signal: controller.signal,
      })
      if (controller.signal.aborted) return
      if (!target.blockID) setAddress('')
      closeConfirmation()
    } catch (error) {
      if (controller.signal.aborted) return
      const message = error instanceof Error ? error.message : 'Could not update the blocklist.'
      if (!(error instanceof APIError) || error.status >= 500) {
        clearAccess(message, false)
        setPageNotice({ message: 'Could not confirm the blocklist change. Check the list before trying again.', uncertain: true })
      } else if (accessDenied(error)) {
        clearAccess(message, true)
      } else if (error.code === 'orchestrator_block_changed') {
        closeConfirmation()
        setPageNotice({ message })
      } else setMutationProblem(message)
    } finally {
      mutation.current = null
      if (!controller.signal.aborted) {
        setBusy(false)
        void load()
      }
    }
  }

  const validAddress = /^0x[0-9a-fA-F]{40}$/.test(address.trim())
  const title = target?.blockID ? 'Unblock orchestrator' : 'Block orchestrator'
  return <section className="orchestrator-blocklist-page" aria-labelledby="blocklist-title">
    <a className="button fleet-action" href="/#administration-title">Back to Administration</a>
    <h1 id="blocklist-title">Orchestrator blocklist</h1>
    {problem && <div className="notice error" role="alert">{problem} <button className="button" onClick={() => void load()}>Retry</button></div>}
    {inventory && pageNotice && <div className="notice error" role="alert">{pageNotice.message} <button type="button" className="button" onClick={() => setPageNotice(null)}>Dismiss</button></div>}
    {!inventory && !problem && <p role="status">Loading blocklist…</p>}
    {inventory && <>
      <form className="orchestrator-claim blocklist-form" onSubmit={event => {
        event.preventDefault()
        if (validAddress) confirm({ address: address.trim().toLowerCase() })
      }}>
        {inventory.active.length > 0 && <label>Active workspace<select value={inventory.active.some(o => o.address === address) ? address : ''} onChange={event => setAddress(event.target.value)}>
          <option value="">Choose a workspace</option>
          {inventory.active.map(o => <option key={o.address} value={o.address}>{o.display_name ? `${o.display_name} (${o.address})` : o.address}</option>)}
        </select></label>}
        <label>Orchestrator address<input required value={address} onChange={event => setAddress(event.target.value)} placeholder="0x…" /></label>
        <button type="submit" className="button" disabled={!validAddress}>Review block</button>
      </form>
      <h2>Blocked addresses</h2>
      {inventory.blocks.length === 0 ? <p className="muted">No orchestrator addresses are blocked.</p> : <ul className="retirement-list">
        {inventory.blocks.map(block => <li key={block.block_id}>
          <div className="retirement-identity">
            <code>{block.address}</code>
            <p>{block.reason}</p>
            <p>Blocked by {block.blocked_by_email || block.blocked_by} on <time dateTime={block.blocked_at}>{new Date(block.blocked_at).toLocaleString()}</time></p>
          </div>
          <button type="button" className="button" aria-label={`Unblock ${block.address}`} onClick={() => confirm({ address: block.address, blockID: block.block_id })}>Unblock</button>
        </li>)}
      </ul>}
    </>}
    {target && <dialog ref={dialog} className="retirement-dialog" aria-labelledby="block-confirm-title" onCancel={event => { event.preventDefault(); if (!busy) closeConfirmation() }}>
      <form onSubmit={submit}>
        <h2 id="block-confirm-title">{title}</h2>
        <p className="retirement-identity"><code>{target.address}</code></p>
        <p>{target.blockID ? 'An unclaimed address can be claimed after unblocking. Retired workspaces stay permanently retired.' : 'Blocking permanently retires any existing active workspace and immediately removes its machines. Active sessions can be interrupted.'}</p>
        <label className="retirement-reason">Reason<input required maxLength={500} value={reason} disabled={busy} onChange={event => setReason(event.target.value)} /></label>
        {mutationProblem && <p className="notice error" role="alert">{mutationProblem}</p>}
        <div className="retirement-actions">
          <button type="button" className="button" disabled={busy} onClick={closeConfirmation}>Cancel</button>
          <button type="submit" className={`button${target.blockID ? '' : ' retirement-confirm'}`} disabled={busy || !reason.trim()}>{busy ? 'Saving…' : title}</button>
        </div>
      </form>
    </dialog>}
  </section>
}
