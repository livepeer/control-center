import { useCallback, useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import type { Session } from '@supabase/supabase-js'
import { api, APIError } from './api'
import { Catalog, publisherCatalogsAPI } from './catalog'
import { TeamInvitationAcceptance, TeamMembers } from './orchestrator-members'

type PublisherCatalog = { catalog_id: string; slug: string }
type CatalogPage = { catalogs: PublisherCatalog[]; next_after_slug: string | null }

export const publisherPagePath = '/publisher'

export function PublisherCatalogsPage({ session, invitation, dismissInvitation }: {
  session: Session; invitation: string | null; dismissInvitation: () => void
}) {
  const [catalogs, setCatalogs] = useState<PublisherCatalog[]>([])
  const [after, setAfter] = useState<string | null>(null)
  const [selected, setSelected] = useState<PublisherCatalog | null>(null)
  const [slug, setSlug] = useState('')
  const [problem, setProblem] = useState('')
  const [createProblem, setCreateProblem] = useState('')
  const [pending, setPending] = useState<'load' | 'create' | null>('load')
  const request = useRef<{ controller: AbortController; mode: 'load' | 'create' } | null>(null)
  const currentSession = useRef(session)
  currentSession.current = session

  const run = useCallback(async <T,>(mode: 'load' | 'create', fetch: (signal: AbortSignal) => Promise<T>, apply: (data: T) => void) => {
    if (request.current?.mode === 'create') return
    request.current?.controller.abort()
    const controller = new AbortController()
    request.current = { controller, mode }
    const setError = mode === 'create' ? setCreateProblem : setProblem
    setPending(mode)
    setError('')
    try {
      const result = await fetch(controller.signal)
      if (!controller.signal.aborted) apply(result)
    } catch (error) {
      if (!controller.signal.aborted) setError(error instanceof Error ? error.message : 'Publisher catalog request failed.')
    } finally {
      if (!controller.signal.aborted) {
        request.current = null
        setPending(null)
      }
    }
  }, [])

  const load = useCallback((cursor?: string) => {
    const query = cursor ? `?after_slug=${encodeURIComponent(cursor)}` : ''
    void run('load', signal => api<CatalogPage>(currentSession.current, publisherCatalogsAPI + query, { signal }), result => {
      setCatalogs(previous => cursor ? [...previous, ...result.catalogs.filter(catalog => !previous.some(current => current.catalog_id === catalog.catalog_id))] : result.catalogs)
      setAfter(result.next_after_slug)
      setSelected(previous => previous ?? result.catalogs[0] ?? null)
    })
  }, [run])

  const creating = pending === 'create'
  useEffect(() => {
    if (!creating) load()
  }, [load, creating, session.access_token, session.user.id])
  useEffect(() => () => request.current?.controller.abort(), [])

  const membershipEnded = useCallback(() => {
    setSelected(null)
    setCatalogs([])
    load()
  }, [load])

  const authorityFailure = useCallback((error: unknown) => {
    if (error instanceof APIError && [401, 403].includes(error.status)) membershipEnded()
  }, [membershipEnded])

  function create(event: FormEvent) {
    event.preventDefault()
    if (request.current) return
    void run('create', signal => api<PublisherCatalog>(session, publisherCatalogsAPI, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ slug }), signal,
    }), catalog => {
      setCatalogs(current => current.some(c => c.catalog_id === catalog.catalog_id) ? current : [...current, catalog])
      setSelected(catalog)
      setSlug('')
    })
  }

  if (invitation) return <TeamInvitationAcceptance<PublisherCatalog>
    team="publisher" session={session} token={invitation} dismiss={dismissInvitation}
    accepted={catalog => {
      setSelected(catalog)
      dismissInvitation()
      window.history.replaceState({}, '', publisherPagePath)
      load()
    }}
  />

  const options = selected && !catalogs.some(c => c.catalog_id === selected.catalog_id) ? [...catalogs, selected] : catalogs
  return <section aria-labelledby="publisher-title">
    <div className="section-heading">
      <h1 id="publisher-title">Publisher catalogs</h1>
      <a className="button" href="/">Back to workspace</a>
    </div>
    {(createProblem || problem) && <p role="alert" className="notice error">{createProblem || problem}</p>}
    <form className="catalog-actions" onSubmit={create}>
      <label>Catalog slug <input value={slug} onChange={event => setSlug(event.target.value)} required maxLength={63} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" disabled={creating} /></label>
      <button className="button lime" disabled={!!pending}>Create catalog</button>
    </form>
    <div className="catalog-actions">
      {options.length > 0 && <label>Active catalog <select value={selected?.slug ?? ''} onChange={event => setSelected(options.find(c => c.slug === event.target.value) ?? null)}>
        {options.map(catalog => <option key={catalog.catalog_id}>{catalog.slug}</option>)}
      </select></label>}
      {after && <button className="button" disabled={!!pending} onClick={() => load(after)}>More catalogs</button>}
    </div>
    {selected && <div key={selected.catalog_id}>
      <TeamMembers team="publisher" session={session} path={`${publisherCatalogsAPI}/${encodeURIComponent(selected.slug)}`} authorityFailure={authorityFailure} changed={membershipEnded} />
      <Catalog session={session} publisherSlug={selected.slug} authorityFailure={authorityFailure} />
    </div>}
  </section>
}

export function PublisherRecovery({ session }: { session: Session }) {
  const [slug, setSlug] = useState('')
  const [email, setEmail] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const [message, setMessage] = useState('')
  const request = useRef<AbortController | null>(null)
  useEffect(() => () => request.current?.abort(), [])

  async function recover(event: FormEvent) {
    event.preventDefault()
    if (request.current) return
    const controller = new AbortController()
    request.current = controller
    setBusy(true); setProblem(''); setMessage('')
    try {
      await api(session, `/api/admin/publisher/catalogs/${encodeURIComponent(slug)}/recover`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }), signal: controller.signal,
      })
      if (!controller.signal.aborted) {
        setMessage(`Membership restored for ${slug}.`)
        setSlug(''); setEmail('')
      }
    } catch (error) {
      if (!controller.signal.aborted) setProblem(error instanceof Error ? error.message : 'Could not recover publisher membership.')
    } finally {
      request.current = null
      if (!controller.signal.aborted) setBusy(false)
    }
  }

  return <details className="members-panel">
    <summary>Recover publisher membership</summary>
    <div className="members-body">
      <p>Add a verified account to a publisher catalog with zero active members.</p>
      <form className="admin-grant" onSubmit={event => void recover(event)}>
        <div><label htmlFor="recover-publisher-slug">Publisher catalog slug</label><input id="recover-publisher-slug" required maxLength={63} value={slug} onChange={event => setSlug(event.target.value)} disabled={busy} /></div>
        <div><label htmlFor="recover-publisher-email">Verified account email</label><input id="recover-publisher-email" type="email" required value={email} onChange={event => setEmail(event.target.value)} disabled={busy} /></div>
        <button className="button lime" type="submit" disabled={busy}>Restore membership</button>
      </form>
      {problem && <p className="notice error" role="alert">{problem}</p>}
      {message && <p className="notice success" role="status">{message}</p>}
    </div>
  </details>
}
