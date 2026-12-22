import { useCallback, useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import type { Session } from '@supabase/supabase-js'
import { api } from './api'
import { Catalog, publisherCatalogsAPI } from './catalog'

type PublisherCatalog = { catalog_id: string; slug: string }
type CatalogPage = { catalogs: PublisherCatalog[]; next_after_slug: string | null; creation_enabled: boolean }

export const publisherPagePath = '/publisher'

export function PublisherCatalogsPage({ session }: { session: Session }) {
  const [catalogs, setCatalogs] = useState<PublisherCatalog[]>([])
  const [after, setAfter] = useState<string | null>(null)
  const [selected, setSelected] = useState<PublisherCatalog | null>(null)
  const [creationEnabled, setCreationEnabled] = useState(false)
  const [slug, setSlug] = useState('')
  const [problem, setProblem] = useState('')
  const [pending, setPending] = useState<'load' | 'create' | null>('load')
  const request = useRef<AbortController | null>(null)

  const run = useCallback(async <T,>(mode: 'load' | 'create', fetch: (signal: AbortSignal) => Promise<T>, apply: (data: T) => void) => {
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    setPending(mode)
    setProblem('')
    try {
      const result = await fetch(controller.signal)
      if (!controller.signal.aborted) apply(result)
    } catch (error) {
      if (!controller.signal.aborted) setProblem(error instanceof Error ? error.message : 'Publisher catalog request failed.')
    } finally {
      if (!controller.signal.aborted) {
        request.current = null
        setPending(null)
      }
    }
  }, [])

  const load = useCallback((cursor?: string) => {
    const query = cursor ? `?after_slug=${encodeURIComponent(cursor)}` : ''
    void run('load', signal => api<CatalogPage>(session, publisherCatalogsAPI + query, { signal }), result => {
      setCatalogs(previous => cursor ? [...previous, ...result.catalogs.filter(catalog => !previous.some(current => current.catalog_id === catalog.catalog_id))] : result.catalogs)
      setAfter(result.next_after_slug)
      setSelected(previous => previous ?? result.catalogs[0] ?? null)
      setCreationEnabled(result.creation_enabled)
    })
  }, [run, session])

  useEffect(() => { load(); return () => request.current?.abort() }, [load])

  function create(event: FormEvent) {
    event.preventDefault()
    if (request.current || !creationEnabled) return
    void run('create', signal => api<PublisherCatalog>(session, publisherCatalogsAPI, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ slug }), signal,
    }), catalog => {
      setCatalogs(current => current.some(c => c.catalog_id === catalog.catalog_id) ? current : [...current, catalog])
      setSelected(catalog)
      setSlug('')
    })
  }

  const options = selected && !catalogs.some(c => c.catalog_id === selected.catalog_id) ? [...catalogs, selected] : catalogs
  return <section aria-labelledby="publisher-title">
    <div className="section-heading">
      <h1 id="publisher-title">Publisher catalogs</h1>
      <a className="button" href="/">Back to workspace</a>
    </div>
    {problem && <p role="alert" className="notice error">{problem}</p>}
    {creationEnabled ? <form className="catalog-actions" onSubmit={create}>
      <label>Catalog slug <input value={slug} onChange={event => setSlug(event.target.value)} required maxLength={63} pattern="[A-Za-z0-9][A-Za-z0-9._\-]*" disabled={pending === 'create'} /></label>
      <button className="button lime" disabled={!!pending}>Create catalog</button>
    </form> : !pending && !problem && <p className="muted">Publisher catalog creation is unavailable.</p>}
    <div className="catalog-actions">
      {options.length > 0 && <label>Active catalog <select value={selected?.slug ?? ''} onChange={event => setSelected(options.find(c => c.slug === event.target.value) ?? null)}>
        {options.map(catalog => <option key={catalog.catalog_id}>{catalog.slug}</option>)}
      </select></label>}
      {after && <button className="button" disabled={!!pending} onClick={() => load(after)}>More catalogs</button>}
    </div>
    {selected && <Catalog key={selected.catalog_id} session={session} publisherSlug={selected.slug} />}
  </section>
}
