import { mockSecrets, secretsURL } from './secrets-fixture'
import { test, expect } from './fixtures'
import type { Page, Route } from '@playwright/test'

const id = '11111111-1111-4111-8111-111111111111'
const revisionId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const exp = Math.floor(Date.now() / 1000) + 3600
function session(token = 'first', actor = id) {
  return { access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ sub: actor, exp })).toString('base64url')}.${token}`, refresh_token: 'fixture', token_type: 'bearer', expires_at: exp, expires_in: 3600, user: { id: actor, email: actor === id ? 'a@example.invalid' : 'b@example.invalid', aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-06T00:00:00Z' } }
}
async function authenticate(page: Page, saved: ReturnType<typeof session>, event = 'TOKEN_REFRESHED') {
  await page.evaluate(({ saved, event }) => { localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)); new BroadcastChannel('sb-auth-auth-token').postMessage({ event, session: saved }) }, { saved, event })
}

async function authenticatePublisher(page: Page) {
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session())
  await page.route('http://auth.test/**', route => route.fulfill({ json: session().user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/config', route => route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture-public' } }))
}

test('a signed-in publisher creates a catalog and manages a qualified app', async ({ page }) => {
  await authenticatePublisher(page)
  const base = '/api/publisher/catalogs'
  const apps = `${base}/acme/apps`
  const catalog = { catalog_id: id, slug: 'acme' }
  const source = 'name = "music"\n[[apps]]\nname = "music"\npath = "/music"\n'
  const revision = { revision_id: revisionId, name: 'music', catalog_path: 'acme/music', source_toml: source, definition: { name: 'music', apps: [{ name: 'acme/music' }] }, digest: 'sha256:published', revision: 1, lifecycle: { version: 1, retired_at: null }, published_at: '2026-11-06T00:00:00Z', publisher: 'acme' }
  const app = { name: 'acme/music', head: revision, revision_count: 1, active_revision_count: 1 }
  let created = false, published = false, eligible = false
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname
    const method = route.request().method()
    if (path === '/api/config') return route.fallback()
    if (path === base && method === 'POST') {
      expect(route.request().postDataJSON()).toEqual({ slug: 'Acme' })
      created = true
      return route.fulfill({ status: 201, json: catalog })
    }
    if (path === base) return route.fulfill({ json: { catalogs: created ? [catalog] : [], next_after_slug: null } })
    if (path === `${apps}/validate`) {
      expect(route.request().postDataJSON().source_toml).toBe(source)
      return route.fulfill({ json: { definition: revision.definition, digest: revision.digest } })
    }
    if (path === apps && method === 'POST') {
      expect(route.request().postDataJSON().source_toml).toBe(source)
      if (!eligible) return route.fulfill({ status: 403, json: { code: 'publisher_orchestrator_required', error: 'The account must belong to an active orchestrator to publish or join a publisher catalog.' } })
      published = true
      return route.fulfill({ status: 201, json: { changed: true, revision } })
    }
    if (path === apps) return route.fulfill({ json: { apps: published ? [app] : [], next_after_name: null } })
    if (path === `${apps}/music`) return route.fulfill({ json: { app, revisions: [revision], next_before_revision: null } })
    if (path === `${apps}/music/revisions/${revisionId}/retire`) return route.fulfill({ json: { changed: true, revision: { ...revision, lifecycle: { version: 2, retired_at: '2026-11-06T01:00:00Z' } } } })
    return route.fulfill({ status: 404, json: { error: 'Unexpected route' } })
  })

  await page.goto('/publisher')
  await page.getByLabel('Catalog slug').fill('Acme')
  await page.getByRole('button', { name: 'Create catalog' }).click()
  await page.getByRole('button', { name: 'Create app' }).click()
  await page.getByLabel('New app TOML').fill(source)
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect(page.getByText('acme/music', { exact: false }).filter({ hasText: /"name": "acme\/music"/ })).toBeVisible()
  await page.getByRole('button', { name: 'Publish definition' }).click()
  await expect(page.getByRole('alert')).toContainText('The account must belong to an active orchestrator')
  await expect(page.getByLabel('New app TOML')).toHaveValue(source)
  eligible = true
  await page.getByRole('button', { name: 'Publish definition' }).click()
  await expect(page.getByRole('heading', { name: 'acme/music / revision 1' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'acme/music: revision history' })).toBeVisible()
  await page.getByRole('button', { name: 'Retire revision' }).click()
  await expect(page.getByRole('heading', { name: 'acme/music / revision 1 (retired)' })).toBeVisible()
})

test('a paginated publisher selection survives token renewal', async ({ page }) => {
  await authenticatePublisher(page)
  await page.route('**/api/**', route => {
    const url = new URL(route.request().url())
    if (url.pathname === '/api/config') return route.fallback()
    if (url.pathname.endsWith('/catalogs')) {
      const second = url.searchParams.has('after_slug')
      return route.fulfill({ json: { catalogs: [{ catalog_id: second ? revisionId : id, slug: second ? 'second' : 'first' }], next_after_slug: second ? null : 'first' } })
    }
    return route.fulfill({ json: { apps: [], next_after_name: null } })
  })
  await page.goto('/publisher')
  await page.getByRole('button', { name: 'More catalogs' }).click()
  await page.getByLabel('Active catalog').selectOption('second')
  const refreshed = page.waitForResponse(response => response.url().endsWith('/api/publisher/catalogs'))
  await authenticate(page, session('renewed'))
  await (await refreshed).finished()
  await expect(page.getByRole('button', { name: 'More catalogs' })).toBeVisible()
  await expect(page.getByLabel('Active catalog')).toHaveValue('second')
  await expect(page.getByRole('heading', { name: 'second' })).toBeVisible()
})

test('catalog creation keeps its response through token renewal', async ({ page }) => {
  await authenticatePublisher(page)
  const base = '/api/publisher/catalogs'
  let create: Route | undefined
  await page.route(`**${base}`, route => {
    if (route.request().method() === 'POST') { create = route; return }
    return route.fulfill({ json: { catalogs: [{ catalog_id: id, slug: 'existing' }], next_after_slug: null } })
  })
  await page.route(`**${base}/*/apps`, route => route.fulfill({ json: { apps: [], next_after_name: null } }))
  await page.goto('/publisher')
  await page.getByLabel('Catalog slug').fill('extra')
  await page.getByRole('button', { name: 'Create catalog' }).click()
  await expect.poll(() => !!create).toBe(true)
  const refreshed = page.waitForRequest(request => request.url().endsWith(`${base}/existing/apps`) && request.headers().authorization?.endsWith('.renewed'))
  await authenticate(page, session('renewed'))
  await refreshed
  await create!.fulfill({ status: 409, json: { code: 'publisher_catalog_limit', error: 'The account already belongs to three publisher catalogs.' } })
  await expect(page.getByRole('alert')).toContainText('already belongs to three publisher catalogs')
  const reloaded = page.waitForResponse(response => response.url().endsWith(base) && response.request().headers().authorization?.endsWith('.newer'))
  await authenticate(page, session('newer'))
  await (await reloaded).finished()
  await expect(page.getByRole('alert')).toContainText('already belongs to three publisher catalogs')
  await expect(page.getByLabel('Catalog slug')).toHaveValue('extra')
})

test('a publisher member joins from a link, shares an invitation, and leaves', async ({ page }) => {
  await authenticatePublisher(page)
  const base = '/api/publisher/catalogs'
  const joined = { catalog_id: revisionId, slug: 'shared' }
  const first = { catalog_id: id, slug: 'first' }
  let left = false
  let invite: Route | undefined
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname
    if (path === '/api/config') return route.fallback()
    if (path === base) return route.fulfill({ json: { catalogs: [first], next_after_slug: 'first' } })
    if (path === '/api/publisher-invitations/preview' || path === '/api/publisher-invitations/accept') {
      expect(route.request().postDataJSON()).toEqual({ token: 'join-shared' })
      return route.fulfill({ json: path.endsWith('/preview') ? { catalog: joined, expires_at: '2026-12-23T00:00:00Z' } : joined })
    }
    if (path === base + '/shared/members') return route.fulfill({ json: { members: [
      { user_id: id, email: 'a@example.invalid' }, { user_id: revisionId, email: 'b@example.invalid' },
    ] } })
    if (path === base + '/shared/invitations') { invite = route; return }
    if (path === base + '/shared/members/' + id && route.request().method() === 'DELETE') {
      left = true
      return route.fulfill({ status: 204 })
    }
    return route.fulfill({ json: { apps: [], next_after_name: null } })
  })

  await page.goto('/publisher/invite#token=join-shared')
  await expect(page.getByRole('heading', { name: 'Join a publisher catalog' })).toBeVisible()
  await expect(page).toHaveURL(/\/publisher\/invite$/)
  await page.getByRole('button', { name: 'Accept invitation' }).click()
  await expect(page).toHaveURL(/\/publisher$/)
  await expect(page.getByLabel('Active catalog')).toHaveValue('shared')
  await page.getByText('Members', { exact: true }).click()
  await expect(page.getByText('b@example.invalid')).toBeVisible()
  await page.getByRole('button', { name: 'Create invitation link' }).click()
  await expect.poll(() => !!invite).toBe(true)
  const refreshed = page.waitForResponse(response => response.url().endsWith('/shared/members') && response.request().headers().authorization?.endsWith('.renewed'))
  await authenticate(page, session('renewed'))
  await refreshed
  await invite!.fulfill({ json: { token: 'new-token', expires_at: '2026-12-23T00:00:00Z' } })
  await expect(page.getByLabel('Invitation link', { exact: true })).toHaveValue(/\/publisher\/invite#token=new-token$/)
  page.once('dialog', dialog => dialog.accept())
  await page.getByRole('button', { name: 'Leave publisher' }).click()
  await expect(page.getByLabel('Active catalog')).toHaveValue('first')
  await expect(page.getByRole('option', { name: 'shared' })).toHaveCount(0)
  expect(left).toBe(true)
})

test('an explicit orchestrator invitation takes precedence over a saved publisher invitation', async ({ page }) => {
  await authenticatePublisher(page)
  await page.addInitScript(() => sessionStorage.setItem('lpcc-pending-publisher-invitation', 'saved-publisher'))
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname
    if (path === '/api/config') return route.fallback()
    if (path === '/api/orchestrator-invitations/preview') {
      return route.fulfill({ json: { address: '0x1111111111111111111111111111111111111111', expires_at: '2026-12-23T00:00:00Z' } })
    }
    return route.fulfill({ json: { orchestrators: [], catalogs: [] } })
  })
  await page.goto('/invite#token=join-orchestrator')
  await expect(page.getByRole('heading', { name: 'Join an orchestrator' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Accept invitation' })).toBeVisible()
  expect(await page.evaluate(() => sessionStorage.getItem('lpcc-pending-publisher-invitation'))).toBe('saved-publisher')
})

test('an administrator can restore membership to an empty publisher', async ({ page }) => {
  await setup(page)
  await page.route('**/api/admin/publisher/catalogs/acme/recover', route => {
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toEqual({ email: 'member@example.invalid' })
    return route.fulfill({ status: 204 })
  })
  await page.goto('/')
  await page.getByText('Recover publisher membership', { exact: true }).click()
  await page.getByLabel('Publisher catalog slug').fill('acme')
  await page.getByLabel('Verified account email').fill('member@example.invalid')
  await page.getByRole('button', { name: 'Restore membership' }).click()
  await expect(page.getByText('Membership restored for acme.')).toBeVisible()
})

async function setup(page: Page, existing = false, paginated = false) {
  const state = { admin: true, hold: false, held: null as Route | null, reject: 0, published: null as unknown, conflict: false, head: revisionId, holdCapability: false, heldCapability: null as Route | null, capabilityRequests: 0, createdName: 'example', holdHistory: false, heldHistory: null as Route | null, holdMutation: false, heldMutations: [] as Route[] }
  const revision = { revision_id: revisionId, name: 'example', source_toml: 'name="example"', definition: { name: 'example' }, digest: 'sha256:published', revision: paginated ? 2 : 1, lifecycle: { version: 1, retired_at: null }, published_at: '2026-11-06T00:00:00Z', published_by: id }
  await page.addInitScript(saved => {
    localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved))
    const original = window.fetch.bind(window)
    window.fetch = (input, options) => original(input, String(input).startsWith('/api/') ? { ...options, signal: undefined } : options)
  }, session())
  await page.route('http://auth.test/**', route => route.fulfill({ json: session().user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/**', async route => {
    const p = new URL(route.request().url()).pathname
    if (p === '/api/orchestrators') return route.fulfill({ json: { orchestrators: [{ address: '0x1111111111111111111111111111111111111111', display_name: 'Test orchestrator' }] } })
    if (p === '/api/config') return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture-public' } })
    if (p === '/api/operator/config') return route.fulfill({ json: { public_api_url: 'http://localhost:41932', secrets_url: secretsURL } })
    if (p === '/api/bootstrap-token') return route.fulfill({ json: { token: 'fixture', expires_at: new Date(Date.now() + 3600000).toISOString() } })
    if (p === '/api/admin/overview') {
      state.capabilityRequests++
      if (state.holdCapability) { state.heldCapability = route; return }
      const actor = route.request().headers().authorization?.includes(session().access_token.split('.')[1]) ? id : '22222222-2222-4222-8222-222222222222'
      return route.fulfill({ json: { user_id: actor, is_admin: state.admin && actor === id, administrators: [], machines: [] } })
    }
    if (p.endsWith('/machines')) return route.fulfill({ json: { machines: [] } })
    if (p === '/api/admin/apps/validate' || p === '/api/admin/apps/example/validate') {
      if (state.hold) { state.held = route; return }
      if (state.reject) return route.fulfill({ status: state.reject, json: { error: 'Fix definition', code: 'invalid_definition', fields: [{ path: 'price.amount', code: 'invalid_field', message: 'Positive price required.' }] } })
      return route.fulfill({ json: { definition: { name: 'example' }, digest: 'sha256:validated', payment_mode: 'offchain' } })
    }
    if (state.holdMutation && route.request().method() === 'POST' && (p === '/api/admin/apps' || p.endsWith('/revisions') || p.endsWith('/retire'))) { state.heldMutations.push(route); return }
    if (p.endsWith('/retire')) return route.fulfill({ json: { changed: true, revision: { ...revision, lifecycle: { version: 2, retired_at: '2026-11-06T01:00:00Z' } } } })
    if (p === '/api/admin/apps/example/revisions' && route.request().method() === 'POST') {
      state.published = route.request().postDataJSON()
      if (state.conflict) return route.fulfill({ status: 409, json: { error: 'Refresh before publishing.', code: 'stale_head' } })
      return route.fulfill({ status: 201, json: { changed: true, revision } })
    }
    if (p === '/api/admin/apps' && route.request().method() === 'POST') {
      state.published = route.request().postDataJSON()
      return route.fulfill({ status: 201, json: { changed: true, revision: { ...revision, revision_id: state.head, name: state.createdName, source_toml: `name="${state.createdName}"` } } })
    }
    if (p === '/api/admin/apps') return route.fulfill({ json: { apps: existing ? [{ name: 'example', head: revision, revision_count: 1, active_revision_count: 1 }] : [], payment_mode: 'offchain', next_after_name: null } })
    if (p === '/api/admin/apps/example' || p === `/api/admin/apps/${state.createdName}`) {
      if (state.holdHistory) { state.heldHistory = route; return }
      return route.fulfill({ json: { app: { name: p.split('/').at(-1), head: { revision_id: state.head } }, revisions: [], next_before_revision: paginated && !new URL(route.request().url()).searchParams.has('before_revision') ? revision.revision : null, payment_mode: 'offchain' } })
    }
    if (p === '/api/admin/apps/example/revisions/' + revisionId) return route.fulfill({ json: revision })
    return route.fulfill({ status: 404, json: { error: 'Unexpected route' } })
  })
  await mockSecrets(page)
  await page.goto('/')
  if (existing) {
    await page.getByRole('button', { name: 'example', exact: true }).click()
    await page.getByRole('button', { name: 'Publish new revision', exact: true }).click()
  } else await page.getByRole('button', { name: 'Create app', exact: true }).click()
  return Object.assign(state, { revision })
}

test('catalog draft survives capability refresh and same-account token renewal', async ({ page }) => {
  await setup(page)
  await page.getByLabel('New app TOML').fill('private draft')
  const checked = page.waitForResponse(r => r.url().endsWith('/api/admin/overview'))
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await (await checked).finished()
  await expect(page.getByLabel('New app TOML')).toHaveValue('private draft')
  await authenticate(page, session('renewed'))
  await expect(page.getByLabel('New app TOML')).toHaveValue('private draft')
})
for (const lateFailure of [false, true]) {
  test(`renewal during pending overview ignores obsolete ${lateFailure ? 'failure' : 'capability'} response`, async ({ page }) => {
    const state = await setup(page)
    await page.getByLabel('New app TOML').fill('private draft')
    state.holdCapability = true
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
    await expect.poll(() => !!state.heldCapability).toBe(true)
    const requests = state.capabilityRequests
    state.holdCapability = false
    await authenticate(page, session('renewed'))
    await expect.poll(() => state.capabilityRequests).toBeGreaterThan(requests)
    await state.heldCapability!.fulfill(lateFailure ? { status: 503, json: { error: 'Obsolete outage' } } : { json: { user_id: id, is_admin: false, administrators: [], machines: [] } })
    await expect(page.getByLabel('New app TOML')).toHaveValue('private draft')
    state.admin = false
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
    await expect(page.getByLabel('New app TOML')).toHaveCount(0)
  })
}
test('stale validation cannot restore a preview after another edit', async ({ page }) => {
  const state = await setup(page); state.hold = true
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect.poll(() => !!state.held).toBe(true)
  await page.getByLabel('New app TOML').fill('newer draft')
  await state.held!.fulfill({ json: { definition: {}, digest: 'obsolete-preview', payment_mode: 'offchain' } })
  await expect(page.getByRole('button', { name: 'Publish definition' })).toBeDisabled()
  await expect(page.getByText('obsolete-preview')).toHaveCount(0)
})
test('changing the catalog slug discards its pending validation error', async ({ page }) => {
  const state = await setup(page); state.hold = true
  await page.getByLabel('Catalog slug', { exact: true }).fill('missing')
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect.poll(() => !!state.held).toBe(true)
  await page.getByLabel('Catalog slug', { exact: true }).fill('control-center')
  const oldResponse = page.waitForResponse(response => response.url().endsWith('/api/admin/apps/validate'))
  await state.held!.fulfill({ status: 404, json: { code: 'catalog_not_found', error: 'Catalog not found.' } })
  await (await oldResponse).finished()
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))))
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('field errors render and a validated draft publishes immutable content', async ({ page }) => {
  const state = await setup(page); state.reject = 400
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect(page.getByRole('alert')).toContainText('price.amount')
  state.reject = 0
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect(page.getByRole('button', { name: 'Publish definition' })).toBeEnabled()
  await page.getByRole('button', { name: 'Publish definition' }).click()
  await expect(page.getByRole('status')).toContainText('Revision published.')
  expect(state.published).toHaveProperty('source_toml')
})
test('lost authority clears the draft and late validation data', async ({ page }) => {
  const state = await setup(page); state.hold = true
  await page.getByLabel('New app TOML').fill('privileged draft')
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect.poll(() => !!state.held).toBe(true)
  state.admin = false
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByLabel('New app TOML')).toHaveCount(0)
  await state.held!.fulfill({ json: { definition: {}, digest: 'obsolete-private', payment_mode: 'offchain' } })
  await expect(page.getByText('obsolete-private')).toHaveCount(0)
  state.admin = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await page.getByRole('button', { name: 'Create app', exact: true }).click()
  await expect(page.getByLabel('New app TOML')).not.toHaveValue('privileged draft')
})

test('stale head preserves the draft and explicitly refreshes the publication base', async ({ page }) => {
  const state = await setup(page, true)
  await page.getByLabel('New revision TOML').fill('name="example" # edited draft')
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect(page.getByRole('button', { name: 'Publish definition' })).toBeEnabled()
  state.conflict = true
  await page.getByRole('button', { name: 'Publish definition' }).click()
  await expect(page.getByLabel('New revision TOML')).toHaveValue('name="example" # edited draft')
  state.head = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
  await page.getByRole('button', { name: 'Refresh publication base' }).click()
  await expect(page.getByRole('status')).toContainText('Publication base refreshed')
  state.reject = 400
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect(page.getByRole('alert')).toContainText('price.amount')
  await expect(page.getByRole('status')).toHaveCount(0)
  state.reject = 0
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect(page.getByRole('button', { name: 'Publish definition' })).toBeEnabled()
  state.conflict = false
  await page.getByRole('button', { name: 'Publish definition' }).click()
  await expect(page.getByRole('status')).toContainText('Revision published')
  expect(state.published).toHaveProperty('expected_head_revision_id', state.head)
})

test('history pagination preserves a validated draft publication base', async ({ page }) => {
  const state = await setup(page, true, true)
  await page.getByLabel('New revision TOML').fill('name="example" # based on A')
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect(page.getByRole('button', { name: 'Publish definition' })).toBeEnabled()
  state.head = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
  await page.getByRole('button', { name: 'Older revisions' }).click()
  await expect(page.getByRole('button', { name: 'Older revisions' })).toHaveCount(0)
  state.conflict = true
  await page.getByRole('button', { name: 'Publish definition' }).click()
  await expect(page.getByRole('button', { name: 'Refresh publication base' })).toBeVisible()
  expect(state.published).toHaveProperty('expected_head_revision_id', revisionId)
  await expect(page.getByLabel('New revision TOML')).toHaveValue('name="example" # based on A')
})

test('creating another app waits for its metadata before another edit', async ({ page }) => {
  const state = await setup(page, true)
  await page.getByRole('button', { name: 'Cancel edit' }).click()
  state.createdName = 'beta'; state.head = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
  await page.getByRole('button', { name: 'Create app', exact: true }).click()
  await page.getByLabel('Catalog slug', { exact: true }).fill('audio')
  await page.getByLabel('New app TOML').fill('name="beta"')
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect(page.getByRole('button', { name: 'Publish definition' })).toBeEnabled()
  state.holdHistory = true
  await page.getByRole('button', { name: 'Publish definition' }).click()
  await expect.poll(() => !!state.heldHistory).toBe(true)
  expect(state.published).toHaveProperty('catalog', 'audio')
  await expect(page.getByRole('button', { name: 'Publish new revision', exact: true })).toBeDisabled()
  await state.heldHistory!.fulfill({ json: { app: { name: 'beta', head: { revision_id: state.head } }, revisions: [], next_before_revision: null, payment_mode: 'offchain' } })
  await page.getByRole('button', { name: 'Publish new revision', exact: true }).click()
  await expect(page.getByLabel('New revision TOML')).toHaveValue('name="beta"')
})

test('account switch clears an edit and ignores its delayed validation', async ({ page }) => {
  const state = await setup(page); state.hold = true
  await page.getByLabel('New app TOML').fill('account A private draft')
  await page.getByRole('button', { name: 'Validate definition' }).click()
  await expect.poll(() => !!state.held).toBe(true)
  await authenticate(page, session('other-account', '22222222-2222-4222-8222-222222222222'), 'SIGNED_IN')
  await expect(page.getByLabel('New app TOML')).toHaveCount(0)
  await state.held!.fulfill({ json: { definition: {}, digest: 'obsolete-account-preview', payment_mode: 'offchain' } })
  await expect(page.getByText('obsolete-account-preview')).toHaveCount(0)
  await authenticate(page, session('returned'), 'SIGNED_IN')
  await page.getByRole('button', { name: 'Create app', exact: true }).click()
  await expect(page.getByLabel('New app TOML')).not.toHaveValue('account A private draft')
})

for (const action of ['publish', 'retire'] as const) {
  test(`late ${action} after renewal cannot replace state or finish a new mutation`, async ({ page }) => {
    const state = await setup(page, true)
    if (action === 'publish') {
      await page.getByLabel('New revision TOML').fill('name="example" # current draft')
      await page.getByRole('button', { name: 'Validate definition' }).click()
      await expect(page.getByRole('button', { name: 'Publish definition' })).toBeEnabled()
    } else await page.getByRole('button', { name: 'Cancel edit' }).click()
    const button = page.getByRole('button', { name: action === 'publish' ? 'Publish definition' : 'Retire revision', exact: true })
    state.holdMutation = true
    await button.click()
    await expect.poll(() => state.heldMutations.length).toBe(1)
    const renewed = session('renewed')
    const refreshed = page.waitForRequest(request => new URL(request.url()).pathname === '/api/admin/apps' && request.headers().authorization === 'Bearer ' + renewed.access_token)
    await authenticate(page, renewed)
    await refreshed
    await expect(button).toBeEnabled()
    await button.click()
    await expect.poll(() => state.heldMutations.length).toBe(2)
    const oldResponse = page.waitForResponse(response => response.request().headers().authorization === 'Bearer ' + session().access_token && response.request().method() === 'POST')
    await state.heldMutations[0].fulfill({ json: { changed: true, revision: { ...state.revision, digest: 'obsolete-mutation' } } })
    await (await oldResponse).finished()
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))))
    await expect(page.getByText('obsolete-mutation')).toHaveCount(0)
    await expect(button).toBeDisabled()
    if (action === 'publish') await expect(page.getByLabel('New revision TOML')).toHaveValue('name="example" # current draft')
    await state.heldMutations[1].fulfill({ json: { changed: true, revision: { ...state.revision, digest: 'current-mutation', lifecycle: action === 'retire' ? { version: 2, retired_at: '2026-11-06T01:00:00Z' } : state.revision.lifecycle } } })
    await expect(page.getByText('current-mutation')).toBeVisible()
  })
}
