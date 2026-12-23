import { mockSecrets, secretsURL } from './secrets-fixture'
import { test, expect } from './fixtures'
import type { Page, Route } from '@playwright/test'
import { uiOrigin } from './ui-origin'

const owner = '11111111-1111-4111-8111-111111111111'
const r1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', r2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const node = 'vkvkvkvkvkvkuaaaaaaaaaaaaa', base = `/api/admin/machines/${node}/apps`
const expires = Math.floor(Date.now() / 1000) + 3600
const saved = { access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ sub: owner, exp: expires })).toString('base64url')}.fixture`, refresh_token: 'fixture', token_type: 'bearer', expires_at: expires, expires_in: 3600, user: { id: owner, email: 'a@example.invalid', aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-07T00:00:00Z' } }
function revision(id: string, n: number) { return { revision_id: id, digest: 'sha256:' + (n === 1 ? 'a' : 'b').repeat(64), name: 'whoami', revision: n, app_version: String(n), lifecycle: { retired_at: null, version: 1 }, definition: { name: 'whoami', instances: { replicas: 2 }, resources: { limits: { cpu: '1000m', memory: '1073741824B', ephemeral_storage: '2147483648B' } } } } }
// Catalog listings carry summaries; only the revision endpoint has the definition.
function summary(id: string, n: number) { const { definition: _, ...rest } = revision(id, n); return rest }
type Assignment = { requested?: { desired: string; replicas?: number }; revision_id: string; digest: string; app_name: string; revision_number: number; generation: number; activation_generation: number; desired: string; replicas?: number; revision?: ReturnType<typeof revision>; start_allowed: boolean; start_after?: unknown; replacement?: unknown; failure?: string; completed_at: string | null; observed_at: null; actor_id: string; created_at: string }
function assignment(id: string, n: number): Assignment { return { revision_id: id, digest: revision(id, n).digest, app_name: 'whoami', revision_number: n, revision: revision(id, n), generation: 1, activation_generation: 1, desired: 'present', replicas: 2, start_allowed: true, completed_at: null, observed_at: null, actor_id: owner, created_at: '2026-11-07T00:00:00Z' } }
function absent(a: Assignment) { a.desired = 'absent'; a.start_allowed = false; delete a.revision; delete a.replicas; delete a.start_after }
type Resources = { cpu_millicores: number; memory_bytes: number; ephemeral_storage_bytes: number }
async function setup(page: Page, budget?: Resources | null) {
  const state = { admin: true, assignments: [] as Assignment[], posts: [] as { method: string; path: string; body: Record<string, unknown> }[], held: [] as Route[], hold: false, gen: 0, listingReads: 0, budget }
  await page.addInitScript(saved => {
    localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved))
    const fetch = window.fetch.bind(window)
    window.fetch = (input, options) => fetch(input, String(input).startsWith('/api/') ? { ...options, signal: undefined } : options)
  }, saved)
  await page.route('http://auth.test/**', route => route.fulfill({ json: saved.user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname, method = route.request().method()
    if (path === '/api/orchestrators') return route.fulfill({ json: { orchestrators: [{ address: '0x1111111111111111111111111111111111111111', display_name: 'Test orchestrator' }] } })
    if (path === '/api/config') return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture' } })
    if (path === '/api/operator/config') return route.fulfill({ json: { public_api_url: uiOrigin, secrets_url: secretsURL } })
    if (path === '/api/admin/overview') return route.fulfill({ json: { user_id: owner, is_admin: state.admin, administrators: [], machines: [{ node_id: node, hostname: 'worker-apps', orchestrator_address: owner, k3s_version: 'v1.37.2+k3s1', created_at: '2026-11-07T00:00:00Z', last_config_fetch_at: null }] } })
    if (path === '/api/machines') return route.fulfill({ json: { machines: [] } })
    if (path === '/api/admin/apps') return route.fulfill({ json: { apps: [{ name: 'whoami', head: summary(r2, 2), active_revision_count: 2 }], payment_mode: 'offchain', next_after_name: null } })
    if (path === '/api/admin/apps/whoami') return route.fulfill({ json: { revisions: [summary(r2, 2), summary(r1, 1)], next_before_revision: null } })
    if (path.startsWith('/api/admin/apps/whoami/revisions/')) return route.fulfill({ json: revision(path.endsWith(r1) ? r1 : r2, path.endsWith(r1) ? 1 : 2) })
    if (path === base && method === 'GET') {
      state.listingReads++
      if (state.hold) { state.held.push(route); return }
      const after = new URL(route.request().url()).searchParams.get('after_revision_id') || ''
      const remaining = [...state.assignments].sort((a, b) => a.revision_id.localeCompare(b.revision_id)).filter(a => a.revision_id > after)
      const assignments = remaining.slice(0, 100)
      const replicas = state.assignments.reduce((n, a) => n + (a.requested ? (a.requested.desired === 'present' ? a.requested.replicas ?? 1 : 0) : a.desired === 'present' ? a.replicas ?? 1 : 0), 0)
      const capacity = state.budget === undefined ? undefined : { budget: state.budget, requested: { cpu_millicores: 1000 * replicas, memory_bytes: 2 ** 30 * replicas, ephemeral_storage_bytes: 2 ** 31 * replicas } }
      return route.fulfill({ json: { assignments, apps_generation: state.gen, published_generation: 0, next_after_revision_id: remaining.length > 100 ? assignments.at(-1)!.revision_id : null, last_config_fetch_at: null, capacity } })
    }
    if (path.startsWith(base + '/') && method !== 'GET') {
      const body = route.request().postDataJSON(); state.posts.push({ method, path, body }); state.gen++
      const id = path.split('/')[6], old = state.assignments.find(a => a.revision_id === id)
      if (method === 'PUT') {
        if (old) { old.generation++; old.replicas = body.replicas }
        else state.assignments.push({ ...assignment(id, id === r1 ? 1 : 2), replicas: body.replicas })
      } else if (method === 'DELETE' && old) { absent(old); old.generation++ }
      else if (method === 'POST' && old) {
        absent(old); old.generation++
        state.assignments.push({ ...assignment(body.target.revision_id, 2), replicas: body.target.replicas, start_allowed: false, start_after: { source_revision_id: id, source_removal_generation: old.generation } })
      }
      return route.fulfill({ status: 202, json: { changed: true, assignments: state.assignments.filter(a => a.revision_id === id || a.revision_id === body.target?.revision_id) } })
    }
    return route.fulfill({ status: 404, json: { error: 'Not found' } })
  })
  await mockSecrets(page)
  await page.goto('/')
  await page.getByRole('link', { name: 'Manage apps for worker-apps' }).click()
  return state
}

test('choosing a catalog app defaults to its latest revision and replica count', async ({ page }) => {
  await setup(page)
  await page.getByLabel('Catalog app for machine').selectOption('whoami')
  await expect(page.getByLabel('Catalog revision for machine')).toHaveValue(r2)
  await expect(page.getByLabel('New assignment replicas')).toHaveValue('2')
  await expect(page.getByRole('button', { name: 'Assign selected revision', exact: true })).toBeEnabled()
})

test('machine apps assign, scale and replace only after cleanup', async ({ page }) => {
  const state = await setup(page), held: Route[] = []
  await page.route('**/api/admin/apps/whoami**', route => { held.push(route) })
  await page.getByLabel('Catalog app for machine').selectOption('whoami')
  await expect(page.getByLabel('Catalog revision for machine')).toHaveValue(r2)
  await expect(page.getByRole('button', { name: 'Assign selected revision', exact: true })).toBeDisabled()
  await page.unroute('**/api/admin/apps/whoami**')
  for (const route of held) await route.fallback()
  await page.getByLabel('Catalog revision for machine').selectOption(r1)
  await page.getByLabel('New assignment replicas').fill('2')
  await page.getByRole('button', { name: 'Assign selected revision', exact: true }).click()
  await expect(page.getByText('Pending Runtime completion', { exact: true })).toBeVisible()
  expect(state.posts[0].body).toMatchObject({ expected_generation: 0, replicas: 2 })
  await page.getByLabel(`Replicas for ${r1}`).fill('3')
  await page.getByRole('button', { name: 'Save replicas', exact: true }).click()
  await expect.poll(() => state.assignments[0].replicas).toBe(3)
  await page.getByLabel('Catalog revision for machine').selectOption(r2)
  await page.getByRole('button', { name: 'Replace revision 1', exact: true }).click()
  await expect(page.getByText('Waiting for previous revision cleanup', { exact: true })).toBeVisible()
  await expect(page.getByText('Removing — waiting for cleanup', { exact: true })).toBeVisible()
  await expect(page.getByText('whoami / revision 1', { exact: true })).toBeVisible()
  expect(state.posts.at(-1)?.body).toMatchObject({ expected_generation: 2, target: { revision_id: r2, expected_generation: 0 } })
  await page.getByRole('button', { name: 'Remove revision 2', exact: true }).click()
  await expect.poll(() => state.assignments[1].desired).toBe('absent')
})

test('replacement requires the same qualified catalog app', async ({ page }) => {
  const state = await setup(page)
  const scoped = (id: string, number: number, slug: string) => {
    const value = revision(id, number)
    return { ...value, name: 'music', catalog_path: `${slug}/music`, definition: { ...value.definition, name: 'music' } }
  }
  const source = scoped(r1, 1, 'acme')
  const target = scoped(r2, 2, 'acme')
  const other = scoped('cccccccc-cccc-4ccc-8ccc-cccccccccccc', 1, 'other')
  const catalogs = [target, other]
  const summarize = ({ definition: _, ...item }: typeof target) => item
  state.assignments.push({ ...assignment(r1, 1), app_name: source.catalog_path, revision: source })
  await page.route('**/api/admin/apps**', route => {
    const path = decodeURIComponent(new URL(route.request().url()).pathname)
    if (path === '/api/admin/apps') return route.fulfill({ json: { apps: catalogs.map(head => ({ name: head.catalog_path, head: summarize(head) })), next_after_name: null } })
    const head = catalogs.find(item => path.startsWith(`/api/admin/apps/${item.catalog_path}`))
    if (!head) return route.fallback()
    return route.fulfill({ json: path.endsWith(head.revision_id) ? head : { revisions: [summarize(head)], next_before_revision: null } })
  })
  await page.getByRole('button', { name: 'Refresh assignments' }).click()
  const select = page.getByLabel('Catalog app for machine')
  const replace = page.getByRole('button', { name: 'Replace revision 1', exact: true })
  await select.selectOption('other/music')
  await expect(page.getByRole('button', { name: 'Assign selected revision' })).toBeEnabled()
  await expect(replace).toBeDisabled()
  await select.selectOption('acme/music')
  await expect(replace).toBeEnabled()
  await replace.click()
  await expect.poll(() => state.posts[0]).toMatchObject({ method: 'POST', path: `${base}/${r1}/replace`, body: { target: { revision_id: r2 } } })
})

test('assignment errors show field details and clear them on retry', async ({ page }) => {
  await setup(page)
  const fields = [
    { path: 'apps[0].price.amount', code: 'invalid_field', message: 'Onchain Node apps require a positive price.' },
    { path: 'apps[1].price.amount', code: 'invalid_field', message: 'Onchain Node apps require a positive price.' },
  ]
  let rejection: { status: number; json: { error: string; code: string; fields?: typeof fields } } | null = {
    status: 400,
    json: { error: "Correct the definition's field errors.", code: 'invalid_definition', fields },
  }
  await page.route(`**${base}/${r2}`, route => rejection ? route.fulfill(rejection) : route.fallback())
  await page.getByLabel('Catalog app for machine').selectOption('whoami')
  const assign = page.getByRole('button', { name: 'Assign selected revision', exact: true })
  await assign.click()
  const alert = page.getByRole('alert').filter({ hasText: "Correct the definition's field errors." })
  await expect(alert).toBeVisible()
  await expect(alert.getByRole('listitem')).toHaveText(fields.map(f => `${f.path}: ${f.message}`))

  rejection = { status: 409, json: { error: 'Assignment changed. Refresh before retrying.', code: 'assignment_conflict' } }
  await assign.click()
  const conflict = page.getByRole('alert').filter({ hasText: 'Assignment changed. Refresh before retrying.' })
  await expect(conflict).toBeVisible()
  await expect(conflict.getByRole('listitem')).toHaveCount(0)

  rejection = null
  await assign.click()
  await expect(page.getByText('Pending Runtime completion', { exact: true })).toBeVisible()
  await expect(conflict).toHaveCount(0)
  await expect(alert).toHaveCount(0)
})

test('revocation unmounts app panel and ignores late assignment responses', async ({ page }) => {
  const state = await setup(page)
  await expect(page.getByText('No app assignments.', { exact: true })).toBeVisible()
  state.hold = true
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect.poll(() => state.held.length).toBeGreaterThan(0)
  state.admin = false
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByRole('heading', { name: 'Apps on worker-apps' })).toHaveCount(0)
  for (const route of state.held) await route.fulfill({ json: { assignments: [], apps_generation: 99, published_generation: 99, next_after_revision_id: null } })
  await expect(page.getByRole('heading', { name: 'Apps on worker-apps' })).toHaveCount(0)
})


test('polling refreshes every loaded assignment page', async ({ page }) => {
  const state = await setup(page)
  await expect(page.getByText('No app assignments.', { exact: true })).toBeVisible()
  state.assignments = Array.from({ length: 101 }, (_, i) => {
    const id = `${(i + 1).toString(16).padStart(8, '0')}-0000-4000-8000-000000000001`
    const a = assignment(id, i + 1); absent(a); a.completed_at = '2026-11-07T00:00:00Z'; return a
  })
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await page.getByRole('button', { name: 'More assignments', exact: true }).click()
  const last = state.assignments[100]
  const button = page.getByRole('button', { name: `Inspect assignment ${last.revision_id}`, exact: true })
  await expect(button).toBeVisible()
  last.generation = 2
  const reads = state.listingReads
  await expect.poll(() => state.listingReads, { timeout: 8000 }).toBeGreaterThan(reads + 1)
  await expect(button).toBeVisible()
  await expect(button.locator('..').locator('..')).toContainText('Desired 2')
})

test('manual assignment refresh supersedes an in-flight poll', async ({ page }) => {
  const state = await setup(page)
  await expect(page.getByText('No app assignments.', { exact: true })).toBeVisible()
  state.hold = true
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect.poll(() => state.held.length).toBe(1)
  state.assignments = [assignment(r1, 1)]; state.hold = false
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect(page.getByLabel(`Replicas for ${r1}`)).toHaveValue('2')
  await state.held[0].fulfill({ json: { assignments: [], apps_generation: 0, published_generation: 0, next_after_revision_id: null } })
  await expect(page.getByLabel(`Replicas for ${r1}`)).toHaveValue('2')
})

test('replica drafts clear after saving or a new activation and retain unrelated edits', async ({ page }) => {
  const state = await setup(page)
  state.assignments = [assignment(r1, 1), assignment(r2, 2)]
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  const first = page.getByLabel(`Replicas for ${r1}`), second = page.getByLabel(`Replicas for ${r2}`)
  await first.fill('3'); await second.fill('5')
  await first.locator('..').locator('..').getByRole('button', { name: 'Save replicas', exact: true }).click()
  await expect(first).toHaveValue('3'); await expect(second).toHaveValue('5')
  await expect(page.getByRole('button', { name: 'Refresh assignments', exact: true })).toBeEnabled()
  state.assignments[0].replicas = 4; state.assignments[0].generation++
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect(first).toHaveValue('4'); await expect(second).toHaveValue('5')
  state.assignments[1].activation_generation = 3; state.assignments[1].generation = 3; state.assignments[1].replicas = 1
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect(second).toHaveValue('1')
  await second.fill('7')
  state.assignments = [state.assignments[0]]
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect(second).toHaveCount(0)
  state.assignments.push({ ...assignment(r2, 2), replicas: 6 })
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect(second).toHaveValue('6')
})


test('rolling assignment reports failures before generic progress', async ({ page }) => {
  const state = await setup(page)
  const target = { ...assignment(r2, 2), replacement: { source_revision_id: r1, source_activation_generation: 1, source_removal_generation: 2, replica_limit: 2 } }
  state.assignments = [target]
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect(page.getByText('Rolling replacement in progress', { exact: true })).toBeVisible()
  state.assignments[0].failure = 'startup_failed'
  await page.getByRole('button', { name: 'Refresh assignments', exact: true }).click()
  await expect(page.getByText('Failed: startup_failed', { exact: true })).toBeVisible()
  await expect(page.getByText('Rolling replacement in progress', { exact: true })).toHaveCount(0)
})

test('assignment controls refuse changes that exceed the machine capacity', async ({ page }) => {
  const state = await setup(page, { cpu_millicores: 1500, memory_bytes: 8 * 2 ** 30, ephemeral_storage_bytes: 100 * 2 ** 30 })
  await expect(page.getByText('App resource limits assigned: 0 CPU of 1.5 CPU, 0 B of 8 GiB memory, 0 B of 100 GiB ephemeral storage.')).toBeVisible()
  await page.getByLabel('Catalog app for machine').selectOption('whoami')
  await expect(page.getByLabel('New assignment replicas')).toHaveValue('2')
  const assign = page.getByRole('button', { name: 'Assign selected revision', exact: true })
  await expect(page.locator('#assign-shortage')).toHaveText('Assigning the selected revision: not enough resources on this machine. CPU: the assignments need 2 CPU and the machine has 1.5 CPU for apps.')
  await expect(assign).toBeDisabled()
  await expect(assign).toHaveAccessibleDescription(/not enough resources/)
  await page.getByLabel('New assignment replicas').fill('1')
  await expect(page.locator('#assign-shortage')).toHaveText('')
  expect(await page.locator('#assign-shortage').evaluate(e => getComputedStyle(e).position)).toBe('absolute')
  await assign.click()
  await expect.poll(() => state.posts.length).toBe(1)
  await expect(page.getByText('App resource limits assigned: 1 CPU of 1.5 CPU, 1 GiB of 8 GiB memory, 2 GiB of 100 GiB ephemeral storage.')).toBeVisible()

  // Scaling up past the budget is refused in the row; scaling back is not.
  const save = page.getByRole('button', { name: 'Save replicas' })
  await page.getByLabel(`Replicas for ${r2}`).fill('2')
  await expect(page.locator(`#replicas-shortage-${r2}`)).toHaveText('Saving 2 replicas: not enough resources on this machine. CPU: the assignments need 2 CPU and the machine has 1.5 CPU for apps.')
  await expect(save).toBeDisabled()
  await page.getByLabel(`Replicas for ${r2}`).fill('1')
  await expect(save).toBeEnabled()

  // A replacement releases its source: one replica of revision 1 for one of
  // revision 2 fits, two do not.
  await page.getByLabel('Catalog revision for machine').selectOption(r1)
  await page.getByLabel('New assignment replicas').fill('1')
  const replace = page.getByRole('button', { name: 'Replace revision 2' })
  await expect(page.locator('#assign-shortage')).toHaveText(/need 2 CPU/)
  await expect(page.locator(`#replace-shortage-${r2}`)).toHaveText('')
  await expect(replace).toBeEnabled()
  await page.getByLabel('New assignment replicas').fill('2')
  await expect(page.locator(`#replace-shortage-${r2}`)).toHaveText('Replacing revision 2: not enough resources on this machine. CPU: the assignments need 2 CPU and the machine has 1.5 CPU for apps.')
  await expect(replace).toBeDisabled()

  // Without a fresh budget the UI leaves the check to Runtime.
  state.budget = null
  await page.getByRole('button', { name: 'Refresh assignments' }).click()
  await expect(page.getByText('Machine capacity unknown: Runtime has not reported its resources in the last two minutes, so it checks them when it applies an assignment.')).toBeVisible()
  // Refreshing selects the app's latest revision again.
  await page.getByLabel('Catalog revision for machine').selectOption(r1)
  await page.getByLabel('New assignment replicas').fill('2')
  await expect(replace).toBeEnabled()
  await page.getByLabel(`Replicas for ${r2}`).fill('5')
  await expect(save).toBeEnabled()
  await expect(page.locator('p[role=note].error')).toHaveCount(0)
})

test('an operator-denied assignment keeps its reservation when assigned again', async ({ page }) => {
  const state = await setup(page, { cpu_millicores: 1500, memory_bytes: 8 * 2 ** 30, ephemeral_storage_bytes: 100 * 2 ** 30 })
  const denied = assignment(r2, 2); absent(denied); denied.completed_at = '2026-11-07T00:00:00Z'; denied.requested = { desired: 'present', replicas: 1 }
  state.assignments.push(denied)
  await page.getByRole('button', { name: 'Refresh assignments' }).click()
  await expect(page.getByText('App resource limits assigned: 1 CPU of 1.5 CPU')).toBeVisible()
  await page.getByLabel('Catalog app for machine').selectOption('whoami')
  await page.getByLabel('New assignment replicas').fill('1')
  const assign = page.getByRole('button', { name: 'Assign selected revision', exact: true })
  await expect(assign).toBeEnabled()
  await page.getByLabel('New assignment replicas').fill('2')
  await expect(page.locator('#assign-shortage')).toHaveText('Assigning the selected revision: not enough resources on this machine. CPU: the assignments need 2 CPU and the machine has 1.5 CPU for apps.')
  await expect(assign).toBeDisabled()
})

for (const budget of [null, { cpu_millicores: 8000, memory_bytes: 8 * 2 ** 30, ephemeral_storage_bytes: 100 * 2 ** 30 }]) test(`assignment waits for requested secrets through token renewal with ${budget ? 'a known' : 'an unknown'} budget`, async ({ page }) => {
  await setup(page, budget)
  const held: Route[] = []
  await page.route('**/api/admin/apps/whoami/revisions/**', route => { held.push(route) })
  await page.getByLabel('Catalog app for machine').selectOption('whoami')
  const assign = page.getByRole('button', { name: 'Assign selected revision', exact: true })
  await expect.poll(() => held.length).toBeGreaterThan(0)
  await expect(assign).toBeDisabled()
  await page.evaluate(session => {
    const renewed = { ...session, access_token: session.access_token.replace('.fixture', '.renewed') }
    localStorage.setItem('sb-auth-auth-token', JSON.stringify(renewed))
    new BroadcastChannel('sb-auth-auth-token').postMessage({ event: 'TOKEN_REFRESHED', session: renewed })
  }, saved)
  await expect.poll(() => held.length).toBeGreaterThan(1)
  await page.unroute('**/api/admin/apps/whoami/revisions/**')
  const selected = revision(r2, 2)
  for (const route of held) await route.fulfill({ json: { ...selected, definition: { ...selected.definition, container: { secrets: [{ secret: 'lp-app-example', key: 'token' }] } } } })
  await expect(page.getByText('lp-app-example/token')).toBeVisible()
  await expect(assign).toBeEnabled()
})

// Listings come in pages ordered by revision ID. A revision after the last
// loaded one may have an assignment on the next page, so the UI leaves the
// check to the API; one before it is known to be unassigned.
for (const [prefix, checked] of [['0', false], ['f', true]] as const) {
  test(`a revision ${checked ? 'before' : 'after'} the loaded assignment pages is ${checked ? '' : 'not '}checked`, async ({ page }) => {
    const state = await setup(page, { cpu_millicores: 1500, memory_bytes: 8 * 2 ** 30, ephemeral_storage_bytes: 100 * 2 ** 30 })
    for (let i = 0; i < 101; i++) {
      const removed = assignment(`${prefix.repeat(8)}-${prefix.repeat(4)}-4${prefix.repeat(3)}-8${prefix.repeat(3)}-${prefix.repeat(9)}${String(i).padStart(3, '0')}`, 1)
      absent(removed); removed.completed_at = '2026-11-07T00:00:00Z'
      state.assignments.push(removed)
    }
    await page.getByRole('button', { name: 'Refresh assignments' }).click()
    await expect(page.getByRole('button', { name: 'More assignments' })).toBeVisible()
    await page.getByLabel('Catalog app for machine').selectOption('whoami')
    await page.getByLabel('Catalog revision for machine').selectOption(r1)
    await page.getByLabel('New assignment replicas').fill('2')
    const note = page.locator('#assign-shortage')
    if (checked) await expect(note).toHaveText(/need 2 CPU/)
    else {
      await expect(page.getByRole('button', { name: 'Assign selected revision', exact: true })).toBeEnabled()
      await expect(note).toHaveText('')
    }
  })
}
