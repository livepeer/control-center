import { mockSecrets, secretsURL } from './secrets-fixture'
import { test, expect } from './fixtures'
import type { Page } from '@playwright/test'

const user = '11111111-1111-4111-8111-111111111111'
const address = '0x1111111111111111111111111111111111111111'
const node = 'tetetetetetetaaaaaaaaaaaaa'
const second = 'sesesesesesesaaaaaaaaaaaaa'
const hostile = '<img src=x onerror="window.__xss=1">'
const session = { access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ sub: user, exp: Math.floor(Date.now() / 1000) + 3600 })).toString('base64url')}.fixture`, refresh_token: 'fixture', token_type: 'bearer', expires_at: Math.floor(Date.now() / 1000) + 3600, expires_in: 3600, user: { id: user, email: 'owner@example.invalid', aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-09T00:00:00Z' } }
const machine = (node_id: string, hostname: string) => ({ node_id, hostname, k3s_version: 'v1.37.2+k3s1', created_at: '2026-11-09T00:00:00Z', last_config_fetch_at: null, report_state: 'observed', terminal: false })

function grid(range: string) {
  const span = ({ '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800 } as Record<string, number>)[range]
  const step = Math.max(30, span / 240)
  const end = Math.floor(Date.now() / 1000 / step) * step
  return { range, start: end - span, end, step, points: span / step + 1 }
}

function wave(points: number, scale: number, offset = 0) {
  return Array.from({ length: points }, (_, i) => i < 3 ? null : Math.round((offset + scale * (1 + Math.sin(i / 12)) / 2) * 1000) / 1000)
}

function metrics(range: string) {
  const g = grid(range)
  const series = (labels: Record<string, string>, scale: number, offset = 0) => ({ labels, values: wave(g.points, scale, offset) })
  const pods = Array.from({ length: 10 }, (_, i) => series({ namespace: 'apps', pod: `pod-${i}` }, 0.1 + i / 20))
  pods.push(series({ namespace: 'apps', pod: hostile }, 2))
  return { node_id: node, ...g, panels: [
    { id: 'cpu', series: [series({}, 0.4, 0.1)] }, { id: 'memory', series: [series({}, 0.2, 0.5)] }, { id: 'disk', series: [series({}, 0, 0.3)] },
    { id: 'network', series: [series({ direction: 'in' }, 2e6), series({ direction: 'out' }, 5e5)] },
    { id: 'load', series: [series({ average: '1m' }, 2), series({ average: '5m' }, 1.5)] },
    { id: 'pressure', series: [] },
    { id: 'pod_cpu', series: pods },
    { id: 'pod_memory', series: [series({ namespace: 'apps', pod: 'web' }, 3e8)] },
    { id: 'restarts', series: [{ labels: { namespace: 'apps', pod: 'web', container: 'app' }, values: Array.from({ length: g.points }, (_, i) => i > g.points - 10 ? 2 : null) }] },
    { id: 'app_calls', series: [], error: 'unavailable' },
    { id: 'ingress', series: [series({ entrypoint: 'web', code: '200' }, 5)] },
  ] }
}

function logs(range: string) {
  const span = ({ '15m': 900, '1h': 3600, '6h': 21600, '24h': 86400 } as Record<string, number>)[range]
  const step = span / 60, end = Math.floor(Date.now() / 1000 / step) * step
  return { node_id: node, range, start: end - span, end, step, volume: [{ labels: { source: 'app' }, values: wave(61, 40) }, { labels: { source: 'system' }, values: wave(61, 10) }],
    lines: [
      { time: new Date().toISOString(), message: `${hostile} rendered as text`, source: 'app', namespace: 'apps', pod: 'web', container: 'app' },
      { time: new Date(Date.now() - 60000).toISOString(), message: 'second line', source: 'system', truncated: true },
    ], limit_reached: false }
}

function fleet(range: string) {
  const g = grid(range)
  const usage = (scale: number) => [node, second].map((id, i) => ({ labels: { node_id: id }, values: wave(g.points, scale, i / 4) }))
  return { orchestrator_address: address, ...g, machines: [
    { node_id: node, last_seen_seconds: 12, restarts_1h: 1, oom_kills_1h: 0 },
    { node_id: second, last_seen_seconds: 900, restarts_1h: 2, oom_kills_1h: 1 },
  ], panels: [
    { id: 'cpu', series: usage(0.5) }, { id: 'memory', series: usage(0.3) }, { id: 'disk', series: usage(0.1) },
    { id: 'network', series: [node, second].flatMap(id => [{ labels: { node_id: id, direction: 'in' }, values: wave(g.points, 1e6) }, { labels: { node_id: id, direction: 'out' }, values: wave(g.points, 2e5) }]) },
  ] }
}

type State = { requests: URL[]; scripts: string[]; metricsFailure?: { status: number; json: object }; logsFailure?: { status: number; json: object } }

async function setup(page: Page) {
  const state: State = { requests: [], scripts: [] }
  page.on('request', request => { if (request.resourceType() === 'script') state.scripts.push(new URL(request.url()).pathname) })
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => route.fulfill({ json: session.user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/**', route => {
    const url = new URL(route.request().url())
    const range = url.searchParams.get('range') ?? ''
    switch (url.pathname) {
      case '/api/config': return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture' } })
      case '/api/orchestrators': return route.fulfill({ json: { orchestrators: [{ address, display_name: 'Test orchestrator' }] } })
      case '/api/operator/config': return route.fulfill({ json: { public_api_url: 'https://api.example', secrets_url: secretsURL } })
      case '/api/bootstrap-token': return route.fulfill({ json: { token: 'fixture', expires_at: new Date(Date.now() + 3600000).toISOString() } })
      case '/api/admin/overview': return route.fulfill({ json: { user_id: user, is_admin: false, administrators: [], machines: [] } })
      case '/api/machines': return route.fulfill({ json: { machines: [machine(node, 'worker-telemetry'), machine(second, 'second-worker')] } })
      case '/api/machines/telemetry': state.requests.push(url); return route.fulfill({ json: fleet(range) })
      case `/api/machines/${node}/telemetry/metrics`:
        state.requests.push(url)
        return state.metricsFailure ? route.fulfill(state.metricsFailure) : route.fulfill({ json: metrics(range) })
      case `/api/machines/${node}/telemetry/logs`:
        state.requests.push(url)
        return state.logsFailure ? route.fulfill(state.logsFailure) : route.fulfill({ json: logs(range) })
    }
    return route.fulfill({ status: 404, json: { error: 'Not found' } })
  })
  await mockSecrets(page)
  await page.goto('/')
  await expect(page.getByRole('button', { name: 'View status for worker-telemetry' })).toBeVisible()
  return state
}

const last = (state: State, path: string) => state.requests.filter(u => u.pathname.endsWith(path)).at(-1)

test('machine telemetry loads on demand and shows machine text only as text', async ({ page }) => {
  const state = await setup(page)
  expect(state.scripts.some(path => path.includes('telemetry'))).toBe(false)
  await page.getByRole('button', { name: 'View status for worker-telemetry' }).click()
  const section = page.getByRole('region', { name: 'Metrics and logs for worker-telemetry' })
  await expect(section.getByRole('heading', { name: 'Metrics and logs on worker-telemetry' })).toBeVisible()
  expect(state.scripts.some(path => path.includes('telemetry'))).toBe(true)
  await expect.poll(() => last(state, '/metrics')?.searchParams.get('range')).toBe('6h')

  const chart = (title: string) => section.locator('figure').filter({ has: page.getByRole('heading', { name: title, exact: true }) })
  await expect(chart('Host usage').locator('canvas')).toHaveCount(1)
  await expect(chart('Host usage').getByRole('list', { name: 'Host usage series' }).getByRole('listitem')).toHaveText(['CPU', 'Memory', 'Root disk'])
  // Eleven pods fold into the seven largest and one summed series.
  const pods = chart('CPU by pod').getByRole('list', { name: 'CPU by pod series' }).getByRole('listitem')
  await expect(pods).toHaveCount(8)
  await expect(pods.last()).toHaveText('4 others')
  await expect(pods.filter({ hasText: `apps/${hostile}` })).toHaveCount(1)
  await expect(chart('App calls')).toContainText('Unavailable right now.')
  await expect(chart('Time stalled')).toContainText('No data in this range.')
  await expect(chart('Container restarts').getByRole('cell', { name: 'apps/web/app' })).toBeVisible()

  // The table view lists every series without hovering.
  await chart('Host usage').getByText('Table', { exact: true }).click()
  await expect(chart('Host usage').getByRole('row')).toHaveCount(4)
  await expect(chart('Host usage').getByRole('row', { name: /^Root disk/ })).toContainText('30%')

  // Hovering shows every series at that time.
  const plot = chart('Host usage').locator('.u-over')
  const box = (await plot.boundingBox())!
  await page.mouse.move(box.x + box.width * 0.75, box.y + box.height / 2)
  const tooltip = chart('Host usage').locator('.chart-tooltip')
  await expect(tooltip).toBeVisible()
  await expect(tooltip).toContainText('Root disk')
  await expect(tooltip).toContainText('30%')

  const lines = section.getByRole('list', { name: 'Log lines, newest first' }).getByRole('listitem')
  await expect(lines).toHaveCount(2)
  await expect(lines.first()).toContainText(`${hostile} rendered as text`)
  await expect(lines.last()).toContainText('second line … (shortened)')
  await expect(section.locator('img')).toHaveCount(0)
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined()
})

test('time ranges, sources and search drive the telemetry requests', async ({ page }) => {
  const state = await setup(page)
  await page.getByRole('button', { name: 'View status for worker-telemetry' }).click()
  const section = page.getByRole('region', { name: 'Metrics and logs for worker-telemetry' })
  await section.locator('.telemetry-filters').first().getByLabel('Time range').selectOption('24h')
  await expect.poll(() => last(state, '/metrics')?.searchParams.get('range')).toBe('24h')

  const filters = section.getByRole('search')
  await filters.getByLabel('Source').selectOption('app')
  await expect.poll(() => last(state, '/logs')?.searchParams.get('source')).toBe('app')
  await filters.getByLabel('Time range').selectOption('24h')
  await expect.poll(() => last(state, '/logs')?.searchParams.get('range')).toBe('24h')

  // Search covers at most 6 hours, so a 24-hour range narrows when searching.
  const search = `" or * | delete`
  await filters.getByLabel('Search').fill(search)
  await filters.getByRole('button', { name: 'Search' }).click()
  await expect.poll(() => { const u = last(state, '/logs'); return [u?.searchParams.get('q'), u?.searchParams.get('range'), u?.searchParams.get('source')] }).toEqual([search, '6h', 'app'])
  await expect(filters.getByRole('option', { name: 'Last 24 hours' })).toBeDisabled()
  await filters.getByRole('button', { name: 'Clear search' }).click()
  await expect.poll(() => last(state, '/logs')?.searchParams.has('q')).toBe(false)
  await expect(filters.getByRole('option', { name: 'Last 24 hours' })).toBeEnabled()
})

test('telemetry errors stay within their views', async ({ page }) => {
  const state = await setup(page)
  state.metricsFailure = { status: 429, json: { error: 'Too many telemetry requests. Try again shortly.', code: 'telemetry_rate_limited' } }
  state.logsFailure = { status: 503, json: { error: 'Logs are temporarily unavailable.', code: 'telemetry_unavailable' } }
  await page.getByRole('button', { name: 'View status for worker-telemetry' }).click()
  const section = page.getByRole('region', { name: 'Metrics and logs for worker-telemetry' })
  await expect(section.getByRole('status').filter({ hasText: 'Too many telemetry requests. Try again shortly.' })).toBeVisible()
  await expect(section.getByRole('status').filter({ hasText: 'Logs are temporarily unavailable.' })).toBeVisible()

  // A later success replaces the message.
  state.metricsFailure = undefined
  await section.locator('.telemetry-filters').first().getByRole('button', { name: 'Refresh' }).click()
  await expect(section.locator('figure canvas').first()).toBeVisible()
  await expect(section.getByText('Too many telemetry requests. Try again shortly.')).toHaveCount(0)
})

test('the fleet view lists each machine with its usage and report age', async ({ page }) => {
  const state = await setup(page)
  expect(state.requests.filter(u => u.pathname === '/api/machines/telemetry')).toHaveLength(0)
  await page.getByText('Fleet metrics', { exact: true }).click()
  await expect.poll(() => last(state, '/api/machines/telemetry')?.search).toBe(`?orchestrator_address=${address}&range=6h`)
  const panel = page.locator('.fleet-panel')
  await expect(panel.getByRole('definition')).toHaveText(['1 of 2', '1', '3', '1'])
  const rows = panel.locator('tbody').getByRole('row')
  await expect(rows).toHaveCount(2)
  await expect(rows.first()).toContainText('worker-telemetry')
  await expect(rows.first()).toContainText('12 s ago')
  await expect(rows.last()).toContainText('second-worker')
  await expect(rows.last()).toContainText('Silent · 15 min ago')
  await expect(rows.first().getByRole('img', { name: 'CPU used on worker-telemetry over the last 6 hours' })).toBeVisible()
  await panel.getByLabel('Time range').selectOption('7d')
  await expect.poll(() => last(state, '/api/machines/telemetry')?.searchParams.get('range')).toBe('7d')
})
