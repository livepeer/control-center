import { mockSecrets, secretsURL } from './secrets-fixture'
import { test, expect } from './fixtures'
import type { Page } from '@playwright/test'

const user = '11111111-1111-4111-8111-111111111111'
const address = '0x1111111111111111111111111111111111111111'
const node = 'pepepepepepepaaaaaaaaaaaaa'
const second = 'sesesesesesesaaaaaaaaaaaaa'
const hostile = '<img src=x onerror="window.__xss=1">'
const session = { access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ sub: user, exp: Math.floor(Date.now() / 1000) + 3600 })).toString('base64url')}.fixture`, refresh_token: 'fixture', token_type: 'bearer', expires_at: Math.floor(Date.now() / 1000) + 3600, expires_in: 3600, user: { id: user, email: 'owner@example.invalid', aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-09T00:00:00Z' } }
const machine = (node_id: string, hostname: string) => ({ node_id, hostname, k3s_version: 'v1.37.2+k3s1', created_at: '2026-11-09T00:00:00Z', last_config_fetch_at: null, report_state: 'observed', terminal: false })
const eventTime = new Date(Date.now() - 600000)

function grid(range: string) {
  const span = ({ '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800 } as Record<string, number>)[range]
  const step = Math.max(30, span / 240)
  const end = Math.floor(Date.now() / 1000 / step) * step
  return { range, start: end - span, end, step, points: span / step + 1 }
}

function wave(points: number, scale: number, offset = 0) {
  return Array.from({ length: points }, (_, i) => i < 3 ? null : Math.round((offset + scale * (1 + Math.sin(i / 12)) / 2) * 1000) / 1000)
}

const stat = (calls: number | null, before: number | null, failed: number | null, failedBefore: number | null, first: number | null, firstBefore: number | null, length: number | null, lengthBefore: number | null) => ({
  calls, calls_previous: before, failed, failed_previous: failedBefore,
  first_response_p95_seconds: first, first_response_p95_seconds_previous: firstBefore, duration_p95_seconds: length, duration_p95_seconds_previous: lengthBefore,
})

// Ten apps, one of them named with markup. The API draws eight and sums the
// calls of the other two.
const appNames = ['alpha', 'beta', hostile, ...Array.from({ length: 7 }, (_, i) => `extra-${i}`)]
const longName = 'x'.repeat(128)

function performance(range: string, app: string, long = false) {
  const g = grid(range)
  const series = (labels: Record<string, string>, scale: number, offset = 0) => ({ labels, values: wave(g.points, scale, offset) })
  const chosen = app ? [app] : appNames.slice(0, 8)
  return { orchestrator_address: address, ...g, ...(app ? { app } : {}),
    total: app ? stat(12000.4, 10000, 360, 100, 0.3, 0.2, 4, 8) : stat(12900.2, 12000, 387, 120, 0.3, 0.2, 4, 8),
    apps: [
      { app: 'alpha', selectable: true, ...stat(12000.4, 10000, 360, 100, 0.3, 0.2, 4, 8) },
      { app: 'beta', selectable: true, ...stat(600, 0, 0, null, 0.021, 0.02, 95, 96) },
      { app: hostile, selectable: true, ...stat(300, 300, 27, 30, null, null, null, null) },
      // extra-1 changed by exactly one point and exactly one quarter. The
      // last app's stored name is not the text shown, so it cannot be chosen.
      ...appNames.slice(3).map(name => name === 'extra-1'
        ? { app: name, selectable: true, ...stat(1000, 1000, 110, 100, 0.25, 0.2, 2, 2) }
        : { app: name, selectable: name !== 'extra-6', ...stat(null, 50, null, 0, null, 0.1, null, 1) }),
      ...(long ? [{ app: longName, selectable: true, ...stat(10, 10, 0, 0, 0.1, 0.1, 1, 1) }] : []),
    ],
    machines: [
      { node_id: node, ...stat(12900.2, 11000, 387, 20, 0.3, 0.2, 4, 8) },
      { node_id: second, ...stat(null, 1000, null, 100, null, 0.2, null, 8) },
    ],
    panels: [
      { id: 'calls', series: [...chosen.map((name, i) => series({ app: name, rest: '' }, 1 + i)), ...(app ? [] : [series({ app: '', rest: 'true' }, 19)])] },
      { id: 'failed_share', series: chosen.map((name, i) => series({ app: name }, 0.01 * (i + 1))) },
      { id: 'first_response', series: chosen.flatMap((name, i) => [series({ app: name, quantile: 'p50' }, 0.05, i / 100), series({ app: name, quantile: 'p95' }, 0.2, i / 100)]) },
      { id: 'duration', series: [], error: 'unavailable' },
      { id: 'outcomes', series: [series({ outcome: 'success' }, 4), series({ outcome: 'stream_error' }, 0.2), series({ outcome: hostile }, 0.1)] },
      { id: 'traffic', series: [series({ direction: 'in' }, 2e6), series({ direction: 'out' }, 5e5)] },
      { id: 'runner_failures', series: [series({ destination: 'runner', outcome: 'timeout' }, 3)] },
      { id: 'session_ends', series: [series({ reason: 'released' }, 2), series({ reason: 'billing_error' }, 0.4)] },
      { id: 'stream_errors', series: [] },
      { id: 'payment_failures', series: [series({ operation: 'charge', outcome: 'rejected' }, 0.5)] },
    ] }
}

function events(range: string, problems: boolean, app = '') {
  const end = Math.floor(Date.now() / 1000)
  const failed = { time: eventTime.toISOString(), node_id: node, level: 'WARN', event: 'proxy_failed', message: 'runner proxy failed', operation: 'proxy', outcome: 'error', error_kind: 'upstream_failure', app_id: 'id-1', runner_id: `runner ${hostile}`, session_id: 'session_abc123' }
  const ended = { time: new Date(eventTime.getTime() + 60000).toISOString(), node_id: second, level: 'INFO', event: 'session_ended', message: 'session ended', operation: 'release', outcome: 'released', app: 'alpha', app_id: 'id-1', runner_id: 'r1', session_id: 'not a valid id' }
  return { orchestrator_address: address, range, start: end - 3600, end, problems, ...(app ? { app } : {}), events: problems ? [failed] : [ended, failed], limit_reached: false }
}

function sessionLog(id: string, at: number | null) {
  const centre = at ?? Math.floor(Date.now() / 1000) - 10800
  return { orchestrator_address: address, session_id: id, start: centre - 10800, end: centre + 10800, limit_reached: false, lines: [
    { time: new Date(eventTime.getTime() - 30000).toISOString(), node_id: node, source: 'app', namespace: 'apps', pod: 'runner', container: 'app', message: `handling ${id} ${hostile}` },
    { time: eventTime.toISOString(), node_id: node, source: 'system', namespace: 'livepeer', pod: 'node', container: 'orchestrator', message: `level=WARN msg="runner proxy failed" session_id=${id}`, truncated: true },
  ] }
}

type State = { requests: URL[]; scripts: string[]; performanceBody?: object; longApp?: boolean; failRange?: string; hold?: Promise<void>; holdEvents?: Promise<void>; eventsBody?: object; eventsFailure?: { status: number; json: object } }

async function setup(page: Page) {
  const state: State = { requests: [], scripts: [] }
  page.on('request', request => { if (request.resourceType() === 'script') state.scripts.push(new URL(request.url()).pathname) })
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => route.fulfill({ json: session.user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url())
    const range = url.searchParams.get('range') ?? ''
    switch (url.pathname) {
      case '/api/config': return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture' } })
      case '/api/orchestrators': return route.fulfill({ json: { orchestrators: [{ address, display_name: 'Test orchestrator' }] } })
      case '/api/operator/config': return route.fulfill({ json: { public_api_url: 'https://api.example', secrets_url: secretsURL } })
      case '/api/bootstrap-token': return route.fulfill({ json: { token: 'fixture', expires_at: new Date(Date.now() + 3600000).toISOString() } })
      case '/api/admin/overview': return route.fulfill({ json: { user_id: user, is_admin: false, administrators: [], machines: [] } })
      case '/api/machines': return route.fulfill({ json: { machines: [machine(node, 'worker-performance'), machine(second, 'second-worker')] } })
      case '/api/machines/telemetry/performance':
        state.requests.push(url)
        if (state.hold) { const hold = state.hold; state.hold = undefined; await hold }
        if (range === state.failRange) return route.fulfill({ status: 503, json: { code: 'telemetry_busy', error: 'Telemetry is busy. Try again shortly.' } })
        return route.fulfill({ json: state.performanceBody ?? performance(range, url.searchParams.get('app') ?? '', state.longApp) })
      case '/api/machines/telemetry/events':
        state.requests.push(url)
        if (state.holdEvents) { const hold = state.holdEvents; state.holdEvents = undefined; await hold }
        return state.eventsFailure ? route.fulfill(state.eventsFailure) : route.fulfill({ json: state.eventsBody ?? events(range, url.searchParams.get('problems') === 'true', url.searchParams.get('app') ?? '') })
      case '/api/machines/telemetry/session':
        state.requests.push(url)
        return route.fulfill({ json: sessionLog(url.searchParams.get('session_id') ?? '', url.searchParams.has('at') ? Number(url.searchParams.get('at')) : null) })
    }
    return route.fulfill({ status: 404, json: { error: 'Not found' } })
  })
  await mockSecrets(page)
  return state
}

const last = (state: State, path: string) => state.requests.filter(u => u.pathname.endsWith(path)).at(-1)

test('app performance opens on its own page and compares each measure with the period before', async ({ page }) => {
  const state = await setup(page)
  await page.goto('/')
  await expect(page.getByRole('link', { name: 'View status for worker-performance' })).toBeVisible()
  expect(state.scripts.some(path => path.includes('performance') || path.includes('telemetry'))).toBe(false)
  await page.getByRole('link', { name: 'View app performance' }).click()
  await expect(page).toHaveURL(`/orchestrators/${address}/performance`)
  const view = page.getByRole('region', { name: 'App performance' })
  await expect(view.getByRole('heading', { name: 'App performance' })).toBeVisible()
  expect(state.scripts.some(path => path.includes('performance'))).toBe(true)
  await expect.poll(() => last(state, '/performance')?.searchParams.get('range')).toBe('6h')
  expect(last(state, '/performance')?.searchParams.get('orchestrator_address')).toBe(address)
  expect(last(state, '/performance')?.searchParams.has('app')).toBe(false)

  // The headline numbers, each with its change on the six hours before. Failed
  // calls rose by two points and the first response slowed by half: both are
  // marked worse. Calls finishing in half the time are marked better.
  const tile = (name: string) => view.locator('dl.fleet-stats > div').filter({ has: page.getByText(name, { exact: true }) })
  await expect(tile('Calls')).toContainText('12.9K')
  await expect(tile('Calls').locator('.delta')).toHaveText('+8% on the 6 hours before')
  await expect(tile('Calls').locator('.delta')).toHaveClass('delta neutral')
  await expect(tile('Failed calls')).toContainText('3.0%')
  await expect(tile('Failed calls')).toContainText('387 of 12.9K calls')
  await expect(tile('Failed calls').locator('.delta')).toHaveText('+2.0 pts on the 6 hours before (worse)')
  await expect(tile('Failed calls').locator('.delta')).toHaveClass('delta worse')
  await expect(tile('Time to first response, p95')).toContainText('300 ms')
  await expect(tile('Time to first response, p95').locator('.delta')).toHaveText('+50% on the 6 hours before (worse)')
  await expect(tile('Call duration, p95')).toContainText('4.00 s')
  await expect(tile('Call duration, p95').locator('.delta')).toHaveText('−50% on the 6 hours before (better)')

  // By app: an app that had no calls before, one whose small changes are not
  // marked, and apps that stopped serving.
  const apps = view.getByRole('table', { name: 'Performance by app' })
  await expect(apps.getByRole('row')).toHaveCount(11)
  const row = (table: typeof apps, name: string | RegExp) => table.getByRole('row').filter({ has: page.getByRole('cell', { name }).first() })
  await expect(row(apps, 'alpha').getByRole('cell').nth(2)).toContainText('360 of 12K')
  await expect(row(apps, 'beta').getByRole('cell').nth(1)).toContainText('None before')
  await expect(row(apps, 'beta').getByRole('cell').nth(3).locator('.delta')).toHaveClass('delta neutral')
  await expect(row(apps, 'beta').getByRole('cell').nth(4)).toContainText('1.6 min')
  await expect(row(apps, 'beta').getByRole('cell').nth(4).locator('.delta')).toHaveText('−1%')
  await expect(row(apps, hostile).getByRole('cell').nth(2).locator('.delta')).toHaveText('−1.0 pts (better)')
  await expect(row(apps, 'extra-0').getByRole('cell').nth(1)).toHaveText('—50 before')
  // A change of exactly one point, or exactly a quarter, is marked.
  await expect(row(apps, 'extra-1').getByRole('cell').nth(1)).toContainText('No change')
  await expect(row(apps, 'extra-1').getByRole('cell').nth(2).locator('.delta')).toHaveText('+1.0 pts (worse)')
  await expect(row(apps, 'extra-1').getByRole('cell').nth(3).locator('.delta')).toHaveText('+25% (worse)')
  await expect(row(apps, 'extra-1').getByRole('cell').nth(4).locator('.delta')).toHaveText('No change')
  await expect(row(apps, 'extra-0').getByRole('cell').nth(2)).toHaveText('—')

  // By machine, with a link to each machine's status page.
  const fleet = view.getByRole('table', { name: 'Performance by machine' })
  await expect(fleet.getByRole('row')).toHaveCount(3)
  await expect(fleet.getByRole('link', { name: 'worker-performance' })).toHaveAttribute('href', `/orchestrators/${address}/machines/${node}/status`)
  await expect(row(fleet, /worker-performance/).getByRole('cell').nth(2).locator('.delta')).toHaveText('+2.8 pts (worse)')

  // Charts: the eight busiest apps keep a colour each. The calls of the two
  // others are drawn together; their shares and times are left out, with a note.
  const chart = (title: string) => view.locator('figure').filter({ has: page.getByRole('heading', { name: title, exact: true }) })
  const legend = (title: string) => chart(title).getByRole('list', { name: `${title} series` }).getByRole('listitem')
  await expect(chart('Calls').locator('canvas')).toHaveCount(1)
  await expect(legend('Calls')).toHaveCount(9)
  await expect(legend('Calls').last()).toHaveText('Other apps')
  await expect(chart('Calls')).not.toContainText('More series exist than are shown.')
  await expect(legend('Failed calls')).toHaveCount(8)
  await expect(chart('Failed calls')).toContainText('More series exist than are shown.')
  await expect(legend('Time to first response')).toHaveCount(8)
  await expect(legend('Time to first response').filter({ hasText: hostile })).toHaveCount(1)
  await expect(chart('Call duration')).toContainText('Unavailable right now.')
  await expect(legend('Calls by outcome')).toHaveText(['Succeeded', 'Stream error', hostile])
  await expect(legend('Stream traffic')).toHaveText(['Received', 'Sent'])
  await expect(legend('Session ends')).toHaveText(['released', 'billing_error'])
  await expect(chart('Stream errors')).toContainText('No data in this range.')
  await chart('Failed requests to runners').getByText('Table', { exact: true }).click()
  await expect(chart('Failed requests to runners').getByRole('row', { name: /^runner · timeout/ })).toContainText('/min')

  // Choosing an app scopes the totals, machines, charts and events to it,
  // while the table still lists every app.
  await apps.getByRole('button', { name: 'Show only alpha' }).click()
  await expect.poll(() => last(state, '/performance')?.searchParams.get('app')).toBe('alpha')
  await expect.poll(() => last(state, '/events')?.searchParams.get('app')).toBe('alpha')
  await expect(view.getByRole('combobox', { name: 'App' })).toHaveValue('alpha')
  await expect(tile('Calls')).toContainText('12K')
  await expect(apps.getByRole('row')).toHaveCount(11)
  await expect(apps.locator('tr[aria-current="true"]')).toContainText('alpha')
  await expect(legend('Time to first response')).toHaveText(['Half of calls (p50)', '95% of calls (p95)'])
  await expect(legend('Calls')).toHaveText(['alpha'])
  await view.getByRole('button', { name: 'Show all apps' }).click()
  await expect.poll(() => last(state, '/performance')?.searchParams.has('app')).toBe(false)
  await view.getByRole('combobox', { name: 'App' }).selectOption(hostile)
  await expect.poll(() => last(state, '/performance')?.searchParams.get('app')).toBe(hostile)
  await view.getByRole('combobox', { name: 'App' }).selectOption('')

  // An app outside the eight that have a colour among all apps still gets
  // its own charts when chosen.
  await apps.getByRole('button', { name: 'Show only extra-5' }).click()
  await expect.poll(() => last(state, '/performance')?.searchParams.get('app')).toBe('extra-5')
  await expect(legend('Calls')).toHaveText(['extra-5'])
  await expect(legend('Failed calls')).toHaveText(['extra-5'])
  await expect(chart('Failed calls')).not.toContainText('More series exist than are shown.')
  await expect(legend('Time to first response')).toHaveText(['Half of calls (p50)', '95% of calls (p95)'])
  await expect(view).toContainText('The totals, machines and charts cover only extra-5.')
  await view.getByRole('button', { name: 'Show all apps' }).click()
  await expect.poll(() => last(state, '/performance')?.searchParams.has('app')).toBe(false)

  // A name that is not stored as shown is listed, but cannot be chosen.
  await expect(row(apps, 'extra-6')).toHaveCount(1)
  await expect(row(apps, 'extra-6').getByRole('button')).toHaveCount(0)
  await expect(view.getByRole('combobox', { name: 'App' }).getByRole('option')).toHaveCount(10)
  await expect(view.getByRole('combobox', { name: 'App' }).getByRole('option', { name: 'extra-6' })).toHaveCount(0)

  // A week of metrics is compared with the week before; events cover a day.
  await view.getByRole('combobox', { name: 'Time range' }).selectOption('7d')
  await expect.poll(() => last(state, '/performance')?.searchParams.get('range')).toBe('7d')
  await expect.poll(() => last(state, '/events')?.searchParams.get('range')).toBe('24h')
  await expect(tile('Calls').locator('.delta')).toHaveText('+8% on the 7 days before')
  await expect(view.getByRole('region', { name: 'Node events' })).toContainText('Warnings and errors of all apps in the last 24 hours.')

  await expect(view.locator('img')).toHaveCount(0)
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined()
})

test('node events lead to the log of a session', async ({ page }) => {
  const state = await setup(page)
  await page.goto(`/orchestrators/${address}/performance`)
  const view = page.getByRole('region', { name: 'App performance' })
  const eventsRegion = view.getByRole('region', { name: 'Node events' })
  await expect.poll(() => last(state, '/events')?.searchParams.get('problems')).toBe('true')
  expect(last(state, '/events')?.searchParams.get('range')).toBe('6h')
  const rows = eventsRegion.getByRole('row')
  await expect(rows).toHaveCount(2)
  await expect(eventsRegion).toContainText('Warnings and errors of all apps in the last 6 hours.')
  await expect(rows.nth(1)).toContainText('worker-performance')
  await expect(rows.nth(1)).toContainText('runner proxy failed')
  await expect(rows.nth(1)).toContainText('WARN · proxy_failed')
  await expect(rows.nth(1)).toContainText('error · upstream_failure')
  await expect(rows.nth(1)).toContainText(`runner ${hostile}`)

  // Every event, not only warnings and errors. An ID the Node would not
  // accept is shown but cannot be opened.
  await eventsRegion.getByRole('checkbox', { name: 'Only warnings and errors' }).uncheck()
  await expect.poll(() => last(state, '/events')?.searchParams.get('problems')).toBe('false')
  await expect(rows).toHaveCount(3)
  await expect(rows.nth(1)).toContainText('second-worker')
  await expect(rows.nth(1)).toContainText('not a valid id')
  await expect(rows.nth(1).getByRole('button')).toHaveCount(0)
  await expect(eventsRegion).toContainText('Events of all apps in the last 6 hours.')

  // While one app's events load, the list keeps saying what it still holds.
  let release = () => {}
  state.holdEvents = new Promise<void>(resolve => { release = resolve })
  await view.getByRole('combobox', { name: 'App' }).selectOption('alpha')
  await expect.poll(() => last(state, '/events')?.searchParams.get('app')).toBe('alpha')
  await expect(eventsRegion).toContainText('Events of all apps in the last 6 hours.')
  release()
  await expect(eventsRegion).toContainText('Events of alpha in the last 6 hours.')
  await view.getByRole('combobox', { name: 'App' }).selectOption('')
  await expect(eventsRegion).toContainText('Events of all apps in the last 6 hours.')
  // The same holds for the warnings-only switch.
  state.holdEvents = new Promise<void>(resolve => { release = resolve })
  await eventsRegion.getByRole('checkbox', { name: 'Only warnings and errors' }).check()
  await expect.poll(() => last(state, '/events')?.searchParams.get('problems')).toBe('true')
  await expect(eventsRegion).toContainText('Events of all apps in the last 6 hours.')
  release()
  await expect(eventsRegion).toContainText('Warnings and errors of all apps in the last 6 hours.')
  await eventsRegion.getByRole('checkbox', { name: 'Only warnings and errors' }).uncheck()
  await expect(rows).toHaveCount(3)

  // Opening a session reads its lines around the event, oldest first.
  const log = view.getByRole('region', { name: 'Session log' })
  await expect(log.getByRole('list')).toHaveCount(0)
  expect(last(state, '/session')).toBeUndefined()
  await rows.nth(2).getByRole('button', { name: 'Show the log of session session_abc123' }).click()
  await expect.poll(() => last(state, '/session')?.searchParams.get('session_id')).toBe('session_abc123')
  expect(last(state, '/session')?.searchParams.get('at')).toBe(String(Math.floor(eventTime.getTime() / 1000)))
  await expect(log.getByRole('heading', { name: 'Session log' })).toBeFocused()
  await expect(log.getByRole('searchbox', { name: 'Session ID' })).toHaveValue('session_abc123')
  const lines = log.getByRole('list', { name: 'Session log lines, oldest first' }).getByRole('listitem')
  await expect(lines).toHaveCount(2)
  await expect(lines.first()).toContainText(`handling session_abc123 ${hostile}`)
  await expect(lines.first()).toContainText('worker-performance')
  await expect(lines.first()).toContainText('Apps')
  await expect(lines.last()).toContainText('… (shortened)')
  await expect(log).toContainText('Session session_abc123,')

  // Opening the same session again reads it again.
  const reads = () => state.requests.filter(u => u.pathname.endsWith('/session')).length
  const once = reads()
  await rows.nth(2).getByRole('button', { name: 'Show the log of session session_abc123' }).click()
  await expect.poll(reads).toBe(once + 1)
  expect(last(state, '/session')?.searchParams.get('at')).toBe(String(Math.floor(eventTime.getTime() / 1000)))

  // A typed ID is checked first and then looked up in the hours up to now.
  await log.getByRole('searchbox', { name: 'Session ID' }).fill('a b')
  const before = state.requests.length
  await log.getByRole('button', { name: 'Show log' }).click()
  await expect(log.getByRole('alert')).toContainText('Enter a session ID')
  expect(state.requests.length).toBe(before)
  // Any ID the Node accepts will do, however short.
  await log.getByRole('searchbox', { name: 'Session ID' }).fill('x')
  await log.getByRole('button', { name: 'Show log' }).click()
  await expect.poll(() => last(state, '/session')?.searchParams.get('session_id')).toBe('x')
  await log.getByRole('searchbox', { name: 'Session ID' }).fill('abc-DEF_123')
  await log.getByRole('button', { name: 'Show log' }).click()
  await expect.poll(() => last(state, '/session')?.searchParams.get('session_id')).toBe('abc-DEF_123')
  expect(last(state, '/session')?.searchParams.has('at')).toBe(false)
  await expect(log.getByRole('alert')).toHaveCount(0)
  // So does asking again for the ID that was typed.
  const typed = reads()
  await log.getByRole('button', { name: 'Show log' }).click()
  await expect.poll(reads).toBe(typed + 1)
  await log.getByRole('button', { name: 'Clear' }).click()
  await expect(log.getByRole('list')).toHaveCount(0)
  await expect(log.getByRole('searchbox', { name: 'Session ID' })).toHaveValue('')

  await expect(view.locator('img')).toHaveCount(0)
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined()
})

test('app performance says what is unavailable and what is empty', async ({ page }) => {
  const state = await setup(page)
  const g = grid('6h')
  const none = { calls: null, calls_previous: null, failed: null, failed_previous: null, first_response_p95_seconds: null, first_response_p95_seconds_previous: null, duration_p95_seconds: null, duration_p95_seconds_previous: null }
  state.performanceBody = { orchestrator_address: address, ...g, total: none, apps: [], machines: [], summary_error: 'unavailable', machines_truncated: true,
    panels: ['calls', 'failed_share', 'first_response', 'duration', 'outcomes', 'traffic', 'runner_failures', 'session_ends', 'stream_errors', 'payment_failures'].map(id => ({ id, series: [] })) }
  state.eventsFailure = { status: 503, json: { code: 'telemetry_unavailable', error: 'Events are temporarily unavailable.' } }
  await page.goto(`/orchestrators/${address}/performance`)
  const view = page.getByRole('region', { name: 'App performance' })
  await expect(view).toContainText('Totals and comparisons are unavailable right now.')
  await expect(view).toContainText('This covers your 100 newest machines.')
  await expect(view.locator('dl.fleet-stats dd').first()).toHaveText('—')
  await expect(view.locator('.delta')).toHaveCount(0)
  await expect(view.getByText('Unavailable right now.', { exact: true })).toHaveCount(2)
  await expect(view.locator('figure').filter({ has: page.getByRole('heading', { name: 'Calls', exact: true }) })).toContainText('No data in this range.')
  await expect(view.getByRole('region', { name: 'Node events' }).getByRole('status')).toContainText('Events are temporarily unavailable.')

  // With a working summary and nothing served, the tables say so.
  state.performanceBody = { ...state.performanceBody, summary_error: undefined }
  state.eventsFailure = undefined
  state.eventsBody = { ...events('6h', true), events: [], app_ids_incomplete: true }
  await view.getByRole('button', { name: 'Refresh' }).first().click()
  await expect(view).toContainText('No app served a call in this range or the one before.')
  await expect(view).toContainText('No machine served a call in this range or the one before.')
  await view.getByRole('region', { name: 'Node events' }).getByRole('button', { name: 'Refresh' }).click()
  await expect(view.getByRole('region', { name: 'Node events' })).toContainText('No warnings or errors in this range.')
  await expect(view.getByRole('region', { name: 'Node events' })).toContainText('Some of this app’s events may be missing')

  // The Calls chart failed, so nothing says how many apps it left out. Nine
  // apps served calls, one more than a chart draws: the other charts still say so.
  const full = performance('6h', '')
  state.performanceBody = { ...full, apps: Array.from({ length: 9 }, (_, i) => ({ app: `busy-${i}`, selectable: true, ...stat(100, 100, 1, 1, 0.1, 0.1, 1, 1) })),
    panels: full.panels.map(panel => panel.id === 'calls' ? { id: 'calls', series: [], error: 'unavailable' } : panel) }
  await view.getByRole('button', { name: 'Refresh' }).first().click()
  const figure = (title: string) => view.locator('figure').filter({ has: page.getByRole('heading', { name: title, exact: true }) })
  await expect(figure('Calls')).toContainText('Unavailable right now.')
  await expect(figure('Failed calls')).toContainText('More series exist than are shown.')
  await expect(figure('Time to first response')).toContainText('More series exist than are shown.')

  // One app chosen among those nine: its charts leave nothing out.
  state.performanceBody = { ...state.performanceBody, app: 'busy-0',
    panels: full.panels.map(panel => panel.id === 'failed_share' ? { id: 'failed_share', series: [{ labels: { app: 'busy-0' }, values: wave(grid('6h').points, 0.02) }] } : panel) }
  await view.getByRole('combobox', { name: 'App' }).selectOption('busy-0')
  await expect(figure('Failed calls').getByRole('list', { name: 'Failed calls series' }).getByRole('listitem')).toHaveText(['busy-0'])
  await expect(figure('Failed calls')).not.toContainText('More series exist than are shown.')
})

test('app performance fits a phone screen', async ({ page }) => {
  const state = await setup(page)
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto(`/orchestrators/${address}/performance`)
  const view = page.getByRole('region', { name: 'App performance' })
  await expect(view.locator('canvas').first()).toBeVisible()
  await expect(view.getByRole('table', { name: 'Node events, newest first' })).toBeVisible()
  // Wide tables scroll inside their own frame; the page itself does not.
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
  expect(await overflow()).toBe(0)

  // Nor with an app name of the greatest length, listed and then chosen.
  state.longApp = true
  await view.getByRole('button', { name: 'Refresh' }).first().click()
  await expect(view.getByRole('combobox', { name: 'App' }).getByRole('option', { name: longName })).toHaveCount(1)
  expect(await overflow()).toBe(0)
  await view.getByRole('combobox', { name: 'App' }).selectOption(longName)
  await expect(view).toContainText(`cover only ${longName}.`)
  expect(await overflow()).toBe(0)
})

test('numbers read for other filters are not left on screen when the new read fails', async ({ page }) => {
  const state = await setup(page)
  await page.goto(`/orchestrators/${address}/performance`)
  const view = page.getByRole('region', { name: 'App performance' })
  const tiles = view.locator('dl.fleet-stats')
  await expect(tiles).toContainText('12.9K')
  await expect(tiles).toContainText('on the 6 hours before')

  // While a week loads, the six-hour numbers stay, dimmed, under their own label.
  let release = () => {}
  state.hold = new Promise<void>(resolve => { release = resolve })
  await view.getByRole('combobox', { name: 'Time range' }).selectOption('7d')
  await expect.poll(() => last(state, '/performance')?.searchParams.get('range')).toBe('7d')
  await expect(tiles).toHaveClass(/refreshing/)
  await expect(tiles).toContainText('on the 6 hours before')
  release()
  await expect(tiles).toContainText('on the 7 days before')
  await expect(tiles).not.toHaveClass(/refreshing/)

  // A day could not be read: the week's numbers must not stand in for it.
  state.failRange = '24h'
  await view.getByRole('combobox', { name: 'Time range' }).selectOption('24h')
  await expect(view.getByRole('status').filter({ hasText: 'Telemetry is busy. Try again shortly.' })).toBeVisible()
  await expect(tiles).toHaveCount(0)
  await expect(view.getByRole('table', { name: 'Performance by app' })).toHaveCount(0)
  await expect(view.locator('figure')).toHaveCount(0)

  // The same read failing again on refresh keeps what it last returned.
  state.failRange = undefined
  await view.getByRole('button', { name: 'Refresh' }).first().click()
  await expect(tiles).toContainText('on the 24 hours before')
  state.failRange = '24h'
  await view.getByRole('button', { name: 'Refresh' }).first().click()
  await expect(view.getByRole('status').filter({ hasText: 'Telemetry is busy. Try again shortly.' })).toBeVisible()
  await expect(tiles).toContainText('on the 24 hours before')

  // Events and a session's lines follow the same rule.
  const eventsRegion = view.getByRole('region', { name: 'Node events' })
  await expect(eventsRegion.getByRole('row')).toHaveCount(2)
  state.eventsFailure = { status: 503, json: { code: 'telemetry_unavailable', error: 'Events are temporarily unavailable.' } }
  await eventsRegion.getByRole('checkbox', { name: 'Only warnings and errors' }).uncheck()
  await expect(eventsRegion.getByRole('status')).toContainText('Events are temporarily unavailable.')
  await expect(eventsRegion.getByRole('row')).toHaveCount(0)
})
