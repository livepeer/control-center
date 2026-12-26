import { mockSecrets, secretsURL } from './secrets-fixture'
import { test, expect } from './fixtures'
import type { Page, Route } from '@playwright/test'
import type { MachineObservation, MachineReadinessSummary } from '../src/machine-status'
import type { ReadinessEvidence } from '../src/readiness'
import { uiOrigin } from './ui-origin'

const user = '11111111-1111-4111-8111-111111111111'
const address = '0x1111111111111111111111111111111111111111'
const otherAddress = '0x2222222222222222222222222222222222222222'
const node = 'vkvkvkvkvkvkuaaaaaaaaaaaaa'
const orchestratorStatusPath = `/orchestrators/${address}/machines/${node}/status`
const revision = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const digest = `sha256:${'a'.repeat(64)}`
const session = { access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ sub: user, exp: Math.floor(Date.now() / 1000) + 3600 })).toString('base64url')}.fixture`, refresh_token: 'fixture', token_type: 'bearer', expires_at: Math.floor(Date.now() / 1000) + 3600, expires_in: 3600, user: { id: user, email: 'owner@example.invalid', aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-09T00:00:00Z' } }
const lastObservedAt = '2026-12-01T20:41:00Z'
const machine = { node_id: node, hostname: 'worker-status', k3s_version: 'v1.37.2+k3s1', orchestrator_address: user, created_at: '2026-11-09T00:00:00Z', last_config_fetch_at: null, last_observed_at: lastObservedAt, report_state: 'observed', terminal: false }

function evidence(): MachineObservation {
  const stamp = new Date().toISOString(), expires = new Date(Date.now() + 120000).toISOString()
  return { node_id: node, hostname: machine.hostname, lifecycle: 'active', requested: { generation: 2 }, delivered: { generation: 1, apps_digest: digest }, assignments_omitted: false, server_time: stamp,
    components: [
      { component: 'runtime', observed_at: stamp, received_at: stamp, expires_at: expires, fresh: true, current: true, ready: true, reason: 'ready', clock_uncertain: false },
      { component: 'runner', observed_at: stamp, received_at: stamp, expires_at: expires, fresh: true, current: true, ready: true, reason: 'ready', clock_uncertain: false, apps: { owner_recreated_at: '0001-01-01T00:00:00Z', desired_generation: 1, desired_digest: digest, instances_total: 1, instances_omitted: 0, assignments: [{ revision_id: revision, generation: 1, activation_generation: 1, instances: 1, ready: 1, registered: 1, cleanup_pending: 0, node_expires_at: expires, probe_expires_at: expires }], instances: [{ revision_id: revision, generation: 1, activation_generation: 1, instance_id: 'instance-preserved', pod_uid: 'pod-preserved', runner_id: 'runner-preserved', app_id: 'app-preserved', phase: 'running', ready: true, registered: true, capacity: 4, sessions: 2, node_observed_at: stamp, node_expires_at: expires, startup_deadline: expires, probe: { observed_at: stamp, due_at: expires, expires_at: expires, success: true, failures: 0, started: true } }] } },
      { component: 'app-reconciler', observer_id: 'reconciler-process-1', observer_started_at: stamp, observed_at: stamp, received_at: stamp, expires_at: expires, fresh: true, current: true, ready: true, reason: 'ready', clock_uncertain: false },
      { component: 'connector', observed_at: stamp, received_at: stamp, expires_at: expires, connector_observed_at: stamp, connector_expires_at: expires, fresh: true, current: true, ready: true, reason: 'ready', clock_uncertain: false },
    ],
    assignments: [{ revision_id: revision, digest, name: 'whoami', version: '1', revision: 1, generation: 1, activation_generation: 1, desired: 'present', replicas: 1, start_allowed: true, completed_at: stamp, health: { type: 'http', interval: '5s', timeout: '2s', failure_threshold: 3 } }],
    tunnel: { enabled: true, ready: true, reason: 'ready', verified_at: stamp, expires_at: expires, cleanup_complete: false }, discovery_enabled: true, discovery_initialized: true, discovery_selection_stale: false, discovery_selection_expires_at: expires,
    discovery_source: { state: 'fresh', selection_reason: 'selected', stale: false, expires_at: expires, failures: 0, last_success: stamp, transport_outcome: 'response_received', publication_blocked: false }, membership: { 'instance-preserved': { state: 'present', queried_at: stamp, observed_at: stamp, expires_at: expires } } }
}

async function mockMachines(page: Page, { admin = false, reportState = 'observed', terminal = false, signedIn = true } = {}) {
  const listedMachine = { ...machine, report_state: reportState, terminal }
  const state = { view: evidence(), readiness: undefined as ReadinessEvidence | undefined, gpu: {} as Pick<MachineReadinessSummary, 'gpu_driver_version' | 'gpu_sandbox' | 'gpu_status'>, fleetReads: 0, holdFleet: false, heldFleet: undefined as Route | undefined, fail: false, hold: false, held: [] as Route[], reads: 0, assignmentReads: 0, statusNodes: [] as string[], writes: [] as string[], admin }
  if (terminal) { state.view.lifecycle = 'cleanup_pending'; state.view.assignments[0].desired = 'absent'; state.view.assignments[0].completed_at = null }
  await page.addInitScript(({ saved, signedIn }) => {
    if (signedIn) localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved))
    const fetch = window.fetch.bind(window)
    window.fetch = (input, options) => fetch(input, String(input).includes('/status') ? { ...options, signal: undefined } : options)
  }, { saved: session, signedIn })
  await page.route('http://auth.test/**', route => route.fulfill({ json: session.user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/**', async route => {
    const { pathname: path, searchParams } = new URL(route.request().url())
    if (path === '/api/orchestrators') return route.fulfill({ json: { orchestrators: [{ address, display_name: 'Test orchestrator' }, { address: otherAddress, display_name: 'Other orchestrator' }] } })
    if (route.request().method() !== 'GET') state.writes.push(path)
    if (path === '/api/config') return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture' } })
    if (path === '/api/operator/config') return route.fulfill({ json: { public_api_url: 'https://api.example', secrets_url: secretsURL } })
    if (path === '/api/bootstrap-token') return route.fulfill({ json: { token: 'fixture', expires_at: new Date(Date.now() + 3600000).toISOString() } })
    const summary = { ...listedMachine, ...state.gpu, readiness_evidence: state.readiness }
    if (path === (admin ? '/api/admin/overview' : '/api/machines')) {
      state.fleetReads++
      if (state.holdFleet) { state.heldFleet = route; return }
    }
    if (path === '/api/admin/overview') return route.fulfill({ json: { user_id: user, is_admin: state.admin, administrators: [], machines: [summary] } })
    if (path === '/api/admin/apps') return route.fulfill({ json: { apps: [], onchain_mode: 'offchain', next_after_name: null } })
    if (path === '/api/machines') return route.fulfill({ json: { machines: admin || searchParams.get('orchestrator_address') !== address ? [] : [summary, { ...machine, node_id: 'xo53xo53xo53waaaaaaaaaaaaa', hostname: 'second-worker' }] } })
    if (path.startsWith('/api/admin/machines/') && path.endsWith('/apps')) {
      state.assignmentReads++
      return route.fulfill({ json: { assignments: [], apps_generation: 2, published_generation: 1, next_after_revision_id: null, last_config_fetch_at: null } })
    }
    if (path.endsWith('/status')) {
      state.reads++
      state.statusNodes.push(path.split('/').at(-2) || '')
      if (state.hold) { state.held.push(route); return }
      if (state.fail) return route.fulfill({ status: 503, json: { error: 'Status refresh unavailable.' } })
      const identity = path.includes('xo53xo53xo53waaaaaaaaaaaaa') ? { node_id: 'xo53xo53xo53waaaaaaaaaaaaa', hostname: 'second-worker' } : {}
      return route.fulfill({ json: { ...state.view, ...identity } })
    }
    return route.fulfill({ status: 404, json: { error: 'Not found' } })
  })
  await mockSecrets(page)
  return state
}

async function setup(page: Page, admin = false, reportState = 'observed', terminal = false, openStatus = true) {
  const state = await mockMachines(page, { admin, reportState, terminal })
  await page.goto('/')
  if (openStatus) await openRuntimeStatus(page, admin)
  return state
}

function runtimeStatusAction(page: Page, admin: boolean) {
  return page.getByRole('link', { name: `${admin ? 'Runtime status' : 'View status'} for worker-status` })
}

async function openRuntimeStatus(page: Page, admin: boolean) {
  await runtimeStatusAction(page, admin).click()
  await expect(page.getByRole('heading', { name: 'Runtime status on worker-status' })).toBeVisible()
  await expect(page.getByRole('region', { name: 'Work readiness' })).toBeVisible()
}

function readyEvidence(validForMS: number): ReadinessEvidence {
  return {
    node: { state: 'ready', valid_for_ms: validForMS },
    apps: { requested: 1, complete: true, applied: true, admitted: 1, admitted_valid_for_ms: validForMS },
  }
}

test('fleet actions open separate machine pages and link back to the fleet', async ({ page }) => {
  const state = await setup(page, true, 'observed', false, false)
  const apps = page.getByRole('heading', { name: 'Apps on worker-status', level: 1 })
  const runtime = page.getByRole('heading', { name: 'Runtime status on worker-status', level: 1 })
  const telemetry = page.getByRole('region', { name: 'Metrics and logs for worker-status' })
  const fleet = page.getByRole('heading', { name: 'Machine fleet' })

  await page.getByRole('link', { name: 'Manage apps for worker-status' }).click()
  await expect(page).toHaveURL(`/admin/machines/${node}/apps`)
  await expect(apps).toBeInViewport()
  await expect(page.getByText('No app assignments.', { exact: true })).toBeVisible()
  await expect(fleet).toHaveCount(0)
  await expect(runtime).toHaveCount(0)
  await expect(telemetry).toHaveCount(0)
  expect(state.statusNodes).toEqual([])

  await page.getByRole('link', { name: 'Back to machine fleet' }).click()
  await expect(page).toHaveURL('/#machine-fleet')
  await expect(fleet).toBeFocused()
  await expect(fleet).toBeInViewport()
  const assignmentReads = state.assignmentReads

  await page.getByRole('link', { name: 'Runtime status for worker-status' }).click()
  await expect(page).toHaveURL(`/admin/machines/${node}/status`)
  await expect(runtime).toBeInViewport()
  await expect(telemetry).toBeVisible()
  await expect(fleet).toHaveCount(0)
  await expect(apps).toHaveCount(0)
  await expect.poll(() => state.statusNodes).toEqual([node])
  expect(state.assignmentReads).toBe(assignmentReads)

  await page.goBack()
  await expect(fleet).toBeInViewport()
  await page.goForward()
  await expect(runtime).toBeInViewport()
  await page.reload()
  await expect(runtime).toBeInViewport()
})

test('orchestrator machine status has its own page and returns to the right machine list', async ({ page }) => {
  await setup(page, false, 'observed', false, false)
  const runtime = page.getByRole('heading', { name: 'Runtime status on worker-status', level: 1 })
  const machineList = page.getByRole('heading', { name: /^Your machines/, level: 2 })
  await runtimeStatusAction(page, false).click()
  await expect(page).toHaveURL(orchestratorStatusPath)
  await expect(runtime).toBeInViewport()
  await expect(page.getByRole('region', { name: 'Metrics and logs for worker-status' })).toBeVisible()
  await expect(machineList).toHaveCount(0)

  await page.goBack()
  await expect(machineList).toBeVisible()
  await page.goForward()
  await expect(runtime).toBeInViewport()

  await page.evaluate(({ user, otherAddress }) => localStorage.setItem(`lpcc-orchestrator:${user}`, otherAddress), { user, otherAddress })
  await page.reload()
  await expect(runtime).toBeInViewport()
  await page.getByRole('link', { name: 'Back to your machines' }).click()
  await expect(page).toHaveURL(`/?orchestrator_address=${address}#machines`)
  const picker = page.getByRole('combobox', { name: 'Orchestrator' })
  await expect(picker).toHaveValue(address)
  await expect(machineList).toBeFocused()
  await expect(machineList).toBeInViewport()
  await expect(runtimeStatusAction(page, false)).toBeVisible()

  await picker.focus()
  await picker.selectOption(otherAddress)
  await expect(page.getByText('Your first machine starts here.')).toBeVisible()
  await expect(picker).toBeFocused()
  await page.reload()
  await expect(picker).toHaveValue(otherAddress)
})

for (const { view, bookmark, heading, admin } of [
  { view: 'admin apps', bookmark: `/admin/machines/${node}/apps`, heading: 'Apps on worker-status', admin: true },
  { view: 'admin status', bookmark: `/admin/machines/${node}/status`, heading: 'Runtime status on worker-status', admin: true },
  { view: 'orchestrator status', bookmark: orchestratorStatusPath, heading: 'Runtime status on worker-status', admin: false },
]) {
  test(`Google sign-in returns to a bookmarked ${view} page`, async ({ page }) => {
    await mockMachines(page, { admin, signedIn: false })
    await page.route('http://auth.test/**', route => {
      const request = route.request()
      const url = new URL(request.url())
      const headers = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*' }
      if (request.method() === 'OPTIONS') return route.fulfill({ status: 204, headers })
      if (url.pathname.endsWith('/authorize')) {
        expect(url.searchParams.get('provider')).toBe('google')
        expect(url.searchParams.get('redirect_to')).toBe(`${uiOrigin}/auth/callback`)
        return route.fulfill({ status: 302, headers: { ...headers, Location: `${uiOrigin}/auth/callback?code=fixture-code` } })
      }
      if (url.pathname.endsWith('/token')) return route.fulfill({ json: session, headers })
      return route.fallback()
    })

    await page.goto(bookmark)
    await page.getByRole('button', { name: 'Continue with Google' }).click()
    await expect(page).toHaveURL(bookmark)
    await expect(page.getByRole('heading', { name: heading, level: 1 })).toBeVisible()

    await page.goto('/auth/callback')
    await expect(page).toHaveURL('/')
  })
}

for (const admin of [false, true]) test(`${admin ? 'admin' : 'owner'} polls the list once and only fetches details for the selected machine`, async ({ page }) => {
  await page.clock.install()
  const state = await setup(page, admin, 'observed', false, false)
  const inspect = runtimeStatusAction(page, admin)
  await expect(inspect).toBeVisible()
  await page.clock.pauseAt(new Date(await page.evaluate(() => Date.now() + 1000)))
  const initial = state.fleetReads
  expect(state.statusNodes).toEqual([])
  await page.clock.fastForward(5000)
  await expect.poll(() => state.fleetReads).toBe(initial + 1)
  expect(state.statusNodes).toEqual([])

  await inspect.click()
  await expect(page.getByRole('heading', { name: 'Runtime status on worker-status' })).toBeVisible()
  await expect.poll(() => state.statusNodes).toEqual([node])
  const detailFleetReads = state.fleetReads
  await page.clock.fastForward(5000)
  await expect.poll(() => state.fleetReads).toBe(detailFleetReads + 1)
  await expect.poll(() => state.statusNodes).toEqual([node, node])
})

for (const admin of [false, true]) test(`${admin ? 'administrator' : 'owner'} sees the readiness badge change and expire`, async ({ page }) => {
  await page.clock.install()
  const state = await setup(page, admin, 'observed', false, false)
  const badge = page.getByRole('row').filter({ hasText: 'worker-status' }).locator('.machine-status')
  await expect(badge).toBeVisible()
  await page.clock.pauseAt(new Date(await page.evaluate(() => Date.now() + 1000)))
  const refresh = () => page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))

  state.readiness = readyEvidence(3000)
  await refresh()
  await expect(badge).toHaveClass('machine-status ready')
  await expect(badge).toHaveText('Ready to receive work')

  await page.clock.fastForward(3500)
  await expect(badge).toHaveText('Readiness unverified')

  state.readiness = readyEvidence(10000)
  Object.assign(state.readiness.apps, {
    requested: 3, admitted: 2, admitted_valid_for_ms: 1000, last_admission_for_ms: 2000,
    blocker: { state: 'blocked', reason: 'resource_refused' },
  })
  await refresh()
  await expect(badge).toHaveClass('machine-status partial')

  state.holdFleet = true
  await refresh()
  await expect.poll(() => !!state.heldFleet).toBe(true)
  await page.clock.fastForward(2500)
  await expect(badge).toHaveClass('machine-status blocked')
  await expect(badge).toHaveText('Not ready to receive work')

  const delayed = { ...machine, hostname: 'delayed-worker', readiness_evidence: readyEvidence(2000) }
  await state.heldFleet!.fulfill({ json: { user_id: user, is_admin: admin, administrators: [], machines: [delayed] } })
  await expect(page.getByRole('row').filter({ hasText: 'delayed-worker' }).locator('.machine-status')).toHaveText('Readiness unverified')
})

for (const admin of [false, true]) test(`${admin ? 'administrator' : 'owner'} sees detailed work readiness change and expire`, async ({ page }) => {
  await page.clock.install()
  const state = await setup(page, admin)
  await page.clock.pauseAt(new Date(await page.evaluate(() => Date.now() + 1000)))
  const readiness = page.getByRole('region', { name: 'Work readiness', exact: true })
  const title = readiness.getByRole('heading')
  const refresh = async (evidence: ReadinessEvidence) => {
    state.view.server_time = new Date(await page.evaluate(() => Date.now())).toISOString()
    state.view.readiness_evidence = evidence
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  }

  await refresh(readyEvidence(3000))
  await expect(title).toHaveText('Ready to receive work')
  await page.clock.fastForward(3500)
  await expect(title).toHaveText('Work readiness unverified')

  const evidence = readyEvidence(10000)
  Object.assign(evidence.apps, {
    requested: 3, admitted: 2, admitted_valid_for_ms: 1000, last_admission_for_ms: 2000,
    blocker: { state: 'blocked', reason: 'resource_refused' },
  })
  await refresh(evidence)
  const appCheck = readiness.locator('.readiness-check').filter({ hasText: 'Apps' })
  await expect(appCheck).toContainText('Partially ready')
  await expect(appCheck).toContainText('At least 2 of 3 requested replicas')
  await expect(appCheck).toContainText('Insufficient resources for this assignment')

  state.fail = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await page.clock.fastForward(1250)
  await expect(title).toHaveText('Partially ready to receive work')
  await expect(readiness).toContainText('At least 1 of 3 requested replicas')
  await page.clock.fastForward(1250)
  await expect(title).toHaveText('Not ready to receive work')
})

for (const admin of [false, true]) test(`${admin ? 'administrator' : 'owner'} sees reconciliation and configured health as separate signals`, async ({ page }, info) => {
  await setup(page, admin)
  const panel = page.getByRole('region', { name: 'Runtime status for worker-status' })
  await expect(panel.getByText('Resource reconciliation confirmed', { exact: false })).toBeVisible()
  await expect(panel.getByText('Configured health: Unverified / stale', { exact: false })).toBeVisible()
  await expect(panel.getByText('HTTP readiness · every 5s · timeout 2s · 3 failures', { exact: false })).toBeVisible()
  await panel.getByText('Instance evidence and correlation (1)').click()
  await expect(panel.getByText('Present in published inventory', { exact: false })).toBeVisible()
  await expect(panel.getByText('runner-preserved', { exact: false })).toBeVisible()
  await expect(panel.getByText('reconciler-process-1', { exact: true })).toBeVisible()
  await expect(panel.getByText('Node registration was recreated at', { exact: false })).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Assign selected revision', exact: true })).toHaveCount(0)
  await page.screenshot({ path: info.outputPath('runtime-status.png'), fullPage: true })
})

for (const admin of [false, true]) test(`${admin ? 'administrator' : 'owner'} sees work blockers before component details`, async ({ page }, info) => {
  const state = await setup(page, admin, 'observed', false, false)
  const row = page.getByRole('row').filter({ hasText: 'worker-status' })
  await expect(row.getByText('Readiness unverified', { exact: true })).toBeVisible()
  await expect(row.getByText('Runtime reporting', { exact: true })).toBeVisible()
  state.view.readiness_evidence = {
    node: { state: 'pending', reason: 'applying' }, ingress: { state: 'pending', reason: 'runtime_pending' },
    discovery: { state: 'blocked', reason: 'discovery_excluded' },
    apps: { requested: 0, admitted: 0, complete: true, applied: false },
  }
  await openRuntimeStatus(page, admin)

  const summary = page.getByRole('region', { name: 'Work readiness', exact: true })
  await expect(summary.getByRole('heading', { name: 'Not ready to receive work', exact: true })).toBeVisible()
  await expect(summary.getByRole('listitem').filter({ hasText: 'Node deployment' }).first()).toContainText('Resource reconciliation is pending')
  await expect(summary.getByRole('listitem').filter({ hasText: 'Tunnel provisioning' })).toContainText('Waiting for Node deployment to become ready')
  await expect(summary.getByRole('listitem').filter({ hasText: 'Apps' }).first()).toContainText('No apps assigned')
  await expect(summary.getByRole('listitem').filter({ hasText: 'Discovery inventory' })).toContainText('This node is excluded from fleet discovery')
  const summaryBox = await summary.boundingBox()
  const componentTable = page.getByRole('table').filter({ has: page.getByRole('columnheader', { name: 'COMPONENT', exact: true }) })
  const componentBox = await componentTable.boundingBox()
  expect(summaryBox!.y + summaryBox!.height).toBeLessThan(componentBox!.y)
  await summary.screenshot({ path: info.outputPath('work-readiness.png') })
  if (!admin) {
    await page.setViewportSize({ width: 390, height: 844 })
    await summary.screenshot({ path: info.outputPath('work-readiness-mobile.png') })
    expect(await summary.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true)
  }
  expect(state.writes.filter(path => path !== '/api/bootstrap-token')).toEqual([])
})

for (const admin of [false, true]) test(`${admin ? 'administrator' : 'owner'} sees a machine that stopped reporting as offline since its last report`, async ({ page }) => {
  const state = await setup(page, admin, 'stale', false, false)
  const since = await page.evaluate(at => `since ${new Date(at).toLocaleString()}`, lastObservedAt)
  const row = page.getByRole('row').filter({ hasText: 'worker-status' })
  const badge = row.locator('.machine-status')
  await expect(badge).toHaveText('Offline')
  await expect(badge).toHaveClass('machine-status unverified')
  await expect(row.getByText(since, { exact: true })).toBeVisible()
  await expect(row.getByText('Readiness unverified', { exact: true })).toHaveCount(0)
  await expect(row.getByText('Status stale', { exact: true })).toHaveCount(0)

  const runtime = state.view.components[0]
  Object.assign(runtime, { fresh: false, observed_at: lastObservedAt, received_at: '2026-12-01T20:41:02Z', expires_at: '2026-12-01T20:43:00Z' })
  await openRuntimeStatus(page, admin)
  const summary = page.getByRole('region', { name: 'Work readiness', exact: true })
  await expect(summary.getByRole('heading')).toHaveText(`Offline ${since}`)
  await expect(summary).toContainText('The runtime has no fresh report, so work readiness is unverified.')

  runtime.clock_uncertain = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(summary.getByRole('heading')).toHaveText('Work readiness unverified')
})

test('an offline machine with a blocker still reads amber, not red', async ({ page }) => {
  const state = await mockMachines(page, { reportState: 'stale' })
  // No apps assigned classifies as blocked.
  const blocked: ReadinessEvidence = { node: { state: 'unverified' }, apps: { requested: 0, complete: true, applied: true, admitted: 0 } }
  state.readiness = blocked
  state.view.readiness_evidence = blocked
  Object.assign(state.view.components[0], { fresh: false, observed_at: lastObservedAt, received_at: '2026-12-01T20:41:02Z', expires_at: '2026-12-01T20:43:00Z' })
  await page.goto('/')
  const badge = page.getByRole('row').filter({ hasText: 'worker-status' }).locator('.machine-status')
  await expect(badge).toHaveText('Offline')
  await expect(badge).toHaveClass('machine-status unverified')
  await openRuntimeStatus(page, false)
  const summary = page.getByRole('region', { name: 'Work readiness', exact: true })
  await expect(summary).toHaveClass('work-readiness unverified')
  await expect(summary.getByRole('listitem').filter({ hasText: 'Apps' }).first()).toContainText('No apps assigned')
})

test('an older detail response keeps readiness unverified', async ({ page }) => {
  await setup(page)
  const panel = page.getByRole('region', { name: 'Work readiness', exact: true })
  await expect(panel.getByRole('heading')).toHaveText('Work readiness unverified')
  await expect(page.getByText('Resource reconciliation confirmed', { exact: false })).toBeVisible()
})

test('readiness shows current and retained failures until the machine drains', async ({ page }) => {
  const { view } = await setup(page)
  view.requested.generation = 1
  view.assignments[0].completed_at = null
  view.assignments[0].failure = 'reconcile_failed'
  view.components[1].apps!.assignments![0].reason = 'secrets_unavailable'
  view.readiness_evidence = {
    node: { state: 'ready', valid_for_ms: 10000 },
    apps: { requested: 1, complete: true, applied: true, admitted: 0, blocker: { state: 'blocked', reason: 'secrets_unavailable' } },
  }
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  const summary = page.getByRole('region', { name: 'Work readiness', exact: true })
  await expect(summary).toContainText('Secret delivery is unavailable')
  await expect(page.getByRole('article', { name: 'Observed whoami revision 1' })).toContainText('Last reconciliation diagnostic: Flux resource reconciliation failed')

  view.lifecycle = 'draining'
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(summary.getByRole('heading')).toHaveText('Not accepting work')
  await expect(summary).toContainText('draining for removal')
})

test('stale evidence expires when status refresh fails', async ({ page }) => {
  await page.clock.install()
  const state = await setup(page)
  const soon = new Date(Date.now() + 1200).toISOString()
  state.view.components.forEach(c => { c.expires_at = soon })
  state.view.components[1].apps!.instances[0].node_expires_at = soon
  state.view.components[0].delivery_reason = 'fetch_or_publication_failed'
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByText('Configuration fetch or artifact publication failed', { exact: false })).toBeVisible()
  state.fail = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByText('Status refresh unavailable.', { exact: true })).toBeVisible()
  await page.clock.fastForward(6000)
  await expect(page.getByText('Stale — no fresh report', { exact: true })).toHaveCount(4)
  await page.getByText('Instance evidence and correlation (1)').click()
  await expect(page.getByText('Node work: unknown', { exact: false })).toBeVisible()
})

test('configured probe failure and incomplete cleanup remain separate', async ({ page }) => {
  const state = await setup(page)
  state.view.requested.generation = 1
  const app = state.view.components[1].apps!, instance = app.instances[0]
  app.instances_omitted = 3; app.instances_total = 4; app.owner_recreated_at = new Date().toISOString()
  app.assignments![0].reason = 'resource_refused'
  instance.probe!.success = false; instance.probe!.failures = 1
  state.view.assignments[0].generation = 3; state.view.assignments[0].activation_generation = 3
  app.assignments![0].generation = 3; app.assignments![0].activation_generation = 3
  app.assignments![0].instances = 0; app.assignments![0].ready = 0; app.assignments![0].registered = 0
  state.view.components[0].apps_error = 'invalid_app_payload'
  instance.withdrawal_id = 'withdrawal-preserved'; instance.deadline = new Date().toISOString(); instance.drain_expired_at = instance.deadline; instance.forced = true; instance.sessions = -1; instance.removal_published_at = instance.deadline; instance.terminated_at = undefined; instance.registration_gone = false; instance.reason = 'cleanup_unconfirmed'
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByText('3 of 4 instance details omitted', { exact: false })).toBeVisible()
  await expect(page.getByRole('article', { name: 'Observed whoami revision 1' }).getByRole('alert')).toHaveText('Current assignment blocker: Insufficient resources for this assignment')
  await expect(page.getByText('App input validation: Downloaded app input is invalid.', { exact: false })).toBeVisible()
  await expect(page.getByText('Node registration was recreated at', { exact: false })).toBeVisible()
  await page.getByText('Instance evidence and correlation (1)').click()
  await expect(page.getByText('1 consecutive failures', { exact: false })).toBeVisible()
  await expect(page.getByText('generation 1 · activation 1 · retained activation', { exact: false })).toBeVisible()
  await expect(page.getByText('actual termination: Unobserved · registration cleanup: unconfirmed', { exact: false })).toBeVisible()
})

test('late status from the previous machine cannot replace the selected machine', async ({ page }) => {
  const state = await setup(page)
  state.hold = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect.poll(() => state.held.length).toBe(1)
  state.hold = false
  await page.getByRole('link', { name: 'Back to your machines' }).click()
  await page.getByRole('link', { name: 'View status for second-worker' }).click()
  await expect(page.getByRole('heading', { name: 'Runtime status on second-worker' })).toBeVisible()
  await state.held[0].fulfill({ json: { ...state.view, hostname: 'obsolete-machine-evidence' } })
  await expect(page.getByText('obsolete-machine-evidence', { exact: false })).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Runtime status on worker-status' })).toHaveCount(0)
})

for (const admin of [false, true]) test(`${admin ? 'administrator' : 'owner'} sees clock uncertainty and connector proof expiry independently`, async ({ page }) => {
  await page.clock.install()
  const state = await setup(page, admin, 'clock_uncertain', false, false)
  await expect(page.getByRole('row').filter({ hasText: 'worker-status' }).getByText('Clock uncertain', { exact: true })).toBeVisible()
  state.view.components[2].clock_uncertain = true
  state.view.components[2].fresh = false
  const at = Date.parse(state.view.server_time)
  state.view.components[3].connector_expires_at = new Date(at + 10000).toISOString()
  state.view.discovery_selection_expires_at = new Date(at + 20000).toISOString()
  await openRuntimeStatus(page, admin)
  await expect(page.getByRole('region', { name: 'Runtime status for worker-status' }).getByText('Clock uncertain', { exact: true })).toBeVisible()
  await expect(page.getByRole('row').filter({ hasText: 'Tunnel connector' }).getByText('Ready', { exact: true })).toBeVisible()
  await page.getByText('Instance evidence and correlation (1)').click()
  state.fail = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByText('Status refresh unavailable.', { exact: true })).toBeVisible()
  await page.clock.fastForward(11000)
  await expect(page.getByRole('cell', { name: 'No fresh connector readiness observation', exact: true })).toBeVisible()
  await expect(page.getByText('Present in published inventory', { exact: false })).toBeVisible()
  await page.clock.fastForward(10000)
  await expect(page.getByText('Source selection stale', { exact: false })).toHaveCount(2)
  await expect(page.getByText('Present in published inventory', { exact: false })).toHaveCount(0)
  await expect(page.getByText('Stale — no fresh report', { exact: true })).toHaveCount(0)
})

test('a delayed status response cannot renew already expired probe evidence', async ({ page }) => {
  await page.clock.install()
  const state = await setup(page)
  state.view.requested.generation = 1
  const at = await page.evaluate(() => Date.now())
  state.view.server_time = new Date(at).toISOString()
  const probeExpiry = new Date(at + 5000).toISOString()
  state.view.components[1].apps!.assignments![0].probe_expires_at = probeExpiry
  state.view.components[1].apps!.instances[0].probe!.expires_at = probeExpiry
  state.hold = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect.poll(() => state.held.length).toBe(1)
  await page.clock.fastForward(10000)
  await state.held[0].fulfill({ json: state.view })
  await expect(page.getByText('Configured health: Unverified / stale', { exact: false })).toBeVisible()
  await page.getByText('Instance evidence and correlation (1)').click()
  await expect(page.getByText('Probe: stale', { exact: false })).toBeVisible()
  await expect(page.getByText('Stale — no fresh report', { exact: true })).toHaveCount(0)
})

test('fresh failing probe evidence expires on its configured schedule and recovers on a new sample', async ({ page }) => {
  await page.clock.install()
  const state = await setup(page)
  state.view.requested.generation = 1
  const summary = state.view.components[1].apps!.assignments![0]
  const instance = state.view.components[1].apps!.instances[0]
  const sample = async () => {
    const at = await page.evaluate(() => Date.now())
    state.view.server_time = new Date(at).toISOString()
    summary.ready = 0; instance.ready = false
    instance.probe = { observed_at: new Date(at).toISOString(), due_at: new Date(at + 5000).toISOString(), expires_at: new Date(at + 8000).toISOString(), success: false, failures: 3, started: true }
    summary.probe_expires_at = instance.probe.expires_at
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  }
  await sample()
  await expect(page.getByText('Configured health: 0 ready', { exact: false })).toBeVisible()
  await page.getByText('Instance evidence and correlation (1)').click()
  await expect(page.getByText('Probe: failed', { exact: false })).toBeVisible()
  state.fail = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByText('Status refresh unavailable.', { exact: true })).toBeVisible()
  await page.clock.fastForward(9000)
  await expect(page.getByText('Configured health: Unverified / stale', { exact: false })).toBeVisible()
  await expect(page.getByText('Probe: stale', { exact: false })).toBeVisible()
  state.fail = false
  await sample()
  await expect(page.getByText('Configured health: 0 ready', { exact: false })).toBeVisible()
  await expect(page.getByText('Probe: failed', { exact: false })).toBeVisible()
})

for (const admin of [false, true]) test(`${admin ? 'administrator' : 'owner'} can inspect the original retired enrollment without app mutations`, async ({ page }) => {
  const state = await setup(page, admin, 'stale', true, false)
  if (admin) await page.getByRole('link', { name: 'Inspect cleanup for worker-status' }).click()
  else {
    await expect(page.getByRole('row').filter({ hasText: 'worker-status' }).getByText('Cleanup pending', { exact: true })).toBeVisible()
    await openRuntimeStatus(page, false)
  }
  await expect.poll(() => state.statusNodes[0]).toBe(node)
  await expect(page.getByText('Desired removal', { exact: false })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Assign selected revision', exact: true })).toHaveCount(0)
})

test('configured onchain address accompanies the machine label and admission appears in work readiness', async ({ page }) => {
  const state = await setup(page, false, 'observed', false, false)
  state.view.onchain = { desired: { recipient: otherAddress } }
  state.view.readiness_evidence = { ...readyEvidence(120000), onchain: { state: 'ready', valid_for_ms: 120000 } }
  await openRuntimeStatus(page, false)

  const status = page.getByRole('region', { name: 'Runtime status for worker-status' })
  const identifiers = status.getByText(node, { exact: true }).locator('..')
  await expect(identifiers.getByText(`Onchain address ${otherAddress}`, { exact: true })).toBeVisible()
  const admission = status.getByRole('region', { name: 'Work readiness' }).getByRole('listitem').filter({ hasText: 'Onchain admission' })
  await expect(admission.getByText('Ready', { exact: true })).toBeVisible()
})

test('machine status says whether apps can use the GPUs and why not', async ({ page }) => {
  const state = await setup(page, false, 'observed', false, false)
  const runtime = state.view.components[0]
  runtime.gpus = { driver_version: '580.196.07', devices: [{ pci_address: '0000:00:03.0', device_id: '27b8', kernel_driver: 'nvidia', model: 'NVIDIA L4' }] }
  runtime.gpu_status = { usable: true, allocatable: 1 }
  runtime.gpu_support = { state: 'offered', smoke: 'passed', smoke_at: '2026-12-22T11:07:07Z', allocatable: 1 }
  await openRuntimeStatus(page, false)
  const gpus = page.getByRole('region', { name: 'GPUs' })
  await expect(gpus).toContainText('GPU apps: Usable · 1 allocatable.')
  await expect(gpus).toContainText(/Last GPU smoke test: passed · .*2026.*\. A past check by the host, not current proof\./)
  const refresh = () => page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  const cases: [MachineObservation['components'][number]['gpu_status'], string][] = [
    [{ usable: true, reason: 'gpu_some_unallocatable', allocatable: 1 }, 'GPU apps: Usable · 1 allocatable. Some GPUs cannot be allocated; the device plugin may have marked them unhealthy.'],
    [{ usable: false, reason: 'gpu_support_off' }, "GPU apps: Not usable. GPU support is off, or the host's bootstrap does not report it. The host administrator turns it on by rerunning bootstrap with --gpu."],
    [{ usable: false, reason: 'gpu_feature_missing' }, "GPU apps: Not usable. The host's GPU record says it offers GPUs, but its host features do not include them, so Control Center does not deliver GPU workloads. Rerun bootstrap on the host."],
    [{ usable: false, reason: 'gpu_smoke_failed' }, 'GPU apps: Not usable. The host stopped offering GPUs because its GPU smoke test failed. logs/gpu-smoke.log on the host says why; once it is fixed, rerun bootstrap with --gpu.'],
    [{ usable: false, reason: 'gpu_check_failed' }, "GPU apps: Not usable. The host stopped offering GPUs because its GPU check failed. The host's bootstrap log says why; once it is fixed, rerun bootstrap with --gpu."],
    [{ usable: false, reason: 'gpu_driver_unsupported', allocatable: 1 }, 'GPU apps: Not usable · 1 allocatable. gVisor does not support this NVIDIA driver, so Control Center stopped delivering GPU workloads. Install and hold a supported driver.'],
    [{ usable: false, reason: 'gpu_driver_not_loaded' }, 'GPU apps: Not usable. No GPU uses the NVIDIA driver: it is not loaded, or the GPUs are bound to another driver.'],
    [{ usable: false, reason: 'gpu_none_detected' }, 'GPU apps: Not usable. The host offers GPUs, but its report lists none, such as after a GPU fell off the bus.'],
    [{ usable: true, reason: 'gpu_inventory_unreadable' }, 'GPU apps: Usable. The GPU inventory could not be read, so this is unverified; Control Center keeps delivering GPU workloads.'],
    [{ usable: false, reason: 'gpu_none_allocatable', allocatable: 0 }, 'GPU apps: Not usable · 0 allocatable. No GPU is allocatable: the GPU device plugin has not registered any yet, or has marked them all unhealthy.'],
    [{ usable: true }, 'GPU apps: Usable.'],
  ]
  for (const [status, text] of cases) {
    runtime.gpu_status = status
    await refresh()
    await expect(gpus).toContainText(text)
  }
  runtime.gpu_support = { state: 'offered', smoke: 'skipped', smoke_at: '2026-12-22T11:08:57Z' }
  await refresh()
  await expect(gpus).toContainText('Last GPU smoke test: did not run ·')
  // An old report says so, as the inventory does.
  runtime.fresh = false
  await refresh()
  await expect(gpus).toContainText('GPU apps: Usable · stale.')
  runtime.fresh = true
  runtime.gpu_support = undefined
  runtime.gpu_status = undefined
  await refresh()
  await expect(gpus).not.toContainText('GPU apps:')
  await expect(gpus).not.toContainText('Last GPU smoke test')
})

for (const admin of [false, true]) test(`${admin ? 'administrator' : 'owner'} machine list shows NVIDIA drivers and unsupported ones`, async ({ page }, info) => {
  const state = await setup(page, admin, 'observed', false, false)
  const row = page.getByRole('row').filter({ hasText: 'worker-status' })
  await expect(row.getByText('Runtime reporting', { exact: true })).toBeVisible()
  await expect(row).not.toContainText('NVIDIA driver')
  const sandbox = { gvisor: 'release-20261207.2', driver_supported: false, supported_drivers: ['620.70.06', '620.70.10'], installed: 'release-20261207.2' }
  const cases: [typeof state.gpu, string][] = [
    [{ gpu_driver_version: '580.196.07', gpu_sandbox: { gvisor: 'release-20261207.2', driver_supported: true }, gpu_status: { usable: true } }, 'NVIDIA driver 580.196.07'],
    // The next host update installs a gVisor release without this driver.
    [{ gpu_driver_version: '620.73.04', gpu_sandbox: { ...sandbox, installed: 'release-20261101.0' }, gpu_status: { usable: true } }, 'NVIDIA driver 620.73.04, not supported by gVisor release-20261207.2'],
    [{ gpu_driver_version: '620.73.04', gpu_sandbox: sandbox, gpu_status: { usable: false, reason: 'gpu_check_failed' } }, 'NVIDIA driver 620.73.04, not supported by gVisor release-20261207.2'],
    // Nothing on this host needs gVisor to support the driver.
    [{ gpu_driver_version: '620.73.04', gpu_sandbox: sandbox, gpu_status: { usable: false, reason: 'gpu_support_off' } }, 'NVIDIA driver 620.73.04'],
  ]
  for (const [gpu, text] of cases) {
    state.gpu = gpu
    await page.reload()
    const shown = row.getByText(text, { exact: true })
    await expect(shown).toBeVisible()
    // The table must not cut the text off.
    expect(await shown.evaluate(e => e.getBoundingClientRect().right <= e.closest('.table-scroll')!.getBoundingClientRect().right)).toBe(true)
    if (gpu.gpu_status?.reason === 'gpu_check_failed') await page.screenshot({ path: info.outputPath('gpu-driver-list.png'), fullPage: true })
  }
})

test('machine status shows the GPUs the machine reports', async ({ page }) => {
  const state = await setup(page, false, 'observed', false, false)
  const runtime = state.view.components[0]
  runtime.gpu_sandbox = { gvisor: 'release-20261207.2', driver_supported: true, installed: 'release-20261207.2' }
  runtime.gpus = { driver_version: '550.54.15', omitted: 0, devices: [
    { pci_address: '0000:41:00.0', device_id: '2330', kernel_driver: 'nvidia', model: 'NVIDIA H100 80GB HBM3', uuid: 'GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0' },
    { pci_address: '0000:42:00.0', device_id: '2684', kernel_driver: 'vfio-pci' },
    { pci_address: '0000:43:00.0', device_id: '2684' },
  ] }
  await openRuntimeStatus(page, false)
  const gpus = page.getByRole('region', { name: 'GPUs' })
  await expect(gpus).toContainText('GPUs: 3 NVIDIA GPUs · driver 550.54.15. Reported by the machine, not measured.')
  await expect(gpus).toContainText('gVisor driver support: gVisor release-20261207.2, which this Control Center installs, supports NVIDIA driver 550.54.15.')
  await expect(gpus).not.toContainText('still runs')
  const rows = gpus.getByRole('row')
  await expect(rows.nth(1)).toHaveText(/NVIDIA H100 80GB HBM3.*GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0.*0000:41:00\.0.*NVIDIA/)
  await expect(rows.nth(2)).toHaveText(/Unnamed NVIDIA device 10de:2684.*0000:42:00\.0.*vfio-pci \(not the NVIDIA driver\)/)
  await expect(rows.nth(3)).toHaveText(/0000:43:00\.0.*None bound/)

  type GPUState = MachineObservation['components'][number]['gpus']
  const many = Array.from({ length: 16 }, (_, i) => ({ pci_address: `0000:${(0x50 + i).toString(16)}:00.0`, device_id: '2330', kernel_driver: 'nvidia' }))
  const refresh = () => page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  const cases: [GPUState, string][] = [
    [{ error: 'pci_unavailable', devices: [] }, 'GPUs: Detection failed: PCI devices could not be read.'],
    [{ devices: null }, 'GPUs: None detected.'],
    [{ devices: [{ pci_address: '0000:41:00.0', device_id: '2330' }] }, 'GPUs: 1 NVIDIA GPU · NVIDIA driver not loaded.'],
    [{ devices: many, omitted: 2 }, 'GPUs: 18 NVIDIA GPUs · driver version unknown.'],
  ]
  runtime.gpu_sandbox = { gvisor: 'release-20261207.2', driver_supported: false, supported_drivers: ['620.70.06', '620.70.10'], installed: 'release-20261101.0' }
  for (const [gpuState, text] of cases) {
    runtime.gpus = gpuState
    await refresh()
    await expect(gpus).toContainText(text)
  }
  await expect(gpus).toContainText('2 more not listed.')
  // Without a driver version there is nothing to compare.
  await expect(gpus).not.toContainText('gVisor driver support')
  runtime.gpus = { driver_version: '620.73.04', devices: [{ pci_address: '0000:41:00.0', device_id: '2520', kernel_driver: 'nvidia' }] }
  await refresh()
  await expect(gpus).toContainText('gVisor driver support: gVisor release-20261207.2, which this Control Center installs, does not support NVIDIA driver 620.73.04. It accepts only listed driver versions. Supported 620 drivers: 620.70.06, 620.70.10. This machine still runs gVisor release-20261101.0, which was not checked.')
  runtime.gpus = { driver_version: '575.57.08', devices: runtime.gpus.devices }
  runtime.gpu_sandbox = { ...runtime.gpu_sandbox, supported_drivers: ['570.195.03', '580.196.11'] }
  await refresh()
  await expect(gpus).toContainText('It accepts only listed driver versions. It supports no 575 driver; the newest it supports in each branch: 570.195.03, 580.196.11.')
  runtime.gpus = { devices: many, omitted: 2 }
  await refresh()
  await expect(gpus.getByRole('row')).toHaveCount(17)

  runtime.fresh = false
  await refresh()
  await expect(gpus).toContainText('GPUs: 18 NVIDIA GPUs · driver version unknown · stale.')
  runtime.fresh = true
  runtime.clock_uncertain = true
  await refresh()
  await expect(gpus).toContainText('GPUs: 18 NVIDIA GPUs · driver version unknown · clock uncertain.')
  runtime.clock_uncertain = false
  runtime.gpus = undefined
  await refresh()
  await expect(gpus).toContainText('GPUs: Not reported.')
  await expect(gpus.getByRole('table')).toHaveCount(0)
})
