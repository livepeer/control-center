import type { Page } from '@playwright/test'
import { test, expect } from './fixtures'
import { mockSecrets, secretsURL } from './secrets-fixture'
import { uiOrigin } from './ui-origin'

const user = '11111111-1111-4111-8111-111111111111'
const alpha = '0x1111111111111111111111111111111111111111'
const beta = '0x2222222222222222222222222222222222222222'
const expires = Math.floor(Date.now() / 1000) + 3600
const session = {
  access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ sub: user, exp: expires })).toString('base64url')}.fixture`,
  refresh_token: 'fixture-refresh', token_type: 'bearer', expires_at: expires, expires_in: 3600,
  user: { id: user, email: 'owner@example.invalid', aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-06T00:00:00Z' },
}
const machine = { node_id: 'grgrgrgrgrgrgaaaaaaaaaaaaa', hostname: 'worker-sections', k3s_version: 'v1.37.4+k3s1', created_at: '2026-11-09T00:00:00Z', last_config_fetch_at: null, report_state: 'observed', terminal: false }

// Every main area of the page for an administrator who has two orchestrators.
async function open(page: Page, path: string, signedIn = true, machines = [machine]) {
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: uiOrigin })
  if (signedIn) await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => {
    const url = new URL(route.request().url())
    const headers = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*' }
    if (route.request().method() === 'OPTIONS') return route.fulfill({ status: 204, headers })
    if (url.pathname.endsWith('/authorize')) return route.fulfill({ status: 302, headers: { ...headers, Location: `${uiOrigin}/auth/callback?code=fixture-code` } })
    return route.fulfill({ json: url.pathname.endsWith('/token') ? session : session.user, headers })
  })
  await page.route('**/api/**', route => {
    switch (new URL(route.request().url()).pathname) {
      case '/api/config': return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture', mcp: { url: 'https://api.example/mcp', client_id: 'client', telemetry_enabled: true } } })
      case '/api/orchestrators': return route.fulfill({ json: { orchestrators: [{ address: alpha, display_name: 'Alpha' }, { address: beta, display_name: 'Beta' }] } })
      case '/api/operator/config': return route.fulfill({ json: { public_api_url: 'https://controlcenter-api.livepeer.live/', mode: 'offchain', secrets_url: secretsURL } })
      case '/api/bootstrap-token': return route.fulfill({ json: { token: 'header.payload.signature', expires_at: new Date(expires * 1000).toISOString() } })
      case '/api/machines': return route.fulfill({ json: { machines } })
      case `/api/orchestrators/${alpha}/members`: return route.fulfill({ json: { members: [{ user_id: user, email: session.user.email }] } })
      case '/api/admin/overview': return route.fulfill({ json: { user_id: user, is_admin: true, administrators: [], machines: [{ ...machine, orchestrator_address: alpha }] } })
      case '/api/admin/apps': return route.fulfill({ json: { apps: [] } })
      default: return route.fulfill({ status: 404, json: { error: 'Unexpected request' } })
    }
  })
  await mockSecrets(page)
  await page.goto(path)
}

const areas = [
  { id: 'connect', heading: 'One command. You’re connected.', label: 'Connect a machine' },
  { id: 'machines', heading: /^Your machines/, label: 'Your machines' },
  { id: 'secrets', heading: 'Secrets and app access', label: 'Secrets and app access' },
  { id: 'administration-title', heading: 'Administration', label: 'Administration' },
  { id: 'catalog-title', heading: 'App catalog', label: 'App catalog' },
  { id: 'machine-fleet', heading: 'Machine fleet', label: 'Machine fleet' },
]
const panels = [
  { id: 'members', label: 'Members' },
  { id: 'fleet-metrics', label: 'Fleet metrics' },
  { id: 'mcp', label: 'Connect to MCP' },
]

for (const { id, heading } of areas) test(`#${id} opens the page at that section, also after a reload`, async ({ page }) => {
  await open(page, `/#${id}`)
  const target = page.getByRole('heading', { name: heading })
  await expect(target).toBeFocused()
  await expect(target).toBeInViewport()
  await page.reload()
  await expect(target).toBeFocused()
  await expect(target).toBeInViewport()
})

for (const { id } of panels) test(`#${id} opens the collapsed section`, async ({ page }) => {
  await open(page, `/#${id}`)
  const panel = page.locator(`details#${id}`)
  await expect(panel).toHaveAttribute('open', '')
  await expect(panel.locator('summary')).toBeFocused()
  await expect(panel.locator('summary')).toBeInViewport()
  // Nothing else opens.
  await expect(page.locator('details[open]')).toHaveCount(1)
})

test('each area has one link, which the keyboard can copy and follow', async ({ page }) => {
  await open(page, '/')
  await expect(page.getByRole('heading', { name: 'Machine fleet' })).toBeVisible()
  await expect(page.locator('details#fleet-metrics')).toBeVisible()
  const links = page.getByRole('link', { name: /^Copy link to / })
  await expect(links).toHaveCount(areas.length + panels.length)
  for (const { id, label } of [...areas, ...panels]) {
    await expect(page.locator(`[id="${id}"]`)).toHaveCount(1)
    await expect(page.getByRole('link', { name: `Copy link to ${label}`, exact: true })).toHaveAttribute('href', `#${id}`)
  }

  // Tab goes from the panel's heading to its link. Enter copies it and opens
  // the panel that it names.
  const panel = page.locator('details#mcp')
  await panel.locator('summary').focus()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', { name: 'Copy link to Connect to MCP' })).toBeFocused()
  await expect(panel).not.toHaveAttribute('open')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL('/#mcp')
  await expect(panel).toHaveAttribute('open', '')
  await expect(panel.getByRole('link', { name: 'Link copied' })).toBeVisible()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(`${uiOrigin}/#mcp`)
})

test('a panel link opens its panel each time, and never closes it', async ({ page }) => {
  await open(page, '/#mcp')
  const panel = page.locator('details#mcp'), summary = panel.locator('summary')
  const link = panel.getByRole('link')
  await expect(panel).toHaveAttribute('open', '')
  await link.click()
  await expect(link).toHaveAccessibleName('Link copied')
  await expect(panel).toHaveAttribute('open', '')
  // The URL already has the fragment.
  await panel.getByText('Connect to MCP').click()
  await expect(panel).not.toHaveAttribute('open')
  await link.click()
  await expect(panel).toHaveAttribute('open', '')
  await expect(summary).toBeFocused()
})

test('a panel is announced by its name alone', async ({ page }) => {
  await open(page, '/')
  await expect(page.locator('details#fleet-metrics')).toBeVisible()
  for (const { id, label } of panels) await expect(page.locator(`details#${id} > summary`)).toHaveAccessibleName(label)
})

test('back and forward follow the fragment', async ({ page }) => {
  await open(page, '/')
  const panel = page.locator('details#mcp')
  await panel.getByRole('link').click()
  await expect(panel).toHaveAttribute('open', '')
  await page.goBack()
  await expect(page).toHaveURL('/')
  await panel.getByText('Connect to MCP').click()
  await expect(panel).not.toHaveAttribute('open')
  await page.goForward()
  await expect(panel).toHaveAttribute('open', '')
})

test('without machines, the page links to the section that connects one', async ({ page }) => {
  await open(page, '/', true, [])
  await page.getByRole('link', { name: 'Ready when you are' }).click()
  await expect(page).toHaveURL('/#connect')
  await expect(page.getByRole('heading', { name: 'One command. You’re connected.' })).toBeFocused()
})

test('a section that appears late does not take the focus from what the person does', async ({ page }) => {
  await page.clock.install()
  const machines: typeof machine[] = []
  await open(page, '/#fleet-metrics', true, machines)
  const email = page.getByLabel('Existing account email')
  await email.click()
  await page.keyboard.type('someone@')
  machines.push(machine)
  await page.clock.fastForward(5000)
  await expect(page.locator('details#fleet-metrics')).toBeVisible()
  await page.keyboard.type('example.com')
  await expect(email).toHaveValue('someone@example.com')
  await expect(email).toBeFocused()
  await expect(page.locator('details[open]')).toHaveCount(0)
})

test('a section that appears late is still opened for a person who waits', async ({ page }) => {
  await page.clock.install()
  const machines: typeof machine[] = []
  await open(page, '/#fleet-metrics', true, machines)
  await expect(page.getByText('Your first machine starts here.')).toBeVisible()
  machines.push(machine)
  await page.clock.fastForward(5000)
  await expect(page.locator('details#fleet-metrics')).toHaveAttribute('open', '')
})

test('a link to another person\'s orchestrator does not go to a section of one\'s own', async ({ page }) => {
  await open(page, '/?orchestrator_address=0x3333333333333333333333333333333333333333#machines')
  await expect(page.getByText('worker-sections').first()).toBeVisible()
  await expect(page.getByRole('combobox', { name: 'Orchestrator' })).toHaveValue(alpha)
  await expect(page.getByRole('heading', { name: 'Your machines', level: 2 })).not.toBeFocused()
  expect(await page.evaluate(() => window.scrollY)).toBe(0)
})

for (const { id, heading } of areas.slice(3)) test(`#${id} does not depend on the orchestrator in the link`, async ({ page }) => {
  await open(page, `/?orchestrator_address=0x3333333333333333333333333333333333333333#${id}`)
  await expect(page.getByText('worker-sections').first()).toBeVisible()
  await expect(page.getByRole('heading', { name: heading })).toBeFocused()
})

test('switching windows while the page loads keeps the link', async ({ page }) => {
  await page.clock.install()
  const machines: typeof machine[] = []
  await open(page, '/#fleet-metrics', true, machines)
  await expect(page.getByText('Your first machine starts here.')).toBeVisible()
  for (const key of ['Alt', 'Control', 'Meta', 'Shift']) await page.keyboard.press(key)
  machines.push(machine)
  await page.clock.fastForward(5000)
  await expect(page.locator('details#fleet-metrics')).toHaveAttribute('open', '')
})

test('a link copied next to an invitation leads to the console', async ({ page }) => {
  await open(page, '/invite')
  await page.getByRole('link', { name: 'Copy link to Connect to MCP' }).click()
  await expect(page.locator('details#mcp').getByRole('link')).toHaveAccessibleName('Link copied')
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(`${uiOrigin}/#mcp`)
})

test('selecting another orchestrator does not go back to the linked section', async ({ page }) => {
  await open(page, `/?orchestrator_address=${alpha}#machines`)
  const machines = page.getByRole('heading', { name: 'Your machines', level: 2 })
  await expect(machines).toBeFocused()
  const picker = page.getByRole('combobox', { name: 'Orchestrator' })
  await picker.focus()
  await picker.selectOption(beta)
  await expect(page).toHaveURL('/#machines')
  await expect(page.getByText('worker-sections').first()).toBeVisible()
  await expect(picker).toBeFocused()
})

for (const method of ['password', 'google']) test(`a section link survives ${method} sign-in`, async ({ page }) => {
  await open(page, '/#mcp', false)
  if (method === 'google') await page.getByRole('button', { name: 'Continue with Google' }).click()
  else {
    await page.getByLabel('Email address').fill('owner@example.invalid')
    await page.getByLabel('Password').fill('test-password')
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  }
  const panel = page.locator('details#mcp')
  await expect(panel).toHaveAttribute('open', '')
  await expect(panel.locator('summary')).toBeFocused()
  await expect(page).toHaveURL('/#mcp')
  if (method === 'google') return
  // The same tab, without a reload.
  await page.getByRole('button', { name: 'Sign out' }).click()
  await page.getByLabel('Email address').fill('owner@example.invalid')
  await page.getByLabel('Password').fill('test-password')
  await page.keyboard.press('Enter')
  await expect(panel).toHaveAttribute('open', '')
  await expect(panel.locator('summary')).toBeFocused()
})

for (const [old, id, heading] of [['connect-title', 'connect', 'One command. You’re connected.'], ['machines-title', 'machines', /^Your machines/]] as const) test(`#${old}, from before, still leads to its section`, async ({ page }) => {
  await open(page, `/?orchestrator_address=${alpha}#${old}`)
  await expect(page.getByRole('heading', { name: heading })).toBeFocused()
  await expect(page).toHaveURL(`/?orchestrator_address=${alpha}#${id}`)
  await page.evaluate(() => { window.location.hash = 'mcp' })
  await expect(page.locator('details#mcp')).toHaveAttribute('open', '')
  await page.evaluate(hash => { window.location.hash = hash }, old)
  await expect(page.getByRole('heading', { name: heading })).toBeFocused()
  await expect(page).toHaveURL(`/?orchestrator_address=${alpha}#${id}`)
})

test('a fragment from before survives google sign-in', async ({ page }) => {
  await open(page, '/#connect-title', false)
  await page.getByRole('button', { name: 'Continue with Google' }).click()
  await expect(page.getByRole('heading', { name: 'One command. You’re connected.' })).toBeFocused()
  await expect(page).toHaveURL('/#connect')
})

test('sign-in keeps no other fragment', async ({ page }) => {
  await open(page, '/#unknown=value', false)
  await page.getByRole('button', { name: 'Continue with Google' }).click()
  await expect(page.getByRole('heading', { name: 'Your machines', level: 2 })).toBeVisible()
  await expect(page).toHaveURL('/')
})
