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
async function open(page: Page, path: string, signedIn = true) {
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
      case '/api/machines': return route.fulfill({ json: { machines: [machine] } })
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

test('a click on a panel link does not close the panel again', async ({ page }) => {
  await open(page, '/')
  const panel = page.locator('details#mcp')
  await panel.getByText('Connect to MCP').click()
  await expect(panel).toHaveAttribute('open', '')
  await panel.getByRole('link', { name: 'Copy link to Connect to MCP' }).click()
  await expect(panel).toHaveAttribute('open', '')
  await expect(page).toHaveURL('/#mcp')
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
})

test('sign-in keeps no other fragment', async ({ page }) => {
  await open(page, '/#unknown=value', false)
  await page.getByRole('button', { name: 'Continue with Google' }).click()
  await expect(page.getByRole('heading', { name: 'Your machines', level: 2 })).toBeVisible()
  await expect(page).toHaveURL('/')
})
