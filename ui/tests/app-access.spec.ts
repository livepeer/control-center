import { mockSecrets, secretsURL } from './secrets-fixture'
import { test, expect } from './fixtures'
import type { Page, Route } from '@playwright/test'

const user = '11111111-1111-4111-8111-111111111111'
const address = '0x1111111111111111111111111111111111111111'
const node = 'grgrgrgrgrgrgaaaaaaaaaaaaa'
const request = 'auth-request-1'
const expires = Math.floor(Date.now() / 1000) + 3600
const session = {
  access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ sub: user, exp: expires })).toString('base64url')}.fixture`,
  refresh_token: 'fixture-refresh', token_type: 'bearer', expires_at: expires, expires_in: 3600,
  user: { id: user, email: 'owner@example.invalid', aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-06T00:00:00Z' },
}
const details = { authorization_id: request, redirect_uri: 'https://grafana.test/login/generic_oauth', scope: 'openid email',
  client: { id: 'client-1', name: 'Grafana', uri: '', logo_uri: '' }, user: { id: user, email: session.user.email } }
const cors = { 'Access-Control-Allow-Origin': '*' }
const assistant = { url: 'https://controlcenter-api.livepeer.live/mcp', client_id: '0a1b2c3d-assistants', telemetry_enabled: true }

// consent opens the page another app sends a person to. answers gives the
// sign-in service's reply to each request about it; calls records them.
async function consent(page: Page, answers: { details?: object; decision?: (action: string) => object; signedIn?: boolean; assistant?: typeof assistant }, path = `/oauth/consent?authorization_id=${request}`) {
  const calls: string[] = []
  if (answers.signedIn !== false) await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', (route: Route) => {
    const url = new URL(route.request().url()), method = route.request().method()
    if (url.pathname === `/auth/v1/oauth/authorizations/${request}` && method === 'GET') {
      calls.push('details')
      expect(route.request().headers().authorization).toBe(`Bearer ${session.access_token}`)
      return route.fulfill({ json: answers.details ?? details, headers: cors })
    }
    if (url.pathname === `/auth/v1/oauth/authorizations/${request}/consent` && method === 'POST') {
      const action = route.request().postDataJSON().action as string
      calls.push(action)
      return route.fulfill({ json: answers.decision?.(action) ?? { redirect_url: `https://grafana.test/login/generic_oauth?${action === 'approve' ? 'code=granted&state=s1' : 'error=access_denied&state=s1'}` }, headers: cors })
    }
    if (url.pathname === '/auth/v1/token' && method === 'POST') { calls.push('password'); return route.fulfill({ json: session, headers: cors }) }
    return route.fulfill({ json: session.user, headers: cors })
  })
  await page.route('https://grafana.test/**', route => route.fulfill({ contentType: 'text/html', body: '<title>Grafana</title><h1>Back in Grafana</h1>' }))
  await page.route('**/api/**', route => new URL(route.request().url()).pathname === '/api/config'
    ? route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture', assistant: answers.assistant } })
    : route.fulfill({ status: 404, json: { error: 'Unexpected request' } }))
  await page.goto(path)
  return calls
}

test('another app asks before it signs the person in, and they are sent on when they allow it', async ({ page }) => {
  const calls = await consent(page, {})
  await expect(page.getByRole('heading', { name: 'Sign in to Grafana?' })).toBeVisible()
  await expect(page.getByText('with your Control Center account, owner@example.invalid.')).toBeVisible()
  await expect(page.getByText('It will see your email address. It can read the metrics and logs of your orchestrators.')).toBeVisible()
  await expect(page.getByText('You will go back to grafana.test.')).toBeVisible()
  // Nothing is decided by opening the page.
  expect(calls).toEqual(['details'])
  await page.getByRole('button', { name: 'Allow' }).click()
  await expect(page).toHaveURL('https://grafana.test/login/generic_oauth?code=granted&state=s1')
  expect(calls).toEqual(['details', 'approve'])
})

test('cancelling tells the sign-in service and sends the person back to the app', async ({ page }) => {
  const calls = await consent(page, {})
  await page.getByRole('button', { name: 'Cancel' }).click()
  await expect(page).toHaveURL('https://grafana.test/login/generic_oauth?error=access_denied&state=s1')
  expect(calls).toEqual(['details', 'deny'])
})

test('someone who has already agreed is sent straight on', async ({ page }) => {
  const calls = await consent(page, { details: { redirect_url: 'https://grafana.test/login/generic_oauth?code=again&state=s2' } })
  await expect(page).toHaveURL('https://grafana.test/login/generic_oauth?code=again&state=s2')
  expect(calls).toEqual(['details'])
})

test('the console will not follow the sign-in service to anything but a web address', async ({ page }) => {
  for (const redirect_url of ['javascript:document.title="owned"', 'data:text/html,<h1>owned</h1>', 'http://grafana.test/plain', 'not a url']) {
    for (const [button, action] of [['Allow', 'approve'], ['Cancel', 'deny']]) {
      const calls = await consent(page, { decision: () => ({ redirect_url }) })
      await page.getByRole('button', { name: button }).click()
      // The request is over: the page says why and offers a way on, with no dead buttons left.
      await expect(page.getByRole('heading', { name: 'Sign-in stopped.' })).toBeVisible()
      await expect(page.getByRole('alert')).toContainText('an address this console will not open')
      await expect(page.getByRole('link', { name: 'Open Control Center' })).toBeVisible()
      await expect(page.getByRole('button')).toHaveCount(0)
      expect(new URL(page.url()).pathname).toBe('/oauth/consent')
      await expect(page).not.toHaveTitle('owned')
      expect(calls).toEqual(['details', action])
      await page.unrouteAll()
    }
  }
})

test('the page says everything the app asks to learn, and refuses what it cannot explain', async ({ page }) => {
  for (const [scope, shown] of [
    ['openid', 'owner@example.invalid. It can read'],
    ['', 'It will see your email address. It can read'],
    ['openid email profile', 'It will see your email address and your name and picture. It can read'],
    ['openid profile email phone', 'It will see your name and picture, your email address and your phone number. It can read'],
    ['email  email', 'It will see your email address. It can read'],
    ['email offline_access', 'It will see your email address. It can read'],
    ['offline_access', 'owner@example.invalid. It can read'],
  ]) {
    await consent(page, { details: { ...details, scope } })
    await expect(page.getByRole('heading', { name: 'Sign in to Grafana?' })).toBeVisible()
    await expect(page.getByText(shown)).toBeVisible()
    await page.unrouteAll()
  }
  // The last three are names every JavaScript object answers to.
  for (const scope of ['openid email admin', 'offline_access admin', 'openid EMAIL', 'OFFLINE_ACCESS', 'toString', 'email __proto__', 'constructor openid']) {
    const calls = await consent(page, { details: { ...details, scope } })
    await expect(page.getByRole('heading', { name: 'Sign-in stopped.' })).toBeVisible()
    await expect(page.getByRole('alert')).toContainText('asks for something this console cannot explain')
    await expect(page.getByRole('button', { name: 'Allow' })).toHaveCount(0)
    expect(calls).toEqual(['details'])
    await page.unrouteAll()
  }
})

test('an app that asks to be opened somewhere that is not a web address is refused before any question', async ({ page }) => {
  await consent(page, { details: { ...details, redirect_uri: 'javascript:alert(1)' } })
  await expect(page.getByRole('heading', { name: 'Sign-in stopped.' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Allow' })).toHaveCount(0)
})

test('a helper on this computer may receive the answer', async ({ page }) => {
  await consent(page, { details: { ...details, redirect_uri: 'http://127.0.0.1:38211/callback', client: { ...details.client, name: 'Assistant' } } })
  await expect(page.getByRole('heading', { name: 'Sign in to Assistant?' })).toBeVisible()
  await expect(page.getByText('You will go back to 127.0.0.1:38211.')).toBeVisible()
})

test('assistant consent shows app policy and telemetry permissions before approval', async ({ page }) => {
  const calls = await consent(page, { assistant, details: { ...details, client: { ...details.client, id: assistant.client_id, name: 'Control Center MCP' } } })
  await expect(page.getByText('see member email addresses', { exact: false })).toBeVisible()
  await expect(page.getByText('Denying an app can stop it on your machines.', { exact: false })).toBeVisible()
  await expect(page.getByText('fleet-wide access for administrators.', { exact: false })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Allow' })).toBeVisible()
  expect(calls).toEqual(['details'])
})

// A fresh page for each state: a sign-in saved for one visit stays for the page's later visits.
for (const signedIn of [true, false]) {
  test(`an incomplete or malformed link says so and asks the sign-in service nothing, signed ${signedIn ? 'in' : 'out'}`, async ({ page }) => {
    for (const path of ['/oauth/consent', '/oauth/consent?authorization_id=', '/oauth/consent?authorization_id=../../user', `/oauth/consent?authorization_id=${'a'.repeat(201)}`]) {
      const calls = await consent(page, { signedIn }, path)
      await expect(page.getByRole('heading', { name: 'Sign-in stopped.' })).toBeVisible()
      await expect(page.getByRole('alert')).toContainText('This sign-in link is incomplete')
      // Nobody is asked to sign in for a request that cannot be used.
      await expect(page.getByLabel('Password')).toHaveCount(0)
      expect(await page.evaluate(() => localStorage.getItem('sb-auth-auth-token') !== null)).toBe(signedIn)
      expect(calls).toEqual([])
      await page.unrouteAll()
    }
  })
}

test('a request the sign-in service does not know is reported, not approved', async ({ page }) => {
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => new URL(route.request().url()).pathname.includes('/oauth/authorizations/')
    ? route.fulfill({ status: 404, json: { code: 404, error_code: 'oauth_authorization_not_found', msg: 'authorization not found' }, headers: cors })
    : route.fulfill({ json: session.user, headers: cors }))
  await page.route('**/api/**', route => route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture' } }))
  await page.goto(`/oauth/consent?authorization_id=${request}`)
  await expect(page.getByRole('heading', { name: 'Sign-in stopped.' })).toBeVisible()
  await expect(page.getByRole('alert')).toContainText('authorization not found')
  await expect(page.getByRole('link', { name: 'Open Control Center' })).toHaveAttribute('href', '/')
})

test('a signed-out person signs in first and then sees the request', async ({ page }) => {
  const calls = await consent(page, { signedIn: false })
  await expect(page.getByText('Sign in to continue to the app that sent you here.')).toBeVisible()
  expect(calls).toEqual([])
  await page.getByLabel('Email address').fill('owner@example.invalid')
  await page.getByLabel('Password').fill('correct horse')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'Sign in to Grafana?' })).toBeVisible()
  expect(new URL(page.url()).search).toBe(`?authorization_id=${request}`)
  expect(calls).toEqual(['password', 'details'])
})

test('the console links to the orchestrator and machine dashboards in Grafana', async ({ page }) => {
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => route.fulfill({ json: session.user, headers: cors }))
  const machine = { node_id: node, hostname: 'worker-grafana', k3s_version: 'v1.37.2+k3s1', created_at: '2026-11-09T00:00:00Z', last_config_fetch_at: null, report_state: 'observed', terminal: false }
  await page.route('**/api/**', route => {
    switch (new URL(route.request().url()).pathname) {
      case '/api/config': return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture' } })
      case '/api/orchestrators': return route.fulfill({ json: { orchestrators: [{ address, display_name: 'Test orchestrator' }] } })
      case '/api/operator/config': return route.fulfill({ json: { public_api_url: 'https://controlcenter-api.livepeer.live/', secrets_url: secretsURL } })
      case '/api/bootstrap-token': return route.fulfill({ json: { token: 'header.payload.signature', expires_at: new Date(expires * 1000).toISOString() } })
      case '/api/machines': return route.fulfill({ json: { machines: [machine] } })
      case '/api/admin/overview': return route.fulfill({ json: { user_id: user, is_admin: false, administrators: [], machines: [] } })
      default: return route.fulfill({ status: 404, json: { error: 'Unexpected request' } })
    }
  })
  await mockSecrets(page)
  await page.goto('/')
  const fleet = page.getByRole('link', { name: 'Open in Grafana' })
  await expect(fleet).toHaveAttribute('href', `https://grafana.test/d/lp-fleet?var-orchestrator=${address}`)
  // A new tab that cannot reach back into the console.
  await expect(fleet).toHaveAttribute('target', '_blank')
  await expect(fleet).toHaveAttribute('rel', 'noopener noreferrer')
  await page.goto(`/orchestrators/${address}/machines/${node}/status`)
  await expect(page.getByRole('link', { name: 'Open in Grafana' })).toHaveAttribute('href', `https://grafana.test/d/lp-machine?var-orchestrator=${address}&var-node_id=${node}`)
})

// The orchestrator page of a member with one machine, with the operator
// settings the API returns.
async function orchestratorPage(page: Page, assistantConfig?: typeof assistant, administrator = false) {
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => route.fulfill({ json: session.user, headers: cors }))
  const machine = { node_id: node, hostname: 'worker-assistant', k3s_version: 'v1.37.2+k3s1', created_at: '2026-11-09T00:00:00Z', last_config_fetch_at: null, report_state: 'observed', terminal: false }
  await page.route('**/api/**', route => {
    switch (new URL(route.request().url()).pathname) {
      case '/api/config': return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture', assistant: assistantConfig } })
      case '/api/orchestrators': return route.fulfill({ json: { orchestrators: administrator ? [] : [{ address, display_name: 'Test orchestrator' }] } })
      case '/api/operator/config': return route.fulfill({ json: { public_api_url: 'https://controlcenter-api.livepeer.live/', secrets_url: secretsURL } })
      case '/api/bootstrap-token': return route.fulfill({ json: { token: 'header.payload.signature', expires_at: new Date(expires * 1000).toISOString() } })
      case '/api/machines': return route.fulfill({ json: { machines: [machine] } })
      case '/api/admin/overview': return route.fulfill({ json: { user_id: user, is_admin: administrator, administrators: [], machines: [] } })
      default: return route.fulfill({ status: 404, json: { error: 'Unexpected request' } })
    }
  })
  await mockSecrets(page)
  await page.goto('/')
  if (!administrator) await expect(page.getByRole('link', { name: 'Open in Grafana' })).toBeVisible()
}

test('the console tells a person how to connect an AI assistant', async ({ page }) => {
  await orchestratorPage(page, assistant)
  const panel = page.locator('details.assistant-panel')
  // Closed until the person asks.
  await expect(panel.getByText('OAuth client ID')).toBeHidden()
  await panel.getByText('Connect an AI assistant').click()
  await expect(panel.getByText('https://controlcenter-api.livepeer.live/mcp', { exact: true })).toBeVisible()
  await expect(panel.getByText('0a1b2c3d-assistants', { exact: true })).toBeVisible()
  await expect(panel.getByLabel('Claude Code command')).toHaveText(
    'claude mcp add --transport http --client-id 0a1b2c3d-assistants --callback-port 3118 livepeer-control-center https://controlcenter-api.livepeer.live/mcp')
  await expect(panel.getByLabel('Codex command')).toHaveText(
    `codex -c mcp_oauth_callback_port=3118 -c 'mcp_oauth_callback_url="http://127.0.0.1:3118/callback"' mcp add livepeer-control-center --url https://controlcenter-api.livepeer.live/mcp --oauth-client-id 0a1b2c3d-assistants`)
  expect(JSON.parse(await panel.getByLabel('Antigravity configuration').innerText())).toEqual({
    mcpServers: {
      'livepeer-control-center': {
        serverUrl: 'https://controlcenter-api.livepeer.live/mcp',
        oauth: { clientId: '0a1b2c3d-assistants' },
      },
    },
  })
  await expect(panel.getByText('Leave the secret blank.')).toBeVisible()
})

// The panel's heading is styled with the page, like the "Fleet metrics" one
// above it, and not by a stylesheet that arrives only once a chart is opened.
test('the assistant panel\'s heading is laid out before any chart is opened', async ({ page }) => {
  await orchestratorPage(page, assistant)
  for (const heading of [page.locator('details.assistant-panel > summary'), page.locator('summary', { hasText: 'Fleet metrics' })]) {
    await expect(heading).toHaveCSS('padding', '18px 22px')
    await expect(heading).toHaveCSS('font-size', '14px')
    await expect(heading).toHaveCSS('font-weight', '600')
    await expect(heading).toHaveCSS('cursor', 'pointer')
  }
})

// Everything in the panel has to be read to connect an assistant, so all of
// it is held to a size and a contrast that people with low vision can read.
for (const [name, width] of [['a desk', 1280], ['a phone', 390]] as const) {
  test(`the assistant panel can be read on ${name}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await orchestratorPage(page, assistant)
    const panel = page.locator('details.assistant-panel')
    await panel.getByText('Connect an AI assistant').click()
    await expect(panel.getByText('Leave the secret blank.')).toBeVisible()
    const texts = await panel.evaluate(root => {
      const parts = (color: string) => (color.match(/[\d.]+/g) || []).map(Number)
      const channel = (value: number) => value / 255 <= 0.03928 ? value / 255 / 12.92 : ((value / 255 + 0.055) / 1.055) ** 2.4
      const luminance = ([r, g, b]: number[]) => 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
      // The colour behind an element is the nearest one painted solid under it.
      const behind = (element: Element | null) => {
        for (; element; element = element.parentElement) {
          const [r, g, b, alpha = 1] = parts(getComputedStyle(element).backgroundColor)
          if (alpha === 1) return [r, g, b]
        }
        return [255, 255, 255]
      }
      const found: { text: string; size: number; contrast: number }[] = []
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        const text = (node.textContent || '').trim(), element = node.parentElement
        if (!text || !element) continue
        const style = getComputedStyle(element)
        const [light, dark] = [luminance(parts(style.color)), luminance(behind(element))].sort((a, b) => b - a)
        found.push({ text: text.slice(0, 48), size: parseFloat(style.fontSize), contrast: (light + 0.05) / (dark + 0.05) })
      }
      return found
    })
    // The summary, introduction, address and client ID, and the setup instructions.
    expect(texts.length).toBeGreaterThanOrEqual(13)
    for (const { text, size, contrast } of texts) {
      expect.soft(contrast, `contrast of "${text}"`).toBeGreaterThanOrEqual(4.5)
      expect.soft(size, `size of "${text}"`).toBeGreaterThanOrEqual(10)
    }
  })
}

test('the console offers no AI assistant when the API names no client', async ({ page }) => {
  await orchestratorPage(page)
  await expect(page.locator('details.assistant-panel')).toHaveCount(0)
})

test('an administrator without memberships can connect an assistant', async ({ page }) => {
  await orchestratorPage(page, assistant, true)
  const panel = page.locator('details.assistant-panel')
  await panel.getByText('Connect an AI assistant').click()
  await expect(panel.getByText(assistant.url, { exact: true })).toBeVisible()
})

test('assistant setup reflects a telemetry opt-out', async ({ page }) => {
  await orchestratorPage(page, { ...assistant, telemetry_enabled: false })
  const panel = page.locator('details.assistant-panel')
  await panel.getByText('Connect an AI assistant').click()
  await expect(panel.getByText('Use one sign-in to check machine status and manage app policy.')).toBeVisible()
  await expect(panel.getByText('query metrics and logs', { exact: false })).toHaveCount(0)
})
