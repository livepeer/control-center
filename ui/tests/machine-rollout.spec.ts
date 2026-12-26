import type { Page } from '@playwright/test'
import { test, expect } from './fixtures'
import { mockSecrets, secretsURL } from './secrets-fixture'

const user = '11111111-1111-4111-8111-111111111111'
const address = '0x1111111111111111111111111111111111111111'
const expires = Math.floor(Date.now() / 1000) + 3600
const session = {
  access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ sub: user, exp: expires })).toString('base64url')}.fixture`,
  refresh_token: 'fixture-refresh', token_type: 'bearer', expires_at: expires, expires_in: 3600,
  user: { id: user, email: 'admin@example.invalid', aud: 'authenticated', role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-06T00:00:00Z' },
}
type Fixture = { hostname: string; state: string; reason?: string; since?: string; offline?: boolean }

// The administration page over an API that keeps the machines' update states.
async function open(page: Page, machines: Fixture[], mode = 'staged') {
  const fleet = { machines, mode, revision: 'revision-b', posted: [] as { action: string; body: { revision: string; node_ids?: string[] } }[] }
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => route.fulfill({ json: session.user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname
    const action = /^\/api\/admin\/rollout\/(admit|pause|resume)$/.exec(path)?.[1]
    if (action) {
      const body = route.request().postDataJSON()
      fleet.posted.push({ action, body })
      if (body.revision !== fleet.revision) return route.fulfill({ status: 409, json: { error: 'Control Center runs another release now. Refresh before retrying.', code: 'rollout_changed' } })
      for (const machine of fleet.machines) {
        if (action === 'admit' && body.node_ids.includes(`node-${machine.hostname}`)) machine.state = 'admitted'
        if (action === 'pause' && machine.state === 'admitted') machine.state = 'paused'
        else if (action === 'resume' && machine.state === 'paused') machine.state = 'admitted'
      }
      return route.fulfill({ status: 202, json: { node_ids: [] } })
    }
    switch (path) {
      case '/api/config': return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture' } })
      case '/api/orchestrators': return route.fulfill({ json: { orchestrators: [] } })
      case '/api/operator/config': return route.fulfill({ json: { public_api_url: 'https://controlcenter-api.livepeer.live/', mode: 'offchain', secrets_url: secretsURL } })
      case '/api/admin/apps': return route.fulfill({ json: { apps: [] } })
      case '/api/admin/overview': return route.fulfill({ json: { user_id: user, is_admin: true, administrators: [], rollout: { mode: fleet.mode, revision: fleet.revision },
        machines: fleet.machines.map(({ hostname, state, reason, since, offline }, i) => ({ node_id: `node-${hostname}`, hostname, orchestrator_address: address, k3s_version: 'v1.37.4+k3s1', created_at: `2026-11-${String(28 - i).padStart(2, '0')}T00:00:00Z`, last_config_fetch_at: null, report_state: offline ? 'stale' : 'observed', terminal: false, update: { state, reason, since } })) } })
      default: return route.fulfill({ status: 404, json: { error: 'Unexpected request' } })
    }
  })
  await mockSecrets(page)
  await page.goto('/#machine-fleet')
  await expect(page.getByRole('heading', { name: 'Machine fleet' })).toBeVisible()
  return fleet
}

const waiting = (...hostnames: string[]) => hostnames.map(hostname => ({ hostname, state: 'waiting' }))
const refresh = (page: Page) => page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
const row = (page: Page, hostname: string) => page.getByRole('row').filter({ hasText: hostname })

test('an administrator updates chosen machines first and then a group', async ({ page }) => {
  const fleet = await open(page, waiting('delta', 'charlie', 'bravo', 'alpha'))
  const update = page.getByRole('button', { name: /^Update selected/ })
  await expect(update).toBeDisabled()
  await page.getByLabel('Select charlie').check()
  await update.click()
  await expect(page.getByText('1 machine will drain and update.')).toBeVisible()
  expect(fleet.posted).toEqual([{ action: 'admit', body: { revision: 'revision-b', node_ids: ['node-charlie'] } }])
  await expect(row(page, 'charlie').getByText('Admitted')).toBeVisible()
  await expect(page.getByLabel('Select charlie')).toHaveCount(0)
  await expect(update).toBeDisabled()

  fleet.machines.find(machine => machine.hostname === 'charlie')!.state = 'current'
  await refresh(page)
  await expect(row(page, 'charlie').getByText('Up to date')).toBeVisible()
  // The machines that were enrolled first come first.
  await page.getByLabel('Machines in the next group').fill('2')
  await page.getByRole('button', { name: 'Update next' }).click()
  await expect.poll(() => fleet.posted.at(-1)).toEqual({ action: 'admit', body: { revision: 'revision-b', node_ids: ['node-alpha', 'node-bravo'] } })
})

test('pause takes back admitted machines and blocks new ones until resume', async ({ page }) => {
  await open(page, [{ hostname: 'alpha', state: 'updating', reason: 'drain_pending', since: '2026-12-26T09:00:00Z' }, { hostname: 'bravo', state: 'admitted' }, ...waiting('charlie')])
  await expect(row(page, 'alpha').getByText(/Draining since /)).toBeVisible()
  await page.getByRole('button', { name: 'Pause' }).click()
  await expect(row(page, 'bravo').getByText('Paused')).toBeVisible()
  await expect(row(page, 'alpha').getByText('Updating')).toBeVisible()
  await page.getByLabel('Select charlie').check()
  await expect(page.getByRole('button', { name: /^Update selected/ })).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Update next' })).toBeDisabled()
  await page.getByRole('button', { name: 'Resume' }).click()
  await expect(row(page, 'bravo').getByText('Admitted')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Pause' })).toBeEnabled()
})

test('a group leaves out machines that do not report, but they can be chosen', async ({ page }) => {
  const fleet = await open(page, [...waiting('alpha'), { hostname: 'bravo', state: 'waiting', offline: true }])
  await expect(page.getByText('1 machine waiting did not report recently.')).toBeVisible()
  await page.getByLabel('Select every waiting machine').check()
  await expect(page.getByLabel('Select bravo')).toBeChecked()
  await page.getByLabel('Select bravo').uncheck()
  await expect(page.getByLabel('Select every waiting machine')).not.toBeChecked()
  await page.getByRole('button', { name: 'Update next' }).click()
  await expect.poll(() => fleet.posted.at(-1)?.body.node_ids).toEqual(['node-alpha'])
})

test('a page from before a deployment changes nothing', async ({ page }) => {
  const fleet = await open(page, waiting('alpha'))
  await page.getByLabel('Select alpha').check()
  // The deployment happens between two refreshes.
  await page.route('**/api/admin/overview', () => {})
  fleet.revision = 'revision-c'
  await page.getByRole('button', { name: /^Update selected/ }).click()
  await expect(page.getByRole('alert')).toContainText('Control Center runs another release now.')
  expect(fleet.machines[0].state).toBe('waiting')
})

test('a finished rollout offers no actions, and automatic updates show only the state', async ({ page }) => {
  const fleet = await open(page, [{ hostname: 'alpha', state: 'current' }])
  await expect(page.getByText('Every machine runs this release.')).toBeVisible()
  await expect(page.getByRole('button', { name: /^Update|^Pause|^Resume/ })).toHaveCount(0)
  fleet.mode = 'automatic'
  fleet.machines[0].state = 'updating'
  await refresh(page)
  await expect(page.getByRole('heading', { name: 'Machine updates' })).toHaveCount(0)
  await expect(row(page, 'alpha').getByText('Updating')).toBeVisible()
  await expect(page.getByRole('checkbox')).toHaveCount(0)
})
