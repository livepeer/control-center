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
type Fixture = { hostname: string; state: string; reason?: string; since?: string; offline?: boolean; terminal?: boolean }

// The administration page over an API that keeps the machines' update states.
async function open(page: Page, machines: Fixture[], mode = 'staged') {
  const fleet = { machines, mode, revision: 'revision-b', checked: true, administrator: true, latency: 0, posted: [] as { action: string; body: { revision: string; node_ids?: string[] } }[] }
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => route.fulfill({ json: session.user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname
    const action = /^\/api\/admin\/rollout\/(admit|pause|resume)$/.exec(path)?.[1]
    if (action) {
      const body = route.request().postDataJSON()
      fleet.posted.push({ action, body })
      if (fleet.latency) await new Promise(resolve => setTimeout(resolve, fleet.latency))
      if (!fleet.administrator) return route.fulfill({ status: 403, json: { error: 'Administrator access is required.' } })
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
      case '/api/admin/overview': return route.fulfill({ json: { user_id: user, is_admin: fleet.administrator, administrators: [], rollout: { mode: fleet.mode, revision: fleet.revision, checked: fleet.checked },
        machines: fleet.machines.map(({ hostname, state, reason, since, offline, terminal }, i) => ({ node_id: `node-${hostname}`, hostname, orchestrator_address: address, k3s_version: 'v1.37.4+k3s1', created_at: `2026-11-${String(28 - i).padStart(2, '0')}T00:00:00Z`, last_config_fetch_at: null, report_state: offline ? 'stale' : 'observed', terminal: !!terminal, update: terminal ? undefined : { state, reason, since } })) } })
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

const update = (page: Page) => page.getByRole('button', { name: /^Update selected/ })
const admitted = (fleet: Awaited<ReturnType<typeof open>>) => fleet.posted.filter(post => post.action === 'admit').map(post => post.body.node_ids)

test('an administrator updates chosen machines first and then a group', async ({ page }) => {
  const fleet = await open(page, waiting('alpha', 'bravo', 'charlie', 'delta'))
  await expect(update(page)).toBeDisabled()
  await page.getByLabel('Select charlie').check()
  await update(page).click()
  const notice = page.getByText('1 machine will drain and update.')
  await expect(notice).toBeInViewport()
  expect(fleet.posted).toEqual([{ action: 'admit', body: { revision: 'revision-b', node_ids: ['node-charlie'] } }])
  await expect(row(page, 'charlie').getByText('Admitted')).toBeVisible()
  await expect(page.getByLabel('Select charlie')).toHaveCount(0)
  await expect(update(page)).toBeDisabled()

  fleet.machines[2].state = 'current'
  await refresh(page)
  await expect(row(page, 'charlie').getByText('Up to date')).toBeVisible()
  // A group is ticked in the list, from the top, before anything happens.
  await page.getByLabel('Machines to select').fill('2')
  await page.getByRole('button', { name: 'Select next' }).click()
  await expect(page.getByLabel('Select alpha')).toBeChecked()
  await expect(page.getByLabel('Select bravo')).toBeChecked()
  await expect(page.getByLabel('Select delta')).not.toBeChecked()
  expect(fleet.posted).toHaveLength(1)
  await update(page).click()
  await expect.poll(() => admitted(fleet).at(-1)).toEqual(['node-alpha', 'node-bravo'])
})

test('a second click updates and resumes nothing', async ({ page }) => {
  const fleet = await open(page, waiting('alpha', 'bravo', 'charlie', 'delta'))
  fleet.latency = 60
  await page.getByLabel('Machines to select').fill('2')
  const select = page.getByRole('button', { name: 'Select next' })
  await select.click(); await select.click()
  const twice = async (name: RegExp | string) => {
    // The mouse reaches only what is in view.
    await page.locator('.machine-rollout').evaluate(panel => panel.scrollIntoView({ block: 'center', behavior: 'instant' }))
    const box = (await page.getByRole('button', { name }).boundingBox())!
    for (let click = 0; click < 2; click++) {
      await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2)
      await page.waitForTimeout(250)
    }
  }
  await twice(/^Update selected/)
  await expect(row(page, 'bravo').getByText('Admitted')).toBeVisible()
  expect(admitted(fleet)).toEqual([['node-alpha', 'node-bravo']])
  await twice('Pause')
  await expect(row(page, 'alpha').getByText('Paused')).toBeVisible()
  expect(fleet.posted.map(post => post.action)).toEqual(['admit', 'pause'])
})

for (const width of [390, 480, 560, 1280]) test(`a notice does not move the buttons at ${width} px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 900 })
  await open(page, [{ hostname: 'alpha', state: 'admitted' }, ...waiting('bravo')])
  // Within the panel: what is above it on the page can still load.
  const place = () => page.getByRole('button', { name: 'Pause' }).evaluate(button => Math.round(button.getBoundingClientRect().top - button.closest('.machine-rollout')!.getBoundingClientRect().top))
  // The web font changes the height of the text when it arrives.
  await page.waitForFunction(() => document.fonts.status === 'loaded')
  const before = await place()
  await page.getByRole('button', { name: 'Pause' }).click()
  await expect(page.getByText('Paused. No further machine will start to update.')).toBeVisible()
  expect(await place()).toBe(before)
})

test('one request runs at a time', async ({ page }) => {
  const fleet = await open(page, waiting('alpha', 'bravo'))
  fleet.latency = 700
  await page.getByLabel('Select alpha').check()
  await update(page).dblclick()
  await expect(update(page)).toBeDisabled()
  await expect(page.getByLabel('Select bravo')).toBeDisabled()
  await expect(row(page, 'alpha').getByText('Admitted')).toBeVisible()
  expect(fleet.posted).toHaveLength(1)
})

test('a deployment leaves the focus where it is', async ({ page }) => {
  const fleet = await open(page, waiting('alpha'))
  await page.evaluate(() => (document.activeElement as HTMLElement).blur())
  fleet.revision = 'revision-c'
  await refresh(page)
  await expect(page.getByText('Control Center was updated.', { exact: true })).toBeVisible()
  expect(await page.evaluate(() => document.activeElement === document.body)).toBe(true)
})

test('pause takes back admitted machines and blocks new ones until resume', async ({ page }) => {
  await open(page, [{ hostname: 'alpha', state: 'updating', reason: 'drain_pending', since: '2026-12-01T09:00:00Z' }, { hostname: 'bravo', state: 'admitted' }, ...waiting('charlie'), { hostname: 'delta', state: 'updating', reason: 'onchain_startup_pending' }])
  await expect(row(page, 'alpha').getByText('Draining', { exact: true })).toBeVisible()
  await expect(row(page, 'delta').getByText('Node is starting')).toBeVisible()
  await expect(row(page, 'alpha').getByText(/^Drain started .*Dec/)).toBeVisible()
  const pause = page.getByRole('button', { name: 'Pause' }), resume = page.getByRole('button', { name: 'Resume' })
  await expect(resume).toBeDisabled()
  await pause.click()
  await expect(row(page, 'bravo').getByText('Paused')).toBeVisible()
  await expect(row(page, 'alpha').getByText('Updating')).toBeVisible()
  await expect(pause).toBeDisabled()
  await page.getByLabel('Select charlie').check()
  await expect(update(page)).toBeDisabled()
  await resume.click()
  await expect(row(page, 'bravo').getByText('Admitted')).toBeVisible()
  await expect(pause).toBeEnabled()
})

test('a paused rollout with nothing admitted has nothing to pause', async ({ page }) => {
  await open(page, waiting('alpha'))
  await expect(page.getByRole('button', { name: 'Pause' })).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Resume' })).toBeDisabled()
})

test('a group leaves out machines that do not report, but they can be chosen', async ({ page }) => {
  await open(page, [{ hostname: 'alpha', state: 'waiting', offline: true }, ...waiting('bravo'), { hostname: 'retired', state: 'waiting', terminal: true }])
  await expect(page.getByText('1 machine waiting did not report recently.')).toBeVisible()
  await expect(page.getByLabel('Select retired')).toHaveCount(0)
  await page.getByRole('button', { name: 'Select next' }).click()
  await expect(update(page)).toHaveText('Update selected (1)')
  await expect(page.getByLabel('Select bravo')).toBeChecked()
  await page.getByLabel('Select every waiting machine').check()
  await expect(update(page)).toHaveText('Update selected (2)')
  await page.getByLabel('Select alpha').uncheck()
  await expect(page.getByLabel('Select every waiting machine')).not.toBeChecked()
})

test('a machine that stops waiting leaves the selection for good', async ({ page }) => {
  const fleet = await open(page, waiting('alpha', 'bravo'))
  await page.getByLabel('Select every waiting machine').check()
  fleet.machines[0].state = 'updating'
  await refresh(page)
  await expect(update(page)).toHaveText('Update selected (1)')
  fleet.machines[0].state = 'waiting'
  await refresh(page)
  await expect(page.getByLabel('Select alpha')).not.toBeChecked()
  await expect(update(page)).toHaveText('Update selected (1)')
})

test('a deployment clears the selection', async ({ page }) => {
  const fleet = await open(page, waiting('alpha', 'bravo'))
  await page.getByLabel('Select alpha').check()
  // Refused, because the deployment happened after the last refresh.
  fleet.revision = 'revision-c'
  await update(page).click()
  await expect(page.getByText('Control Center was updated. The selection was cleared.')).toBeVisible()
  await expect(page.getByText('revision-c')).toBeVisible()
  await expect(update(page)).toBeDisabled()
  await expect(page.getByLabel('Select alpha')).not.toBeChecked()
  expect(fleet.machines[0].state).toBe('waiting')
})

test('until the machines were compared with the release, nothing can be updated', async ({ page }) => {
  const fleet = await open(page, [{ hostname: 'alpha', state: 'current' }])
  fleet.checked = false
  await refresh(page)
  await expect(page.getByText('still comparing the machines with this release')).toBeVisible()
  await expect(page.getByText('Every machine runs this release.')).toHaveCount(0)
  await expect(page.getByRole('checkbox')).toHaveCount(0)
  await expect(update(page)).toHaveCount(0)
})

test('an unconfirmed update says so next to the buttons', async ({ page }) => {
  await open(page, waiting('alpha'))
  await page.route('**/api/admin/rollout/admit', route => route.abort())
  await page.getByLabel('Select alpha').check()
  await update(page).focus()
  await page.keyboard.press('Enter')
  const alert = page.getByRole('alert')
  await expect(page.locator('.machine-rollout [aria-live]')).toBeFocused()
  await expect(alert).toHaveText('Could not confirm the change. Check the list before you try again.')
  await expect(alert).toBeInViewport()
  await expect(page.getByLabel('Select alpha')).toBeChecked()
})

test('losing administrator access during an update removes the panel', async ({ page }) => {
  const fleet = await open(page, waiting('alpha'))
  await page.getByLabel('Select alpha').check()
  fleet.administrator = false
  await update(page).click()
  await expect(page.getByRole('heading', { name: 'Machine updates' })).toHaveCount(0)
  expect(fleet.machines[0].state).toBe('waiting')
})

test('a rollout action keeps what the person typed elsewhere', async ({ page }) => {
  await open(page, waiting('alpha', 'bravo'))
  await page.getByLabel('Existing account email').fill('someone@example')
  await page.getByLabel('Select alpha').check()
  await update(page).click()
  await expect(row(page, 'alpha').getByText('Admitted')).toBeVisible()
  await expect(page.getByLabel('Existing account email')).toHaveValue('someone@example')
})

test('a finished rollout offers no actions, and automatic updates show only the state', async ({ page }) => {
  const fleet = await open(page, [{ hostname: 'alpha', state: 'current' }])
  await expect(page.getByText('Every machine runs this release.')).toBeVisible()
  await expect(page.getByRole('button', { name: /^(Update selected|Select next|Pause|Resume)/ })).toHaveCount(0)
  fleet.mode = 'automatic'
  fleet.machines[0] = { hostname: 'alpha', state: 'updating', reason: 'lifecycle_observation_failed' }
  await refresh(page)
  await expect(page.getByRole('heading', { name: 'Machine updates' })).toHaveCount(0)
  await expect(row(page, 'alpha').getByText('Not reporting')).toBeVisible()
  await expect(page.getByRole('checkbox')).toHaveCount(0)
})
