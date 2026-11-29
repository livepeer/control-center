import { test, expect } from './fixtures'
import type { Page } from '@playwright/test'

const owner = '0x1111111111111111111111111111111111111111'

function foreignRequests(page: Page, origin: string) {
  const requests: string[] = []
  page.on('request', request => { if (request.url().startsWith(origin)) requests.push(request.url()) })
  return requests
}

test('a sign-in service outside the build policy is refused before any request', async ({ page }) => {
  const requests = foreignRequests(page, 'https://foreign.supabase.co')
  await page.route('**/api/**', route => new URL(route.request().url()).pathname === '/api/config'
    ? route.fulfill({ json: { supabase_url: 'https://foreign.supabase.co', supabase_publishable_key: 'fixture' } })
    : route.fulfill({ status: 404, json: { error: 'Unexpected request' } }))
  await page.goto('/')
  await expect(page.getByText('This console build does not allow the sign-in service at https://foreign.supabase.co.', { exact: false })).toBeVisible()
  expect(requests).toEqual([])
})

test('a secrets service outside the build policy is refused before any request', async ({ page }) => {
  const expires = Math.floor(Date.now() / 1000) + 3600
  const session = {
    access_token: `${Buffer.from('{}').toString('base64url')}.${Buffer.from(JSON.stringify({ exp: expires })).toString('base64url')}.fixture`,
    refresh_token: 'fixture-refresh', token_type: 'bearer', expires_at: expires, expires_in: 3600,
    user: { id: '11111111-1111-4111-8111-111111111111', email: 'owner@example.invalid', aud: 'authenticated',
      role: 'authenticated', app_metadata: {}, user_metadata: {}, created_at: '2026-11-06T00:00:00Z' },
  }
  const requests = foreignRequests(page, 'https://foreign-secrets.test')
  await page.addInitScript(saved => localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved)), session)
  await page.route('http://auth.test/**', route => route.fulfill({ json: session.user, headers: { 'Access-Control-Allow-Origin': '*' } }))
  await page.route('**/api/**', route => {
    switch (new URL(route.request().url()).pathname) {
      case '/api/config': return route.fulfill({ json: { supabase_url: 'http://auth.test', supabase_publishable_key: 'fixture' } })
      case '/api/orchestrators': return route.fulfill({ json: { orchestrators: [{ address: owner, display_name: 'Test orchestrator' }] } })
      case '/api/operator/config': return route.fulfill({ json: { public_api_url: 'https://controlcenter-api.livepeer.live', secrets_url: 'https://foreign-secrets.test', mode: 'offchain' } })
      case '/api/machines': return route.fulfill({ json: { machines: [] } })
      case '/api/admin/overview': return route.fulfill({ json: { user_id: session.user.id, is_admin: false, administrators: [], machines: [] } })
      default: return route.fulfill({ status: 404, json: { error: 'Unexpected request' } })
    }
  })
  await page.goto('/')
  await expect(page.getByText('This console build does not allow the secrets service at https://foreign-secrets.test.', { exact: false })).toBeVisible()
  expect(requests).toEqual([])
})
