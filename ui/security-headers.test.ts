import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { parseEnv } from 'node:util'
import { test } from 'node:test'
import { connectOrigins, contentSecurityPolicy, headerRules, headersFor, renderHeaders } from './security-headers.ts'

const template = readFileSync(new URL('./_headers.template', import.meta.url), 'utf8')
const deployed = {
  VITE_CONTROLCENTER_API_URL: 'https://api.example',
  VITE_CONTROLCENTER_SECRETS_URL: 'https://secrets.example/',
  VITE_SUPABASE_URL: 'https://project.supabase.co',
}

function directives(policy: string) {
  return new Map(policy.split('; ').map(directive => { const [name, ...sources] = directive.split(' '); return [name, sources] }))
}

test('deployed builds allow exactly their API, secrets and Supabase origins', () => {
  const connect = connectOrigins('production', deployed)
  assert.deepEqual(connect, ['https://api.example', 'https://secrets.example', 'https://project.supabase.co'])
  const policy = directives(contentSecurityPolicy(connect))
  assert.deepEqual(policy.get('connect-src'), ["'self'", ...connect])
  assert.deepEqual(policy.get('script-src'), ["'self'"])
  assert.deepEqual(policy.get('frame-ancestors'), ["'none'"])
  assert.deepEqual(policy.get('object-src'), ["'none'"])
  assert.doesNotMatch(contentSecurityPolicy(connect), /unsafe|\*/)
})

for (const mode of ['production', 'staging']) {
  test(`${mode}.env names one HTTPS origin per service`, () => {
    const env = parseEnv(readFileSync(new URL(`./${mode}.env`, import.meta.url), 'utf8'))
    const connect = connectOrigins(mode, env)
    assert.equal(connect.length, 3)
    for (const origin of connect) assert.match(origin, /^https:\/\/[a-z0-9.-]+$/)
  })
}

test('deployed builds refuse missing, insecure, wildcard and decorated origins', () => {
  for (const [name, value] of [
    ['VITE_SUPABASE_URL', undefined],
    ['VITE_SUPABASE_URL', ''],
    ['VITE_SUPABASE_URL', 'https://*.supabase.co'],
    ['VITE_CONTROLCENTER_SECRETS_URL', 'http://secrets.example'],
    ['VITE_CONTROLCENTER_SECRETS_URL', 'https://user:pass@secrets.example'],
    ['VITE_CONTROLCENTER_API_URL', 'https://api.example/?debug=1'],
    ['VITE_CONTROLCENTER_API_URL', 'https://api.example/#fragment'],
  ] as const) {
    assert.throws(() => connectOrigins('staging', { ...deployed, [name]: value }), new RegExp(name), `${name}=${value}`)
  }
})

test('other builds take an explicit origin list and may use HTTP', () => {
  assert.deepEqual(connectOrigins('browser-test', { CONTROLCENTER_CONNECT_SRC: ' http://auth.test  https://SECRETS.test:443 ' }), ['http://auth.test', 'https://secrets.test'])
  assert.deepEqual(connectOrigins('development', {}), [])
  assert.throws(() => connectOrigins('browser-test', { CONTROLCENTER_CONNECT_SRC: 'ftp://files.test' }), /HTTP\(S\)/)
})

test('the rendered _headers file enforces the policy on every path', () => {
  const policy = contentSecurityPolicy(connectOrigins('production', deployed))
  const headers = renderHeaders(template, policy)
  assert.doesNotMatch(headers, /Report-Only|@CONTENT_SECURITY_POLICY@/)
  const rules = headerRules(headers)
  for (const path of ['/', '/invite', '/assets/index-abc.js']) {
    assert.deepEqual(headersFor(rules, path).filter(([name]) => name === 'Content-Security-Policy'), [['Content-Security-Policy', policy]], path)
  }
  assert.ok(headersFor(rules, '/assets/index-abc.js').some(([name, value]) => name === 'Cache-Control' && value.includes('immutable')))
  assert.ok(!headersFor(rules, '/').some(([name]) => name === 'Cache-Control'))
})

test('the template must contain the policy placeholder exactly once', () => {
  assert.throws(() => renderHeaders('/*\n  X-Frame-Options: DENY\n', 'default-src none'), /exactly once/)
  assert.throws(() => renderHeaders(template + template, 'default-src none'), /exactly once/)
})
