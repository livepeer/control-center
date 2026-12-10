import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dashboardURL } from './grafana.ts'

test('a deployment without a Grafana for orchestrators gets no link', () => {
  for (const base of [undefined, '', '  ', '/']) assert.equal(dashboardURL(base, 'lp-fleet', { orchestrator: '0x11' }), null)
})

test('a dashboard link carries its variables and tolerates a trailing slash', () => {
  assert.equal(dashboardURL('https://grafana.example/', 'lp-machine', { orchestrator: '0x11', node_id: 'abc' }),
    'https://grafana.example/d/lp-machine?var-orchestrator=0x11&var-node_id=abc')
  assert.equal(dashboardURL('https://grafana.example', 'lp-fleet', {}), 'https://grafana.example/d/lp-fleet?')
})

test('values are encoded, so one cannot add arguments of its own', () => {
  assert.equal(dashboardURL('https://grafana.example', 'lp-logs', { search: 'a&var-node_id=other#x' }),
    'https://grafana.example/d/lp-logs?var-search=a%26var-node_id%3Dother%23x')
})
