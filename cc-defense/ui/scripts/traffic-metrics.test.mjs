import assert from 'node:assert/strict'
import { test } from 'node:test'
import { trafficInstalled } from '../src/utils/traffic-metrics.mjs'

test('CC logs require the traffic AppGroup and Service', async () => {
  const group = { spec: { identifie: 'metrics-traffic' } }
  const proxy = service => async path => path.includes('/appgroups')
    ? { ok: true, json: async () => ({ items: [group] }) }
    : { ok: service, status: service ? 200 : 404 }
  assert.equal(await trafficInstalled({ k8sproxy: proxy(true) }), true)
  assert.equal(await trafficInstalled({ k8sproxy: proxy(false) }), false)
  assert.equal(await trafficInstalled({ k8sproxy: async () => ({ ok: true, json: async () => ({ items: [] }) }) }), false)
})
