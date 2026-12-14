import assert from 'node:assert/strict'
import { test } from 'node:test'
import { saveDohBridge } from '../src/utils/doh.mjs'

const registry = { name: 'doh', type: 'dns', domain: 'doh.pub', port: 443, protocol: 'HTTPS', sni: 'doh.pub' }

test('DoH save updates only its registry and can recreate a missing bridge', async () => {
  const other = { name: 'other', domain: 'other.example' }
  const existing = {
    kind: 'McpBridge', apiVersion: 'networking.higress.io/v1',
    metadata: { name: 'doh', namespace: 'default', resourceVersion: '21', annotations: { keep: 'yes' } },
    spec: { registries: [other, { ...registry, authSecretName: 'keep' }] },
  }
  let sent
  const panelProxy = async (path, init) => {
    assert.equal(path, 'yaml?namespace=default')
    assert.equal(init.method, 'POST')
    sent = JSON.parse(init.body)
    return new Response()
  }
  const k8sproxy = async () => Response.json(existing)
  await saveDohBridge({ k8sproxy, panelProxy }, 'dns.google')
  assert.deepEqual(sent, {
    ...existing, spec: { registries: [other, { ...registry, authSecretName: 'keep', domain: 'dns.google', sni: 'dns.google' }] },
  })
  await saveDohBridge({ k8sproxy: async () => new Response(null, { status: 404 }), panelProxy }, 'doh.pub')
  assert.deepEqual(sent.metadata, { name: 'doh', namespace: 'default' })
  assert.deepEqual(sent.spec.registries, [registry])
  await assert.rejects(saveDohBridge({
    k8sproxy: async () => new Response(null, { status: 403 }),
    panelProxy: () => assert.fail('A denied read must not trigger a write'),
  }, 'doh.pub'), /403/)
})
