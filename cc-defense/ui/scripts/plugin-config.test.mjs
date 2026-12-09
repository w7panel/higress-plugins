import assert from 'node:assert/strict'
import test from 'node:test'
import { countEnabled, ipGroups, loadPluginState, persistPluginConfig, pluginState } from '../src/utils/plugin-config.js'

test('enabled rule counts include legacy rules and exclude disabled rules', () => {
  assert.equal(countEnabled([{ enabled: true }, { enabled: false }], [{}]), 2)
})

test('concurrent section saves keep both changes in order', async () => {
  const saved = []
  let active = 0
  globalThis.window = {}
  window.$wujie = { props: { savePluginConfig: async config => {
    active += 1
    assert.equal(active, 1)
    await new Promise(resolve => setTimeout(resolve, 5))
    saved.push(config)
    active -= 1
  } } }
  pluginState.configScope = 'global'
  pluginState.enabled = true
  pluginState.config = { rule_by_ip_items: [], list_items: [] }
  await Promise.all([
    persistPluginConfig({ rule_by_ip_items: [{ id: '10001' }] }, ['rule_by_ip_items']),
    persistPluginConfig({ list_items: [{ id: '10002' }] }, ['list_items']),
  ])
  assert.equal(saved.length, 2)
  assert.equal(saved[1].rule_by_ip_items[0].id, '10001')
  assert.equal(saved[1].list_items[0].id, '10002')
})

test('domain rules combine global and local IP groups', async () => {
  let saved
  globalThis.window = { $wujie: { props: {
    configScope: 'rule',
    pluginConfig: { list_items: [], ip_groups: [{ id: 'local', name: 'old' }] },
    globalPluginConfig: { ip_groups: [{ id: 'g1', name: 'shared' }], rule_by_ip_items: [{ id: '10001', enabled: true }], list_items: [{ id: '10002' }] },
    savePluginConfig: async config => { saved = config },
  } } }
  loadPluginState()
  assert.deepEqual(ipGroups().map(group => group.id), ['g1', 'local'])
  assert.deepEqual(pluginState.sharedConfig.rule_by_ip_items.map(rule => rule.id), ['10001'])
  assert.deepEqual(pluginState.sharedConfig.list_items.map(rule => rule.id), ['10002'])
  await persistPluginConfig({ ip_groups: [{ id: 'local', name: 'own' }] }, ['ip_groups'])
  assert.equal(saved.ip_groups[0].name, 'own')
})

test('retries a resource version conflict once', async () => {
  let calls = 0
  globalThis.window = { $wujie: { props: { savePluginConfig: async () => {
    calls += 1
    if (calls === 1) throw new Error('the object has been modified')
  } } } }
  pluginState.configScope = 'global'
  pluginState.config = {}
  await persistPluginConfig({ protection_mode: 'observe' }, ['protection_mode'])
  assert.equal(calls, 2)
})

test('first domain rule activates the domain policy', async () => {
  let enabled
  globalThis.window = { $wujie: { props: { savePluginConfig: async (_config, value) => { enabled = value } } } }
  pluginState.configScope = 'rule'
  pluginState.enabled = false
  pluginState.config = { ip_groups: [{ id: 'g1', name: 'own' }] }
  await persistPluginConfig({ list_items: [{ id: '10001' }] }, ['list_items'])
  assert.equal(enabled, true)
})
