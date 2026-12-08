import assert from 'node:assert/strict'
import test from 'node:test'
import { ipGroups, loadPluginState, persistPluginConfig, pluginState } from '../src/utils/plugin-config.js'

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

test('domain rules read global IP groups without saving a local copy', async () => {
  let saved
  globalThis.window = { $wujie: { props: {
    configScope: 'rule',
    pluginConfig: { list_items: [], ip_groups: [{ id: 'local', name: 'old' }] },
    globalPluginConfig: { ip_groups: [{ id: 'g1', name: 'shared' }] },
    savePluginConfig: async config => { saved = config },
  } } }
  loadPluginState()
  assert.equal(ipGroups()[0].id, 'g1')
  await persistPluginConfig({ list_items: [] }, ['list_items'])
  assert.equal(saved.ip_groups, undefined)
})
