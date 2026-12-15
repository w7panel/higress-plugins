import assert from 'node:assert/strict'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { clientIpSource, clone, countEnabled, getPluginProps, ipGroups, loadPluginState, persistPluginConfig, pluginState, randomRuleSuffix } from '../src/utils/plugin-config.js'
import { buildMatch, formatMatchCondition, readMatch } from '../src/utils/service-match.mjs'

test('enabled rule counts include legacy rules and exclude disabled rules', () => {
  assert.equal(countEnabled([{ enabled: true }, { enabled: false }], [{}]), 2)
})

test('client IP source follows the global setting for domain rules', () => {
  pluginState.configScope = 'global'
  pluginState.config = { ip_source: 'from-remote-addr' }
  assert.equal(clientIpSource(), 'from-remote-addr')
  pluginState.configScope = 'rule'
  pluginState.config = { ip_source: 'from-header-x-forwarded-for' }
  pluginState.sharedConfig = { ip_source: 'from-remote-addr' }
  assert.equal(clientIpSource(), 'from-remote-addr')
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
  pluginState.config = { rule_by_ip_items: [], rule_by_blacklist_items: [] }
  await Promise.all([
    persistPluginConfig({ rule_by_ip_items: [{ id: '10001' }] }, ['rule_by_ip_items']),
    persistPluginConfig({ rule_by_blacklist_items: [{ id: '10002' }] }, ['rule_by_blacklist_items']),
  ])
  assert.equal(saved.length, 2)
  assert.equal(saved[1].rule_by_ip_items[0].id, '10001')
  assert.equal(saved[1].rule_by_blacklist_items[0].id, '10002')
})

test('domain rules combine global and local IP groups', async () => {
  let saved
  globalThis.window = { $wujie: { props: {
    configScope: 'rule',
    pluginConfig: { rule_by_blacklist_items: [], ip_groups: [{ id: 'local', name: 'old' }] },
    globalPluginConfig: { ip_groups: [{ id: 'g1', name: 'shared' }], rule_by_ip_items: [{ id: '10001', enabled: true }], rule_by_blacklist_items: [{ id: '10002' }] },
    savePluginConfig: async config => { saved = config },
  } } }
  loadPluginState()
  assert.deepEqual(ipGroups().map(group => group.id), ['g1', 'local'])
  assert.deepEqual(pluginState.sharedConfig.rule_by_ip_items.map(rule => rule.id), ['10001'])
  assert.deepEqual(pluginState.sharedConfig.rule_by_blacklist_items.map(rule => rule.id), ['10002'])
  await persistPluginConfig({ ip_groups: [{ id: 'local', name: 'own' }] }, ['ip_groups'])
  assert.equal(saved.ip_groups[0].name, 'own')
})

test('legacy blacklist field migrates on save and keeps disabled entries', async () => {
  let saved
  globalThis.window = { $wujie: { props: {
    pluginConfig: { list_items: [{ id: '10001', enabled: false, limit_by_header: 'x-user', limit_keys: [{ key: 'alice' }], action: 'block' }] },
    savePluginConfig: async config => { saved = config },
  } } }
  loadPluginState()
  assert.equal(pluginState.config.rule_by_blacklist_items[0].enabled, false)
  await persistPluginConfig({}, [])
  assert.equal(saved.list_items, undefined)
  assert.equal(saved.rule_by_blacklist_items[0].id, '10001')
  assert.equal(saved.rule_by_blacklist_items[0].enabled, false)
})

test('system settings save preserves legacy page protection data without creating it', async () => {
  const script = readFileSync(new URL('../src/views/ResponseRedisView.vue', import.meta.url), 'utf8')
    .match(/<script>([\s\S]*?)<\/script>/)[1]
    .replace(/^import .+$/gm, '')
    .replace('export default {', 'module.exports = {')
  const module = { exports: {} }
  runInNewContext(script, { module, pluginState, clone, persistPluginConfig, DOH_HOSTS: [] })
  const { data, methods } = module.exports
  const ssukka = { js_string_encoding: 'escapes', domain_lock: ['Legacy.Example'], extension: { values: [null, false] } }
  for (const legacy of [{ ssukka }, {}]) {
    let saved
    globalThis.window = { $wujie: { props: {
      pluginConfig: { redis: { service_name: 'old-redis' }, ...legacy },
      savePluginConfig: async config => { saved = config },
    } } }
    loadPluginState()
    const view = { ...data(), ...methods, $message: { success() {}, error: message => { throw new Error(message) } } }
    view.form.redis.service_name = 'new-redis'
    await view.submit()
    assert.equal(saved.redis.service_name, 'new-redis')
    assert.equal(Object.hasOwn(saved, 'ssukka'), Object.hasOwn(legacy, 'ssukka'))
    assert.deepEqual(saved.ssukka, legacy.ssukka)
  }
})

test('blacklist view creates prefixed IDs and persists each rule switch', async () => {
  let saved
  globalThis.window = { $wujie: { props: { savePluginConfig: async config => { saved = config } } } }
  pluginState.configScope = 'global'
  pluginState.enabled = true
  pluginState.config = { rule_name: 'cc', rule_by_blacklist_items: [{ id: '10001', enabled: false, limit_by_header: 'x-user', limit_keys: [{ key: 'alice' }], action: 'block' }] }
  const script = readFileSync(new URL('../src/views/BlockView.vue', import.meta.url), 'utf8')
    .match(/<script>([\s\S]*?)<\/script>/)[1]
    .replace(/^import .+$/gm, '')
    .replace('export default {', 'module.exports = {')
  const module = { exports: {} }
  runInNewContext(script, { module, pluginState, randomRuleSuffix, clone, persistPluginConfig, buildMatch, formatMatchCondition, readMatch, clientIpSource: () => '', ipGroups: () => [], IconPlus: {} })
  const view = module.exports.data()
  assert.equal(view.items[0].enabled, false)
  assert.equal(module.exports.methods.conditionText.call(view, view.items[0]), '请求 Header[x-user] 精准匹配 alice')
  module.exports.methods.add.call(view)
  const newId = view.draft.id
  assert.match(newId, /^blacklist-[a-z]{10}$/)
  view.draft.ruleName = 'Known bots'
  view.draft.name = 'user-agent'
  view.draft.matchValue = 'Bot'
  view.save = async () => module.exports.methods.persistCurrent.call(view)
  module.exports.methods.confirmDraft.call(view)
  await view.save()
  assert.equal(saved.rule_by_blacklist_items[0].id, '10001')
  assert.equal(saved.rule_by_blacklist_items[1].id, newId)
  assert.equal(saved.rule_by_blacklist_items[1].name, 'Known bots')
  view.items[0].enabled = true
  await module.exports.methods.persistCurrent.call(view)
  assert.equal(saved.rule_by_blacklist_items[0].enabled, true)
  assert.equal(saved.list_items, undefined)

  pluginState.config.rule_by_blacklist_items.push({ limit_by_header: 'x-user', limit_keys: [{ key: 'bob' }] })
  const reopened = module.exports.data()
  assert.equal(reopened.items[1].id, newId)
  assert.match(reopened.items[2].id, /^blacklist-[a-z]{10}$/)
  assert.notEqual(reopened.items[2].id, newId)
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
  await persistPluginConfig({ rule_by_blacklist_items: [{ id: '10001' }] }, ['rule_by_blacklist_items'])
  assert.equal(enabled, true)
})

test('first rule from following global saves an explicit block mode for every rule entry', async () => {
  for (const key of ['rule_by_blacklist_items', 'rule_by_spider_items', 'rule_by_obfuscator_items', 'rule_by_ip_items', 'rule_by_service_items']) {
    let saved
    globalThis.window = { $wujie: { props: {
      configScope: 'rule', pluginEnabled: false, globalPluginEnabled: true,
      globalPluginConfig: { protection_mode: 'observe' },
      savePluginConfig: async (config, enabled) => { saved = { config, configDisable: enabled !== true } },
    } } }
    loadPluginState()
    await persistPluginConfig({ [key]: [{ id: 'rule-1' }] }, [key])
    assert.equal(saved.configDisable, false, key)
    assert.equal(saved.config.local_disabled, undefined, key)
    assert.equal(saved.config.protection_mode, 'block', key)
    assert.equal(saved.config[key][0].id, 'rule-1', key)
    assert.equal(pluginState.followingGlobal, false, key)
    window.$wujie.props.pluginEnabled = true
    window.$wujie.props.pluginConfig = saved.config
    loadPluginState()
    assert.equal(pluginState.config.protection_mode, 'block', key)
    assert.equal(pluginState.followingGlobal, false, key)
  }
})

test('adding a rule preserves an existing custom observe mode', async () => {
  let saved
  globalThis.window = { $wujie: { props: {
    configScope: 'rule', pluginEnabled: true,
    pluginConfig: { rule_name: 'local', protection_mode: 'observe' },
    savePluginConfig: async config => { saved = config },
  } } }
  loadPluginState()
  await persistPluginConfig({ rule_by_blacklist_items: [{ id: 'rule-1' }] }, ['rule_by_blacklist_items'])
  assert.equal(saved.protection_mode, 'observe')
})

test('empty local domain keeps its selected switch state', async () => {
  const saves = []
  globalThis.window = { $wujie: { props: { savePluginConfig: async (config, enabled) => { saves.push({ config, enabled }) } } } }
  pluginState.configScope = 'rule'
  pluginState.config = { rule_name: 'local', protection_mode: 'block' }
  pluginState.enabled = true
  await persistPluginConfig({ rule_by_ip_items: [], rule_by_service_items: [] }, ['rule_by_ip_items', 'rule_by_service_items'])
  pluginState.enabled = false
  await persistPluginConfig({ rule_by_ip_items: [], rule_by_service_items: [] }, ['rule_by_ip_items', 'rule_by_service_items'])
  await persistPluginConfig({ rule_by_ip_items: [{ id: '10001' }] }, ['rule_by_ip_items'])
  assert.deepEqual(saves.map(save => save.enabled), [true, true, true])
  assert.equal(saves[0].config.local_disabled, undefined)
  assert.equal(saves[1].config.local_disabled, true)
  assert.equal(saves[1].config.protection_mode, 'block')
  assert.equal(saves[2].config.local_disabled, true)
  assert.equal(pluginState.enabled, false)
})

test('global switch is reflected in the Wasm config', async () => {
  const saves = []
  globalThis.window = { $wujie: { props: { savePluginConfig: async (config, enabled) => { saves.push({ config, enabled }) } } } }
  pluginState.configScope = 'global'
  pluginState.config = { rule_name: 'global', rule_by_ip_items: [{ id: '10001', query_per_second: 1 }] }
  pluginState.enabled = false
  await persistPluginConfig({}, [])
  pluginState.enabled = true
  await persistPluginConfig({}, [])
  assert.deepEqual(saves.map(save => [save.enabled, save.config.local_disabled]), [[true, true], [true, undefined]])
  assert.equal(saves[1].config.rule_by_ip_items.length, 1)
})

test('embedded global off state controls global and following domain views', () => {
  globalThis.window = { $wujie: { props: {
    configScope: 'global', pluginEnabled: true,
    pluginConfig: { rule_name: 'global', local_disabled: true },
  } } }
  loadPluginState()
  assert.equal(pluginState.enabled, false)

  window.$wujie.props = {
    configScope: 'rule', pluginEnabled: false, globalPluginEnabled: true,
    globalPluginConfig: { rule_name: 'global', local_disabled: true },
  }
  loadPluginState()
  assert.equal(pluginState.followingGlobal, true)
  assert.equal(pluginState.enabled, false)
  assert.equal(pluginState.sharedEnabled, false)
})

test('legacy disabled rule follows global while explicit local disabled stays local', () => {
  globalThis.window = { $wujie: { props: {
    configScope: 'rule', pluginEnabled: false, pluginConfig: { rule_name: 'old', rule_by_ip_items: [{ id: '10001' }] }, globalPluginEnabled: true,
  } } }
  loadPluginState()
  assert.equal(pluginState.followingGlobal, true)
  assert.equal(pluginState.enabled, true)
  assert.equal(pluginState.config.rule_by_ip_items, undefined)

  window.$wujie.props.pluginEnabled = true
  window.$wujie.props.pluginConfig = { rule_name: 'local', protection_mode: 'block', local_disabled: true }
  loadPluginState()
  assert.equal(pluginState.followingGlobal, false)
  assert.equal(pluginState.enabled, false)
})

test('following global clears the Ingress override and local draft rules', async () => {
  const script = readFileSync(new URL('../src/views/RateLimitView.vue', import.meta.url), 'utf8')
    .match(/<script>([\s\S]*?)<\/script>/)[1]
    .replace(/^import .+$/gm, '')
    .replace('export default {', 'module.exports = {')
  const module = { exports: {} }
  runInNewContext(script, { module, pluginState, clone, getPluginProps, countEnabled, ipGroups, clientIpSource: () => '', IconPlus: {} })
  const saves = []
  globalThis.window = { $wujie: { props: { savePluginConfig: async (config, enabled) => { saves.push({ config, enabled }) } } } }
  pluginState.config = { rule_name: 'own', rule_by_ip_items: [{ id: '10001' }] }
  pluginState.sharedEnabled = true
  pluginState.sharedProtectionMode = 'observe'
  const view = { redisConfigured: true, followingGlobal: true, enabled: true, ipItems: [{ id: '10001', configured: true }], serviceItems: [{ id: '10002' }] }
  await module.exports.methods.persistCurrent.call(view)
  assert.deepEqual(JSON.parse(JSON.stringify(saves)), [{ config: { rule_name: 'own' }, enabled: false }])
  assert.equal(pluginState.followingGlobal, true)
  assert.equal(pluginState.config.rule_name, 'own')
  assert.equal(Object.keys(pluginState.config).length, 1)
  assert.equal(view.ipItems.some(item => item.configured), false)
  assert.equal(view.serviceItems.length, 0)
})
