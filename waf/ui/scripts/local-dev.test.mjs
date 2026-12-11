import assert from 'node:assert/strict'
import { test } from 'node:test'
import { compile, loadWafConfig, saveWafConfig } from '../src/backend.mjs'

const base = () => ({
  enabled: true, protectionMode: 'custom', paranoiaLevel: 1,
  requestBodyAccess: false, responseBodyAccess: false,
  categories: { OTHER: false }, ruleStates: {}, supplementalRules: [], customRules: [],
})

test('rule sections default safely and explicit switches win in flat config', () => {
  const global = base()
  const defaults = compile(global)
  assert.equal(defaults.categories['REQUEST-933-APPLICATION-ATTACK-PHP'], false)
  assert.equal(defaults.categories['RESPONSE-950-DATA-LEAKAGES'], false)
  assert.equal(defaults.categories['REQUEST-920-PROTOCOL-ENFORCEMENT'], undefined)
  global.categories['REQUEST-933-APPLICATION-ATTACK-PHP'] = true
  assert.equal(compile(global).categories['REQUEST-933-APPLICATION-ATTACK-PHP'], true)
  const domain = { ...base(), categories: { 'REQUEST-933-APPLICATION-ATTACK-PHP': false } }
  assert.equal(compile(global, domain).categories['REQUEST-933-APPLICATION-ATTACK-PHP'], false)
})

test('client IP source stays global across domain policies', () => {
  const global = base()
  assert.equal(compile(global).ipSource, 'from-remote-addr')
  global.ipSource = 'from-header-x-forwarded-for'
  const domain = { ...base(), ipSource: 'from-remote-addr' }
  assert.equal(compile(global, domain).ipSource, 'from-header-x-forwarded-for')
  global.ipSource = 'bad'
  assert.throws(() => compile(global), /客户端 IP 来源无效/)
})

test('old all-on categories reset, then new category choices persist', async () => {
  const old = compile(base())
  delete old.ruleGroupVersion
  old.categories['REQUEST-933-APPLICATION-ATTACK-PHP'] = true
  old.categories['RESPONSE-950-DATA-LEAKAGES'] = true
  const env = mock({ spec: { defaultConfigDisable: false, defaultConfig: old, matchRules: [] } })
  const loaded = await loadWafConfig(env.props)
  assert.equal(loaded.global.categories['REQUEST-933-APPLICATION-ATTACK-PHP'], false)
  assert.equal(loaded.global.categories['RESPONSE-950-DATA-LEAKAGES'], false)
  loaded.global.categories['REQUEST-933-APPLICATION-ATTACK-PHP'] = true
  await saveWafConfig(env.props, loaded.global)
  assert.equal(env.plugin.spec.defaultConfig.ruleGroupVersion, 1)
  assert.equal((await loadWafConfig(env.props)).global.categories['REQUEST-933-APPLICATION-ATTACK-PHP'], true)
})

function mock(initial) {
  let plugin = structuredClone(initial)
  const props = {
    configScope: 'global', namespace: 'default', ingressName: 'site',
    k8sproxy: async (path, init) => {
      if (path.includes('/ingresses/')) return { ok: true, json: async () => ({ spec: { rules: [{ host: 'site.example' }] } }) }
      if (init?.method === 'PUT') plugin = JSON.parse(init.body)
      return { ok: true, status: 200, json: async () => structuredClone(plugin), text: async () => '' }
    },
  }
  return { props, get plugin() { return plugin } }
}

test('flat global config saves without a nested policy and keeps independent domains', async () => {
  const env = mock({ metadata: { resourceVersion: '3' }, spec: { defaultConfigDisable: true, defaultConfig: {}, matchRules: [] } })
  const global = base()
  global.ipSource = 'from-header-x-forwarded-for'
  global.protectionMode = 'observe'
  global.responseBodyAccess = true
  await saveWafConfig(env.props, global)
  assert.equal(env.plugin.spec.defaultConfigDisable, false)
  assert.equal(env.plugin.spec.defaultConfig.engineMode, 'DetectionOnly')
  assert.equal(env.plugin.spec.defaultConfig.responseBodyAccess, true)
  assert.equal(env.plugin.spec.defaultConfig.ipSource, 'from-header-x-forwarded-for')
  assert.equal(env.plugin.spec.defaultConfig.policy, undefined)
  assert.equal(env.plugin.metadata.resourceVersion, '3')
  const loaded = await loadWafConfig(env.props)
  assert.equal(loaded.global.protectionMode, 'observe')
  assert.equal(loaded.global.responseBodyAccess, true)
  assert.equal(loaded.global.ipSource, 'from-header-x-forwarded-for')
  global.enabled = false
  await saveWafConfig(env.props, global)
  assert.equal(env.plugin.spec.defaultConfigDisable, false)
  assert.equal(env.plugin.spec.defaultConfig.engineMode, 'Off')
  assert.equal((await loadWafConfig(env.props)).global.enabled, false)
})

test('domain close disables only its ingress and following global removes the override', async () => {
  const env = mock({ spec: { defaultConfigDisable: false, defaultConfig: compile(base()), matchRules: [
    { ingress: ['default/site', 'default/other'], config: compile(base()), configDisable: false },
  ] } })
  env.props.configScope = 'rule'
  const loaded = await loadWafConfig(env.props)
  assert.equal(loaded.overrides.enabled, true)
  assert.equal(loaded.overrides.followingGlobal, false)
  loaded.overrides.enabled = false
  await saveWafConfig(env.props, loaded.overrides)
  assert.deepEqual(env.plugin.spec.matchRules[0].ingress, ['default/other'])
  assert.equal(env.plugin.spec.matchRules[1].configDisable, true)
  assert.deepEqual(env.plugin.spec.matchRules[1].ingress, ['default/site'])
  const closed = await loadWafConfig(env.props)
  assert.equal(closed.overrides.enabled, false)
  assert.equal(closed.overrides.followingGlobal, false)
  closed.overrides.followingGlobal = true
  await saveWafConfig(env.props, closed.overrides)
  assert.equal(env.plugin.spec.matchRules.length, 1)
  assert.deepEqual(env.plugin.spec.matchRules[0].ingress, ['default/other'])
  const following = await loadWafConfig(env.props)
  assert.equal(following.overrides.followingGlobal, true)
})

test('disabled domain keeps its own policy across global saves and can be re-enabled', async () => {
  const global = base()
  const env = mock({ spec: { defaultConfigDisable: false, defaultConfig: compile(global), matchRules: [] } })
  env.props.configScope = 'rule'
  const domain = { ...base(), enabled: false, followingGlobal: false, paranoiaLevel: 3, responseBodyAccess: true }
  await saveWafConfig(env.props, domain)
  assert.equal(env.plugin.spec.matchRules[0].configDisable, true)
  env.props.configScope = 'global'
  global.paranoiaLevel = 2
  await saveWafConfig(env.props, global)
  assert.equal(env.plugin.spec.matchRules[0].config.paranoiaLevel, 3)
  assert.equal(env.plugin.spec.matchRules[0].config.responseBodyAccess, true)
  env.props.configScope = 'rule'
  const loaded = await loadWafConfig(env.props)
  assert.equal(loaded.overrides.enabled, false)
  assert.equal(loaded.overrides.followingGlobal, false)
  loaded.overrides.enabled = true
  await saveWafConfig(env.props, loaded.overrides)
  assert.equal(env.plugin.spec.matchRules[0].configDisable, false)
  assert.equal(env.plugin.spec.matchRules[0].config.paranoiaLevel, 3)
})

test('supplemental rules default off globally and can be enabled on one domain', async () => {
  const global = base()
  global.supplementalRules = [{ id: 1000000, name: '手动防护', rule: 'SecRule REQUEST_URI "@streq /probe" "id:1000000,phase:1,deny,status:403"' }]
  assert.equal(compile(global).supplementalRules[0].enabled, false)
  const domain = { ...base(), categories: { OTHER: true }, ruleStates: { 1000000: true } }
  global.ruleStates[1000000] = false
  assert.equal(compile(global, { ...domain, ruleStates: {} }).ruleStates[1000000], false)
  assert.equal(compile(global, domain).supplementalRules, undefined)
  assert.equal(compile(global, domain).ruleStates[1000000], true)
  domain.ruleStates[1000000] = false
  assert.equal(compile(global, domain).ruleStates[1000000], false)
  assert.throws(() => compile({ ...global, supplementalRules: [{ ...global.supplementalRules[0], name: '' }] }), /名称/)
  const env = mock({ spec: { defaultConfigDisable: true, defaultConfig: compile({ ...global, enabled: false }), matchRules: [] } })
  env.props.configScope = 'rule'
  await saveWafConfig(env.props, domain)
  assert.equal(env.plugin.spec.defaultConfigDisable, false)
  assert.equal(env.plugin.spec.defaultConfig.engineMode, 'Off')
  assert.equal(env.plugin.spec.matchRules[0].config.engineMode, 'On')
  assert.equal(env.plugin.spec.matchRules[0].config.supplementalRules, undefined)
  assert.equal(env.plugin.spec.matchRules[0].config.ruleStates[1000000], false)
  assert.equal((await loadWafConfig(env.props)).global.enabled, false)
})

test('false-positive rule is per-domain, runs before CRS, and survives global save', async () => {
  const global = base()
  const exception = { id: 1000001, name: '路径放行', enabled: true, rule: 'SecRule REQUEST_FILENAME "@streq /safe" "id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"' }
  const env = mock({ spec: { defaultConfigDisable: false, defaultConfig: compile(global), matchRules: [] } })
  env.props.configScope = 'rule'
  await saveWafConfig(env.props, { ...base(), customRules: [exception] })
  assert.equal(env.plugin.spec.matchRules[0].config.customRules[0].id, 1000001)
  assert.equal(env.plugin.spec.defaultConfig.customRules.length, 0)
  env.props.configScope = 'global'
  global.paranoiaLevel = 2
  await saveWafConfig(env.props, global)
  assert.equal(env.plugin.spec.matchRules[0].config.customRules[0].id, 1000001)
  assert.equal(env.plugin.spec.matchRules[0].config.paranoiaLevel, 1)
  env.props.configScope = 'rule'
  const disabled = (await loadWafConfig(env.props)).overrides
  disabled.customRules[0].enabled = false
  await saveWafConfig(env.props, disabled)
  assert.equal(env.plugin.spec.matchRules[0].config.customRules[0].enabled, false)
  disabled.customRules = []
  await saveWafConfig(env.props, disabled)
  assert.equal(env.plugin.spec.matchRules[0].config.customRules.length, 0)
})

test('global false-positive exceptions reach existing domains and can be removed globally', async () => {
  const global = base()
  const domainException = { id: 1000002, name: '域名例外', enabled: true, rule: 'SecRule REQUEST_FILENAME "@streq /domain" "id:1000002,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"' }
  const globalException = { id: 1000003, name: '全局例外', enabled: true, rule: 'SecRule REMOTE_ADDR "@ipMatch 192.0.2.1" "id:1000003,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"' }
  const env = mock({ spec: { defaultConfigDisable: false, defaultConfig: compile(global), matchRules: [
    { ingress: ['default/site'], config: compile(global, { ...base(), customRules: [domainException] }), configDisable: false },
  ] } })
  global.customRules = [globalException]
  await saveWafConfig(env.props, global)
  assert.deepEqual(env.plugin.spec.defaultConfig.customRules.map(rule => rule.id), [1000003])
  assert.deepEqual(env.plugin.spec.matchRules[0].config.customRules.map(rule => rule.id), [1000003, 1000002])
  env.props.configScope = 'rule'
  const own = (await loadWafConfig(env.props)).overrides
  assert.deepEqual(own.customRules.map(rule => rule.id), [1000002])
  await saveWafConfig(env.props, own)
  assert.deepEqual(env.plugin.spec.matchRules[0].config.customRules.map(rule => rule.id), [1000003, 1000002])
  env.props.configScope = 'global'
  global.customRules = []
  await saveWafConfig(env.props, global)
  assert.deepEqual(env.plugin.spec.matchRules[0].config.customRules.map(rule => rule.id), [1000002])
})

test('global rule disable and re-enable update inherited domain states', async () => {
  const global = base()
  global.categories.OTHER = true
  global.supplementalRules = [{ id: 1000001, name: '测试规则', rule: 'SecRule REQUEST_URI "@streq /blocked" "id:1000001,phase:1,deny,status:403"' }]
  const env = mock({ spec: { defaultConfigDisable: false, defaultConfig: compile(global), matchRules: [
    { ingress: ['default/site'], config: compile(global, base()), configDisable: false },
  ] } })
  global.ruleStates[1000001] = false
  await saveWafConfig(env.props, global)
  assert.equal(env.plugin.spec.matchRules[0].config.ruleStates[1000001], false)
  global.ruleStates[1000001] = true
  await saveWafConfig(env.props, global)
  assert.equal(env.plugin.spec.matchRules[0].config.ruleStates[1000001], true)
})

test('disabling a logged supplemental rule affects only the selected domain', async () => {
  const global = base()
  global.categories.OTHER = true
  global.supplementalRules = [{ id: 1000001, name: '拦截测试路径', rule: 'SecRule REQUEST_URI "@streq /tttsssss" "id:1000001,phase:1,deny,status:403"' }]
  const env = mock({ spec: { defaultConfigDisable: false, defaultConfig: compile(global), matchRules: [] } })
  env.props.configScope = 'rule'
  const own = (await loadWafConfig(env.props)).overrides
  own.enabled = true
  own.followingGlobal = false
  own.ruleStates[1000001] = false
  await saveWafConfig(env.props, own)
  assert.equal(env.plugin.spec.matchRules[0].config.ruleStates[1000001], false)
  assert.equal(env.plugin.spec.matchRules[0].config.customRules.length, 0)
  assert.equal(env.plugin.spec.defaultConfig.ruleStates[1000001], undefined)
  assert.equal(env.plugin.spec.defaultConfig.supplementalRules[0].enabled, true)
  env.props.ingressName = 'other'
  assert.equal((await loadWafConfig(env.props)).overrides.followingGlobal, true)
  env.props.ingressName = 'site'
  const disabled = (await loadWafConfig(env.props)).overrides
  disabled.ruleStates[1000001] = true
  await saveWafConfig(env.props, disabled)
  assert.equal(env.plugin.spec.matchRules[0].config.ruleStates[1000001], true)
  assert.equal(env.plugin.spec.defaultConfig.supplementalRules[0].enabled, true)
})

test('saving rejects invalid rule IDs and Kubernetes conflicts', async () => {
  assert.throws(() => compile({ ...base(), ruleStates: { 999999: false } }), /未知规则 ID/)
  const env = mock({ metadata: { resourceVersion: '1' }, spec: { defaultConfig: {} } })
  env.props.k8sproxy = async (_, init) => init?.method === 'PUT'
    ? { ok: false, status: 409, text: async () => 'resourceVersion conflict' }
    : { ok: true, json: async () => ({ metadata: { resourceVersion: '1' }, spec: { defaultConfig: {} } }) }
  await assert.rejects(saveWafConfig(env.props, base()), /409.*resourceVersion conflict/)
})
