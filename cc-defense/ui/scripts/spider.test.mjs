import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { buildMatch, formatMatchCondition, readMatch } from '../src/utils/service-match.mjs'

const source = readFileSync(new URL('../src/views/SpiderView.vue', import.meta.url), 'utf8')
const script = source.match(/<script>([\s\S]*?)<\/script>/)?.[1].replace(/^import .*$/gm, '').replace('export default', 'module.exports =')
const module = { exports: {} }
const pluginState = { config: { rule_name: 'cc' }, configScope: 'global' }
let saved
let randomCalls = 0
const mockMath = Object.create(Math)
mockMath.random = () => randomCalls++ < 10 ? 0 : 0.1
runInNewContext(script, {
  module, pluginState, clone: value => JSON.parse(JSON.stringify(value)), ipGroups: () => [{ id: 'g1', name: 'trusted', cidrs: ['192.0.2.0/24'] }],
  persistPluginConfig: async value => { saved = value; return value }, buildMatch, formatMatchCondition, readMatch, IconPlus: {}, Math: mockMath,
})

const component = module.exports
assert.equal(component.computed.dohConfigured(), false)
pluginState.configScope = 'rule'
pluginState.sharedConfig = { doh_cluster: 'outbound|443||legacy.dns', doh_authority: 'dns.alidns.com' }
assert.equal(component.computed.dohConfigured(), true)
pluginState.configScope = 'global'
const state = { ...component.data(), ipGroups: [{ id: 'g1', name: 'trusted', cidrs: ['192.0.2.0/24'] }] }
assert(state.items.length >= 7)
assert(state.items.every(item => !item.enabled && item.configured === false))
assert.equal(state.items.find(item => item.id === 'spider-googlebot').verification, 'fcrdns')
assert.equal(state.items.find(item => item.id === 'spider-googlebot').name, 'Googlebot')
const google = state.items.find(item => item.id === 'spider-googlebot')
assert.equal(component.methods.formatMatchCondition('请求 Header', 'User-Agent', google.mode, google.value, google.all), '请求 Header[User-Agent] 正则匹配 Googlebot')
google.enabled = true
google.configured = true
await component.methods.save.call(state)
assert.equal(saved.rule_by_spider_items.length, 1)
assert.equal(saved.rule_by_spider_items[0].limit_by_per_header, 'user-agent')
assert.deepEqual(JSON.parse(JSON.stringify(saved.rule_by_spider_items[0].limit_keys)), [{ key: 'regexp:Googlebot' }])
assert.deepEqual(JSON.parse(JSON.stringify(saved.rule_by_spider_items[0].limit_by_ipgroup)), { enabled: false, id: '' })
assert.deepEqual(JSON.parse(JSON.stringify(saved.rule_by_spider_items[0].ip_collection)), { enabled: false, verification: 'fcrdns', domain_suffixes: ['.googlebot.com', '.google.com', '.googleusercontent.com'], ip_group: '' })
assert.equal(saved.rule_by_spider_items[0].trusted_ip_collection, undefined)
assert.equal(saved.rule_by_spider_items[0].name, 'Googlebot')

const newState = { ...component.data(), ipGroups: state.ipGroups, save() {} }
newState.items.push({ id: 'spider-aaaaaaaaaa' })
component.methods.add.call(newState)
newState.draft.value = 'NewBot'
newState.draft.name = 'New bot'
newState.draft.action = 'allow'
component.methods.confirm.call(newState)
assert.equal(newState.items.at(-1).id, 'spider-cccccccccc')
assert.match(newState.items.at(-1).id, /^spider-[a-z]{10}$/)
assert.equal(randomCalls, 20)
assert.equal(newState.items.at(-1).action, 'allow')

pluginState.config.rule_by_spider_items = [{ id: 'spider-legacy', enabled: true, limit_by_header: 'user-agent', limit_keys: [{ key: 'OldBot', query_per_minute: 60 }], action: 'block' }]
const legacyState = { ...component.data(), ipGroups: state.ipGroups, save() {} }
const legacy = legacyState.items.find(item => item.id === 'spider-legacy')
component.methods.edit.call(legacyState, legacy)
legacyState.draft.name = 'Legacy bot'
component.methods.confirm.call(legacyState)
assert.equal(legacyState.items.find(item => item.value === 'OldBot').id, 'spider-legacy')
assert.equal(legacyState.items.find(item => item.value === 'OldBot').name, 'Legacy bot')

pluginState.config.rule_by_spider_items[0].action = 'challenge'
const challengeState = { ...component.data(), ipGroups: state.ipGroups }
await component.methods.save.call(challengeState)
assert.equal(saved.rule_by_spider_items[0].action, 'challenge')

pluginState.config.rule_by_spider_items = [{ id: 'spider-groups', enabled: true, limit_by_header: 'user-agent', limit_keys: [{ key: 'Bot' }], action: 'block', ip_group_enabled: true, ip_group_id: 'g1', trusted_ip_collection: true, verification: 'ptr', domain_suffixes: ['.example.com'] }]
const migrated = { ...component.data(), ipGroups: state.ipGroups, save() {} }
const migratedRule = migrated.items.find(item => item.id === 'spider-groups')
assert.equal(migratedRule.match_group_id, 'g1')
assert.equal(migratedRule.collection_group_id, 'g1')
assert.equal(migratedRule.verification, 'ptr')
migratedRule.collection_enabled = false
await component.methods.save.call(migrated)
assert.equal(saved.rule_by_spider_items[0].limit_by_ipgroup.enabled, true)
assert.equal(saved.rule_by_spider_items[0].ip_collection.enabled, false)
assert.equal(saved.rule_by_spider_items[0].ip_group_id, undefined)

pluginState.config.rule_by_spider_items = [{ id: 'spider-split', enabled: true, limit_by_header: 'user-agent', limit_keys: [{ key: 'Bot' }], action: 'block', limit_by_ipgroup: { enabled: false, id: 'g1' }, ip_collection: { enabled: true, ip_group: 'g2', verification: 'fcrdns', domain_suffixes: ['.example.com'] } }]
const split = { ...component.data(), ipGroups: [...state.ipGroups, { id: 'g2', name: 'collection', cidrs: ['198.51.100.0/24'] }], save() {}, $message: { error(message) { throw Error(message) } } }
const splitRule = split.items.find(item => item.id === 'spider-split')
assert.equal(splitRule.match_group_enabled, false)
assert.equal(splitRule.collection_group_id, 'g2')
component.methods.edit.call(split, splitRule)
split.draft.name = 'Split bot'
split.draft.match_group_enabled = true
pluginState.config.doh_cluster = 'doh'
pluginState.config.doh_authority = 'dns.example'
split.dohConfigured = component.computed.dohConfigured()
component.methods.confirm.call(split)
await component.methods.save.call(split)
assert.deepEqual(JSON.parse(JSON.stringify(saved.rule_by_spider_items[0].limit_by_ipgroup)), { enabled: true, id: 'g1' })
assert.equal(saved.rule_by_spider_items[0].ip_collection.ip_group, 'g2')
