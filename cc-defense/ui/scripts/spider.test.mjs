import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { buildMatch, readMatch } from '../src/utils/service-match.mjs'

const source = readFileSync(new URL('../src/views/SpiderView.vue', import.meta.url), 'utf8')
const script = source.match(/<script>([\s\S]*?)<\/script>/)?.[1].replace(/^import .*$/gm, '').replace('export default', 'module.exports =')
const module = { exports: {} }
const pluginState = { config: { rule_name: 'cc' }, configScope: 'global' }
let saved
runInNewContext(script, {
  module, pluginState, clone: value => JSON.parse(JSON.stringify(value)), ipGroups: () => [{ id: 'g1', name: 'trusted', cidrs: ['192.0.2.0/24'] }],
  persistPluginConfig: async value => { saved = value; return value }, buildMatch, readMatch, IconPlus: {},
})

const component = module.exports
const state = { ...component.data(), ipGroups: [{ id: 'g1', name: 'trusted', cidrs: ['192.0.2.0/24'] }] }
assert(state.items.length >= 7)
assert(state.items.every(item => !item.enabled && item.configured === false))
assert.equal(state.items.find(item => item.id === 'spider-googlebot').verification, 'fcrdns')
const google = state.items.find(item => item.id === 'spider-googlebot')
google.enabled = true
google.configured = true
await component.methods.save.call(state)
assert.equal(saved.rule_by_spider_items.length, 1)
assert.equal(saved.rule_by_spider_items[0].limit_by_per_header, 'user-agent')
assert.equal(saved.rule_by_spider_items[0].limit_keys[0].query_per_minute, 60)
assert.equal(saved.rule_by_spider_items[0].trusted_ip_collection, false)
