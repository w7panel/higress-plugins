import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { buildMatch, formatMatchCondition, readMatch } from '../src/utils/service-match.mjs'

const source = readFileSync(new URL('../src/views/ObfuscatorView.vue', import.meta.url), 'utf8')
const script = source.match(/<script>([\s\S]*?)<\/script>/)?.[1].replace(/^import .*$/gm, '').replace('export default', 'module.exports =')
const module = { exports: {} }
const pluginState = { config: { rule_by_obfuscator_items: [
  { id: 'obfuscator-10001', limit_by_header: 'x-test', limit_keys: [{ key: 'old' }] },
  { id: 'obfuscator-aaaaaaaaaa', limit_by_header: 'x-test', limit_keys: [{ key: 'taken' }] },
] } }
let saved
let sequence = 0
const mockMath = Object.create(Math)
mockMath.random = () => sequence++ < 10 ? 0 : 0.5
runInNewContext(script, {
  module, pluginState, clone: value => JSON.parse(JSON.stringify(value)), ipGroups: () => [], clientIpSource: () => 'from-remote-addr',
  persistPluginConfig: async value => { saved = value }, buildMatch, formatMatchCondition, readMatch, IconPlus: {},
  Math: mockMath,
})

const component = module.exports
const state = { ...component.data(), ipGroups: [], $message: { error: message => { throw new Error(message) } } }
assert.equal(state.items[0].id, 'obfuscator-10001')
assert.equal(component.methods.conditionText.call(state, state.items[0]), '请求 Header[x-test] 精准匹配 old')
component.methods.add.call(state)
assert.equal(state.draft.id, 'obfuscator-nnnnnnnnnn')
Object.assign(state.draft, { name: 'x-test', matchValue: 'new' })
component.methods.confirmDraft.call({ ...state, save: () => {} })
assert.equal(state.items[0].id, 'obfuscator-10001')
assert.equal(state.items[2].id, 'obfuscator-nnnnnnnnnn')
await component.methods.persistCurrent.call(state)
assert.deepEqual(saved.rule_by_obfuscator_items.map(item => item.id), ['obfuscator-10001', 'obfuscator-aaaaaaaaaa', 'obfuscator-nnnnnnnnnn'])
component.methods.edit.call(state, state.items[2])
assert.equal(state.draft.id, 'obfuscator-nnnnnnnnnn')
state.items.splice(2, 1)
await component.methods.persistCurrent.call(state)
assert.deepEqual(saved.rule_by_obfuscator_items.map(item => item.id), ['obfuscator-10001', 'obfuscator-aaaaaaaaaa'])
