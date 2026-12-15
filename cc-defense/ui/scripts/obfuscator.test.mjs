import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { buildMatch, formatMatchCondition, readMatch } from '../src/utils/service-match.mjs'

const source = readFileSync(new URL('../src/views/ObfuscatorView.vue', import.meta.url), 'utf8')
const script = source.match(/<script>([\s\S]*?)<\/script>/)?.[1].replace(/^import .*$/gm, '').replace('export default', 'module.exports =')
const module = { exports: {} }
const pluginState = { config: { rule_by_obfuscator_items: [
  { id: 'obfuscator-10001', limit_by_header: 'x-test', limit_keys: [{ key: 'old' }], encrypt_css: false },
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
assert.deepEqual([state.draft.encrypt_html, state.draft.encrypt_css, state.draft.encrypt_js], [true, true, true])
Object.assign(state.draft, { name: 'x-test', matchValue: 'new', encrypt_html: false, encrypt_js: false })
component.methods.confirmDraft.call({ ...state, save: () => {} })
assert.equal(state.items[0].id, 'obfuscator-10001')
assert.equal(state.items[2].id, 'obfuscator-nnnnnnnnnn')
await component.methods.persistCurrent.call(state)
assert.deepEqual(saved.rule_by_obfuscator_items.map(item => item.id), ['obfuscator-10001', 'obfuscator-aaaaaaaaaa', 'obfuscator-nnnnnnnnnn'])
assert.equal(Object.hasOwn(saved.rule_by_obfuscator_items[0], 'encrypt_html'), false)
pluginState.config = saved
const reloaded = { ...state, ...component.data(), save: () => {} }
component.methods.edit.call(reloaded, reloaded.items[2])
assert.equal(reloaded.draft.id, 'obfuscator-nnnnnnnnnn')
assert.deepEqual([reloaded.draft.encrypt_html, reloaded.draft.encrypt_css, reloaded.draft.encrypt_js], [false, true, false])
component.methods.edit.call(reloaded, reloaded.items[0])
assert.deepEqual([reloaded.draft.encrypt_html, reloaded.draft.encrypt_css, reloaded.draft.encrypt_js], [true, false, true])
assert.equal(reloaded.items[0].encrypt_html, undefined)
component.methods.confirmDraft.call(reloaded)
await component.methods.persistCurrent.call(reloaded)
assert.equal(saved.rule_by_obfuscator_items[0].encrypt_html, true)
assert.equal(saved.rule_by_obfuscator_items[0].encrypt_css, false)
assert.equal(saved.rule_by_obfuscator_items[0].encrypt_js, true)
assert.equal(Object.hasOwn(saved.rule_by_obfuscator_items[1], 'encrypt_html'), false)
state.items.splice(2, 1)
await component.methods.persistCurrent.call(state)
assert.deepEqual(saved.rule_by_obfuscator_items.map(item => item.id), ['obfuscator-10001', 'obfuscator-aaaaaaaaaa'])
