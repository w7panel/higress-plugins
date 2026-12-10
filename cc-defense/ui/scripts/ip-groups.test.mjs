import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import test from 'node:test'

const source = readFileSync(new URL('../src/views/IpGroupsView.vue', import.meta.url), 'utf8')
  .match(/<script>([\s\S]*?)<\/script>/)[1]
  .replace(/^import .+$/gm, '')
  .replace('export default {', 'module.exports = {')
const module = { exports: {} }
runInNewContext(source, { module, RegionSelector: {}, IconDownload: {}, IconPlus: {}, clone: value => value, pluginState: { config: {}, configScope: 'global' } })

const reserved = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
  '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
  '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
  '240.0.0.0/4', '255.255.255.255/32',
]

test('IPv4 reserved shortcut appends missing ranges and keeps existing text', () => {
  const view = { draft: { cidrText: '2001:db8::/32\r\n 10.0.0.0/8 ' } }
  module.exports.methods.addReservedIpv4.call(view)
  assert.equal(view.draft.cidrText, `2001:db8::/32\r\n 10.0.0.0/8 \n${reserved.filter(value => value !== '10.0.0.0/8').join('\n')}`)
  module.exports.methods.addReservedIpv4.call(view)
  assert.equal(view.draft.cidrText.split('\n').length, 15)
})

test('IPv4 reserved shortcut fills an empty CIDR field', () => {
  const view = { draft: { cidrText: '' } }
  module.exports.methods.addReservedIpv4.call(view)
  assert.equal(view.draft.cidrText, reserved.join('\n'))
})
