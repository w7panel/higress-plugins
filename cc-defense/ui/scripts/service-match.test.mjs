import assert from 'node:assert/strict'
import test from 'node:test'
import { buildMatch, formatMatchCondition, readMatch } from '../src/utils/service-match.mjs'

test('list condition text keeps type, name, mode and value in one format', () => {
  assert.equal(formatMatchCondition('请求 Header', 'fafasfsa', 'exact', '123', false), '请求 Header[fafasfsa] 精准匹配 123')
  assert.equal(formatMatchCondition('请求 Header', 'fafasfsa', 'exact', '', true), '请求 Header[fafasfsa] 全量匹配')
  assert.equal(formatMatchCondition('请求 Header', 'User-Agent', 'regex', 'Bytespider', false), '请求 Header[User-Agent] 正则匹配 Bytespider')
  assert.equal(formatMatchCondition('请求 源IP', 'from-remote-addr', 'group', '可信 IP', false), '请求 源IP[from-remote-addr] IP 组匹配 可信 IP')
})

test('exact, prefix, regex and all-value rules use the correct selectors', () => {
  assert.deepEqual(buildMatch('header', 'exact', 'alice', false), { selector: 'limit_by_header', key: 'alice' })
  assert.deepEqual(readMatch('limit_by_header', '*'), { type: 'header', mode: 'exact', value: '*', all: false })
  const prefix = buildMatch('cookie', 'prefix', 'a.b', false)
  assert.deepEqual(prefix, { selector: 'limit_by_per_cookie', key: 'regexp:^a\\.b' })
  assert.deepEqual(readMatch(prefix.selector, prefix.key), { type: 'cookie', mode: 'prefix', value: 'a.b', all: false })
  assert.deepEqual(buildMatch('param', 'regex', '^a.+$', false), { selector: 'limit_by_per_param', key: 'regexp:^a.+$' })
  assert.deepEqual(buildMatch('header', 'exact', '', true), { selector: 'limit_by_per_header', key: '*' })
  for (const type of ['header', 'param', 'cookie']) {
    for (const mode of ['exact', 'prefix', 'regex']) assert.deepEqual(buildMatch(type, mode, '', true), { selector: `limit_by_per_${type}`, key: '*' })
  }
  for (const mode of ['range', 'group']) assert.deepEqual(buildMatch('ip', mode, '', true), { selector: 'limit_by_per_ip', key: '0.0.0.0/0' })
})

test('IP and CIDR modes reject the wrong value shape', () => {
  assert.equal(buildMatch('ip', 'exact', '192.0.2.1', false).key, '192.0.2.1')
  assert.deepEqual(buildMatch('ip', 'range', '1.1.1.1', false), { selector: 'limit_by_per_ip', key: '1.1.1.1' })
  assert.deepEqual(buildMatch('ip', 'range', '2001:db8::1', false), { selector: 'limit_by_per_ip', key: '2001:db8::1' })
  assert.equal(buildMatch('ip', 'range', '192.0.2.0/24', false).key, '192.0.2.0/24')
  assert.throws(() => buildMatch('ip', 'exact', '192.0.2.0/24', false), /IP/)
  assert.throws(() => buildMatch('ip', 'range', '192.0.2.0/33', false), /CIDR/)
  assert.throws(() => buildMatch('ip', 'range', '999.0.2.0/24', false), /CIDR/)
})

test('IP groups keep a stable reference in source IP rules', () => {
  assert.deepEqual(buildMatch('ip', 'group', 'group-1', false), { selector: 'limit_by_per_ip', key: 'group:group-1' })
  assert.deepEqual(readMatch('limit_by_per_ip', 'group:group-1'), { type: 'ip', mode: 'group', value: 'group-1', all: false })
})
