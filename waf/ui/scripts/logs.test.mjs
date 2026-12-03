import assert from 'node:assert/strict'
import { test } from 'node:test'
import { defaultLogRange, fetchWafLogs, formatDuration, formatLogTime, openTrafficInstall, trafficInstalled } from '../src/logs.mjs'

test('WAF log time uses local date and second precision', () => {
  assert.equal(formatLogTime('2026-11-30T16:29:20'), '2026-11-30 16:29:20')
  assert.match(formatLogTime('2026-11-30T08:29:20Z'), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/)
  assert.equal(formatLogTime(null), '—')
})

test('log range defaults to local midnight through next midnight', () => {
  assert.deepEqual(defaultLogRange(new Date(2026, 11, 31, 16, 30)), ['2026-12-31 00:00:00', '2027-01-01 00:00:00'])
})

test('WAF event duration has a one minute minimum', () => {
  assert.equal(formatDuration('2026-11-30T08:00:00Z', '2026-11-30T08:00:00Z'), '1分钟')
  assert.equal(formatDuration('2026-11-30T08:00:00Z', '2026-11-30T09:01:00Z'), '1小时1分钟')
  assert.equal(formatDuration('', ''), '—')
})

test('traffic plugin requires its AppGroup and log Service', async () => {
  const appGroups = '/apis/w7panel.w7.com/v1alpha1/namespaces/default/appgroups'
  const logService = '/api/v1/namespaces/default/services/metrics-traffic'
  const group = { metadata: { name: 'metrics-traffic-wijvhtpk' }, spec: { identifie: 'metrics_traffic' } }
  assert.equal(await trafficInstalled({ k8sproxy: async value => {
    if (value === appGroups) return { ok: true, json: async () => ({ items: [{ metadata: { name: 'w7panel-metrics' } }, group] }) }
    assert.equal(value, logService)
    return { ok: true }
  } }), true)
  assert.equal(await trafficInstalled({ k8sproxy: async () => ({ ok: true, json: async () => ({ items: [{ metadata: { name: 'w7panel-metrics' } }] }) }) }), false)
  assert.equal(await trafficInstalled({ k8sproxy: async value => value === appGroups
    ? { ok: true, json: async () => ({ items: [group] }) }
    : { ok: false, status: 404 } }), false)
  await assert.rejects(trafficInstalled({ k8sproxy: async () => ({ ok: false, status: 403 }) }), /403/)
})

test('missing traffic plugin opens its market install page', async () => {
  const originalFetch = globalThis.fetch
  const urls = []
  globalThis.fetch = async (url, options) => {
    assert.equal(url, 'https://zm.w7.com/zpk-market/formula/list')
    assert.equal(JSON.parse(options.body).tag, '监控插件')
    return { ok: true, json: async () => ({ data: { list: [
      { identify: 'metrics-audit', formula_url: 'https://example.test/audit' },
      { identify: 'metrics_traffic', formula_url: 'https://example.test/traffic' },
    ] } }) }
  }
  try {
    await openTrafficInstall({ handles: { toStoreInstall: url => urls.push(url) } })
    assert.deepEqual(urls, ['https://example.test/traffic'])
  } finally { globalThis.fetch = originalFetch }
})

test('WAF views pass filters and pagination to metrics-traffic', async () => {
  const calls = []
  const props = { panelProxy: async path => {
    calls.push(path)
    return { ok: true, json: async () => ({ data: { list: [{ time: '2026-11-20T00:00:00Z', startTime: '2026-11-19T23:58:00Z', path: '/blocked/', ruleIds: ['942100', '932260'] }], hasMore: true } }) }
  } }
  const result = await fetchWafLogs(props, 'example.com', { view: 'events', page: 2, status: '403', keyword: 'blocked', sourceIp: '192.0.2.1', minAttacks: 10, action: 'block', range: ['2026-11-20 00:00:00', '2026-11-20 01:00:00'] })
  const url = new URL(calls[0], 'http://example.test/')
  assert.equal(url.searchParams.get('domain'), 'example.com')
  assert.equal(url.searchParams.get('view'), 'events')
  assert.equal(url.searchParams.get('page'), '2')
  assert.equal(url.searchParams.get('status'), '403')
  assert.equal(url.searchParams.get('keyword'), 'blocked')
  assert.equal(url.searchParams.get('sourceIp'), '192.0.2.1')
  assert.equal(url.searchParams.get('minAttacks'), '10')
  assert.equal(url.searchParams.get('action'), 'block')
  assert.ok(url.searchParams.get('start'))
  assert.equal(result.hasMore, true)
  assert.equal(result.list[0].key, 'events-2-0')
  assert.match(result.list[0].time, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/)
  assert.match(result.list[0].startTime, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/)
  assert.equal(result.list[0].duration, '2分钟')
  assert.deepEqual(result.list[0].ruleIds, ['942100', '932260'])
  const rawLogs = await fetchWafLogs(props, 'example.com', { view: 'logs' })
  assert.equal(rawLogs.list[0].time, result.list[0].time)
  await assert.rejects(fetchWafLogs(props, '', { range: ['bad', 'date'] }), /有效的时间范围/)
})
