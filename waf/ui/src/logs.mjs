const trafficApps = '/apis/w7panel.w7.com/v1alpha1/namespaces/default/appgroups'
const trafficId = value => String(value || '').trim().toLowerCase().replaceAll('_', '-') === 'metrics-traffic'

export function formatLogTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return value
  const pad = number => String(number).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

export async function trafficInstalled(props) {
  if (typeof props.k8sproxy !== 'function') throw new Error('当前面板未提供 Kubernetes 代理接口')
  const response = await props.k8sproxy(trafficApps)
  if (!response.ok) throw new Error(`检查流量监测应用失败（${response.status}）`)
  const groups = (await response.json())?.items
  if (!Array.isArray(groups)) throw new Error('流量监测应用列表格式无效')
  return groups.some(group => trafficId(group?.spec?.identifie || group?.metadata?.annotations?.['w7.cc/identifie'] || group?.metadata?.name))
}

export async function openTrafficInstall(props) {
  if (typeof props.handles?.toStoreInstall !== 'function') throw new Error('当前面板未提供应用安装入口')
  const response = await fetch('https://zm.w7.com/zpk-market/formula/list', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ page: 1, limit: 500, tag: '监控插件' }),
  })
  if (!response.ok) throw new Error(`查询流量监测应用失败（${response.status}）`)
  const body = await response.json()
  const rows = body?.data?.list ?? body?.list
  const url = Array.isArray(rows) && rows.find(row => trafficId(row.identify))?.formula_url
  if (!url) throw new Error('应用市场中未找到流量监测应用')
  await props.handles.toStoreInstall(url)
}

export async function fetchWafLogs(props, domain, { view = 'events', page = 1, range = [], status = '', keyword = '' } = {}) {
  if (typeof props.panelProxy !== 'function') throw new Error('当前面板未提供监控查询代理接口')
  const query = new URLSearchParams({ view, page: String(page), pageSize: '20' })
  if (domain) query.set('domain', domain)
  if (status) query.set('status', status)
  if (keyword) query.set('keyword', keyword)
  if (range.length === 2 && range[0] && range[1]) {
    const start = new Date(String(range[0]).replace(' ', 'T'))
    const end = new Date(String(range[1]).replace(' ', 'T'))
    if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || start >= end) throw new Error('请选择有效的时间范围')
    query.set('start', start.toISOString())
    query.set('end', end.toISOString())
  }
  const response = await props.panelProxy(`namespaces/default/services/metrics-traffic:8080/proxy/api/v1/traffic/waf-logs?${query}`)
  const payload = await response.json().catch(() => null)
  if (!response.ok) throw new Error(payload?.msg || `读取防护日志失败（${response.status}）`)
  const data = payload?.data
  if (!Array.isArray(data?.list)) throw new Error('防护日志响应格式无效')
  return { list: data.list.map((row, index) => ({ ...row, time: formatLogTime(row.time), key: `${view}-${page}-${index}` })), hasMore: !!data.hasMore }
}
