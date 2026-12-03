const trafficApps = '/apis/w7panel.w7.com/v1alpha1/namespaces/default/appgroups'
const trafficId = value => String(value || '').trim().toLowerCase().replaceAll('_', '-') === 'metrics-traffic'

export function formatLogTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (!Number.isFinite(date.getTime())) return value
  const pad = number => String(number).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

export function defaultLogRange(now = new Date()) {
  const start = new Date(now)
  start.setHours(0, 0, 0, 0)
  const end = new Date(start)
  end.setDate(end.getDate() + 1)
  return [formatLogTime(start), formatLogTime(end)]
}

export function formatDuration(start, end) {
  const minutes = Math.max(1, Math.ceil((new Date(end) - new Date(start)) / 60000))
  if (!Number.isFinite(minutes)) return '—'
  if (minutes < 60) return `${minutes}分钟`
  if (minutes < 1440) return `${Math.floor(minutes / 60)}小时${minutes % 60 ? `${minutes % 60}分钟` : ''}`
  return `${Math.floor(minutes / 1440)}天${minutes % 1440 >= 60 ? `${Math.floor(minutes % 1440 / 60)}小时` : ''}`
}

export async function trafficInstalled(props) {
  if (typeof props.k8sproxy !== 'function') throw new Error('当前面板未提供 Kubernetes 代理接口')
  const response = await props.k8sproxy(trafficApps)
  if (!response.ok) throw new Error(`检查流量监测应用失败（${response.status}）`)
  const groups = (await response.json())?.items
  if (!Array.isArray(groups)) throw new Error('流量监测应用列表格式无效')
  if (!groups.some(group => trafficId(group?.spec?.identifie || group?.metadata?.annotations?.['w7.cc/identifie'] || group?.metadata?.name))) return false
  const service = await props.k8sproxy('/api/v1/namespaces/default/services/metrics-traffic')
  if (service.status === 404) return false
  if (!service.ok) throw new Error(`检查流量监测服务失败（${service.status}）`)
  return true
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

export async function fetchWafLogs(props, domain, { view = 'events', page = 1, range = [], status = '', keyword = '', sourceIp = '', minAttacks, action = '' } = {}) {
  if (typeof props.panelProxy !== 'function') throw new Error('当前面板未提供监控查询代理接口')
  const query = new URLSearchParams({ view, page: String(page), pageSize: '20' })
  if (domain) query.set('domain', domain)
  if (status) query.set('status', status)
  if (keyword) query.set('keyword', keyword)
  if (sourceIp) query.set('sourceIp', sourceIp)
  if (minAttacks) query.set('minAttacks', String(minAttacks))
  if (action) query.set('action', action)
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
  return { list: data.list.map((row, index) => ({ ...row, time: formatLogTime(row.time), ...(view === 'events' ? { startTime: formatLogTime(row.startTime), duration: formatDuration(row.startTime, row.time) } : {}), key: `${view}-${page}-${index}` })), hasMore: !!data.hasMore }
}
