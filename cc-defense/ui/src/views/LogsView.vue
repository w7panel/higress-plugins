<template>
  <section class="page">
    <a-spin v-if="checkingMetrics" tip="正在检查流量监测应用" />
    <a-alert v-else-if="metricsError" type="error">{{ metricsError }} <a-link @click="load">重试</a-link></a-alert>
    <div v-else-if="!hasMetrics" class="metrics-empty">
      <a-empty>流量监测应用未安装，<a-link @click="installTraffic">点击安装</a-link></a-empty>
    </div>
    <template v-else>
    <div class="filters">
      <a-select v-model="view" aria-label="日志视图" @change="search"><a-option value="events">汇总事件</a-option><a-option value="logs">逐条日志</a-option></a-select>
      <a-input v-if="pluginState.configScope === 'global'" v-model="domain" placeholder="域名" allow-clear @press-enter="search" />
      <a-input v-model="sourceIp" placeholder="源 IP" allow-clear @press-enter="search" />
      <a-input v-model="keyword" placeholder="请求路径" allow-clear @press-enter="search" />
      <a-range-picker v-model="range" show-time value-format="YYYY-MM-DD HH:mm:ss" @change="search" />
      <a-button type="primary" :loading="loading" @click="search">查询</a-button>
    </div>
    <a-alert v-if="error" type="error">{{ error }}</a-alert>
    <a-table :columns="columns" :data="rows" :loading="loading" row-key="key" :pagination="false" :scroll="{ x: 960 }" />
    <div class="pager"><a-button :disabled="page <= 1 || loading" @click="changePage(-1)">上一页</a-button><span>第 {{ page }} 页</span><a-button :disabled="!hasMore || loading" @click="changePage(1)">下一页</a-button></div>
    </template>
  </section>
</template>

<script>
import { getPluginProps, pluginState } from '@/utils/plugin-config'
import { openTrafficInstall, trafficInstalled } from '@/utils/traffic-metrics.mjs'

const dateTime = date => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')} ${String(date.getHours()).padStart(2, '0')}:${String(date.getMinutes()).padStart(2, '0')}:${String(date.getSeconds()).padStart(2, '0')}`
const startOfToday = () => { const date = new Date(); date.setHours(0, 0, 0, 0); return date }
const displayTime = value => value && !Number.isNaN(new Date(value).getTime()) ? dateTime(new Date(value)) : '—'
const actionNames = { block: '禁止访问', challenge: '人机验证', pass: '验证通过' }
const periods = { 1: '每秒', 60: '每分钟', 3600: '每小时', 86400: '每天' }
const selectors = { header: '请求 Header', param: 'URL 参数', cookie: 'Cookie', consumer: 'Consumer', per_header: '请求 Header', per_param: 'URL 参数', per_cookie: 'Cookie', per_consumer: 'Consumer', per_ip: '源 IP' }
function ruleName(id = '') {
  const [kind, selector, name] = id.split(':')
  if (kind === 'global') return `全局限流 · 第 ${Number(selector) + 1} 条`
  if (kind === 'list') return '黑名单'
  const direct = kind === 'block'
  const type = direct ? selector : kind
  if (!selectors[type]) return id || '—'
  const field = type === 'per_ip' ? selectors[type] : `${selectors[type]} ${direct ? name : selector}`
  return `${direct ? '直接封禁' : '动态限流'} · ${field}${direct ? '' : `（${periods[name] || name}）`}`
}
const columns = {
  events: [
    { title: '源 IP', dataIndex: 'sourceIp', width: 130 }, { title: '请求信息', dataIndex: 'request' },
    { title: '触发次数', dataIndex: 'triggerCount' }, { title: '通过次数', dataIndex: 'passCount' },
    { title: '开始时间', dataIndex: 'startTime', width: 175 }, { title: '持续时间', dataIndex: 'duration' },
  ],
  logs: [
    { title: '时间', dataIndex: 'time', width: 175 }, { title: '源 IP', dataIndex: 'sourceIp', width: 130 },
    { title: '请求信息', dataIndex: 'request', width: 180 }, { title: '处理动作', dataIndex: 'action', width: 100 },
    { title: '状态码', dataIndex: 'status', width: 80 }, { title: '触发规则', dataIndex: 'ruleLabel', width: 260 },
  ],
}

export default {
  data() {
    const start = startOfToday(); const end = new Date(start); end.setDate(end.getDate() + 1)
    return { pluginState, view: 'events', domain: '', sourceIp: '', keyword: '', range: [dateTime(start), dateTime(end)], page: 1, rows: [], hasMore: false, loading: false, error: '', checkingMetrics: false, hasMetrics: false, metricsError: '' }
  },
  computed: { columns() { return columns[this.view] } },
  mounted() { this.load() },
  methods: {
    search() { this.page = 1; this.load() },
    changePage(delta) { this.page += delta; this.load() },
    async installTraffic() { try { await openTrafficInstall(getPluginProps()) } catch (error) { this.$message.error(error.message) } },
    async load() {
      this.loading = true; this.error = ''
      try {
        const props = getPluginProps()
        if (!this.hasMetrics) {
          this.checkingMetrics = true; this.metricsError = ''
          try { this.hasMetrics = await trafficInstalled(props) }
          catch (error) { this.metricsError = error.message || '检查流量监测应用失败' }
          finally { this.checkingMetrics = false }
        }
        if (!this.hasMetrics || this.metricsError) return
        if (typeof props.panelProxy !== 'function') throw new Error('当前面板未提供日志查询代理')
        const query = new URLSearchParams({ view: this.view, page: String(this.page), pageSize: '20' })
        const domain = pluginState.configScope === 'rule' ? pluginState.domain : this.domain.trim()
        if (domain) query.set('domain', domain)
        if (this.sourceIp.trim()) query.set('sourceIp', this.sourceIp.trim())
        if (this.keyword.trim()) query.set('keyword', this.keyword.trim())
        if (this.range?.length === 2) {
          const start = new Date(this.range[0].replace(' ', 'T')); const end = new Date(this.range[1].replace(' ', 'T'))
          if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || start >= end || end - start > 30 * 86400000) throw new Error('时间范围应在 30 天以内')
          query.set('start', start.toISOString()); query.set('end', end.toISOString())
        }
        const response = await props.panelProxy(`namespaces/default/services/metrics-traffic:8080/proxy/api/v1/traffic/cc-logs?${query}`)
        const payload = await response.json().catch(() => null)
        if (!response.ok) throw new Error(payload?.msg || `查询失败（${response.status}）`)
        const data = payload?.data
        if (!Array.isArray(data?.list)) throw new Error('日志响应格式无效')
        this.hasMore = !!data.hasMore
        this.rows = data.list.map((row, index) => ({ ...row, key: `${this.page}-${index}`, request: `${row.domain || ''}${row.path || ''}`,
          action: actionNames[row.action] || row.action || '—', ruleLabel: ruleName(row.ruleId),
          time: displayTime(row.time), startTime: displayTime(row.startTime),
          duration: row.startTime && row.time ? `${Math.max(0, Math.ceil((new Date(row.time) - new Date(row.startTime)) / 1000))} 秒` : '—' }))
      } catch (error) { this.rows = []; this.hasMore = false; this.error = error.message || '查询失败' }
      finally { this.loading = false }
    },
  },
}
</script>

<style scoped>.filters{display:flex;flex-wrap:wrap;gap:12px;margin:0 0 16px}.filters>*{min-width:140px;max-width:260px}.pager{display:flex;justify-content:center;align-items:center;gap:16px;margin-top:20px}.metrics-empty{display:flex;align-items:center;justify-content:center;min-height:360px}</style>
