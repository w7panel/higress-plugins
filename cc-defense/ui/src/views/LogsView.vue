<template>
  <section class="page">
    <h1>防护日志</h1>
    <div class="filters">
      <a-select v-model="view" aria-label="日志视图" @change="search"><a-option value="events">汇总事件</a-option><a-option value="logs">逐条日志</a-option></a-select>
      <a-input v-if="pluginState.configScope === 'global'" v-model="domain" placeholder="域名" allow-clear @press-enter="search" />
      <a-input v-model="sourceIp" placeholder="源 IP" allow-clear @press-enter="search" />
      <a-input v-model="keyword" placeholder="请求路径" allow-clear @press-enter="search" />
      <a-range-picker v-model="range" show-time value-format="YYYY-MM-DD HH:mm:ss" @change="search" />
      <a-button type="primary" :loading="loading" @click="search">查询</a-button>
    </div>
    <a-alert v-if="error" type="error">{{ error }}</a-alert>
    <a-table :columns="columns" :data="rows" :loading="loading" row-key="key" :pagination="false" />
    <div class="pager"><a-button :disabled="page <= 1 || loading" @click="changePage(-1)">上一页</a-button><span>第 {{ page }} 页</span><a-button :disabled="!hasMore || loading" @click="changePage(1)">下一页</a-button></div>
  </section>
</template>

<script>
import { getPluginProps, pluginState } from '@/utils/plugin-config'

const dateTime = date => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')} ${String(date.getHours()).padStart(2, '0')}:${String(date.getMinutes()).padStart(2, '0')}:${String(date.getSeconds()).padStart(2, '0')}`
const startOfToday = () => { const date = new Date(); date.setHours(0, 0, 0, 0); return date }
const columns = {
  events: [
    { title: '源 IP', dataIndex: 'sourceIp' }, { title: '请求信息', dataIndex: 'request' },
    { title: '触发次数', dataIndex: 'triggerCount' }, { title: '通过次数', dataIndex: 'passCount' },
    { title: '开始时间', dataIndex: 'startTime' }, { title: '持续时间', dataIndex: 'duration' },
  ],
  logs: [
    { title: '时间', dataIndex: 'time' }, { title: '源 IP', dataIndex: 'sourceIp' },
    { title: '请求信息', dataIndex: 'request' }, { title: '处理动作', dataIndex: 'action' },
    { title: '状态码', dataIndex: 'status' }, { title: '规则', dataIndex: 'ruleId' },
  ],
}

export default {
  data() {
    const start = startOfToday(); const end = new Date(start); end.setDate(end.getDate() + 1)
    return { pluginState, view: 'events', domain: '', sourceIp: '', keyword: '', range: [dateTime(start), dateTime(end)], page: 1, rows: [], hasMore: false, loading: false, error: '' }
  },
  computed: { columns() { return columns[this.view] } },
  mounted() { this.load() },
  methods: {
    search() { this.page = 1; this.load() },
    changePage(delta) { this.page += delta; this.load() },
    async load() {
      this.loading = true; this.error = ''
      try {
        const props = getPluginProps()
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
          duration: row.startTime && row.time ? `${Math.max(0, Math.ceil((new Date(row.time) - new Date(row.startTime)) / 1000))} 秒` : '—' }))
      } catch (error) { this.rows = []; this.hasMore = false; this.error = error.message || '查询失败' }
      finally { this.loading = false }
    },
  },
}
</script>

<style scoped>.page{padding:24px}.filters{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}.filters>*{min-width:140px;max-width:260px}.pager{display:flex;justify-content:center;align-items:center;gap:16px;margin-top:20px}</style>
