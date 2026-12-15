<template>
  <section class="page">
    <a-spin v-if="checkingMetrics" tip="正在检查流量监测应用" />
    <a-alert v-else-if="metricsError" type="error">{{ metricsError }} <a-link @click="load">重试</a-link></a-alert>
    <div v-else-if="!hasMetrics" class="metrics-empty">
      <a-empty>流量监测应用未安装，<a-link @click="installTraffic">点击安装</a-link></a-empty>
    </div>
    <template v-else>
    <div class="filters">
      <a-input v-if="pluginState.configScope === 'global'" v-model="domain" placeholder="域名" allow-clear @press-enter="search" />
      <a-input v-model="sourceIp" placeholder="源 IP" allow-clear @press-enter="search" />
      <a-input v-model="keyword" placeholder="请求路径" allow-clear @press-enter="search" />
      <a-range-picker v-model="range" show-time value-format="YYYY-MM-DD HH:mm:ss" @change="search" />
      <a-button type="primary" :loading="loading" @click="search"><template #icon><icon-search /></template>查询</a-button>
    </div>
    <a-tabs v-model:active-key="view" @change="search">
      <a-tab-pane key="events" title="攻击事件" />
      <a-tab-pane key="logs" title="攻击日志" />
    </a-tabs>
    <a-alert v-if="error" type="error">{{ error }}</a-alert>
    <a-table :columns="columns" :data="rows" :loading="loading" row-key="key" :pagination="false" :scroll="{ x: 960 }">
      <template #source="{ record }">
        <div class="log-ip">{{ record.sourceIp || '—' }} <a-link class="join-ip-group" v-if="editableGroups.length && record.sourceIp" @click="addIp = record.sourceIp">加入 IP 组</a-link></div>
        <ip-region :ip="record.sourceIp" />
      </template>
      <template #request="{ record }">
        <div>{{ record.request }}</div>
        <small v-if="view === 'logs'">{{ record.method || '—' }} · {{ record.status || '—' }}</small>
      </template>
      <template #rule="{ record }">
        <div>{{ record.ruleId || '—' }}</div>
        <a-tooltip :content="record.ruleDetail || '—'"><small class="rule-detail">{{ record.ruleDetail || '—' }}</small></a-tooltip>
      </template>
    </a-table>
    <a-modal :visible="!!addIp" title="将源 IP 加入 IP 组" :footer="false" @cancel="addIp = ''">
      <p>{{ addIp }}</p>
      <a-select popup-container=".arco-modal" v-model="selectedGroup" placeholder="选择 IP 组"><a-option v-for="group in editableGroups" :key="group.id" :value="group.id">{{ group.name }}</a-option></a-select>
      <div class="modal-actions"><a-button @click="addIp = ''">取消</a-button><a-button type="primary" :loading="addingIp" @click="appendIp">确定</a-button></div>
    </a-modal>
    <div class="pager"><a-button :disabled="page <= 1 || loading" @click="changePage(-1)">上一页</a-button><span>第 {{ page }} 页</span><a-button :disabled="!hasMore || loading" @click="changePage(1)">下一页</a-button></div>
    </template>
  </section>
</template>

<script>
import { clone, getPluginProps, persistPluginConfig, pluginState } from '@/utils/plugin-config'
import { buildMatch } from '@/utils/service-match.mjs'
import { openTrafficInstall, trafficInstalled } from '@/utils/traffic-metrics.mjs'
import { IconSearch } from '@arco-design/web-vue/es/icon'
import IpRegion from '../../../../shared/ip-region/IpRegion.vue'

const dateTime = date => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')} ${String(date.getHours()).padStart(2, '0')}:${String(date.getMinutes()).padStart(2, '0')}:${String(date.getSeconds()).padStart(2, '0')}`
const startOfToday = () => { const date = new Date(); date.setHours(0, 0, 0, 0); return date }
const displayTime = value => value && !Number.isNaN(new Date(value).getTime()) ? dateTime(new Date(value)) : '—'
const actionNames = { block: '禁止访问', challenge: '人机验证', observe: '观察放行' }
const columns = {
  events: [
    { title: '源 IP', slotName: 'source', width: 200 }, { title: '请求信息', slotName: 'request' },
    { title: '攻击次数', dataIndex: 'attacks' }, { title: '持续时间', dataIndex: 'duration' },
    { title: '执行动作', dataIndex: 'action', width: 110 }, { title: '开始时间', dataIndex: 'startTime', width: 175 },
  ],
  logs: [
    { title: '源 IP', slotName: 'source', width: 200 },
    { title: '请求信息', slotName: 'request' }, { title: '触发规则', slotName: 'rule', width: 260 },
    { title: '执行动作', dataIndex: 'action', width: 110 }, { title: '时间', dataIndex: 'time', width: 175 },
  ],
}

export default {
  components: { IconSearch, IpRegion },
  data() {
    const start = startOfToday(); const end = new Date(start); end.setDate(end.getDate() + 1)
    return { pluginState, view: 'events', domain: '', sourceIp: '', keyword: '', range: [dateTime(start), dateTime(end)], page: 1, rows: [], hasMore: false, loading: false, error: '', checkingMetrics: false, hasMetrics: false, metricsError: '', addIp: '', selectedGroup: '', addingIp: false }
  },
  computed: { columns() { return columns[this.view] }, editableGroups() { return pluginState.config.ip_groups || [] } },
  mounted() { this.load() },
  methods: {
    async appendIp() {
      const group = this.editableGroups.find(item => item.id === this.selectedGroup)
      if (!group) return this.$message.error('请选择 IP 组')
      const ip = this.addIp.trim()
      try { buildMatch('ip', 'exact', ip, false) } catch { return this.$message.error('源 IP 无效') }
      const cidr = `${ip}/${ip.includes(':') ? 128 : 32}`
      if ((group.cidrs || []).includes(cidr)) return this.$message.warning('此 IP 已在该组中')
      const groups = clone(this.editableGroups)
      const selected = groups.find(item => item.id === group.id)
      selected.cidrs = [...(selected.cidrs || []), cidr]
      this.addingIp = true
      try {
        await persistPluginConfig({ ...clone(pluginState.config), ip_groups: groups }, ['ip_groups'])
        this.addIp = ''; this.selectedGroup = ''
        this.$message.success('已加入 IP 组')
      } catch (error) { this.$message.error(error.message || '加入失败') }
      finally { this.addingIp = false }
    },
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
        this.rows = data.list.filter(row => row.action !== 'pass').map((row, index) => ({ ...row, key: `${this.page}-${index}`, request: this.view === 'events' ? (row.domain || '—') : `${row.domain || ''}${row.path || ''}`,
          action: actionNames[row.action] || row.action || '—',
          time: displayTime(row.time), startTime: displayTime(row.startTime),
          duration: row.startTime && row.time ? `${Math.max(0, Math.ceil((new Date(row.time) - new Date(row.startTime)) / 1000))} 秒` : '—' }))
      } catch (error) { this.rows = []; this.hasMore = false; this.error = error.message || '查询失败' }
      finally { this.loading = false }
    },
  },
}
</script>

<style scoped>.log-ip{overflow-wrap:anywhere}.filters{display:flex;flex-wrap:wrap;gap:12px;margin:0 0 16px}.filters>*{min-width:140px;max-width:260px}.pager{display:flex;justify-content:center;align-items:center;gap:16px;margin-top:20px}.metrics-empty{display:flex;align-items:center;justify-content:center;min-height:360px}small{color:#86909c}.rule-detail{display:block;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.modal-actions{display:flex;justify-content:flex-end;gap:12px;margin-top:20px}.page :deep(.join-ip-group){opacity:0;white-space:nowrap}.page :deep(.arco-table-tr:hover .join-ip-group),.page :deep(.arco-table-tr:focus-within .join-ip-group){opacity:1}@media(hover:none){.page :deep(.join-ip-group){opacity:1}}</style>
