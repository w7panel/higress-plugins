<template>
  <main class="waf-page">
    <section class="settings">
      <div class="setting-row">
        <strong>防护开关</strong>
        <div class="protection-controls">
          <a-switch :model-value="active.enabled" :disabled="followingGlobal" checked-text="开启" unchecked-text="关闭" @change="setEnabled" />
          <a-popconfirm v-if="scope === 'rule'" :popup-visible="confirmFollowVisible" content="勾选后将清理当前域名配置并跟随全局，是否确认？" @ok="confirmFollowingGlobal" @cancel="confirmFollowVisible = false">
            <a-checkbox :model-value="followingGlobal" @change="setFollowingGlobal">跟随全局</a-checkbox>
          </a-popconfirm>
        </div>
      </div>
      <div class="setting-row">
        <strong>防护模式</strong>
        <a-radio-group :model-value="effective.protectionMode" :disabled="followingGlobal || !active.enabled" @change="value => active.protectionMode = value">
          <a-radio value="custom">拦截模式<small>发现攻击后拦截并记录</small></a-radio>
          <a-radio value="observe">观察模式<small>只记录攻击事件</small></a-radio>
          <a-radio value="maintenance">维护模式<small>返回站点维护页面</small></a-radio>
        </a-radio-group>
      </div>
      <div class="setting-row">
        <strong>防护强度</strong>
        <a-radio-group :model-value="effective.paranoiaLevel" :disabled="followingGlobal || !active.enabled" @change="value => active.paranoiaLevel = value">
          <a-radio v-for="(label, index) in ['平衡', '增强', '严格', '极限']" :key="index" :value="index + 1">{{ label }}（PL{{ index + 1 }}）</a-radio>
        </a-radio-group>
      </div>
      <div class="setting-row">
        <strong>过滤强度</strong>
        <div class="filters">
          <a-checkbox :model-value="true" disabled>请求头</a-checkbox>
          <a-checkbox :model-value="true" disabled>响应头</a-checkbox>
          <a-checkbox :model-value="effective.requestBodyAccess" :disabled="followingGlobal || !active.enabled" @change="value => active.requestBodyAccess = value">请求体</a-checkbox>
          <a-checkbox :model-value="effective.responseBodyAccess" :disabled="followingGlobal || !active.enabled" @change="value => active.responseBodyAccess = value">响应体</a-checkbox>
        </div>
      </div>
      <div class="summary">当前状态：<strong :class="effective.enabled ? 'on' : 'off'">{{ effective.enabled ? '开启防护' : '关闭防护' }}</strong>
        <span>已启用防护规则：{{ enabledRuleCount }} 条</span><span>已启用误报处理规则：{{ enabledExceptionCount }} 条</span>
      </div>
    </section>

    <a-tabs v-model:active-key="tab">
      <a-tab-pane key="system" title="系统规则">
        <section v-for="section in sections" :key="section" class="rule-section">
          <h3>{{ section === '补充规则' ? '其他规则' : section }}</h3>
          <a-table :columns="categoryColumns" :data="categories.filter(item => item.section === section)" row-key="name" :pagination="false" :expandable="{ width: 48 }">
            <template #categoryEnabled="{ record }"><span @click.stop><a-switch :model-value="record.enabled" :disabled="followingGlobal || !active.enabled" @change="value => setCategory(record.name, value)" /></span></template>
            <template #expand-row="{ record }">
              <a-table :columns="ruleColumns" :data="categoryRules(record.name)" row-key="id" :pagination="false" :show-header="false">
                <template #ruleName="{ record: rule }"><span>{{ rule.nameZh }}</span><a-tag v-if="rule.filterTypes?.includes('含请求体')" color="arcoblue" class="filter-tag" size="small">含请求体</a-tag><a-tag v-if="rule.filterTypes?.includes('含响应体')" color="arcoblue" class="filter-tag" size="small">含响应体</a-tag></template>
                <template #ruleEnabled="{ record: rule }"><a-switch type="line" :model-value="ruleEnabled(rule.id)" :disabled="followingGlobal || !active.enabled || !categoryEnabled(record.name)" @change="value => setRule(rule.id, value)" /></template>
              </a-table>
            </template>
          </a-table>
        </section>
      </a-tab-pane>
      <a-tab-pane key="supplemental" title="补充规则">
        <a-button v-if="scope === 'global'" :disabled="!!draft" @click="startDraft">添加规则</a-button>
        <a-table :columns="supplementalColumns" :data="global.supplementalRules" row-key="id" :pagination="false">
          <template #rule="{ record }"><code>{{ record.rule }}</code></template>
          <template #action="{ record }">
            <template v-if="scope === 'global'"><a-link @click="editSupplemental(record)">编辑</a-link><a-link status="danger" @click="removeSupplemental(record.id)">删除</a-link></template>
          </template>
        </a-table>
        <div v-if="draft && scope === 'global'" class="draft">
          <a-input-number v-model="draft.id" :min="1000000" :precision="0" :disabled="draft.editing" placeholder="规则 ID" />
          <a-input v-model="draft.name" placeholder="规则名称" />
          <a-textarea v-model="draft.rule" :auto-size="{ minRows: 3, maxRows: 8 }" placeholder='SecRule REQUEST_URI "@streq /admin" "id:1000000,phase:1,deny"' />
          <a-space><a-button type="primary" @click="saveSupplemental">确定</a-button><a-button @click="draft = null">取消</a-button></a-space>
        </div>
      </a-tab-pane>
      <a-tab-pane key="exceptions" title="误报处理">
        <a-alert type="info">从防护日志的“误报处理”添加规则；此处可开启、关闭或删除。</a-alert>
        <a-table :columns="exceptionColumns" :data="active.customRules" row-key="id" :pagination="false">
          <template #enabled="{ record }"><a-switch :model-value="record.enabled !== false" :disabled="followingGlobal || !active.enabled" @change="value => record.enabled = value" /></template>
          <template #action="{ record }"><a-link status="danger" :disabled="followingGlobal || !active.enabled" @click="active.customRules = active.customRules.filter(item => item.id !== record.id)">删除</a-link></template>
        </a-table>
      </a-tab-pane>
      <a-tab-pane key="logs" title="防护日志">
        <a-spin v-if="checkingMetrics" tip="正在检查流量监测应用" />
        <a-alert v-else-if="metricsError" type="error">{{ metricsError }} <a-link @click="loadLogs">重试</a-link></a-alert>
        <a-alert v-else-if="!hasMetrics" type="warning">未安装流量监测应用。<a-link @click="installTraffic">去安装</a-link></a-alert>
        <template v-else>
          <a-alert type="info" class="log-note">报文只展示脱敏头摘要和状态；查询参数与报文体不采集。</a-alert>
          <div class="log-filters">
            <a-range-picker v-model="logRange" show-time value-format="YYYY-MM-DD HH:mm:ss" :placeholder="['开始时间', '结束时间']" />
            <a-input v-if="scope === 'global'" v-model="logDomain" placeholder="域名" allow-clear />
            <a-input v-model="logPath" placeholder="路径关键词" allow-clear @press-enter="searchLogs" />
            <a-input v-model="logStatus" placeholder="状态码，如 403" allow-clear @press-enter="searchLogs" />
            <a-button type="primary" :loading="loadingLogs" @click="searchLogs">查询</a-button>
            <a-button :loading="loadingLogs" @click="loadLogs">刷新</a-button>
            <span>自动刷新 <a-switch v-model="autoRefresh" /></span>
          </div>
          <p class="log-note">默认查询最近一小时；自定义时间范围最长 30 天。</p>
          <a-tabs v-model:active-key="logView">
            <a-tab-pane key="events" title="攻击事件">
              <a-table :columns="eventColumns" :data="logs" row-key="key" :loading="loadingLogs" :pagination="false">
                <template #request="{ record }"><div>{{ record.domain }}{{ record.path }}</div><small>{{ record.method || '—' }}　{{ record.status || '—' }}</small></template>
              </a-table>
            </a-tab-pane>
            <a-tab-pane key="logs" title="攻击日志">
              <a-table :columns="logColumns" :data="logs" row-key="key" :loading="loadingLogs" :pagination="false" :expandable="{}">
                <template #request="{ record }"><div>{{ record.domain }}{{ record.path }}</div><small>{{ record.method || '—' }}　{{ record.status || '—' }}</small></template>
                <template #action="{ record }"><a-link @click="openDetail(record)">误报处理</a-link></template>
                <template #expand-row="{ record }"><div>请求方法：{{ record.method || '—' }}　时间：{{ record.time }}　域名：{{ record.domain }}　路径：{{ record.path }}　状态码：{{ record.status }}</div><p>请求报文</p><pre>{{ record.requestRaw || '未采集' }}</pre><p>响应报文</p><pre>{{ record.responseRaw || '未采集' }}</pre></template>
              </a-table>
            </a-tab-pane>
          </a-tabs>
          <div class="log-pagination"><a-button :disabled="logPage <= 1 || loadingLogs" @click="changeLogPage(-1)">上一页</a-button><span>第 {{ logPage }} 页</span><a-button :disabled="!logHasMore || loadingLogs" @click="changeLogPage(1)">下一页</a-button></div>
        </template>
      </a-tab-pane>
    </a-tabs>
    <div v-if="tab !== 'logs'" class="actions"><a-button type="primary" :loading="saving" @click="save">保存配置</a-button></div>

    <a-modal v-model:visible="detailVisible" title="误报处理" :footer="false" width="760px">
      <template v-if="detail">
        <p>来源 IP：{{ detail.sourceIp || '未采集' }} <a-button size="mini" :disabled="!canHandleDetail || !detail.sourceIp" @click="addException('ip')">按来源 IP 加白</a-button></p>
        <p>请求地址：{{ detail.domain }}{{ detail.path }} <a-button size="mini" :disabled="!canHandleDetail || !detail.path" @click="addException('path')">按路径加白</a-button></p>
        <p>规则 ID：{{ detail.ruleId || '未采集' }} <a-button size="mini" :disabled="!canHandleDetail" @click="addException('disable')">禁用规则</a-button></p>
        <p>请求报文</p><pre>{{ detail.requestRaw || '未采集' }}</pre>
        <p>响应报文</p><pre>{{ detail.responseRaw || '未采集' }}</pre>
      </template>
    </a-modal>
  </main>
</template>

<script>
import { loadWafConfig, saveWafConfig, SUPPLEMENTAL_CATEGORY } from './backend.mjs'
import { replaceRuleId, validateCustomRules } from './rules.mjs'
import { fetchWafLogs, openTrafficInstall, trafficInstalled } from './logs.mjs'

const props = () => window.$wujie?.props || {}
const copy = value => structuredClone(value)
const empty = () => ({ enabled: false, protectionMode: 'custom', paranoiaLevel: 1, requestBodyAccess: false, responseBodyAccess: false, categories: {}, ruleStates: {}, supplementalRules: [], customRules: [] })

export default {
  data() {
    return {
      scope: 'global', domain: '', tab: 'system', global: empty(), own: empty(), confirmFollowVisible: false, systemRules: [], baseCategories: [], sections: ['通用规则', '业务规则', '补充规则'],
      draft: null, detail: null, detailVisible: false, logs: [], saving: false, loadingLogs: false, checkingMetrics: false, hasMetrics: false, metricsError: '',
      logView: 'events', logPage: 1, logHasMore: false, logRange: [], logDomain: '', logPath: '', logStatus: '', autoRefresh: false, logTimer: null, logRequest: 0,
      categoryColumns: [{ title: 'ID', width: 110 }, { title: '防护名称', dataIndex: 'titleZh' }, { title: '严格程度', width: 100 }, { title: '状态', slotName: 'categoryEnabled', width: 130 }],
      ruleColumns: [{ width: 48 }, { dataIndex: 'id', width: 110 }, { slotName: 'ruleName' }, { dataIndex: 'paranoiaLevel', render: ({ record }) => record.paranoiaLevel ? `PL${record.paranoiaLevel}` : '默认', width: 100 }, { slotName: 'ruleEnabled', width: 130 }],
      supplementalColumns: [{ title: '规则 ID', dataIndex: 'id', width: 120 }, { title: '规则名称', dataIndex: 'name' }, { title: 'SecRule', slotName: 'rule' }, { title: '操作', slotName: 'action', width: 130 }],
      exceptionColumns: [{ title: '规则 ID', dataIndex: 'id', width: 110 }, { title: '处理方式', dataIndex: 'name' }, { title: '规则内容', dataIndex: 'rule' }, { title: '启用', slotName: 'enabled', width: 90 }, { title: '操作', slotName: 'action', width: 90 }],
      logColumns: [{ title: '源 IP', dataIndex: 'sourceIp' }, { title: '请求信息', slotName: 'request' }, { title: '拦截规则', dataIndex: 'ruleId' }, { title: '拦截次数', dataIndex: 'count' }, { title: '拦截动作', dataIndex: 'action', render: ({ record }) => record.action === 'block' ? '拦截' : '观察' }, { title: '开始时间', dataIndex: 'time' }, { title: '操作', slotName: 'action' }],
      eventColumns: [{ title: '源 IP', dataIndex: 'sourceIp' }, { title: '请求信息', slotName: 'request' }, { title: '拦截规则', dataIndex: 'ruleId' }, { title: '拦截次数', dataIndex: 'attacks' }, { title: '拦截动作', dataIndex: 'action', render: ({ record }) => record.action === 'block' ? '拦截' : '观察' }, { title: '最近攻击时间', dataIndex: 'time' }],
    }
  },
  computed: {
    active() { return this.scope === 'rule' ? this.own : this.global },
    followingGlobal() { return this.scope === 'rule' && this.own.followingGlobal },
    effective() { return this.followingGlobal ? this.global : this.active },
    canHandleDetail() { return Number.isSafeInteger(Number(this.detail?.ruleId)) && (this.systemRules.some(rule => rule.id === Number(this.detail.ruleId)) || this.global.supplementalRules.some(rule => rule.id === Number(this.detail.ruleId))) },
    categories() { return [...this.baseCategories, { name: SUPPLEMENTAL_CATEGORY, titleZh: '补充防护', section: '补充规则' }].map(item => ({ ...item, enabled: this.categoryEnabled(item.name) })) },
    enabledRuleCount() {
      if (!this.effective.enabled) return 0
      return this.systemRules.filter(rule => this.categoryEnabled(rule.file) && this.ruleEnabled(rule.id)).length +
        this.global.supplementalRules.filter(rule => this.categoryEnabled(SUPPLEMENTAL_CATEGORY) && this.ruleEnabled(rule.id)).length
    },
    enabledExceptionCount() { return this.effective.enabled ? this.effective.customRules.filter(rule => rule.enabled !== false).length : 0 },
  },
  created() { this.load() },
  watch: {
    tab(value) { if (value === 'logs') { this.loadLogs(); this.syncLogTimer() } else { this.logRequest++; this.syncLogTimer() } },
    logView() { this.logPage = 1; if (this.tab === 'logs') this.loadLogs() },
    autoRefresh() { this.syncLogTimer() },
  },
  beforeUnmount() { if (this.logTimer) clearInterval(this.logTimer) },
  methods: {
    setEnabled(value) { this.active.enabled = value },
    setFollowingGlobal(value) {
      if (value) this.confirmFollowVisible = true
      else { this.confirmFollowVisible = false; this.own = { ...copy(this.global), followingGlobal: false } }
    },
    confirmFollowingGlobal() { this.own.followingGlobal = true; this.confirmFollowVisible = false },
    categoryEnabled(name) { return (this.scope === 'rule' && !this.followingGlobal && name in this.own.categories ? this.own.categories[name] : this.global.categories[name]) ?? this.baseCategories.find(item => item.name === name)?.section === '通用规则' },
    setCategory(name, value) { this.active.categories[name] = value },
    categoryRules(name) { return name === SUPPLEMENTAL_CATEGORY ? this.global.supplementalRules.map(rule => ({ ...rule, nameZh: rule.name })) : this.systemRules.filter(rule => rule.file === name) },
    ruleEnabled(id) { return (this.scope === 'rule' && !this.followingGlobal && id in this.own.ruleStates ? this.own.ruleStates[id] : this.global.ruleStates[id]) !== false },
    setRule(id, value) { this.active.ruleStates[id] = value },
    startDraft() {
      const ids = this.global.supplementalRules.map(rule => rule.id)
      this.draft = { id: Math.max(999999, ...ids) + 1, name: '', rule: '', editing: false }
    },
    editSupplemental(rule) { this.draft = { ...copy(rule), editing: true } },
    saveSupplemental() {
      const rule = replaceRuleId(this.draft.rule.trim(), this.draft.id)
      if (!rule) return this.$message.error('规则内容需要包含 id 动作')
      const list = this.global.supplementalRules.filter(item => item.id !== (this.draft.editing ? this.draft.id : -1))
      const item = { id: this.draft.id, name: this.draft.name.trim(), rule }
      if (!item.name) return this.$message.error('请输入规则名称')
      const error = validateCustomRules([...list, item])
      if (error) return this.$message.error(error)
      this.global.supplementalRules = [...list, item]
      this.draft = null
    },
    removeSupplemental(id) {
      this.global.supplementalRules = this.global.supplementalRules.filter(rule => rule.id !== id)
      delete this.global.ruleStates[id]
    },
    async load() {
      const context = props()
      this.scope = context.configScope === 'rule' ? 'rule' : 'global'
      this.domain = context.domain || ''
      try {
        const data = await loadWafConfig(context)
        this.global = data.global
        this.own = data.overrides
        this.baseCategories = data.catalog.files
        this.systemRules = data.catalog.rules.filter(rule => !rule.internal && rule.message)
      } catch (error) { this.$message.error(error.message || '加载 WAF 配置失败') }
    },
    async save() {
      if (this.draft) return this.$message.error('请先完成补充规则编辑')
      this.saving = true
      try {
        await saveWafConfig(props(), this.active)
        this.$message.success('保存成功')
        await this.load()
      } catch (error) { this.$message.error(error.message || '保存失败') }
      finally { this.saving = false }
    },
    searchLogs() { this.logPage = 1; this.loadLogs() },
    changeLogPage(delta) { this.logPage += delta; this.loadLogs() },
    syncLogTimer() {
      if (this.logTimer) clearInterval(this.logTimer)
      this.logTimer = this.autoRefresh && this.tab === 'logs' ? setInterval(() => { if (!this.loadingLogs) this.loadLogs() }, 30000) : null
    },
    async loadLogs() {
      const request = ++this.logRequest
      if (!this.hasMetrics) {
        this.checkingMetrics = true
        this.metricsError = ''
        try { this.hasMetrics = await trafficInstalled(props()) }
        catch (error) { this.metricsError = error.message || '检查流量监测应用失败' }
        finally { this.checkingMetrics = false }
      }
      if (!this.hasMetrics || this.metricsError || request !== this.logRequest) return
      this.loadingLogs = true
      try {
        const result = await fetchWafLogs(props(), this.scope === 'rule' ? this.domain : this.logDomain.trim(), { view: this.logView, page: this.logPage, range: this.logRange, status: this.logStatus, keyword: this.logPath.trim() })
        if (request === this.logRequest) { this.logs = result.list; this.logHasMore = result.hasMore }
      } catch (error) { if (request === this.logRequest) this.$message.error(error.message || '读取日志失败') }
      finally { if (request === this.logRequest) this.loadingLogs = false }
    },
    async installTraffic() { try { await openTrafficInstall(props()) } catch (error) { this.$message.error(error.message) } },
    openDetail(row) { this.detail = row; this.detailVisible = true },
    async targetProps() {
      const context = props()
      if (this.scope === 'rule') return context
      const response = await context.k8sproxy('/apis/networking.k8s.io/v1/ingresses')
      if (!response.ok) throw new Error('无法查询日志所属域名的 Ingress')
      const matches = (await response.json()).items.filter(item => item.spec?.rules?.some(rule => rule.host === this.detail.domain))
      if (matches.length !== 1) throw new Error('无法唯一定位日志所属域名的 Ingress')
      return { ...context, configScope: 'rule', namespace: matches[0].metadata.namespace, ingressName: matches[0].metadata.name }
    },
    async addException(kind) {
      const ruleId = Number(this.detail.ruleId)
      if (!this.canHandleDetail) return this.$message.error('日志缺少可处理的命中规则 ID')
      let variable = 'REQUEST_URI', operator = '@rx .*'
      if (kind === 'path') {
        if (!/^\/[^"\\\r\n]*$/.test(this.detail.path || '')) return this.$message.error('日志中的路径无法生成安全规则')
        variable = 'REQUEST_FILENAME'; operator = `@streq ${this.detail.path}`
      }
      if (kind === 'ip') {
        const ip = this.detail.sourceIp || ''
        try {
          if (!/^[0-9a-fA-F:.]+$/.test(ip) || !new URL(`http://${ip.includes(':') ? `[${ip}]` : ip}`).hostname) throw new Error('invalid')
        } catch { return this.$message.error('日志中的来源 IP 无效') }
        variable = 'REMOTE_ADDR'; operator = `@ipMatch ${ip}`
      }
      if (/["\\\r\n]/.test(operator)) return this.$message.error('日志中的路径或 IP 无法生成安全规则')
      try {
        const target = await this.targetProps()
        const data = await loadWafConfig(target)
        const own = data.overrides
        own.enabled = true
        const ids = [...data.global.supplementalRules, ...own.customRules].map(rule => rule.id)
        const id = Math.max(999999, ...ids) + 1
        const name = kind === 'disable' ? `禁用规则 ${ruleId}` : kind === 'ip' ? `来源 IP ${this.detail.sourceIp} 跳过规则 ${ruleId}` : `路径 ${this.detail.path} 跳过规则 ${ruleId}`
        own.customRules.push({ id, name, enabled: true, rule: `SecRule ${variable} "${operator}" "id:${id},phase:1,pass,nolog,t:none,ctl:ruleRemoveById=${ruleId}"` })
        await saveWafConfig(target, own)
        this.detailVisible = false
        this.$message.success('误报处理已保存')
        if (this.scope === 'rule') await this.load()
      } catch (error) { this.$message.error(error.message || '误报处理保存失败') }
    },
  },
}
</script>

<style>
* { box-sizing: border-box; }
body { margin: 0; color: #1d2129; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; }
.settings { padding: 16px; border: 1px solid #e5e6eb; border-radius: 8px; background: #f7f8fa; margin-bottom: 16px; }
.setting-row { display: grid; grid-template-columns: 110px 1fr; gap: 16px; padding: 12px 0; border-bottom: 1px solid #e5e6eb; }
.setting-row .arco-radio-group { display: flex; flex-wrap: wrap; gap: 10px 24px; }
.setting-row .arco-radio { display: inline-flex; align-items: flex-start; }
.setting-row small { display: block; color: #86909c; margin-top: 3px; }
.protection-controls { display: flex; align-items: center; gap: 24px; }
.filters { display: flex; flex-wrap: wrap; gap: 12px 24px; }
.summary { display: flex; flex-wrap: wrap; gap: 8px 18px; padding-top: 14px; }
.rule-section { margin-top: 20px; }
.rule-section h3 { margin: 0 0 12px; font-size: 15px; }
.filter-tag { margin-left: 8px; }
.on { color: rgb(var(--success-6)); }.off { color: rgb(var(--danger-6)); }
.draft { display: grid; gap: 12px; max-width: 800px; padding: 16px 0; }
.draft .arco-input-number, .draft .arco-input-wrapper { max-width: 280px; }
.actions { display: flex; justify-content: flex-end; margin: 20px 0; }
.log-filters { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.log-filters .arco-input-wrapper { width: 160px; }
.log-note { color: #4e5969; font-size: 13px; }
.log-pagination { display: flex; align-items: center; justify-content: flex-end; gap: 12px; margin: 12px 0; }
code, pre { white-space: pre-wrap; overflow-wrap: anywhere; }
pre { background: #f7f8fa; padding: 12px; max-height: 240px; overflow: auto; }
@media (max-width: 640px) { .setting-row { grid-template-columns: 1fr; gap: 8px; } }
</style>
