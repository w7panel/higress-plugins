<template>
  <main class="waf-page">
    <nav class="page-nav" aria-label="WAF 页面">
      <a v-for="item in visiblePages" :key="item.path" :href="`#/${item.path}`" :class="{ selected: page === item.path }" :aria-current="page === item.path ? 'page' : undefined">{{ item.label }}</a>
    </nav>
    <component :is="currentPageComponent" :model="pageModel" />
  </main>
</template>

<script>
import { loadWafConfig, saveWafConfig, SUPPLEMENTAL_CATEGORY } from './backend.mjs'
import { replaceRuleId, validateCustomRules } from './rules.mjs'
import { fetchWafLogs, openTrafficInstall, trafficInstalled } from './logs.mjs'
import { pageFromHash } from './route.mjs'
import ProtectionPage from './pages/ProtectionPage.vue'
import SupplementalPage from './pages/SupplementalPage.vue'
import ExceptionsPage from './pages/ExceptionsPage.vue'
import LogsPage from './pages/LogsPage.vue'

const props = () => window.$wujie?.props || {}
const copy = value => structuredClone(value)
const empty = () => ({ enabled: false, protectionMode: 'custom', paranoiaLevel: 1, requestBodyAccess: false, responseBodyAccess: false, categories: {}, ruleStates: {}, supplementalRules: [], customRules: [] })
const pageLinks = [{ path: 'protection', label: '防护配置' }, { path: 'supplemental', label: '补充规则' }, { path: 'exceptions', label: '误报处理' }, { path: 'logs', label: '防护日志' }]

export default {
  components: { ProtectionPage, SupplementalPage, ExceptionsPage, LogsPage },
  data() {
    return {
      scope: 'global', domain: '', page: 'protection', global: empty(), own: empty(), confirmFollowVisible: false, systemRules: [], baseCategories: [], sections: ['通用规则', '业务规则', '补充规则'],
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
    pageModel() { return this },
    currentPageComponent() { return { protection: 'ProtectionPage', supplemental: 'SupplementalPage', exceptions: 'ExceptionsPage', logs: 'LogsPage' }[this.page] },
    visiblePages() { return pageLinks.filter(item => this.scope === 'global' || item.path !== 'supplemental') },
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
  created() {
    this.scope = props().configScope === 'rule' ? 'rule' : 'global'
    this.syncPage()
    this.load()
  },
  mounted() { window.addEventListener('hashchange', this.syncPage) },
  watch: {
    page(value) { if (value === 'logs') { this.loadLogs(); this.syncLogTimer() } else { this.detailVisible = false; this.logRequest++; this.syncLogTimer() } },
    logView() { this.logPage = 1; if (this.page === 'logs') this.loadLogs() },
    autoRefresh() { this.syncLogTimer() },
  },
  beforeUnmount() { window.removeEventListener('hashchange', this.syncPage); if (this.logTimer) clearInterval(this.logTimer) },
  methods: {
    syncPage() {
      const page = pageFromHash(window.location.hash, this.scope)
      this.page = page
      if (window.location.hash !== `#/${page}`) window.location.hash = `/${page}`
    },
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
      this.syncPage()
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
      this.logTimer = this.autoRefresh && this.page === 'logs' ? setInterval(() => { if (!this.loadingLogs) this.loadLogs() }, 30000) : null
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
.page-nav { display: flex; gap: 24px; overflow-x: auto; border-bottom: 1px solid #e5e6eb; margin-bottom: 20px; }
.page-nav a { flex: none; padding: 12px 4px; color: #4e5969; text-decoration: none; border-bottom: 2px solid transparent; }
.page-nav a:hover, .page-nav a.selected { color: rgb(var(--primary-6)); }
.page-nav a.selected { border-bottom-color: rgb(var(--primary-6)); font-weight: 600; }
.page-nav a:focus-visible { outline: 2px solid rgb(var(--primary-6)); outline-offset: -2px; }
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
