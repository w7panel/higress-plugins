<template>
  <main class="waf-page">
    <a-alert v-if="saveError" type="error">{{ saveError }} <a-link @click="save">重试</a-link></a-alert>
    <component :is="currentPageComponent" :model="pageModel" />
  </main>
</template>

<script>
import { loadWafConfig, saveWafConfig, SUPPLEMENTAL_CATEGORY } from './backend.mjs'
import { findMatchingException, replaceRuleId, validateCustomRules } from './rules.mjs'
import { defaultLogRange, fetchWafLogs, openTrafficInstall, trafficInstalled } from './logs.mjs'
import { pageFromHash } from './route.mjs'
import ProtectionPage from './pages/ProtectionPage.vue'
import SupplementalPage from './pages/SupplementalPage.vue'
import ExceptionsPage from './pages/ExceptionsPage.vue'
import LogsPage from './pages/LogsPage.vue'
import SystemPage from './pages/SystemPage.vue'

const props = () => window.$wujie?.props || {}
const copy = value => structuredClone(value)
const empty = () => ({ enabled: false, protectionMode: 'custom', paranoiaLevel: 1, requestBodyAccess: false, responseBodyAccess: false, ipSource: 'from-remote-addr', categories: {}, ruleStates: {}, supplementalRules: [], customRules: [] })

export default {
  components: { ProtectionPage, SupplementalPage, ExceptionsPage, LogsPage, SystemPage },
  data() {
    return {
      scope: 'global', domain: '', page: 'protection', global: empty(), own: empty(), confirmFollowVisible: false, systemRules: [], baseCategories: [], sections: ['通用规则', '业务规则', '补充规则'],
      draft: null, detail: null, detailVisible: false, logs: [], saving: false, saveError: '', pendingSave: null, loadingLogs: false, checkingMetrics: false, hasMetrics: false, metricsError: '',
      logView: 'events', logPage: 1, logHasMore: false, logRange: defaultLogRange(), logPickingStart: '', logDomain: '', logSourceIp: '', logPath: '', logStatus: '', logMinAttacks: undefined, logAction: '', refreshInterval: 0, logTimer: null, logRequest: 0,
      categoryColumns: [{ title: '防护名称', dataIndex: 'titleZh' }, { title: '严格程度', render: () => '-', width: 100 }, { title: '状态', slotName: 'categoryEnabled', width: 130 }],
      ruleColumns: [{ width: 48 }, { slotName: 'ruleName' }, { dataIndex: 'paranoiaLevel', render: ({ record }) => record.paranoiaLevel ? `PL${record.paranoiaLevel}` : '-', width: 100 }, { slotName: 'ruleEnabled', width: 130 }],
      supplementalColumns: [{ title: '规则 ID', dataIndex: 'id', width: 120 }, { title: '规则名称', dataIndex: 'name' }, { title: 'SecRule', slotName: 'rule' }, { title: '操作', slotName: 'action', width: 130 }],
      exceptionColumns: [{ title: '规则 ID', dataIndex: 'id', width: 110 }, { title: '处理方式', dataIndex: 'name' }, { title: '规则内容', dataIndex: 'rule' }, { title: '启用', slotName: 'enabled', width: 90 }, { title: '操作', slotName: 'action', width: 90 }],
      disabledRuleColumns: [{ title: '规则 ID', dataIndex: 'id', width: 110 }, { title: '规则名称', dataIndex: 'name' }, { title: '操作', slotName: 'action', width: 110 }],
      logColumns: [{ title: '源 IP', dataIndex: 'sourceIp' }, { title: '请求信息', slotName: 'request' }, { title: '触发规则', dataIndex: 'ruleId' }, { title: '处理动作', dataIndex: 'action', render: ({ record }) => record.action === 'block' ? '拦截' : '观察' }, { title: '攻击时间', dataIndex: 'time' }, { title: '操作', slotName: 'action' }],
      eventColumns: [{ title: '源 IP', dataIndex: 'sourceIp' }, { title: '请求信息', slotName: 'request' }, { title: '触发规则', slotName: 'rules' }, { title: '攻击次数', dataIndex: 'attacks' }, { title: '持续时间', dataIndex: 'duration' }, { title: '开始时间', dataIndex: 'startTime' }],
    }
  },
  computed: {
    pageModel() { return this },
    currentPageComponent() { return { protection: 'ProtectionPage', supplemental: 'SupplementalPage', exceptions: 'ExceptionsPage', logs: 'LogsPage', system: 'SystemPage' }[this.page] },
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
    disabledRules() { return Object.entries(this.active.ruleStates).filter(([, enabled]) => enabled === false).map(([id]) => ({ id: Number(id), name: this.ruleNames([id]) || '未知规则' })) },
  },
  created() {
    this.scope = props().configScope === 'rule' ? 'rule' : 'global'
    this.syncPage()
    this.load()
  },
  mounted() { window.addEventListener('hashchange', this.syncPage) },
  watch: {
    page(value) { if (value === 'logs') { this.hasMetrics = false; this.loadLogs(); this.syncLogTimer() } else { this.detailVisible = false; this.logRequest++; this.syncLogTimer() } },
    logView() { this.logPage = 1; if (this.page === 'logs') this.loadLogs() },
    refreshInterval() { this.syncLogTimer() },
  },
  beforeUnmount() { window.removeEventListener('hashchange', this.syncPage); if (this.logTimer) clearInterval(this.logTimer) },
  methods: {
    syncPage() {
      const page = pageFromHash(window.location.hash, this.scope)
      this.page = page
      if (window.location.hash !== `#/${page}`) window.location.hash = `/${page}`
    },
    setEnabled(value) { this.active.enabled = value; this.save() },
    updateSetting(key, value) { this.active[key] = value; this.save() },
    setFollowingGlobal(value) {
      if (value) this.confirmFollowVisible = true
      else { this.confirmFollowVisible = false; this.own = { ...copy(this.global), customRules: [], followingGlobal: false }; this.save() }
    },
    confirmFollowingGlobal() { this.own.followingGlobal = true; this.confirmFollowVisible = false; this.save() },
    categoryEnabled(name) { return (this.scope === 'rule' && !this.followingGlobal && name in this.own.categories ? this.own.categories[name] : this.global.categories[name]) ?? this.baseCategories.find(item => item.name === name)?.section === '通用规则' },
    setCategory(name, value) { this.active.categories[name] = value; this.save() },
    categoryRules(name) { return name === SUPPLEMENTAL_CATEGORY ? this.global.supplementalRules.map(rule => ({ ...rule, nameZh: rule.name })) : this.systemRules.filter(rule => rule.file === name) },
    ruleEnabled(id) { return (this.scope === 'rule' && !this.followingGlobal && id in this.own.ruleStates ? this.own.ruleStates[id] : this.global.ruleStates[id]) !== false },
    setRule(id, value) { this.active.ruleStates[id] = value; this.save() },
    setException(id, value) { const rule = this.active.customRules.find(item => item.id === id); if (rule) { rule.enabled = value; this.save() } },
    removeException(id) { this.active.customRules = this.active.customRules.filter(item => item.id !== id); this.save() },
    startDraft() {
      const ids = this.global.supplementalRules.map(rule => rule.id)
      this.draft = { id: Math.max(999999, ...ids) + 1, name: '', rule: '', editing: false }
    },
    editSupplemental(rule) { this.draft = { ...copy(rule), editing: true } },
    async saveSupplemental() {
      if (!this.draft || this.saving) return
      const draft = { ...this.draft }
      const rule = replaceRuleId(draft.rule.trim(), draft.id)
      if (!rule) return this.$message.error('规则内容需要包含 id 动作')
      const item = { id: draft.id, name: draft.name.trim(), rule }
      if (!item.name) return this.$message.error('请输入规则名称')
      this.saving = true
      try {
        const global = (await loadWafConfig(props())).global
        if (draft.editing && !global.supplementalRules.some(entry => entry.id === item.id)) throw new Error('规则已被删除，请刷新后重试')
        const list = global.supplementalRules.filter(entry => entry.id !== (draft.editing ? item.id : -1))
        const error = validateCustomRules([...list, item])
        if (error) throw new Error(error)
        global.supplementalRules = [...list, item]
        await saveWafConfig(props(), global)
        this.draft = null
        await this.load()
        this.$message.success('补充规则已保存')
      } catch (error) { this.$message.error(error.message || '补充规则保存失败') }
      finally { this.saving = false }
    },
    async removeSupplemental(id) {
      if (this.saving) return
      this.saving = true
      try {
        const global = (await loadWafConfig(props())).global
        global.supplementalRules = global.supplementalRules.filter(rule => rule.id !== id)
        delete global.ruleStates[id]
        await saveWafConfig(props(), global)
        await this.load()
        this.$message.success('补充规则已删除')
      } catch (error) { this.$message.error(error.message || '补充规则删除失败') }
      finally { this.saving = false }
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
      this.pendingSave = { context: props(), input: copy(this.active) }
      if (this.saving) return
      this.saving = true
      try {
        while (this.pendingSave) {
          const { context, input } = this.pendingSave
          this.pendingSave = null
          await saveWafConfig(context, input)
        }
        this.saveError = ''
      } catch (error) { this.pendingSave = null; this.saveError = error.message || '保存失败' }
      finally { this.saving = false }
    },
    ruleNames(ids) { return (ids || []).map(id => this.systemRules.find(rule => rule.id === Number(id))?.nameZh || this.global.supplementalRules.find(rule => rule.id === Number(id))?.name).filter(Boolean).join('、') },
    logDateDisabled(date, type) {
      const start = new Date(String(this.logPickingStart || this.logRange[0] || '').replace(' ', 'T'))
      return type === 'end' && Number.isFinite(start.getTime()) && date.getTime() > start.getTime() + 30 * 86400000
    },
    searchLogs() { this.logPage = 1; this.loadLogs() },
    changeLogPage(delta) { this.logPage += delta; this.loadLogs() },
    syncLogTimer() {
      if (this.logTimer) clearInterval(this.logTimer)
      this.logTimer = this.refreshInterval && this.page === 'logs' ? setInterval(() => { if (!this.loadingLogs) this.loadLogs() }, this.refreshInterval * 1000) : null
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
        const result = await fetchWafLogs(props(), this.scope === 'rule' ? this.domain : this.logDomain.trim(), { view: this.logView, page: this.logPage, range: this.logRange, status: this.logStatus.trim(), keyword: this.logPath.trim(), sourceIp: this.logSourceIp.trim(), minAttacks: this.logView === 'events' ? this.logMinAttacks : undefined, action: this.logAction })
        if (request === this.logRequest) { this.logs = result.list; this.logHasMore = result.hasMore }
      } catch (error) { if (request === this.logRequest) this.$message.error(error.message || '读取日志失败') }
      finally { if (request === this.logRequest) this.loadingLogs = false }
    },
    async installTraffic() { try { await openTrafficInstall(props()) } catch (error) { this.$message.error(error.message) } },
    openDetail(row) {
      this.detail = row
      this.detailVisible = true
    },
    async targetProps() {
      return props()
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
        const own = this.scope === 'rule' ? data.overrides : data.global
        own.enabled = true
        if (this.scope === 'rule') own.followingGlobal = false
        if (kind === 'disable') {
          if (own.ruleStates[ruleId] === false || (this.scope === 'rule' && own.ruleStates[ruleId] !== true && data.global.ruleStates[ruleId] === false)) return this.$message.info('该规则已禁用，无需重复保存')
          own.ruleStates[ruleId] = false
        } else {
          const rule = `SecRule ${variable} "${operator}" "id:1000000,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=${ruleId}"`
          const inherited = this.scope === 'rule' && findMatchingException(data.global.customRules, rule)
          if (inherited && inherited.enabled !== false) return this.$message.info('相同例外规则已在全局启用，无需重复保存')
          const existing = findMatchingException(own.customRules, rule)
          if (existing && existing.enabled !== false) return this.$message.info('相同例外规则已存在，无需重复保存')
          if (existing) existing.enabled = true
          else {
            const ids = [...data.global.supplementalRules, ...data.global.customRules].map(rule => rule.id).concat(data.usedCustomRuleIds)
            const id = Math.max(999999, ...ids) + 1
            const name = kind === 'ip' ? `来源 IP ${this.detail.sourceIp} 跳过规则 ${ruleId}` : `路径 ${this.detail.path} 跳过规则 ${ruleId}`
            own.customRules.push({ id, name, enabled: true, rule: replaceRuleId(rule, id) })
          }
        }
        await saveWafConfig(target, own)
        this.detailVisible = false
        const scopeName = this.scope === 'rule' ? '当前域名' : '全局'
        this.$message.success(kind === 'disable' ? `已在${scopeName}禁用规则 ${ruleId}` : `已在${scopeName}为指定${kind === 'ip' ? '来源 IP' : '路径'}跳过规则 ${ruleId}；其他规则仍会生效`)
        await this.load()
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
.setting-row:last-child { border-bottom: 0; }
.setting-row .choice-cards { display: flex; flex-wrap: wrap; gap: 12px; }
.setting-row .choice-cards .arco-radio { display: inline-flex; align-items: flex-start; width: 180px; margin: 0; padding: 12px; border: 1px solid #e5e6eb; border-radius: 4px; cursor: pointer; }
.setting-row .choice-cards .arco-radio-checked { border-color: rgb(var(--primary-6)); background: rgb(var(--primary-1)); }
.setting-row .choice-cards .arco-radio-disabled { cursor: not-allowed; }
.setting-row .choice-cards .arco-radio-label { flex: 1; }
.setting-row small { display: block; color: #86909c; margin-top: 5px; }
.protection-controls { display: flex; align-items: center; gap: 24px; }
.filters { display: flex; flex-wrap: wrap; gap: 12px 24px; }
.status-alert { margin-bottom: 16px; }
.status-alert .arco-alert-content { display: flex; flex-wrap: wrap; gap: 8px 18px; }
.rule-section { margin-top: 20px; }
.rule-section h3 { margin: 0 0 12px; font-size: 15px; }
.filter-tag { margin-left: 8px; }
.on { color: rgb(var(--success-6)); }.off { color: rgb(var(--danger-6)); }
.draft { display: grid; gap: 16px; }
.draft label { display: grid; gap: 6px; }
.draft .arco-input-number { max-width: 280px; }
.actions { display: flex; justify-content: flex-end; margin: 20px 0; }
.log-filters { display: flex; align-items: center; gap: 10px; min-width: 0; }
.log-filter-fields { display: flex; align-items: center; gap: 10px; flex: 1; min-width: 0; overflow-x: auto; }
.log-filter-fields > * { flex: none; }
.log-filter-fields .arco-input-wrapper, .log-filter-fields .arco-input-number, .log-filter-fields .arco-select-view { width: 160px; }
.log-filter-fields .log-address { width: 220px; }
.log-filters > .arco-btn { flex: none; }
.log-tabs { margin-top: 20px; }
.log-tools { display: flex; align-items: center; gap: 8px; }
.log-tools .arco-select-view { width: 130px; }
.log-pagination { display: flex; align-items: center; justify-content: flex-end; gap: 12px; margin: 12px 0; }
code, pre { white-space: pre-wrap; overflow-wrap: anywhere; }
pre { background: #f7f8fa; padding: 12px; max-height: 240px; overflow: auto; }
@media (max-width: 640px) { .setting-row { grid-template-columns: 1fr; gap: 8px; } }
</style>
