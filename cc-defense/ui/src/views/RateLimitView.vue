<template>
  <section class="page">
    <a-alert v-if="!redisConfigured" type="warning" class="redis-alert">当前Redis未配置，请联系管理员在系统配置中设置。</a-alert>
    <section class="settings" :class="{ disabled: !redisConfigured }">
      <div class="setting-row"><strong>防护开关</strong><div class="row"><a-switch v-model="enabled" :disabled="followingGlobal || !redisConfigured" checked-text="开启" unchecked-text="关闭" @change="save" />
        <a-checkbox v-if="isDomain && followingGlobal" :model-value="true" :disabled="!redisConfigured" @change="followingGlobal = false; enabled = true; save()">跟随全局</a-checkbox>
        <a-popconfirm v-else-if="isDomain" :disabled="!redisConfigured" content="跟随全局会清除当前域名的 CC 规则，确定吗？" @ok="followingGlobal = true; save()">
          <a-checkbox :model-value="false" :disabled="!redisConfigured">跟随全局</a-checkbox>
        </a-popconfirm>
      </div></div>
      <div class="setting-row"><strong>防护模式</strong><a-radio-group class="choice-cards" v-model="mode" :disabled="followingGlobal || !enabled || !redisConfigured" @change="save">
        <a-radio value="block">拦截模式<small>触发规则后执行动作</small></a-radio><a-radio value="observe">观察模式<small>放行请求并记录日志</small></a-radio>
      </a-radio-group></div>
    </section>
      <a-alert :type="effectiveEnabled ? 'success' : 'error'" class="status-alert">
        当前状态：<strong>{{ effectiveEnabled ? '开启' : '关闭' }}</strong>
        <span>已启用防护规则：{{ enabledRuleCount }} 条</span>
        <span>已启用黑白名单：{{ blockRuleCount }} 条</span>
      </a-alert>
    <div :class="{ disabled: followingGlobal || !redisConfigured }" :inert="followingGlobal || !redisConfigured">
      <section class="rule-section">
        <h3>基础防护 <small>按 IP 限流，只能编辑和开关</small></h3>
        <a-table :columns="basicColumns" :data="ipItems" row-key="id" :pagination="false">
          <template #id="{ record }">{{ record.id || '-' }}</template>
          <template #description="{ record }">{{ ipText(record) }}</template>
          <template #state="{ record }"><a-switch v-model="record.enabled" :disabled="!record.value || followingGlobal || !redisConfigured" @change="record.configured = true; save()" /></template>
          <template #operation="{ record }"><a-link @click="openIp(record)">编辑</a-link></template>
        </a-table>
      </section>
      <section class="rule-section">
        <div class="row heading"><h3>高级防护 <small>按服务限流，最多 10 条主规则</small></h3>
          <a-button type="primary" @click="openService()"><template #icon><icon-plus /></template>创建防护规则</a-button>
        </div>
        <a-table :columns="serviceColumns" :data="serviceRows" row-key="rowId" :row-class="record => record.child ? 'child-row' : ''" :pagination="false">
          <template #description="{ record }">{{ record.child ? childText(record.child) : serviceText(record.rule) }} <a-link v-if="!record.child" @click="openChild(record.rule)">添加子规则</a-link></template>
          <template #state="{ record }"><a-switch v-if="!record.child" v-model="record.rule.enabled" :disabled="followingGlobal || !redisConfigured" @change="save" /></template>
          <template #operation="{ record }"><div class="table-actions">
            <template v-if="record.child">
              <a-link @click="openChild(record.rule, record.child)">编辑</a-link>
              <a-link status="danger" @click="removeChild(record.rule, record.child)">删除</a-link>
            </template>
            <template v-else>
              <a-link @click="openService(record.rule)">编辑</a-link>
              <a-link status="danger" @click="serviceItems.splice(serviceItems.indexOf(record.rule), 1); save()">删除</a-link>
            </template>
          </div></template>
        </a-table>
      </section>
    </div>
    <a-alert v-if="saveError" type="error">{{ saveError }} <a-link @click="save">重试</a-link></a-alert>
    <a-modal :visible="!!draft" :title="draftTitle" :footer="false" :mask-closable="false" width="620px" @cancel="draft = null">
      <a-form v-if="draft" layout="vertical">
        <template v-if="draft.target === 'service' || draft.target === 'new-service'">
          <a-form-item label="匹配类型"><a-select popup-container=".arco-modal" v-model="draft.matchType" :disabled="draft.target === 'service'" @change="draft.name = ''; draft.matchMode = draft.matchType === 'ip' ? 'range' : 'exact'; draft.matchValue = ''">
            <a-option v-if="draft.matchType === 'consumer'" value="consumer" disabled>Consumer（已有规则）</a-option>
            <a-option value="header">请求 Header</a-option><a-option value="param">请求 URL 参数</a-option><a-option value="cookie">请求 Cookie</a-option><a-option value="ip">请求源 IP</a-option>
          </a-select></a-form-item>
          <a-form-item v-if="draft.matchType !== 'consumer'" label="匹配名称">
            <a-input v-if="draft.matchType === 'ip'" :model-value="clientIpSource" disabled />
            <a-input v-else v-model="draft.name" />
          </a-form-item>
        </template>
        <a-form-item v-if="draft.target === 'child' || draft.target === 'new-child' || draft.target === 'new-service'">
          <template #label><span class="field-label">匹配值 <a-checkbox v-model="draft.all" :disabled="draft.matchType === 'consumer'">全量匹配</a-checkbox></span></template>
          <div class="inline">
            <a-select popup-container=".arco-modal" v-if="draft.matchType !== 'consumer'" v-model="draft.matchMode" :disabled="draft.all">
              <template v-if="draft.matchType === 'ip'"><a-option value="range">IP 段匹配</a-option><a-option value="group">IP 组匹配</a-option></template>
              <template v-else><a-option value="exact">精准匹配</a-option><a-option value="prefix">前缀匹配</a-option><a-option value="regex">正则匹配</a-option></template>
            </a-select>
            <a-select popup-container=".arco-modal" class="match-value" v-if="draft.matchType === 'ip' && draft.matchMode === 'group'" v-model="draft.matchValue" :disabled="draft.all" placeholder="选择 IP 组"><a-option v-for="group in ipGroups" :key="group.id" :value="group.id">{{ group.name }}</a-option></a-select>
            <a-input v-else :class="draft.matchType === 'consumer' ? 'full-value' : 'match-value'" v-model="draft.matchValue" :disabled="draft.all" :placeholder="draft.matchType === 'ip' ? 'IP 或 CIDR' : '匹配值'" />
          </div>
        </a-form-item>
        <a-form-item v-if="draft.target !== 'service'" label="限流阈值"><div class="inline">
          <a-select popup-container=".arco-modal" v-model="draft.kind"><a-option v-for="option in availableKinds" :key="option.value" :value="option.value">{{ option.label }}</a-option></a-select>
          <a-select popup-container=".arco-modal" v-model="draft.window"><a-option v-for="option in windows" :key="option.value" :value="option.value">{{ option.label }}</a-option></a-select>
          <a-input-number v-model="draft.value" :min="1" hide-button><template #suffix>次</template></a-input-number>
        </div></a-form-item>
        <template v-if="draft.target === 'ip' || draft.target === 'service' || draft.target === 'new-service'">
          <a-form-item label="惩罚时间"><a-input-number v-model="draft.penalty_seconds" :min="0" hide-button><template #suffix>秒</template></a-input-number></a-form-item>
          <a-form-item label="执行动作"><a-select popup-container=".arco-modal" v-model="draft.action"><a-option value="block">禁止访问</a-option><a-option value="challenge">人机验证</a-option></a-select></a-form-item>
        </template>
        <div class="actions"><a-button @click="draft = null">取消</a-button><a-button type="primary" @click="confirmDraft">确定</a-button></div>
      </a-form>
    </a-modal>
  </section>
</template>

<script>
import { clientIpSource, clone, countEnabled, getPluginProps, ipGroups, persistPluginConfig, pluginState } from '@/utils/plugin-config'
import { buildMatch, readMatch } from '@/utils/service-match.mjs'
import { IconPlus } from '@arco-design/web-vue/es/icon'

const periods = [
  { value: 'query_per_second', label: '每秒访问次数' }, { value: 'query_per_minute', label: '每分钟访问次数' },
  { value: 'query_per_hour', label: '每小时访问次数' }, { value: 'query_per_day', label: '每天访问次数' },
  { value: 'intercept_per_second', label: '每秒拦截次数' }, { value: 'intercept_per_minute', label: '每分钟拦截次数' },
  { value: 'intercept_per_hour', label: '每小时拦截次数' }, { value: 'intercept_per_day', label: '每天拦截次数' },
  { value: 'error_per_second', label: '每秒错误页次数' }, { value: 'error_per_minute', label: '每分钟错误页次数' },
  { value: 'error_per_hour', label: '每小时错误页次数' }, { value: 'error_per_day', label: '每天错误页次数' },
]
const selectors = [
  ['limit_by_header', '请求 Header'], ['limit_by_param', '请求 URL 参数'], ['limit_by_cookie', '请求 Cookie'],
  ['limit_by_consumer', 'Consumer'], ['limit_by_per_header', '动态请求 Header'],
  ['limit_by_per_param', '动态请求 URL 参数'], ['limit_by_per_cookie', '动态请求 Cookie'],
  ['limit_by_per_consumer', '动态 Consumer'], ['limit_by_per_ip', '请求源 IP'],
]
const selectorOptions = selectors.map(([value, label]) => ({ value, label }))
const kindOptions = [{ value: 'query', label: '按请求次数' }, { value: 'intercept', label: '按拦截次数' }, { value: 'error', label: '按错误页次数' }]
const windows = [{ value: 'second', label: '每秒' }, { value: 'minute', label: '每分钟' }, { value: 'hour', label: '每小时' }, { value: 'day', label: '每天' }]
const withPeriod = item => ({ ...item, kind: item.period.split('_per_')[0], window: item.period.split('_per_')[1] })
const basicColumns = [{ title: 'ID', slotName: 'id', width: 120 }, { title: '按 IP 限流规则', slotName: 'description' }, { title: '操作', slotName: 'operation', width: 160 }, { title: '状态', slotName: 'state', width: 130, align: 'right' }]
const serviceColumns = [{ title: 'ID', dataIndex: 'id', width: 120 }, { title: '按服务限流规则', slotName: 'description' }, { title: '操作', slotName: 'operation', width: 160 }, { title: '状态', slotName: 'state', width: 130, align: 'right' }]
const threshold = item => {
  const found = periods.find(period => Number(item[period.value]) > 0)
  return { period: found?.value || 'query_per_second', value: found ? Number(item[found.value]) : 0 }
}
const selector = item => selectors.find(([name]) => Object.prototype.hasOwnProperty.call(item, name))?.[0] || 'limit_by_header'
const ruleId = items => String(Math.max(10000, ...items.map(item => Number(item.id) || 0)) + 1)
const basic = (id, period, value, penalty_seconds) => ({ id, enabled: false, period, value, penalty_seconds, action: 'block' })
const defaultIpItems = () => [basic('10001', 'query_per_second', 20, 600), basic('10002', 'intercept_per_minute', 10, 1800), basic('10003', 'error_per_minute', 10, 600)]

export default {
  components: { IconPlus },
  data() {
    const config = clone(pluginState.config)
    const ipItems = defaultIpItems()
    ;(config.rule_by_ip_items || []).forEach(item => {
      const index = ipItems.findIndex(rule => rule.id === item.id)
      const rule = { ...(index < 0 ? basic(item.id || ruleId(ipItems), 'query_per_second', 0, 0) : ipItems[index]), ...threshold(item), ...item, id: item.id || ruleId(ipItems), enabled: item.enabled !== false, configured: true }
      if (index < 0) ipItems.push(rule)
      else ipItems[index] = rule
    })
    const serviceItems = (config.rule_by_service_items || []).map(item => {
      const type = selector(item)
      return { id: item.id || '', enabled: item.enabled !== false, selector: type, name: type === 'limit_by_per_ip' ? '' : item[type] || '',
        action: item.action || 'block',
        penalty_seconds: Number(item.penalty_seconds ?? 0),
        limit_keys: (item.limit_keys || []).map(key => { const match = readMatch(type, key.key); return { key: key.key, matchMode: match.mode, matchValue: match.value, all: match.all, ...threshold(key) } }) }
    })
    serviceItems.forEach(item => { if (!item.id) item.id = ruleId([...ipItems, ...serviceItems.filter(other => other.id)]) })
    const followingGlobal = pluginState.configScope === 'rule' && pluginState.followingGlobal
    return { enabled: followingGlobal ? pluginState.sharedEnabled : pluginState.enabled, followingGlobal, mode: followingGlobal ? pluginState.sharedProtectionMode : config.protection_mode || 'block',
      ipItems, serviceItems, draft: null, saving: false, pendingSave: false, saveError: '', basicColumns, serviceColumns, selectorOptions: selectorOptions.filter(item => !item.value.includes('consumer')), kindOptions, windows }
  },
  computed: {
    isDomain() { return pluginState.configScope === 'rule' },
    effectiveEnabled() { return this.followingGlobal ? pluginState.sharedEnabled : this.enabled },
    enabledRuleCount() {
      if (!this.effectiveEnabled) return 0
      if (this.followingGlobal) return countEnabled(pluginState.sharedConfig.rule_by_ip_items || [], pluginState.sharedConfig.rule_by_service_items || [])
      return countEnabled(this.ipItems.filter(item => item.configured && item.value > 0), this.serviceItems)
    },
    blockRuleCount() { return this.effectiveEnabled ? countEnabled((this.followingGlobal ? pluginState.sharedConfig : pluginState.config).rule_by_blacklist_items || []) : 0 },
    redisConfigured() { return this.isDomain ? pluginState.sharedRedisConfigured : Boolean(pluginState.config?.redis?.service_name) },
    serviceRows() { return this.serviceItems.flatMap(rule => [{ rowId: rule.id, id: rule.id, rule }, ...rule.limit_keys.map((child, index) => ({ rowId: `${rule.id}-${index}`, id: '-', rule, child }))]) },
    draftTitle() { return this.draft?.target === 'ip' ? '编辑基础防护' : this.draft?.target?.includes('child') ? '编辑子规则' : '服务防护规则' },
    clientIpSource,
    ipGroups,
    availableKinds() { return this.draft?.target === 'ip' ? kindOptions : kindOptions.slice(0, 1) },
  },
  methods: {
    ipText(item) { return `某 IP ${periods.find(p => p.value === item.period)?.label}达到 ${item.value || 0}，${item.penalty_seconds || 0} 秒内${item.action === 'challenge' ? '人机验证' : '禁止访问'}` },
    serviceText(rule) { return `${selectorOptions.find(item => item.value === rule.selector)?.label || rule.selector} [${rule.selector === 'limit_by_per_ip' ? this.clientIpSource : rule.name || 'Consumer'}]，触发后 ${rule.penalty_seconds} 秒内${rule.action === 'challenge' ? '人机验证' : '禁止访问'}` },
    childText(child) { return `${child.all ? '全量匹配' : `值为 ${child.matchMode === 'group' ? this.ipGroups.find(group => group.id === child.matchValue)?.name || '已删除的 IP 组' : child.matchValue}`} 时，${periods.find(item => item.value === child.period)?.label}达到 ${child.value}` },
    openIp(item) { this.draft = withPeriod({ ...item, penalty_seconds: item.value ? item.penalty_seconds : 300, target: 'ip' }) },
    openService(rule) { this.draft = rule ? { ...rule, matchType: rule.selector.includes('consumer') ? 'consumer' : readMatch(rule.selector, rule.limit_keys[0]?.key || '').type, target: 'service' } : withPeriod({ target: 'new-service', matchType: 'header', matchMode: 'exact', matchValue: '', all: false, name: '', period: 'query_per_second', value: 1, penalty_seconds: 300, action: 'block' }) },
    openChild(rule, child) { this.draft = child ? withPeriod({ ...child, matchType: rule.selector.includes('consumer') ? 'consumer' : readMatch(rule.selector, child.key).type, matchValue: rule.selector.includes('consumer') ? child.key : child.matchValue, all: rule.selector.includes('consumer') ? false : child.all, target: 'child', ruleId: rule.id, childIndex: rule.limit_keys.indexOf(child) }) : withPeriod({ target: 'new-child', matchType: rule.selector.includes('consumer') ? 'consumer' : readMatch(rule.selector, rule.limit_keys[0]?.key || '').type, matchMode: rule.limit_keys[0]?.matchMode === 'exact' && rule.selector === 'limit_by_per_ip' ? 'range' : rule.limit_keys[0]?.matchMode || (rule.selector === 'limit_by_per_ip' ? 'range' : 'exact'), matchValue: '', all: false, ruleId: rule.id, period: 'query_per_second', value: 1 }); if (child && this.draft.matchType === 'ip' && child.matchMode === 'exact') { this.draft.matchMode = 'range'; this.draft.matchValue = `${child.matchValue}/${child.matchValue.includes(':') ? 128 : 32}` } },
    removeChild(rule, child) { if (rule.limit_keys.length <= 1) return this.$message.warning('至少保留一条子规则'); rule.limit_keys.splice(rule.limit_keys.indexOf(child), 1); this.save() },
    confirmDraft() {
      const d = this.draft
      if (!d) return
      if (d.target !== 'service') d.period = `${d.kind}_per_${d.window}`
      if (d.matchType === 'ip') d.name = ''
      if (['service', 'new-service'].includes(d.target) && !['consumer', 'ip'].includes(d.matchType) && !d.name.trim()) return this.$message.error('请填写匹配名称')
      if (d.target !== 'service' && (!Number.isInteger(Number(d.value)) || Number(d.value) < 1)) return this.$message.error('请填写正整数阈值')
      if (['child', 'new-child', 'new-service'].includes(d.target)) {
        if (d.matchType === 'ip' && d.matchMode === 'group' && !d.all && !this.ipGroups.some(group => group.id === d.matchValue)) return this.$message.error('请选择有效的 IP 组')
        try {
          const match = d.matchType === 'consumer' ? { selector: d.target === 'new-service' ? 'limit_by_consumer' : this.serviceItems.find(item => item.id === d.ruleId)?.selector, key: d.matchValue.trim() } : buildMatch(d.matchType, d.matchMode, d.matchValue, d.all)
          if (!match.key) throw new Error('请填写匹配值')
          d.selector = match.selector; d.key = match.key
        } catch (error) { return this.$message.error(error.message) }
      }
      if (d.target === 'ip') {
        const item = this.ipItems.find(item => item.id === d.id)
        if (!d.id) d.id = ruleId([...this.ipItems, ...this.serviceItems, ...(pluginState.config.rule_by_blacklist_items || [])])
        Object.assign(item, d, { configured: true })
      }
      if (d.target === 'service') {
        if (this.serviceItems.some(item => item.id !== d.id && item.selector === d.selector && item.name === d.name)) return this.$message.error('相同类型和名称的规则已存在')
        Object.assign(this.serviceItems.find(item => item.id === d.id), { selector: d.selector, name: d.name, action: d.action, penalty_seconds: Number(d.penalty_seconds) })
      }
      if (d.target === 'child' || d.target === 'new-child') {
        const rule = this.serviceItems.find(item => item.id === d.ruleId)
        if (rule.selector !== d.selector && (d.target === 'new-child' || rule.limit_keys.length > 1)) return this.$message.error('不同匹配方式请新建主规则')
        if (rule.selector !== d.selector && this.serviceItems.some(item => item.id !== rule.id && item.selector === d.selector && item.name === rule.name)) return this.$message.error('相同匹配类型和名称的规则已存在')
        rule.selector = d.selector
        const child = { key: d.key, matchMode: d.matchMode, matchValue: d.matchValue, all: d.all, period: d.period, value: Number(d.value) }
        if (d.target === 'child') rule.limit_keys.splice(d.childIndex, 1, child)
        else rule.limit_keys.push(child)
      }
      if (d.target === 'new-service') {
        const existing = this.serviceItems.find(item => item.selector === d.selector && item.name === d.name)
        const child = { key: d.key, matchMode: d.matchMode, matchValue: d.matchValue, all: d.all, period: d.period, value: Number(d.value) }
        if (existing) existing.limit_keys.push(child)
        else {
          if (this.serviceItems.length >= 10) return this.$message.error('最多创建 10 条主规则')
          this.serviceItems.push({ id: ruleId([...this.ipItems, ...this.serviceItems, ...(pluginState.config.rule_by_blacklist_items || [])]), enabled: true,
            selector: d.selector, name: d.name, action: d.action, penalty_seconds: Number(d.penalty_seconds), limit_keys: [child] })
        }
      }
      this.draft = null
      this.save()
    },
    async save() {
      if (this.saving) { this.pendingSave = true; return }
      this.saving = true
      const returningToGlobal = this.followingGlobal
      try {
        do { this.pendingSave = false; await this.persistCurrent() } while (this.pendingSave)
        this.saveError = ''
        if (returningToGlobal) this.$message.success('已跟随全局')
      } catch (error) {
        this.pendingSave = false
        if (returningToGlobal) this.$message.error(error?.message || '跟随全局失败')
        else this.saveError = error?.message || '保存失败'
      }
      finally { this.saving = false }
    },
    async persistCurrent() {
      const config = clone(pluginState.config)
      delete config.global_rule; delete config.rule_items; delete config.show_limit_quota_header
      if (this.followingGlobal) {
        const savePluginConfig = getPluginProps().savePluginConfig
        if (typeof savePluginConfig !== 'function') { this.followingGlobal = false; throw new Error('当前运行环境未提供 savePluginConfig') }
        try { await savePluginConfig({ rule_name: config.rule_name }, false) }
        catch (error) { this.followingGlobal = false; throw error }
        pluginState.config = { rule_name: config.rule_name }
        pluginState.enabled = pluginState.sharedEnabled
        pluginState.followingGlobal = true
        this.enabled = pluginState.sharedEnabled
        this.mode = pluginState.sharedProtectionMode
        this.ipItems = defaultIpItems()
        this.serviceItems = []
        return
      } else {
        if (!this.redisConfigured) throw new Error('当前Redis未配置，请联系管理员在系统配置中设置。')
        config.protection_mode = this.mode
        const otherIds = new Set([...this.serviceItems, ...(config.rule_by_blacklist_items || [])].map(item => item.id))
        for (const item of this.ipItems.filter(item => item.configured && item.value > 0)) {
          if (otherIds.has(item.id)) item.id = ruleId([...this.ipItems, ...this.serviceItems, ...(config.rule_by_blacklist_items || [])])
          otherIds.add(item.id)
        }
        config.rule_by_ip_items = this.ipItems.filter(item => item.configured && item.value > 0).map(item => ({
          id: item.id, enabled: item.enabled, [item.period]: Number(item.value),
          penalty_seconds: Number(item.penalty_seconds), action: item.action }))
        config.rule_by_service_items = this.serviceItems.map(rule => ({
          id: rule.id, enabled: rule.enabled, [rule.selector]: rule.name, action: rule.action,
          penalty_seconds: Number(rule.penalty_seconds),
          limit_keys: rule.limit_keys.map(key => ({ key: key.key, [key.period]: Number(key.value) })) }))
      }
      if (!this.followingGlobal && this.mode !== 'observe' &&
        (this.ipItems.some(item => item.enabled && item.action === 'challenge') || this.serviceItems.some(item => item.enabled && item.action === 'challenge')) &&
        !(this.isDomain ? pluginState.sharedChallengeConfigured : pluginState.config.challenge?.protocol === 'cap' && pluginState.config.challenge.secret)) throw new Error('请先配置人机验证')
      const oldEnabled = pluginState.enabled
      try {
        pluginState.enabled = this.enabled
        await persistPluginConfig(config, ['rule_by_ip_items', 'rule_by_service_items', 'rule_by_blacklist_items', 'protection_mode'])
        if (!this.followingGlobal) this.enabled = pluginState.enabled
      } catch (error) { pluginState.enabled = oldEnabled; throw error }
    },
  },
}
</script>

<style scoped>
.page{width:100%}.redis-alert{margin-bottom:16px}.settings{padding:16px;border:1px solid #e5e6eb;border-radius:8px;background:#f7f8fa;margin-bottom:16px}.rule-section{margin-top:24px}
.setting-row{display:grid;grid-template-columns:110px 1fr;gap:16px;padding:12px 0;border-bottom:1px solid #e5e6eb}.setting-row:last-child{border-bottom:0}.setting-row strong{padding-top:5px}.choice-cards{display:flex;flex-wrap:wrap;gap:12px}.choice-cards :deep(.arco-radio){display:inline-flex;align-items:flex-start;width:180px;margin:0;padding:12px;border:1px solid #e5e6eb;border-radius:4px}.choice-cards :deep(.arco-radio-checked){border-color:rgb(var(--primary-6));background:rgb(var(--primary-1))}.choice-cards small{display:block;color:#86909c;margin-top:5px}
h3{margin:0 0 16px;font-size:16px}h3 small{font-weight:400;color:#86909c;margin-left:8px}
.row,.actions{display:flex;align-items:center;gap:16px}.row{margin-bottom:16px}.row strong{min-width:90px}
.inline{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;width:100%}.inline>*{min-width:0;width:100%}.inline :deep(.match-value){grid-column:span 2}.full-value{grid-column:1/-1}
.field-label,.table-actions{display:inline-flex;align-items:center;gap:12px;white-space:nowrap}.table-actions{gap:16px}
:deep(.child-row .arco-table-td){background:#f7f8fa}
.heading{justify-content:space-between}.heading h3{margin:0}.actions{justify-content:flex-end;margin-top:16px}
.rule-section :deep(.arco-table-td .arco-switch){margin-left:auto}
.status-alert strong{margin-right:24px}.status-alert span{margin-right:24px}
.disabled{pointer-events:none;opacity:.55}
@media(max-width:640px){.setting-row{grid-template-columns:1fr;gap:8px}.inline{flex-wrap:wrap}.inline>*{flex-basis:45%}}
</style>
