<template>
  <section class="page">
    <a-alert v-if="!redisConfigured" type="warning">请先在系统配置中设置 Redis。</a-alert>
    <section class="panel">
      <h3>开关配置</h3>
      <div class="row"><strong>防护开关</strong><a-switch v-model="enabled" :disabled="followingGlobal" />
        <a-popconfirm v-if="isDomain" content="跟随全局会清除当前域名的 CC 规则，确定吗？" @ok="followingGlobal = true">
          <a-checkbox :model-value="followingGlobal" @change="value => { if (!value) followingGlobal = false }">跟随全局</a-checkbox>
        </a-popconfirm>
      </div>
      <div class="row"><strong>防护模式</strong><a-radio-group v-model="mode" :disabled="followingGlobal || !enabled">
        <a-radio value="block">拦截模式</a-radio><a-radio value="observe">观察模式</a-radio>
      </a-radio-group></div>
      <a-alert :type="!enabled ? 'warning' : mode === 'observe' ? 'info' : 'success'">
        {{ followingGlobal ? '当前域名跟随全局配置' : !enabled ? 'CC 防护已关闭' : mode === 'observe' ? '观察模式：只记录日志并返回额度响应头，所有请求放行' : '拦截模式：触发规则后执行动作' }}
      </a-alert>
    </section>
    <div :class="{ disabled: followingGlobal || !redisConfigured }">
      <section class="panel">
        <h3>基础防护 <small>按 IP 限流；只能编辑和开关</small></h3>
        <a-table :columns="basicColumns" :data="ipItems" row-key="id" :pagination="false">
          <template #description="{ record }">{{ ipText(record) }}</template>
          <template #state="{ record }"><a-switch v-model="record.enabled" :disabled="!record.value" /></template>
          <template #operation="{ record }"><a-button type="text" @click="openIp(record)">编辑</a-button></template>
        </a-table>
      </section>
      <section class="panel">
        <div class="row heading"><h3>高级防护 <small>按服务限流，最多 10 条主规则</small></h3>
          <a-button type="primary" @click="openService()">创建防护规则</a-button>
        </div>
        <a-table :columns="serviceColumns" :data="serviceRows" row-key="rowId" :pagination="false">
          <template #description="{ record }">{{ record.child ? childText(record.child) : serviceText(record.rule) }}</template>
          <template #state="{ record }"><a-switch v-if="!record.child" v-model="record.rule.enabled" /></template>
          <template #operation="{ record }">
            <template v-if="record.child">
              <a-button type="text" @click="openChild(record.rule, record.child)">编辑</a-button>
              <a-button type="text" status="danger" @click="removeChild(record.rule, record.child)">删除</a-button>
            </template>
            <template v-else>
              <a-button type="text" @click="openChild(record.rule)">添加子规则</a-button>
              <a-button type="text" @click="openService(record.rule)">编辑</a-button>
              <a-button type="text" status="danger" @click="serviceItems.splice(serviceItems.indexOf(record.rule), 1)">删除</a-button>
            </template>
          </template>
        </a-table>
      </section>
    </div>
    <div class="actions"><a-button type="primary" :loading="saving" :disabled="!redisConfigured" @click="save">保存配置</a-button></div>
    <a-modal :visible="!!draft" :title="draftTitle" :footer="false" :mask-closable="false" width="620px" @cancel="draft = null">
      <a-form v-if="draft" layout="vertical">
        <a-form-item v-if="draft.target === 'ip'" label="客户端 IP 来源">
          <a-select v-model="draft.ip_source"><a-option value="from-header-x-forwarded-for">X-Forwarded-For（默认）</a-option><a-option value="from-remote-addr">连接来源 IP</a-option></a-select>
        </a-form-item>
        <template v-if="draft.target === 'service' || draft.target === 'new-service'">
          <a-form-item label="限流类型"><a-select v-model="draft.selector" @change="draft.name = ''">
            <a-option v-for="option in selectorOptions" :key="option.value" :value="option.value">{{ option.label }}</a-option>
          </a-select></a-form-item>
          <a-form-item v-if="!draft.selector.includes('consumer')" label="匹配名称">
            <a-select v-if="draft.selector === 'limit_by_per_ip'" v-model="draft.name"><a-option value="from-header-x-forwarded-for">X-Forwarded-For</a-option><a-option value="from-remote-addr">连接来源 IP</a-option></a-select>
            <a-input v-else v-model="draft.name" />
          </a-form-item>
        </template>
        <a-form-item v-if="draft.target === 'child' || draft.target === 'new-child' || draft.target === 'new-service'" label="匹配值"><a-input v-model="draft.key" placeholder="支持精准值、regexp: 正则和 IP/CIDR" /></a-form-item>
        <a-form-item v-if="draft.target !== 'service'" label="限流阈值"><div class="inline">
          <a-select v-model="draft.period"><a-option v-for="option in periodOptions" :key="option.value" :value="option.value">{{ option.label }}</a-option></a-select>
          <a-input-number v-model="draft.value" :min="1" />
        </div></a-form-item>
        <template v-if="draft.target === 'ip' || draft.target === 'service' || draft.target === 'new-service'">
          <a-form-item label="惩罚时间（秒）"><a-input-number v-model="draft.penalty_seconds" :min="0" /></a-form-item>
          <a-form-item label="执行动作"><a-select v-model="draft.action"><a-option value="block">禁止访问</a-option><a-option value="challenge">人机验证</a-option></a-select></a-form-item>
        </template>
        <div class="actions"><a-button @click="draft = null">取消</a-button><a-button type="primary" @click="confirmDraft">确定</a-button></div>
      </a-form>
    </a-modal>
  </section>
</template>

<script>
import { clone, persistPluginConfig, pluginState } from '@/utils/plugin-config'

const periods = [
  { value: 'query_per_second', label: '每秒访问次数' }, { value: 'query_per_minute', label: '每分钟访问次数' },
  { value: 'query_per_hour', label: '每小时访问次数' }, { value: 'query_per_day', label: '每天访问次数' },
  { value: 'intercept_per_second', label: '每秒拦截次数' }, { value: 'intercept_per_minute', label: '每分钟拦截次数' },
  { value: 'intercept_per_hour', label: '每小时拦截次数' }, { value: 'intercept_per_day', label: '每天拦截次数' },
  { value: 'error_per_second', label: '每秒错误页次数' }, { value: 'error_per_minute', label: '每分钟错误页次数' },
  { value: 'error_per_hour', label: '每小时错误页次数' }, { value: 'error_per_day', label: '每天错误页次数' },
]
const selectors = [
  ['limit_by_header', '请求 Header'], ['limit_by_param', 'URL 参数'], ['limit_by_cookie', 'Cookie'],
  ['limit_by_consumer', 'Consumer'], ['limit_by_per_header', '动态 Header'],
  ['limit_by_per_param', '动态 URL 参数'], ['limit_by_per_cookie', '动态 Cookie'],
  ['limit_by_per_consumer', '动态 Consumer'], ['limit_by_per_ip', '源 IP'],
]
const selectorOptions = selectors.map(([value, label]) => ({ value, label }))
const basicColumns = [{ title: 'ID', dataIndex: 'id', width: 120 }, { title: '按 IP 限流规则', slotName: 'description' }, { title: '状态', slotName: 'state', width: 100 }, { title: '操作', slotName: 'operation', width: 100 }]
const serviceColumns = [{ title: 'ID', dataIndex: 'id', width: 120 }, { title: '按服务限流规则', slotName: 'description' }, { title: '操作', slotName: 'operation', width: 230 }, { title: '状态', slotName: 'state', width: 100 }]
const threshold = item => {
  const found = periods.find(period => Number(item[period.value]) > 0)
  return { period: found?.value || 'query_per_second', value: found ? Number(item[found.value]) : 0 }
}
const selector = item => selectors.find(([name]) => Object.prototype.hasOwnProperty.call(item, name))?.[0] || 'limit_by_header'
const ruleId = items => String(Math.max(10000, ...items.map(item => Number(item.id) || 0)) + 1)
const basic = (id, period, value, penalty_seconds) => ({ id, enabled: false, ip_source: 'from-header-x-forwarded-for', period, value, penalty_seconds, action: 'block' })

export default {
  data() {
    const config = clone(pluginState.config)
    const ipItems = [basic('10001', 'query_per_second', 10, 600), basic('10002', 'intercept_per_minute', 10, 1800), basic('10003', 'error_per_second', 0, 0)]
    ;(config.rule_by_ip_items || []).forEach((item, index) => {
      if (index < 3) ipItems[index] = { ...ipItems[index], ...threshold(item), ...item, id: item.id || ipItems[index].id,
        ip_source: item.ip_source || 'from-header-x-forwarded-for' }
    })
    const serviceItems = (config.rule_by_service_items || []).map(item => {
      const type = selector(item)
      return { id: item.id || '', enabled: item.enabled !== false, selector: type, name: item[type] || '',
        action: item.action || 'block',
        penalty_seconds: Number(item.penalty_seconds ?? 0),
        limit_keys: (item.limit_keys || []).map(key => ({ key: key.key, ...threshold(key) })) }
    })
    serviceItems.forEach(item => { if (!item.id) item.id = ruleId([...ipItems, ...serviceItems.filter(other => other.id)]) })
    return { enabled: pluginState.enabled, followingGlobal: false, mode: config.protection_mode || 'block',
      ipItems, serviceItems, draft: null, saving: false, basicColumns, serviceColumns, selectorOptions }
  },
  computed: {
    isDomain() { return pluginState.configScope === 'rule' },
    redisConfigured() { return this.isDomain ? pluginState.sharedRedisConfigured : Boolean(pluginState.config?.redis?.service_name) },
    serviceRows() { return this.serviceItems.flatMap(rule => [{ rowId: rule.id, id: rule.id, rule }, ...rule.limit_keys.map((child, index) => ({ rowId: `${rule.id}-${index}`, id: '—', rule, child }))]) },
    draftTitle() { return this.draft?.target === 'ip' ? '编辑基础防护' : this.draft?.target?.includes('child') ? '编辑子规则' : '服务防护规则' },
    periodOptions() { return this.draft?.target === 'ip' ? periods : periods.slice(0, 4) },
  },
  methods: {
    ipText(item) { return item.value ? `某 IP ${periods.find(p => p.value === item.period)?.label}达到 ${item.value}，${item.penalty_seconds} 秒内${item.action === 'challenge' ? '人机验证' : '禁止访问'}` : '未设置' },
    serviceText(rule) { return `${selectorOptions.find(item => item.value === rule.selector)?.label} [${rule.name || 'Consumer'}]，触发后 ${rule.penalty_seconds} 秒内${rule.action === 'challenge' ? '人机验证' : '禁止访问'}` },
    childText(child) { return `值为 ${child.key} 时，${periods.find(item => item.value === child.period)?.label}达到 ${child.value}` },
    openIp(item) { this.draft = { ...item, target: 'ip' } },
    openService(rule) { this.draft = rule ? { ...rule, target: 'service' } : { target: 'new-service', selector: 'limit_by_header', name: '', key: '', period: 'query_per_second', value: 1, penalty_seconds: 0, action: 'block' } },
    openChild(rule, child) { this.draft = child ? { ...child, target: 'child', ruleId: rule.id, childIndex: rule.limit_keys.indexOf(child) } : { target: 'new-child', ruleId: rule.id, key: '', period: 'query_per_second', value: 1 } },
    removeChild(rule, child) { if (rule.limit_keys.length <= 1) return this.$message.warning('至少保留一条子规则'); rule.limit_keys.splice(rule.limit_keys.indexOf(child), 1) },
    confirmDraft() {
      const d = this.draft
      if (!d) return
      if (['service', 'new-service'].includes(d.target) && !d.selector.includes('consumer') && !d.name.trim()) return this.$message.error('请填写匹配名称')
      if (d.target !== 'service' && (!Number.isInteger(Number(d.value)) || Number(d.value) < 1)) return this.$message.error('请填写正整数阈值')
      if (['child', 'new-child', 'new-service'].includes(d.target) && !d.key.trim()) return this.$message.error('请填写匹配值')
      if (d.key?.startsWith('regexp:')) { try { new RegExp(d.key.slice(7)) } catch { return this.$message.error('正则表达式无效') } }
      if (d.target === 'ip') Object.assign(this.ipItems.find(item => item.id === d.id), d)
      if (d.target === 'service') {
        if (this.serviceItems.some(item => item.id !== d.id && item.selector === d.selector && item.name === d.name)) return this.$message.error('相同类型和名称的规则已存在')
        Object.assign(this.serviceItems.find(item => item.id === d.id), { selector: d.selector, name: d.name, action: d.action, penalty_seconds: Number(d.penalty_seconds) })
      }
      if (d.target === 'child' || d.target === 'new-child') {
        const rule = this.serviceItems.find(item => item.id === d.ruleId)
        const child = { key: d.key, period: d.period, value: Number(d.value) }
        if (d.target === 'child') rule.limit_keys.splice(d.childIndex, 1, child)
        else rule.limit_keys.push(child)
      }
      if (d.target === 'new-service') {
        const existing = this.serviceItems.find(item => item.selector === d.selector && item.name === d.name)
        const child = { key: d.key, period: d.period, value: Number(d.value) }
        if (existing) existing.limit_keys.push(child)
        else {
          if (this.serviceItems.length >= 10) return this.$message.error('最多创建 10 条主规则')
          this.serviceItems.push({ id: ruleId([...this.ipItems, ...this.serviceItems, ...(pluginState.config.list_items || [])]), enabled: true,
            selector: d.selector, name: d.name, action: d.action, penalty_seconds: Number(d.penalty_seconds), limit_keys: [child] })
        }
      }
      this.draft = null
    },
    async save() {
      if (!this.redisConfigured) return
      const config = clone(pluginState.config)
      delete config.global_rule; delete config.rule_items; delete config.show_limit_quota_header
      if (this.followingGlobal) {
        delete config.rule_by_ip_items; delete config.rule_by_service_items; delete config.list_items; delete config.protection_mode
      } else {
        config.protection_mode = this.mode
        config.rule_by_ip_items = this.ipItems.filter(item => item.value > 0).map(item => ({
          id: item.id, enabled: item.enabled, ip_source: item.ip_source, [item.period]: Number(item.value),
          penalty_seconds: Number(item.penalty_seconds), action: item.action }))
        config.rule_by_service_items = this.serviceItems.map(rule => ({
          id: rule.id, enabled: rule.enabled, [rule.selector]: rule.name, action: rule.action,
          penalty_seconds: Number(rule.penalty_seconds),
          limit_keys: rule.limit_keys.map(key => ({ key: key.key, [key.period]: Number(key.value) })) }))
      }
      if (!this.followingGlobal && this.mode !== 'observe' &&
        (this.ipItems.some(item => item.enabled && item.action === 'challenge') || this.serviceItems.some(item => item.enabled && item.action === 'challenge')) &&
        !(this.isDomain ? pluginState.sharedChallengeConfigured : pluginState.config.challenge?.secret)) return this.$message.error('请先配置人机验证')
      this.saving = true
      const oldEnabled = pluginState.enabled
      try {
        pluginState.enabled = this.enabled && !this.followingGlobal
        await persistPluginConfig(config)
        this.$message.success('配置已保存')
      } catch (error) { pluginState.enabled = oldEnabled; this.$message.error(error?.message || '保存失败') }
      finally { this.saving = false }
    },
  },
}
</script>

<style scoped>
.page{width:100%}.panel{border:1px solid #e5e6eb;border-radius:6px;padding:18px;margin-bottom:18px}
h3{margin:0 0 16px;font-size:16px}h3 small{font-weight:400;color:#86909c;margin-left:8px}
.row,.actions,.inline{display:flex;align-items:center;gap:16px}.row{margin-bottom:16px}.row strong{min-width:90px}
.heading{justify-content:space-between}.heading h3{margin:0}.actions{justify-content:flex-end;margin-top:16px}
.inline>*{flex:1}.disabled{pointer-events:none;opacity:.55}
</style>
