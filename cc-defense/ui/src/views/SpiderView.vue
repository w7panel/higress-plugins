<template>
  <section class="page">
    <div class="heading"><a-button type="primary" @click="add"><template #icon><icon-plus /></template>新增规则</a-button></div>
    <a-table :columns="columns" :data="items" row-key="id" :pagination="false">
      <template #condition="{ record }">User-Agent {{ record.mode === 'exact' ? '精准' : record.mode === 'prefix' ? '前缀' : '正则' }}匹配 {{ record.value }}</template>
      <template #limit="{ record }">{{ record.threshold }} 次 / {{ periods[record.period] }} · {{ record.action === 'block' ? '禁止访问' : '人机验证' }}</template>
      <template #operation="{ record }"><a-link @click="edit(record)">编辑</a-link><a-link v-if="!record.preset" status="danger" @click="remove(record)">删除</a-link></template>
      <template #state="{ record }"><a-switch v-model="record.enabled" @change="record.configured = true; save()" /></template>
    </a-table>
    <a-alert v-if="saveError" type="error">{{ saveError }} <a-link @click="save">重试</a-link></a-alert>
    <a-modal :visible="!!draft" :title="draft?.id ? '编辑爬虫规则' : '新增爬虫规则'" :footer="false" width="680px" @cancel="draft = null">
      <a-form v-if="draft" layout="vertical">
        <a-form-item label="匹配类型"><a-input model-value="请求 Header · User-Agent" disabled /></a-form-item>
        <a-form-item label="匹配值"><div class="inline"><a-select v-model="draft.mode"><a-option value="exact">精准匹配</a-option><a-option value="prefix">前缀匹配</a-option><a-option value="regex">正则匹配</a-option></a-select><a-input v-model="draft.value" placeholder="User-Agent 匹配值" /></div></a-form-item>
        <a-form-item label="限流阈值"><div class="inline"><a-input-number v-model="draft.threshold" :min="1" hide-button /><a-select v-model="draft.period"><a-option v-for="(label, key) in periods" :key="key" :value="key">{{ label }}</a-option></a-select></div></a-form-item>
        <a-form-item label="惩罚时间（秒）"><a-input-number v-model="draft.penalty_seconds" :min="0" hide-button /></a-form-item>
        <a-form-item label="执行动作"><a-select v-model="draft.action"><a-option value="block">禁止访问</a-option><a-option value="challenge">人机验证</a-option></a-select></a-form-item>
        <a-form-item label="IP 组增强验证"><a-switch v-model="draft.ip_group_enabled" /> <span class="hint">开启后 User-Agent 和 IP 组须同时匹配</span></a-form-item>
        <a-form-item label="可信 IP 采集"><a-switch v-model="draft.trusted_ip_collection" /> <span class="hint">异步验证并加入所选 IP 组</span></a-form-item>
        <a-form-item v-if="draft.ip_group_enabled || draft.trusted_ip_collection" label="IP 组"><a-select v-model="draft.ip_group_id" placeholder="选择已有非空 IP 组"><a-option v-for="group in ipGroups" :key="group.id" :value="group.id">{{ group.name }}</a-option></a-select></a-form-item>
        <template v-if="draft.trusted_ip_collection"><a-form-item label="验证方式"><a-select v-model="draft.verification"><a-option value="ptr">PTR 单向验证</a-option><a-option value="fcrdns">FCrDNS 双向验证</a-option></a-select></a-form-item>
          <a-form-item label="域名后缀匹配"><a-textarea v-model="draft.suffixText" placeholder="每行一个，例如 .googlebot.com" :auto-size="{ minRows: 2, maxRows: 6 }" /></a-form-item></template>
        <div class="actions"><a-button @click="draft = null">取消</a-button><a-button type="primary" @click="confirm">确定</a-button></div>
      </a-form>
    </a-modal>
  </section>
</template>

<script>
import { clone, ipGroups, persistPluginConfig, pluginState } from '@/utils/plugin-config'
import { buildMatch, readMatch } from '@/utils/service-match.mjs'
import { IconPlus } from '@arco-design/web-vue/es/icon'

const periods = { query_per_second: '秒', query_per_minute: '分钟', query_per_hour: '小时', query_per_day: '天' }
const presets = [
  ['googlebot', 'Googlebot', ['.googlebot.com', '.google.com', '.googleusercontent.com']],
  ['bingbot', 'bingbot', ['.search.msn.com']],
  ['baiduspider', 'Baiduspider', ['.baidu.com']],
  ['yandexbot', 'YandexBot', ['.yandex.ru', '.yandex.net']],
  ['duckduckbot', 'DuckDuckBot', ['.duckduckgo.com']],
  ['gptbot', 'GPTBot', []], ['claudebot', 'ClaudeBot', []], ['perplexitybot', 'PerplexityBot', []], ['bytespider', 'Bytespider', []],
]
const presetIds = new Set(presets.map(([id]) => `spider-${id}`))
const fresh = () => ({ id: '', enabled: true, mode: 'exact', value: '', threshold: 60, period: 'query_per_minute', penalty_seconds: 600, action: 'block', ip_group_enabled: false, ip_group_id: '', trusted_ip_collection: false, verification: 'fcrdns', suffixText: '' })
const fromConfig = item => {
  const type = Object.hasOwn(item, 'limit_by_per_header') ? 'limit_by_per_header' : 'limit_by_header'
  const match = readMatch(type, item.limit_keys?.[0]?.key || '')
  const period = Object.keys(periods).find(key => item.limit_keys?.[0]?.[key] != null) || 'query_per_minute'
  return { ...fresh(), id: item.id, enabled: item.enabled !== false, mode: match.mode, value: match.value, threshold: Number(item.limit_keys?.[0]?.[period] || 60), period, penalty_seconds: Number(item.penalty_seconds || 0), action: item.action || 'block', ip_group_enabled: !!item.ip_group_enabled, ip_group_id: item.ip_group_id || '', trusted_ip_collection: !!item.trusted_ip_collection, verification: item.verification || 'fcrdns', suffixText: (item.domain_suffixes || []).join('\n'), preset: presetIds.has(item.id) }
}
const columns = [{ title: 'ID', dataIndex: 'id', width: 180 }, { title: '匹配条件', slotName: 'condition' }, { title: '阈值与动作', slotName: 'limit' }, { title: '操作', slotName: 'operation', width: 120 }, { title: '状态', slotName: 'state', width: 100 }]

export default {
  components: { IconPlus },
  data() {
    const configured = new Map((pluginState.config.rule_by_spider_items || []).map(item => [item.id, fromConfig(item)]))
    const items = presets.map(([id, value, suffixes]) => configured.get(`spider-${id}`) || { ...fresh(), id: `spider-${id}`, enabled: false, mode: 'regex', value, suffixText: suffixes.join('\n'), preset: true, configured: false })
    for (const item of configured.values()) if (!presetIds.has(item.id)) items.push(item)
    return { items, draft: null, columns, periods, saving: false, pendingSave: false, saveError: '' }
  },
  computed: { ipGroups },
  methods: {
    add() { this.draft = fresh() },
    edit(item) { this.draft = clone(item) },
    remove(item) { this.items.splice(this.items.indexOf(item), 1); this.save() },
    confirm() {
      const d = this.draft
      try { buildMatch('header', d.mode, d.value, false) } catch (error) { return this.$message.error(error.message) }
      if (!Number.isInteger(d.threshold) || d.threshold < 1 || !Number.isInteger(d.penalty_seconds) || d.penalty_seconds < 0) return this.$message.error('请输入有效的阈值和惩罚时间')
      if ((d.ip_group_enabled || d.trusted_ip_collection) && !this.ipGroups.some(group => group.id === d.ip_group_id && ((group.cidrs || []).length || (group.regions || []).length))) return this.$message.error('请选择已有非空 IP 组')
      if (d.trusted_ip_collection) {
        const suffixes = d.suffixText.split(/[\s,，]+/).filter(Boolean)
        if (!suffixes.length || suffixes.some(value => !/^\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(value))) return this.$message.error('请填写有效的域名后缀')
        const config = pluginState.configScope === 'rule' ? pluginState.sharedConfig : pluginState.config
        if (!config.doh_cluster || !config.doh_authority) return this.$message.error('请先在系统配置中设置 DoH 上游')
      }
      if (d.action === 'challenge' && !(pluginState.configScope === 'rule' ? pluginState.sharedChallengeConfigured : pluginState.config.challenge?.protocol === 'cap' && pluginState.config.challenge.secret)) return this.$message.error('请先配置人机验证')
      const item = { ...d, id: d.id || `spider-${Date.now().toString(36)}`, configured: true }
      const index = this.items.findIndex(current => current.id === item.id)
      if (index < 0) this.items.push(item)
      else this.items.splice(index, 1, item)
      this.draft = null
      this.save()
    },
    async save() {
      if (this.saving) { this.pendingSave = true; return }
      this.saving = true
      try {
        do {
          this.pendingSave = false
          const rules = this.items.filter(item => item.configured !== false).map(item => {
            const match = buildMatch('header', item.mode, item.value, false)
            return { id: item.id, enabled: item.enabled, [match.selector]: 'user-agent', limit_keys: [{ key: match.key, [item.period]: item.threshold }], penalty_seconds: item.penalty_seconds, action: item.action, ip_group_enabled: item.ip_group_enabled, ip_group_id: item.ip_group_id, trusted_ip_collection: item.trusted_ip_collection, verification: item.verification, domain_suffixes: item.suffixText.split(/[\s,，]+/).filter(Boolean) }
          })
          await persistPluginConfig({ ...clone(pluginState.config), rule_by_spider_items: rules }, ['rule_by_spider_items'])
        } while (this.pendingSave)
        this.saveError = ''
      } catch (error) { this.pendingSave = false; this.saveError = error?.message || '保存失败' }
      finally { this.saving = false }
    },
  },
}
</script>

<style scoped>.page{padding:0}.heading{margin-bottom:16px}.inline{display:grid;grid-template-columns:1fr 2fr;gap:12px;width:100%}.inline>*{width:100%;min-width:0}.actions{display:flex;justify-content:flex-end;gap:12px}.hint{margin-left:10px;color:#86909c}</style>
