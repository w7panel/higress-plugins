<template>
  <section class="page">
    <div class="heading"><a-button type="primary" @click="add"><template #icon><icon-plus /></template>新增规则</a-button></div>
    <a-table :columns="columns" :data="items" row-key="id" :pagination="false">
      <template #ruleName="{ record }"><div>{{ record.name || '未命名规则' }}</div><small class="rule-id">{{ record.id }}</small></template>
      <template #condition="{ record }"><div>{{ formatMatchCondition('请求 Header', 'User-Agent', record.mode, record.value, record.all) }}</div><div v-if="record.collection_enabled || record.match_group_enabled" class="condition-tags"><a-tag v-if="record.collection_enabled" color="arcoblue" size="small">IP采集</a-tag><a-tag v-if="record.match_group_enabled" color="arcoblue" size="small">匹配IP组</a-tag></div></template>
      <template #limit="{ record }">{{ record.action === 'allow' ? '放行' : record.action === 'block' ? '禁止访问' : '人机验证' }}</template>
      <template #operation="{ record }"><a-link @click="edit(record)">编辑</a-link><a-link v-if="!record.preset" status="danger" @click="remove(record)">删除</a-link></template>
      <template #state="{ record }"><a-switch v-model="record.enabled" @change="record.configured = true; save()" /></template>
    </a-table>
    <a-alert v-if="saveError" type="error">{{ saveError }} <a-link @click="save">重试</a-link></a-alert>
    <a-modal :visible="!!draft" :title="draft?.id ? '编辑爬虫规则' : '新增爬虫规则'" :footer="false" width="680px" @cancel="draft = null">
      <a-form v-if="draft" layout="vertical">
        <a-alert type="info" class="tip">IP 组增强验证会同时验证匹配值和指定 IP 组，可信 IP 采集会将可信 IP 自动加入指定 IP 组。</a-alert>
        <a-form-item label="名称"><a-input v-model="draft.name" maxlength="80" placeholder="规则名称" /></a-form-item>
        <a-form-item label="匹配类型"><a-input model-value="请求 Header · User-Agent" disabled /></a-form-item>
        <a-form-item label="匹配值"><div class="inline"><a-select popup-container=".arco-modal" v-model="draft.mode"><a-option value="exact">精准匹配</a-option><a-option value="prefix">前缀匹配</a-option><a-option value="regex">正则匹配</a-option></a-select><a-input v-model="draft.value" placeholder="User-Agent 匹配值" /></div></a-form-item>
        <a-form-item label="执行动作"><a-select popup-container=".arco-modal" :model-value="draft.action === 'challenge' ? undefined : draft.action" :placeholder="draft.action === 'challenge' ? '旧配置：人机验证，选择新动作以修改' : '选择动作'" @change="draft.action = $event"><a-option value="allow">放行</a-option><a-option value="block">禁止访问</a-option></a-select></a-form-item>
        <div class="switch-row">IP 组增强验证 <a-switch v-model="draft.match_group_enabled" size="small" type="round" /></div>
        <a-form-item v-if="draft.match_group_enabled"><a-select popup-container=".arco-modal" v-model="draft.match_group_id" placeholder="选择已有非空 IP 组" aria-label="匹配 IP 组"><a-option v-for="group in ipGroups" :key="group.id" :value="group.id">{{ group.name }}</a-option></a-select></a-form-item>
        <template v-if="dohConfigured">
          <div class="switch-row">可信 IP 采集 <a-switch v-model="draft.collection_enabled" size="small" type="round" aria-label="可信 IP 采集" /></div>
          <template v-if="draft.collection_enabled">
            <a-form-item><a-select popup-container=".arco-modal" v-model="draft.collection_group_id" placeholder="选择已有非空 IP 组" aria-label="采集 IP 组"><a-option v-for="group in ipGroups" :key="group.id" :value="group.id">{{ group.name }}</a-option></a-select></a-form-item>
            <a-form-item><a-select popup-container=".arco-modal" v-model="draft.verification" aria-label="验证方式"><a-option value="ptr">PTR 单向验证</a-option><a-option value="fcrdns">FCrDNS 双向验证</a-option></a-select></a-form-item>
            <a-form-item label="域名后缀匹配"><a-textarea v-model="draft.suffixText" placeholder="每行一个，例如 .googlebot.com" :auto-size="{ minRows: 2, maxRows: 6 }" /></a-form-item>
          </template>
        </template>
        <div class="actions"><a-button @click="draft = null">取消</a-button><a-button type="primary" @click="confirm">确定</a-button></div>
      </a-form>
    </a-modal>
  </section>
</template>

<script>
import { clone, ipGroups, persistPluginConfig, pluginState } from '@/utils/plugin-config'
import { buildMatch, formatMatchCondition, readMatch } from '@/utils/service-match.mjs'
import { IconPlus } from '@arco-design/web-vue/es/icon'

const presets = [
  ['googlebot', 'Googlebot', ['.googlebot.com', '.google.com', '.googleusercontent.com']],
  ['bingbot', 'bingbot', ['.search.msn.com']],
  ['baiduspider', 'Baiduspider', ['.baidu.com']],
  ['yandexbot', 'YandexBot', ['.yandex.ru', '.yandex.net']],
  ['duckduckbot', 'DuckDuckBot', ['.duckduckgo.com']],
  ['gptbot', 'GPTBot', []], ['claudebot', 'ClaudeBot', []], ['perplexitybot', 'PerplexityBot', []], ['bytespider', 'Bytespider', []],
]
const presetIds = new Set(presets.map(([id]) => `spider-${id}`))
const nextId = items => {
  const used = new Set(items.map(item => item.id))
  let id
  do { id = `spider-${Array.from({ length: 10 }, () => 'abcdefghijklmnopqrstuvwxyz'[Math.floor(Math.random() * 26)]).join('')}` }
  while (used.has(id))
  return id
}
const fresh = () => ({ id: '', name: '', enabled: true, mode: 'exact', value: '', action: 'block', match_group_enabled: false, match_group_id: '', collection_enabled: false, collection_group_id: '', verification: 'fcrdns', suffixText: '' })
const fromConfig = item => {
  const type = Object.hasOwn(item, 'limit_by_per_header') ? 'limit_by_per_header' : 'limit_by_header'
  const match = readMatch(type, item.limit_keys?.[0]?.key || '')
  return { ...fresh(), id: item.id, name: item.name || presets.find(([id]) => item.id === `spider-${id}`)?.[1] || '', enabled: item.enabled !== false, mode: match.mode, value: match.value, all: match.all, action: item.action || 'block', match_group_enabled: item.limit_by_ipgroup?.enabled ?? !!item.ip_group_enabled, match_group_id: item.limit_by_ipgroup?.id ?? item.ip_group_id ?? '', collection_enabled: item.ip_collection?.enabled ?? !!item.trusted_ip_collection, collection_group_id: item.ip_collection?.ip_group ?? item.ip_group_id ?? '', verification: item.ip_collection?.verification ?? item.verification ?? 'fcrdns', suffixText: (item.ip_collection?.domain_suffixes ?? item.domain_suffixes ?? []).join('\n'), preset: presetIds.has(item.id) }
}
const columns = [{ title: '名称 / ID', slotName: 'ruleName', width: 180 }, { title: '匹配条件', slotName: 'condition' }, { title: '执行动作', slotName: 'limit' }, { title: '操作', slotName: 'operation', width: 120 }, { title: '状态', slotName: 'state', width: 100 }]

export default {
  components: { IconPlus },
  data() {
    const configured = new Map((pluginState.config.rule_by_spider_items || []).map(item => [item.id, fromConfig(item)]))
    const items = presets.map(([id, value, suffixes]) => configured.get(`spider-${id}`) || { ...fresh(), id: `spider-${id}`, name: value, enabled: false, mode: 'regex', value, suffixText: suffixes.join('\n'), preset: true, configured: false })
    for (const item of configured.values()) if (!presetIds.has(item.id)) items.push(item)
    return { items, draft: null, columns, saving: false, pendingSave: false, saveError: '' }
  },
  computed: {
    ipGroups,
    dohConfigured() {
      const config = pluginState.configScope === 'rule' ? pluginState.sharedConfig : pluginState.config
      return Boolean(config.doh_cluster?.trim() && config.doh_authority?.trim())
    },
  },
  methods: {
    formatMatchCondition,
    add() { this.draft = fresh() },
    edit(item) { this.draft = clone(item) },
    remove(item) { this.items.splice(this.items.indexOf(item), 1); this.save() },
    confirm() {
      const d = this.draft
      if (!d.name?.trim()) return this.$message.error('请填写名称')
      d.name = d.name.trim()
      try { buildMatch('header', d.mode, d.value, false) } catch (error) { return this.$message.error(error.message) }
      if (d.match_group_enabled && !this.ipGroups.some(group => group.id === d.match_group_id && ((group.cidrs || []).length || (group.regions || []).length))) return this.$message.error('请选择已有非空匹配 IP 组')
      if (this.dohConfigured && d.collection_enabled) {
        if (!this.ipGroups.some(group => group.id === d.collection_group_id && ((group.cidrs || []).length || (group.regions || []).length))) return this.$message.error('请选择已有非空采集 IP 组')
        const suffixes = d.suffixText.split(/[\s,，]+/).filter(Boolean)
        if (!suffixes.length || suffixes.some(value => !/^\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(value))) return this.$message.error('请填写有效的域名后缀')
      }
      if (d.action === 'challenge' && !(pluginState.configScope === 'rule' ? pluginState.sharedChallengeConfigured : pluginState.config.challenge?.protocol === 'cap' && pluginState.config.challenge.secret)) return this.$message.error('请先配置人机验证')
      const item = { ...d, id: d.id || nextId(this.items), configured: true }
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
            return { id: item.id, ...(item.name ? { name: item.name } : {}), enabled: item.enabled, [match.selector]: 'user-agent', limit_keys: [{ key: match.key }], action: item.action, limit_by_ipgroup: { enabled: item.match_group_enabled, id: item.match_group_id }, ip_collection: { enabled: item.collection_enabled, verification: item.verification, domain_suffixes: item.suffixText.split(/[\s,，]+/).filter(Boolean), ip_group: item.collection_group_id } }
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

<style scoped>.page{padding:0}.heading{margin-bottom:16px}.inline{display:grid;grid-template-columns:1fr 2fr;gap:12px;width:100%}.inline>*{width:100%;min-width:0}.switch-row{display:flex;align-items:center;gap:10px;margin-bottom:12px}.actions{display:flex;justify-content:flex-end;gap:12px}.tip{margin-bottom:20px}.rule-id{color:#86909c;font-size:12px}.condition-tags{display:flex;gap:8px;margin-top:6px}</style>
