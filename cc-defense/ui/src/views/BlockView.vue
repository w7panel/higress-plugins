<template>
  <section class="page">
    <div class="row heading"><a-button type="primary" @click="add"><template #icon><icon-plus /></template>新增规则</a-button></div>
    <a-table :columns="columns" :data="items" row-key="id" :pagination="false">
      <template #ruleName="{ record }"><div>{{ record.ruleName || '未命名规则' }}</div><small class="rule-id">{{ record.id }}</small></template>
      <template #condition="{ record }">{{ conditionText(record) }}</template>
      <template #action="{ record }">{{ actionNames[record.action] }}</template>
      <template #operation="{ record }">
        <a-link @click="edit(record)">编辑</a-link>
        <a-link status="danger" @click="items.splice(items.indexOf(record), 1); save()">删除</a-link>
      </template>
      <template #state="{ record }"><a-switch v-model="record.enabled" @change="save" /></template>
    </a-table>
    <a-alert v-if="saveError" type="error">{{ saveError }} <a-link @click="save">重试</a-link></a-alert>
    <a-modal :visible="!!draft" :title="draft?.editing ? '编辑黑白名单' : '新增黑白名单'" :footer="false" @cancel="draft = null">
      <template v-if="draft">
      <a-form layout="vertical">
        <a-form-item label="名称"><a-input v-model="draft.ruleName" maxlength="80" placeholder="规则名称" /></a-form-item>
        <a-form-item label="匹配条件">
          <a-select popup-container=".arco-modal" v-model="draft.matchType" :disabled="draft.matchType === 'consumer'" @change="draft.name = ''; draft.matchValue = ''; draft.matchMode = draft.matchType === 'ip' ? 'range' : 'exact'; draft.all = false">
            <a-option value="header">请求 Header</a-option>
            <a-option value="param">请求 URL 参数</a-option>
            <a-option value="cookie">请求 Cookie</a-option>
            <a-option v-if="draft.matchType === 'consumer'" value="consumer">Consumer（已有规则）</a-option>
            <a-option value="ip">请求 源IP</a-option>
          </a-select>
        </a-form-item>
        <a-form-item v-if="draft.matchType !== 'consumer'" label="匹配名称">
          <a-input v-if="draft.matchType === 'ip'" :model-value="clientIpSource" disabled />
          <a-input v-else v-model="draft.name" placeholder="Header、参数或 Cookie 名称" />
        </a-form-item>
        <a-form-item label="匹配值">
          <template #label><span class="field-label">匹配值 <a-checkbox v-model="draft.all" :disabled="draft.matchType === 'consumer'">全量匹配</a-checkbox></span></template>
          <div class="match-fields">
            <a-select popup-container=".arco-modal" v-if="draft.matchType !== 'consumer'" v-model="draft.matchMode" :disabled="draft.all" @change="draft.matchValue = ''">
              <template v-if="draft.matchType === 'ip'"><a-option value="range">IP 段匹配</a-option><a-option value="group">IP 组匹配</a-option></template>
              <template v-else><a-option value="exact">精准匹配</a-option><a-option value="prefix">前缀匹配</a-option><a-option value="regex">正则匹配</a-option></template>
            </a-select>
            <a-select popup-container=".arco-modal" v-if="draft.matchType === 'ip' && draft.matchMode === 'group'" v-model="draft.matchValue" :disabled="draft.all" placeholder="选择 IP 组"><a-option v-for="group in ipGroups" :key="group.id" :value="group.id">{{ group.name }}</a-option></a-select>
            <a-input v-else v-model="draft.matchValue" :disabled="draft.all" :placeholder="draft.matchType === 'ip' ? 'IP 或 CIDR' : '需要匹配的值'" />
          </div>
        </a-form-item>
        <a-form-item label="处理动作"><a-select popup-container=".arco-modal" v-model="draft.action"><a-option value="allow">白名单 · 放行</a-option><a-option value="block">黑名单 · 禁止访问</a-option><a-option value="challenge">黑名单 · 人机验证</a-option></a-select></a-form-item>
      </a-form>
      <div class="row"><a-button @click="draft = null">取消</a-button><a-button type="primary" @click="confirmDraft">确定</a-button></div>
      </template>
    </a-modal>
  </section>
</template>

<script>
import { clientIpSource, clone, ipGroups, persistPluginConfig, pluginState, randomRuleSuffix } from '@/utils/plugin-config'
import { buildMatch, formatMatchCondition, readMatch } from '@/utils/service-match.mjs'
import { IconPlus } from '@arco-design/web-vue/es/icon'

const fresh = id => ({ id, ruleName: '', enabled: true, type: 'limit_by_header', matchType: 'header', matchMode: 'exact', matchValue: '', all: false, name: '', value: '', action: 'block' })
const nextId = used => {
  let id
  do { id = `blacklist-${randomRuleSuffix()}` }
  while (used.has(id))
  used.add(id)
  return id
}
const columns = [
  { title: '名称 / ID', slotName: 'ruleName', width: 180 },
  { title: '匹配条件', slotName: 'condition' },
  { title: '执行动作', slotName: 'action', width: 130 },
  { title: '操作', slotName: 'operation', width: 150 },
  { title: '状态', slotName: 'state', width: 100 },
]

export default {
  components: { IconPlus },
  data() {
    const rules = pluginState.config.rule_by_blacklist_items || []
    const used = new Set(rules.map(item => item.id))
    return {
      saving: false,
      pendingSave: false,
      saveError: '',
      draft: null,
      columns,
      typeNames: { limit_by_header: '请求 Header', limit_by_per_header: '请求 Header', limit_by_param: '请求 URL 参数', limit_by_per_param: '请求 URL 参数', limit_by_cookie: '请求 Cookie', limit_by_per_cookie: '请求 Cookie', limit_by_consumer: 'Consumer', limit_by_per_consumer: 'Consumer', limit_by_per_ip: '请求 源IP' },
      actionNames: { allow: '放行', block: '禁止访问', challenge: '人机验证' },
      items: rules.map(item => {
        const type = Object.keys(item).find(key => key.startsWith('limit_by_')) || 'limit_by_header'
        const value = item.limit_keys?.[0]?.key || ''
        const match = readMatch(type, value)
        return { id: item.id || nextId(used), ruleName: item.name || '', enabled: item.enabled !== false, type, name: type === 'limit_by_per_ip' ? '' : item[type], value, matchType: type.includes('consumer') ? 'consumer' : match.type, matchMode: match.mode, matchValue: match.value, all: match.all, action: item.action || 'block' }
      }),
    }
  },
  computed: { clientIpSource, ipGroups },
  methods: {
    conditionText(item) { return formatMatchCondition(this.typeNames[item.type], item.type === 'limit_by_per_ip' ? this.clientIpSource : item.type.includes('consumer') ? 'x-mse-consumer' : item.name, item.matchMode, item.matchMode === 'group' ? this.ipGroups.find(group => group.id === item.matchValue)?.name || '已删除' : item.matchValue, item.all) },
    add() { this.draft = { ...fresh(nextId(new Set(this.items.map(item => item.id)))), editing: false } },
    edit(item) { this.draft = { ...item, editing: true }; if (item.matchType === 'ip' && item.matchMode === 'exact') { this.draft.matchMode = 'range'; this.draft.matchValue = `${item.matchValue}/${item.matchValue.includes(':') ? 128 : 32}` } },
    confirmDraft() {
      if (!this.draft.ruleName?.trim()) return this.$message.error('请填写名称')
      this.draft.ruleName = this.draft.ruleName.trim()
      if (this.draft.matchType === 'ip') this.draft.name = ''
      if (!['consumer', 'ip'].includes(this.draft.matchType) && !this.draft.name?.trim()) return this.$message.error('请填写匹配名称')
      if (this.draft.matchType === 'ip' && this.draft.matchMode === 'group' && !this.draft.all && !this.ipGroups.some(group => group.id === this.draft.matchValue)) return this.$message.error('请选择有效的 IP 组')
      try {
        const match = this.draft.matchType === 'consumer' ? { selector: this.draft.type, key: this.draft.matchValue.trim() } : buildMatch(this.draft.matchType, this.draft.matchMode, this.draft.matchValue, this.draft.all)
        if (!match.key) throw new Error('请填写匹配值')
        this.draft.type = match.selector
        this.draft.value = match.key
      } catch (error) { return this.$message.error(error.message) }
      const item = { ...this.draft }
      if (item.type === 'limit_by_per_ip') item.name = ''
      delete item.editing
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
        do { this.pendingSave = false; await this.persistCurrent() } while (this.pendingSave)
        this.saveError = ''
      } catch (error) { this.pendingSave = false; this.saveError = error?.message || '保存失败' }
      finally { this.saving = false }
    },
    async persistCurrent() {
      if (this.items.some(item => item.enabled && item.action === 'challenge') &&
        !(pluginState.configScope === 'rule' ? pluginState.sharedChallengeConfigured : pluginState.config.challenge?.protocol === 'cap' && pluginState.config.challenge.secret)) {
        throw new Error('请先配置人机验证')
      }
      for (const [index, item] of this.items.entries()) {
        if ((!item.name && !['limit_by_consumer', 'limit_by_per_consumer', 'limit_by_per_ip'].includes(item.type)) || !item.value) {
          throw new Error(`请补全规则 ${index + 1}`)
        }
      }
      const config = clone(pluginState.config)
      config.rule_by_blacklist_items = this.items.map(item => ({ id: item.id, ...(item.ruleName ? { name: item.ruleName } : {}), enabled: item.enabled, [item.type]: item.type.includes('consumer') || item.type === 'limit_by_per_ip' ? '' : item.name, limit_keys: [{ key: item.value }], action: item.action }))
      await persistPluginConfig(config, ['rule_by_blacklist_items'])
    },
  },
}
</script>

<style scoped>.row{display:flex;align-items:center;justify-content:space-between;gap:16px}.heading{margin-bottom:16px}.heading h3{margin:0;font-size:16px}.actions{justify-content:flex-end;margin-top:16px}.field-label{display:inline-flex;align-items:center;gap:12px;white-space:nowrap}.match-fields{display:grid;grid-template-columns:1fr 2fr;gap:16px;width:100%}.match-fields>*{min-width:0;width:100%}.rule-id{color:#86909c;font-size:12px}</style>
