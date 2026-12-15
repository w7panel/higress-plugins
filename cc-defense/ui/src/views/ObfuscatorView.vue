<template>
  <section class="page">
    <a-alert type="info" class="tip">网页内容将按规则进行动态加密保护，可防止恶意抓取。</a-alert>
    <div class="row heading"><a-button type="primary" @click="add"><template #icon><icon-plus /></template>新增规则</a-button></div>
    <a-table :columns="columns" :data="items" row-key="id" :pagination="false">
      <template #condition="{ record }">{{ conditionText(record) }}</template>
      <template #strategy="{ record }">{{ [record.encrypt_html !== false && 'HTML', record.encrypt_css && 'CSS', record.encrypt_js && 'JS'].filter(Boolean).join(' · ') || '—' }}</template>
      <template #operation="{ record }">
        <a-link @click="edit(record)">编辑</a-link>
        <a-link status="danger" @click="items.splice(items.indexOf(record), 1); save()">删除</a-link>
      </template>
      <template #state="{ record }"><a-switch v-model="record.enabled" @change="save" /></template>
    </a-table>
    <a-alert v-if="saveError" type="error">{{ saveError }} <a-link @click="save">重试</a-link></a-alert>
    <a-modal :visible="!!draft" :title="draft?.editing ? '编辑页面保护规则' : '新增页面保护规则'" :footer="false" @cancel="draft = null">
      <template v-if="draft">
      <a-form layout="vertical">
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
        <a-form-item label="加密策略">
          <div class="strategy">
            <a-checkbox v-model="draft.encrypt_html">加密 HTML 内容</a-checkbox>
            <a-checkbox v-model="draft.encrypt_css">加密内嵌 CSS 内容</a-checkbox>
            <a-checkbox v-model="draft.encrypt_js">加密内嵌 JS 内容</a-checkbox>
          </div>
          <template v-if="draft.legacy" #extra>此规则原先继承系统混淆参数，确认后将使用三个开关各自的预设。</template>
        </a-form-item>
      </a-form>
      <div class="row"><a-button @click="draft = null">取消</a-button><a-button type="primary" @click="confirmDraft">确定</a-button></div>
      </template>
    </a-modal>
  </section>
</template>

<script>
import { clientIpSource, clone, ipGroups, persistPluginConfig, pluginState } from '@/utils/plugin-config'
import { buildMatch, formatMatchCondition, readMatch } from '@/utils/service-match.mjs'
import { IconPlus } from '@arco-design/web-vue/es/icon'

const fresh = id => ({ id, enabled: true, type: 'limit_by_header', matchType: 'header', matchMode: 'exact', matchValue: '', all: false, name: '', value: '', encrypt_html: true, encrypt_css: true, encrypt_js: true })
const nextId = items => {
  const used = new Set(items.map(item => item.id))
  let id
  do { id = `obfuscator-${Array.from({ length: 10 }, () => 'abcdefghijklmnopqrstuvwxyz'[Math.floor(Math.random() * 26)]).join('')}` }
  while (used.has(id))
  return id
}
const columns = [
  { title: 'ID', dataIndex: 'id', width: 220 },
  { title: '匹配条件', slotName: 'condition' },
  { title: '加密策略', slotName: 'strategy', width: 180 },
  { title: '操作', slotName: 'operation', width: 150 },
  { title: '状态', slotName: 'state', width: 100 },
]

export default {
  components: { IconPlus },
  data() {
    return {
      saving: false,
      pendingSave: false,
      saveError: '',
      draft: null,
      columns,
      typeNames: { limit_by_header: '请求 Header', limit_by_per_header: '请求 Header', limit_by_param: '请求 URL 参数', limit_by_per_param: '请求 URL 参数', limit_by_cookie: '请求 Cookie', limit_by_per_cookie: '请求 Cookie', limit_by_consumer: 'Consumer', limit_by_per_consumer: 'Consumer', limit_by_per_ip: '请求 源IP' },
      items: (pluginState.config.rule_by_obfuscator_items || []).map((item, index) => {
        const type = Object.keys(item).find(key => key.startsWith('limit_by_')) || 'limit_by_header'
        const value = item.limit_keys?.[0]?.key || ''
        const match = readMatch(type, value)
        return { id: item.id || `obfuscator-${10001 + index}`, enabled: item.enabled !== false, type, name: type === 'limit_by_per_ip' ? '' : item[type], value, matchType: type.includes('consumer') ? 'consumer' : match.type, matchMode: match.mode, matchValue: match.value, all: match.all, encrypt_html: item.encrypt_html ?? undefined, encrypt_css: item.encrypt_css !== false, encrypt_js: item.encrypt_js !== false }
      }),
    }
  },
  computed: { clientIpSource, ipGroups },
  methods: {
    conditionText(item) { return formatMatchCondition(this.typeNames[item.type], item.type === 'limit_by_per_ip' ? this.clientIpSource : item.type.includes('consumer') ? 'x-mse-consumer' : item.name, item.matchMode, item.matchMode === 'group' ? this.ipGroups.find(group => group.id === item.matchValue)?.name || '已删除' : item.matchValue, item.all) },
    add() { this.draft = { ...fresh(nextId(this.items)), editing: false } },
    edit(item) { this.draft = { ...item, editing: true, legacy: item.encrypt_html === undefined, encrypt_html: item.encrypt_html !== false }; if (item.matchType === 'ip' && item.matchMode === 'exact') { this.draft.matchMode = 'range'; this.draft.matchValue = `${item.matchValue}/${item.matchValue.includes(':') ? 128 : 32}` } },
    confirmDraft() {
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
      delete item.legacy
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
      for (const [index, item] of this.items.entries()) {
        if ((!item.name && !['limit_by_consumer', 'limit_by_per_consumer', 'limit_by_per_ip'].includes(item.type)) || !item.value) {
          throw new Error(`请补全规则 ${index + 1}`)
        }
      }
      const config = clone(pluginState.config)
      config.rule_by_obfuscator_items = this.items.map(item => ({ id: item.id, enabled: item.enabled, [item.type]: item.type.includes('consumer') || item.type === 'limit_by_per_ip' ? '' : item.name, limit_keys: [{ key: item.value }], ...(item.encrypt_html === undefined ? {} : { encrypt_html: item.encrypt_html }), encrypt_css: item.encrypt_css, encrypt_js: item.encrypt_js }))
      await persistPluginConfig(config, ['rule_by_obfuscator_items'])
    },
  },
}
</script>

<style scoped>.tip{margin-bottom:16px}.strategy{display:flex;flex-direction:column;gap:8px}.row{display:flex;align-items:center;justify-content:space-between;gap:16px}.heading{margin-bottom:16px}.heading h3{margin:0;font-size:16px}.actions{justify-content:flex-end;margin-top:16px}.field-label{display:inline-flex;align-items:center;gap:12px;white-space:nowrap}.match-fields{display:grid;grid-template-columns:1fr 2fr;gap:16px;width:100%}.match-fields>*{min-width:0;width:100%}</style>
