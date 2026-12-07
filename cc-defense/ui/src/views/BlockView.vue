<template>
  <section class="page">
    <p>放行优先于禁止访问，禁止访问优先于人机验证；命中后不再检查限流规则。规则永久生效，删除即可撤销。</p>
    <a-table :columns="columns" :data="items" row-key="id" :pagination="false">
      <template #condition="{ record }">{{ typeNames[record.type] }} {{ record.name }} = {{ record.value }}</template>
      <template #action="{ record }">{{ actionNames[record.action] }}</template>
      <template #operation="{ record }">
        <a-button type="text" @click="edit(record)">编辑</a-button>
        <a-button type="text" status="danger" @click="items.splice(items.indexOf(record), 1)">删除</a-button>
      </template>
    </a-table>
    <div class="row"><a-button @click="add">新增规则</a-button><a-button type="primary" :loading="saving" @click="save">保存配置</a-button></div>
    <a-modal :visible="!!draft" :title="draft?.editing ? '编辑黑白名单' : '新增黑白名单'" :footer="false" @cancel="draft = null">
      <template v-if="draft">
      <a-form layout="vertical">
        <a-form-item label="匹配条件">
          <a-select v-model="draft.type" @change="draft.name = ''">
            <a-option value="limit_by_header">请求 Header</a-option>
            <a-option value="limit_by_param">URL 参数</a-option>
            <a-option value="limit_by_cookie">Cookie</a-option>
            <a-option value="limit_by_consumer">Consumer</a-option>
            <a-option value="limit_by_per_ip">源 IP</a-option>
          </a-select>
        </a-form-item>
        <a-form-item v-if="draft.type !== 'limit_by_consumer'" label="匹配名称">
          <a-select v-if="draft.type === 'limit_by_per_ip'" v-model="draft.name"><a-option value="from-remote-addr">连接来源 IP</a-option><a-option value="from-header-x-forwarded-for">X-Forwarded-For</a-option></a-select>
          <a-input v-else v-model="draft.name" placeholder="Header、参数或 Cookie 名称" />
        </a-form-item>
        <a-form-item label="匹配值"><a-input v-model="draft.value" :placeholder="draft.type === 'limit_by_per_ip' ? 'IP 或 CIDR' : '需要匹配的值'" /></a-form-item>
        <a-form-item label="处理动作"><a-select v-model="draft.action"><a-option value="allow">白名单 · 放行</a-option><a-option value="block">黑名单 · 禁止访问</a-option><a-option value="challenge">人机验证</a-option></a-select></a-form-item>
      </a-form>
      <div class="row"><a-button @click="draft = null">取消</a-button><a-button type="primary" @click="confirmDraft">确定</a-button></div>
      </template>
    </a-modal>
  </section>
</template>

<script>
import { clone, persistPluginConfig, pluginState } from '@/utils/plugin-config'

const fresh = () => ({ id: String(Date.now()) + String(Math.floor(Math.random() * 10000)), type: 'limit_by_header', name: '', value: '', action: 'block' })
const columns = [
  { title: 'ID', dataIndex: 'id', width: 160 },
  { title: '匹配条件', slotName: 'condition' },
  { title: '执行动作', slotName: 'action', width: 130 },
  { title: '操作', slotName: 'operation', width: 150 },
]

export default {
  data() {
    return {
      saving: false,
      draft: null,
      columns,
      typeNames: { limit_by_header: 'Header', limit_by_param: 'URL 参数', limit_by_cookie: 'Cookie', limit_by_consumer: 'Consumer', limit_by_per_ip: '源 IP' },
      actionNames: { allow: '放行', block: '禁止访问', challenge: '人机验证' },
      items: (pluginState.config.list_items || []).map(item => {
        const type = Object.keys(item).find(key => key.startsWith('limit_by_')) || 'limit_by_header'
        return { id: item.id || fresh().id, type, name: item[type], value: item.limit_keys?.[0]?.key || '', action: item.action || 'block' }
      }),
    }
  },
  methods: {
    add() { this.draft = { ...fresh(), editing: false } },
    edit(item) { this.draft = { ...item, editing: true } },
    confirmDraft() {
      if ((!this.draft.name && this.draft.type !== 'limit_by_consumer') || !this.draft.value) {
        this.$message.error('请补全匹配条件'); return
      }
      const item = { ...this.draft }
      delete item.editing
      const index = this.items.findIndex(current => current.id === item.id)
      if (index < 0) this.items.push(item)
      else this.items.splice(index, 1, item)
      this.draft = null
    },
    async save() {
      if (this.items.some(item => item.action === 'challenge') &&
        !(pluginState.configScope === 'rule' ? pluginState.sharedChallengeConfigured : pluginState.config.challenge?.secret)) {
        this.$message.error('请先配置人机验证'); return
      }
      for (const [index, item] of this.items.entries()) {
        if ((!item.name && item.type !== 'limit_by_consumer') || !item.value) {
          this.$message.error(`请补全规则 ${index + 1}`); return
        }
      }
      this.saving = true
      try {
        const config = clone(pluginState.config)
        config.list_items = this.items.map(item => ({ id: item.id, [item.type]: item.type === 'limit_by_consumer' ? '' : item.name, limit_keys: [{ key: item.value }], action: item.action }))
        await persistPluginConfig(config)
        this.$message.success('配置已保存')
      } catch (error) { this.$message.error(error?.message || '保存失败') }
      finally { this.saving = false }
    },
  },
}
</script>

<style scoped>.page p{margin:0 0 16px}.card{padding:16px;margin:16px 0;border:1px solid #e5e6eb;border-radius:8px}.row{display:flex;align-items:center;justify-content:space-between;gap:16px}</style>
