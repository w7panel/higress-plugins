<template>
  <section class="page">
    <div class="heading"><h3>IP 组管理</h3><a-button type="primary" @click="add"><template #icon><icon-plus /></template>新增 IP 组</a-button></div>
    <a-alert v-if="saveError" type="error">{{ saveError }}</a-alert>
    <a-table :data="allGroups" :columns="columns" row-key="id" :pagination="false">
      <template #content="{ record }">{{ (record.cidrs || []).length }} 个 CIDR，{{ (record.regions || []).length }} 个附加地址</template>
      <template #operation="{ record }"><template v-if="!sharedGroups.some(group => group.id === record.id)"><a-link @click="edit(record)">编辑</a-link><a-popconfirm content="删除后，引用该组的规则将不再匹配。确定删除吗？" @ok="remove(record)"><a-link status="danger">删除</a-link></a-popconfirm></template><span v-else>全局</span></template>
    </a-table>
    <a-modal :visible="!!draft" :title="draft?.existing ? '编辑 IP 组' : '新增 IP 组'" :footer="false" width="680px" @cancel="draft = null">
      <a-form v-if="draft" layout="vertical">
        <a-form-item label="名称"><a-input v-model="draft.name" maxlength="80" /></a-form-item>
        <a-form-item label="CIDR（每行一个）"><template #label><span class="cidr-label">CIDR（每行一个）<a-link @click="addReservedIpv4"><icon-download class="download-icon" />IPv4保留地址</a-link></span></template><a-textarea v-model="draft.cidrText" :auto-size="{ minRows: 4, maxRows: 10 }" placeholder="192.0.2.0/24&#10;2001:db8::/32" /></a-form-item>
        <a-form-item label="附加地址（多条按或匹配）">
          <div class="regions">
            <div v-for="(region, index) in draft.regions" :key="index" class="region-row">
              <RegionSelector :model-value="region" @update:model-value="draft.regions[index] = $event" />
              <a-checkbox v-model="region.exclude">反选</a-checkbox>
              <a-link status="danger" @click="draft.regions.splice(index, 1)">删除</a-link>
            </div>
            <a-button @click="draft.regions.push({ field: 'country', value: 'CN', exclude: false })">添加附加地址</a-button>
          </div>
        </a-form-item>
        <div class="actions"><a-button @click="draft = null">取消</a-button><a-button type="primary" :loading="saving" @click="confirm">确定</a-button></div>
      </a-form>
    </a-modal>
  </section>
</template>

<script>
import { buildMatch } from '@/utils/service-match.mjs'
import { clone, persistPluginConfig, pluginState } from '@/utils/plugin-config'
import RegionSelector from '@/components/RegionSelector.vue'
import { IconDownload, IconPlus } from '@arco-design/web-vue/es/icon'

const reservedIpv4Cidrs = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '240.0.0.0/4', '255.255.255.255/32']

const columns = [{ title: '名称', dataIndex: 'name' }, { title: '内容', slotName: 'content' }, { title: '操作', slotName: 'operation', width: 130 }]

export default {
  components: { RegionSelector, IconDownload, IconPlus },
  data() { return { groups: clone(pluginState.config.ip_groups || []), sharedGroups: pluginState.configScope === 'rule' ? clone(pluginState.sharedIpGroups) : [], draft: null, columns, saving: false, saveError: '' } },
  computed: { allGroups() { return [...this.sharedGroups, ...this.groups] } },
  methods: {
    addReservedIpv4() {
      const existing = new Set(this.draft.cidrText.split(/\r?\n/).map(value => value.trim()))
      const missing = reservedIpv4Cidrs.filter(value => !existing.has(value))
      if (missing.length) this.draft.cidrText += `${this.draft.cidrText && !this.draft.cidrText.endsWith('\n') ? '\n' : ''}${missing.join('\n')}`
    },
    add() { this.draft = { id: `group-${Date.now()}`, name: '', cidrText: '', regions: [], existing: false } },
    edit(group) { this.draft = { ...clone(group), cidrText: (group.cidrs || []).join('\n'), regions: clone(group.regions || []), existing: true } },
    async confirm() {
      const draft = this.draft
      const name = draft.name.trim()
      const cidrs = [...new Set(draft.cidrText.split(/\r?\n/).map(value => value.trim()).filter(Boolean))]
      if (!name || this.allGroups.some(group => group.id !== draft.id && group.name === name)) return this.$message.error('请输入不重复的名称')
      try { cidrs.forEach(value => buildMatch('ip', 'range', value, false)) }
      catch (error) { return this.$message.error(error.message) }
      const regions = draft.regions.map(region => ({ field: region.field, value: region.value.trim(), ...(region.field === 'city' && region.province ? { province: region.province } : {}), ...(region.field === 'isp' && region.isp_type ? { isp_type: region.isp_type } : {}), exclude: region.exclude }))
      if (regions.some(region => !region.value) || (!cidrs.length && !regions.length)) return this.$message.error('请填写 CIDR 或附加地址')
      const next = this.groups.filter(group => group.id !== draft.id)
      next.push({ id: draft.id, name, cidrs, regions })
      await this.save(next)
    },
    async remove(group) { await this.save(this.groups.filter(item => item.id !== group.id)) },
    async save(groups) {
      this.saving = true
      try {
        await persistPluginConfig({ ...clone(pluginState.config), ip_groups: groups }, ['ip_groups'])
        this.groups = groups
        this.draft = null
        this.saveError = ''
      } catch (error) { this.saveError = error.message || '保存失败' }
      finally { this.saving = false }
    },
  },
}
</script>

<style scoped>
.cidr-label{display:inline-flex;align-items:center;gap:16px}.download-icon{margin-right:3px}.heading,.actions,.region-row{display:flex;align-items:center;gap:12px}.heading{justify-content:space-between;margin-bottom:16px}.heading h3{margin:0;font-size:16px}.actions{justify-content:flex-end}.regions{width:100%;display:grid;gap:10px}.page :deep(.arco-link + .arco-popconfirm){margin-left:12px}
</style>
