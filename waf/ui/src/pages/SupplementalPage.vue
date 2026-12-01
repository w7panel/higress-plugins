<template>
    <section>
        <a-button v-if="model.scope === 'global'" class="add-rule-button" type="primary" :disabled="!!model.draft" @click="model.startDraft"><template #icon><icon-plus /></template>添加规则</a-button>
        <a-table :columns="model.supplementalColumns" :data="model.global.supplementalRules" row-key="id" :pagination="false">
          <template #rule="{ record }"><code>{{ record.rule }}</code></template>
          <template #action="{ record }">
            <template v-if="model.scope === 'global'"><a-link @click="model.editSupplemental(record)">编辑</a-link><a-popconfirm content="确定删除这条补充规则？" @ok="model.removeSupplemental(record.id)"><a-link status="danger">删除</a-link></a-popconfirm></template>
          </template>
        </a-table>
    </section>
    <a-modal :visible="!!model.draft" :title="model.draft?.editing ? '编辑补充规则' : '添加补充规则'" :footer="false" :mask-closable="false" :closable="!model.saving" width="720px" @cancel="model.draft = null">
      <div v-if="model.draft" class="draft">
        <label>规则 ID<a-input-number v-model="model.draft.id" :min="1000000" :precision="0" :disabled="model.draft.editing" /></label>
        <label>规则名称<a-input v-model="model.draft.name" /></label>
        <label>SecRule<a-textarea v-model="model.draft.rule" :auto-size="{ minRows: 3, maxRows: 8 }" placeholder='SecRule REQUEST_URI "@streq /admin" "id:1000000,phase:1,deny"' /></label>
        <a-space><a-button type="primary" :loading="model.saving" @click="model.saveSupplemental">提交</a-button><a-button :disabled="model.saving" @click="model.draft = null">取消</a-button></a-space>
      </div>
    </a-modal>
</template>

<script>
import { IconPlus } from '@arco-design/web-vue/es/icon'
export default { components: { IconPlus }, props: { model: { type: Object, required: true } } }
</script>

<style scoped>
.add-rule-button { margin-bottom: 12px; }
</style>
