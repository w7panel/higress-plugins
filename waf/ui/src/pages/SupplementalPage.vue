<template>
    <section>
        <a-button v-if="model.scope === 'global'" :disabled="!!model.draft" @click="model.startDraft">添加规则</a-button>
        <a-table :columns="model.supplementalColumns" :data="model.global.supplementalRules" row-key="id" :pagination="false">
          <template #rule="{ record }"><code>{{ record.rule }}</code></template>
          <template #action="{ record }">
            <template v-if="model.scope === 'global'"><a-link @click="model.editSupplemental(record)">编辑</a-link><a-link status="danger" @click="model.removeSupplemental(record.id)">删除</a-link></template>
          </template>
        </a-table>
        <div v-if="model.draft && model.scope === 'global'" class="draft">
          <a-input-number v-model="model.draft.id" :min="1000000" :precision="0" :disabled="model.draft.editing" placeholder="规则 ID" />
          <a-input v-model="model.draft.name" placeholder="规则名称" />
          <a-textarea v-model="model.draft.rule" :auto-size="{ minRows: 3, maxRows: 8 }" placeholder='SecRule REQUEST_URI "@streq /admin" "id:1000000,phase:1,deny"' />
          <a-space><a-button type="primary" @click="model.saveSupplemental">确定</a-button><a-button @click="model.draft = null">取消</a-button></a-space>
        </div>
    </section>
    <div class="actions"><a-button type="primary" :loading="model.saving" @click="model.save">保存配置</a-button></div>
</template>

<script>
export default { props: { model: { type: Object, required: true } } }
</script>
