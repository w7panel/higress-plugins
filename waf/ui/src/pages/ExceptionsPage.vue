<template>
    <section>
        <h3>按条件跳过规则</h3>
        <a-table :columns="model.exceptionColumns" :data="model.active.customRules" row-key="id" :pagination="false">
          <template #enabled="{ record }"><a-switch :model-value="record.enabled !== false" :disabled="model.followingGlobal || !model.active.enabled" @change="value => model.setException(record.id, value)" /></template>
          <template #action="{ record }"><a-link status="danger" :disabled="model.followingGlobal || !model.active.enabled" @click="model.removeException(record.id)">删除</a-link></template>
        </a-table>
    </section>
    <section>
        <h3>已关闭规则</h3>
        <a-table :columns="model.disabledRuleColumns" :data="model.disabledRules" row-key="id" :pagination="false">
          <template #action="{ record }"><a-link :disabled="model.followingGlobal || !model.active.enabled" @click="model.setRule(record.id, true)">重新启用</a-link></template>
        </a-table>
    </section>
</template>

<script>
export default { props: { model: { type: Object, required: true } } }
</script>
