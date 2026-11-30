<template>
    <div>
    <section class="settings">
      <div class="setting-row">
        <strong>防护开关</strong>
        <div class="protection-controls">
          <a-switch :model-value="model.active.enabled" :disabled="model.followingGlobal" checked-text="开启" unchecked-text="关闭" @change="model.setEnabled" />
          <a-popconfirm v-if="model.scope === 'rule'" :popup-visible="model.confirmFollowVisible" content="勾选后将清理当前域名配置并跟随全局，是否确认？" @ok="model.confirmFollowingGlobal" @cancel="model.confirmFollowVisible = false">
            <a-checkbox :model-value="model.followingGlobal" @change="model.setFollowingGlobal">跟随全局</a-checkbox>
          </a-popconfirm>
        </div>
      </div>
      <div class="setting-row">
        <strong>防护模式</strong>
        <a-radio-group class="choice-cards" :model-value="model.effective.protectionMode" :disabled="model.followingGlobal || !model.active.enabled" @change="value => model.active.protectionMode = value">
          <a-radio value="custom">拦截模式<small>发现攻击后拦截并记录</small></a-radio>
          <a-radio value="observe">观察模式<small>只记录攻击事件</small></a-radio>
          <a-radio value="maintenance">维护模式<small>返回站点维护页面</small></a-radio>
        </a-radio-group>
      </div>
      <div class="setting-row">
        <strong>防护强度</strong>
        <a-radio-group class="choice-cards" :model-value="model.effective.paranoiaLevel" :disabled="model.followingGlobal || !model.active.enabled" @change="value => model.active.paranoiaLevel = value">
          <a-radio v-for="(option, index) in [['平衡', '极少误报'], ['增强', '少量误报'], ['严格', '较多误报'], ['极限', '大量误报']]" :key="index" :value="index + 1">{{ option[0] }}（PL{{ index + 1 }}）<small>{{ option[1] }}</small></a-radio>
        </a-radio-group>
      </div>
      <div class="setting-row">
        <strong>过滤强度</strong>
        <div class="filters">
          <a-checkbox :model-value="true" disabled>请求头</a-checkbox>
          <a-checkbox :model-value="true" disabled>响应头</a-checkbox>
          <a-checkbox :model-value="model.effective.requestBodyAccess" :disabled="model.followingGlobal || !model.active.enabled" @change="value => model.active.requestBodyAccess = value">请求体</a-checkbox>
          <a-checkbox :model-value="model.effective.responseBodyAccess" :disabled="model.followingGlobal || !model.active.enabled" @change="value => model.active.responseBodyAccess = value">响应体</a-checkbox>
        </div>
      </div>
    </section>
    <a-alert :type="model.effective.enabled ? 'success' : 'error'" class="status-alert">当前状态：<strong>{{ model.effective.enabled ? '开启防护' : '关闭防护' }}</strong>
      <span>已启用防护规则：{{ model.enabledRuleCount }} 条</span><span>已启用误报处理规则：{{ model.enabledExceptionCount }} 条</span>
    </a-alert>

        <section v-for="section in model.sections" :key="section" class="rule-section">
          <h3>{{ section === '补充规则' ? '其他规则' : section }}</h3>
          <a-table :columns="model.categoryColumns" :data="model.categories.filter(item => item.section === section)" row-key="name" :pagination="false" :expandable="{ width: 48 }">
            <template #categoryEnabled="{ record }"><span @click.stop><a-switch :model-value="record.enabled" :disabled="model.followingGlobal || !model.active.enabled" @change="value => model.setCategory(record.name, value)" /></span></template>
            <template #expand-row="{ record }">
              <a-table :columns="model.ruleColumns" :data="model.categoryRules(record.name)" row-key="id" :pagination="false" :show-header="false">
                <template #ruleName="{ record: rule }"><span>[{{ rule.id }}] {{ rule.nameZh }}</span><a-tag v-if="rule.filterTypes?.includes('含请求体')" color="arcoblue" class="filter-tag" size="small">含请求体</a-tag><a-tag v-if="rule.filterTypes?.includes('含响应体')" color="arcoblue" class="filter-tag" size="small">含响应体</a-tag></template>
                <template #ruleEnabled="{ record: rule }"><a-switch type="line" :model-value="model.categoryEnabled(record.name) && model.ruleEnabled(rule.id)" :disabled="model.followingGlobal || !model.active.enabled || !model.categoryEnabled(record.name)" @change="value => model.setRule(rule.id, value)" /></template>
              </a-table>
            </template>
          </a-table>
        </section>
    <div class="actions"><a-button type="primary" :loading="model.saving" @click="model.save">保存配置</a-button></div>
    </div>
</template>

<script>
export default { props: { model: { type: Object, required: true } } }
</script>
