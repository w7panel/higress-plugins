<template>
  <section class="rate-page">
    <a-alert v-if="!redisConfigured" type="warning" class="redis-alert">
      当前未配置 Redis，暂不能配置限流规则。请联系管理员在全局配置中配置 Redis 后，再进行规则配置。
    </a-alert>
    <div :class="{ 'config-disabled': !redisConfigured }">
      <a-form ref="formRef" :model="form" auto-label-width class="rate-form">
      <a-form-item label="限流调试">
        <a-switch v-model="form.show_limit_quota_header" />
        <template #extra>开启后将在响应头中返回限流剩余额度，便于联调和排查。</template>
      </a-form-item>

      <div class="mode-box">
        <a-form-item :label="limitScopeLabel">
          <a-button type="primary" @click="addGlobalItem">新增全局限流</a-button>
          <template #extra>多条规则为 OR 关系；先命中的拦截规则会终止后续检查。默认按来源 IP 分开计数。</template>
        </a-form-item>
        <a-form-item label="IP 指定头部"><a-input v-model="form.ip_header" class="medium-control" placeholder="如 x-forwarded-for" /><template #extra>留空时使用连接来源 IP；指定头部的第一个 IP 无效时也使用连接来源 IP。</template></a-form-item>
        <article v-for="(item, index) in form.global_items" :key="item.id" class="strategy-card">
          <div class="card-actions"><strong>全局规则 {{ index + 1 }}</strong><span>启用 <a-switch v-model="item.enabled" :aria-label="`启用全局规则 ${index + 1}`" /></span><a-button status="danger" type="text" @click="form.global_items.splice(index, 1)">删除</a-button></div>
          <a-form-item label="计数类型"><a-select v-model="item.kind" class="threshold-control"><a-option value="access">按访问次数</a-option><a-option value="intercept">按拦截次数</a-option><a-option value="status">按状态码次数</a-option></a-select></a-form-item>
          <a-form-item v-if="item.kind === 'status'" label="状态码"><a-input-number v-model="item.status_code" :min="100" :max="599" class="threshold-control" /></a-form-item>
          <a-form-item label="限流策略"><div class="inline-controls"><a-select v-model="item.period" class="threshold-control"><a-option v-for="option in thresholdOptions" :key="option.value" :label="option.label" :value="option.value" /></a-select><a-input-number v-model="item.value" :min="1" class="threshold-control" /></div></a-form-item>
          <a-form-item label="惩罚封禁"><div class="inline-controls"><a-input-number v-model="item.penalty_seconds" :min="0" class="threshold-control" /><span>秒，0 为关闭</span></div></a-form-item>
          <a-form-item label="处理动作"><a-select v-model="item.action" class="threshold-control"><a-option value="block">禁止访问</a-option><a-option value="challenge">人机验证</a-option></a-select></a-form-item>
        </article>
      </div>

      <div class="mode-box">
        <a-form-item label="动态限流策略">
          <div class="strategy-list">
            <a-button type="primary" class="create-button" @click="addRuleItem">新建策略</a-button>

            <article v-for="(item, index) in form.rule_items" :key="item.id" class="strategy-card">
              <div class="card-actions">
                <span class="strategy-title">设置块 {{ index + 1 }}</span>
                <span>启用 <a-switch v-model="item.enabled" :aria-label="`启用动态规则 ${index + 1}`" /></span>
                <a-button status="danger" type="text" @click="removeRuleItem(index)">删除设置块</a-button>
              </div>

              <a-form-item label="限流类型">
                <div class="limit-type-row">
                  <a-select
                    v-model="item.limitType"
                    placeholder="请选择限流类型"
                    class="medium-control"
                    @change="handleLimitTypeChange(item)"
                  >
                    <a-option
                      v-for="option in limitTypeOptions"
                      :key="option.value"
                      :label="option.label"
                      :value="option.value"
                    />
                  </a-select>
                  <a-checkbox
                    v-model="item.dynamicValue"
                    :disabled="isDynamicValueLocked(item)"
                    @change="handleDynamicValueChange(item)"
                  >
                    <div style="width: 50px">
                      动态值
                    </div>
                  </a-checkbox>
                </div>
              </a-form-item>

              <a-form-item label="匹配名称">
                <a-select
                  v-if="isIpType(getActualLimitType(item))"
                  v-model="item.limitValue"
                  placeholder="请选择 IP 来源"
                  class="medium-control"
                >
                  <a-option v-for="option in ipSourceOptions" :key="option" :label="option" :value="option" />
                </a-select>
                <a-input
                  v-else
                  v-model="item.limitValue"
                  :disabled="isConsumerType(getActualLimitType(item))"
                  :placeholder="limitValuePlaceholder(getActualLimitType(item))"
                  class="medium-control"
                />
              </a-form-item>

              <div class="table-scroll">
                <table class="config-table">
                  <thead>
                    <tr>
                      <th class="key-column">Key</th>
                      <th>周期</th>
                      <th class="number-column">阈值<span class="danger-text">（次）</span></th>
                      <th class="number-column">惩罚（秒）</th><th>动作</th>
                      <th class="operation-column">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="(limitKey, keyIndex) in item.limit_keys" :key="limitKey.id">
                      <td>
                        <div class="key-editor">
                          <a-select
                            v-model="limitKey.key_type"
                            placeholder="Key 类型"
                            class="key-type-control"
                            @change="value => value === 'full' && (limitKey.key = '')"
                          >
                            <a-option
                              v-for="option in getKeyTypeOptions(item)"
                              :key="option.value"
                              :label="option.label"
                              :value="option.value"
                            />
                          </a-select>
                          <a-input v-if="limitKey.key_type === 'full'" readonly model-value=".*" class="key-control">
                            <template #prepend>regexp:^</template>
                          </a-input>
                          <a-input
                            v-else
                            v-model="limitKey.key"
                            :spellcheck="false"
                            placeholder="请输入 Key"
                            class="key-control"
                          >
                            <template v-if="limitKey.key_type !== 'exact'" #prepend>regexp:^</template>
                            <template v-if="limitKey.key_type === 'prefix'" #append>.*</template>
                          </a-input>
                        </div>
                      </td>
                      <td>
                        <a-select v-model="limitKey.period" placeholder="周期">
                          <a-option
                            v-for="option in thresholdOptions"
                            :key="option.value"
                            :label="option.label"
                            :value="option.value"
                          />
                        </a-select>
                      </td>
                      <td>
                        <a-input-number v-model="limitKey.value" :min="1" placeholder="阈值" class="full-control" />
                      </td>
                      <td><a-input-number v-model="limitKey.penalty_seconds" :min="0" class="full-control" /></td>
                      <td><a-select v-model="limitKey.action"><a-option value="block">禁止访问</a-option><a-option value="challenge">人机验证</a-option></a-select></td>
                      <td>
                        <a-button type="text" status="danger" @click="removeLimitKey(item, keyIndex)">删除</a-button>
                      </td>
                    </tr>
                    <tr>
                      <td colspan="6" class="add-row">
                        <a-button type="text" class="add-row-content" @click="addLimitKey(item)">
                          <icon-plus :size="14" />
                          <span>新增子规则</span>
                        </a-button>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </article>
          </div>
        </a-form-item>
      </div>
      </a-form>
    </div>

    <div class="page-actions">
      <a-button type="primary" :loading="saving" :disabled="!redisConfigured" @click="submit">保存配置</a-button>
    </div>
  </section>
</template>

<script>
import { IconPlus } from '@arco-design/web-vue/es/icon'
import { clone, persistPluginConfig, pluginState } from '@/utils/plugin-config'

const thresholdOptions = [
  { label: '每秒', value: 'query_per_second' },
  { label: '每分钟', value: 'query_per_minute' },
  { label: '每小时', value: 'query_per_hour' },
  { label: '每天', value: 'query_per_day' },
]

const ipSourceOptions = ['from-header-x-forwarded-for', 'from-remote-addr']

const limitTypeOptions = [
  { label: '按请求 Header', value: 'header', fixedType: 'limit_by_header', dynamicType: 'limit_by_per_header', dynamicDefault: false, dynamicLocked: false },
  { label: '按请求 URL 参数名', value: 'param', fixedType: 'limit_by_param', dynamicType: 'limit_by_per_param', dynamicDefault: false, dynamicLocked: false },
  { label: '按请求 Cookie', value: 'cookie', fixedType: 'limit_by_cookie', dynamicType: 'limit_by_per_cookie', dynamicDefault: false, dynamicLocked: false },
  { label: '按请求 Consumer', value: 'consumer', fixedType: 'limit_by_consumer', dynamicType: 'limit_by_per_consumer', dynamicDefault: false, dynamicLocked: false },
  { label: '按请求 IP', value: 'ip', fixedType: '', dynamicType: 'limit_by_per_ip', dynamicDefault: true, dynamicLocked: true },
]

function createId() {
  return `${Date.now()}-${Math.random()}`
}

function createLimitKey() {
  return { id: createId(), key: '', key_type: 'prefix', period: 'query_per_second', value: 1, penalty_seconds: 0, action: 'block' }
}

function createRuleItem() {
  return { id: createId(), enabled: true, limitType: 'header', dynamicValue: false, limitValue: '', limit_keys: [createLimitKey()] }
}

function createGlobalItem() {
  return { id: createId(), enabled: true, kind: 'access', status_code: 429, period: 'query_per_second', value: 1, penalty_seconds: 0, action: 'block' }
}

export default {
  components: { IconPlus },
  data() {
    return {
      saving: false,
      form: {},
      thresholdOptions,
      ipSourceOptions,
      limitTypeOptions,
    }
  },
  computed: {
    limitScopeLabel() {
      return pluginState.configScope === 'rule' ? '当前域名限流' : '全局限流'
    },
    redisConfigured() {
      return pluginState.configScope === 'rule' ? pluginState.sharedRedisConfigured : Boolean(String(pluginState.config?.redis?.service_name || '').trim())
    },
  },
  created() {
    this.dataToForm(clone(pluginState.config))
  },
  methods: {
    dataToForm(config = {}) {
      const hasRuleItems = Array.isArray(config.rule_items) && config.rule_items.length > 0
      this.form = {
        rule_name: config.rule_name || this.generateRuleName(),
        show_limit_quota_header: Boolean(config.show_limit_quota_header),
        ip_header: config.global_rule?.ip_header || '',
        global_items: (config.global_rule?.rule_items || []).map(item => ({ id: createId(), enabled: item.enabled !== false, kind: item.kind, status_code: item.status_code || 429, ...this.parseThreshold(item), penalty_seconds: item.penalty_seconds || 0, action: item.action || 'block' })),
        rule_items: hasRuleItems
          ? config.rule_items.map(item => this.parseRuleItem(item))
          : [],
      }
    },
    buildConfig() {
      const config = {
        ...clone(pluginState.config),
        rule_name: this.form.rule_name,
        show_limit_quota_header: Boolean(this.form.show_limit_quota_header),
      }
      delete config.global_rule
      delete config.rule_items
      if (this.form.global_items.length) config.global_rule = { ip_header: this.form.ip_header.trim(), rule_items: this.form.global_items.map(item => ({ enabled: item.enabled, kind: item.kind, ...(item.kind === 'status' ? { status_code: Number(item.status_code) } : {}), ...this.buildThreshold(item.period, item.value), penalty_seconds: Number(item.penalty_seconds || 0), action: item.action })) }
      if (this.form.rule_items.length) config.rule_items = this.form.rule_items.map(item => this.buildRuleItem(item))
      return config
    },
    async submit() {
      if (!this.validate()) return
      this.saving = true
      try {
        await persistPluginConfig(this.buildConfig())
        this.$message.success('配置已保存')
      } catch (error) {
        this.$message.error(error?.message || '配置保存失败')
      } finally {
        this.saving = false
      }
    },
    isConsumerType(type) {
      return type === 'limit_by_consumer' || type === 'limit_by_per_consumer'
    },
    isIpType(type) {
      return type === 'limit_by_per_ip'
    },
    isDynamicValueLocked(item = {}) {
      return this.getLimitTypeOption(item.limitType).dynamicLocked
    },
    getKeyTypeOptions(item = {}) {
      if (!item.dynamicValue) return [{ label: '精准匹配', value: 'exact' }]
      return [
        { label: '前缀匹配', value: 'prefix' },
        { label: '正则匹配', value: 'regex' },
        { label: '全量匹配', value: 'full' },
        { label: '精准匹配', value: 'exact' },
      ]
    },
    limitValuePlaceholder(type) {
      if (type === 'limit_by_per_ip') return '请选择 IP 来源'
      if (this.isConsumerType(type)) return 'Consumer 类型无需填写'
      return '例如：Header 名、URL 参数名或 Cookie 名'
    },
    parseRuleItem(item = {}) {
      const option = limitTypeOptions.find(current =>
        (current.fixedType && Object.prototype.hasOwnProperty.call(item, current.fixedType)) ||
        (current.dynamicType && Object.prototype.hasOwnProperty.call(item, current.dynamicType))
      ) || limitTypeOptions[0]
      const actualType = option.fixedType && Object.prototype.hasOwnProperty.call(item, option.fixedType)
        ? option.fixedType
        : option.dynamicType
      return this.normalizeRuleItem({
        id: createId(),
        enabled: item.enabled !== false,
        limitType: option.value,
        dynamicValue: actualType === option.dynamicType,
        limitValue: item[actualType] ?? '',
        limit_keys: (item.limit_keys || []).map(keyItem => ({
          id: createId(),
          ...this.parseLimitKey(keyItem.key || ''),
          ...this.parseThreshold(keyItem),
          penalty_seconds: keyItem.penalty_seconds || 0,
          action: keyItem.action || 'block',
        })),
      })
    },
    parseLimitKey(rawKey = '') {
      const text = String(rawKey || '')
      if (text === '*' || text === 'regexp:^.*') return { key: '', key_type: 'full' }
      const prefixMatch = text.match(/^regexp:\^(.*)\.\*$/)
      if (prefixMatch) return { key: prefixMatch[1].replace(/\\([.*+?^${}()|[\]\\])/g, '$1'), key_type: 'prefix' }
      const regexMatch = text.match(/^regexp:\^(.*)$/)
      if (regexMatch) return { key: regexMatch[1], key_type: 'regex' }
      return { key: text, key_type: 'exact' }
    },
    getLimitTypeOption(type) {
      return limitTypeOptions.find(item => item.value === type) || limitTypeOptions[0]
    },
    getActualLimitType(item = {}) {
      const option = this.getLimitTypeOption(item.limitType)
      if (option.dynamicLocked) return option.dynamicType
      return item.dynamicValue ? option.dynamicType : option.fixedType
    },
    validate() {
      if (!this.redisConfigured) {
        this.$message.warning('请联系管理员在全局配置中配置 Redis 后，再进行规则配置')
        return false
      }
      if (!this.form.global_items.length && !this.form.rule_items.length && !pluginState.config.list_items?.length) {
        this.$message.error('请至少添加一条限流或黑白名单规则')
        return false
      }
      if ((this.form.global_items.some(item => item.enabled && item.action === 'challenge') ||
        this.form.rule_items.some(item => item.enabled && item.limit_keys.some(key => key.action === 'challenge'))) &&
        !(pluginState.configScope === 'rule' ? pluginState.sharedChallengeConfigured : pluginState.config.challenge?.secret)) {
        this.$message.error('请先配置人机验证')
        return false
      }
      if (this.form.ip_header && !/^[A-Za-z0-9-]+$/.test(this.form.ip_header)) {
        this.$message.error('IP 指定头部名称无效')
        return false
      }
      for (const item of this.form.global_items) {
        if (!item.period || !Number(item.value) || (item.kind === 'status' && (!Number.isInteger(item.status_code) || item.status_code < 100 || item.status_code > 599))) {
          this.$message.error(`请补全${this.limitScopeLabel}阈值和状态码`)
          return false
        }
      }
      for (let i = 0; i < this.form.rule_items.length; i += 1) {
        const item = this.form.rule_items[i]
        const actualType = this.getActualLimitType(item)
        if (!this.isConsumerType(actualType) && !item.limitValue) {
          this.$message.error(`设置块 ${i + 1} 缺少匹配名称`)
          return false
        }
        if (!item.limit_keys?.length) {
          this.$message.error(`设置块 ${i + 1} 缺少子规则`)
          return false
        }
        for (let j = 0; j < item.limit_keys.length; j += 1) {
          const keyItem = item.limit_keys[j]
          if (keyItem.key_type !== 'full' && !keyItem.key) {
            this.$message.error(`设置块 ${i + 1} 的第 ${j + 1} 条子规则缺少 Key`)
            return false
          }
          if (!keyItem.period || !Number(keyItem.value)) {
            this.$message.error(`设置块 ${i + 1} 的第 ${j + 1} 条子规则阈值不完整`)
            return false
          }
        }
      }
      return true
    },
    parseThreshold(obj = {}) {
      const found = thresholdOptions.find(item => Number(obj?.[item.value]) > 0)
      return { period: found?.value || 'query_per_second', value: found ? Number(obj[found.value]) : 1 }
    },
    buildThreshold(period, value) {
      return { [period]: Number(value) }
    },
    buildLimitKey(item = {}) {
      const key = String(item.key || '')
      if (item.key_type === 'full') return 'regexp:^.*'
      if (item.key_type === 'prefix') return `regexp:^${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}.*`
      if (item.key_type === 'regex') return `regexp:^${key}`
      return key
    },
    buildRuleItem(item) {
      const actualType = this.getActualLimitType(item)
      return {
        enabled: item.enabled,
        [actualType]: this.isConsumerType(actualType) ? '' : item.limitValue,
        limit_keys: item.limit_keys.map(keyItem => ({
          key: this.buildLimitKey(keyItem),
          ...this.buildThreshold(keyItem.period, keyItem.value),
          penalty_seconds: Number(keyItem.penalty_seconds || 0),
          action: keyItem.action || 'block',
        })),
      }
    },
    generateRuleName() {
      return `rate-limit-rule-${this.createName(10)}`
    },
    addRuleItem() {
      this.form.rule_items.push(this.normalizeRuleItem(createRuleItem()))
    },
    addGlobalItem() {
      this.form.global_items.push(createGlobalItem())
    },
    removeRuleItem(index) {
      this.form.rule_items.splice(index, 1)
    },
    addLimitKey(item) {
      item.limit_keys.push(createLimitKey())
      this.normalizeRuleItem(item)
    },
    removeLimitKey(item, index) {
      if (item.limit_keys.length === 1) {
        this.$message.warning('至少保留一条子规则')
        return
      }
      item.limit_keys.splice(index, 1)
    },
    normalizeRuleItem(item = {}) {
      const option = this.getLimitTypeOption(item.limitType)
      if (option.dynamicLocked) item.dynamicValue = true
      else if (typeof item.dynamicValue !== 'boolean') item.dynamicValue = Boolean(option.dynamicDefault)
      const actualType = this.getActualLimitType(item)
      if (this.isIpType(actualType) && !ipSourceOptions.includes(item.limitValue)) item.limitValue = ipSourceOptions[0]
      if (this.isConsumerType(actualType)) item.limitValue = ''
      if (!item.limit_keys?.length) item.limit_keys = [createLimitKey()]
      if (!item.dynamicValue) item.limit_keys = item.limit_keys.map(keyItem => ({ ...keyItem, key_type: 'exact' }))
      return item
    },
    handleLimitTypeChange(item) {
      this.normalizeRuleItem(item)
    },
    handleDynamicValueChange(item) {
      this.normalizeRuleItem(item)
    },
    createName(length) {
      const chars = 'abcdefghijklmnopqrstuvwxyz'
      let value = ''
      for (let i = 0; i < length; i += 1) value += chars[parseInt(Math.random() * chars.length, 10)]
      return value
    },
  },
}
</script>

<style scoped>
.rate-page {
  width: 100%;
}

.redis-alert {
  margin-bottom: 16px;
}

.config-disabled {
  opacity: 0.55;
  pointer-events: none;
  user-select: none;
}

.rate-form,
.strategy-list {
  width: 100%;
}

.medium-control {
  width: 320px;
}

.mode-box {
  margin-top: 8px;
}

.inline-controls,
.limit-type-row,
.key-editor,
.add-row-content {
  display: flex;
  align-items: center;
  gap: 10px;
}

.threshold-control {
  width: 220px;
}

.create-button {
  margin-bottom: 4px;
}

.strategy-card {
  width: 100%;
  margin-top: 16px;
  padding: 16px;
  background: #f7f8fa;
  border: 1px solid #e5e6eb;
  border-radius: 4px;
}

.card-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
}

.strategy-title {
  font-weight: 600;
}

.table-scroll {
  width: 100%;
  overflow-x: auto;
}

.config-table {
  width: 100%;
  min-width: 1100px;
  border-collapse: collapse;
  background: #fff;
}

.config-table th,
.config-table td {
  padding: 12px;
  text-align: left;
  border: 1px solid #e5e6eb;
}

.config-table th {
  color: #4e5969;
  font-weight: 500;
  background: #f2f3f5;
}

.key-column {
  width: 42%;
}

.number-column {
  min-width: 120px;
}

.operation-column {
  width: 90px;
}

.key-type-control {
  width: 120px;
  flex: 0 0 120px;
}

.key-control {
  min-width: 280px;
}

.full-control {
  width: 100%;
}

.add-row {
  color: #86909c;
}

.add-row-content {
  justify-content: center;
  width: 100%;
}

.add-row:hover {
  color: rgb(var(--primary-6));
  background: var(--color-primary-light-1);
}

.danger-text {
  color: rgb(var(--danger-6));
}

.page-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 16px;
}

@media (max-width: 760px) {
  .medium-control,
  .threshold-control {
    width: 100%;
  }

  .inline-controls,
  .limit-type-row {
    align-items: flex-start;
    flex-direction: column;
    width: 100%;
  }
}
</style>
