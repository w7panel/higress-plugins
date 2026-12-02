import { reactive } from 'vue'

export const pluginState = reactive({
  config: {},
  enabled: true,
  configScope: 'global',
  pluginId: '',
  namespace: '',
  ingressName: '',
  domain: '',
  path: '',
  sharedRedisConfigured: false,
  sharedChallengeConfigured: false,
})

export function clone(value) {
  if (!value || typeof value !== 'object') return {}
  return JSON.parse(JSON.stringify(value))
}

export function getPluginProps() {
  return window.$wujie?.props || {}
}

function createRuleName(length = 10) {
  const chars = 'abcdefghijklmnopqrstuvwxyz'
  let suffix = ''
  for (let i = 0; i < length; i += 1) {
    suffix += chars[parseInt(Math.random() * chars.length, 10)]
  }
  return `rate-limit-rule-${suffix}`
}

function normalizePluginConfig(value) {
  const config = clone(value)
  const normalized = {
    rule_name: config.rule_name || createRuleName(),
    show_limit_quota_header: Boolean(config.show_limit_quota_header),
    rejected_code: Number(config.rejected_code || 429),
    rejected_msg: config.rejected_msg || 'Too many requests',
    ...config,
    redis: {
      service_name: '',
      service_port: 6379,
      timeout: 1000,
      database: 0,
      ...(config.redis || {}),
    },
  }
  return normalized
}

export function loadPluginState() {
  const props = getPluginProps()
  const pluginConfig = normalizePluginConfig(props.pluginConfig)
  const globalConfig = props.configScope === 'rule' ? props.globalPluginConfig || {} : {}
  pluginState.config = normalizePluginConfig({
    ...pluginConfig,
    rejected_code: globalConfig.rejected_code ?? pluginConfig.rejected_code,
    rejected_msg: globalConfig.rejected_msg ?? pluginConfig.rejected_msg,
    failure_mode: globalConfig.failure_mode ?? pluginConfig.failure_mode,
  })
  pluginState.enabled = props.pluginEnabled ?? props.pluginConfigEnabled ?? props.enabled ?? true
  pluginState.configScope = props.configScope === 'rule' ? 'rule' : 'global'
  pluginState.pluginId = typeof props.pluginId === 'string' ? props.pluginId : ''
  pluginState.namespace = typeof props.namespace === 'string' ? props.namespace : ''
  pluginState.ingressName = typeof props.ingressName === 'string' ? props.ingressName : ''
  pluginState.domain = typeof props.domain === 'string' ? props.domain : ''
  pluginState.path = typeof props.path === 'string' ? props.path : ''
  pluginState.sharedRedisConfigured = props.sharedRedisConfigured ?? Boolean(props.globalPluginConfig?.redis?.service_name)
  pluginState.sharedChallengeConfigured = props.sharedChallengeConfigured ?? Boolean(props.globalPluginConfig?.challenge?.secret)
}

export async function persistPluginConfig(config) {
  const savePluginConfig = getPluginProps().savePluginConfig
  if (typeof savePluginConfig !== 'function') {
    throw new Error('当前运行环境未提供 savePluginConfig')
  }
  const hasRules = Boolean(config.global_threshold || config.rule_items?.length || config.block_items?.length)
  const enabled = pluginState.configScope === 'rule' ? hasRules : pluginState.enabled
  const saved = clone(config)
  if (pluginState.configScope === 'rule') {
    delete saved.redis
    delete saved.challenge
    delete saved.rejected_code
    delete saved.rejected_msg
    delete saved.failure_mode
  }
  await Promise.resolve(savePluginConfig(saved, enabled))
  pluginState.enabled = enabled
  pluginState.config = saved
  return pluginState.config
}
