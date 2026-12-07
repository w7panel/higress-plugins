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
  delete config.global_rule
  delete config.rule_items
  delete config.show_limit_quota_header
  const normalized = {
    rule_name: config.rule_name || createRuleName(),
    ...config,
  }
  return normalized
}

export function loadPluginState() {
  const props = getPluginProps()
  const pluginConfig = normalizePluginConfig(props.pluginConfig)
  pluginState.config = pluginConfig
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
  const hasRules = Boolean(config.rule_by_ip_items?.length || config.rule_by_service_items?.length || config.list_items?.length)
  const enabled = pluginState.configScope === 'rule' ? hasRules && pluginState.enabled : pluginState.enabled
  const saved = clone(config)
  delete saved.global_threshold
  delete saved.block_items
  delete saved.rejected_code
  delete saved.rejected_msg
  delete saved.global_rule
  delete saved.rule_items
  delete saved.show_limit_quota_header
  if (pluginState.configScope === 'rule') {
    delete saved.redis
    delete saved.challenge
    delete saved.failure_mode
    delete saved.error_status_codes
  }
  await Promise.resolve(savePluginConfig(saved, enabled))
  pluginState.enabled = enabled
  pluginState.config = saved
  return pluginState.config
}
