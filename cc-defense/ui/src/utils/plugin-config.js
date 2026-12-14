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
  sharedIpGroups: [],
  sharedEnabled: true,
  sharedProtectionMode: 'block',
  sharedConfig: {},
  followingGlobal: false,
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
  if (!Object.hasOwn(config, 'rule_by_blacklist_items') && config.list_items) config.rule_by_blacklist_items = config.list_items
  delete config.list_items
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
  const followingGlobal = props.configScope === 'rule' && props.pluginEnabled === false
  const pluginConfig = normalizePluginConfig(followingGlobal ? {} : props.pluginConfig)
  pluginState.config = pluginConfig
  pluginState.configScope = props.configScope === 'rule' ? 'rule' : 'global'
  pluginState.followingGlobal = followingGlobal
  pluginState.enabled = pluginState.configScope === 'rule'
    ? (followingGlobal ? props.globalPluginEnabled !== false && props.globalPluginConfig?.local_disabled !== true : pluginConfig.local_disabled !== true)
    : (props.pluginEnabled ?? props.pluginConfigEnabled ?? props.enabled ?? true) && pluginConfig.local_disabled !== true
  pluginState.pluginId = typeof props.pluginId === 'string' ? props.pluginId : ''
  pluginState.namespace = typeof props.namespace === 'string' ? props.namespace : ''
  pluginState.ingressName = typeof props.ingressName === 'string' ? props.ingressName : ''
  pluginState.domain = typeof props.domain === 'string' ? props.domain : ''
  pluginState.path = typeof props.path === 'string' ? props.path : ''
  pluginState.sharedRedisConfigured = props.sharedRedisConfigured ?? Boolean(props.globalPluginConfig?.redis?.service_name)
  pluginState.sharedChallengeConfigured = props.globalPluginConfig
    ? Boolean(props.globalPluginConfig.challenge?.protocol === 'cap' && props.globalPluginConfig.challenge.secret)
    : props.sharedChallengeConfigured ?? false
  pluginState.sharedIpGroups = props.globalPluginConfig?.ip_groups || []
  pluginState.sharedEnabled = props.globalPluginEnabled !== false && props.globalPluginConfig?.local_disabled !== true
  pluginState.sharedProtectionMode = props.globalPluginConfig?.protection_mode || 'block'
  pluginState.sharedConfig = normalizePluginConfig(props.globalPluginConfig)
}

export const ipGroups = () => pluginState.configScope === 'rule' ? [...pluginState.sharedIpGroups, ...(pluginState.config.ip_groups || [])] : pluginState.config.ip_groups || []
export const clientIpSource = () => (pluginState.configScope === 'rule' ? pluginState.sharedConfig : pluginState.config).ip_source || 'from-header-x-forwarded-for'
export const countEnabled = (...groups) => groups.reduce((total, items) => total + items.filter(item => item.enabled !== false).length, 0)

let saveQueue = Promise.resolve()

export function persistPluginConfig(config, keys) {
  const savePluginConfig = getPluginProps().savePluginConfig
  if (typeof savePluginConfig !== 'function') {
    throw new Error('当前运行环境未提供 savePluginConfig')
  }
  const scope = pluginState.configScope
  const requestedEnabled = pluginState.enabled
  const task = saveQueue.then(async () => {
  const saved = keys ? clone(pluginState.config) : clone(config)
  if (keys) for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(config, key)) saved[key] = config[key] && typeof config[key] === 'object' ? clone(config[key]) : config[key]
    else delete saved[key]
  }
  delete saved.global_threshold
  delete saved.block_items
  delete saved.rejected_code
  delete saved.rejected_msg
  delete saved.global_rule
  delete saved.rule_items
  delete saved.show_limit_quota_header
  delete saved.list_items
  saved.rule_by_ip_items?.forEach(item => { delete item.ip_source })
  if (scope === 'rule') {
    delete saved.redis
    delete saved.challenge
    delete saved.failure_mode
    delete saved.error_status_codes
    delete saved.ip_source
    delete saved.doh_cluster
    delete saved.doh_authority
    delete saved.ssukka
  }
  const hasRules = Boolean(saved.rule_by_ip_items?.length || saved.rule_by_service_items?.length || saved.rule_by_blacklist_items?.length || saved.rule_by_obfuscator_items?.length || saved.rule_by_spider_items?.length)
  const hadRules = Boolean(pluginState.config.rule_by_ip_items?.length || pluginState.config.rule_by_service_items?.length || pluginState.config.rule_by_blacklist_items?.length || pluginState.config.rule_by_obfuscator_items?.length || pluginState.config.rule_by_spider_items?.length)
  if (scope === 'rule' && pluginState.followingGlobal && hasRules && !saved.protection_mode) saved.protection_mode = 'block'
  const enabled = scope === 'rule' ? requestedEnabled || (hasRules && !hadRules && pluginState.config.local_disabled !== true) : requestedEnabled
  if (enabled) delete saved.local_disabled
  else saved.local_disabled = true
  // Keep Wasm active so changes to the embedded off state reach the gateway.
  try { await Promise.resolve(savePluginConfig(saved, true)) }
  catch (error) {
    if (!/409|has been modified/i.test(error?.message || '') && error?.response?.status !== 409) throw error
    await Promise.resolve(savePluginConfig(saved, true))
  }
  pluginState.enabled = enabled
  pluginState.followingGlobal = false
  pluginState.config = saved
  return pluginState.config
  })
  saveQueue = task.catch(() => {})
  return task
}
