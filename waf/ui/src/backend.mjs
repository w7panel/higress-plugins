import catalog from '../system-rules.json' with { type: 'json' }
import { validateCustomRules } from './rules.mjs'

const pluginPath = '/apis/extensions.higress.io/v1alpha1/namespaces/higress-system/wasmplugins/w7panel-pluginwaf'
export const SUPPLEMENTAL_CATEGORY = 'OTHER'
const files = new Set(catalog.files.map(file => file.name.replace(/\.conf$/, '')))
const defaultCategories = Object.fromEntries(catalog.files.filter(file => file.section !== '通用规则').map(file => [file.name.replace(/\.conf$/, ''), false]))
const detectionIds = new Set(catalog.rules.filter(rule => !rule.internal && rule.message).map(rule => rule.id))
const uiCatalog = {
  ...catalog,
  files: catalog.files.map(file => ({ ...file, name: file.name.replace(/\.conf$/, '') })),
  rules: catalog.rules.map(rule => ({ ...rule, file: rule.file.replace(/\.conf$/, '') })),
}

function context(props) {
  const scope = props.configScope === 'rule' ? 'rule' : 'global'
  if (scope === 'rule' && (!props.namespace || !props.ingressName)) throw new Error('域名配置需要 namespace 和 ingressName')
  return { scope, target: `${props.namespace}/${props.ingressName}` }
}

async function k8s(props, path, init) {
  if (typeof props.k8sproxy !== 'function') throw new Error('当前面板未提供 Kubernetes 代理接口')
  const response = await props.k8sproxy(path, init)
  if (!response.ok) throw new Error(`Kubernetes 请求失败（${response.status}）：${await response.text()}`)
  return response.status === 204 ? null : response.json()
}

async function ingress(props) {
  const path = `/apis/networking.k8s.io/v1/namespaces/${encodeURIComponent(props.namespace)}/ingresses/${encodeURIComponent(props.ingressName)}`
  const item = await k8s(props, path)
  if (!item?.spec?.rules?.[0]?.host) throw new Error('无法读取当前域名')
}

const modeOf = config => config.maintenanceMode ? 'maintenance' : config.engineMode === 'DetectionOnly' ? 'observe' : 'custom'
function globalPolicy(plugin) {
  const config = plugin.spec?.defaultConfig || {}
  return {
    enabled: plugin.spec?.defaultConfigDisable === false && config.engineMode !== 'Off',
    protectionMode: modeOf(config),
    paranoiaLevel: config.paranoiaLevel || 1,
    requestBodyAccess: config.requestBodyAccess === true,
    responseBodyAccess: config.responseBodyAccess === true,
    ipSource: config.ipSource || 'from-remote-addr',
    categories: { [SUPPLEMENTAL_CATEGORY]: false, ...defaultCategories, ...(config.ruleGroupVersion === 1 ? config.categories : {}) },
    ruleStates: { ...config.ruleStates },
    supplementalRules: (config.supplementalRules || []).map(rule => ({ id: rule.id, name: rule.name, rule: rule.rule })),
    customRules: config.customRules || [],
  }
}

function domainPolicy(config, enabled, global, followingGlobal = false) {
  const source = config || {}
  const globalRuleIds = new Set(global.customRules.map(rule => rule.id))
  return {
    enabled,
    followingGlobal,
    protectionMode: modeOf(source),
    paranoiaLevel: source.paranoiaLevel ?? global.paranoiaLevel,
    requestBodyAccess: source.requestBodyAccess ?? global.requestBodyAccess,
    responseBodyAccess: source.responseBodyAccess ?? global.responseBodyAccess,
    categories: { ...(source.ruleGroupVersion === 1 ? source.categories : {}) },
    ruleStates: Object.fromEntries(Object.entries(source.ruleStates || {}).filter(([id, enabled]) => global.ruleStates[id] !== enabled)),
    customRules: (source.customRules || []).filter(rule => !globalRuleIds.has(rule.id)),
  }
}

const findRule = (rules, target) => rules.findIndex(rule => rule.ingress?.includes(target))

export function compile(global, domain) {
  const supplemental = global.supplementalRules || []
  const supplementalIds = new Set(supplemental.map(rule => rule.id))
  for (const entry of [global, domain].filter(Boolean)) {
    for (const name of Object.keys(entry.categories || {})) if (name !== SUPPLEMENTAL_CATEGORY && !files.has(name)) throw new Error(`未知 CRS 规则文件：${name}`)
    for (const id of Object.keys(entry.ruleStates || {})) if (!detectionIds.has(Number(id)) && !supplementalIds.has(Number(id))) throw new Error(`未知规则 ID：${id}`)
    if (![1, 2, 3, 4].includes(entry.paranoiaLevel)) throw new Error('防护强度无效')
    if (!['custom', 'observe', 'maintenance'].includes(entry.protectionMode)) throw new Error('防护模式无效')
  }
  const ipSource = global.ipSource || 'from-remote-addr'
  if (!['from-remote-addr', 'from-header-x-forwarded-for'].includes(ipSource)) throw new Error('客户端 IP 来源无效')
  for (const rule of supplemental) if (!String(rule.name || '').trim()) throw new Error('补充规则需要名称')
  const customRules = [...(global.customRules || []), ...(domain?.customRules || [])]
  for (const list of [supplemental, customRules]) {
    const error = validateCustomRules(list)
    if (error) throw new Error(error)
  }
  for (const rule of customRules) if (supplementalIds.has(rule.id)) throw new Error(`规则 ID ${rule.id} 重复`)
  const own = domain?.enabled ? domain : null
  const mode = own?.protectionMode || global.protectionMode
  const categories = { [SUPPLEMENTAL_CATEGORY]: false, ...defaultCategories, ...global.categories, ...own?.categories }
  const ruleStates = { ...global.ruleStates, ...own?.ruleStates }
  return {
    useCRS: !!(own || global.enabled), ruleGroupVersion: 1, categories, ruleStates,
    ipSource,
    ...(domain ? {} : { supplementalRules: supplemental.map(rule => ({ ...rule, enabled: categories[SUPPLEMENTAL_CATEGORY] === true && ruleStates[rule.id] !== false })) }),
    customRules: customRules.map(rule => ({ ...rule, enabled: rule.enabled !== false })),
    requestBodyAccess: own?.requestBodyAccess ?? global.requestBodyAccess,
    responseBodyAccess: own?.responseBodyAccess ?? global.responseBodyAccess,
    engineMode: own || global.enabled ? mode === 'observe' ? 'DetectionOnly' : 'On' : 'Off',
    maintenanceMode: mode === 'maintenance',
    paranoiaLevel: own?.paranoiaLevel ?? global.paranoiaLevel,
  }
}

export async function loadWafConfig(props) {
  const { scope, target } = context(props)
  if (scope === 'rule') await ingress(props)
  const plugin = await k8s(props, pluginPath)
  const global = globalPolicy(plugin)
  const rule = (plugin.spec?.matchRules || [])[findRule(plugin.spec?.matchRules || [], target)]
  return {
    global, overrides: domainPolicy(rule?.config, rule?.configDisable !== true && !!rule, global, !rule), catalog: uiCatalog,
    usedCustomRuleIds: (plugin.spec?.matchRules || []).flatMap(rule => (rule.config?.customRules || []).map(item => item.id)),
  }
}

function removeIngress(rules, index, target) {
  if (index < 0) return
  const rule = rules[index]
  rule.ingress = rule.ingress.filter(name => name !== target)
  if (!rule.ingress.length && !Object.entries(rule).some(([key, value]) => !['ingress', 'config', 'configDisable'].includes(key) && Array.isArray(value) && value.length)) rules.splice(index, 1)
}

export async function saveWafConfig(props, input) {
  const { scope, target } = context(props)
  if (scope === 'rule') await ingress(props)
  const plugin = await k8s(props, pluginPath)
  const spec = plugin.spec || (plugin.spec = {})
  const rules = spec.matchRules || (spec.matchRules = [])
  if (scope === 'global') {
    const previousGlobal = globalPolicy(plugin)
    const global = { ...input, supplementalRules: input.supplementalRules || [], customRules: input.customRules || [] }
    spec.defaultConfig = compile(global)
    spec.defaultConfigDisable = false
    for (const rule of rules) {
      if (!rule.config?.useCRS) continue
      const domain = domainPolicy(rule.config, rule.configDisable !== true, previousGlobal)
      const valid = new Set([...detectionIds, ...global.supplementalRules.map(item => item.id)])
      domain.ruleStates = Object.fromEntries(Object.entries(domain.ruleStates).filter(([id]) => valid.has(Number(id))))
      rule.config = compile(global, { ...domain, enabled: true })
      rule.configDisable = !domain.enabled
    }
  } else {
    const global = globalPolicy(plugin)
    if (spec.defaultConfigDisable !== false) {
      spec.defaultConfig = compile(global)
      spec.defaultConfigDisable = false
    }
    const domain = { ...input, customRules: input.customRules || [] }
    let index = findRule(rules, target)
    if (domain.followingGlobal) removeIngress(rules, index, target)
    else {
      const compiled = compile(global, { ...domain, enabled: true })
      if (index >= 0 && (rules[index].ingress.length > 1 || Object.entries(rules[index]).some(([key, value]) => !['ingress', 'config', 'configDisable'].includes(key) && Array.isArray(value) && value.length))) {
        removeIngress(rules, index, target)
        index = -1
      }
      if (index < 0) rules.push({ ingress: [target], config: compiled, configDisable: !domain.enabled })
      else { rules[index].config = compiled; rules[index].configDisable = !domain.enabled }
    }
  }
  await k8s(props, pluginPath, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(plugin) })
  await props.refreshPluginConfig?.()
}
