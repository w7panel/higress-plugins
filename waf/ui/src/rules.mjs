function ruleIds(rule) {
  const ids = []
  for (const [lineIndex, line] of String(rule || '').split('\n').entries()) {
    const match = line.trim().match(/^SecRule\s+\S+\s+(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\S+)\s+(.+)$/)
    if (!match) continue
    let actions = match[1].trim()
    let offset = line.length - match[1].length + match[1].indexOf(actions)
    if ((actions.startsWith('"') && actions.endsWith('"')) || (actions.startsWith("'") && actions.endsWith("'"))) { actions = actions.slice(1, -1); offset++ }
    let token = ''
    let tokenStart = 0
    let quote = ''
    let escaped = false
    const addId = end => {
      const id = token.trim().match(/^id\s*:\s*(\d+)$/i)
      if (id) ids.push({ id: id[1], lineIndex, start: offset + tokenStart, end: offset + end })
      token = ''
      tokenStart = end + 1
    }
    for (let index = 0; index < actions.length; index++) {
      const char = actions[index]
      if (escaped) { token += char; escaped = false }
      else if (char === '\\') { token += char; escaped = true }
      else if (quote) { token += char; if (char === quote) quote = '' }
      else if (char === '"' || char === "'") { token += char; quote = char }
      else if (char === ',') addId(index)
      else token += char
    }
    addId(actions.length)
  }
  return ids
}

export function parseRuleId(rule) {
  const ids = ruleIds(rule)
  const id = Number(ids[0]?.id)
  return ids.length === 1 && Number.isSafeInteger(id) ? id : null
}

export function replaceRuleId(rule, id) {
  if (!Number.isSafeInteger(id) || id < 1000000) return null
  const matches = ruleIds(rule)
  if (matches.length !== 1) return null
  const { lineIndex, start, end } = matches[0]
  const lines = String(rule).split('\n')
  lines[lineIndex] = lines[lineIndex].slice(0, start) + `id:${id}` + lines[lineIndex].slice(end)
  return lines.join('\n')
}

export function findMatchingException(rules, rule) {
  const normalized = replaceRuleId(rule, 1000000)
  return rules.find(item => replaceRuleId(item.rule, 1000000) === normalized)
}

export function validateCustomRules(rules) {
  if (rules.length > 100) return '全局和域名自定义规则合计最多 100 条'
  const ids = new Set()
  for (const item of rules) {
    const text = item.rule?.trim() || ''
    if (text.split('\n').some(line => !line.trim().startsWith('SecRule '))) return '自定义规则只能包含 SecRule 指令'
    if (new TextEncoder().encode(text).length > 8192) return '单条自定义规则不能超过 8192 字节'
    const matches = ruleIds(text)
    if (matches.length !== 1) return '每条自定义规则需要且只能有一个规则 ID'
    const id = Number(matches[0].id)
    if (!Number.isSafeInteger(id) || id < 1000000) return '自定义规则需要大于等于 1000000 的安全整数 ID'
    if (item.id !== id) return '规则 ID 与规则内容不一致'
    if (ids.has(id)) return `规则 ID ${id} 重复`
    ids.add(id)
  }
  return ''
}

const visualTypes = {
  pathExact: ['REQUEST_URI', 'streq'],
  pathContains: ['REQUEST_URI', 'contains'],
  method: ['REQUEST_METHOD', 'streq'],
  ip: ['REMOTE_ADDR', 'ipMatch'],
  header: ['REQUEST_HEADERS', 'contains'],
}

export function buildVisualRule(form) {
  const id = Number(form.id)
  if (!Number.isSafeInteger(id) || id < 1000000) throw new Error('规则 ID 必须是大于等于 1000000 的整数')
  if (form.type === 'advanced') {
    const variable = String(form.variable || '').trim()
    const operator = String(form.operator || '').trim()
    const actions = String(form.actions || '').trim()
    const extraConditions = form.extraConditions || []
    if (!variable || /["\r\n]/.test(variable)) throw new Error('请输入合法的匹配变量')
    if (!operator || /["\r\n]/.test(operator)) throw new Error('请输入合法的匹配操作符')
    if (!actions || /["\r\n]/.test(actions) || /(?:^|,)\s*(?:id\s*:|chain\s*(?:,|$))/i.test(actions)) throw new Error('请输入动作，规则 ID 和链式连接由表单生成')
    if (!Array.isArray(extraConditions)) throw new Error('匹配条件格式无效')
    const lines = [`SecRule ${variable} "${operator}" "id:${id},${actions}${extraConditions.length ? ',chain' : ''}"`]
    for (const [index, condition] of extraConditions.entries()) {
      const nextVariable = String(condition.variable || '').trim()
      const nextOperator = String(condition.operator || '').trim()
      const nextActions = String(condition.actions || '').trim() || 't:none'
      if (!nextVariable || /["\r\n]/.test(nextVariable) || !nextOperator || /["\r\n]/.test(nextOperator)) throw new Error(`第 ${index + 2} 个匹配条件无效`)
      if (/["\r\n]/.test(nextActions) || /(?:^|,)\s*(?:id\s*:|chain\s*(?:,|$))/i.test(nextActions)) throw new Error(`第 ${index + 2} 个条件的动作无效`)
      lines.push(`SecRule ${nextVariable} "${nextOperator}" "${nextActions}${index < extraConditions.length - 1 ? ',chain' : ''}"`)
    }
    const rule = lines.join('\n')
    if (new TextEncoder().encode(rule).length > 8192) throw new Error('规则不能超过 8192 字节')
    return { id, rule, source: 'visual' }
  }
  const value = String(form.value || '').trim()
  const type = visualTypes[form.type]
  if (!type) throw new Error('请选择匹配条件')
  if (!value || value.length > 512 || /["\\\r\n]/.test(value)) throw new Error('匹配值不能为空，且不能包含引号、反斜杠或换行')
  if (form.type === 'header' && !/^[A-Za-z0-9-]+$/.test(form.header || '')) throw new Error('请输入合法的请求头名称')
  const variable = form.type === 'header' ? `${type[0]}:${form.header}` : type[0]
  return { id, rule: `SecRule ${variable} "@${type[1]} ${value}" "id:${id},phase:1,deny,status:403"`, source: 'visual' }
}

export function parseVisualRule(rule) {
  const lines = String(rule || '').split('\n')
  const advanced = lines[0].match(/^SecRule ([^"\r\n]+) "([^"\r\n]+)" "id:(\d+),([^"\r\n]+)"$/)
  if (advanced && !/(?:^|,)\s*id\s*:/i.test(advanced[4])) {
    const extraConditions = []
    for (const [index, line] of lines.slice(1).entries()) {
      const match = line.match(/^SecRule ([^"\r\n]+) "([^"\r\n]+)" "([^"\r\n]+)"$/)
      if (!match || /(?:^|,)\s*id\s*:/i.test(match[3])) return null
      if (match[3].endsWith(',chain') !== (index < lines.length - 2)) return null
      extraConditions.push({ variable: match[1].trim(), operator: match[2], actions: match[3].replace(/,chain$/, '') })
    }
    if ((extraConditions.length > 0) !== advanced[4].endsWith(',chain')) return null
    const preset = parsePresetRule(rule)
    return preset || { id: Number(advanced[3]), type: 'advanced', variable: advanced[1].trim(), operator: advanced[2], actions: advanced[4].replace(/,chain$/, ''), extraConditions }
  }
  return null
}

function parsePresetRule(rule) {
  const match = String(rule || '').match(/^SecRule (REQUEST_URI|REQUEST_METHOD|REMOTE_ADDR|REQUEST_HEADERS:([A-Za-z0-9-]+)) "@(streq|contains|ipMatch) ([^"\\\r\n]+)" "id:(\d+),phase:1,deny,status:403"$/)
  if (!match) return null
  const type = Object.keys(visualTypes).find(key => {
    const [variable, operator] = visualTypes[key]
    return (match[2] ? variable === 'REQUEST_HEADERS' : variable === match[1]) && operator === match[3]
  })
  return type ? { id: Number(match[5]), type, value: match[4], header: match[2] || '' } : null
}
