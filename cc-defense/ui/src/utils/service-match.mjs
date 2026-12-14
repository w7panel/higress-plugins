const selectors = {
  header: ['limit_by_header', 'limit_by_per_header'],
  param: ['limit_by_param', 'limit_by_per_param'],
  cookie: ['limit_by_cookie', 'limit_by_per_cookie'],
  ip: ['limit_by_per_ip', 'limit_by_per_ip'],
}

const escapeRegex = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

export function formatMatchCondition(type, name, mode, value, all) {
  const condition = all ? '全量匹配' : ({ exact: '精准匹配', prefix: '前缀匹配', regex: '正则匹配', range: 'IP 段匹配', group: 'IP 组匹配' })[mode]
  return `${type}[${name}] ${condition}${all ? '' : ` ${value}`}`
}

export function readMatch(selector, key) {
  const type = Object.keys(selectors).find(name => selectors[name].includes(selector)) || 'header'
  const all = (selector === selectors[type][1] && selector !== selectors[type][0] && key === '*') || (type === 'ip' && key === '0.0.0.0/0')
  if (type === 'ip') return { type, mode: key.startsWith('group:') ? 'group' : key.includes('/') ? 'range' : 'exact', value: all ? '' : key.replace(/^group:/, ''), all }
  if (all) return { type, mode: 'exact', value: '', all }
  if (selector === selectors[type][0]) return { type, mode: 'exact', value: key, all }
  const pattern = key.startsWith('regexp:') ? key.slice(7) : key
  const prefix = pattern.startsWith('^') ? pattern.slice(1).replace(/\\([.*+?^${}()|[\]\\])/g, '$1') : ''
  return { type, mode: prefix && `^${escapeRegex(prefix)}` === pattern ? 'prefix' : 'regex', value: prefix && `^${escapeRegex(prefix)}` === pattern ? prefix : pattern, all }
}

function validIp(value) {
  if (/^\d+(\.\d+){3}$/.test(value)) return value.split('.').every(part => String(Number(part)) === part && Number(part) <= 255)
  if (!value.includes(':')) return false
  try { return new URL(`http://[${value}]/`).hostname.startsWith('[') } catch { return false }
}

export function buildMatch(type, mode, value, all) {
  if (!selectors[type]) throw new Error('请选择匹配类型')
  if (all) return { selector: selectors[type][1], key: type === 'ip' ? '0.0.0.0/0' : '*' }
  const input = value.trim()
  if (!input) throw new Error('请填写匹配值')
  if (type === 'ip') {
    if (mode === 'group') {
      if (!input) throw new Error('请选择 IP 组')
      return { selector: selectors.ip[1], key: `group:${input}` }
    }
    const [ip, prefix, extra] = input.split('/')
    if (!validIp(ip) || extra !== undefined || (mode === 'exact' && prefix !== undefined) ||
        (mode === 'range' && prefix !== undefined && (!/^\d+$/.test(prefix) || Number(prefix) > (ip.includes(':') ? 128 : 32)))) throw new Error(mode === 'range' ? '请输入有效的 IP 或 CIDR' : '请输入有效的 IP')
    return { selector: selectors.ip[1], key: input }
  }
  if (mode === 'exact') return { selector: selectors[type][0], key: input }
  const pattern = mode === 'prefix' ? `^${escapeRegex(input)}` : input
  try { new RegExp(pattern) } catch { throw new Error('正则表达式无效') }
  return { selector: selectors[type][1], key: `regexp:${pattern}` }
}
