export const DOH_CLUSTER = 'outbound|443||doh.dns'
export const DOH_HOSTS = ['doh.pub', 'dns.alidns.com', 'dns.google']

const apiVersion = 'networking.higress.io/v1'
const namespace = 'default'
const name = 'doh'
const resourcePath = `/apis/${apiVersion}/namespaces/${namespace}/mcpbridges/${name}`

async function readDohBridge({ k8sproxy }) {
  if (typeof k8sproxy !== 'function') throw new Error('当前面板未提供 Kubernetes 代理接口')
  const response = await k8sproxy(resourcePath)
  if (response.status === 404) return null
  if (!response.ok) throw new Error(`读取 DoH 上游失败（${response.status}）`)
  return response.json()
}

export async function saveDohBridge(props, host) {
  const bridge = await readDohBridge(props) || {
    apiVersion, kind: 'McpBridge', metadata: { name, namespace },
  }
  const registries = [...(bridge.spec?.registries || [])]
  const index = registries.findIndex(registry => registry.name === name)
  const settings = { name, type: 'dns', domain: host, port: 443, protocol: 'HTTPS', sni: host }
  if (index === -1) registries.push(settings)
  else {
    const current = registries[index]
    if (Object.keys(settings).every(key => current[key] === settings[key])) return
    registries[index] = { ...current, ...settings }
  }
  if (typeof props.panelProxy !== 'function') throw new Error('当前面板未提供 YAML 接口')
  const response = await props.panelProxy(`yaml?namespace=${namespace}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/yaml' },
    body: JSON.stringify({ ...bridge, spec: { ...bridge.spec, registries } }),
  })
  if (!response.ok) throw new Error(`保存 DoH 上游失败（${response.status}）：${await response.text()}`)
}
