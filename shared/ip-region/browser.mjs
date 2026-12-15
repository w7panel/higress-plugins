import ipv4Index from '../../cc-defense/wasm-rust/assets/ip2region_v4.xdb'
import ipv6Index from '../../cc-defense/wasm-rust/assets/ip2region_v6.xdb'
import { ipBytes, readIndex } from './lookup.mjs'

const indexes = new Map()

export async function lookupIpRegion(value) {
  const ip = ipBytes(value)
  if (!ip) return ''
  const width = ip.length
  if (!indexes.has(width)) {
    // Wujie's Webpack public path is the origin, while assets live beside the app entry.
    const base = window.$wujie?.location?.href || window.location.href
    const url = new URL(width === 4 ? ipv4Index : ipv6Index, base)
    indexes.set(width, fetch(url.href).then(async response => {
      if (!response.ok) throw new Error(`IP region index returned HTTP ${response.status}`)
      const stream = response.body.pipeThrough(new DecompressionStream('gzip'))
      return readIndex(await new Response(stream).arrayBuffer(), width)
    }).catch(() => {
      indexes.delete(width)
      return () => ''
    }))
  }
  return (await indexes.get(width))(ip)
}
