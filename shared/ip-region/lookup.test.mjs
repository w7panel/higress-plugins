import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { gunzipSync } from 'node:zlib'
import compileXdb from './compile.cjs'
import { ipBytes, readIndex } from './lookup.mjs'

test('browser indexes preserve display regions from the bundled IPv4 and IPv6 XDBs', () => {
  const lookups = new Map()
  for (const [family, width] of [[4, 4], [6, 16]]) {
    const xdb = readFileSync(new URL(`../../cc-defense/wasm-rust/assets/ip2region_v${family}.xdb`, import.meta.url))
    const index = gunzipSync(compileXdb(xdb, width))
    lookups.set(width, readIndex(index.buffer.slice(index.byteOffset, index.byteOffset + index.byteLength), width))
  }

  for (const [ip, expected] of [
    ['114.114.114.114', '江苏省南京市·南京新锋信息'],
    ['1.2.3.4', 'Australia'],
    ['240e::1', '北京市·电信'],
    ['2001:268:9a02:8888::', 'Japan'],
    ['::ffff:1.2.3.4', 'Australia'],
    ['192.168.1.1', ''],
    ['2001:db8::1', ''],
  ]) {
    const bytes = ipBytes(ip)
    assert.equal(lookups.get(bytes.length)(bytes), expected, ip)
  }

  for (const invalid of ['', '127.1', '1.2.3.256', '2001:db8:::1', '2001:db8::1/64', '1.2.3.4:80']) {
    assert.equal(ipBytes(invalid), null, invalid)
  }
})
