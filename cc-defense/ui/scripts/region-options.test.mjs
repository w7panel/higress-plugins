import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const options = JSON.parse(readFileSync(new URL('../src/utils/region-options.json', import.meta.url)))

test('ip2region selector options contain country codes and linked Chinese regions', () => {
  assert.deepEqual(options.countries.find(item => item.code === 'CN'), { code: 'CN', name: '中国' })
  assert.equal(options.countries.find(item => item.code === 'SG').name, 'Singapore')
  assert.ok(options.provinces['广东省'].includes('深圳市'))
  assert.ok(options.isps.includes('电信'))
  assert.ok(!options.provinces['0'])
})
