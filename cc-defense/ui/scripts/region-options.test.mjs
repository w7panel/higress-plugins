import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const options = JSON.parse(readFileSync(new URL('../src/utils/region-options.json', import.meta.url)))
const ispGroups = JSON.parse(readFileSync(new URL('../src/utils/isp-groups.json', import.meta.url)))

test('ip2region selector options contain country codes and linked Chinese regions', () => {
  assert.deepEqual(options.countries.find(item => item.code === 'CN'), { code: 'CN', name: '中国' })
  assert.equal(options.countries.find(item => item.code === 'SG').name, 'Singapore')
  assert.ok(options.provinces['广东省'].includes('深圳市'))
  assert.ok(options.isps.includes('电信'))
  assert.ok(!options.provinces['0'])
})


test('ISP groups use only distinct names present in ip2region', () => {
  assert.deepEqual(Object.keys(ispGroups), ['基础运营商', '云厂商/IDC', '港澳台运营商', '其他运营商'])
  assert.deepEqual(ispGroups['基础运营商']['中国电信'], ['中国电信', '电信'])
  assert.ok(ispGroups['其他运营商']['高校'].includes('清华大学'))
  const aliases = Object.values(ispGroups).flatMap(group => Object.values(group).flat())
  assert.equal(new Set(aliases).size, aliases.length)
  assert.ok(aliases.every(name => options.isps.includes(name)))
})
