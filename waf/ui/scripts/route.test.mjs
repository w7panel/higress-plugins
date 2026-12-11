import assert from 'node:assert/strict'
import { test } from 'node:test'
import { pageFromHash } from '../src/route.mjs'

test('hash pages follow the active WAF scope', () => {
  assert.equal(pageFromHash('#/supplemental', 'global'), 'supplemental')
  assert.equal(pageFromHash('#/supplemental', 'rule'), 'protection')
  assert.equal(pageFromHash('#/exceptions', 'rule'), 'exceptions')
  assert.equal(pageFromHash('#/logs', 'rule'), 'logs')
  assert.equal(pageFromHash('#/system', 'global'), 'system')
  assert.equal(pageFromHash('#/system', 'rule'), 'protection')
  assert.equal(pageFromHash('#/unknown', 'global'), 'protection')
  assert.equal(pageFromHash('', 'global'), 'protection')
})
