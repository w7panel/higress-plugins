const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const compileXdb = require('./compile.cjs')

module.exports = function loadXdb(xdb) {
  const license = join(__dirname, '../../cc-defense/wasm-rust/assets/IP2REGION-LICENSE.md')
  this.addDependency(license)
  this.emitFile('ip-region/IP2REGION-LICENSE.md', readFileSync(license))
  return compileXdb(xdb, this.resourcePath.endsWith('_v4.xdb') ? 4 : 16)
}
module.exports.raw = true
