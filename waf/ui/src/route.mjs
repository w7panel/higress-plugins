const pages = ['protection', 'supplemental', 'exceptions', 'logs']

export function pageFromHash(hash, scope) {
  const page = hash.replace(/^#\//, '')
  return pages.includes(page) && (scope === 'global' || page !== 'supplemental') ? page : 'protection'
}
