const pages = ['protection', 'supplemental', 'exceptions', 'logs', 'system']

export function pageFromHash(hash, scope) {
  const page = hash.replace(/^#\//, '')
  return pages.includes(page) && (scope === 'global' || !['supplemental', 'system'].includes(page)) ? page : 'protection'
}
