export function ipBytes(value) {
  if (typeof value !== 'string') return null
  const ip = value.trim()
  if (!ip.includes(':')) {
    const parts = ip.split('.')
    if (parts.length !== 4 || !parts.every(part => /^\d{1,3}$/.test(part) && String(Number(part)) === part && Number(part) <= 255)) return null
    return Uint8Array.from(parts, Number)
  }

  if (!/^[\da-f:.]+$/i.test(ip)) return null
  try {
    // URL validates IPv6 and normalizes embedded dotted IPv4 to hex groups.
    const [left, right] = new URL(`http://[${ip}]/`).hostname.slice(1, -1).split('::')
    const head = left ? left.split(':') : []
    const tail = right ? right.split(':') : []
    const groups = right === undefined ? head : [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail]
    const bytes = Uint8Array.from(groups.flatMap(group => {
      const word = parseInt(group, 16)
      return [word >> 8, word & 255]
    }))
    if (bytes.slice(0, 10).every(byte => byte === 0) && bytes[10] === 255 && bytes[11] === 255) return bytes.slice(12)
    return bytes
  } catch {
    return null
  }
}

function compare(ip, records, offset) {
  for (let index = 0; index < ip.length; index++) {
    const difference = ip[index] - records[offset + index]
    if (difference) return difference
  }
  return 0
}

export function readIndex(buffer, width) {
  const view = new DataView(buffer)
  const length = view.getUint32(0, true)
  const boundBytes = width * 2
  const recordBytes = boundBytes + 2
  if (length % recordBytes || length + 4 >= buffer.byteLength) throw new Error('Invalid IP region index')
  const records = new Uint8Array(buffer, 4, length)
  const labels = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer, 4 + length)))
  return ip => {
    let left = 0
    let right = length / recordBytes - 1
    while (left <= right) {
      const middle = Math.floor((left + right) / 2)
      const offset = middle * recordBytes
      if (compare(ip, records, offset) < 0) right = middle - 1
      else if (compare(ip, records, offset + width) > 0) left = middle + 1
      else return labels[view.getUint16(4 + offset + boundBytes, true)] || ''
    }
    return ''
  }
}
