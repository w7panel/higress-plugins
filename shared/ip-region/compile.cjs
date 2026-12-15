const { gzipSync } = require('node:zlib')

function regionLabel(region) {
  const [country, province, city, isp, code] = region.split('|')
  const known = value => value && value !== '0'
  if (code === 'CN') {
    const place = [province, city].filter((value, index) => known(value) && (index === 0 || value !== province)).join('')
    return [place, isp].filter(known).join('·')
  }
  return /^[A-Z]{2}$/.test(code) && known(country) ? country : ''
}

function areAdjacent(end, start) {
  for (let index = end.length - 1; index >= 0; index--) {
    if (end[index] === 255 && start[index] === 0) continue
    return end[index] + 1 === start[index] && end.subarray(0, index).equals(start.subarray(0, index))
  }
  return false
}

module.exports = function compileXdb(xdb, width) {
  if (xdb.readUInt16LE(0) !== 3 || xdb.readUInt16LE(16) !== (width === 4 ? 4 : 6)) {
    throw new Error('Unsupported ip2region XDB header')
  }

  // XDB header points to the first and last segment. IPv4 bounds are little-endian.
  const first = xdb.readUInt32LE(8)
  const last = xdb.readUInt32LE(12)
  const boundBytes = width * 2
  const segmentBytes = boundBytes + 6
  if (first < 256 + 65536 * 8 || last < first || (last - first) % segmentBytes || last + segmentBytes !== xdb.length) {
    throw new Error('Invalid ip2region XDB segment table')
  }

  const outputBytes = boundBytes + 2
  const records = Buffer.allocUnsafe(((last - first) / segmentBytes + 1) * outputBytes)
  const labels = new Map()
  const regions = new Map()
  let length = 0
  for (let offset = first; offset <= last; offset += segmentBytes) {
    const size = xdb.readUInt16LE(offset + boundBytes)
    const pointer = xdb.readUInt32LE(offset + boundBytes + 2)
    if (pointer < 256 + 65536 * 8 || pointer + size > first) throw new Error('Invalid ip2region XDB data pointer')
    if (!regions.has(pointer)) regions.set(pointer, regionLabel(xdb.toString('utf8', pointer, pointer + size)))
    const label = regions.get(pointer)
    if (!label) continue
    if (!labels.has(label)) labels.set(label, labels.size)
    const id = labels.get(label)
    const bounds = Buffer.from(xdb.subarray(offset, offset + boundBytes))
    const start = bounds.subarray(0, width)
    const end = bounds.subarray(width)
    if (width === 4) { start.reverse(); end.reverse() }

    const previous = length - outputBytes
    if (length && records.readUInt16LE(previous + boundBytes) === id &&
        areAdjacent(records.subarray(previous + width, previous + boundBytes), start)) {
      end.copy(records, previous + width)
    } else {
      bounds.copy(records, length)
      records.writeUInt16LE(id, length + boundBytes)
      length += outputBytes
    }
  }

  // Byte length, then sorted [start, end, label ID] records, then the UTF-8 label array.
  const header = Buffer.alloc(4)
  header.writeUInt32LE(length)
  return gzipSync(Buffer.concat([header, records.subarray(0, length), Buffer.from(JSON.stringify([...labels.keys()]))]))
}
