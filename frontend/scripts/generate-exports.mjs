import { readFile, mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'

const publicDir = path.resolve('public')
const outputDir = path.join(publicDir, 'downloads')
const source = JSON.parse(await readFile(path.join(publicDir, 'trackers.json'), 'utf8'))
const rows = Array.isArray(source) ? source : source.Trackers ?? source.trackers ?? source.data?.Trackers ?? source.data?.trackers ?? []
const get = (row, ...keys) => keys.map(key => row?.[key]).find(value => value !== undefined && value !== null)
const urlOf = row => String(get(row, 'Url', 'url') ?? '').trim()
const protocolOf = row => String(get(row, 'Protocol', 'protocol') ?? urlOf(row).split(':')[0] ?? '').toLowerCase()
const statusOf = row => String(get(row, 'Status', 'status') ?? 'UNKNOWN').toUpperCase()
const pingOf = row => { const value = Number(get(row, 'PingMs', 'PingMS', 'ping_ms', 'pingMs')); return Number.isFinite(value) ? value : Number.MAX_SAFE_INTEGER }
const writeTxt = (file, items) => writeFile(path.join(outputDir, file), items.map(urlOf).filter(Boolean).join('\n') + '\n')
const writeJson = (file, items) => writeFile(path.join(outputDir, file), JSON.stringify(items, null, 2) + '\n')
const bestOf = items => items.filter(row => statusOf(row) === 'ALIVE').sort((a, b) => pingOf(a) - pingOf(b))
await mkdir(outputDir, { recursive: true })
const protocols = [...new Set(rows.map(protocolOf).filter(Boolean))].sort()
await writeTxt('all.txt', rows)
await writeJson('all.json', rows)
await writeTxt('best.txt', bestOf(rows))
for (const protocol of protocols) {
  const items = rows.filter(row => protocolOf(row) === protocol)
  await writeTxt(protocol + '.txt', items)
  await writeJson(protocol + '.json', items)
  await writeTxt(protocol + '-best.txt', bestOf(items))
}
await writeFile(path.join(outputDir, 'manifest.json'), JSON.stringify({ generatedAt: new Date().toISOString(), total: rows.length, protocols: protocols.map(protocol => ({ name: protocol, count: rows.filter(row => protocolOf(row) === protocol).length })) }, null, 2) + '\n')
console.log(`Generated static exports for ${rows.length} trackers across ${protocols.length} protocols.`)
