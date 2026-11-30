import { useCallback, useEffect, useMemo, useState } from 'react'

type RawTracker = {
  Url?: string; url?: string
  Status?: string; status?: string
  Protocol?: string; protocol?: string
  PingMs?: number | null; PingMS?: number | null; ping_ms?: number | null; pingMs?: number | null
  SupportsIPv4?: boolean | null; supports_ipv4?: boolean | null; supportsIPv4?: boolean | null
  SupportsIPv6?: boolean | null; supports_ipv6?: boolean | null; supportsIPv6?: boolean | null
}
type Tracker = {
  url: string
  status: string
  protocol: string
  ping: number | null
  ipv4: boolean | null
  ipv6: boolean | null
}
type Payload = {
  Total?: number; AliveCount?: number; DeadCount?: number; InvalidCount?: number; UptimePct?: number
  Protocols?: Record<string, number>
  Trackers?: RawTracker[]
  total?: number; alive?: number; dead?: number; invalid?: number; uptime_pct?: number
  protocols?: Record<string, number>; trackers?: RawTracker[]
  data?: { Trackers?: RawTracker[]; trackers?: RawTracker[] }
}
type Language = 'zh' | 'en'
type SortKey = 'url' | 'status' | 'protocol' | 'ping'
type ExportFormat = 'txt' | 'json' | 'best'

const copy = {
  zh: {
    eyebrow: 'PUBLIC BITTORRENT TRACKER DIRECTORY', title: 'Tracker 状态总览',
    subtitle: '公开 Tracker 网络状态 · 实时筛选 · 静态数据接口',
    total: '检测总数', alive: '在线节点', dead: '失效节点', invalid: '无效地址',
    availability: '在线率', protocols: '协议分布', directory: 'Tracker 列表',
    search: '搜索 Tracker URL 或协议…', all: '全部状态', onlyAlive: '仅在线', onlyDead: '仅失效', onlyInvalid: '仅无效',
    allProtocols: '全部协议', ipv6All: 'IPv6：不限', ipv6Yes: '支持 IPv6', ipv6No: '不支持 IPv6',
    refresh: '刷新数据', refreshing: '刷新中…', downloadAll: '完整列表', downloadAlive: '在线列表', downloadJson: 'JSON 数据',
    url: 'Tracker 地址', status: '状态', protocol: '协议', latency: '延迟', network: '网络栈', copy: '复制',
    copied: '已复制', empty: '没有符合条件的 Tracker', loading: '正在读取静态数据…',
    loadError: '无法加载 trackers.json。请检查静态数据文件是否已部署。', retry: '重试',
    rows: '条 / 页', allRows: '全部', showing: '显示', of: '/', previous: '上一页', next: '下一页',
    footer: '由 GitHub Actions 自动检测与更新 · 静态托管于 Cloudflare Pages',
    updated: '数据来源', github: '查看 GitHub', unknown: '未知', online: '在线', offline: '失效', bad: '无效',
    noPing: '—', ipv4: 'IPv4', ipv6: 'IPv6', none: '不支持',
  },
  en: {
    eyebrow: 'PUBLIC BITTORRENT TRACKER DIRECTORY', title: 'Tracker health overview',
    subtitle: 'Public tracker health · instant filtering · static data API',
    total: 'Checked', alive: 'Online', dead: 'Offline', invalid: 'Invalid',
    availability: 'Availability', protocols: 'Protocol distribution', directory: 'Tracker directory',
    search: 'Search tracker URL or protocol…', all: 'All statuses', onlyAlive: 'Online only', onlyDead: 'Offline only', onlyInvalid: 'Invalid only',
    allProtocols: 'All protocols', ipv6All: 'IPv6: any', ipv6Yes: 'IPv6 supported', ipv6No: 'IPv6 unsupported',
    refresh: 'Refresh data', refreshing: 'Refreshing…', downloadAll: 'All trackers', downloadAlive: 'Online list', downloadJson: 'JSON data',
    url: 'Tracker URL', status: 'Status', protocol: 'Protocol', latency: 'Latency', network: 'Network', copy: 'Copy',
    copied: 'Copied', empty: 'No trackers match these filters', loading: 'Loading static data…',
    loadError: 'Could not load trackers.json. Check whether the static data file was deployed.', retry: 'Retry',
    rows: 'rows / page', allRows: 'All', showing: 'Showing', of: 'of', previous: 'Previous', next: 'Next',
    footer: 'Checked and updated by GitHub Actions · statically hosted on Cloudflare Pages',
    updated: 'Data source', github: 'GitHub', unknown: 'Unknown', online: 'Online', offline: 'Offline', bad: 'Invalid',
    noPing: '—', ipv4: 'IPv4', ipv6: 'IPv6', none: 'Unsupported',
  },
}

function normalize(row: RawTracker): Tracker {
  const url = String(row.Url ?? row.url ?? '').trim()
  const protocol = String(row.Protocol ?? row.protocol ?? url.split(':')[0] ?? '').toLowerCase()
  const pingValue = row.PingMs ?? row.PingMS ?? row.ping_ms ?? row.pingMs
  return {
    url,
    status: String(row.Status ?? row.status ?? 'UNKNOWN').toUpperCase(),
    protocol,
    ping: pingValue == null || !Number.isFinite(Number(pingValue)) ? null : Number(pingValue),
    ipv4: row.SupportsIPv4 ?? row.supports_ipv4 ?? row.supportsIPv4 ?? null,
    ipv6: row.SupportsIPv6 ?? row.supports_ipv6 ?? row.supportsIPv6 ?? null,
  }
}

function formatNumber(value: number) {
  return new Intl.NumberFormat().format(value)
}
function percent(value: number) {
  return `${Math.max(0, Math.min(100, value)).toFixed(2)}%`
}
function protocolName(value: string) {
  if (value === 'ws' || value === 'wss') return 'WS / WSS'
  return value.toUpperCase()
}

export default function App() {
  const [language, setLanguage] = useState<Language>(() => location.pathname.startsWith('/en') ? 'en' : 'zh')
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try { return localStorage.getItem('tracker-theme') === 'light' ? 'light' : 'dark' } catch { return 'dark' }
  })
  const [rows, setRows] = useState<Tracker[]>([])
  const [meta, setMeta] = useState<Payload>({})
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState('all')
  const [protocol, setProtocol] = useState('all')
  const [ipv6, setIpv6] = useState('all')
  const [pageSize, setPageSize] = useState(25)
  const [page, setPage] = useState(1)
  const [sort, setSort] = useState<SortKey>('url')
  const [ascending, setAscending] = useState(true)
  const [copied, setCopied] = useState('')
  const [exportProtocols, setExportProtocols] = useState<string[]>(['all'])
  const [exportFormat, setExportFormat] = useState<ExportFormat>('txt')

  const t = copy[language]

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    document.documentElement.lang = language === 'zh' ? 'zh-CN' : 'en'
    try { localStorage.setItem('tracker-theme', theme) } catch { /* storage is optional */ }
  }, [theme, language])

  const loadData = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      let response = await fetch('/api/v1/trackers.json', { cache: 'no-store' })
      if (!response.ok) response = await fetch('/trackers.json', { cache: 'no-store' })
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      const json = await response.json() as Payload | RawTracker[]
      const payload: Payload = Array.isArray(json) ? {} : json as Payload
      const list = Array.isArray(json)
        ? json
        : payload.Trackers ?? payload.trackers ?? payload.data?.Trackers ?? payload.data?.trackers ?? []
      if (!Array.isArray(list)) throw new Error('Invalid tracker payload')
      setMeta(payload)
      setRows(list.map(normalize).filter(item => item.url))
      setPage(1)
    } catch (reason) {
      console.error('Tracker data load failed', reason)
      setError(t.loadError)
    } finally {
      setLoading(false)
    }
  }, [t.loadError])

  useEffect(() => { void loadData() }, [loadData])

  const stats = useMemo(() => {
    const count = (value: unknown, fallback: number) => value == null ? fallback : Number(value) || 0
    const alive = rows.filter(row => row.status === 'ALIVE').length
    const dead = rows.filter(row => row.status === 'DEAD').length
    const invalid = rows.filter(row => row.status === 'INVALID').length
    const total = count(meta.Total ?? meta.total, rows.length)
    const online = count(meta.AliveCount ?? meta.alive, alive)
    const protocolMeta = meta.Protocols ?? meta.protocols ?? {}
    const distribution: Record<string, number> = {}
    rows.forEach(row => { distribution[row.protocol] = (distribution[row.protocol] ?? 0) + 1 })
    const protocols = Object.keys(distribution).length
      ? distribution
      : Object.fromEntries(Object.entries(protocolMeta).map(([key, value]) => [key.toLowerCase(), Number(value) || 0]))
    const ipv6Online = rows.filter(row => row.status === 'ALIVE' && row.ipv6 === true).length
    const uptime = meta.UptimePct ?? meta.uptime_pct
    return {
      total, alive: count(meta.AliveCount ?? meta.alive, alive),
      dead: count(meta.DeadCount ?? meta.dead, dead),
      invalid: count(meta.InvalidCount ?? meta.invalid, invalid),
      uptime: uptime == null ? (total ? online / total * 100 : 0) : Number(uptime),
      ipv6Online, protocols,
    }
  }, [rows, meta])

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return rows.filter(row => {
      if (needle && !row.url.toLowerCase().includes(needle) && !row.protocol.includes(needle)) return false
      if (status !== 'all' && row.status !== status) return false
      if (protocol !== 'all' && (protocol === 'ws' ? !['ws', 'wss'].includes(row.protocol) : row.protocol !== protocol)) return false
      if (ipv6 === 'yes' && row.ipv6 !== true) return false
      if (ipv6 === 'no' && row.ipv6 !== false) return false
      return true
    })
  }, [rows, query, status, protocol, ipv6])

  const sorted = useMemo(() => [...filtered].sort((a, b) => {
    const left = a[sort]
    const right = b[sort]
    const result = sort === 'ping'
      ? ((left as number | null) ?? Number.POSITIVE_INFINITY) - ((right as number | null) ?? Number.POSITIVE_INFINITY)
      : String(left ?? '').localeCompare(String(right ?? ''), undefined, { numeric: true })
    return ascending ? result : -result
  }), [filtered, sort, ascending])

  const pages = Math.max(1, Math.ceil(sorted.length / pageSize))
  const visible = sorted.slice((page - 1) * pageSize, page * pageSize)
  const protocolRows = Object.entries(stats.protocols).sort((a, b) => b[1] - a[1]).slice(0, 7)
  const exportProtocolOptions = Object.keys(stats.protocols).sort()
  const exportSelectionIsAll = exportProtocols.includes('all')
  const exportRows = exportSelectionIsAll ? rows : rows.filter(row => exportProtocols.includes(row.protocol))
  const protocolMax = Math.max(1, ...protocolRows.map(([, value]) => value))

  useEffect(() => { setPage(1) }, [query, status, protocol, ipv6, pageSize])

  const toggleLanguage = () => {
    const next: Language = language === 'zh' ? 'en' : 'zh'
    window.history.replaceState(null, '', next === 'en' ? '/en' : '/')
    setLanguage(next)
  }
  const toggleSort = (key: SortKey) => {
    if (sort === key) setAscending(value => !value)
    else { setSort(key); setAscending(true) }
  }

  const toggleExportProtocol = (value: string, checked: boolean) => {
    if (value === 'all') { setExportProtocols(checked ? ['all'] : []); return }
    setExportProtocols(current => {
      const next = current.filter(item => item !== 'all')
      const updated = checked ? [...next, value] : next.filter(item => item !== value)
      return exportProtocolOptions.length > 0 && exportProtocolOptions.every(item => updated.includes(item)) ? ['all'] : updated
    })
  }
  const downloadExport = (kind: ExportFormat) => {
    if (exportProtocols.length === 0) return
    const selected = exportSelectionIsAll ? rows : rows.filter(row => exportProtocols.includes(row.protocol))
    const best = selected.filter(row => row.status === 'ALIVE').sort((a, b) => (a.ping ?? Number.MAX_SAFE_INTEGER) - (b.ping ?? Number.MAX_SAFE_INTEGER))
    if (exportSelectionIsAll || exportProtocols.length === 1) {
      const key = exportSelectionIsAll ? 'all' : exportProtocols[0]
      const filename = kind === 'best' ? (key === 'all' ? 'best.txt' : key + '-best.txt') : key + '.' + kind
      const anchor = document.createElement('a')
      anchor.href = '/downloads/' + filename
      anchor.download = filename
      document.body.appendChild(anchor); anchor.click(); anchor.remove()
      return
    }
    const content = kind === 'json' ? JSON.stringify(selected, null, 2) : (kind === 'best' ? best : selected).map(row => row.url).join('\n') + '\n'
    const mime = kind === 'json' ? 'application/json;charset=utf-8' : 'text/plain;charset=utf-8'
    const blobUrl = URL.createObjectURL(new Blob([content], { type: mime }))
    const anchor = document.createElement('a')
    anchor.href = blobUrl
    anchor.download = 'trackers-' + [...exportProtocols].sort().join('-') + (kind === 'json' ? '.json' : '.txt')
    document.body.appendChild(anchor); anchor.click(); anchor.remove(); URL.revokeObjectURL(blobUrl)
  }

  const copyText = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(value)
      window.setTimeout(() => setCopied(current => current === value ? '' : current), 1500)
    } catch { setError(language === 'zh' ? '复制失败，请检查浏览器剪贴板权限。' : 'Copy failed. Check clipboard permissions.') }
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href={language === 'en' ? '/en' : '/'} aria-label="Tracker List home">
          <span className="brand-mark">T</span><span>TRACKER<span className="brand-muted">LIST</span></span>
        </a>
        <div className="top-actions">
          <a className="text-link github-link" href="https://github.com/lighting9999/tracker-project" target="_blank" rel="noreferrer">↗ {t.github}</a>
          <button className="icon-button" onClick={toggleLanguage} aria-label="Change language">{language === 'zh' ? 'EN' : '中'}</button>
          <button className="icon-button" onClick={() => setTheme(value => value === 'dark' ? 'light' : 'dark')} aria-label="Toggle color theme">{theme === 'dark' ? '☼' : '☾'}</button>
        </div>
      </header>

      <main className="main-content">
        <section className="hero">
          <div className="hero-copy">
            <div className="eyebrow"><span className="live-dot" />{t.eyebrow}</div>
            <h1>{t.title}<span className="title-period">.</span></h1>
            <p>{t.subtitle}</p>
            <div className="hero-links">
              <a className="download-link primary-link" href="/tracker_all.txt" download>↓ {t.downloadAll}</a>
              <a className="download-link" href="/trackers_best.txt" download>↓ {t.downloadAlive}</a>
              <a className="download-link" href="/trackers.json" download>↓ {t.downloadJson}</a>
            </div>
          </div>
          <div className="uptime-card">
            <div className="uptime-heading">{t.availability}</div>
            <div className="uptime-ring" style={{ background: `conic-gradient(var(--green) ${Math.max(0, Math.min(100, stats.uptime))}%, var(--ring-track) 0)` }}>
              <div className="uptime-inner"><strong>{percent(stats.uptime)}</strong><span>{t.alive}</span></div>
            </div>
            <div className="uptime-caption">{formatNumber(stats.alive)} / {formatNumber(stats.total)}</div>
          </div>
        </section>

        {error && <div className="error-banner" role="alert"><span>{error}</span><button onClick={() => void loadData()}>{t.retry}</button></div>}

        <section className="stats-grid" aria-label="Tracker statistics">
          <article className="metric-card"><div className="metric-top"><span>{t.total}</span><span className="metric-icon">◎</span></div><strong>{formatNumber(stats.total)}</strong><small>{language === 'zh' ? '全部检测记录' : 'All check results'}</small></article>
          <article className="metric-card"><div className="metric-top"><span>{t.alive}</span><span className="metric-icon green">↗</span></div><strong className="green-text">{formatNumber(stats.alive)}</strong><small>{percent(stats.total ? stats.alive / stats.total * 100 : 0)} {language === 'zh' ? '占比' : 'of total'}</small></article>
          <article className="metric-card"><div className="metric-top"><span>{t.dead}</span><span className="metric-icon red">↘</span></div><strong className="red-text">{formatNumber(stats.dead)}</strong><small>{percent(stats.total ? stats.dead / stats.total * 100 : 0)} {language === 'zh' ? '占比' : 'of total'}</small></article>
          <article className="metric-card"><div className="metric-top"><span>{t.invalid}</span><span className="metric-icon amber">!</span></div><strong className="amber-text">{formatNumber(stats.invalid)}</strong><small>{percent(stats.total ? stats.invalid / stats.total * 100 : 0)} {language === 'zh' ? '占比' : 'of total'}</small></article>
        </section>

        <section className="protocol-section">
          <div className="section-heading"><div><span className="section-kicker">01 / ANALYTICS</span><h2>{t.protocols}</h2></div><span className="section-note">{protocolRows.length} {language === 'zh' ? '种协议' : 'protocols'}</span></div>
          <div className="protocol-panel">
            {protocolRows.length === 0 ? <p className="muted">{t.loading}</p> : protocolRows.map(([name, value]) => (
              <button className="protocol-row" key={name} onClick={() => { setProtocol(name === 'ws' || name === 'wss' ? 'ws' : name); document.getElementById('directory')?.scrollIntoView({ behavior: 'smooth' }) }}>
                <span className="protocol-name">{protocolName(name)}</span>
                <span className="protocol-track"><span style={{ width: `${value / protocolMax * 100}%` }} /></span>
                <strong>{formatNumber(value)}</strong>
              </button>
            ))}
          </div>
        </section>


        <section className="export-section" id="export">
          <div className="section-heading"><div><span className="section-kicker">02 / EXPORT CENTER</span><h2>{language === 'zh' ? '导出中心' : 'Export center'}</h2></div><span className="section-note">{language === 'zh' ? '静态文件 · 无需 API' : 'Static files · no API'}</span></div>
          <div className="export-panel">
            <div className="export-intro"><div><strong>{language === 'zh' ? '选择协议' : 'Select protocols'}</strong><p>{language === 'zh' ? '支持全部协议、任意单协议或多协议组合。' : 'Choose all, any single protocol, or a combination.'}</p></div><span className="export-count">{formatNumber(exportRows.length)} {language === 'zh' ? '条记录' : 'records'}</span></div>
            <div className="export-protocols">
              <label className="export-option"><input type="checkbox" checked={exportSelectionIsAll} onChange={event => toggleExportProtocol('all', event.target.checked)} /><span>{language === 'zh' ? '全部协议' : 'All protocols'}</span><small>{formatNumber(rows.length)}</small></label>
              {exportProtocolOptions.map(name => <label className="export-option" key={name}><input type="checkbox" checked={exportSelectionIsAll || exportProtocols.includes(name)} onChange={event => toggleExportProtocol(name, event.target.checked)} /><span>{protocolName(name)}</span><small>{formatNumber(stats.protocols[name] ?? 0)}</small></label>)}
            </div>
            <div className="export-actions"><label className="export-format-label">{language === 'zh' ? '导出格式' : 'Export format'}<select value={exportFormat} onChange={event => setExportFormat(event.target.value as ExportFormat)}><option value="txt">TXT · {language === 'zh' ? 'Tracker URL 列表' : 'Tracker URL list'}</option><option value="json">JSON · {language === 'zh' ? '结构化数据' : 'Structured data'}</option><option value="best">{language === 'zh' ? '最佳 Tracker（仅在线）' : 'Best trackers (online only)'}</option></select></label><button className="export-download-button" onClick={() => downloadExport(exportFormat)} disabled={exportProtocols.length === 0 || loading}>↓ {language === 'zh' ? '下载所选数据' : 'Download selection'}</button></div>
            <p className="export-footnote">{language === 'zh' ? '全部协议及单协议使用预生成的静态下载文件；多协议组合在浏览器本地生成，不会请求服务器 API。' : 'All and single-protocol exports use prebuilt static files. Multi-protocol combinations are generated locally in your browser without server API requests.'}</p>
          </div>
        </section>

        <section className="directory-section" id="directory">
          <div className="section-heading directory-heading"><div><span className="section-kicker">03 / DIRECTORY</span><h2>{t.directory}</h2></div><button className="refresh-button" onClick={() => void loadData()} disabled={loading}>↻ {loading ? t.refreshing : t.refresh}</button></div>
          <div className="filter-panel">
            <label className="search-box"><span>⌕</span><input value={query} onChange={event => setQuery(event.target.value)} placeholder={t.search} /></label>
            <select value={status} onChange={event => setStatus(event.target.value)} aria-label={t.status}>
              <option value="all">{t.all}</option><option value="ALIVE">{t.onlyAlive}</option><option value="DEAD">{t.onlyDead}</option><option value="INVALID">{t.onlyInvalid}</option>
            </select>
            <select value={protocol} onChange={event => setProtocol(event.target.value)} aria-label={t.protocol}>
              <option value="all">{t.allProtocols}</option>
              {Array.from(new Set(rows.map(row => row.protocol))).sort().map(value => <option key={value} value={value}>{protocolName(value)}</option>)}
              {rows.some(row => ['ws', 'wss'].includes(row.protocol)) && <option value="ws">WS / WSS</option>}
            </select>
            <select value={ipv6} onChange={event => setIpv6(event.target.value)} aria-label="IPv6">
              <option value="all">{t.ipv6All}</option><option value="yes">{t.ipv6Yes}</option><option value="no">{t.ipv6No}</option>
            </select>
          </div>
          <div className="table-meta"><span>{t.showing} <strong>{formatNumber(filtered.length)}</strong> {t.of} {formatNumber(rows.length)}</span><label><select value={pageSize} onChange={event => setPageSize(Number(event.target.value))}><option value={25}>25</option><option value={50}>50</option><option value={100}>100</option></select> {t.rows}</label></div>
          <div className="table-wrap">
            <table>
              <thead><tr>
                <th><button onClick={() => toggleSort('url')}>{t.url} <span>{sort === 'url' ? (ascending ? '↑' : '↓') : '↕'}</span></button></th>
                <th><button onClick={() => toggleSort('status')}>{t.status} <span>{sort === 'status' ? (ascending ? '↑' : '↓') : '↕'}</span></button></th>
                <th><button onClick={() => toggleSort('protocol')}>{t.protocol} <span>{sort === 'protocol' ? (ascending ? '↑' : '↓') : '↕'}</span></button></th>
                <th><button onClick={() => toggleSort('ping')}>{t.latency} <span>{sort === 'ping' ? (ascending ? '↑' : '↓') : '↕'}</span></button></th>
                <th>{t.network}</th><th aria-label={t.copy}></th>
              </tr></thead>
              <tbody>
                {loading && rows.length === 0 ? <tr><td colSpan={6} className="empty-cell">{t.loading}</td></tr> :
                  visible.length === 0 ? <tr><td colSpan={6} className="empty-cell">{t.empty}</td></tr> :
                  visible.map(row => <tr key={row.url}>
                    <td className="url-cell" title={row.url}>{row.url}</td>
                    <td><span className={`status-pill ${row.status.toLowerCase()}`}><i />{row.status === 'ALIVE' ? t.online : row.status === 'DEAD' ? t.offline : row.status === 'INVALID' ? t.bad : t.unknown}</span></td>
                    <td><span className="protocol-tag">{protocolName(row.protocol)}</span></td>
                    <td className="latency-cell">{row.ping == null ? t.noPing : `${row.ping} ms`}</td>
                    <td><span className={row.ipv4 ? 'ip-enabled' : 'ip-disabled'}>{t.ipv4}</span><span className={row.ipv6 ? 'ip-enabled' : 'ip-disabled'}>{t.ipv6}</span></td>
                    <td><button className="copy-button" onClick={() => void copyText(row.url)} aria-label={`${t.copy} ${row.url}`}>{copied === row.url ? '✓' : '⧉'}<span>{copied === row.url ? t.copied : t.copy}</span></button></td>
                  </tr>)}
              </tbody>
            </table>
          </div>
          <div className="pagination"><span>{t.showing} {sorted.length ? (page - 1) * pageSize + 1 : 0}–{Math.min(page * pageSize, sorted.length)} {t.of} {sorted.length}</span><div><button disabled={page <= 1} onClick={() => setPage(value => Math.max(1, value - 1))}>← {t.previous}</button><span className="page-count">{page} / {pages}</span><button disabled={page >= pages} onClick={() => setPage(value => Math.min(pages, value + 1))}>{t.next} →</button></div></div>
        </section>
      </main>

      <footer className="footer"><a className="brand footer-brand" href="/"><span className="brand-mark">T</span><span>TRACKER<span className="brand-muted">LIST</span></span></a><span>{t.footer}</span><a href="https://github.com/lighting9999/tracker-project" target="_blank" rel="noreferrer">GitHub ↗</a></footer>
    </div>
  )
}