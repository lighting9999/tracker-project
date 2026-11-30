<script setup>
import { ref, computed, onMounted, watch } from 'vue'

const allTrackers = ref([])
const meta = ref({})
const loading = ref(true)
const loadError = ref('')
const copied = ref('')
const search = ref('')
const statusFilter = ref('all')
const protocolFilter = ref('all')
const ipv6Filter = ref('all')
const pageSize = ref(20)
const currentPage = ref(1)
const sortColumn = ref('url')
const sortOrder = ref('asc')

const read = (obj, ...keys) => {
  for (const key of keys) {
    if (obj?.[key] !== undefined && obj?.[key] !== null) return obj[key]
  }
  return undefined
}

const normalizeTracker = (row) => {
  const url = String(read(row, 'Url', 'url') ?? '')
  const protocol = String(read(row, 'Protocol', 'protocol') ?? url.split(':')[0] ?? '').toLowerCase()
  const ping = read(row, 'PingMs', 'PingMS', 'ping_ms', 'pingMs')
  return {
    url,
    status: String(read(row, 'Status', 'status') ?? 'UNKNOWN').toUpperCase(),
    protocol,
    ping_ms: ping === null || ping === undefined || ping === '' ? null : Number(ping),
    supports_ipv4: read(row, 'SupportsIPv4', 'supports_ipv4', 'supportsIPv4'),
    supports_ipv6: read(row, 'SupportsIPv6', 'supports_ipv6', 'supportsIPv6')
  }
}

const filteredData = computed(() => {
  let data = allTrackers.value
  const query = search.value.trim().toLowerCase()
  if (query) data = data.filter(t => t.url.toLowerCase().includes(query))
  if (statusFilter.value !== 'all') data = data.filter(t => t.status === statusFilter.value)
  if (protocolFilter.value !== 'all') {
    data = data.filter(t => protocolFilter.value === 'ws'
      ? ['ws', 'wss'].includes(t.protocol)
      : t.protocol === protocolFilter.value)
  }
  if (ipv6Filter.value === 'yes') data = data.filter(t => t.supports_ipv6 === true)
  if (ipv6Filter.value === 'no') data = data.filter(t => t.supports_ipv6 === false)
  return data
})

const sortedData = computed(() => {
  const data = [...filteredData.value]
  data.sort((a, b) => {
    let left = a[sortColumn.value]
    let right = b[sortColumn.value]
    if (sortColumn.value === 'ping_ms') {
      left = left ?? Number.POSITIVE_INFINITY
      right = right ?? Number.POSITIVE_INFINITY
    }
    if (left === right) return 0
    const result = left > right ? 1 : -1
    return sortOrder.value === 'asc' ? result : -result
  })
  return data
})

const totalPages = computed(() => pageSize.value === 'all'
  ? 1
  : Math.max(1, Math.ceil(sortedData.value.length / Number(pageSize.value))))

const paginatedData = computed(() => {
  if (pageSize.value === 'all') return sortedData.value
  const start = (currentPage.value - 1) * Number(pageSize.value)
  return sortedData.value.slice(start, start + Number(pageSize.value))
})

const stats = computed(() => {
  const rows = allTrackers.value
  const total = Number(read(meta.value, 'Total', 'total')) || rows.length
  const alive = Number(read(meta.value, 'AliveCount', 'alive', 'Alive')) || rows.filter(t => t.status === 'ALIVE').length
  const dead = Number(read(meta.value, 'DeadCount', 'dead', 'Dead')) || rows.filter(t => t.status === 'DEAD').length
  const invalid = Number(read(meta.value, 'InvalidCount', 'invalid', 'Invalid')) || rows.filter(t => t.status === 'INVALID').length
  const aliveRows = rows.filter(t => t.status === 'ALIVE')
  const ipv6Alive = aliveRows.filter(t => t.supports_ipv6 === true).length
  const protocols = { http: 0, https: 0, udp: 0, wss: 0, webrtc: 0, i2p: 0, dns: 0 }
  rows.forEach(t => {
    if (t.protocol === 'http') protocols.http++
    else if (t.protocol === 'https') protocols.https++
    else if (t.protocol === 'udp') protocols.udp++
    else if (['ws', 'wss'].includes(t.protocol)) protocols.wss++
    else if (t.protocol === 'dns') protocols.dns++
    else if (t.protocol === 'webrtc') protocols.webrtc++
    else if (t.protocol === 'i2p') protocols.i2p++
  })
  const protocolMeta = read(meta.value, 'Protocols', 'protocols') ?? {}
  for (const [key, jsonKey] of [['http', 'Http'], ['https', 'Https'], ['udp', 'Udp'], ['wss', 'Wss'], ['webrtc', 'WebRtc'], ['i2p', 'I2P'], ['dns', 'Dns']]) {
    const value = read(protocolMeta, jsonKey, key)
    if (value !== undefined) protocols[key] = Number(value) || 0
  }
  const pct = (count) => total ? count / total * 100 : 0
  return {
    total, alive, dead, invalid, ipv6Alive,
    ipv6Pct: alive ? ipv6Alive / alive * 100 : 0,
    uptimePct: Number(read(meta.value, 'UptimePct', 'uptime_pct')) || (pct(alive)),
    protocols,
    httpPct: pct(protocols.http), httpsPct: pct(protocols.https),
    udpPct: pct(protocols.udp), wssPct: pct(protocols.wss), dnsPct: pct(protocols.dns)
  }
})

const theme = ref('dark')
onMounted(() => {
  try {
    theme.value = localStorage.getItem('theme') ||
      (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
  } catch { theme.value = 'dark' }
  applyTheme(theme.value)
  fetchData()
})

function applyTheme(value) {
  document.documentElement.setAttribute('data-bs-theme', value)
  try { localStorage.setItem('theme', value) } catch {}
}
watch(theme, applyTheme)

async function fetchData() {
  loading.value = true
  loadError.value = ''
  try {
    const response = await fetch('/trackers.json', { cache: 'no-store' })
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const json = await response.json()
    const rows = read(json, 'Trackers', 'trackers') ??
      read(json?.data, 'Trackers', 'trackers') ??
      (Array.isArray(json) ? json : [])
    if (!Array.isArray(rows)) throw new Error('trackers.json 中没有有效的 Trackers 数组')
    meta.value = json
    allTrackers.value = rows.map(normalizeTracker).filter(t => t.url)
    currentPage.value = 1
  } catch (error) {
    loadError.value = `数据加载失败：${error.message}。请稍后重试。`
    console.error('加载 Tracker 数据失败', error)
  } finally {
    loading.value = false
  }
}

function toggleSort(column) {
  if (sortColumn.value === column) sortOrder.value = sortOrder.value === 'asc' ? 'desc' : 'asc'
  else { sortColumn.value = column; sortOrder.value = 'asc' }
}
function goToPage(page) {
  if (page >= 1 && page <= totalPages.value) currentPage.value = page
}
function toggleTheme() {
  theme.value = theme.value === 'dark' ? 'light' : 'dark'
}
function absoluteUrl(path) { return window.location.origin + path }\nfunction scrollToTop() {
  window.scrollTo({ top: 0, behavior: 'smooth' })
}
async function copyText(value) {
  try {
    await navigator.clipboard.writeText(value)
    copied.value = value
    window.setTimeout(() => { if (copied.value === value) copied.value = '' }, 1800)
  } catch {
    loadError.value = '复制失败：浏览器未授予剪贴板权限，请手动复制。'
  }
}
watch([search, statusFilter, protocolFilter, ipv6Filter, pageSize], () => {
  currentPage.value = 1
})
</script>

<template>
  <div class="app-shell">
    <nav class="navbar navbar-expand-lg sticky-top border-bottom shadow-sm glass-nav">
      <div class="container">
        <a class="navbar-brand fw-bold" href="/">Tracker List</a>
        <div class="d-flex align-items-center gap-2 ms-auto">
          <a href="https://github.com/lighting9999/tracker-project" target="_blank" rel="noreferrer" class="nav-link small">GitHub</a>
          <button class="btn btn-sm btn-outline-secondary" type="button" @click="toggleTheme" :aria-label="theme === 'dark' ? '切换浅色主题' : '切换深色主题'">
            {{ theme === 'dark' ? '☀️' : '🌙' }}
          </button>
        </div>
      </div>
    </nav>

    <section class="hero-section">
      <div class="container text-center">
        <p class="eyebrow">PUBLIC BITTORRENT TRACKER DIRECTORY</p>
        <h1 class="hero-title">Tracker 列表</h1>
        <p class="hero-subtitle">实时查看检测结果，筛选并获取可用 Tracker</p>
        <div class="uptime-ring-container">
          <svg class="uptime-ring" viewBox="0 0 120 120" role="img" aria-label="全局可用率">
            <circle class="ring-bg" cx="60" cy="60" r="52" fill="none" stroke-width="8"/>
            <circle class="ring-fill" cx="60" cy="60" r="52" fill="none" stroke="url(#uptimeGradient)" stroke-width="8" stroke-linecap="round"
              :stroke-dasharray="326.7256" :stroke-dashoffset="326.7256 * (1 - Math.min(100, Math.max(0, stats.uptimePct)) / 100)" transform="rotate(-90 60 60)"/>
            <defs><linearGradient id="uptimeGradient"><stop offset="0%" stop-color="#22c55e"/><stop offset="100%" stop-color="#60a5fa"/></linearGradient></defs>
          </svg>
          <div class="uptime-value">{{ stats.uptimePct.toFixed(2) }}<span class="uptime-percent">%</span></div>
          <div class="uptime-label">全局在线率</div>
        </div>
      </div>
    </section>

    <main class="container pb-5">
      <div v-if="loadError" class="alert alert-warning d-flex justify-content-between align-items-center gap-3" role="alert">
        <span>{{ loadError }}</span>
        <button class="btn btn-sm btn-outline-secondary flex-shrink-0" @click="fetchData">重试</button>
      </div>

      <section class="mb-5">
        <div class="section-header"><h2 class="section-title">检测摘要</h2><button class="btn btn-sm btn-outline-secondary" @click="fetchData" :disabled="loading">{{ loading ? '刷新中…' : '刷新数据' }}</button></div>
        <div v-if="loading" class="loading-panel">正在加载 Tracker 数据…</div>
        <div v-else class="stats-grid">
          <article class="stat-card"><div class="stat-label">检测总数</div><div class="stat-value">{{ stats.total.toLocaleString() }}</div></article>
          <article class="stat-card"><div class="stat-label">在线</div><div class="stat-value ok">{{ stats.alive.toLocaleString() }}</div></article>
          <article class="stat-card"><div class="stat-label">失效</div><div class="stat-value bad">{{ stats.dead.toLocaleString() }}</div></article>
          <article class="stat-card"><div class="stat-label">无效</div><div class="stat-value warn">{{ stats.invalid.toLocaleString() }}</div></article>
        </div>
        <div v-if="!loading" class="ipv6-summary mt-3">
          <div class="d-flex justify-content-between align-items-center gap-3 flex-wrap">
            <div><div class="stat-label">在线 Tracker 的 IPv6 支持</div><strong>{{ stats.ipv6Alive.toLocaleString() }}</strong><span class="small text-muted"> / {{ stats.alive.toLocaleString() }} · {{ stats.ipv6Pct.toFixed(1) }}%</span></div>
            <span class="small text-muted">IPv4 only：{{ Math.max(0, stats.alive - stats.ipv6Alive).toLocaleString() }}</span>
          </div>
          <div class="progress mt-3" style="height: 12px" role="progressbar" :aria-valuenow="stats.ipv6Pct" aria-valuemin="0" aria-valuemax="100">
            <div class="progress-bar bg-success" :style="{ width: Math.min(100, stats.ipv6Pct) + '%' }"></div>
          </div>
        </div>
      </section>

      <section class="mb-5">
        <div class="section-header"><h2 class="section-title">协议分布</h2></div>
        <div class="proto-grid">
          <article class="proto-card"><div class="proto-name http-color">HTTP</div><div class="proto-count">{{ stats.protocols.http }}</div><div class="proto-pct">{{ stats.httpPct.toFixed(1) }}%</div></article>
          <article class="proto-card"><div class="proto-name https-color">HTTPS</div><div class="proto-count">{{ stats.protocols.https }}</div><div class="proto-pct">{{ stats.httpsPct.toFixed(1) }}%</div></article>
          <article class="proto-card"><div class="proto-name udp-color">UDP</div><div class="proto-count">{{ stats.protocols.udp }}</div><div class="proto-pct">{{ stats.udpPct.toFixed(1) }}%</div></article>
          <article class="proto-card"><div class="proto-name wss-color">WS / WSS</div><div class="proto-count">{{ stats.protocols.wss }}</div><div class="proto-pct">{{ stats.wssPct.toFixed(1) }}%</div></article>
          <article class="proto-card"><div class="proto-name webrtc-color">WebRTC</div><div class="proto-count">{{ stats.protocols.webrtc }}</div><div class="proto-pct">{{ (stats.protocols.webrtc / (stats.total || 1) * 100).toFixed(1) }}%</div></article>
          <article class="proto-card"><div class="proto-name i2p-color">I2P</div><div class="proto-count">{{ stats.protocols.i2p }}</div><div class="proto-pct">{{ (stats.protocols.i2p / (stats.total || 1) * 100).toFixed(1) }}%</div></article>
          <article class="proto-card"><div class="proto-name dns-color">DNS</div><div class="proto-count">{{ stats.protocols.dns }}</div><div class="proto-pct">{{ stats.dnsPct.toFixed(1) }}%</div></article>
        </div>
      </section>

      <section class="mb-5">
        <div class="section-header"><h2 class="section-title">下载列表</h2></div>
        <p class="text-muted">下载后可导入支持 Tracker 列表的 BitTorrent 客户端。JSON 文件包含完整检测记录。</p>
        <div class="download-grid">
          <article class="download-card"><div><strong>精选 Tracker</strong><p>检测结果中筛选出的推荐列表</p></div><div class="d-flex flex-wrap gap-2"><a class="btn btn-sm btn-primary" href="/trackers_best.txt" download>下载 TXT</a><button class="btn btn-sm btn-outline-secondary" @click="copyText(absoluteUrl('/trackers_best.txt'))">{{ copied === new URL('/trackers_best.txt', location.origin).href ? '已复制' : '复制链接' }}</button></div></article>
          <article class="download-card"><div><strong>完整检测数据</strong><p>包含状态、协议、延迟及 IP 支持情况</p></div><div class="d-flex flex-wrap gap-2"><a class="btn btn-sm btn-primary" href="/trackers.json" download>下载 JSON</a><button class="btn btn-sm btn-outline-secondary" @click="copyText(absoluteUrl('/trackers.json'))">{{ copied === new URL('/trackers.json', location.origin).href ? '已复制' : '复制链接' }}</button></div></article>
        </div>
      </section>

      <section>
        <div class="section-header"><h2 class="section-title">Tracker 详情</h2><span class="small text-muted">共 {{ sortedData.length.toLocaleString() }} 条匹配记录</span></div>
        <div class="card shadow-sm tracker-panel">
          <div class="card-body">
            <div class="filter-grid mb-4">
              <label>搜索 URL<input class="form-control form-control-sm" v-model="search" placeholder="输入 Tracker 地址…"/></label>
              <label>状态<select class="form-select form-select-sm" v-model="statusFilter"><option value="all">全部状态</option><option value="ALIVE">在线</option><option value="DEAD">失效</option><option value="INVALID">无效</option></select></label>
              <label>协议<select class="form-select form-select-sm" v-model="protocolFilter"><option value="all">全部协议</option><option value="http">HTTP</option><option value="https">HTTPS</option><option value="udp">UDP</option><option value="ws">WS / WSS</option><option value="dns">DNS</option></select></label>
              <label>IPv6<select class="form-select form-select-sm" v-model="ipv6Filter"><option value="all">全部</option><option value="yes">支持 IPv6</option><option value="no">不支持 IPv6</option></select></label>
              <label>每页<select class="form-select form-select-sm" v-model="pageSize"><option :value="20">20 条</option><option :value="50">50 条</option><option :value="100">100 条</option><option value="all">全部</option></select></label>
            </div>
            <div v-if="!loading && sortedData.length === 0" class="empty-state">没有找到符合条件的 Tracker。</div>
            <div v-else class="table-responsive">
              <table class="table table-hover table-sm align-middle mb-0">
                <thead><tr>
                  <th>#</th><th class="sortable" @click="toggleSort('url')">URL {{ sortColumn === 'url' ? (sortOrder === 'asc' ? '↑' : '↓') : '' }}</th>
                  <th class="sortable" @click="toggleSort('status')">状态 {{ sortColumn === 'status' ? (sortOrder === 'asc' ? '↑' : '↓') : '' }}</th>
                  <th class="sortable" @click="toggleSort('protocol')">协议 {{ sortColumn === 'protocol' ? (sortOrder === 'asc' ? '↑' : '↓') : '' }}</th>
                  <th class="sortable" @click="toggleSort('ping_ms')">Ping (ms) {{ sortColumn === 'ping_ms' ? (sortOrder === 'asc' ? '↑' : '↓') : '' }}</th><th>IPv4</th><th>IPv6</th><th>操作</th>
                </tr></thead>
                <tbody>
                  <tr v-for="(tracker, index) in paginatedData" :key="tracker.url">
                    <td>{{ pageSize === 'all' ? index + 1 : (currentPage - 1) * Number(pageSize) + index + 1 }}</td>
                    <td class="tracker-url">{{ tracker.url }}</td>
                    <td><span class="badge" :class="tracker.status === 'ALIVE' ? 'bg-success' : tracker.status === 'DEAD' ? 'bg-danger' : 'bg-secondary'">{{ tracker.status }}</span></td>
                    <td>{{ tracker.protocol.toUpperCase() }}</td><td>{{ tracker.ping_ms ?? '—' }}</td>
                    <td>{{ tracker.supports_ipv4 === true ? '✓' : tracker.supports_ipv4 === false ? '—' : '未知' }}</td>
                    <td>{{ tracker.supports_ipv6 === true ? '✓' : tracker.supports_ipv6 === false ? '—' : '未知' }}</td>
                    <td><button class="btn btn-sm btn-outline-secondary" @click="copyText(tracker.url)">{{ copied === tracker.url ? '已复制' : '复制' }}</button></td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mt-3">
              <span class="small text-muted">显示 {{ paginatedData.length }} / {{ sortedData.length }} 条</span>
              <nav v-if="totalPages > 1" aria-label="分页"><ul class="pagination pagination-sm mb-0">
                <li class="page-item" :class="{ disabled: currentPage === 1 }"><button class="page-link" :disabled="currentPage === 1" @click="goToPage(currentPage - 1)">上一页</button></li>
                <li class="page-item active"><span class="page-link">{{ currentPage }} / {{ totalPages }}</span></li>
                <li class="page-item" :class="{ disabled: currentPage === totalPages }"><button class="page-link" :disabled="currentPage === totalPages" @click="goToPage(currentPage + 1)">下一页</button></li>
              </ul></nav>
            </div>
          </div>
        </div>
      </section>
    </main>

    <button class="back-to-top" type="button" aria-label="回到顶部" @click="scrollToTop">↑</button>
    <footer class="container text-center small text-muted py-4">Tracker List · 数据由自动检测流程生成 · <a href="https://github.com/lighting9999/tracker-project">GitHub</a></footer>
  </div>
</template>

<style>
@import './style.css';
</style>
