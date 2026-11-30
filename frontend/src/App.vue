<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
const { t, locale } = useI18n()
const trackers=ref([]), meta=ref({}), loading=ref(true), error=ref(''), copied=ref('')
const query=ref(''), status=ref('all'), protocol=ref('all'), ipv6=ref('all'), pageSize=ref('25'), page=ref(1)
const sortKey=ref('url'), sortDirection=ref('asc'), theme=ref('dark')
function pick(o,...keys){for(const k of keys)if(o&&o[k]!==undefined&&o[k]!==null)return o[k];return undefined}
function count(v,fallback=0){const n=Number(v);return Number.isFinite(n)?n:fallback}
function normalize(row){
 const url=String(pick(row,'Url','url')??'').trim(), proto=String(pick(row,'Protocol','protocol')??url.split(':',1)[0]).toLowerCase(), ping=pick(row,'PingMs','PingMS','ping_ms','pingMs')
 return {url,protocol:proto,status:String(pick(row,'Status','status')??'UNKNOWN').toUpperCase(),ping_ms:ping==null||ping===''||!Number.isFinite(Number(ping))?null:Number(ping),supports_ipv4:pick(row,'SupportsIPv4','supports_ipv4','supportsIPv4'),supports_ipv6:pick(row,'SupportsIPv6','supports_ipv6','supportsIPv6')}
}
const filtered=computed(()=>trackers.value.filter(x=>{
 const q=query.value.trim().toLowerCase()
 if(q&&!x.url.toLowerCase().includes(q))return false
 if(status.value!=='all'&&x.status!==status.value)return false
 if(protocol.value!=='all'&&(protocol.value==='ws'? !['ws','wss'].includes(x.protocol):x.protocol!==protocol.value))return false
 if(ipv6.value==='yes'&&x.supports_ipv6!==true)return false
 if(ipv6.value==='no'&&x.supports_ipv6!==false)return false
 return true
}))
const sorted=computed(()=>[...filtered.value].sort((a,b)=>{
 const l=a[sortKey.value],r=b[sortKey.value];let n=0
 if(l==null&&r!=null)n=1;else if(r==null&&l!=null)n=-1;else if(l<r)n=-1;else if(l>r)n=1
 return sortDirection.value==='asc'?n:-n
}))
const totalPages=computed(()=>pageSize.value==='all'?1:Math.max(1,Math.ceil(sorted.value.length/Number(pageSize.value))))
const visible=computed(()=>pageSize.value==='all'?sorted.value:sorted.value.slice((page.value-1)*Number(pageSize.value),page.value*Number(pageSize.value)))
const stats=computed(()=>{
 const rows=trackers.value,protocolsMeta=pick(meta.value,'Protocols','protocols')??{}
 const total=count(pick(meta.value,'Total','total'),rows.length)
 const alive=count(pick(meta.value,'AliveCount','aliveCount','Alive','alive'),rows.filter(x=>x.status==='ALIVE').length)
 const dead=count(pick(meta.value,'DeadCount','deadCount','Dead','dead'),rows.filter(x=>x.status==='DEAD').length)
 const invalid=count(pick(meta.value,'InvalidCount','invalidCount','Invalid','invalid'),rows.filter(x=>x.status==='INVALID').length)
 const protocolCount=(keys,schemes)=>{const v=pick(protocolsMeta,...keys);return v===undefined?rows.filter(x=>schemes.includes(x.protocol)).length:count(v)}
 const ipv6Alive=rows.filter(x=>x.status==='ALIVE'&&x.supports_ipv6===true).length
 const uptime=pick(meta.value,'UptimePct','uptimePct','uptime_pct')
 return {total,alive,dead,invalid,ipv6Alive,ipv6Pct:alive?ipv6Alive/alive*100:0,uptime:uptime==null?(total?alive/total*100:0):count(uptime),protocols:[
  ['HTTP',protocolCount(['Http','http'],['http'])],['HTTPS',protocolCount(['Https','https'],['https'])],
  ['UDP',protocolCount(['Udp','udp'],['udp'])],['WS / WSS',protocolCount(['Wss','wss','Ws','ws'],['ws','wss'])],
  ['WebRTC',protocolCount(['WebRtc','WebRTC','webrtc'],['webrtc'])],['I2P',protocolCount(['I2P','i2p'],['i2p'])],
  ['DNS',protocolCount(['Dns','dns'],['dns'])]
 ]}
})
const updatedAt=computed(()=>pick(meta.value,'GeneratedAt','generatedAt','UpdatedAt','updatedAt')??'')
function fileUrl(file){return new URL('/'+file,window.location.origin).href}
async function copy(value){try{await navigator.clipboard.writeText(value);copied.value=value;window.setTimeout(()=>{if(copied.value===value)copied.value=''},1600)}catch{error.value=t('copy_error')}}
function sortBy(key){if(sortKey.value===key)sortDirection.value=sortDirection.value==='asc'?'desc':'asc';else{sortKey.value=key;sortDirection.value='asc'}}
function changeLanguage(next){locale.value=next;try{localStorage.setItem('lang',next)}catch{};const path=next==='en'?'/en':'/';if(window.location.pathname!==path)window.history.pushState({},'',path);document.documentElement.lang=next==='zh'?'zh-CN':'en';document.title=t('page_title')}
function applyTheme(next){theme.value=next;document.documentElement.dataset.bsTheme=next;try{localStorage.setItem('theme',next)}catch{}}
async function loadData(){
 loading.value=true;error.value=''
 try{
  const response=await fetch('/trackers.json',{cache:'no-store'});if(!response.ok)throw new Error('HTTP '+response.status)
  const json=await response.json()
  const rows=Array.isArray(json)?json:pick(json,'Trackers','trackers')??pick(json?.data,'Trackers','trackers')
  if(!Array.isArray(rows))throw new Error('Trackers array is missing')
  meta.value=json;trackers.value=rows.map(normalize).filter(x=>x.url);page.value=1
 }catch(e){error.value=t('load_error',{message:e?.message??String(e)})}finally{loading.value=false}
}
watch([query,status,protocol,ipv6,pageSize],()=>{page.value=1})
onMounted(()=>{
 let lang=window.location.pathname.replace(/\/+$/,'')==='/en'?'en':''
 try{theme.value=localStorage.getItem('theme')||'dark';if(!lang)lang=localStorage.getItem('lang')||''}catch{}
 if(!lang)lang=navigator.language?.toLowerCase().startsWith('zh')?'zh':'en'
 locale.value=lang==='zh'?'zh':'en';applyTheme(theme.value);document.documentElement.lang=locale.value==='zh'?'zh-CN':'en';document.title=t('page_title');loadData()
})
</script>
<template>
<div class="app-shell">
<header class="topbar"><a class="brand" href="/"><span class="brand-mark">T</span>Tracker List</a><div class="topbar-actions"><a class="github-link" href="https://github.com/lighting9999/tracker-project" target="_blank" rel="noreferrer">GitHub ↗</a><button class="icon-button" @click="changeLanguage(locale==='en'?'zh':'en')">{{locale==='en'?'中文':'EN'}}</button><button class="icon-button" @click="applyTheme(theme==='dark'?'light':'dark')" :aria-label="t('toggle_theme')">{{theme==='dark'?'☀':'☾'}}</button></div></header>
<main class="page-container">
<section class="hero"><div class="eyebrow"><i class="live-dot"></i>{{t('eyebrow')}}</div><h1>{{t('title')}}</h1><p>{{t('subtitle')}}</p><div class="uptime"><div class="uptime-ring" :style="{'--progress':Math.min(100,Math.max(0,stats.uptime))+'%'}"><div class="uptime-inner"><strong>{{stats.uptime.toFixed(1)}}<small>%</small></strong><span>{{t('uptime')}}</span></div></div></div></section>
<div v-if="error" class="error-banner" role="alert"><span>{{error}}</span><button @click="loadData">{{t('retry')}}</button></div>
<section class="section"><div class="section-heading"><div><span class="section-kicker">01 / OVERVIEW</span><h2>{{t('summary')}}</h2></div><button class="secondary-button" @click="loadData" :disabled="loading">{{loading?t('loading'):t('refresh')}}</button></div><div v-if="loading" class="loading-panel">{{t('loading')}}</div><div v-else class="stats-grid">
<article class="metric-card"><span>{{t('total')}}</span><strong>{{stats.total.toLocaleString()}}</strong><small>{{t('checked')}}</small></article><article class="metric-card"><span>{{t('alive')}}</span><strong class="positive">{{stats.alive.toLocaleString()}}</strong><small>{{t('reachable')}}</small></article><article class="metric-card"><span>{{t('dead')}}</span><strong class="negative">{{stats.dead.toLocaleString()}}</strong><small>{{t('unreachable')}}</small></article><article class="metric-card"><span>{{t('invalid')}}</span><strong class="muted-number">{{stats.invalid.toLocaleString()}}</strong><small>{{t('invalid_desc')}}</small></article></div></section>
<section class="section"><div class="section-heading"><div><span class="section-kicker">02 / NETWORK</span><h2>{{t('protocols')}}</h2></div></div><div class="protocol-grid"><article v-for="item in stats.protocols" :key="item[0]" class="protocol-card"><span>{{item[0]}}</span><strong>{{item[1].toLocaleString()}}</strong><small>{{stats.total?(item[1]/stats.total*100).toFixed(1):'0.0'}}%</small></article></div><div class="ipv6-card"><div><span>{{t('ipv6_support')}}</span><strong>{{stats.ipv6Alive.toLocaleString()}} <small>/ {{stats.alive.toLocaleString()}}</small></strong></div><span class="ipv6-percent">{{stats.ipv6Pct.toFixed(1)}}%</span><div class="progress-track"><span :style="{width:stats.ipv6Pct+'%'}"></span></div></div></section>
<section class="section"><div class="section-heading"><div><span class="section-kicker">03 / EXPORT</span><h2>{{t('downloads')}}</h2></div></div><div class="download-grid">
<article class="download-card"><div class="file-icon">TXT</div><div class="download-copy"><strong>{{t('best_list')}}</strong><span>{{t('best_desc')}}</span></div><a class="primary-button" href="/trackers_best.txt" download>{{t('download')}}</a><button class="copy-button" @click="copy(fileUrl('trackers_best.txt'))">{{copied===fileUrl('trackers_best.txt')?t('copied'):t('copy')}}</button></article>
<article class="download-card"><div class="file-icon json">JSON</div><div class="download-copy"><strong>{{t('full_data')}}</strong><span>{{t('full_desc')}}</span></div><a class="primary-button" href="/trackers.json" download>{{t('download')}}</a><button class="copy-button" @click="copy(fileUrl('trackers.json'))">{{copied===fileUrl('trackers.json')?t('copied'):t('copy')}}</button></article></div></section>
<section class="section"><div class="section-heading"><div><span class="section-kicker">04 / DIRECTORY</span><h2>{{t('details')}}</h2><p class="section-description">{{t('matching',{count:sorted.length.toLocaleString()})}}</p></div></div><div class="directory-card">
<div class="filters"><label class="search-field"><span>{{t('search')}}</span><input v-model="query" type="search" :placeholder="t('search_placeholder')"></label><label><span>{{t('status')}}</span><select v-model="status"><option value="all">{{t('all')}}</option><option value="ALIVE">{{t('alive')}}</option><option value="DEAD">{{t('dead')}}</option><option value="INVALID">{{t('invalid')}}</option></select></label><label><span>{{t('protocol')}}</span><select v-model="protocol"><option value="all">{{t('all')}}</option><option value="http">HTTP</option><option value="https">HTTPS</option><option value="udp">UDP</option><option value="ws">WS / WSS</option><option value="webrtc">WebRTC</option><option value="i2p">I2P</option><option value="dns">DNS</option></select></label><label><span>IPv6</span><select v-model="ipv6"><option value="all">{{t('all')}}</option><option value="yes">{{t('supported')}}</option><option value="no">{{t('not_supported')}}</option></select></label><label><span>{{t('per_page')}}</span><select v-model="pageSize"><option value="25">25</option><option value="50">50</option><option value="100">100</option><option value="all">{{t('all_rows')}}</option></select></label></div>
<div v-if="!loading&&!sorted.length" class="empty-state">{{t('empty')}}</div><div v-else class="table-wrap"><table><thead><tr><th>#</th><th><button @click="sortBy('url')">{{t('url')}} {{sortKey==='url'?(sortDirection==='asc'?'↑':'↓'):'↕'}}</button></th><th><button @click="sortBy('status')">{{t('status')}} {{sortKey==='status'?(sortDirection==='asc'?'↑':'↓'):'↕'}}</button></th><th><button @click="sortBy('protocol')">{{t('protocol')}} {{sortKey==='protocol'?(sortDirection==='asc'?'↑':'↓'):'↕'}}</button></th><th><button @click="sortBy('ping_ms')">Ping (ms) {{sortKey==='ping_ms'?(sortDirection==='asc'?'↑':'↓'):'↕'}}</button></th><th>IPv4</th><th>IPv6</th><th>{{t('actions')}}</th></tr></thead><tbody><tr v-for="(item,index) in visible" :key="item.url"><td class="row-number">{{pageSize==='all'?index+1:(page-1)*Number(pageSize)+index+1}}</td><td class="tracker-url" :title="item.url">{{item.url}}</td><td><span class="status-pill" :class="item.status.toLowerCase()">{{item.status}}</span></td><td><span class="protocol-tag">{{item.protocol.toUpperCase()}}</span></td><td class="ping-value">{{item.ping_ms==null?'—':item.ping_ms}}</td><td>{{item.supports_ipv4===true?'✓':item.supports_ipv4===false?'—':'?'}}</td><td>{{item.supports_ipv6===true?'✓':item.supports_ipv6===false?'—':'?'}}</td><td><button class="row-copy" @click="copy(item.url)">{{copied===item.url?t('copied'):t('copy')}}</button></td></tr></tbody></table></div>
<div class="table-footer"><span>{{t('showing',{shown:visible.length,total:sorted.length})}}</span><div v-if="totalPages>1" class="pagination"><button :disabled="page===1" @click="page--">{{t('previous')}}</button><span>{{page}} / {{totalPages}}</span><button :disabled="page===totalPages" @click="page++">{{t('next')}}</button></div></div></div></section>
<footer class="footer"><span>Tracker List</span><span>{{updatedAt?t('updated',{date:updatedAt}):t('footer')}}</span><a href="https://github.com/lighting9999/tracker-project" target="_blank" rel="noreferrer">GitHub ↗</a></footer>
</main></div>
</template>
<style>@import './style.css';</style>