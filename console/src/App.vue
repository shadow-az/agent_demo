<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import {
  ArrowLeft, ArrowRight, Box, CircleCheck, Connection, DataLine, Document, Download, Filter,
  Grid, House, Minus, Monitor, Refresh, Search, User, Warning,
} from '@element-plus/icons-vue'
import ContextTable from './ContextTable.vue'
import LeadPackDialog from './LeadPackDialog.vue'

const sources = [
  { value: '', label: '全部来源' },
  { value: 'live', label: '现场 TCP' },
  { value: 'replay', label: '样例回放' },
]
const states = [
  { value: 'alert', label: '预警', icon: Warning, color: 'alert' },
  { value: 'review', label: '待研判', icon: Search, color: 'review' },
  { value: 'normal', label: '普通', icon: Connection, color: 'normal' },
]
const environments = [
  { value: '', label: '全部环境' },
  { value: 'demo', label: '演示' },
  { value: 'unknown', label: '历史未知' },
]
const captureModes = [
  { value: '', label: '全部采集模式' },
  { value: 'full', label: '全机出站' },
  { value: 'targeted', label: '固定目标' },
]
const peerScopes = [
  { value: '', label: '全部范围' },
  { value: 'loopback', label: '回环' },
  { value: 'private_link_local', label: '私有或链路本地' },
  { value: 'other', label: '其他地址' },
]
const observationKinds = [
  { value: 'tcp', label: 'TCP 连接' },
  { value: 'dns', label: 'DNS 查询', search: '域名', placeholder: '例如 example.org' },
  { value: 'udp_endpoint', label: 'UDP 本地端点', search: '本地 IP 或端口', placeholder: '例如 5353 或 127.0.0.1' },
  { value: 'asset', label: '资产快照', search: '资产关键词', placeholder: '例如软件名、进程名或用户名' },
]
const contextChoices = {
  dns: {
    question: '这次域名查询拿到 IP 了吗？',
    help: '这里记录 Windows 查过哪些域名。要确认是否连上目的地址，可以去看 TCP 连接。',
    choices: [
      { value: '', label: '全部查询', note: '浏览所有域名查询', icon: Search },
      { value: 'answered', label: '拿到 IP', note: '查询成功并采集到 IP', icon: CircleCheck },
      { value: 'no_ip', label: '成功但没有 IP', note: '查询成功，采集结果中没有 IP', icon: Minus },
      { value: 'failed', label: '查询失败', note: '域名不存在、参数无效等', icon: Warning },
    ],
  },
  udp_endpoint: {
    question: '这个 UDP 端口绑定在什么地址上？',
    help: '这里记录程序在本机占用的端口。对端和实际收发情况需要结合其他记录。',
    choices: [
      { value: '', label: '全部端口', note: '浏览所有本地绑定记录', icon: Connection },
      { value: 'any_address', label: '任意本机地址', note: '绑定到 0.0.0.0 或 :: 等通配地址', icon: Grid },
      { value: 'loopback', label: '本机回环地址', note: '例如 127.0.0.1 和 ::1', icon: House },
      { value: 'specific', label: '指定本机地址', note: '绑定到一个具体的本机 IP', icon: Monitor },
    ],
  },
  asset: {
    question: '这台电脑盘点到了什么？',
    help: '每条记录代表一次采样中的一个项目。采样时间和应用启动或账号登录的时间分别显示。',
    choices: [
      { value: 'process', label: '运行进程', note: '采样时正在运行的程序', icon: Monitor },
      { value: 'login', label: '登录会话', note: '系统当时记录的账号会话', icon: User },
      { value: 'device', label: 'USB 设备', note: '系统 USB 驱动关联的设备', icon: Connection },
      { value: 'software', label: '已安装软件', note: '系统安装清单中的软件', icon: Box },
    ],
  },
}
const urlParams = new URLSearchParams(window.location.search)
const fullView = urlParams.get('capture_mode') === 'full'
const initialKind = observationKinds.find(item => item.value === urlParams.get('tab'))?.value ?? 'tcp'
const activeKind = ref(initialKind)
const observation = computed(() => observationKinds.find(item => item.value === activeKind.value))
const contextView = computed(() => fullView && activeKind.value !== 'tcp')
const contextChoice = computed(() => contextChoices[activeKind.value])
const contextGroup = ref(contextChoices[initialKind]?.choices[0].value ?? '')
const advancedContext = ref(false)
const keyword = ref('')
const pid = ref('')
const events = ref([])
const counts = ref(null)
const source = ref('')
const captureMode = ref(!fullView && urlParams.get('mode') === 'full' ? 'full' : '')
const eventID = ref(!fullView ? (urlParams.get('event_id') ?? '') : '')
const destinationIP = ref('')
const destinationPort = ref('')
const status = ref('')
const host = ref('')
const today = new Date()
const firstDay = new Date(Date.UTC(today.getUTCFullYear(), 3 * Math.floor(today.getUTCMonth() / 3), 1))
const linkedDay = /^\d{4}-\d{2}-\d{2}$/.test(urlParams.get('day') ?? '') ? urlParams.get('day') : ''
const fromDate = ref(linkedDay || localParts(firstDay)[0])
const toDate = ref(linkedDay || localParts(today)[0])
const dateBasis = ref('local')
const environment = ref('')
const peerScope = ref('')
const applied = ref({ host: '', from: fromDate.value, to: toDate.value, dateBasis: 'local', pid: '', keyword: '', eventID: eventID.value })
const page = ref(1)
let pageCursors = ['']
let nextCursor = ''
const hasMore = ref(false)
const loading = ref(true)
const problem = ref('')
const lastUpdated = ref(null)
const drawer = ref(false)
const detail = ref(null)
const detailBusy = ref(false)
const detailError = ref('')
const evidence = ref(null)
const evidenceBusy = ref(false)
const leadOpen = ref(false)
const leadLookup = ref(false)
const leadRows = ref([])
const leadFilters = ref({})
const leadIDs = computed(() => new Set(leadRows.value.map(row => row.event_id)))
const reviewLabels = { risk: '确认有风险', trusted: '确认可信', uncertain: '证据不足' }
const policyLabels = { allowlist: '白名单', denylist: '黑名单', risk_library: '风险样本库' }
const reviewEditor = ref(false)
const reviewVerdict = ref('')
const reviewNote = ref('')
const reviewBusy = ref(false)
const libraryBusy = ref(false)
const libraryNotice = ref(null)
const exportOpen = ref(false)
const exportMode = ref('report')
const exportBusy = ref(false)
const exportNotice = ref(null)
const auditOpen = ref(false)
const audit = ref(null)
const auditBusy = ref(false)
const auditError = ref('')
const accessOpen = ref(false)
const accessEntries = ref([])
const accessError = ref('')
const accessBusy = ref(false)
let accessRequest
const now = new Date()
const reportYear = ref(now.getUTCFullYear())
const reportQuarter = ref(Math.floor(now.getUTCMonth() / 3) + 1)
const csvFrom = ref(new Date(Date.UTC(reportYear.value, (reportQuarter.value - 1) * 3, 1)).toISOString().slice(0, 10))
const csvTo = ref(now.toISOString().slice(0, 10))
const exportSource = ref('')
const exportEnvironment = ref('')
const exportCaptureMode = ref('')
const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone
const total = computed(() => counts.value ? Object.values(counts.value).reduce((sum, count) => sum + count, 0) : null)
let request
let detailRequest
let timer

async function api(path, options) {
  const response = await fetch(path, options)
  const data = await response.json()
  if (!response.ok) throw new Error(data.error || '请求处理失败')
  return data
}

function dayBoundary(value, offset, basis) {
  const [year, month, day] = value.split('-').map(Number)
  const midnight = new Date(0)
  if (basis === 'utc') {
    midnight.setUTCFullYear(year, month - 1, day + offset)
  } else {
    midnight.setHours(0, 0, 0, 0)
    midnight.setFullYear(year, month - 1, day + offset)
  }
  return midnight.toISOString()
}

function queryParams() {
  const query = new URLSearchParams()
  const { host: hostID, from, to, dateBasis: basis, pid: processId, keyword: term, eventID: id,
    destinationIP: peerIP, destinationPort: peerPort } = applied.value
  if (hostID) query.set('host_id', hostID)
  if (from) query.set('from', dayBoundary(from, 0, basis))
  if (to) query.set('to', dayBoundary(to, 1, basis))
  if (processId) query.set('pid', processId)
  if (contextView.value) {
    query.set('kind', activeKind.value)
    if (term) query.set('q', term)
    if (contextGroup.value) query.set(activeKind.value === 'asset' ? 'asset_category' : 'group', contextGroup.value)
  } else {
    query.set('pagination', 'cursor')
    if (peerIP) query.set('destination_ip', peerIP)
    if (peerPort) query.set('destination_port', peerPort)
    if (fullView) query.set('capture_mode', 'full')
    else {
      query.set('view', 'risk')
      if (captureMode.value) query.set('capture_mode', captureMode.value)
      if (id) query.set('event_id', id)
    }
    if (fullView && peerScope.value) query.set('peer_scope', peerScope.value)
    if (source.value) query.set('source', source.value)
    if (environment.value) query.set('environment', environment.value)
  }
  return query
}

async function refresh(quiet = false) {
  if (quiet && request) return
  request?.abort()
  const controller = new AbortController()
  request = controller
  if (!quiet) loading.value = true
  try {
    const query = queryParams()
    const listQuery = new URLSearchParams(query)
    if (pageCursors[page.value - 1]) listQuery.set('cursor', pageCursors[page.value - 1])
    if (status.value) listQuery.set('status', status.value)
    const [list, totals] = contextView.value
      ? [await api('/v1/context?' + listQuery, { signal: controller.signal }), null]
      : await Promise.all([
          api('/v1/events?' + listQuery, { signal: controller.signal }),
          api('/v1/events/summary?' + query, { signal: controller.signal }),
        ])
    if (controller.signal.aborted) return
    events.value = list.events ?? []
    nextCursor = list.next_cursor
    hasMore.value = list.has_more ?? Boolean(nextCursor)
    counts.value = totals
    lastUpdated.value = new Date()
    problem.value = ''
  } catch (error) {
    if (!controller.signal.aborted) {
      problem.value = error.message
      events.value = []
      counts.value = null
      hasMore.value = false
    }
  } finally {
    if (request === controller) {
      request = undefined
      loading.value = false
    }
  }
}

function refreshFirstPage() {
  page.value = 1
  pageCursors = ['']
  nextCursor = ''
  hasMore.value = false
  leadRows.value = []
  events.value = []
  refresh()
}

function applyFilters() {
  applied.value = {
    host: host.value.trim(), from: fromDate.value, to: toDate.value, dateBasis: dateBasis.value,
    pid: pid.value.trim(), keyword: keyword.value.trim(),
    eventID: eventID.value.trim().toUpperCase(),
    destinationIP: destinationIP.value.trim(), destinationPort: destinationPort.value.trim(),
  }
  refreshFirstPage()
}

function selectObservation(kind) {
  if (activeKind.value === kind) return
  activeKind.value = kind
  keyword.value = ''
  pid.value = ''
  contextGroup.value = contextChoices[kind]?.choices[0].value ?? ''
  problem.value = ''
  lastUpdated.value = null
  applied.value = { ...applied.value, pid: '', keyword: '' }
  const url = new URL(window.location.href)
  url.searchParams.set('tab', kind)
  window.history.replaceState(null, '', url)
  refreshFirstPage()
}

function selectContextGroup(group) {
  if (contextGroup.value === group) return
  contextGroup.value = group
  applyFilters()
}

function moveTab(event, index) {
  const count = observationKinds.length
  const target = {
    ArrowLeft: (index - 1 + count) % count,
    ArrowRight: (index + 1) % count,
    Home: 0,
    End: count - 1,
  }[event.key]
  if (target === undefined) return
  event.preventDefault()
  const kind = observationKinds[target].value
  selectObservation(kind)
  nextTick(() => document.getElementById('tab-' + kind)?.focus())
}

function filterToday() {
  const now = new Date()
  const day = dateBasis.value === 'utc' ? now.toISOString().slice(0, 10) : localParts(now)[0]
  fromDate.value = day
  toDate.value = day
  applyFilters()
}

function filterHost(hostID) {
  host.value = hostID
  if (contextView.value) advancedContext.value = true
  applyFilters()
}

function shortHost(hostID) {
  return hostID.length > 20 ? hostID.slice(0, 10) + '…' + hostID.slice(-4) : hostID
}

function selectSource(value) {
  source.value = value
  applyFilters()
}

function selectStatus(value) {
  status.value = status.value === value ? '' : value
  applyFilters()
}

function turnPage(offset) {
  if (offset > 0) {
    if (!nextCursor) return
    pageCursors[page.value] = nextCursor
  }
  page.value += offset
  refresh()
}

function sourceName(value) {
  return sources.find(item => item.value === value)?.label ?? value
}

function captureModeName(value) {
  return captureModes.find(item => item.value === value)?.label ?? '固定目标'
}

function riskEventLink(row) {
  const query = new URLSearchParams({ mode: 'full', event_id: row.event_id, day: localParts(row.ts_utc)[0] })
  return '/?' + query + '#events'
}

function stateName(value) {
  if (value === 'observed') return '已观测'
  return states.find(item => item.value === value)?.label ?? value
}

function directionName(value) {
  return { inbound: '入站', outbound: '出站' }[value] || '方向未知'
}
const assessmentExclusions = {
  missing_connect: ['缺少出站依据', '这条记录缺少 Windows ETW 的连接建立事件。连接表快照能看到连接，但无法单独确定是哪一端发起的。'],
  inbound: ['入站连接', 'Windows ETW 记录到本机接受了连接。全机规则当前只判定由本机发起的 TCP 连接。'],
  loopback: ['回环连接', '这条连接在本机内部回环。它留在终端观测，全机外联判定排除了回环地址。'],
  same_address: ['本端和对端 IP 相同', '两端 IP 相同，属于全机外联判定排除的地址范围。'],
  address_scope: ['地址范围未纳入', '全机规则判定要求两端都是有效的单播地址，并排除链路本地、未指定等地址。'],
  historical: ['历史记录未补判', '这条记录已有出站依据，目前仍保留升级前的观测状态。系统上线时没有批量补判这类历史记录。'],
}
function channelName(row) {
  const etw = row.tcp?.opened_at || row.tcp?.closed_at
  if (!etw) return 'TCP 连接表快照'
  return row.tcp.snapshot ? 'ETW 与 TCP 连接表快照' : 'ETW'
}

function peerScopeName(value) {
  return peerScopes.find(item => item.value === value)?.label ?? value
}

function environmentName(value) {
  return environments.find(item => item.value === value)?.label ?? '历史未知'
}

function processName(path) {
  return path?.split(/[\\/]/).pop() || '进程路径不可用'
}

function endpoint(ip, port, scope) {
  return (ip.includes(':') ? '[' + ip + (scope ? '%' + scope : '') + ']' : ip) + ':' + port
}

function localParts(value) {
  const timestamp = new Date(value)
  const twoDigits = number => String(number).padStart(2, '0')
  return [
    [timestamp.getFullYear(), twoDigits(timestamp.getMonth() + 1), twoDigits(timestamp.getDate())].join('-'),
    [timestamp.getHours(), timestamp.getMinutes(), timestamp.getSeconds()].map(twoDigits).join(':'),
  ]
}

async function showEvent(row) {
  detailRequest?.abort()
  const controller = new AbortController()
  detailRequest = controller
  drawer.value = true
  detail.value = row
  detailBusy.value = true
  detailError.value = ''
  evidence.value = null
  reviewEditor.value = false
  try {
    const record = await api('/v1/events/' + row.event_id, { signal: controller.signal })
    if (!controller.signal.aborted) detail.value = record
  } catch (error) {
    if (!controller.signal.aborted) detailError.value = error.message
  } finally {
    if (detailRequest === controller) {
      detailRequest = undefined
      detailBusy.value = false
    }
  }
}

async function createEvidence() {
  const eventID = detail.value.event_id
  evidenceBusy.value = true
  try {
    const result = await api('/v1/events/' + eventID + '/evidence', { method: 'POST' })
    if (detail.value?.event_id === eventID) evidence.value = result
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    evidenceBusy.value = false
  }
}

function toggleLeadRow(row) {
  if (leadIDs.value.has(row.event_id)) {
    leadRows.value = leadRows.value.filter(item => item.event_id !== row.event_id)
  } else if (leadRows.value.length < 50) {
    leadRows.value = [...leadRows.value, row]
  } else {
    ElMessage.warning('一个线索包最多选择 50 条连接')
  }
}

function openLeadPacks() {
  const query = queryParams()
  query.delete('pagination')
  if (status.value) query.set('status', status.value)
  leadFilters.value = Object.fromEntries(query)
  leadLookup.value = false
  leadOpen.value = true
}

function openLeadLookup() {
  leadLookup.value = true
  leadOpen.value = true
}

async function copyHash() {
  try {
    await navigator.clipboard.writeText(evidence.value.sha256)
    ElMessage.success('已复制 SHA-256')
  } catch {
    ElMessage.error('剪贴板不可用，可选中摘要手动复制')
  }
}

function openReview() {
  reviewVerdict.value = detail.value.review?.verdict ?? ''
  reviewNote.value = detail.value.review?.note ?? ''
  reviewEditor.value = true
}

async function saveEventReview() {
  const record = detail.value
  reviewBusy.value = true
  try {
    const review = await api('/v1/events/' + record.event_id + '/review', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ verdict: reviewVerdict.value, note: reviewNote.value.trim(), previous_revision: record.review?.revision ?? 0 }),
    })
    if (detail.value?.event_id === record.event_id) {
      detail.value = { ...detail.value, review }
      reviewEditor.value = false
    }
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    reviewBusy.value = false
  }
}

async function exportRiskLibrary() {
  libraryBusy.value = true
  try {
    const result = await api('/v1/risk-library/exports', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
    })
    libraryNotice.value = result
    downloadArtifact(result.download_url)
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    libraryBusy.value = false
  }
}

function openExport(mode) {
  exportMode.value = mode
  exportSource.value = source.value
  exportEnvironment.value = environment.value
  exportCaptureMode.value = captureMode.value
  exportOpen.value = true
}

function downloadArtifact(url) {
  const link = document.createElement('a')
  link.href = url
  link.download = ''
  document.body.append(link)
  link.click()
  link.remove()
}

async function createExport() {
  exportBusy.value = true
  try {
    const body = { source: exportSource.value, environment: exportEnvironment.value, capture_mode: exportCaptureMode.value }
    const isReport = exportMode.value === 'report'
    if (isReport) body.quarter = reportYear.value + '-Q' + reportQuarter.value
    else Object.assign(body, { from_date: csvFrom.value, to_date: csvTo.value })
    const run = await api(isReport ? '/v1/reports' : '/v1/products/outbound-risk-daily/exports', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })
    exportNotice.value = run
    downloadArtifact(run.download_url)
    exportOpen.value = false
  } catch (error) {
    ElMessage.error(error.message)
  } finally {
    exportBusy.value = false
  }
}

function productName(code) {
  return code === 'quarterly-report' ? '季度报告' : '终端外联风险 CSV'
}

async function showAudit(id) {
  auditOpen.value = true
  auditBusy.value = true
  auditError.value = ''
  audit.value = null
  try {
    audit.value = await api('/v1/exports/' + id)
  } catch (error) {
    auditError.value = error.message
  } finally {
    auditBusy.value = false
  }
}

async function reproduceExport() {
  auditBusy.value = true
  auditError.value = ''
  try {
    const run = await api('/v1/exports/' + audit.value.export_id + '/reproduce', { method: 'POST' })
    audit.value = run
    exportNotice.value = run
    downloadArtifact(run.download_url)
  } catch (error) {
    auditError.value = error.message
  } finally {
    auditBusy.value = false
  }
}

async function showAccess(id) {
  accessRequest?.abort()
  const controller = new AbortController()
  accessRequest = controller
  accessOpen.value = true
  accessBusy.value = true
  accessEntries.value = []
  accessError.value = ''
  try {
    const history = await api('/v1/artifacts/' + id + '/access', { signal: controller.signal })
    if (!controller.signal.aborted) accessEntries.value = history.entries
  } catch (error) {
    if (!controller.signal.aborted) accessError.value = error.message
  } finally {
    if (!controller.signal.aborted) accessBusy.value = false
  }
}

onMounted(() => {
  refresh()
  timer = window.setInterval(() => refresh(true), 5000)
})
onUnmounted(() => {
  window.clearInterval(timer)
  request?.abort()
  detailRequest?.abort()
  accessRequest?.abort()
})
</script>

<template>
  <div class="shell">
    <aside class="rail">
      <div class="rail-brand">
        <span class="brand-icon"><Monitor /></span>
        <strong>终端外联感知</strong>
      </div>
      <nav aria-label="主导航">
        <a class="rail-link" :class="{ active: !fullView }" href="/#events" :aria-current="!fullView ? 'page' : undefined"><Connection />连接事件</a>
        <a class="rail-link" :class="{ active: fullView }" href="/?capture_mode=full#events" :aria-current="fullView ? 'page' : undefined"><Monitor />终端观测</a>
        <button class="rail-link rail-report" type="button" @click="openExport('report')"><Document />季度报告</button>
      </nav>
      <div class="rail-footer"><span class="local-dot"></span> 单机 Demo</div>
    </aside>

    <main id="events" class="workspace">
      <header class="page-heading">
        <div>
          <h1>{{ fullView ? '终端观测' : '外联事件' }}</h1>
          <p>{{ fullView ? '按主机和时间查询网络活动与资产' : '查看 Windows TCP 连接、规则判定与取证记录' }}</p>
        </div>
        <div v-if="!fullView" class="page-actions">
          <el-button :icon="Document" @click="openExport('report')">导出季度报告</el-button>
          <el-button :icon="Download" @click="openExport('csv')">导出风险 CSV</el-button>
          <el-button type="primary" :icon="Download" :loading="libraryBusy" @click="exportRiskLibrary">导出风险样本库</el-button>
        </div>
      </header>

      <div v-if="exportNotice" class="export-notice">
        <p role="status">{{ productName(exportNotice.product_code) }}已就绪，统计 {{ exportNotice.event_count }} 条事件</p>
        <el-button link type="primary" @click="showAudit(exportNotice.export_id)">查看交付记录</el-button>
      </div>
      <div v-if="libraryNotice" class="export-notice">
        <p role="status">风险样本库已就绪，{{ libraryNotice.sample_count }} 条已确认风险，{{ libraryNotice.matchable_count }} 条可用于匹配<template v-if="libraryNotice.revoked_count">，{{ libraryNotice.revoked_count }} 条已撤销</template></p>
        <a class="el-button is-link el-button--primary" :href="libraryNotice.download_url">再次下载</a>
        <el-button link type="primary" @click="showAccess(libraryNotice.id)">访问记录</el-button>
      </div>

      <section v-if="!fullView" class="metrics" aria-label="当前时间与来源下的事件统计">
        <button class="metric" :class="{ selected: !status }" type="button" @click="status = ''; applyFilters()">
          <span class="metric-icon total"><DataLine /></span>
          <span class="metric-content"><span>事件总数</span><strong>{{ total ?? '—' }}</strong></span>
        </button>
        <button v-for="state in states" :key="state.value" class="metric" :class="{ selected: status === state.value }"
          :aria-pressed="status === state.value" type="button" @click="selectStatus(state.value)">
          <span class="metric-icon" :class="state.color"><component :is="state.icon" /></span>
          <span class="metric-content"><span>{{ state.label }}</span><strong>{{ counts?.[state.value] ?? '—' }}</strong></span>
        </button>
      </section>

      <section class="event-panel" aria-labelledby="list-heading">
        <div v-if="fullView" class="source-tabs observation-tabs" role="tablist" aria-label="观测类型">
          <button v-for="(item, index) in observationKinds" :id="'tab-' + item.value" :key="item.value"
            type="button" role="tab" aria-controls="observation-panel" :aria-selected="activeKind === item.value"
            :tabindex="activeKind === item.value ? 0 : -1" :class="{ chosen: activeKind === item.value }"
            @click="selectObservation(item.value)" @keydown="moveTab($event, index)">{{ item.label }}</button>
        </div>
        <header class="panel-head">
          <div class="panel-title">
            <h2 id="list-heading">{{ fullView ? observation.label : '连接记录' }}</h2>
            <span v-if="fullView && !contextView && total !== null" class="muted">共 {{ total }} 条</span>
            <span v-if="lastUpdated" class="auto-refresh" :class="{ offline: problem }">
              <span></span>{{ problem ? '刷新失败' : '自动刷新' }}
            </span>
          </div>
          <div class="panel-actions">
            <el-button v-if="!contextView" :icon="Search" @click="openLeadLookup">按线索核查</el-button>
            <el-button v-if="!contextView" :icon="Document" @click="openLeadPacks">线索包<template v-if="leadRows.length">（{{ leadRows.length }}）</template></el-button>
            <el-button :icon="Refresh" :loading="loading" @click="refresh()">刷新</el-button>
          </div>
        </header>

        <div v-if="!fullView" class="source-tabs" aria-label="数据来源">
          <button v-for="item in sources" :key="item.value" type="button" :aria-pressed="source === item.value"
            :class="{ chosen: source === item.value }" @click="selectSource(item.value)">{{ item.label }}</button>
        </div>

        <section v-if="contextView" class="observation-choices" :aria-label="contextChoice.question">
          <div class="observation-choice-heading">
            <h3>{{ contextChoice.question }}</h3>
            <el-button v-if="activeKind === 'asset'" link type="primary" :aria-pressed="contextGroup === ''" @click="selectContextGroup('')">全部资产</el-button>
          </div>
          <p>{{ contextChoice.help }}</p>
          <div class="observation-choice-grid" role="group" :aria-label="observation.label + '分组'">
            <button v-for="item in contextChoice.choices" :key="item.value" class="observation-choice"
              :class="{ 'is-selected': contextGroup === item.value }" type="button"
              :aria-pressed="contextGroup === item.value" @click="selectContextGroup(item.value)">
              <component :is="item.icon" aria-hidden="true" />
              <span><strong>{{ item.label }}</strong><small>{{ item.note }}</small></span>
            </button>
          </div>
        </section>
        <form class="filters" :class="{ 'observation-filters': fullView, 'context-filters': contextView }" @submit.prevent="applyFilters">
          <label v-if="contextView" class="observation-keyword">{{ observation.search }}
            <el-input v-model="keyword" :aria-label="observation.search" :placeholder="observation.placeholder"
              maxlength="255" clearable @clear="applyFilters" />
          </label>
          <label v-show="!contextView || advancedContext" class="host-filter">主机
            <el-input v-model="host" :prefix-icon="Search" placeholder="输入主机 ID" aria-label="主机" clearable @clear="applyFilters" />
          </label>
          <label v-if="!fullView" class="status-filter">采集模式
            <el-select v-model="captureMode" :empty-values="[null, undefined]" aria-label="事件采集模式" @change="applyFilters">
              <el-option v-for="item in captureModes" :key="item.value" :value="item.value" :label="item.label" />
            </el-select>
          </label>
          <label v-if="!fullView" class="host-filter">事件 ID
            <el-input v-model="eventID" placeholder="输入完整事件 ID" aria-label="事件 ID" maxlength="26" clearable @clear="applyFilters" />
          </label>
          <label v-if="!contextView" class="host-filter">对端 IP
            <el-input v-model="destinationIP" placeholder="输入 IPv4 或 IPv6" aria-label="对端 IP" maxlength="45" clearable @clear="applyFilters" />
          </label>
          <label v-if="!contextView" class="pid-filter">对端端口
            <el-input v-model="destinationPort" placeholder="输入端口" aria-label="对端端口" inputmode="numeric" maxlength="5" clearable @clear="applyFilters" />
          </label>
          <label v-if="!fullView" class="status-filter">状态
            <el-select v-model="status" :empty-values="[null, undefined]" aria-label="状态" @change="applyFilters">
              <el-option label="全部状态" value="" />
              <el-option v-for="state in states" :key="state.value" :label="state.label" :value="state.value" />
            </el-select>
          </label>
          <label v-else-if="!contextView" class="peer-filter">对端范围
            <el-select v-model="peerScope" :empty-values="[null, undefined]" aria-label="对端范围" @change="applyFilters">
              <el-option v-for="item in peerScopes" :key="item.value" :label="item.label" :value="item.value" />
            </el-select>
          </label>
          <label v-if="!contextView" class="status-filter">采集环境
            <el-select v-model="environment" :empty-values="[null, undefined]" aria-label="事件采集环境" @change="applyFilters">
              <el-option v-for="item in environments" :key="item.value" :label="item.label" :value="item.value" />
            </el-select>
          </label>
          <label v-show="!contextView || advancedContext" class="status-filter">日期口径
            <el-select v-model="dateBasis" aria-label="日期口径" @change="applyFilters">
              <el-option label="本地时间" value="local" />
              <el-option label="UTC" value="utc" />
            </el-select>
          </label>
          <fieldset class="dates">
            <legend>日期范围（{{ dateBasis === 'utc' ? 'UTC' : timeZone }}，最多 180 天）</legend>
            <input v-model="fromDate" type="date" aria-label="起始日期" :max="toDate || undefined">
            <span>至</span>
            <input v-model="toDate" type="date" aria-label="结束日期" :min="fromDate || undefined">
          </fieldset>
          <label v-if="fullView" v-show="!contextView || advancedContext" class="pid-filter">进程编号（PID）
            <el-input v-model="pid" aria-label="PID" placeholder="输入编号" inputmode="numeric" maxlength="10" clearable @clear="applyFilters" />
          </label>
          <div class="filter-actions">
            <el-button v-if="fullView" @click="filterToday">今天</el-button>
            <el-button native-type="submit" type="primary" :icon="Filter">筛选</el-button>
            <el-button v-if="contextView" type="primary" link :aria-expanded="advancedContext" @click="advancedContext = !advancedContext">
              {{ advancedContext ? '收起更多筛选' : '更多筛选' }}
            </el-button>
          </div>
          <p v-if="contextView && !advancedContext && (applied.host || applied.pid)" class="context-active-filters">
            <span v-if="applied.host">主机 {{ shortHost(applied.host) }}</span><span v-if="applied.pid">进程编号 {{ applied.pid }}</span>
          </p>
        </form>

        <div :id="fullView ? 'observation-panel' : undefined" :role="fullView ? 'tabpanel' : undefined"
          :aria-labelledby="fullView ? 'tab-' + activeKind : undefined" :aria-busy="loading">
        <details v-if="fullView && !contextView" class="field-guide">
          <summary>字段说明</summary>
          <dl class="field-explanations">
            <div><dt>本地时间</dt><dd>采集器第一次看到该连接的时间。TCP 详情中的建立时间来自 Windows ETW，两者可能不同。</dd></div>
            <div><dt>进程与 PID</dt><dd>进程是使用该连接的程序。PID 是 Windows 分配的临时编号，进程退出后可能被复用。</dd></div>
            <div><dt>主机</dt><dd>采集终端的标识。点击可筛选同一台电脑。</dd></div>
            <div><dt>本端与对端</dt><dd>本端是这台电脑的 IP 和端口，对端是另一侧的 IP 和端口。连接方向取决于谁发起了连接。</dd></div>
            <div><dt>方向依据</dt><dd>Windows ETW 的 Connect 表示本机发起连接，Accept 表示本机接受连接。仅有快照时可能显示方向未知。</dd></div>
            <div><dt>已观测与判定</dt><dd>「已观测」表示已保存连接事实。分值和「普通」「待研判」「预警」表示已经完成规则判定，可以用相同事件 ID 在「连接事件」查询。</dd></div>
          </dl>
        </details>
        <div v-if="problem" class="request-error" role="alert">{{ problem }}</div>
        <ContextTable v-if="contextView" :key="activeKind" :kind="activeKind" :label="observation.label" :group="contextGroup" :rows="events"
          :loading="loading" :local-parts="localParts" :short-host="shortHost" @filter-host="filterHost" />
        <template v-else>
        <el-table :data="events" row-key="event_id" class="events-table" @row-click="showEvent">
          <el-table-column width="42" align="center" class-name="lead-selection">
            <template #default="{ row }">
              <span @click.stop>
                <el-checkbox :model-value="leadIDs.has(row.event_id)" :aria-label="'选择连接 ' + row.event_id" @change="toggleLeadRow(row)" />
              </span>
            </template>
          </el-table-column>
          <el-table-column label="本地时间" width="144">
            <template #default="{ row }">
              <div class="cell-primary"><time :datetime="row.ts_utc">{{ localParts(row.ts_utc)[1] }}</time></div>
              <div class="cell-secondary">{{ localParts(row.ts_utc)[0] }}</div>
            </template>
          </el-table-column>
          <el-table-column label="进程" :min-width="fullView ? 158 : 134">
            <template #default="{ row }">
              <div class="cell-primary" :title="row.process_path">{{ processName(row.process_path) }}</div>
              <div class="cell-secondary">PID {{ row.pid }}</div>
              <div v-if="fullView && row.process_path" class="cell-secondary process-path" :title="row.process_path">{{ row.process_path }}</div>
            </template>
          </el-table-column>
          <el-table-column label="主机" min-width="128">
            <template #default="{ row }">
              <button class="host-link mono" type="button" :title="row.host_id" :aria-label="'筛选主机 ' + row.host_id"
                @click.stop="filterHost(row.host_id)">{{ shortHost(row.host_id) }}</button>
            </template>
          </el-table-column>
          <el-table-column v-if="fullView" label="本端" min-width="146">
            <template #default="{ row }">
              <div class="cell-primary mono" :title="endpoint(row.src_ip, row.src_port, row.src_scope_id)">{{ endpoint(row.src_ip, row.src_port, row.src_scope_id) }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="fullView ? '对端' : '目的地址'" min-width="148">
            <template #default="{ row }">
              <div class="cell-primary mono" :title="endpoint(row.dst_ip, row.dst_port, row.dst_scope_id)">{{ endpoint(row.dst_ip, row.dst_port, row.dst_scope_id) }}</div>
              <div class="cell-secondary">{{ fullView ? peerScopeName(row.peer_scope) : row.protocol }}</div>
            </template>
          </el-table-column>
          <el-table-column v-if="!fullView" label="来源" width="103">
            <template #default="{ row }">
              <span class="source-label" :class="row.source">{{ sourceName(row.source) }}</span>
              <div class="cell-secondary">{{ captureModeName(row.capture_mode) }} · {{ environmentName(row.environment) }}</div>
            </template>
          </el-table-column>
          <el-table-column :label="fullView ? '状态' : '判定'" width="123">
            <template #default="{ row }">
              <span class="state-label" :class="row.status"><i></i>{{ stateName(row.status) }}</span>
              <span v-if="!fullView" class="score">{{ row.score }} 分</span>
              <div v-else class="cell-secondary">{{ assessmentExclusions[row.assessment_exclusion]?.[0] || directionName(row.direction) }}</div>
            </template>
          </el-table-column>
          <el-table-column label="" width="66">
            <template #default="{ row }"><el-button link type="primary" @click.stop="showEvent(row)">详情</el-button></template>
          </el-table-column>
          <template #empty>
            <el-empty :image-size="68" :description="loading ? '正在读取连接记录' : '当前筛选范围没有连接记录'" />
          </template>
        </el-table>

        <div class="mobile-events">
          <button v-for="row in events" :key="row.event_id" class="mobile-event" type="button" @click="showEvent(row)">
            <span class="mobile-event-main">
              <strong>{{ processName(row.process_path) }}</strong>
              <span class="state-label" :class="row.status"><i></i>{{ stateName(row.status) }}<template v-if="!fullView"> · {{ row.score }} 分</template></span>
            </span>
            <span v-if="fullView" class="mobile-event-target mono">本端 {{ endpoint(row.src_ip, row.src_port, row.src_scope_id) }}</span>
            <span class="mobile-event-target mono">{{ fullView ? '对端 ' : '' }}{{ endpoint(row.dst_ip, row.dst_port, row.dst_scope_id) }}</span>
            <span v-if="fullView" class="cell-secondary process-path">PID {{ row.pid }} · {{ row.process_path || '进程路径不可用' }}</span>
            <span v-if="fullView" class="cell-secondary">{{ peerScopeName(row.peer_scope) }} · {{ assessmentExclusions[row.assessment_exclusion]?.[0] || directionName(row.direction) }}</span>
            <span class="mobile-event-meta">
              <span class="source-label" :class="row.source">{{ sourceName(row.source) }}</span>
              <span>{{ fullView ? '' : captureModeName(row.capture_mode) + ' · ' }}{{ environmentName(row.environment) }} · <span :title="row.host_id">{{ shortHost(row.host_id) }}</span> · <time :datetime="row.ts_utc">{{ localParts(row.ts_utc).join(' ') }}</time></span>
            </span>
          </button>
          <el-empty v-if="!events.length" :image-size="68" :description="loading ? '正在读取连接记录' : '当前筛选范围没有连接记录'" />
        </div>
        </template>

        <footer class="pagination">
          <span>第 {{ page }} 页 · 本页 {{ events.length }} 条</span>
          <div>
            <el-button :icon="ArrowLeft" aria-label="上一页" :disabled="page === 1 || loading" @click="turnPage(-1)" />
            <el-button :icon="ArrowRight" aria-label="下一页" :disabled="!hasMore || loading" @click="turnPage(1)" />
          </div>
        </footer>
        </div>
      </section>
    </main>

    <el-drawer v-model="drawer" title="事件详情" size="min(100%, 490px)">
      <article v-if="detail" class="detail">
        <div class="detail-title">
          <div>
            <span class="source-label" :class="detail.source">{{ sourceName(detail.source) }} · {{ captureModeName(detail.capture_mode) }}</span>
            <h2>{{ processName(detail.process_path) }}</h2>
          </div>
          <span class="state-label" :class="detail.status"><i></i>{{ stateName(detail.status) }}<template v-if="detail.status !== 'observed'"> · {{ detail.score }} 分</template></span>
        </div>
        <div v-if="detailError" class="request-error" role="alert">{{ detailError }}</div>
        <dl class="detail-grid">
          <dt>事件 ID</dt><dd class="mono">{{ detail.event_id }}</dd>
          <dt>主机 / PID</dt><dd>{{ detail.host_id }} / {{ detail.pid }}</dd>
          <dt>本地时间</dt><dd><time :datetime="detail.ts_utc">{{ localParts(detail.ts_utc).join(' ') }}</time> · {{ timeZone }}</dd>
          <dt>进程路径</dt><dd>{{ detail.process_path || '不可用' }}</dd>
          <template v-if="detail.process_started_at">
            <dt>进程启动时间 UTC</dt><dd><time :datetime="detail.process_started_at">{{ detail.process_started_at }}</time></dd>
          </template>
          <dt>{{ detail.capture_mode === 'full' ? '本端' : '源地址' }}</dt><dd class="mono">{{ endpoint(detail.src_ip, detail.src_port, detail.src_scope_id) }}</dd>
          <dt>{{ detail.capture_mode === 'full' ? '对端' : '目的地址' }}</dt><dd class="mono">{{ endpoint(detail.dst_ip, detail.dst_port, detail.dst_scope_id) }}</dd>
          <template v-if="detail.capture_mode === 'full'">
            <dt>对端范围</dt><dd>{{ peerScopeName(detail.peer_scope) }}</dd>
            <dt>连接方向</dt><dd>{{ detail.direction === 'unknown' ? '未知' : directionName(detail.direction) }}</dd>
            <dt>采集通道</dt><dd>{{ channelName(detail) }}</dd>
            <dt>方向依据</dt><dd>{{ { connect: 'ETW Connect', accept: 'ETW Accept' }[detail.tcp?.open_kind] || '未观测到建立事件' }}</dd>
            <dt>建立时间 UTC</dt><dd>{{ detail.tcp?.opened_at || '未知' }}</dd>
            <dt>断开时间 UTC</dt><dd>{{ detail.tcp?.closed_at || '尚未观测到断开事件' }}</dd>
          </template>
          <dt>采集环境</dt><dd>{{ environmentName(detail.environment) }}</dd>
          <template v-if="detail.dns_candidates?.length">
            <dt>DNS 候选域名</dt><dd>
              {{ detail.dns_candidates.join('、') }}（同主机、PID 和答案 IP，连接前 5 分钟{{ detail.dns_candidates.length > 1 ? '，存在多个候选' : '' }}）
              <details v-if="detail.dns_matches?.length" class="dns-references">
                <summary>查看关联的 DNS 记录</summary>
                <div v-for="match in detail.dns_matches" :key="match.event_id">
                  {{ match.name }} · <time :datetime="match.ts_utc">{{ localParts(match.ts_utc).join(' ') }}</time>
                  <span v-if="match.process_verified"> · 同一进程实例</span>
                  <div class="mono cell-secondary">{{ match.event_id }}</div>
                </div>
              </details>
            </dd>
          </template>
          <dt>首次上报批次</dt><dd class="mono">{{ detail.batch?.batch_id ?? '历史未知' }}</dd>
          <template v-if="detail.assessment_batch_id && detail.assessment_batch_id !== detail.batch?.batch_id">
            <dt>触发判定批次</dt><dd class="mono">{{ detail.assessment_batch_id }}</dd>
          </template>
          <template v-if="detail.batch">
            <dt>上报版本</dt><dd>{{ detail.batch.agent_ver }} / Schema {{ detail.batch.schema_ver }}</dd>
            <dt>入库接收时间</dt><dd><time :datetime="detail.batch.received_at">{{ localParts(detail.batch.received_at).join(' ') }}</time></dd>
          </template>
        </dl>
        <section v-if="detail.status !== 'observed'" class="detail-section">
          <div class="detail-section-head"><h3>规则判定</h3><span>{{ detail.rule_version }}</span></div>
          <div v-if="detail.policy_match" class="observation-explainer">
            <strong>{{ policyLabels[detail.policy_match.kind] }} · {{ detail.policy_match.id }}</strong>
            <p>规则原分 {{ detail.policy_match.score_before_policy }}，最终 {{ detail.score }} 分</p>
            <p>{{ detail.policy_match.reason }}</p>
            <p v-if="detail.policy_match.expires_at">有效期至 {{ detail.policy_match.expires_at }}</p>
          </div>
          <div v-if="detail.warninglist_matches?.length" class="observation-explainer">
            <strong>MISP 对端参考</strong>
            <p v-for="match in detail.warninglist_matches" :key="match.sha256">
              <span v-if="match.category === 'known'">共享基础设施 · </span>{{ match.entry }} · {{ match.name }} · {{ match.version }}
            </p>
          </div>
          <div v-if="detail.remote_tool_matches?.length" class="observation-explainer">
            <strong>远控工具通信参考</strong>
            <p v-for="match in detail.remote_tool_matches" :key="match.name + match.dns_event_id">
              {{ match.name }} · {{ match.executable }} · {{ match.domain }} · 同一进程实例
              <span class="cell-secondary">LOLRMM · {{ match.source_updated }} · DNS 记录 {{ match.dns_event_id }}</span>
            </p>
          </div>
          <ul v-if="detail.hits.length" class="rule-list">
            <li v-for="hit in detail.hits" :key="hit.id"><code>{{ hit.id }}</code><span>{{ hit.name }}<small v-if="hit.reason"> · {{ hit.reason }}</small></span><strong>+{{ hit.score }}</strong></li>
          </ul>
          <p v-else class="muted">无命中规则</p>
          <dl v-if="detail.rule_notes" class="detail-grid rule-notes">
            <template v-for="(reason, id) in detail.rule_notes" :key="id">
              <dt>{{ id }} 依据</dt><dd>{{ reason }}</dd>
            </template>
          </dl>
          <a v-if="fullView" class="el-button is-link el-button--primary" :href="riskEventLink(detail)">在连接事件中查看</a>
        </section>
        <section v-else class="detail-section">
          <div class="detail-section-head"><h3>为什么没有进入连接事件？</h3></div>
          <p class="observation-explainer">{{ assessmentExclusions[detail.assessment_exclusion]?.[1] || '这条记录目前只保存了观测信息。完成规则判定后，可用相同事件 ID 在「连接事件」中查询。' }}</p>
        </section>
        <section v-if="detail.source === 'live' && detail.status !== 'observed'" class="detail-section">
          <div class="detail-section-head"><h3>人工研判</h3>
            <el-button v-if="!reviewEditor" type="primary" link :disabled="detailBusy || reviewBusy" @click="openReview">
              {{ detail.review ? '更新研判' : '记录研判' }}
            </el-button>
          </div>
          <dl v-if="detail.review && !reviewEditor" class="detail-grid">
            <dt>结论</dt><dd>{{ reviewLabels[detail.review.verdict] }}</dd>
            <dt>依据</dt><dd>{{ detail.review.note }}</dd>
            <dt>记录时间</dt><dd>{{ localParts(detail.review.reviewed_at).join(' ') }}</dd>
          </dl>
          <p v-else-if="!reviewEditor" class="muted">确认有风险的现场记录可进入风险样本库。</p>
          <form v-else class="review-form" @submit.prevent="saveEventReview">
            <label>研判结论
              <el-select v-model="reviewVerdict" aria-label="研判结论" placeholder="选择结论">
                <el-option v-for="(label, value) in reviewLabels" :key="value" :label="label" :value="value" />
              </el-select>
            </label>
            <label>研判依据
              <el-input v-model="reviewNote" type="textarea" :rows="3" maxlength="600" aria-label="研判依据"
                placeholder="填写能复核的事实，例如来源核查或证据记录" />
            </label>
            <div class="artifact-actions">
              <el-button native-type="submit" type="primary" :disabled="!reviewVerdict || !reviewNote.trim()" :loading="reviewBusy">保存研判</el-button>
              <el-button :disabled="reviewBusy" @click="reviewEditor = false">取消</el-button>
            </div>
          </form>
        </section>
        <section class="detail-section">
          <div class="detail-section-head"><h3>事件证据</h3></div>
          <div class="artifact-actions">
            <el-button :disabled="detailBusy" @click="toggleLeadRow(detail)">{{ leadIDs.has(detail.event_id) ? '移出线索包' : '加入线索包' }}</el-button>
            <el-button v-if="!evidence" type="primary" :icon="Document" :loading="evidenceBusy" :disabled="detailBusy"
              @click="createEvidence">生成证据包</el-button>
          </div>
          <template v-if="evidence">
            <code class="hash">{{ evidence.sha256 }}</code>
            <div class="artifact-actions">
              <a class="el-button el-button--primary" :href="evidence.download_url">下载证据包</a>
              <el-button @click="showAccess(evidence.id)">访问记录</el-button>
              <el-button @click="copyHash">复制 SHA-256</el-button>
            </div>
          </template>
        </section>
      </article>
    </el-drawer>

    <LeadPackDialog v-model="leadOpen" :lookup="leadLookup" :rows="leadRows" :filters="leadFilters" :request="api" @created="leadRows = []" />

    <el-dialog v-model="exportOpen" :title="exportMode === 'report' ? '导出季度报告' : '导出终端外联风险 CSV'" width="min(92vw, 450px)">
      <form class="report-form" @submit.prevent="createExport">
        <template v-if="exportMode === 'report'">
          <label>年份（UTC）<input v-model.number="reportYear" type="number" min="1970" max="9998" required></label>
          <label>季度
            <el-select v-model="reportQuarter" aria-label="季度">
              <el-option v-for="number in 4" :key="number" :label="'第 ' + number + ' 季度'" :value="number" />
            </el-select>
          </label>
        </template>
        <template v-else>
          <label>起始日期（UTC）<input v-model="csvFrom" type="date" :max="csvTo || undefined" required></label>
          <label>结束日期（UTC）<input v-model="csvTo" type="date" :min="csvFrom || undefined" required></label>
        </template>
        <label>数据来源
          <el-select v-model="exportSource" :empty-values="[null, undefined]" aria-label="导出数据来源">
            <el-option v-for="item in sources" :key="item.value" :label="item.label" :value="item.value" />
          </el-select>
        </label>
        <label>采集环境
          <el-select v-model="exportEnvironment" :empty-values="[null, undefined]" aria-label="导出采集环境">
            <el-option v-for="item in environments" :key="item.value" :label="item.label" :value="item.value" />
          </el-select>
        </label>
        <label>采集模式
          <el-select v-model="exportCaptureMode" :empty-values="[null, undefined]" aria-label="导出采集模式">
            <el-option v-for="item in captureModes" :key="item.value" :label="item.label" :value="item.value" />
          </el-select>
        </label>
        <p>{{ exportMode === 'report' ? '按 UTC 季度汇总已判定连接，附待研判和预警明细（XLSX）。' : '起止日期均包含。按日期、环境、来源和风险等级统计已判定连接数。' }}</p>
        <div class="report-actions">
          <el-button @click="exportOpen = false">取消</el-button>
          <el-button native-type="submit" type="primary" :icon="Download" :loading="exportBusy">生成并下载</el-button>
        </div>
      </form>
    </el-dialog>

    <el-dialog v-model="auditOpen" title="交付记录" width="min(92vw, 630px)">
      <div v-if="auditError" class="request-error" role="alert">{{ auditError }}</div>
      <p v-if="auditBusy && !audit" class="muted">正在读取交付记录</p>
      <template v-if="audit">
        <dl class="detail-grid">
          <dt>产品</dt><dd>{{ productName(audit.product_code) }} · v{{ audit.product_version }}</dd>
          <dt>导出 ID</dt><dd class="mono">{{ audit.export_id }}</dd>
          <dt>操作人</dt><dd>{{ audit.operator }}（网关运行账户）</dd>
          <dt>导出时间 UTC</dt><dd>{{ audit.exported_at }}</dd>
          <dt>范围 UTC</dt><dd>{{ audit.selection.from_utc }} 至 {{ audit.selection.to_utc }}（终点不含）</dd>
          <dt>来源与环境</dt><dd>{{ sourceName(audit.selection.source) }} · {{ environmentName(audit.selection.environment) }}</dd>
          <dt>采集模式</dt><dd>{{ captureModeName(audit.product_version === 1 ? 'targeted' : (audit.selection.capture_mode ?? '')) }}</dd>
          <dt>事件数</dt><dd>{{ audit.event_count }}</dd>
          <dt>SHA-256</dt><dd class="mono">{{ audit.sha256 }}</dd>
          <template v-if="audit.reproduced_from">
            <dt>基于导出</dt><dd class="mono">{{ audit.reproduced_from }}</dd>
          </template>
          <template v-for="(fields, section) in audit.fields" :key="section">
            <dt>{{ section === 'csv' ? 'CSV 字段' : section }}</dt><dd>{{ fields.join('、') }}</dd>
          </template>
        </dl>
        <div class="artifact-actions audit-actions">
          <el-button :icon="Download" @click="downloadArtifact(audit.download_url)">下载已交付文件</el-button>
          <el-button @click="showAccess(audit.export_id)">访问记录</el-button>
          <el-button :icon="Refresh" type="primary" :loading="auditBusy" @click="reproduceExport">按原事件重算</el-button>
        </div>
      </template>
    </el-dialog>
    <el-dialog v-model="accessOpen" title="最近 50 次制品访问" width="min(92vw, 680px)">
      <p v-if="accessBusy">正在读取访问记录</p>
      <p v-else-if="accessError" role="alert">{{ accessError }}</p>
      <p v-else-if="!accessEntries.length">暂无访问记录</p>
      <details v-for="(entry, i) in accessEntries" :key="i">
        <summary>{{ entry.requested_at }} · {{ entry.action === 'download_requested' ? '请求下载' : '申请证据包' }}</summary>
        <p>{{ entry.operator }}（网关运行账户）</p>
        <p v-for="(fields, section) in entry.fields" :key="section">{{ section }} · {{ fields.join('、') }}</p>
      </details>
    </el-dialog>
  </div>
</template>
