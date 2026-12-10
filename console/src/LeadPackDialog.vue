<script setup>
import { computed, onUnmounted, ref, watch } from 'vue'
import { Document, Refresh, Search } from '@element-plus/icons-vue'

const open = defineModel()
const props = defineProps({
  lookup: Boolean,
  rows: { type: Array, required: true },
  filters: { type: Object, required: true },
  request: { type: Function, required: true },
})
const emit = defineEmits(['created'])
const clue = ref('')
const history = ref([])
const loading = ref(false)
const saving = ref(false)
const problem = ref('')
const latest = ref(null)
const destinationIP = ref('')
const destinationPort = ref('')
const fromLocal = ref('')
const toLocal = ref('')
const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone
const candidateRows = ref([])
const selection = ref(new Map())
const lookupFilters = ref(null)
const nextCursor = ref('')
const pageCursors = ref([''])
const searching = ref(false)
const searchProblem = ref('')
const selectedRows = computed(() => props.lookup ? [...selection.value.values()] : props.rows)
const maxSelection = 50
let historyRequest
let searchRequest

function localInput(date) {
  const pad = number => String(number).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

function utcTime(value) {
  const date = new Date(value)
  if (!value || Number.isNaN(date.getTime()) || localInput(date).slice(0, value.length) !== value) {
    throw new Error('请输入有效的本地日期和时间')
  }
  return date.toISOString()
}

function resetLookup() {
  searchRequest?.abort()
  searchRequest = undefined
  lookupFilters.value = null
  candidateRows.value = []
  selection.value = new Map()
  nextCursor.value = ''
  pageCursors.value = ['']
  searching.value = false
  searchProblem.value = ''
}

function startLookup() {
  resetLookup()
  try {
    const ip = destinationIP.value.trim()
    if (!ip) throw new Error('请输入对端 IP')
    const filters = {
      from: utcTime(fromLocal.value), to: utcTime(toLocal.value),
      destination_ip: ip, source: 'live', capture_mode: 'full',
    }
    const port = String(destinationPort.value).trim()
    if (port) filters.destination_port = port
    return loadCandidates(filters)
  } catch (error) {
    searchProblem.value = error.message
  }
}

async function loadCandidates(filters, cursors = ['']) {
  searchRequest?.abort()
  const controller = new AbortController()
  searchRequest = controller
  searching.value = true
  searchProblem.value = ''
  try {
    const query = new URLSearchParams({ ...filters, pagination: 'cursor', limit: '50' })
    const cursor = cursors.at(-1)
    if (cursor) query.set('cursor', cursor)
    const result = await props.request('/v1/events?' + query, { signal: controller.signal })
    if (!controller.signal.aborted) {
      lookupFilters.value = filters
      candidateRows.value = result.events ?? []
      nextCursor.value = result.next_cursor ?? ''
      pageCursors.value = cursors
    }
  } catch (error) {
    if (!controller.signal.aborted) searchProblem.value = error.message
  } finally {
    if (searchRequest === controller) {
      searchRequest = undefined
      searching.value = false
    }
  }
}

function selectCandidate(row, checked) {
  if (!checked) selection.value.delete(row.event_id)
  else if (selection.value.size < maxSelection) selection.value.set(row.event_id, row)
}

function direction(row) {
  return { outbound: '出站', inbound: '入站' }[row.direction] ?? '方向未知'
}

async function loadHistory() {
  historyRequest?.abort()
  const controller = new AbortController()
  historyRequest = controller
  loading.value = true
  try {
    const result = await props.request('/v1/lead-packs', { signal: controller.signal })
    if (!controller.signal.aborted) history.value = result.packs ?? []
  } catch (error) {
    if (!controller.signal.aborted) problem.value = error.message
  } finally {
    if (historyRequest === controller) {
      historyRequest = undefined
      loading.value = false
    }
  }
}

async function savePack(previous = null) {
  if (!previous && (!selectedRows.value.length || searching.value)) return
  const body = previous ? {} : {
    event_ids: selectedRows.value.map(row => row.event_id),
    filters: props.lookup ? lookupFilters.value : props.filters,
    clue: clue.value.trim(),
  }
  saving.value = true
  problem.value = ''
  try {
    const pack = await props.request(previous ? '/v1/lead-packs/' + previous.id + '/refresh' : '/v1/lead-packs', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    })
    latest.value = pack
    history.value = [pack, ...history.value].slice(0, 20)
    if (!previous) {
      clue.value = ''
      if (props.lookup) selection.value.clear()
      else emit('created')
    }
    await loadHistory()
  } catch (error) {
    problem.value = error.message
  } finally {
    saving.value = false
  }
}

function peer(row) {
  const scope = row.dst_scope_id ? '%' + row.dst_scope_id : ''
  return (row.dst_ip.includes(':') ? '[' + row.dst_ip + scope + ']' : row.dst_ip) + ':' + row.dst_port
}

watch([destinationIP, destinationPort, fromLocal, toLocal], resetLookup, { flush: 'sync' })
watch(open, value => {
  resetLookup()
  if (value) {
    problem.value = ''
    latest.value = null
    clue.value = ''
    if (props.lookup) {
      const now = Date.now()
      destinationIP.value = ''
      destinationPort.value = ''
      fromLocal.value = localInput(new Date(now - 24 * 60 * 60 * 1000))
      toLocal.value = localInput(new Date(now))
    }
    loadHistory()
  } else {
    historyRequest?.abort()
  }
})
onUnmounted(() => {
  historyRequest?.abort()
  searchRequest?.abort()
})
</script>

<template>
  <el-dialog v-model="open" :title="lookup ? '按线索核查' : '事件线索包'" width="min(92vw, 690px)"
    :close-on-click-modal="!saving" :close-on-press-escape="!saving" :show-close="!saving">
    <p v-if="problem" class="request-error" role="alert">{{ problem }}</p>
    <div v-if="latest" class="export-notice">
      <p role="status">已保存 {{ latest.selection.event_ids.length }} 条连接的线索包</p>
      <a class="el-button el-button--primary" :href="latest.download_url">下载 ZIP</a>
    </div>
    <section v-if="lookup" aria-label="全机 TCP 观测查询">
      <form class="report-form" @submit.prevent="startLookup">
        <fieldset class="lead-search-fields" :disabled="saving">
          <legend>查询真实终端的全机 TCP 观测</legend>
          <label>对端 IP
            <input v-model="destinationIP" required type="text" placeholder="IPv4 或 IPv6" spellcheck="false" />
          </label>
          <label>对端端口（可选）
            <input v-model="destinationPort" type="number" min="1" max="65535" />
          </label>
          <label>开始时间（含）
            <input v-model="fromLocal" required type="datetime-local" step="1" />
          </label>
          <label>结束时间（不含）
            <input v-model="toLocal" required type="datetime-local" step="1" />
          </label>
          <p class="muted lead-search-zone">本地时间 {{ timezone }} · 最长 180 天</p>
        </fieldset>
        <div class="report-actions">
          <el-button native-type="submit" :icon="Search" :disabled="saving" :loading="searching">查询连接</el-button>
        </div>
      </form>
      <p v-if="searchProblem" class="request-error" role="alert">{{ searchProblem }}</p>
      <p v-if="lookupFilters && !candidateRows.length" role="status">该查询范围内暂无匹配记录</p>
      <section v-if="candidateRows.length" class="lead-entries" aria-label="候选连接">
        <p role="status">第 {{ pageCursors.length }} 页 · {{ candidateRows.length }} 条 · 已选 {{ selection.size }} / {{ maxSelection }}</p>
        <ul class="lead-candidates">
          <li v-for="row in candidateRows" :key="row.event_id">
            <label>
              <input type="checkbox" :checked="selection.has(row.event_id)"
                :disabled="saving || (!selection.has(row.event_id) && selection.size >= maxSelection)"
                @change="selectCandidate(row, $event.target.checked)" />
              <span>{{ row.host_id }} · {{ peer(row) }} · {{ direction(row) }}<template v-if="row.status === 'observed'"> · 仅观测</template>
                <small>{{ new Date(row.ts_utc).toLocaleString() }} · PID {{ row.pid || '待核验' }} · 进程启动 {{ row.process_started_at ? new Date(row.process_started_at).toLocaleString() : '待核验' }}</small>
                <code>{{ row.event_id }}</code>
              </span>
            </label>
          </li>
        </ul>
        <el-button v-if="pageCursors.length > 1" :disabled="saving || searching"
          @click="loadCandidates(lookupFilters, pageCursors.slice(0, -1))">上一页</el-button>
        <el-button v-if="nextCursor" :disabled="saving || searching"
          @click="loadCandidates(lookupFilters, [...pageCursors, nextCursor])">下一页</el-button>
      </section>
    </section>
    <form v-if="selectedRows.length" class="report-form" @submit.prevent="savePack()">
      <label>线索说明（可选）
        <el-input v-model="clue" type="textarea" :rows="2" maxlength="300" aria-label="线索说明"
          placeholder="例如核查特定时段内连向该地址的进程" />
      </label>
      <p>查询时间（UTC） {{ (lookup ? lookupFilters : filters).from }} 至 {{ (lookup ? lookupFilters : filters).to }}（终点不含）</p>
      <details class="lead-entries">
        <summary>核对已选 {{ selectedRows.length }} 条连接</summary>
        <ul>
          <li v-for="row in selectedRows" :key="row.event_id">
            <span>{{ row.host_id }} · PID {{ row.pid }} · {{ peer(row) }}</span>
            <code>{{ row.event_id }}</code>
            <el-button v-if="lookup" text :disabled="saving" @click="selectCandidate(row, false)">移除</el-button>
          </li>
        </ul>
      </details>
      <div class="report-actions">
        <el-button native-type="submit" type="primary" :icon="Document" :disabled="searching" :loading="saving">生成线索包</el-button>
      </div>
    </form>
    <p v-else-if="!latest && !lookup" class="muted">可在连接列表勾选记录，或在事件详情中将连接加入线索包。</p>

    <section class="detail-section">
      <div class="detail-section-head"><h3>最近生成的线索包</h3></div>
      <p v-if="loading && !history.length" class="muted">正在读取线索包</p>
      <p v-else-if="!history.length && !problem" class="muted">暂无限索包</p>
      <details v-for="pack in history" :key="pack.id" class="lead-entries">
        <summary>
          {{ new Date(pack.created_at).toLocaleString() }} · {{ pack.selection.event_ids.length }} 条连接<template v-if="pack.previous_pack_id"> · 新版</template><template v-if="pack.selection.clue"> · {{ pack.selection.clue }}</template>
        </summary>
        <dl class="detail-grid">
          <dt>包 ID</dt><dd class="mono">{{ pack.id }}</dd>
          <template v-if="pack.previous_pack_id">
            <dt>上一版</dt><dd class="mono">{{ pack.previous_pack_id }}</dd>
          </template>
          <dt>SHA-256</dt><dd class="mono">{{ pack.sha256 }}</dd>
        </dl>
        <div class="artifact-actions">
          <a class="el-button" :href="pack.download_url">下载</a>
          <el-button :icon="Refresh" :disabled="saving" @click="savePack(pack)">按原事件生成新版</el-button>
        </div>
      </details>
    </section>
  </el-dialog>
</template>

<style scoped>
.lead-entries {
  border-top: 1px solid var(--line);
  padding: 10px 0;
  overflow-wrap: anywhere;
}
.lead-entries summary { cursor: pointer; }
.lead-entries ul { padding-left: 22px; margin: 10px 0 0; max-height: 145px; overflow: auto; }
.lead-entries li { margin-bottom: 8px; }
.lead-entries li code { display: block; font-size: 12px; }
.lead-entries .detail-grid { margin: 10px 0; }
.lead-search-fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 235px), 1fr));
  gap: 10px 14px;
  min-width: 0;
  padding: 0;
  margin: 0;
  border: 0;
}
.lead-search-fields legend { margin-bottom: 8px; font-weight: 600; }
.lead-search-fields input {
  box-sizing: border-box;
  width: 100%;
  min-height: 36px;
  padding: 4px 8px;
  font: inherit;
  color: inherit;
  background: var(--el-fill-color-blank);
  border: 1px solid var(--el-border-color);
  border-radius: 4px;
}
.lead-search-zone { grid-column: 1 / -1; margin: 0; }
.lead-entries .lead-candidates { max-height: 220px; padding: 0; list-style: none; }
.lead-candidates label { display: flex; align-items: flex-start; gap: 8px; cursor: pointer; }
.lead-candidates small { display: block; color: var(--muted); }
</style>
