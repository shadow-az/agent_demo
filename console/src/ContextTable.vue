<script setup>
import { computed, ref } from 'vue'

const props = defineProps({
  kind: { type: String, required: true },
  label: { type: String, required: true },
  group: { type: String, default: '' },
  rows: { type: Array, required: true },
  loading: Boolean,
  localParts: { type: Function, required: true },
  shortHost: { type: Function, required: true },
})
const emit = defineEmits(['filter-host'])

const headings = {
  dns: ['查询的域名', '查询结果'],
  udp_endpoint: ['本机地址与端口', '绑定范围'],
  process: ['程序名称', '进程编号'],
  login: ['登录账号', '登录时间'],
  device: ['设备名称', '厂商'],
  software: ['软件名称', '版本与发布者'],
  asset: ['名称或账号', '盘点信息'],
}
const columns = computed(() => headings[props.kind === 'asset' && props.group ? props.group : props.kind])
const queryTypes = { 1: 'A · 查找 IPv4 地址', 5: 'CNAME · 查找域名别名', 12: 'PTR · 反向查找域名', 28: 'AAAA · 查找 IPv6 地址' }
const dnsStatuses = { 0: '查询成功', 87: '参数无效', 9003: '域名不存在' }
const assetNames = { process: '运行进程', login: '登录会话', device: 'USB 设备', software: '已安装软件' }
const bindings = { any_address: '任意本机地址', loopback: '本机回环地址', specific: '指定本机地址' }
const fieldHelp = {
  '查询的域名': 'Windows DNS 客户端查询的名称。应用启动、后台更新或预加载都可能发起查询。',
  '查询类型': '表示请求哪类 DNS 记录。A 查 IPv4，AAAA 查 IPv6，CNAME 查别名，PTR 通常用于反向查域名。',
  'Windows 查询状态': 'Windows 对这一次查询返回的结果。0 表示查询成功，87 表示参数无效，9003 表示被查询的名称不存在。',
  'Windows 状态码': 'Windows 返回的原始数字，便于与系统日志对照。排查 87 的具体原因时，需要额外的请求或系统日志。',
  '采集到的 IP': '本条 DNS 结果里记录的 IPv4 或 IPv6 地址。别名等类型可能没有 IP 答案。要确认实际连接目的地，请查看 TCP 对端。',
  '本地 IP': '程序在这台电脑上绑定的地址。0.0.0.0 表示任意本机 IPv4 地址，:: 表示任意本机 IPv6 地址。127.0.0.1 和 ::1 是本机回环地址。',
  'UDP 本地端口': '程序在本机 UDP 套接字上使用的端口。端口可用于接收，也可能是发送数据时用到的本地端口。',
  '绑定范围': '按本地 IP 判断是通配绑定、本机回环，还是只绑定到一个指定地址。外部能否到达，还取决于防火墙和网络路径。',
  'IPv6 范围 ID（原始采集值）': '用于区分 IPv6 地址所在的本机接口，常见于链路本地地址。需要确认接口时，请与终端上的网卡信息核对。',
  '程序名称': '盘点时正在运行的进程名。要区分同名程序，可一起核对路径和 PID。',
  '可执行文件路径': '启动该进程的程序文件位置，用于区分不同目录下的同名程序。',
  '进程启动时间': 'Windows 记录的这个进程开始运行的时间。采样时间表示采集器何时看到它。',
  '登录账号': '系统在采样时记录的会话账号。一个账号可以有多个会话。',
  '会话类型': '系统返回的登录会话类别。需要定位某一次登录时，请结合账号、会话终端和登录时间。',
  '会话终端': '该会话对应的终端或会话名称，由系统提供。',
  '登录时间': '系统记录的这条登录会话的开始时间。采样时间表示采集器何时看到它。',
  '设备名称': 'Windows 设备清单里的 USB 相关设备描述。有些设备只有标识。',
  '设备 ID': 'Windows 为这条设备记录提供的标识。可用它与设备管理器中的属性对照。',
  '厂商': 'Windows 设备清单中登记的厂商名称，可能由驱动或设备信息提供。',
  '软件名称': 'Windows 已安装清单中的显示名称。要核实当时是否在运行，请查看进程快照。',
  '版本': '该安装条目登记的版本号。',
  '发布者': '安装条目登记的软件发布者。要核实程序签名，需要检查对应的可执行文件。',
  '安装项标识': '系统安装清单为这个条目提供的标识，用来区分名称相同的安装项。',
  '进程编号（PID）': 'Windows 分配给进程的临时编号。进程退出后编号可能被复用，核对时应结合主机和时间。',
  '主机': '采集 Agent 给该终端使用的标识，用来区分不同电脑。',
  '查询完成时间': 'Windows DNS 客户端报告这次查询完成的时间，页面以本地时间显示。',
  '采样时间': '采集器读取本地端口表或盘点清单的时间，页面以本地时间显示。',
  '记录 ID': '这条观测记录的唯一编号，可用于在日志或证据中查找同一条记录。',
}
const fieldSets = {
  dns: ['查询的域名', '查询类型', 'Windows 查询状态', 'Windows 状态码', '采集到的 IP', '进程编号（PID）'],
  udp_endpoint: ['本地 IP', 'UDP 本地端口', '绑定范围', 'IPv6 范围 ID（原始采集值）', '进程编号（PID）'],
  process: ['程序名称', '进程编号（PID）', '可执行文件路径', '进程启动时间'],
  login: ['登录账号', '会话类型', '会话终端', '登录时间'],
  device: ['设备名称', '设备 ID', '厂商'],
  software: ['软件名称', '版本', '发布者', '安装项标识'],
}
const usage = {
  dns: '单条 DNS 查询保留在这里。已判定的 TCP 连接可以引用匹配的 DNS 记录作为域名依据，DNS 异常规则使用一段时间内的主机行为。',
  udp_endpoint: '这条记录描述本机 UDP 绑定。连接事件和风险报告只收录已判定的 TCP 连接。',
  asset: '这条记录描述盘点时看到的资产或会话。连接事件和风险报告只收录已判定的 TCP 连接。',
}
const observationTimeName = computed(() => props.kind === 'dns' ? '查询完成时间' : '采样时间')
const guideFields = computed(() => {
  const names = props.kind === 'asset' && !props.group
    ? Object.keys(assetNames).flatMap(category => fieldSets[category])
    : fieldSets[props.group && props.kind === 'asset' ? props.group : props.kind]
  return [...names, '主机', observationTimeName.value, '记录 ID']
})

const selected = ref(null)
const drawer = ref(false)
function showDetails(row) {
  selected.value = row
  drawer.value = true
}

function assetTime(seconds) {
  const epoch = Number(seconds)
  return Number.isFinite(epoch) && epoch > 0 ? props.localParts(new Date(epoch * 1000)).join(' ') : ''
}

const records = computed(() => props.rows.map((row) => {
  const owner = row.pid || row.asset?.fields?.pid || ''
  const common = { ...row, owner, time: props.localParts(row.ts_utc) }
  if (row.dns) {
    const { name, query_type: queryType, status } = row.dns
    const answers = row.dns.answers ?? []
    const type = queryTypes[queryType] ?? `查询类型 ${queryType}`
    const state = status !== 0 ? 'failed' : (answers.length ? 'answered' : 'no_ip')
    const result = { answered: '拿到 IP', no_ip: '成功但没有 IP', failed: '查询失败' }[state]
    const windowsStatus = dnsStatuses[status] ?? `Windows 状态 ${status}`
    const answerSummary = answers.length
      ? answers[0] + (answers.length > 1 ? ` 等 ${answers.length} 个地址` : '')
      : '未采集到 IP 答案'
    return {
      ...common, title: name, state, result,
      resultNote: state === 'failed' ? windowsStatus : (state === 'answered' ? answerSummary : ''),
      details: [['查询的域名', name], ['查询类型', type], ['Windows 查询状态', windowsStatus], ['Windows 状态码', status], ['采集到的 IP', answers.join('、') || '未采集到']],
    }
  }
  if (row.udp) {
    const { ip, port, scope_id: scope } = row.udp
    const title = (ip.includes(':') ? `[${ip}]` : ip) + ':' + port
    const result = bindings[row.group] ?? bindings.specific
    return { ...common, title, result, details: [['本地 IP', ip], ['UDP 本地端口', port], ['绑定范围', result],
      ...(scope ? [['IPv6 范围 ID（原始采集值）', scope]] : [])] }
  }
  const { category, fields: f } = row.asset
  const configurations = {
    process: ['程序名称', f.name, owner, '', [['可执行文件路径', f.path], ['进程启动时间', assetTime(f.start_time)]]],
    login: ['登录账号', f.user, assetTime(f.time), '', [['会话类型', f.type], ['会话终端', f.tty], ['登录时间', assetTime(f.time)]]],
    device: ['设备名称', f.description, f.manufacturer, '', [['设备 ID', f.device_id], ['厂商', f.manufacturer]]],
    software: ['软件名称', f.name, f.version && `版本 ${f.version}`, f.publisher, [['版本', f.version], ['发布者', f.publisher], ['安装项标识', f.identifying_number]]],
  }
  const [titleLabel, title, result, resultNote, details] = configurations[category]
  return {
    ...common, title: title || f.device_id || '名称未采集', categoryLabel: assetNames[category], details: [[titleLabel, title], ...details],
    result: props.group ? (result || '未采集') : assetNames[category],
    resultNote: props.group ? resultNote : [result, resultNote].filter(Boolean).join(' · '),
  }
}))

const selectedFields = computed(() => {
  if (!selected.value) return []
  const row = selected.value
  return [
    ...row.details,
    ...(row.owner || props.kind !== 'asset' || row.asset?.category === 'process' ? [['进程编号（PID）', row.owner]] : []),
    ['主机', row.host_id],
    [observationTimeName.value, row.time.join(' ')],
    ['记录 ID', row.event_id],
  ]
})

const emptyText = computed(() => props.loading ? `正在读取${props.label}` : `当前筛选范围没有${props.label}记录`)
</script>

<template>
  <details class="field-guide context-field-guide">
    <summary>字段说明</summary>
    <dl class="field-explanations">
      <div v-for="name in guideFields" :key="name"><dt>{{ name }}</dt><dd>{{ fieldHelp[name] }}</dd></div>
    </dl>
    <p>{{ usage[kind] }}</p>
  </details>
  <el-table :data="records" row-key="event_id" class="events-table context-table" :aria-label="label">
    <el-table-column :label="columns[0]" min-width="150">
      <template #default="{ row }">
        <div class="cell-primary context-value" :class="{ mono: kind === 'udp_endpoint' }" :title="row.title">{{ row.title }}</div>
      </template>
    </el-table-column>
    <el-table-column :label="columns[1]" min-width="148">
      <template #default="{ row }">
        <span class="context-value" :class="row.state ? ['context-result', row.state] : 'cell-primary'">{{ row.result }}</span>
        <div v-if="row.resultNote" class="cell-secondary context-value">{{ row.resultNote }}</div>
      </template>
    </el-table-column>
    <el-table-column :label="kind === 'dns' ? '查询时间 / 主机' : '采样时间 / 主机'" min-width="156">
      <template #default="{ row }">
        <div class="cell-secondary"><time :datetime="row.ts_utc">{{ row.time.join(' ') }}</time></div>
        <button class="host-link mono" type="button" :title="row.host_id" :aria-label="'筛选主机 ' + row.host_id"
          @click="emit('filter-host', row.host_id)">{{ shortHost(row.host_id) }}</button>
      </template>
    </el-table-column>
    <el-table-column width="66">
      <template #default="{ row }"><el-button link type="primary" @click="showDetails(row)">详情</el-button></template>
    </el-table-column>
    <template #empty><el-empty :image-size="68" :description="emptyText" /></template>
  </el-table>

  <div class="mobile-events">
    <article v-for="row in records" :key="row.event_id" class="mobile-event context-card">
      <strong class="context-value">{{ row.title }}</strong>
      <div>
        <span :class="row.state ? ['context-result', row.state] : ''">{{ row.result }}</span>
        <div v-if="row.resultNote" class="cell-secondary context-value">{{ row.resultNote }}</div>
      </div>
      <div class="mobile-event-meta">
        <time :datetime="row.ts_utc">{{ row.time.join(' ') }}</time>
        <button class="host-link mono" type="button" :title="row.host_id" :aria-label="'筛选主机 ' + row.host_id"
          @click="emit('filter-host', row.host_id)">{{ shortHost(row.host_id) }}</button>
        <el-button link type="primary" @click="showDetails(row)">详情</el-button>
      </div>
    </article>
    <el-empty v-if="!records.length" :image-size="68" :description="emptyText" />
  </div>

  <el-drawer v-model="drawer" :title="label + '详情'" size="min(100%, 490px)" append-to-body>
    <article v-if="selected" class="detail">
      <header class="detail-title">
        <h2>{{ selected.title }}</h2>
        <span v-if="selected.state" class="context-result" :class="selected.state">{{ selected.result }}</span>
        <span v-else-if="selected.categoryLabel" class="context-result">{{ selected.categoryLabel }}</span>
      </header>
      <dl class="detail-grid">
        <template v-for="[name, value] in selectedFields" :key="name">
          <dt>{{ name }}</dt>
          <dd :class="{ mono: name === '记录 ID' || name === '主机' }">
            <time v-if="name === observationTimeName" :datetime="selected.ts_utc">{{ value }}</time>
            <template v-else>{{ value === 0 ? value : (value || '未采集') }}</template>
          </dd>
        </template>
      </dl>
    </article>
  </el-drawer>
</template>
