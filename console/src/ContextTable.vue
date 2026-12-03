<script setup>
import { computed } from 'vue'

const props = defineProps({
  kind: { type: String, required: true },
  label: { type: String, required: true },
  rows: { type: Array, required: true },
  loading: Boolean,
  localParts: { type: Function, required: true },
  shortHost: { type: Function, required: true },
})
const emit = defineEmits(['filter-host'])

const queryTypes = {
  1: 'A · 请求 IPv4',
  5: 'CNAME · 域名别名',
  12: 'PTR · 反向查询',
  28: 'AAAA · 请求 IPv6',
}
const dnsStatuses = {
  0: '成功 (0)',
  87: '参数无效 (87)',
  9003: '域名不存在 (9003)',
}
const assetNames = { process: '进程', login: '登录', device: 'USB 设备', software: '软件' }

const columns = {
  dns: [
    { key: 'title', label: '查询域名', width: 180 },
    { key: 'type', label: '查询类型', width: 126 },
    { key: 'status', label: '查询状态', width: 112 },
    { key: 'answers', label: '采集到的 IP', width: 150, mono: true },
  ],
  udp_endpoint: [
    { key: 'title', label: '本地 IP', width: 205, mono: true },
    { key: 'port', label: '本地端口', width: 95, mono: true },
    { key: 'scope', label: 'IPv6 范围 ID', width: 115, mono: true },
    { key: 'description', label: '绑定范围', width: 150 },
  ],
  asset: [
    { key: 'category', label: '类别', width: 86 },
    { key: 'title', label: '名称或账号', width: 180 },
    { key: 'attributes', label: '资产属性', width: 230 },
  ],
}

const records = computed(() => props.rows.map((row) => {
  const common = { ...row, owner: row.pid || row.asset?.fields?.pid || '', time: props.localParts(row.ts_utc) }
  if (row.dns) {
    const { name, query_type: queryType, status, answers } = row.dns
    return {
      ...common, title: name, type: queryTypes[queryType] ?? `类型 ${queryType}`,
      status: dnsStatuses[status] ?? `状态码 ${status}`, answers: answers?.join('、') || '无 IP 答案',
    }
  }
  if (row.udp) {
    const { ip, port, scope_id: scope } = row.udp
    const binding = { '::': '任意 IPv6 本地地址', '0.0.0.0': '任意 IPv4 本地地址' }
    return { ...common, title: ip, port, scope: scope || '—', description: binding[ip] ?? '指定本地地址' }
  }
  const { category, fields: f } = row.asset
  const configurations = {
    process: [f.name, [['路径', f.path], ['启动时间', assetTime(f.start_time)]]],
    login: [f.user, [['会话类型', f.type], ['终端', f.tty], ['登录时间', assetTime(f.time)]]],
    device: [f.description || f.device_id, [['设备 ID', f.device_id], ['厂商', f.manufacturer]]],
    software: [f.name, [['版本', f.version], ['发布者', f.publisher], ['标识', f.identifying_number]]],
  }
  const [title, attributes] = configurations[category]
  return { ...common, title: title || '未知', category: assetNames[category], attributes: attributes.filter(([, value]) => value) }
}))

function assetTime(seconds) {
  const epoch = Number(seconds)
  return Number.isFinite(epoch) && epoch > 0 ? props.localParts(new Date(epoch * 1000)).join(' ') : ''
}

const emptyText = computed(() => props.loading ? `正在读取${props.label}` : `当前筛选范围没有${props.label}记录`)
</script>

<template>
  <el-table :data="records" row-key="event_id" class="events-table context-table" :aria-label="label">
    <el-table-column label="本地时间" width="132">
      <template #default="{ row }">
        <div class="cell-primary"><time :datetime="row.ts_utc">{{ row.time[1] }}</time></div>
        <div class="cell-secondary">{{ row.time[0] }}</div>
      </template>
    </el-table-column>
    <el-table-column label="主机" min-width="128">
      <template #default="{ row }">
        <button class="host-link mono" type="button" :title="row.host_id" :aria-label="'筛选主机 ' + row.host_id"
          @click="emit('filter-host', row.host_id)">{{ shortHost(row.host_id) }}</button>
      </template>
    </el-table-column>
    <el-table-column label="PID" width="78">
      <template #default="{ row }">{{ row.owner || '—' }}</template>
    </el-table-column>
    <el-table-column v-for="column in columns[kind]" :key="column.key" :label="column.label" :min-width="column.width">
      <template #default="{ row }">
        <dl v-if="column.key === 'attributes' && row.attributes.length" class="context-attributes">
          <div v-for="[name, value] in row.attributes" :key="name"><dt>{{ name }}</dt><dd>{{ value }}</dd></div>
        </dl>
        <span v-else class="context-value" :class="{ mono: column.mono, 'context-primary': column.key === 'title' }">
          {{ column.key === 'attributes' ? '—' : row[column.key] }}
        </span>
      </template>
    </el-table-column>
    <template #empty><el-empty :image-size="68" :description="emptyText" /></template>
  </el-table>

  <div class="mobile-events">
    <article v-for="row in records" :key="row.event_id" class="mobile-event context-card">
      <strong class="context-value">{{ row.title }}</strong>
      <div class="mobile-event-meta">
        <time :datetime="row.ts_utc">{{ row.time.join(' ') }}</time>
        <button class="host-link mono" type="button" :title="row.host_id" :aria-label="'筛选主机 ' + row.host_id"
          @click="emit('filter-host', row.host_id)">{{ shortHost(row.host_id) }}</button>
        <span v-if="row.owner">PID {{ row.owner }}</span>
      </div>
      <dl class="context-attributes">
        <template v-for="column in columns[kind]" :key="column.key">
          <template v-if="column.key === 'attributes'">
            <div v-for="[name, value] in row.attributes" :key="name"><dt>{{ name }}</dt><dd>{{ value }}</dd></div>
          </template>
          <div v-else-if="column.key !== 'title'"><dt>{{ column.label }}</dt><dd>{{ row[column.key] }}</dd></div>
        </template>
      </dl>
    </article>
    <el-empty v-if="!records.length" :image-size="68" :description="emptyText" />
  </div>
</template>
