<script setup lang="ts">
import { ref, reactive, computed, onMounted } from 'vue'
import type { AttackLogEvent } from '@/types'
import { api, fmtTime, fmtNum, getAttackMeta } from '@/api/client'
import { toast } from '@/composables/useToast'

const filter = reactive({
  attack_type: '',
  action: '',
  client_ip: '',
  host: '',
  keyword: '',
  page: 1,
  page_size: 15,
})

const logs = ref<AttackLogEvent[]>([])
const total = ref(0)
const driver = ref('sqlite_sharded')
const selectedEvent = ref<AttackLogEvent | null>(null)

const totalPages = computed(() => Math.max(1, Math.ceil(total.value / filter.page_size)))

const cleanSelectedPath = computed(() => {
  if (!selectedEvent.value?.uri) return '/'
  return selectedEvent.value.uri.split('?')[0] || '/'
})

// Pure declarative XSS-safe segment splitter (avoids v-html when inspecting XSS payloads!)
const rawRequestSegments = computed(() => {
  const ev = selectedEvent.value
  if (!ev?.raw_request) return []
  const raw = ev.raw_request
  const needle = (ev.matched_payload || '').slice(0, 48)
  if (!needle || needle.length < 2) {
    return [{ text: raw, highlight: false }]
  }
  const lowerRaw = raw.toLowerCase()
  const lowerNeedle = needle.toLowerCase()
  const segs: { text: string; highlight: boolean }[] = []
  let pos = 0
  while (pos < raw.length) {
    const idx = lowerRaw.indexOf(lowerNeedle, pos)
    if (idx < 0) {
      segs.push({ text: raw.slice(pos), highlight: false })
      break
    }
    if (idx > pos) {
      segs.push({ text: raw.slice(pos, idx), highlight: false })
    }
    segs.push({ text: raw.slice(idx, idx + needle.length), highlight: true })
    pos = idx + needle.length
  }
  return segs
})

async function fetchLogs() {
  try {
    const qs = new URLSearchParams({
      page: String(filter.page),
      page_size: String(filter.page_size),
    })
    if (filter.attack_type) qs.set('attack_type', filter.attack_type)
    if (filter.action) qs.set('action', filter.action)
    if (filter.client_ip.trim()) qs.set('client_ip', filter.client_ip.trim())
    if (filter.host.trim()) qs.set('host', filter.host.trim())
    if (filter.keyword.trim()) qs.set('keyword', filter.keyword.trim())

    const res = await api<{ items: AttackLogEvent[]; total: number; driver: string }>(
      `/api/v1/logs?${qs.toString()}`
    )
    logs.value = res.items || []
    total.value = res.total || 0
    driver.value = res.driver || 'sqlite_sharded'
  } catch (err: any) {
    toast(err.message || '查询攻击日志失败', 'error')
  }
}

function doSearch() {
  filter.page = 1
  fetchLogs()
}

function resetSearch() {
  filter.attack_type = ''
  filter.action = ''
  filter.client_ip = ''
  filter.host = ''
  filter.keyword = ''
  filter.page = 1
  fetchLogs()
}

function changePage(delta: number) {
  const next = filter.page + delta
  if (next >= 1 && next <= totalPages.value) {
    filter.page = next
    fetchLogs()
  }
}

async function allowFalsePositive(ev: AttackLogEvent) {
  const pathOnly = cleanSelectedPath.value
  try {
    await api('/api/v1/waf/exemptions', {
      method: 'POST',
      body: {
        uri: pathOnly,
        rule_id: ev.rule_id,
        remark: `从日志事件 ${ev.request_id} 误报一键加白`,
      },
    })
    toast(`已为路径 ${pathOnly} 豁免规则 ${ev.rule_id} 并热下发至 Nginx！`)
    selectedEvent.value = null
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function banAttackerIP(ev: AttackLogEvent) {
  try {
    await api('/api/v1/waf/dynamic-bans', {
      method: 'POST',
      body: { ip: ev.client_ip, ttl_sec: 3600, reason: ev.rule_id },
    })
    toast(`攻击源 IP ${ev.client_ip} 已加入共享内存动态封禁池 (1 小时)`)
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

onMounted(fetchLogs)
</script>

<template>
  <div>
    <div class="card" style="margin-bottom: 16px">
      <div style="display: grid; grid-template-columns: 1fr 1fr 1.1fr 1.1fr 1.5fr auto; gap: 10px; align-items: end">
        <div>
          <label class="form-label">攻击分类</label>
          <select v-model="filter.attack_type" class="select">
            <option value="">全部威胁类型</option>
            <option value="sqli">SQL 注入</option>
            <option value="xss">XSS 跨站</option>
            <option value="rce">RCE 命令执行</option>
            <option value="traversal">目录遍历</option>
            <option value="sensitive">敏感文件探测</option>
            <option value="scanner">恶意扫描器</option>
            <option value="upload">恶意上传</option>
            <option value="cc">CC 频率攻击</option>
            <option value="custom">自定义规则</option>
          </select>
        </div>
        <div>
          <label class="form-label">处置动作</label>
          <select v-model="filter.action" class="select">
            <option value="">全部动作</option>
            <option value="block">403 拦截</option>
            <option value="monitor">观察记录</option>
          </select>
        </div>
        <div>
          <label class="form-label">攻击源 IP</label>
          <input v-model="filter.client_ip" class="input mono" placeholder="例如 203.0.113" @keyup.enter="doSearch" />
        </div>
        <div>
          <label class="form-label">目标域名</label>
          <input v-model="filter.host" class="input mono" placeholder="例如 shop.demo" @keyup.enter="doSearch" />
        </div>
        <div>
          <label class="form-label">URI / Payload / Event ID 检索</label>
          <input
            v-model="filter.keyword"
            class="input mono"
            placeholder="输入关键词或拦截页 Event ID"
            @keyup.enter="doSearch"
          />
        </div>
        <div style="display: flex; gap: 6px">
          <button class="btn btn-primary" @click="doSearch">查询</button>
          <button class="btn" @click="resetSearch">重置</button>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div class="card-title">
          📜 攻击审计记录（共 {{ fmtNum(total) }} 条聚合记录）
          <span class="badge badge-info mono">存储驱动: {{ driver }}</span>
        </div>
        <div style="display: flex; align-items: center; gap: 8px; font-size: 12.5px">
          <button class="btn btn-sm" :disabled="filter.page <= 1" @click="changePage(-1)">上一页</button>
          <span>第 {{ filter.page }} / {{ totalPages }} 页</span>
          <button class="btn btn-sm" :disabled="filter.page >= totalPages" @click="changePage(1)">下一页</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>发生时间</th>
              <th>攻击类型 / 折叠</th>
              <th>处置</th>
              <th>攻击源 IP</th>
              <th>受访域名</th>
              <th>请求 URI</th>
              <th>命中规则</th>
              <th>审计操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!logs.length">
              <td colspan="8" class="empty-state">未检索到匹配的攻击审计记录</td>
            </tr>
            <tr v-for="ev in logs" :key="ev.request_id + '-' + ev.id">
              <td class="mono" style="white-space: nowrap">{{ fmtTime(ev.timestamp) }}</td>
              <td>
                <span class="badge" :class="getAttackMeta(ev.attack_type).cls">
                  {{ getAttackMeta(ev.attack_type).name }}
                </span>
                <span
                  v-if="ev.hit_count > 1"
                  class="badge badge-purple"
                  style="margin-left: 4px"
                  title="内存削峰折叠计数"
                >
                  ×{{ fmtNum(ev.hit_count) }} 折叠
                </span>
              </td>
              <td>
                <span v-if="ev.action === 'block'" class="badge badge-danger">403 阻断</span>
                <span v-else class="badge badge-warning">观察放行</span>
              </td>
              <td class="mono">{{ ev.client_ip }}</td>
              <td class="mono">{{ ev.host }}</td>
              <td
                class="mono"
                style="max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap"
                :title="ev.uri"
              >
                <span style="color: #60a5fa">{{ ev.method }}</span> {{ ev.uri }}
              </td>
              <td class="mono">
                <span class="badge badge-muted">{{ ev.rule_id }}</span>
              </td>
              <td>
                <button class="btn btn-sm btn-primary" @click="selectedEvent = ev">报文详情 / 加白</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Deep Packet Inspection Drawer -->
    <div
      v-if="selectedEvent"
      class="modal-backdrop"
      style="justify-content: flex-end; padding: 0"
      @click.self="selectedEvent = null"
    >
      <div class="drawer-panel">
        <div class="modal-header">
          <span>🔍 攻击报文深度审计 — Event #{{ selectedEvent.request_id }}</span>
          <button class="btn btn-sm" @click="selectedEvent = null">✕</button>
        </div>
        <div class="modal-body">
          <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px">
            <button class="btn btn-success" @click="allowFalsePositive(selectedEvent)">
              ✅ 误报一键加白 ({{ cleanSelectedPath }} + {{ selectedEvent.rule_id }})
            </button>
            <button class="btn btn-danger" @click="banAttackerIP(selectedEvent)">
              🚫 封禁该攻击源 IP ({{ selectedEvent.client_ip }})
            </button>
          </div>

          <div class="card" style="background: var(--bg-input); margin-bottom: 14px; padding: 14px">
            <div class="grid-2" style="gap: 10px; font-size: 12.5px">
              <div>
                <span style="color: var(--text-dim)">攻击分类：</span>
                <span class="badge" :class="getAttackMeta(selectedEvent.attack_type).cls">
                  {{ getAttackMeta(selectedEvent.attack_type).name }}
                </span>
              </div>
              <div>
                <span style="color: var(--text-dim)">命中规则 ID：</span>
                <span class="mono">{{ selectedEvent.rule_id }}</span>
              </div>
              <div>
                <span style="color: var(--text-dim)">首次捕获时间：</span>
                <span class="mono">{{ fmtTime(selectedEvent.timestamp) }}</span>
              </div>
              <div>
                <span style="color: var(--text-dim)">折叠聚合次数：</span>
                <strong style="color: #c084fc">{{ fmtNum(selectedEvent.hit_count) }} 次</strong>
              </div>
              <div>
                <span style="color: var(--text-dim)">客户端 IP：</span>
                <span class="mono">{{ selectedEvent.client_ip }}</span>
              </div>
              <div>
                <span style="color: var(--text-dim)">受保护域名：</span>
                <span class="mono">{{ selectedEvent.host }}</span>
              </div>
              <div style="grid-column: span 2">
                <span style="color: var(--text-dim)">命中字段位置：</span>
                <span class="badge badge-warning mono">{{ selectedEvent.matched_field }}</span>
              </div>
              <div style="grid-column: span 2">
                <span style="color: var(--text-dim)">触发特征片段：</span>
                <span class="payload-mark mono">{{ selectedEvent.matched_payload }}</span>
              </div>
            </div>
          </div>

          <div class="form-label">完整原始 HTTP 请求报文快照</div>
          <div class="http-raw-box">
            <template v-for="(seg, si) in rawRequestSegments" :key="si">
              <span v-if="seg.highlight" class="payload-mark">{{ seg.text }}</span>
              <template v-else>{{ seg.text }}</template>
            </template>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
