<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import type { TrafficStatsReport, TrafficBucketPoint } from '@/types'
import { api, fmtNum } from '@/api/client'
import { toast } from '@/composables/useToast'

type PeriodType = 'today' | 'yesterday' | '7d' | '30d' | 'custom'

function localDateStr(offsetDays = 0): string {
  const d = new Date()
  d.setDate(d.getDate() + offsetDays)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

const period = ref<PeriodType>('7d')
const startDate = ref(localDateStr(-6))
const endDate = ref(localDateStr(0))
const granularity = ref<'auto' | 'hour' | 'day'>('auto')
const selectedHost = ref('')

const report = ref<TrafficStatsReport | null>(null)
const loading = ref(false)
const seeding = ref(false)
const hoverIdx = ref<number | null>(null)

function fmtBytes(bytes?: number): string {
  const b = Number(bytes || 0)
  if (b <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = b
  let u = 0
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024
    u++
  }
  return `${val.toFixed(u === 0 ? 0 : 2)} ${units[u]}`
}

function pctStr(part: number, total: number): string {
  if (!total || total <= 0) return '0.0%'
  return `${((part / total) * 100).toFixed(1)}%`
}

async function fetchReport() {
  loading.value = true
  hoverIdx.value = null
  try {
    const qs = new URLSearchParams({
      period: period.value,
      granularity: granularity.value,
    })
    if (period.value === 'custom') {
      qs.set('start_date', startDate.value)
      qs.set('end_date', endDate.value)
    }
    if (selectedHost.value) {
      qs.set('host', selectedHost.value)
    }
    const res = await api<TrafficStatsReport>(`/api/v1/stats/traffic?${qs.toString()}`)
    report.value = res
    if (period.value !== 'custom') {
      startDate.value = res.start_date
      endDate.value = res.end_date
    }
  } catch (err: any) {
    toast(err.message || '加载访问统计报表失败', 'error')
  } finally {
    loading.value = false
  }
}

function selectPeriod(p: PeriodType) {
  period.value = p
  granularity.value = 'auto'
  if (p === 'custom' && (!startDate.value || !endDate.value)) {
    startDate.value = localDateStr(-13)
    endDate.value = localDateStr(0)
  }
  fetchReport()
}

async function seedDemoData() {
  seeding.value = true
  try {
    await api('/api/v1/stats/demo-seed', { method: 'POST', body: { days: 30 } })
    toast('已生成近 30 天多站点模拟访问统计数据，可切换日/周/月/自定义时段体验！')
    fetchReport()
  } catch (err: any) {
    toast(err.message, 'error')
  } finally {
    seeding.value = false
  }
}

function exportCSV() {
  if (!report.value?.daily_rows?.length) {
    return toast('当前无数据可导出', 'warn')
  }
  const headers = ['日期', '总请求(PV)', '独立访客(UV)', '正常放行', 'WAF拦截', '观察命中', '2xx成功', '3xx重定向', '4xx异常', '5xx错误', '响应流量(Bytes)']
  const lines = [headers.join(',')]
  for (const r of report.value.daily_rows) {
    lines.push([
      r.bucket_label,
      r.total_reqs,
      r.uv_count,
      r.normal_reqs,
      r.blocked_reqs,
      r.monitored_reqs,
      r.status_2xx,
      r.status_3xx,
      r.status_4xx,
      r.status_5xx,
      r.bytes_sent,
    ].join(','))
  }
  const blob = new Blob(['\uFEFF' + lines.join('\n')], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `btwaf_traffic_${report.value.start_date}_to_${report.value.end_date}.csv`
  a.click()
  URL.revokeObjectURL(url)
  toast('CSV 报表已导出下载')
}

// SVG Stacked Bar Chart Computations
const W = 860
const H = 250
const padL = 54
const padR = 18
const padT = 18
const padB = 34
const plotW = W - padL - padR
const plotH = H - padT - padB

const chartModel = computed(() => {
  const list = report.value?.series || []
  if (!list.length) return null
  let maxVal = 10
  for (const pt of list) {
    if (pt.total_reqs > maxVal) maxVal = pt.total_reqs
  }
  maxVal = Math.ceil(maxVal * 1.15)

  const n = list.length
  const slotW = plotW / n
  const barW = Math.max(4, Math.min(28, slotW * 0.62))

  const bars = list.map((pt, idx) => {
    const cx = padL + idx * slotW + slotW / 2
    const normH = ((pt.normal_reqs || 0) / maxVal) * plotH
    const blkH = ((pt.blocked_reqs || 0) / maxVal) * plotH
    const yNorm = padT + plotH - normH
    const yBlk = yNorm - blkH
    const shortLabel = pt.bucket_label.length === 10 ? pt.bucket_label.slice(5) : pt.bucket_label
    return {
      idx,
      pt,
      x: cx - barW / 2,
      cx,
      barW,
      yNorm,
      normH,
      yBlk,
      blkH,
      shortLabel,
    }
  })

  const grids = [0, 1, 2, 3, 4].map((g) => ({
    val: Math.round((maxVal * (4 - g)) / 4),
    y: padT + (g / 4) * plotH,
  }))

  const labelStep = Math.max(1, Math.ceil(n / 10))
  const xLabels = bars.filter((_, i) => i % labelStep === 0 || i === n - 1)

  return { bars, grids, xLabels, slotW }
})

const hoveredBar = computed<TrafficBucketPoint | null>(() => {
  if (hoverIdx.value === null || !report.value?.series?.length) return null
  return report.value.series[hoverIdx.value] || null
})

const statusItems = computed(() => {
  const s = report.value?.summary
  if (!s) return []
  const tot = Math.max(1, s.status_2xx + s.status_3xx + s.status_4xx + s.status_5xx)
  return [
    { label: '2xx 正常成功响应', count: s.status_2xx, pct: ((s.status_2xx / tot) * 100).toFixed(1), color: '#10b981' },
    { label: '3xx 重定向与协商缓存', count: s.status_3xx, pct: ((s.status_3xx / tot) * 100).toFixed(1), color: '#3b82f6' },
    { label: '4xx 客户端错误 / WAF 403 拦截', count: s.status_4xx, pct: ((s.status_4xx / tot) * 100).toFixed(1), color: '#f59e0b' },
    { label: '5xx 上游服务端异常', count: s.status_5xx, pct: ((s.status_5xx / tot) * 100).toFixed(1), color: '#ef4444' },
  ]
})

const maxHostReqs = computed(() => report.value?.top_hosts?.[0]?.total_reqs || 1)

const dailyAvgReqs = computed(() => {
  if (!report.value) return 0
  return Math.round((report.value.summary.total_reqs || 0) / Math.max(1, report.value.days_count))
})

onMounted(fetchReport)
</script>

<template>
  <div>
    <!-- Filter & Date Range Toolbar -->
    <div class="card" style="margin-bottom: 16px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px">
        <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
          <div class="tabs" style="margin-bottom: 0">
            <button class="tab-btn" :class="{ active: period === 'today' }" @click="selectPeriod('today')">
              今日 (按小时)
            </button>
            <button class="tab-btn" :class="{ active: period === 'yesterday' }" @click="selectPeriod('yesterday')">
              昨日 (按小时)
            </button>
            <button class="tab-btn" :class="{ active: period === '7d' }" @click="selectPeriod('7d')">
              按周 (近 7 天)
            </button>
            <button class="tab-btn" :class="{ active: period === '30d' }" @click="selectPeriod('30d')">
              按月 (近 30 天)
            </button>
            <button class="tab-btn" :class="{ active: period === 'custom' }" @click="selectPeriod('custom')">
              📅 自定义时间段
            </button>
          </div>

          <template v-if="period === 'custom'">
            <input v-model="startDate" type="date" class="input mono" style="width: 145px; padding: 6px 9px" />
            <span style="color: var(--text-dim)">至</span>
            <input v-model="endDate" type="date" class="input mono" style="width: 145px; padding: 6px 9px" />
            <select v-model="granularity" class="select" style="width: 125px; padding: 6px 9px">
              <option value="auto">自动粒度</option>
              <option value="day">按天聚合</option>
              <option value="hour">按小时 (≤3天)</option>
            </select>
            <button class="btn btn-sm btn-primary" @click="fetchReport">查询时段</button>
          </template>
        </div>

        <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
          <select
            v-model="selectedHost"
            class="select mono"
            style="width: 200px; padding: 6px 10px"
            @change="fetchReport"
          >
            <option value="">🌐 全部网站域名汇总</option>
            <option v-for="h in report?.available_hosts || []" :key="h" :value="h">
              {{ h }}
            </option>
          </select>
          <button class="btn btn-sm" :disabled="seeding" @click="seedDemoData">
            {{ seeding ? '生成中...' : '✨ 生成近 30 天演示数据' }}
          </button>
          <button class="btn btn-sm btn-primary" @click="exportCSV">📥 导出 CSV 报表</button>
        </div>
      </div>
    </div>

    <div v-if="loading && !report" class="empty-state">加载访问统计报表中...</div>

    <template v-else-if="report">
      <!-- 6 Summary KPI Cards -->
      <div
        style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; margin-bottom: 16px"
      >
        <div class="card kpi-card">
          <div class="kpi-label">
            <span>区间总访问请求数 (PV)</span>
            <span class="badge badge-info">{{ report.start_date }} ~ {{ report.end_date }}</span>
          </div>
          <div class="kpi-val" style="color: #60a5fa">{{ fmtNum(report.summary.total_reqs) }}</div>
          <div class="kpi-sub">
            共 {{ report.days_count }} 天 · 日均访问 {{ fmtNum(dailyAvgReqs) }} 次 · 存储库: {{ report.database_driver.toUpperCase() }}
          </div>
        </div>

        <div class="card kpi-card">
          <div class="kpi-label">
            <span>正常业务放行请求</span>
            <span class="badge badge-success">
              放行率 {{ pctStr(report.summary.normal_reqs, report.summary.total_reqs) }}
            </span>
          </div>
          <div class="kpi-val" style="color: #34d399">{{ fmtNum(report.summary.normal_reqs) }}</div>
          <div class="kpi-sub">估算独立访客 IP (UV): {{ fmtNum(report.summary.uv_count) }}</div>
        </div>

        <div class="card kpi-card">
          <div class="kpi-label">
            <span>WAF 恶意拦截请求</span>
            <span class="badge badge-danger">
              拦截率 {{ pctStr(report.summary.blocked_reqs, report.summary.total_reqs) }}
            </span>
          </div>
          <div class="kpi-val" style="color: #f87171">{{ fmtNum(report.summary.blocked_reqs) }}</div>
          <div class="kpi-sub">
            观察命中: {{ fmtNum(report.summary.monitored_reqs) }} · 出站总流量: {{ fmtBytes(report.summary.bytes_sent) }}
          </div>
        </div>
      </div>

      <!-- Main Stacked Bar Trend Chart -->
      <div class="card" style="margin-bottom: 16px">
        <div class="card-header" style="flex-wrap: wrap">
          <div class="card-title">
            📊 {{ report.granularity === 'hour' ? '每小时' : '每日' }}访问请求量与 WAF 拦截趋势对比
            <span v-if="selectedHost" class="badge badge-info mono">{{ selectedHost }}</span>
          </div>
          <div v-if="hoveredBar" class="mono" style="font-size: 12px; color: #e2e8f0">
            [{{ hoveredBar.bucket_label }}] 总请求: {{ fmtNum(hoveredBar.total_reqs) }} · 正常: {{ fmtNum(hoveredBar.normal_reqs) }} · 拦截: {{ fmtNum(hoveredBar.blocked_reqs) }} · UV: {{ fmtNum(hoveredBar.uv_count) }} · 流量: {{ fmtBytes(hoveredBar.bytes_sent) }}
          </div>
          <div v-else style="font-size: 12px; color: var(--text-dim)">鼠标移入柱状图可查看单日/单小时精确指标</div>
        </div>

        <div v-if="!chartModel || report.summary.total_reqs === 0" class="empty-state" style="padding: 46px 16px">
          所选时间段 ({{ report.start_date }} 至 {{ report.end_date }}) 暂无访问请求统计数据。<br />
          <span style="font-size: 12px">
            挂载 Linux Nginx 模块后将自动采集真实站点流量；也可点击右上角“✨ 生成近 30 天演示数据”立即体验日/周/月报表。
          </span>
        </div>

        <div v-else>
          <svg :viewBox="`0 0 ${W} ${H}`" style="width: 100%; height: 255px; display: block">
            <g v-for="(g, gi) in chartModel.grids" :key="gi">
              <line :x1="padL" :y1="g.y" :x2="W - padR" :y2="g.y" stroke="#1e293b" stroke-dasharray="3,3" />
              <text :x="padL - 8" :y="g.y + 4" fill="#64748b" font-size="10.5" text-anchor="end">
                {{ fmtNum(g.val) }}
              </text>
            </g>

            <g
              v-for="b in chartModel.bars"
              :key="b.idx"
              style="cursor: pointer"
              @mouseenter="hoverIdx = b.idx"
              @mouseleave="hoverIdx = null"
            >
              <!-- Invisible full-height hover hit column -->
              <rect
                :x="b.cx - chartModel.slotW / 2"
                :y="padT"
                :width="chartModel.slotW"
                :height="plotH"
                :fill="hoverIdx === b.idx ? 'rgba(59, 130, 246, 0.08)' : 'transparent'"
              />
              <!-- Normal traffic bar -->
              <rect
                :x="b.x"
                :y="b.yNorm"
                :width="b.barW"
                :height="Math.max(0, b.normH)"
                rx="2"
                fill="#3b82f6"
                :opacity="hoverIdx === null || hoverIdx === b.idx ? 0.9 : 0.55"
              />
              <!-- WAF blocked stacked top bar -->
              <rect
                v-if="b.blkH > 0"
                :x="b.x"
                :y="b.yBlk"
                :width="b.barW"
                :height="Math.max(2, b.blkH)"
                rx="2"
                fill="#ef4444"
              />
            </g>

            <text
              v-for="xl in chartModel.xLabels"
              :key="xl.idx"
              :x="xl.cx"
              :y="H - 9"
              fill="#64748b"
              font-size="10.5"
              text-anchor="middle"
            >
              {{ xl.shortLabel }}
            </text>
          </svg>

          <div style="display: flex; gap: 20px; justify-content: center; font-size: 12px; color: var(--text-muted)">
            <span><span class="dot" style="background: #3b82f6; margin-right: 6px"></span>正常业务访问请求</span>
            <span><span class="dot" style="background: #ef4444; margin-right: 6px"></span>WAF 恶意拦截请求</span>
          </div>
        </div>
      </div>

      <!-- Status Code Distribution & Top Website Ranking -->
      <div class="grid-2" style="margin-bottom: 16px">
        <div class="card">
          <div class="card-header">
            <div class="card-title">📡 HTTP 响应状态码结构分析</div>
            <span class="mono" style="font-size: 12px; color: var(--text-muted)">
              出站总流量: {{ fmtBytes(report.summary.bytes_sent) }}
            </span>
          </div>
          <div v-for="st in statusItems" :key="st.label" class="rank-row" style="margin-bottom: 14px">
            <div class="rank-meta">
              <span style="display: flex; align-items: center; gap: 7px">
                <span class="dot" :style="{ background: st.color }"></span>
                <span>{{ st.label }}</span>
              </span>
              <span class="mono">{{ fmtNum(st.count) }} ({{ st.pct }}%)</span>
            </div>
            <div class="rank-bar-bg">
              <div class="rank-bar-fill" :style="{ width: `${Math.max(2, Number(st.pct))}%`, background: st.color }"></div>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div class="card-title">🌐 各网站域名访问量排行</div>
          </div>
          <div v-if="!report.top_hosts?.length" class="empty-state">所选时段暂无站点流量记录</div>
          <div v-for="h in report.top_hosts" :key="h.host" class="rank-row">
            <div class="rank-meta">
              <span class="mono" style="font-weight: 600">{{ h.host }}</span>
              <span class="mono" style="color: var(--text-muted)">
                PV {{ fmtNum(h.total_reqs) }} · 拦截
                <span style="color: #f87171">{{ fmtNum(h.blocked_reqs) }}</span> · {{ fmtBytes(h.bytes_sent) }}
              </span>
            </div>
            <div class="rank-bar-bg">
              <div
                class="rank-bar-fill"
                :style="{ width: `${Math.max(4, Math.round((h.total_reqs / maxHostReqs) * 100))}%` }"
              ></div>
            </div>
          </div>
        </div>
      </div>

      <!-- Daily Breakdown Detail Table -->
      <div class="card">
        <div class="card-header">
          <div class="card-title">📅 每日访问请求与安全拦截明细表（{{ report.start_date }} 至 {{ report.end_date }}）</div>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>统计日期</th>
                <th>总访问请求 (PV)</th>
                <th>独立访客 (UV)</th>
                <th>正常放行请求</th>
                <th>WAF 拦截数 (拦截率)</th>
                <th>2xx 成功</th>
                <th>3xx 跳转</th>
                <th>4xx 异常</th>
                <th>5xx 错误</th>
                <th>响应总流量</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in report.daily_rows" :key="row.bucket_label">
                <td class="mono" style="font-weight: 600">{{ row.bucket_label }}</td>
                <td class="mono" style="color: #60a5fa; font-weight: 600">{{ fmtNum(row.total_reqs) }}</td>
                <td class="mono">{{ fmtNum(row.uv_count) }}</td>
                <td class="mono" style="color: #34d399">{{ fmtNum(row.normal_reqs) }}</td>
                <td class="mono">
                  <span style="color: #f87171">{{ fmtNum(row.blocked_reqs) }}</span>
                  <span style="color: var(--text-dim); font-size: 11.5px; margin-left: 4px">
                    ({{ pctStr(row.blocked_reqs, row.total_reqs) }})
                  </span>
                </td>
                <td class="mono">{{ fmtNum(row.status_2xx) }}</td>
                <td class="mono">{{ fmtNum(row.status_3xx) }}</td>
                <td class="mono" style="color: #fbbf24">{{ fmtNum(row.status_4xx) }}</td>
                <td class="mono" :style="{ color: row.status_5xx > 0 ? '#f87171' : 'inherit' }">
                  {{ fmtNum(row.status_5xx) }}
                </td>
                <td class="mono">{{ fmtBytes(row.bytes_sent) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>
  </div>
</template>
