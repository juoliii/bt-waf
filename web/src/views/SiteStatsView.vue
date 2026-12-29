<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import type { SiteTrafficReport, SiteTrafficStatItem, TrafficStatsReport } from '@/types'
import { api, fmtNum } from '@/api/client'
import { toast } from '@/composables/useToast'

type PeriodType = 'today' | 'yesterday' | '7d' | '30d' | 'custom'
type SortField = 'total_reqs' | 'uv_count' | 'normal_reqs' | 'blocked_reqs' | 'bytes_sent' | 'status_5xx'
type ChartMetric = 'total_reqs' | 'uv_count' | 'normal_reqs' | 'blocked_reqs' | 'bytes_sent'

function localDateStr(offsetDays = 0): string {
  const d = new Date()
  d.setDate(d.getDate() + offsetDays)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

const period = ref<PeriodType>('today')
const startDate = ref(localDateStr(0))
const endDate = ref(localDateStr(0))
const keyword = ref('')

const sortBy = ref<SortField>('total_reqs')
const sortDesc = ref(true)
const chartMetric = ref<ChartMetric>('total_reqs')

const report = ref<SiteTrafficReport | null>(null)
const loading = ref(false)

// Per-Site Drilldown Drawer State
const drillSite = ref<SiteTrafficStatItem | null>(null)
const drillReport = ref<TrafficStatsReport | null>(null)
const drillLoading = ref(false)

const metricLabelMap: Record<ChartMetric, string> = {
  total_reqs: '总请求数 (PV)',
  uv_count: '独立访客 (UV)',
  normal_reqs: '正常放行请求',
  blocked_reqs: 'WAF 恶意拦截',
  bytes_sent: '响应总流量',
}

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

function wafModeBadge(mode: string) {
  if (mode === 'block') return { text: '拦截模式', cls: 'badge-success' }
  if (mode === 'monitor') return { text: '观察模式', cls: 'badge-warning' }
  if (mode === 'off') return { text: '直通关闭', cls: 'badge-muted' }
  return { text: '默认防护', cls: 'badge-info' }
}

async function fetchSiteReport() {
  loading.value = true
  try {
    const qs = new URLSearchParams({ period: period.value })
    if (period.value === 'custom') {
      qs.set('start_date', startDate.value)
      qs.set('end_date', endDate.value)
    }
    const res = await api<SiteTrafficReport>(`/api/v1/stats/sites?${qs.toString()}`)
    report.value = res
    if (period.value !== 'custom') {
      startDate.value = res.start_date
      endDate.value = res.end_date
    }
  } catch (err: any) {
    toast(err.message || '加载站点统计报表失败', 'error')
  } finally {
    loading.value = false
  }
}

function selectPeriod(p: PeriodType) {
  period.value = p
  if (p === 'custom' && (!startDate.value || !endDate.value)) {
    startDate.value = localDateStr(-6)
    endDate.value = localDateStr(0)
  }
  fetchSiteReport()
}

function toggleSort(field: SortField) {
  if (sortBy.value === field) {
    sortDesc.value = !sortDesc.value
  } else {
    sortBy.value = field
    sortDesc.value = true
  }
}

function sortArrow(field: SortField): string {
  if (sortBy.value !== field) return '↕'
  return sortDesc.value ? '↓' : '↑'
}

const filteredSites = computed<SiteTrafficStatItem[]>(() => {
  const list = report.value?.sites || []
  const kw = keyword.value.trim().toLowerCase()
  const matched = kw
    ? list.filter((s) => s.host.toLowerCase().includes(kw) || (s.site_name || '').toLowerCase().includes(kw))
    : [...list]

  matched.sort((a, b) => {
    const av = a[sortBy.value] || 0
    const bv = b[sortBy.value] || 0
    if (av !== bv) {
      return sortDesc.value ? bv - av : av - bv
    }
    return a.host.localeCompare(b.host)
  })
  return matched
})

const chartRows = computed(() => {
  const list = [...(report.value?.sites || [])]
  const m = chartMetric.value
  list.sort((a, b) => (b[m] || 0) - (a[m] || 0))
  const top = list.slice(0, 12)
  const maxVal = Math.max(1, top[0]?.[m] || 1)
  return top.map((s) => {
    const val = s[m] || 0
    const widthPct = val > 0 ? Math.max(2, Math.round((val / maxVal) * 100)) : 0
    const normPctOfSite = s.total_reqs > 0 ? Math.round((s.normal_reqs / s.total_reqs) * 100) : 100
    return {
      site: s,
      val,
      displayVal: m === 'bytes_sent' ? fmtBytes(val) : fmtNum(val),
      widthPct,
      normPctOfSite,
    }
  })
})

async function openSiteDrilldown(site: SiteTrafficStatItem) {
  drillSite.value = site
  drillReport.value = null
  drillLoading.value = true
  try {
    const qs = new URLSearchParams({
      period: period.value,
      host: site.host,
    })
    if (period.value === 'custom') {
      qs.set('start_date', startDate.value)
      qs.set('end_date', endDate.value)
    }
    drillReport.value = await api<TrafficStatsReport>(`/api/v1/stats/traffic?${qs.toString()}`)
  } catch (err: any) {
    toast(err.message || '加载站点分时趋势失败', 'error')
  } finally {
    drillLoading.value = false
  }
}

const drillMaxReqs = computed(() => {
  let m = 10
  for (const pt of drillReport.value?.series || []) {
    if (pt.total_reqs > m) m = pt.total_reqs
  }
  return Math.ceil(m * 1.15)
})

function exportSiteCSV() {
  if (!filteredSites.value.length || !report.value) {
    return toast('当前无站点统计数据可导出', 'warn')
  }
  const headers = [
    '站点域名',
    '网站名称',
    '站点类型',
    'WAF模式',
    '总请求(PV)',
    '独立访客(UV)',
    '正常放行请求',
    '正常放行率',
    'WAF拦截请求',
    '观察命中',
    '2xx成功',
    '3xx重定向',
    '4xx客户端异常',
    '5xx服务端错误',
    '响应总流量(Bytes)',
  ]
  const lines = [headers.join(',')]
  for (const s of filteredSites.value) {
    const safeName = `"${(s.site_name || s.host).replace(/"/g, '""')}"`
    lines.push([
      s.host,
      safeName,
      s.managed ? '托管站点' : '已有站点',
      s.waf_mode || 'block',
      s.total_reqs,
      s.uv_count,
      s.normal_reqs,
      pctStr(s.normal_reqs, s.total_reqs),
      s.blocked_reqs,
      s.monitored_reqs,
      s.status_2xx,
      s.status_3xx,
      s.status_4xx,
      s.status_5xx,
      s.bytes_sent,
    ].join(','))
  }
  const blob = new Blob(['\uFEFF' + lines.join('\n')], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `btwaf_sites_${report.value.start_date}_to_${report.value.end_date}.csv`
  a.click()
  URL.revokeObjectURL(url)
  toast('站点维度统计 CSV 报表已导出')
}

onMounted(fetchSiteReport)
</script>

<template>
  <div>
    <!-- Top Date Period & Search Toolbar -->
    <div class="card" style="margin-bottom: 16px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px">
        <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
          <div class="tabs" style="margin-bottom: 0">
            <button class="tab-btn" :class="{ active: period === 'today' }" @click="selectPeriod('today')">
              今日
            </button>
            <button class="tab-btn" :class="{ active: period === 'yesterday' }" @click="selectPeriod('yesterday')">
              昨日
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
            <button class="btn btn-sm btn-primary" @click="fetchSiteReport">查询时段</button>
          </template>
        </div>

        <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
          <input
            v-model="keyword"
            class="input mono"
            placeholder="搜索域名或站点名称..."
            style="width: 210px; padding: 6px 10px"
          />
          <button class="btn btn-sm" @click="fetchSiteReport">刷新</button>
          <button class="btn btn-sm btn-primary" @click="exportSiteCSV">📥 导出站点 CSV</button>
        </div>
      </div>
    </div>

    <div v-if="loading && !report" class="empty-state">正在汇总各站点统计数据...</div>

    <template v-else-if="report">
      <!-- 4 Global Site Summary KPI Cards -->
      <div class="grid-4" style="margin-bottom: 16px">
        <div class="card kpi-card">
          <div class="kpi-label">
            <span>统计站点总数</span>
            <span class="badge badge-info">{{ report.start_date }} ~ {{ report.end_date }}</span>
          </div>
          <div class="kpi-val" style="color: #c084fc">
            {{ fmtNum(report.total_sites) }}
            <span style="font-size: 13px; color: var(--text-muted); font-weight: 400">
              个站点 ({{ fmtNum(report.active_sites) }} 个有访问)
            </span>
          </div>
          <div class="kpi-sub">跨度 {{ report.days_count }} 天 · 存储驱动: {{ report.database_driver.toUpperCase() }}</div>
        </div>

        <div class="card kpi-card">
          <div class="kpi-label">
            <span>全部站点总请求 (PV)</span>
            <span class="badge badge-info">UV: {{ fmtNum(report.summary.uv_count) }}</span>
          </div>
          <div class="kpi-val" style="color: #60a5fa">{{ fmtNum(report.summary.total_reqs) }}</div>
          <div class="kpi-sub">独立访客累计 (UV): {{ fmtNum(report.summary.uv_count) }}</div>
        </div>

        <div class="card kpi-card">
          <div class="kpi-label">
            <span>正常放行请求总数</span>
            <span class="badge badge-success">
              放行率 {{ pctStr(report.summary.normal_reqs, report.summary.total_reqs) }}
            </span>
          </div>
          <div class="kpi-val" style="color: #34d399">{{ fmtNum(report.summary.normal_reqs) }}</div>
          <div class="kpi-sub">
            2xx 响应: {{ fmtNum(report.summary.status_2xx) }} · 3xx 重定向: {{ fmtNum(report.summary.status_3xx) }}
          </div>
        </div>

        <div class="card kpi-card">
          <div class="kpi-label">
            <span>WAF 拦截 &amp; 响应流量</span>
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

      <!-- Visual Multi-Site Horizontal Comparison Chart -->
      <div class="card" style="margin-bottom: 16px">
        <div class="card-header" style="flex-wrap: wrap; gap: 10px">
          <div class="card-title">
            📊 各站点核心指标横向对比排行（{{ metricLabelMap[chartMetric] }}）
          </div>
          <div class="tabs" style="margin-bottom: 0">
            <button
              class="tab-btn"
              :class="{ active: chartMetric === 'total_reqs' }"
              @click="chartMetric = 'total_reqs'"
            >
              总请求 (PV)
            </button>
            <button
              class="tab-btn"
              :class="{ active: chartMetric === 'uv_count' }"
              @click="chartMetric = 'uv_count'"
            >
              独立访客 (UV)
            </button>
            <button
              class="tab-btn"
              :class="{ active: chartMetric === 'normal_reqs' }"
              @click="chartMetric = 'normal_reqs'"
            >
              正常请求
            </button>
            <button
              class="tab-btn"
              :class="{ active: chartMetric === 'blocked_reqs' }"
              @click="chartMetric = 'blocked_reqs'"
            >
              WAF 拦截
            </button>
            <button
              class="tab-btn"
              :class="{ active: chartMetric === 'bytes_sent' }"
              @click="chartMetric = 'bytes_sent'"
            >
              响应流量
            </button>
          </div>
        </div>

        <div v-if="!chartRows.length || report.summary.total_reqs === 0" class="empty-state" style="padding: 34px 16px">
          所选时段 ({{ report.start_date }} 至 {{ report.end_date }}) 各站点暂无访问流量记录
        </div>
        <div v-else style="display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px 24px">
          <div v-for="row in chartRows" :key="row.site.host" class="rank-row" style="margin-bottom: 4px">
            <div class="rank-meta">
              <span style="display: flex; align-items: center; gap: 6px; overflow: hidden">
                <strong class="mono" style="color: #f8fafc">{{ row.site.host }}</strong>
                <span
                  v-if="row.site.site_name && row.site.site_name !== row.site.host"
                  style="font-size: 11.5px; color: var(--text-dim)"
                >
                  ({{ row.site.site_name }})
                </span>
              </span>
              <span class="mono" style="font-size: 12px">
                <strong style="color: #e2e8f0">{{ row.displayVal }}</strong>
                <span v-if="chartMetric === 'total_reqs'" style="color: var(--text-dim); margin-left: 4px">
                  ({{ pctStr(row.site.total_reqs, report.summary.total_reqs) }})
                </span>
              </span>
            </div>
            <div class="rank-bar-bg" style="height: 8px; display: flex; overflow: hidden">
              <template v-if="chartMetric === 'total_reqs'">
                <div
                  style="height: 100%; background: #3b82f6; transition: width 0.25s"
                  :style="{ width: `${(row.widthPct * row.normPctOfSite) / 100}%` }"
                  :title="`正常放行: ${fmtNum(row.site.normal_reqs)}`"
                ></div>
                <div
                  style="height: 100%; background: #ef4444; transition: width 0.25s"
                  :style="{ width: `${(row.widthPct * (100 - row.normPctOfSite)) / 100}%` }"
                  :title="`WAF 拦截: ${fmtNum(row.site.blocked_reqs)}`"
                ></div>
              </template>
              <div
                v-else
                class="rank-bar-fill"
                :style="{
                  width: `${row.widthPct}%`,
                  background:
                    chartMetric === 'blocked_reqs'
                      ? '#ef4444'
                      : chartMetric === 'normal_reqs'
                        ? '#10b981'
                        : chartMetric === 'uv_count'
                          ? '#8b5cf6'
                          : '#38bdf8',
                }"
              ></div>
            </div>
          </div>
        </div>
      </div>

      <!-- Site-by-Site Detailed Metrics Table -->
      <div class="card">
        <div class="card-header" style="flex-wrap: wrap">
          <div class="card-title">
            🏢 各站点访问与防护统计明细表（点击表头可按指标排序，共 {{ filteredSites.length }} 个站点）
          </div>
          <span style="font-size: 12px; color: var(--text-dim)">
            统计区间：{{ report.start_date }} 至 {{ report.end_date }}
          </span>
        </div>

        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>站点域名 / 名称</th>
                <th>防护模式</th>
                <th style="cursor: pointer; user-select: none" @click="toggleSort('total_reqs')">
                  总请求 (PV) {{ sortArrow('total_reqs') }}
                </th>
                <th style="cursor: pointer; user-select: none" @click="toggleSort('uv_count')">
                  独立访客 (UV) {{ sortArrow('uv_count') }}
                </th>
                <th style="cursor: pointer; user-select: none" @click="toggleSort('normal_reqs')">
                  正常请求 (放行率) {{ sortArrow('normal_reqs') }}
                </th>
                <th style="cursor: pointer; user-select: none" @click="toggleSort('blocked_reqs')">
                  WAF 拦截 / 观察 {{ sortArrow('blocked_reqs') }}
                </th>
                <th style="cursor: pointer; user-select: none" @click="toggleSort('status_5xx')">
                  状态码 (2xx / 3xx / 4xx / 5xx) {{ sortArrow('status_5xx') }}
                </th>
                <th style="cursor: pointer; user-select: none" @click="toggleSort('bytes_sent')">
                  出站流量 {{ sortArrow('bytes_sent') }}
                </th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!filteredSites.length">
                <td colspan="9" class="empty-state">暂无匹配的站点统计记录</td>
              </tr>
              <tr v-for="s in filteredSites" :key="s.host">
                <td>
                  <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
                    <strong class="mono" style="color: #f8fafc">{{ s.host }}</strong>
                    <span v-if="s.managed" class="badge badge-info">托管站点</span>
                  </div>
                  <div
                    v-if="s.site_name && s.site_name !== s.host"
                    style="font-size: 11.5px; color: var(--text-dim); margin-top: 2px"
                  >
                    {{ s.site_name }}
                  </div>
                </td>
                <td>
                  <span class="badge" :class="wafModeBadge(s.waf_mode).cls">
                    {{ wafModeBadge(s.waf_mode).text }}
                  </span>
                </td>
                <td class="mono">
                  <strong style="color: #60a5fa">{{ fmtNum(s.total_reqs) }}</strong>
                  <span style="font-size: 11.5px; color: var(--text-dim); margin-left: 4px">
                    ({{ pctStr(s.total_reqs, report.summary.total_reqs) }})
                  </span>
                </td>
                <td class="mono" style="color: #c084fc; font-weight: 600">
                  {{ fmtNum(s.uv_count) }}
                </td>
                <td class="mono">
                  <span style="color: #34d399; font-weight: 600">{{ fmtNum(s.normal_reqs) }}</span>
                  <span style="font-size: 11.5px; color: var(--text-dim); margin-left: 4px">
                    ({{ pctStr(s.normal_reqs, s.total_reqs) }})
                  </span>
                </td>
                <td class="mono">
                  <span :style="{ color: s.blocked_reqs > 0 ? '#f87171' : 'var(--text-muted)', fontWeight: 600 }">
                    {{ fmtNum(s.blocked_reqs) }}
                  </span>
                  <span v-if="s.monitored_reqs > 0" style="font-size: 11.5px; color: #fbbf24; margin-left: 5px">
                    / 观察 {{ fmtNum(s.monitored_reqs) }}
                  </span>
                </td>
                <td class="mono" style="font-size: 12px; white-space: nowrap">
                  <span style="color: #10b981" title="2xx 成功">{{ fmtNum(s.status_2xx) }}</span>
                  <span style="color: var(--text-dim)"> / </span>
                  <span style="color: #3b82f6" title="3xx 重定向">{{ fmtNum(s.status_3xx) }}</span>
                  <span style="color: var(--text-dim)"> / </span>
                  <span style="color: #f59e0b" title="4xx 客户端错误或403拦截">{{ fmtNum(s.status_4xx) }}</span>
                  <span style="color: var(--text-dim)"> / </span>
                  <span :style="{ color: s.status_5xx > 0 ? '#ef4444' : 'var(--text-muted)' }" title="5xx 服务端异常">
                    {{ fmtNum(s.status_5xx) }}
                  </span>
                </td>
                <td class="mono">{{ fmtBytes(s.bytes_sent) }}</td>
                <td>
                  <button class="btn btn-sm btn-primary" @click="openSiteDrilldown(s)">📈 分时趋势</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>

    <!-- Single-Site Hourly / Daily Trend Drilldown Drawer -->
    <div
      v-if="drillSite"
      class="modal-backdrop"
      style="justify-content: flex-end; padding: 0"
      @click.self="drillSite = null"
    >
      <div class="drawer-panel" style="max-width: 720px; width: 100%">
        <div class="modal-header">
          <span>
            📈 站点分时流量与防护趋势 — <strong class="mono">{{ drillSite.host }}</strong>
            <span v-if="drillReport" style="font-size: 12px; color: var(--text-muted); margin-left: 8px">
              ({{ drillReport.start_date }} ~ {{ drillReport.end_date }})
            </span>
          </span>
          <button class="btn btn-sm" @click="drillSite = null">✕</button>
        </div>
        <div class="modal-body">
          <div v-if="drillLoading" class="empty-state">加载站点分时明细中...</div>
          <template v-else-if="drillReport">
            <div class="grid-4" style="margin-bottom: 14px">
              <div class="card" style="background: var(--bg-input); padding: 10px 12px">
                <div style="font-size: 11.5px; color: var(--text-dim)">站点总 PV</div>
                <div class="mono" style="font-size: 17px; font-weight: 700; color: #60a5fa">
                  {{ fmtNum(drillReport.summary.total_reqs) }}
                </div>
              </div>
              <div class="card" style="background: var(--bg-input); padding: 10px 12px">
                <div style="font-size: 11.5px; color: var(--text-dim)">独立访客 UV</div>
                <div class="mono" style="font-size: 17px; font-weight: 700; color: #c084fc">
                  {{ fmtNum(drillReport.summary.uv_count) }}
                </div>
              </div>
              <div class="card" style="background: var(--bg-input); padding: 10px 12px">
                <div style="font-size: 11.5px; color: var(--text-dim)">正常放行</div>
                <div class="mono" style="font-size: 17px; font-weight: 700; color: #34d399">
                  {{ fmtNum(drillReport.summary.normal_reqs) }}
                </div>
              </div>
              <div class="card" style="background: var(--bg-input); padding: 10px 12px">
                <div style="font-size: 11.5px; color: var(--text-dim)">WAF 拦截</div>
                <div class="mono" style="font-size: 17px; font-weight: 700; color: #f87171">
                  {{ fmtNum(drillReport.summary.blocked_reqs) }}
                </div>
              </div>
            </div>

            <!-- Compact Bar Chart inside Drawer -->
            <div class="card" style="background: var(--bg-input); padding: 14px; margin-bottom: 14px">
              <div style="font-size: 12.5px; font-weight: 600; margin-bottom: 10px">
                {{ drillReport.granularity === 'hour' ? '按小时' : '按天' }}请求趋势（蓝: 正常请求 · 红: WAF 拦截）
              </div>
              <div style="display: flex; align-items: flex-end; gap: 4px; height: 150px; padding-top: 10px">
                <div
                  v-for="(pt, idx) in drillReport.series"
                  :key="idx"
                  style="flex: 1; display: flex; flex-direction: column; justify-content: flex-end; height: 100%"
                  :title="`${pt.bucket_label} | PV: ${pt.total_reqs} | UV: ${pt.uv_count} | 正常: ${pt.normal_reqs} | 拦截: ${pt.blocked_reqs}`"
                >
                  <div
                    v-if="pt.blocked_reqs > 0"
                    style="background: #ef4444; width: 100%; border-radius: 2px 2px 0 0; min-height: 2px"
                    :style="{ height: `${(pt.blocked_reqs / drillMaxReqs) * 100}%` }"
                  ></div>
                  <div
                    style="background: #3b82f6; width: 100%; border-radius: 2px 2px 0 0"
                    :style="{ height: `${Math.max(pt.normal_reqs > 0 ? 2 : 0, (pt.normal_reqs / drillMaxReqs) * 100)}%` }"
                  ></div>
                </div>
              </div>
              <div
                style="display: flex; justify-content: space-between; font-size: 11px; color: var(--text-dim); margin-top: 6px"
                class="mono"
              >
                <span>{{ drillReport.series[0]?.bucket_label }}</span>
                <span>{{ drillReport.series[Math.floor(drillReport.series.length / 2)]?.bucket_label }}</span>
                <span>{{ drillReport.series[drillReport.series.length - 1]?.bucket_label }}</span>
              </div>
            </div>

            <!-- Hourly / Daily Table for This Site -->
            <div class="table-wrap">
              <table class="data-table">
                <thead>
                  <tr>
                    <th>{{ drillReport.granularity === 'hour' ? '时段' : '日期' }}</th>
                    <th>PV 总请求</th>
                    <th>UV</th>
                    <th>正常请求</th>
                    <th>WAF 拦截</th>
                    <th>2xx / 4xx / 5xx</th>
                    <th>流量</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="pt in drillReport.granularity === 'hour' ? drillReport.series : drillReport.daily_rows"
                    :key="pt.bucket_label"
                  >
                    <td class="mono">{{ pt.bucket_label }}</td>
                    <td class="mono" style="color: #60a5fa; font-weight: 600">{{ fmtNum(pt.total_reqs) }}</td>
                    <td class="mono" style="color: #c084fc">{{ fmtNum(pt.uv_count) }}</td>
                    <td class="mono" style="color: #34d399">{{ fmtNum(pt.normal_reqs) }}</td>
                    <td class="mono" :style="{ color: pt.blocked_reqs > 0 ? '#f87171' : 'var(--text-muted)' }">
                      {{ fmtNum(pt.blocked_reqs) }}
                    </td>
                    <td class="mono" style="font-size: 11.5px">
                      {{ fmtNum(pt.status_2xx) }} / {{ fmtNum(pt.status_4xx) }} / {{ fmtNum(pt.status_5xx) }}
                    </td>
                    <td class="mono">{{ fmtBytes(pt.bytes_sent) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>
        </div>
      </div>
    </div>
  </div>
</template>
