<script setup lang="ts">
import { computed, ref } from 'vue'
import type { MinuteMetric } from '@/types'
import { fmtShortTime, fmtNum } from '@/api/client'

const props = defineProps<{
  series: MinuteMetric[]
}>()

const W = 720
const H = 220
const padL = 44
const padR = 16
const padT = 16
const padB = 28
const plotW = W - padL - padR
const plotH = H - padT - padB

const hoverIdx = ref<number | null>(null)

const maxY = computed(() => {
  let m = 10
  for (const pt of props.series || []) {
    const tot = Number(pt.total_reqs || 0)
    const blk = Number(pt.blocked_reqs || 0) + Number(pt.monitored_reqs || 0)
    if (tot > m) m = tot
    if (blk > m) m = blk
  }
  return Math.ceil(m * 1.15)
})

function xAt(i: number, n: number) {
  return padL + (n <= 1 ? plotW / 2 : (i / (n - 1)) * plotW)
}

function yAt(v: number, maxVal: number) {
  return padT + plotH - (Math.min(v, maxVal) / maxVal) * plotH
}

const chartData = computed(() => {
  const list = props.series || []
  const n = list.length
  if (!n) return null
  const m = maxY.value

  const totalPts = list.map((p, i) => `${xAt(i, n).toFixed(1)},${yAt(p.total_reqs || 0, m).toFixed(1)}`)
  const blockPts = list.map((p, i) => `${xAt(i, n).toFixed(1)},${yAt(p.blocked_reqs || 0, m).toFixed(1)}`)

  const totalArea = `M ${padL},${padT + plotH} L ${totalPts.join(' L ')} L ${xAt(n - 1, n).toFixed(1)},${padT + plotH} Z`
  const blockArea = `M ${padL},${padT + plotH} L ${blockPts.join(' L ')} L ${xAt(n - 1, n).toFixed(1)},${padT + plotH} Z`

  const grids = [0, 1, 2, 3, 4].map((g) => ({
    val: Math.round((m * (4 - g)) / 4),
    y: padT + (g / 4) * plotH,
  }))

  const xLabels: { x: number; label: string }[] = []
  const step = Math.max(1, Math.floor(n / 6))
  for (let i = 0; i < n; i += step) {
    xLabels.push({ x: xAt(i, n), label: fmtShortTime(list[i].minute_ts) })
  }

  return {
    n,
    totalPolyline: totalPts.join(' '),
    blockPolyline: blockPts.join(' '),
    totalArea,
    blockArea,
    grids,
    xLabels,
  }
})

const hoverPoint = computed(() => {
  if (hoverIdx.value === null || !props.series?.length) return null
  const idx = Math.max(0, Math.min(props.series.length - 1, hoverIdx.value))
  const pt = props.series[idx]
  return {
    pt,
    x: xAt(idx, props.series.length),
    yTot: yAt(pt.total_reqs || 0, maxY.value),
    yBlk: yAt(pt.blocked_reqs || 0, maxY.value),
    time: fmtShortTime(pt.minute_ts),
  }
})

function onSvgMove(e: MouseEvent) {
  const n = props.series?.length || 0
  if (n <= 1) return
  const svg = e.currentTarget as SVGSVGElement
  const rect = svg.getBoundingClientRect()
  const relX = ((e.clientX - rect.left) / rect.width) * W
  const ratio = Math.max(0, Math.min(1, (relX - padL) / plotW))
  hoverIdx.value = Math.round(ratio * (n - 1))
}
</script>

<template>
  <div v-if="!chartData" class="empty-state">暂无时序流量数据</div>
  <div v-else style="position: relative">
    <svg
      :viewBox="`0 0 ${W} ${H}`"
      style="width: 100%; height: 225px; display: block; cursor: crosshair"
      @mousemove="onSvgMove"
      @mouseleave="hoverIdx = null"
    >
      <defs>
        <linearGradient id="vGradTotal" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.34" />
          <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.0" />
        </linearGradient>
        <linearGradient id="vGradBlock" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#ef4444" stop-opacity="0.42" />
          <stop offset="100%" stop-color="#ef4444" stop-opacity="0.0" />
        </linearGradient>
      </defs>

      <g v-for="(g, gi) in chartData.grids" :key="gi">
        <line :x1="padL" :y1="g.y" :x2="W - padR" :y2="g.y" stroke="#1e293b" stroke-dasharray="3,3" />
        <text :x="padL - 8" :y="g.y + 4" fill="#64748b" font-size="10.5" text-anchor="end">{{ g.val }}</text>
      </g>

      <path :d="chartData.totalArea" fill="url(#vGradTotal)" />
      <polyline fill="none" stroke="#3b82f6" stroke-width="2" :points="chartData.totalPolyline" />

      <path :d="chartData.blockArea" fill="url(#vGradBlock)" />
      <polyline fill="none" stroke="#ef4444" stroke-width="2" :points="chartData.blockPolyline" />

      <g v-if="hoverPoint">
        <line :x1="hoverPoint.x" :y1="padT" :x2="hoverPoint.x" :y2="padT + plotH" stroke="#475569" stroke-dasharray="3,3" />
        <circle :cx="hoverPoint.x" :cy="hoverPoint.yTot" r="4" fill="#3b82f6" />
        <circle :cx="hoverPoint.x" :cy="hoverPoint.yBlk" r="4" fill="#ef4444" />
      </g>

      <text
        v-for="(xl, xi) in chartData.xLabels"
        :key="xi"
        :x="xl.x"
        :y="H - 7"
        fill="#64748b"
        font-size="10.5"
        text-anchor="middle"
      >
        {{ xl.label }}
      </text>
    </svg>

    <div style="display: flex; gap: 18px; justify-content: space-between; align-items: center; font-size: 12px; color: var(--text-muted); margin-top: 4px">
      <div style="display: flex; gap: 16px">
        <span><span class="dot" style="background: #3b82f6; margin-right: 5px"></span>总请求流量</span>
        <span><span class="dot" style="background: #ef4444; margin-right: 5px"></span>WAF 拦截命中</span>
      </div>
      <div v-if="hoverPoint" class="mono" style="font-size: 12px; color: #cbd5e1">
        [{{ hoverPoint.time }}] 总请求: {{ fmtNum(hoverPoint.pt.total_reqs) }} · 拦截: {{ fmtNum(hoverPoint.pt.blocked_reqs) }} · 观察: {{ fmtNum(hoverPoint.pt.monitored_reqs) }}
      </div>
    </div>
  </div>
</template>
