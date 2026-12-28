<script setup lang="ts">
import { computed } from 'vue'
import type { TopItem } from '@/types'
import { fmtNum, getAttackMeta } from '@/api/client'

const props = defineProps<{
  items: TopItem[]
}>()

const R = 58
const C = 2 * Math.PI * R

const total = computed(() => (props.items || []).reduce((acc, it) => acc + Number(it.count || 0), 0))

const slices = computed(() => {
  if (!total.value) return []
  let offset = 0
  return (props.items || []).map((it) => {
    const meta = getAttackMeta(it.key)
    const frac = it.count / total.value
    const len = frac * C
    const item = {
      key: it.key,
      name: meta.name,
      color: meta.color,
      count: it.count,
      pct: (frac * 100).toFixed(1),
      dashArray: `${len.toFixed(2)} ${(C - len).toFixed(2)}`,
      dashOffset: (-offset).toFixed(2),
    }
    offset += len
    return item
  })
})
</script>

<template>
  <div v-if="!total" class="empty-state" style="padding: 48px 12px">
    今日暂无攻击拦截记录
    <br />
    <span style="font-size: 11.5px">可点击右上角“一键发送模拟攻击演练”或进入“在线仿真”测试</span>
  </div>
  <div v-else style="display: flex; align-items: center; gap: 18px; flex-wrap: wrap">
    <svg width="160" height="160" viewBox="0 0 160 160" style="flex-shrink: 0; margin: 0 auto">
      <circle :r="R" cx="80" cy="80" fill="transparent" stroke="#1e293b" stroke-width="18" />
      <circle
        v-for="s in slices"
        :key="s.key"
        :r="R"
        cx="80"
        cy="80"
        fill="transparent"
        :stroke="s.color"
        stroke-width="18"
        :stroke-dasharray="s.dashArray"
        :stroke-dashoffset="s.dashOffset"
        transform="rotate(-90 80 80)"
      />
      <text x="80" y="76" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="700">
        {{ fmtNum(total) }}
      </text>
      <text x="80" y="95" text-anchor="middle" fill="#64748b" font-size="11">今日总命中</text>
    </svg>

    <div style="flex: 1; min-width: 165px">
      <div
        v-for="s in slices"
        :key="s.key"
        style="display: flex; align-items: center; justify-content: space-between; font-size: 12.5px; margin-bottom: 7px"
      >
        <span style="display: flex; align-items: center; gap: 7px">
          <span class="dot" :style="{ background: s.color }"></span>
          <span>{{ s.name }}</span>
        </span>
        <span class="mono" style="color: var(--text-muted)">{{ fmtNum(s.count) }} ({{ s.pct }}%)</span>
      </div>
    </div>
  </div>
</template>
