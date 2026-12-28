<script setup lang="ts">
import { ref, computed, watch, onUnmounted } from 'vue'
import { useRoute, useRouter, RouterView } from 'vue-router'
import { NAV_ITEMS } from '@/router'
import { useAuth } from '@/composables/useAuth'
import { toast } from '@/composables/useToast'
import { api, getAttackMeta } from '@/api/client'
import ToastHost from '@/components/ToastHost.vue'

const route = useRoute()
const router = useRouter()
const { token, username, isAuthenticated, clearAuth } = useAuth()

const liveAlertText = ref('')
let sseConn: EventSource | null = null
let alertResetTimer: ReturnType<typeof setTimeout> | null = null

const groupedNav = computed(() => {
  const groups: { name: string; items: typeof NAV_ITEMS }[] = []
  for (const item of NAV_ITEMS) {
    let g = groups.find((x) => x.name === item.group)
    if (!g) {
      g = { name: item.group, items: [] }
      groups.push(g)
    }
    g.items.push(item)
  }
  return groups
})

const currentTitle = computed(() => (route.meta.title as string) || '📊 安全态势大屏')

function stopSSE() {
  if (sseConn) {
    sseConn.close()
    sseConn = null
  }
}

function startSSE() {
  stopSSE()
  if (!token.value) return
  try {
    sseConn = new EventSource(`/api/v1/events/stream?token=${encodeURIComponent(token.value)}`)
    sseConn.addEventListener('attack', (e) => {
      try {
        const ev = JSON.parse((e as MessageEvent).data)
        const meta = getAttackMeta(ev.attack_type)
        liveAlertText.value = `刚拦截: ${meta.name} (${ev.client_ip})`
        if (alertResetTimer) clearTimeout(alertResetTimer)
        alertResetTimer = setTimeout(() => {
          liveAlertText.value = ''
        }, 4000)
      } catch {
        // ignore malformed event
      }
    })
  } catch {
    // ignore SSE init errors
  }
}

watch(
  isAuthenticated,
  (authed) => {
    if (authed) startSSE()
    else stopSSE()
  },
  { immediate: true }
)

onUnmounted(() => {
  stopSSE()
  if (alertResetTimer) clearTimeout(alertResetTimer)
})

function handleLogout() {
  clearAuth()
  router.push('/login')
}

function gotoSimulator() {
  router.push({ path: '/rules', query: { tab: 'simulator' } })
}

async function quickSyncRules() {
  try {
    const res = await api<{ ok: boolean; warning?: string }>('/api/v1/waf/sync', { method: 'POST' })
    if (res.ok) {
      toast('WAF 规则快照已毫秒级热同步至 Nginx 共享内存！')
    } else {
      toast(res.warning || '规则已保存（待挂载 Nginx 模块后自动同步）', 'warn')
    }
  } catch (err: any) {
    toast(err.message, 'warn')
  }
}
</script>

<template>
  <ToastHost />

  <RouterView v-if="route.meta.public" />

  <div v-else class="app-shell">
    <aside class="sidebar">
      <div class="sidebar-header">
        <div class="brand-logo">
          <div class="brand-icon">🛡️</div>
          <div>BT-WAF</div>
        </div>
        <div class="sidebar-sub">Vue 3 · Nginx WAF & Gateway UI</div>
      </div>

      <nav class="nav-list">
        <template v-for="grp in groupedNav" :key="grp.name">
          <div class="nav-section-label">{{ grp.name }}</div>
          <button
            v-for="item in grp.items"
            :key="item.path"
            class="nav-item"
            :class="{ active: route.path === item.path }"
            @click="router.push(item.path)"
          >
            <span>{{ item.icon }}</span>
            <span>{{ item.title }}</span>
          </button>
        </template>
      </nav>

      <div class="sidebar-footer">
        <span>👤 {{ username }}</span>
        <button class="btn btn-sm" @click="handleLogout">退出</button>
      </div>
    </aside>

    <div class="main-area">
      <header class="topbar">
        <div class="topbar-title">{{ currentTitle }}</div>
        <div class="topbar-right">
          <span v-if="liveAlertText" class="badge badge-danger">
            <span class="dot dot-red"></span> {{ liveAlertText }}
          </span>
          <span v-else class="badge badge-success">
            <span class="dot dot-green"></span> 实时威胁流监听中
          </span>
          <button class="btn btn-sm" @click="gotoSimulator">🧪 Payload 在线测试</button>
          <button class="btn btn-sm btn-primary" @click="quickSyncRules">⚡ 热同步规则至模块</button>
        </div>
      </header>

      <main class="content-scroll">
        <RouterView />
      </main>
    </div>
  </div>
</template>
