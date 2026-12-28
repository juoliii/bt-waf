<script setup lang="ts">
import { ref, reactive, computed, watch } from 'vue'
import type { ManagedSite, SiteLocation, UpstreamPool, SSLCertificate } from '@/types'
import { api } from '@/api/client'
import { toast } from '@/composables/useToast'

const props = defineProps<{
  initialSite: ManagedSite
  certs: SSLCertificate[]
}>()

const emit = defineEmits<{
  (e: 'cancel'): void
  (e: 'saved'): void
}>()

type WorkbenchTab = 'basic' | 'locations' | 'upstreams' | 'tuning' | 'security' | 'preview'
const currentTab = ref<WorkbenchTab>('locations')
const saving = ref(false)
const previewText = ref('')
const loadingPreview = ref(false)

const site = reactive<ManagedSite>(JSON.parse(JSON.stringify(props.initialSite)))
const domainsText = ref((site.domains || []).join('\n'))
const siteAllowText = ref((site.allow_ips || []).join('\n'))
const siteDenyText = ref((site.deny_ips || []).join('\n'))

const selectedLocIdx = ref(0)

const currentLoc = computed<SiteLocation | null>(() => {
  if (!site.locations?.length) return null
  const idx = Math.max(0, Math.min(site.locations.length - 1, selectedLocIdx.value))
  return site.locations[idx]
})

// Computed two-way text wrappers for currentLoc string arrays
const locAllowText = computed({
  get: () => (currentLoc.value?.allow_ips || []).join('\n'),
  set: (v: string) => {
    if (currentLoc.value) {
      currentLoc.value.allow_ips = v.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
    }
  },
})

const locDenyText = computed({
  get: () => (currentLoc.value?.deny_ips || []).join('\n'),
  set: (v: string) => {
    if (currentLoc.value) {
      currentLoc.value.deny_ips = v.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
    }
  },
})

const locAntiLeechText = computed({
  get: () => (currentLoc.value?.anti_leech_domains || []).join(' '),
  set: (v: string) => {
    if (currentLoc.value) {
      currentLoc.value.anti_leech_domains = v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
    }
  },
})

function syncTextArrays() {
  site.domains = domainsText.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
  site.allow_ips = siteAllowText.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
  site.deny_ips = siteDenyText.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
}

function toggleTLSProto(proto: string) {
  const idx = site.tls_protocols.indexOf(proto)
  if (idx >= 0) {
    if (site.tls_protocols.length > 1) site.tls_protocols.splice(idx, 1)
  } else {
    site.tls_protocols.push(proto)
  }
}

function createLocationPreset(kind: 'api_proxy' | 'spa_static' | 'sse_stream' | 'asset_cache' | 'redirect') {
  const id = `loc-${Date.now().toString(36)}`
  const base: SiteLocation = {
    id,
    name: '新路径规则',
    enabled: true,
    modifier: '',
    path: '/api/',
    handler_type: 'proxy',
    proxy_pass: site.upstream_pools.length > 0 ? `upstream://${site.upstream_pools[0].name}` : 'http://127.0.0.1:8080',
    proxy_host: '$host',
    enable_websocket: false,
    connect_timeout: 15,
    send_timeout: 60,
    read_timeout: 60,
    proxy_buffering: true,
    proxy_buffer_size: '16k',
    proxy_buffers: '4 64k',
    proxy_next_upstream: 'error timeout http_502 http_503 http_504',
    proxy_ssl_verify: false,
    proxy_headers: [],
    static_mode: 'root',
    static_dir: '/var/www/html',
    index_files: 'index.html index.htm',
    try_files: '',
    auto_index: false,
    expires: '',
    anti_leech_enabled: false,
    anti_leech_domains: [],
    anti_leech_allow_none: true,
    redirect_code: 301,
    redirect_url: 'https://example.com$request_uri',
    return_code: 200,
    return_content_type: 'application/json; charset=utf-8',
    return_body: '{"status":"ok"}',
    waf_mode: 'inherit',
    client_max_body_size: '',
    limit_rate: '',
    enable_cors: false,
    cors_origin: '*',
    response_headers: [],
    allow_ips: [],
    deny_ips: [],
    custom_snippet: '',
  }

  if (kind === 'api_proxy') {
    base.name = '后端 API 代理'
    base.modifier = '^~'
    base.path = '/api/'
    base.handler_type = 'proxy'
  } else if (kind === 'spa_static') {
    base.name = '前端 SPA 静态站点'
    base.modifier = ''
    base.path = '/'
    base.handler_type = 'static'
    base.static_mode = 'root'
    base.static_dir = '/var/www/app/dist'
    base.try_files = '$uri $uri/ /index.html'
  } else if (kind === 'sse_stream') {
    base.name = 'WebSocket / AI 流式接口'
    base.modifier = '^~'
    base.path = '/v1/chat/completions'
    base.handler_type = 'proxy'
    base.enable_websocket = true
    base.proxy_buffering = false
    base.read_timeout = 300
  } else if (kind === 'asset_cache') {
    base.name = '图片与静态资源缓存防盗链'
    base.modifier = '~*'
    base.path = '\\.(gif|jpg|jpeg|png|webp|svg|ico|css|js|woff2?)$'
    base.handler_type = 'static'
    base.expires = '30d'
  } else if (kind === 'redirect') {
    base.name = '旧路径 301 跳转'
    base.modifier = '^~'
    base.path = '/old/'
    base.handler_type = 'redirect'
    base.redirect_code = 301
    base.redirect_url = '/new/'
  }

  site.locations.push(base)
  selectedLocIdx.value = site.locations.length - 1
}

function moveLocation(idx: number, dir: -1 | 1) {
  const target = idx + dir
  if (target < 0 || target >= site.locations.length) return
  const tmp = site.locations[idx]
  site.locations[idx] = site.locations[target]
  site.locations[target] = tmp
  selectedLocIdx.value = target
}

function removeLocation(idx: number) {
  if (site.locations.length <= 1) {
    toast('网站至少需要保留 1 条路径 (location) 规则', 'warn')
    return
  }
  site.locations.splice(idx, 1)
  if (selectedLocIdx.value >= site.locations.length) {
    selectedLocIdx.value = site.locations.length - 1
  }
}

function addUpstreamPool() {
  const nextNum = site.upstream_pools.length + 1
  const pool: UpstreamPool = {
    name: `backend_pool_${nextNum}`,
    algorithm: 'round_robin',
    keepalive: 32,
    keepalive_timeout: 60,
    nodes: [
      {
        address: '127.0.0.1:8080',
        weight: 1,
        max_fails: 3,
        fail_timeout: 15,
        max_conns: 0,
        backup: false,
        down: false,
      },
    ],
  }
  site.upstream_pools.push(pool)
}

function addNodeToPool(pool: UpstreamPool) {
  pool.nodes.push({
    address: '127.0.0.1:8081',
    weight: 1,
    max_fails: 3,
    fail_timeout: 15,
    max_conns: 0,
    backup: false,
    down: false,
  })
}

async function refreshPreview() {
  syncTextArrays()
  loadingPreview.value = true
  try {
    const res = await api<{ content: string }>('/api/v1/nginx/sites/preview', {
      method: 'POST',
      body: site,
    })
    previewText.value = res.content || ''
  } catch (err: any) {
    previewText.value = `# 生成配置预览失败: ${err.message}`
  } finally {
    loadingPreview.value = false
  }
}

watch(currentTab, (tab) => {
  if (tab === 'preview') {
    refreshPreview()
  }
})

async function handleSave() {
  syncTextArrays()
  if (!site.name.trim()) {
    currentTab.value = 'basic'
    return toast('请先填写网站备注名称', 'warn')
  }
  if (!site.domains.length) {
    currentTab.value = 'basic'
    return toast('请至少填写一个绑定域名', 'warn')
  }

  saving.value = true
  try {
    const res = await api<{ message: string }>('/api/v1/nginx/sites', {
      method: 'POST',
      body: site,
    })
    toast(res.message || '网站与路径参数已通过预检并生效')
    emit('saved')
  } catch (err: any) {
    toast(err.message, 'error')
  } finally {
    saving.value = false
  }
}

function handlerLabel(t: string) {
  if (t === 'static') return '静态目录'
  if (t === 'redirect') return 'URL 跳转'
  if (t === 'return') return '直接响应'
  return '反向代理'
}

function handlerBadgeClass(t: string) {
  if (t === 'static') return 'badge-success'
  if (t === 'redirect') return 'badge-warning'
  if (t === 'return') return 'badge-purple'
  return 'badge-info'
}
</script>

<template>
  <div>
    <!-- Top Sticky Action Header -->
    <div
      class="card"
      style="margin-bottom: 14px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px"
    >
      <div style="display: flex; align-items: center; gap: 12px">
        <button class="btn btn-sm" @click="emit('cancel')">← 返回列表</button>
        <div>
          <div style="font-size: 15.5px; font-weight: 700">
            {{ site.id ? `配置网站 #${site.id}：${site.name || '未命名'}` : '新建网站与路径精细配置' }}
          </div>
          <div class="mono" style="font-size: 12px; color: var(--text-dim)">
            共 {{ site.locations.length }} 条路径 (location) · {{ site.upstream_pools.length }} 组负载均衡池 (upstream)
          </div>
        </div>
      </div>

      <div style="display: flex; align-items: center; gap: 12px">
        <label class="switch">
          <input v-model="site.enabled" type="checkbox" />
          <span class="switch-track"></span>
          <span>启用网站</span>
        </label>
        <button class="btn" @click="currentTab = 'preview'">📄 预览生成的 Nginx 配置</button>
        <button class="btn btn-primary" :disabled="saving" @click="handleSave">
          {{ saving ? '正在预检并重载...' : '💾 保存并执行 nginx -t 生效' }}
        </button>
      </div>
    </div>

    <!-- Quick Basic Bar (Name & Primary Domains always visible if new site!) -->
    <div v-if="!site.id && currentTab !== 'basic'" class="card" style="margin-bottom: 14px; padding: 14px 18px">
      <div class="grid-3">
        <div>
          <label class="form-label">网站备注名称 *</label>
          <input v-model="site.name" class="input" placeholder="例如：企业商城主站网关" />
        </div>
        <div>
          <label class="form-label">绑定域名 (空格或换行分隔) *</label>
          <input v-model="domainsText" class="input mono" placeholder="shop.example.com www.example.com" />
        </div>
        <div>
          <label class="form-label">HTTP 监听端口 / HTTPS 状态</label>
          <div style="display: flex; gap: 10px; align-items: center">
            <input v-model.number="site.listen_port" class="input mono" type="number" style="width: 110px" />
            <button class="btn btn-sm" @click="currentTab = 'basic'">更多监听与 SSL 证书设置 →</button>
          </div>
        </div>
      </div>
    </div>

    <!-- 6-Dimension Configuration Tabs -->
    <div class="tabs">
      <button class="tab-btn" :class="{ active: currentTab === 'locations' }" @click="currentTab = 'locations'">
        📍 网站路径规则 Locations ({{ site.locations.length }})
      </button>
      <button class="tab-btn" :class="{ active: currentTab === 'upstreams' }" @click="currentTab = 'upstreams'">
        ⚖️ 负载均衡集群 Upstreams ({{ site.upstream_pools.length }})
      </button>
      <button class="tab-btn" :class="{ active: currentTab === 'basic' }" @click="currentTab = 'basic'">
        🌐 域名监听与 HTTPS / TLS
      </button>
      <button class="tab-btn" :class="{ active: currentTab === 'tuning' }" @click="currentTab = 'tuning'">
        ⚡ 连接缓冲、Gzip 与日志调优
      </button>
      <button class="tab-btn" :class="{ active: currentTab === 'security' }" @click="currentTab = 'security'">
        🛡️ 整站 WAF、限流与 URL 重写
      </button>
      <button class="tab-btn" :class="{ active: currentTab === 'preview' }" @click="currentTab = 'preview'">
        📄 实时生成 Nginx 配置预览
      </button>
    </div>

    <!-- ==================== TAB 1: LOCATIONS (Multi-Path Router & Fine Parameters) ==================== -->
    <div v-if="currentTab === 'locations'" style="display: grid; grid-template-columns: 320px 1fr; gap: 16px; align-items: start">
      <!-- Left Column: Path List & Template Adders -->
      <div class="card" style="padding: 14px">
        <div style="font-weight: 600; margin-bottom: 10px; font-size: 13.5px">网站下属路径列表 (location)</div>

        <div style="display: flex; flex-direction: column; gap: 7px; margin-bottom: 14px">
          <div
            v-for="(loc, idx) in site.locations"
            :key="loc.id"
            style="border: 1px solid var(--border); border-radius: 8px; padding: 10px 11px; cursor: pointer; transition: all 0.15s"
            :style="{
              background: selectedLocIdx === idx ? 'rgba(59, 130, 246, 0.14)' : 'var(--bg-input)',
              borderColor: selectedLocIdx === idx ? '#3b82f6' : 'var(--border)',
              opacity: loc.enabled ? 1 : 0.55,
            }"
            @click="selectedLocIdx = idx"
          >
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px">
              <span class="mono" style="font-weight: 700; color: #f8fafc; font-size: 12.5px">
                <span v-if="loc.modifier" style="color: #fbbf24; margin-right: 4px">{{ loc.modifier }}</span>{{ loc.path }}
              </span>
              <span class="badge" :class="handlerBadgeClass(loc.handler_type)">
                {{ handlerLabel(loc.handler_type) }}
              </span>
            </div>
            <div style="display: flex; justify-content: space-between; align-items: center; font-size: 11.5px; color: var(--text-muted)">
              <span>{{ loc.name || '未命名路径' }}</span>
              <div style="display: flex; gap: 4px" @click.stop>
                <button class="btn btn-sm" style="padding: 1px 6px" :disabled="idx === 0" @click="moveLocation(idx, -1)">↑</button>
                <button
                  class="btn btn-sm"
                  style="padding: 1px 6px"
                  :disabled="idx === site.locations.length - 1"
                  @click="moveLocation(idx, 1)"
                >
                  ↓
                </button>
                <button class="btn btn-sm btn-danger" style="padding: 1px 6px" @click="removeLocation(idx)">✕</button>
              </div>
            </div>
          </div>
        </div>

        <div style="border-top: 1px solid var(--border); padding-top: 12px">
          <div style="font-size: 12px; color: var(--text-dim); margin-bottom: 8px">快速添加常用路径模板：</div>
          <div style="display: flex; flex-wrap: wrap; gap: 6px">
            <button class="btn btn-sm btn-primary" @click="createLocationPreset('api_proxy')">+ 反向代理接口 (/api/)</button>
            <button class="btn btn-sm" @click="createLocationPreset('spa_static')">+ 前端 SPA 静态目录</button>
            <button class="btn btn-sm" @click="createLocationPreset('sse_stream')">+ WebSocket / AI 流式</button>
            <button class="btn btn-sm" @click="createLocationPreset('asset_cache')">+ 静态缓存与防盗链</button>
            <button class="btn btn-sm" @click="createLocationPreset('redirect')">+ 路径重定向</button>
          </div>
        </div>
      </div>

      <!-- Right Column: Selected Location Inspector -->
      <div v-if="currentLoc" class="card">
        <div class="card-header">
          <div class="card-title">
            ⚙️ 路径参数详细配置：
            <span class="mono" style="color: #60a5fa">{{ currentLoc.modifier }} {{ currentLoc.path }}</span>
          </div>
          <label class="switch">
            <input v-model="currentLoc.enabled" type="checkbox" />
            <span class="switch-track"></span>
            <span>启用此路径</span>
          </label>
        </div>

        <!-- 1. Matching & Handler Type -->
        <div class="grid-4" style="margin-bottom: 8px">
          <div class="form-group">
            <label class="form-label">路径备注名称</label>
            <input v-model="currentLoc.name" class="input" placeholder="如：后端订单服务 API" />
          </div>
          <div class="form-group">
            <label class="form-label">Nginx 匹配修饰符</label>
            <select v-model="currentLoc.modifier" class="select mono">
              <option value="">(无) 普通前缀匹配</option>
              <option value="^~">^~ 高优前缀 (停止查正则)</option>
              <option value="=">= 精确完全匹配</option>
              <option value="~">~ 正则匹配 (区分大小写)</option>
              <option value="~*">~* 正则匹配 (忽略大小写)</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">Location 匹配路径 / 正则 *</label>
            <input v-model="currentLoc.path" class="input mono" placeholder="/api/ 或 \.(jpg|png)$" />
          </div>
          <div class="form-group">
            <label class="form-label">路径处理模式</label>
            <select v-model="currentLoc.handler_type" class="select">
              <option value="proxy">🔄 反向代理 / Upstream 转发</option>
              <option value="static">📁 静态文件目录 (root / alias)</option>
              <option value="redirect">↪️ URL 重定向 (301/302/307/308)</option>
              <option value="return">💬 直接返回固定响应 / 维护页</option>
            </select>
          </div>
        </div>

        <!-- 2A. Handler: Reverse Proxy Parameters -->
        <div
          v-if="currentLoc.handler_type === 'proxy'"
          class="card"
          style="background: var(--bg-input); padding: 14px 16px; margin-bottom: 14px"
        >
          <div style="font-weight: 600; margin-bottom: 10px; color: #60a5fa">反向代理与上游连接参数</div>

          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">目标上游地址 (proxy_pass) *</label>
              <div style="display: flex; gap: 6px">
                <input
                  v-model="currentLoc.proxy_pass"
                  class="input mono"
                  placeholder="http://127.0.0.1:8080 或 upstream://池名称"
                />
                <select
                  v-if="site.upstream_pools.length"
                  class="select"
                  style="width: 155px"
                  @change="(e) => { const v = (e.target as HTMLSelectElement).value; if (v) currentLoc!.proxy_pass = v }"
                >
                  <option value="">引用集群池...</option>
                  <option v-for="p in site.upstream_pools" :key="p.name" :value="`upstream://${p.name}`">
                    透传 -> {{ p.name }}
                  </option>
                  <option v-for="p in site.upstream_pools" :key="p.name + '/'" :value="`upstream://${p.name}/`">
                    去前缀 -> {{ p.name }}/
                  </option>
                </select>
              </div>
              <div class="form-hint">
                提示：末尾带 <code>/</code>（如 <code>http://127.0.0.1:8080/</code>）会自动剥离当前 location 前缀；不带 <code>/</code> 则原样透传完整路径。
              </div>
            </div>

            <div class="form-group">
              <label class="form-label">转发上游 Host 请求头 (proxy_set_header Host)</label>
              <input v-model="currentLoc.proxy_host" class="input mono" placeholder="$host 或 $proxy_host 或指定域名" />
              <div class="form-hint">默认 <code>$host</code> 保留客户端访问域名；反代外部 HTTPS 站点建议填 <code>$proxy_host</code>。</div>
            </div>
          </div>

          <div class="grid-4">
            <div class="form-group">
              <label class="form-label">连接超时 (connect_timeout 秒)</label>
              <input v-model.number="currentLoc.connect_timeout" class="input mono" type="number" min="1" />
            </div>
            <div class="form-group">
              <label class="form-label">发送超时 (send_timeout 秒)</label>
              <input v-model.number="currentLoc.send_timeout" class="input mono" type="number" min="1" />
            </div>
            <div class="form-group">
              <label class="form-label">读取超时 (read_timeout 秒)</label>
              <input v-model.number="currentLoc.read_timeout" class="input mono" type="number" min="1" />
            </div>
            <div class="form-group">
              <label class="form-label">故障重试条件 (proxy_next_upstream)</label>
              <input
                v-model="currentLoc.proxy_next_upstream"
                class="input mono"
                placeholder="error timeout http_502 http_503"
              />
            </div>
          </div>

          <div class="grid-3">
            <div class="form-group">
              <label class="form-label">首部缓冲区 (proxy_buffer_size)</label>
              <input v-model="currentLoc.proxy_buffer_size" class="input mono" placeholder="如 16k (留空默认)" />
            </div>
            <div class="form-group">
              <label class="form-label">响应体缓冲区 (proxy_buffers)</label>
              <input v-model="currentLoc.proxy_buffers" class="input mono" placeholder="如 4 64k (留空默认)" />
            </div>
            <div style="display: flex; flex-direction: column; justify-content: center; gap: 8px; padding-top: 6px">
              <label class="switch">
                <input v-model="currentLoc.enable_websocket" type="checkbox" />
                <span class="switch-track"></span>
                <span>支持 WebSocket 协议升级</span>
              </label>
              <label class="switch">
                <input v-model="currentLoc.proxy_buffering" type="checkbox" />
                <span class="switch-track"></span>
                <span>开启响应缓冲 (SSE/AI流式请关闭)</span>
              </label>
            </div>
          </div>

          <!-- Custom Upstream Request Headers -->
          <div style="margin-top: 6px">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
              <span class="form-label" style="margin: 0">自定义发往上游请求头 (proxy_set_header)</span>
              <button
                type="button"
                class="btn btn-sm"
                @click="currentLoc.proxy_headers.push({ key: 'X-Forwarded-Prefix', value: currentLoc.path })"
              >
                + 添加请求头
              </button>
            </div>
            <div
              v-for="(ph, hi) in currentLoc.proxy_headers"
              :key="hi"
              style="display: grid; grid-template-columns: 1fr 1.6fr auto; gap: 8px; margin-bottom: 6px"
            >
              <input v-model="ph.key" class="input mono" placeholder="Header 名称，如 X-Custom-Source" />
              <input v-model="ph.value" class="input mono" placeholder="Header 值，如 gateway 或 $request_id" />
              <button type="button" class="btn btn-sm btn-danger" @click="currentLoc.proxy_headers.splice(hi, 1)">删</button>
            </div>
          </div>
        </div>

        <!-- 2B. Handler: Static / Alias Parameters -->
        <div
          v-else-if="currentLoc.handler_type === 'static'"
          class="card"
          style="background: var(--bg-input); padding: 14px 16px; margin-bottom: 14px"
        >
          <div style="font-weight: 600; margin-bottom: 10px; color: #34d399">静态文件目录、SPA 路由与防盗链参数</div>

          <div class="grid-3">
            <div class="form-group">
              <label class="form-label">目录映射指令</label>
              <select v-model="currentLoc.static_mode" class="select">
                <option value="root">root (根目录 + 追加 location 路径)</option>
                <option value="alias">alias (路径别名，直接替换 location 前缀)</option>
              </select>
            </div>
            <div class="form-group">
              <label class="form-label">服务器物理目录路径 *</label>
              <input v-model="currentLoc.static_dir" class="input mono" placeholder="/var/www/app/dist" />
            </div>
            <div class="form-group">
              <label class="form-label">默认首页文件 (index)</label>
              <input v-model="currentLoc.index_files" class="input mono" placeholder="index.html index.htm" />
            </div>
          </div>

          <div class="grid-3">
            <div class="form-group">
              <label class="form-label">文件查找回退 (try_files)</label>
              <input v-model="currentLoc.try_files" class="input mono" placeholder="$uri $uri/ /index.html" />
              <div style="display: flex; gap: 6px; margin-top: 4px">
                <button type="button" class="btn btn-sm" @click="currentLoc.try_files = '$uri $uri/ /index.html'">
                  填入 Vue/React History 回退
                </button>
                <button type="button" class="btn btn-sm" @click="currentLoc.try_files = '$uri $uri/ =404'">
                  填入严格 404
                </button>
              </div>
            </div>
            <div class="form-group">
              <label class="form-label">浏览器缓存过期时间 (expires)</label>
              <select v-model="currentLoc.expires" class="select">
                <option value="">不设置默认</option>
                <option value="off">禁用缓存 (expires off)</option>
                <option value="1h">1 小时 (1h)</option>
                <option value="1d">1 天 (1d)</option>
                <option value="7d">7 天 (7d)</option>
                <option value="30d">30 天 (30d)</option>
                <option value="365d">1 年强缓存 (365d)</option>
              </select>
            </div>
            <div style="display: flex; flex-direction: column; justify-content: center; gap: 10px">
              <label class="switch">
                <input v-model="currentLoc.auto_index" type="checkbox" />
                <span class="switch-track"></span>
                <span>开启目录文件索引浏览 (autoindex)</span>
              </label>
              <label class="switch">
                <input v-model="currentLoc.anti_leech_enabled" type="checkbox" />
                <span class="switch-track"></span>
                <span>开启 Referer 静态资源防盗链</span>
              </label>
            </div>
          </div>

          <div v-if="currentLoc.anti_leech_enabled" class="grid-2" style="margin-top: 8px">
            <div class="form-group" style="margin-bottom: 0">
              <label class="form-label">允许引用的白名单域名 (空格分隔，支持 *.example.com)</label>
              <input v-model="locAntiLeechText" class="input mono" placeholder="example.com *.example.com" />
            </div>
            <div style="display: flex; align-items: center; padding-top: 18px">
              <label class="switch">
                <input v-model="currentLoc.anti_leech_allow_none" type="checkbox" />
                <span class="switch-track"></span>
                <span>允许浏览器地址栏直接打开（允许空 Referer）</span>
              </label>
            </div>
          </div>
        </div>

        <!-- 2C. Handler: URL Redirect -->
        <div
          v-else-if="currentLoc.handler_type === 'redirect'"
          class="card"
          style="background: var(--bg-input); padding: 14px 16px; margin-bottom: 14px"
        >
          <div style="font-weight: 600; margin-bottom: 10px; color: #fbbf24">URL 跳转参数</div>
          <div class="grid-2">
            <div class="form-group" style="margin-bottom: 0">
              <label class="form-label">HTTP 重定向状态码</label>
              <select v-model.number="currentLoc.redirect_code" class="select">
                <option :value="301">301 永久重定向</option>
                <option :value="302">302 临时重定向</option>
                <option :value="307">307 临时重定向 (保留 POST 方法与请求体)</option>
                <option :value="308">308 永久重定向 (保留 POST 方法与请求体)</option>
              </select>
            </div>
            <div class="form-group" style="margin-bottom: 0">
              <label class="form-label">目标跳转 URL (支持 $request_uri 等变量) *</label>
              <input v-model="currentLoc.redirect_url" class="input mono" placeholder="https://new.example.com$request_uri" />
            </div>
          </div>
        </div>

        <!-- 2D. Handler: Direct Fixed Return -->
        <div
          v-else-if="currentLoc.handler_type === 'return'"
          class="card"
          style="background: var(--bg-input); padding: 14px 16px; margin-bottom: 14px"
        >
          <div style="font-weight: 600; margin-bottom: 10px; color: #c084fc">固定状态码 / 维护响应参数</div>
          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">HTTP 状态码</label>
              <input v-model.number="currentLoc.return_code" class="input mono" type="number" placeholder="200 或 503" />
            </div>
            <div class="form-group">
              <label class="form-label">响应 Content-Type</label>
              <input v-model="currentLoc.return_content_type" class="input mono" placeholder="application/json; charset=utf-8" />
            </div>
          </div>
          <div class="form-group" style="margin-bottom: 0">
            <label class="form-label">直接返回响应体内容</label>
            <textarea v-model="currentLoc.return_body" class="textarea" style="min-height: 70px" />
          </div>
        </div>

        <!-- 3. Per-Path Overrides: WAF Mode, Upload Size, Rate, CORS, Headers, IP ACL, Custom Snippet -->
        <div class="card" style="background: var(--bg-input); padding: 14px 16px">
          <div style="font-weight: 600; margin-bottom: 10px">本路径独立安全策略、上传限制与自定义指令（覆盖整站默认值）</div>

          <div class="grid-4">
            <div class="form-group">
              <label class="form-label">本路径独立 WAF 模式</label>
              <select v-model="currentLoc.waf_mode" class="select">
                <option value="inherit">继承网站 WAF 设置</option>
                <option value="block">🛡️ 强制拦截模式 (Block)</option>
                <option value="monitor">👁️ 仅观察记录 (Monitor)</option>
                <option value="off">⏸️ 本路径关闭 WAF (Off)</option>
              </select>
            </div>
            <div class="form-group">
              <label class="form-label">本路径最大请求体 (client_max_body_size)</label>
              <input v-model="currentLoc.client_max_body_size" class="input mono" placeholder="留空继承整站，如 500m" />
            </div>
            <div class="form-group">
              <label class="form-label">单连接下载限速 (limit_rate)</label>
              <input v-model="currentLoc.limit_rate" class="input mono" placeholder="留空不限速，如 2m 或 500k" />
            </div>
            <div class="form-group">
              <label class="form-label">路径级 CORS 跨域允许源</label>
              <div style="display: flex; gap: 8px; align-items: center">
                <label class="switch">
                  <input v-model="currentLoc.enable_cors" type="checkbox" />
                  <span class="switch-track"></span>
                </label>
                <input
                  v-model="currentLoc.cors_origin"
                  class="input mono"
                  :disabled="!currentLoc.enable_cors"
                  placeholder="* 或 https://app.com"
                />
              </div>
            </div>
          </div>

          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">路径级允许访问 IP / CIDR (allow，每行一个)</label>
              <textarea v-model="locAllowText" class="textarea" style="min-height: 60px" placeholder="例如：192.168.1.0/24" />
            </div>
            <div class="form-group">
              <label class="form-label">路径级拒绝访问 IP / CIDR (deny，填 all 拒绝其余所有)</label>
              <textarea v-model="locDenyText" class="textarea" style="min-height: 60px" placeholder="例如：all" />
            </div>
          </div>

          <div style="margin-bottom: 12px">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
              <span class="form-label" style="margin: 0">本路径自定义响应头 (add_header)</span>
              <button
                type="button"
                class="btn btn-sm"
                @click="currentLoc.response_headers.push({ key: 'X-Cache-Policy', value: 'bypass' })"
              >
                + 添加响应头
              </button>
            </div>
            <div
              v-for="(rh, ri) in currentLoc.response_headers"
              :key="ri"
              style="display: grid; grid-template-columns: 1fr 1.6fr auto; gap: 8px; margin-bottom: 6px"
            >
              <input v-model="rh.key" class="input mono" placeholder="响应头名称" />
              <input v-model="rh.value" class="input mono" placeholder="响应头值" />
              <button type="button" class="btn btn-sm btn-danger" @click="currentLoc.response_headers.splice(ri, 1)">删</button>
            </div>
          </div>

          <div class="form-group" style="margin-bottom: 0">
            <label class="form-label">本路径高级自定义 Nginx 指令片段（注入此 location {} 内部）</label>
            <textarea
              v-model="currentLoc.custom_snippet"
              class="textarea"
              style="min-height: 64px"
              placeholder="例如：proxy_ignore_client_abort on;"
            />
          </div>
        </div>
      </div>
    </div>

    <!-- ==================== TAB 2: UPSTREAM POOLS ==================== -->
    <div v-else-if="currentTab === 'upstreams'">
      <div class="card" style="margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center">
        <div>
          <strong>多命名负载均衡集群 (Upstream Pools)</strong>
          <div style="font-size: 12px; color: var(--text-dim)">
            可为不同微服务定义多个独立的后端集群（如用户服务集群、订单服务集群），并在“网站路径规则”中通过 <code>upstream://集群名</code> 引用。
          </div>
        </div>
        <button class="btn btn-primary" @click="addUpstreamPool">+ 新增负载均衡集群</button>
      </div>

      <div v-if="!site.upstream_pools.length" class="card empty-state">
        暂未定义命名负载均衡集群（单后端节点可直接在路径 proxy_pass 填写 http://IP:Port，多节点负载均衡请点击右上角新增集群）
      </div>

      <div v-for="(pool, pi) in site.upstream_pools" :key="pi" class="card" style="margin-bottom: 14px">
        <div class="card-header">
          <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
            <span class="badge badge-info mono">upstream://{{ pool.name }}</span>
            <input v-model="pool.name" class="input mono" style="width: 190px" placeholder="集群英文标识名" />
            <select v-model="pool.algorithm" class="select" style="width: 210px">
              <option value="round_robin">加权轮询 (Round Robin)</option>
              <option value="least_conn">最少活跃连接 (least_conn)</option>
              <option value="ip_hash">客户端 IP 会话保持 (ip_hash)</option>
              <option value="uri_hash">请求 URI 一致性哈希 (consistent)</option>
            </select>
            <span style="font-size: 12px; color: var(--text-muted)">空闲长连接 keepalive:</span>
            <input v-model.number="pool.keepalive" class="input mono" type="number" style="width: 80px" />
          </div>
          <div style="display: flex; gap: 8px">
            <button class="btn btn-sm" @click="addNodeToPool(pool)">+ 添加节点</button>
            <button class="btn btn-sm btn-danger" @click="site.upstream_pools.splice(pi, 1)">删除集群</button>
          </div>
        </div>

        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>后端节点地址 (IP:Port)</th>
                <th>权重 (weight)</th>
                <th>最大失败 (max_fails)</th>
                <th>熔断恢复 (fail_timeout 秒)</th>
                <th>最大并发 (max_conns)</th>
                <th>备用 (backup)</th>
                <th>摘流下线 (down)</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(node, ni) in pool.nodes" :key="ni">
                <td><input v-model="node.address" class="input mono" placeholder="127.0.0.1:8080" /></td>
                <td><input v-model.number="node.weight" class="input mono" type="number" min="1" style="width: 80px" /></td>
                <td><input v-model.number="node.max_fails" class="input mono" type="number" min="0" style="width: 80px" /></td>
                <td><input v-model.number="node.fail_timeout" class="input mono" type="number" min="1" style="width: 90px" /></td>
                <td><input v-model.number="node.max_conns" class="input mono" type="number" min="0" style="width: 90px" placeholder="0=不限" /></td>
                <td>
                  <label class="switch"><input v-model="node.backup" type="checkbox" /><span class="switch-track"></span></label>
                </td>
                <td>
                  <label class="switch"><input v-model="node.down" type="checkbox" /><span class="switch-track"></span></label>
                </td>
                <td>
                  <button class="btn btn-sm btn-danger" :disabled="pool.nodes.length <= 1" @click="pool.nodes.splice(ni, 1)">移除</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- ==================== TAB 3: BASIC LISTEN & HTTPS / TLS ==================== -->
    <div v-else-if="currentTab === 'basic'" class="grid-2">
      <div class="card">
        <div class="card-header"><div class="card-title">🌐 域名与端口监听配置</div></div>
        <div class="form-group">
          <label class="form-label">网站备注名称 *</label>
          <input v-model="site.name" class="input" placeholder="如：生产主站网关" />
        </div>
        <div class="form-group">
          <label class="form-label">绑定域名列表 (server_name，每行或空格分隔，支持 *.example.com) *</label>
          <textarea v-model="domainsText" class="textarea" style="min-height: 76px" placeholder="example.com&#10;www.example.com" />
        </div>
        <div class="grid-3">
          <div class="form-group">
            <label class="form-label">HTTP 监听端口</label>
            <input v-model.number="site.listen_port" class="input mono" type="number" />
          </div>
          <div class="form-group">
            <label class="form-label">HTTPS 监听端口</label>
            <input v-model.number="site.ssl_port" class="input mono" type="number" />
          </div>
          <div class="form-group">
            <label class="form-label">默认响应字符集 (charset)</label>
            <select v-model="site.charset" class="select">
              <option value="">不强制指定</option>
              <option value="utf-8">utf-8</option>
              <option value="gbk">gbk</option>
            </select>
          </div>
        </div>
        <div style="display: flex; gap: 20px; flex-wrap: wrap">
          <label class="switch">
            <input v-model="site.enable_ipv6" type="checkbox" />
            <span class="switch-track"></span><span>同时监听 IPv6 ([::])</span>
          </label>
          <label class="switch">
            <input v-model="site.default_server" type="checkbox" />
            <span class="switch-track"></span><span>设为默认兜底站点 (default_server)</span>
          </label>
          <label class="switch">
            <input v-model="site.server_tokens_off" type="checkbox" />
            <span class="switch-track"></span><span>隐藏响应头 Nginx 版本号</span>
          </label>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title">🔐 HTTPS / TLS 深度参数</div>
          <label class="switch">
            <input v-model="site.enable_ssl" type="checkbox" />
            <span class="switch-track"></span><span>启用 SSL / HTTPS</span>
          </label>
        </div>

        <div v-if="!site.enable_ssl" class="empty-state">当前未开启 HTTPS，开启右上角开关后可配置证书、HTTP/2、HTTP/3 与 TLS 加密套件</div>
        <template v-else>
          <div class="form-group">
            <label class="form-label">选择托管 SSL 证书 *</label>
            <select v-model.number="site.cert_id" class="select">
              <option :value="0">-- 请选择已上传或签发的证书 --</option>
              <option v-for="c in certs" :key="c.id" :value="c.id">
                {{ c.name }} ({{ (c.domains || []).join(',') }} · 剩余 {{ c.days_left }} 天)
              </option>
            </select>
          </div>

          <div class="form-group">
            <label class="form-label">允许的 TLS 协议版本</label>
            <div style="display: flex; gap: 16px">
              <label v-for="p in ['TLSv1.2', 'TLSv1.3', 'TLSv1.1']" :key="p" class="switch">
                <input type="checkbox" :checked="site.tls_protocols.includes(p)" @change="toggleTLSProto(p)" />
                <span class="switch-track"></span><span class="mono">{{ p }}</span>
              </label>
            </div>
          </div>

          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">SSL 会话缓存超时</label>
              <input v-model="site.ssl_session_timeout" class="input mono" placeholder="10m" />
            </div>
            <div class="form-group">
              <label class="form-label">HSTS 有效期 (max-age 秒)</label>
              <input v-model.number="site.hsts_max_age" class="input mono" type="number" :disabled="!site.enable_hsts" />
            </div>
          </div>

          <div class="form-group">
            <label class="form-label">自定义加密套件 (ssl_ciphers，留空采用现代安全默认)</label>
            <input
              v-model="site.ssl_ciphers"
              class="input mono"
              placeholder="ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:..."
            />
          </div>

          <div style="display: flex; gap: 18px; flex-wrap: wrap">
            <label class="switch">
              <input v-model="site.force_https" type="checkbox" />
              <span class="switch-track"></span><span>HTTP 自动 301 跳转 HTTPS</span>
            </label>
            <label class="switch">
              <input v-model="site.enable_http2" type="checkbox" />
              <span class="switch-track"></span><span>启用 HTTP/2</span>
            </label>
            <label class="switch">
              <input v-model="site.enable_http3" type="checkbox" />
              <span class="switch-track"></span><span>启用 HTTP/3 (QUIC)</span>
            </label>
            <label class="switch">
              <input v-model="site.enable_hsts" type="checkbox" />
              <span class="switch-track"></span><span>开启 HSTS 响应头</span>
            </label>
            <label class="switch">
              <input v-model="site.prefer_server_ciphers" type="checkbox" />
              <span class="switch-track"></span><span>优先服务端套件</span>
            </label>
            <label class="switch">
              <input v-model="site.ocsp_stapling" type="checkbox" />
              <span class="switch-track"></span><span>开启 OCSP Stapling</span>
            </label>
          </div>
        </template>
      </div>
    </div>

    <!-- ==================== TAB 4: TUNING, GZIP & LOGS ==================== -->
    <div v-else-if="currentTab === 'tuning'" class="grid-2">
      <div class="card">
        <div class="card-header"><div class="card-title">⚡ 客户端连接、请求体与缓冲区参数</div></div>
        <div class="grid-2">
          <div class="form-group">
            <label class="form-label">整站最大请求体大小 (client_max_body_size)</label>
            <input v-model="site.client_max_body_size" class="input mono" placeholder="50m (填 0 不限制)" />
          </div>
          <div class="form-group">
            <label class="form-label">请求体内存缓冲大小 (client_body_buffer_size)</label>
            <input v-model="site.client_body_buffer_size" class="input mono" placeholder="如 128k" />
          </div>
          <div class="form-group">
            <label class="form-label">请求头读取超时 (client_header_timeout 秒)</label>
            <input v-model.number="site.client_header_timeout" class="input mono" type="number" />
          </div>
          <div class="form-group">
            <label class="form-label">请求体读取超时 (client_body_timeout 秒)</label>
            <input v-model.number="site.client_body_timeout" class="input mono" type="number" />
          </div>
          <div class="form-group">
            <label class="form-label">Keepalive 长连接保持时间 (秒)</label>
            <input v-model.number="site.keepalive_timeout" class="input mono" type="number" />
          </div>
          <div class="form-group">
            <label class="form-label">单条长连接最大复用请求数 (keepalive_requests)</label>
            <input v-model.number="site.keepalive_requests" class="input mono" type="number" placeholder="1000" />
          </div>
        </div>
      </div>

      <div style="display: flex; flex-direction: column; gap: 16px">
        <div class="card">
          <div class="card-header">
            <div class="card-title">📦 Gzip 传输压缩参数</div>
            <label class="switch">
              <input v-model="site.enable_gzip" type="checkbox" />
              <span class="switch-track"></span><span>开启 Gzip</span>
            </label>
          </div>
          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">压缩级别 (1 最快 ~ 9 最高压缩比)</label>
              <input v-model.number="site.gzip_comp_level" class="input mono" type="number" min="1" max="9" :disabled="!site.enable_gzip" />
            </div>
            <div class="form-group">
              <label class="form-label">最小触发压缩体积 (gzip_min_length)</label>
              <input v-model="site.gzip_min_length" class="input mono" placeholder="1k" :disabled="!site.enable_gzip" />
            </div>
          </div>
          <div class="form-group" style="margin-bottom: 0">
            <label class="form-label">参与压缩的 MIME 类型 (gzip_types)</label>
            <input v-model="site.gzip_types" class="input mono" :disabled="!site.enable_gzip" />
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div class="card-title">📝 独立访问日志与错误日志</div>
            <label class="switch">
              <input v-model="site.access_log_off" type="checkbox" />
              <span class="switch-track"></span><span>关闭本站点 access_log</span>
            </label>
          </div>
          <div class="form-group">
            <label class="form-label">自定义 Access Log 文件路径（留空使用全局默认）</label>
            <input
              v-model="site.access_log_path"
              class="input mono"
              :disabled="site.access_log_off"
              placeholder="/var/log/nginx/site_access.log"
            />
          </div>
          <div class="grid-2">
            <div class="form-group" style="margin-bottom: 0">
              <label class="form-label">自定义 Error Log 路径</label>
              <input v-model="site.error_log_path" class="input mono" placeholder="/var/log/nginx/site_error.log" />
            </div>
            <div class="form-group" style="margin-bottom: 0">
              <label class="form-label">Error Log 日志级别</label>
              <select v-model="site.error_log_level" class="select">
                <option value="warn">warn (推荐)</option>
                <option value="error">error</option>
                <option value="crit">crit</option>
                <option value="notice">notice</option>
              </select>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- ==================== TAB 5: SITE WAF, RATE LIMIT, REWRITES & SNIPPET ==================== -->
    <div v-else-if="currentTab === 'security'" class="grid-2">
      <div class="card">
        <div class="card-header"><div class="card-title">🛡️ 整站 WAF 策略、并发限流与 IP 访问控制</div></div>
        <div class="grid-2">
          <div class="form-group">
            <label class="form-label">整站默认 WAF 防护模式</label>
            <select v-model="site.waf_mode" class="select">
              <option value="inherit">继承全局 WAF 策略</option>
              <option value="block">🛡️ 防护拦截模式 (Block)</option>
              <option value="monitor">👁️ 仅观察记录 (Dry-Run)</option>
              <option value="off">⏸️ 关闭本站点 WAF</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">站点独立 CC 频率阈值 (0 表示继承全局)</label>
            <input v-model.number="site.cc_threshold" class="input mono" type="number" min="0" />
          </div>
        </div>

        <div class="grid-3">
          <div class="form-group">
            <label class="form-label">单 IP 并发连接上限 (limit_conn)</label>
            <input v-model.number="site.conn_limit_per_ip" class="input mono" type="number" min="0" placeholder="0=不限制" />
          </div>
          <div class="form-group">
            <label class="form-label">单 IP 每秒请求限速 (limit_req r/s)</label>
            <input v-model.number="site.req_rate_per_sec" class="input mono" type="number" min="0" placeholder="0=不限制" />
          </div>
          <div class="form-group">
            <label class="form-label">限速突发桶容量 (burst)</label>
            <input v-model.number="site.req_burst" class="input mono" type="number" min="0" placeholder="20" />
          </div>
        </div>

        <div class="grid-2">
          <div class="form-group">
            <label class="form-label">整站允许 IP / CIDR (allow)</label>
            <textarea v-model="siteAllowText" class="textarea" style="min-height: 64px" placeholder="每行一个 IP 或 CIDR" />
          </div>
          <div class="form-group">
            <label class="form-label">整站拒绝 IP / CIDR (deny)</label>
            <textarea v-model="siteDenyText" class="textarea" style="min-height: 64px" placeholder="每行一个 IP 或 CIDR" />
          </div>
        </div>

        <div style="display: flex; gap: 20px; flex-wrap: wrap">
          <label class="switch">
            <input v-model="site.security_headers" type="checkbox" />
            <span class="switch-track"></span><span>注入安全响应头 (X-Frame-Options / nosniff)</span>
          </label>
          <label class="switch">
            <input v-model="site.enable_cors" type="checkbox" />
            <span class="switch-track"></span><span>开启整站 CORS 跨域头</span>
          </label>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title">↪️ 整站正则 URL 重写 (Rewrite) 与自定义片段</div>
          <button
            type="button"
            class="btn btn-sm"
            @click="site.rewrites.push({ pattern: '^/legacy/(.*)$', replacement: '/v2/$1', flag: 'permanent' })"
          >
            + 添加 Rewrite 规则
          </button>
        </div>

        <div v-if="!site.rewrites.length" style="font-size: 12px; color: var(--text-dim); margin-bottom: 12px">
          暂无整站正则重写规则
        </div>
        <div
          v-for="(rw, ri) in site.rewrites"
          :key="ri"
          style="display: grid; grid-template-columns: 1.2fr 1.2fr 1fr auto; gap: 6px; margin-bottom: 8px"
        >
          <input v-model="rw.pattern" class="input mono" placeholder="^/old/(.*)$" />
          <input v-model="rw.replacement" class="input mono" placeholder="/new/$1" />
          <select v-model="rw.flag" class="select">
            <option value="permanent">permanent (301)</option>
            <option value="redirect">redirect (302)</option>
            <option value="last">last (内部重写)</option>
            <option value="break">break</option>
          </select>
          <button type="button" class="btn btn-sm btn-danger" @click="site.rewrites.splice(ri, 1)">删</button>
        </div>

        <div style="margin: 12px 0">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
            <span class="form-label" style="margin: 0">整站自定义响应头 (add_header)</span>
            <button
              type="button"
              class="btn btn-sm"
              @click="site.custom_headers.push({ key: 'X-Gateway', value: 'BT-WAF' })"
            >
              + 添加响应头
            </button>
          </div>
          <div
            v-for="(ch, ci) in site.custom_headers"
            :key="ci"
            style="display: grid; grid-template-columns: 1fr 1.5fr auto; gap: 6px; margin-bottom: 6px"
          >
            <input v-model="ch.key" class="input mono" placeholder="Header 名称" />
            <input v-model="ch.value" class="input mono" placeholder="Header 值" />
            <button type="button" class="btn btn-sm btn-danger" @click="site.custom_headers.splice(ci, 1)">删</button>
          </div>
        </div>

        <div class="form-group" style="margin-bottom: 0">
          <label class="form-label">server {} 块高级自定义 Nginx 指令片段</label>
          <textarea
            v-model="site.custom_snippet"
            class="textarea"
            style="min-height: 90px"
            placeholder="例如：error_page 502 503 /50x.html;"
          />
        </div>
      </div>
    </div>

    <!-- ==================== TAB 6: LIVE NGINX CONF PREVIEW ==================== -->
    <div v-else-if="currentTab === 'preview'" class="card">
      <div class="card-header">
        <div class="card-title">📄 当前参数实时生成的 Nginx 标准配置文件预览</div>
        <button class="btn btn-sm" :disabled="loadingPreview" @click="refreshPreview">🔄 刷新预览</button>
      </div>
      <div class="http-raw-box" style="max-height: 520px; font-size: 13px">{{ previewText }}</div>
    </div>
  </div>
</template>
