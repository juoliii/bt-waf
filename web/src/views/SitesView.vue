<script setup lang="ts">
import { ref, onMounted, watch } from 'vue'
import type {
  NginxStatus,
  ManagedSite,
  DiscoveredSite,
  SSLCertificate,
  ConfigFileItem,
  ConfigSnapshot,
} from '@/types'
import { api } from '@/api/client'
import { toast } from '@/composables/useToast'
import NginxCodeEditor from '@/components/NginxCodeEditor.vue'
import SiteConfigWorkbench from '@/components/SiteConfigWorkbench.vue'

const activeTab = ref<'managed' | 'discovered' | 'editor' | 'snapshots'>('managed')
const nxStatus = ref<NginxStatus | null>(null)
const managedSites = ref<ManagedSite[]>([])
const discoveredSites = ref<DiscoveredSite[]>([])
const certs = ref<SSLCertificate[]>([])
const files = ref<ConfigFileItem[]>([])
const snapshots = ref<ConfigSnapshot[]>([])

// Active site being edited/created in full-width workbench (null = list view)
const workbenchSite = ref<ManagedSite | null>(null)

// Raw config editor state
const selectedFilePath = ref('')
const rawFileContent = ref('')
const savingRaw = ref(false)

function createDefaultSite(): ManagedSite {
  return {
    id: 0,
    name: '',
    domains: [],
    enabled: true,
    listen_port: 80,
    ssl_port: 443,
    enable_ipv6: false,
    default_server: false,
    charset: 'utf-8',
    server_tokens_off: true,
    enable_ssl: false,
    force_https: true,
    cert_id: 0,
    enable_http2: true,
    enable_http3: false,
    tls_protocols: ['TLSv1.2', 'TLSv1.3'],
    ssl_ciphers: '',
    prefer_server_ciphers: true,
    enable_hsts: false,
    hsts_max_age: 31536000,
    ssl_session_timeout: '10m',
    ocsp_stapling: false,
    client_max_body_size: '50m',
    client_body_buffer_size: '128k',
    client_header_timeout: 30,
    client_body_timeout: 60,
    keepalive_timeout: 65,
    keepalive_requests: 1000,
    enable_gzip: true,
    gzip_comp_level: 5,
    gzip_min_length: '1k',
    gzip_types: 'text/plain text/css application/json application/javascript text/xml application/xml image/svg+xml',
    access_log_off: false,
    access_log_path: '',
    error_log_path: '',
    error_log_level: 'warn',
    waf_mode: 'inherit',
    cc_threshold: 0,
    security_headers: true,
    enable_cors: false,
    conn_limit_per_ip: 0,
    req_rate_per_sec: 0,
    req_burst: 20,
    allow_ips: [],
    deny_ips: [],
    custom_headers: [],
    upstream_pools: [],
    rewrites: [],
    locations: [
      {
        id: 'loc-root',
        name: '默认根路径',
        enabled: true,
        modifier: '',
        path: '/',
        handler_type: 'proxy',
        proxy_pass: 'http://127.0.0.1:8080',
        proxy_host: '$host',
        enable_websocket: true,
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
        try_files: '$uri $uri/ /index.html',
        auto_index: false,
        expires: '',
        anti_leech_enabled: false,
        anti_leech_domains: [],
        anti_leech_allow_none: true,
        redirect_code: 301,
        redirect_url: '/',
        return_code: 200,
        return_content_type: 'application/json; charset=utf-8',
        return_body: '{"ok":true}',
        waf_mode: 'inherit',
        client_max_body_size: '',
        limit_rate: '',
        enable_cors: false,
        cors_origin: '*',
        response_headers: [],
        allow_ips: [],
        deny_ips: [],
        custom_snippet: '',
      },
    ],
    custom_snippet: '',
  }
}

async function fetchAll() {
  try {
    const [st, sd, cd, fd, sn] = await Promise.all([
      api<NginxStatus>('/api/v1/nginx/status'),
      api<{ managed_sites: ManagedSite[]; discovered_sites: DiscoveredSite[] }>('/api/v1/nginx/sites'),
      api<{ items: SSLCertificate[] }>('/api/v1/certs'),
      api<ConfigFileItem[]>('/api/v1/nginx/files'),
      api<ConfigSnapshot[]>('/api/v1/nginx/snapshots'),
    ])
    nxStatus.value = st
    managedSites.value = sd.managed_sites || []
    discoveredSites.value = sd.discovered_sites || []
    certs.value = cd.items || []
    files.value = fd || []
    snapshots.value = sn || []

    if (!selectedFilePath.value && files.value.length > 0) {
      selectedFilePath.value = files[0]?.path || ''
    }
  } catch (err: any) {
    toast(err.message || '加载站点配置失败', 'error')
  }
}

async function loadSelectedRawFile() {
  if (!selectedFilePath.value) return
  try {
    const res = await api<{ content: string }>(
      `/api/v1/nginx/file-content?path=${encodeURIComponent(selectedFilePath.value)}`
    )
    rawFileContent.value = res.content || ''
  } catch (err: any) {
    rawFileContent.value = `# 读取文件失败: ${err.message}`
  }
}

watch(selectedFilePath, () => {
  if (activeTab.value === 'editor') loadSelectedRawFile()
})

watch(activeTab, (tab) => {
  if (tab === 'editor') {
    if (!selectedFilePath.value && files.value.length > 0) {
      selectedFilePath.value = files.value[0].path
    }
    loadSelectedRawFile()
  }
})

async function runNginxTest() {
  try {
    const res = await api<{ ok: boolean; output: string }>('/api/v1/nginx/test', { method: 'POST' })
    toast(res.ok ? `预检通过：${res.output}` : `预检失败：${res.output}`, res.ok ? 'success' : 'error')
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function runNginxReload() {
  try {
    const res = await api<{ message: string }>('/api/v1/nginx/reload', { method: 'POST' })
    toast(res.message || '重载成功')
    fetchAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function saveRawConfig() {
  savingRaw.value = true
  try {
    const res = await api<{ message: string }>('/api/v1/nginx/file-content', {
      method: 'PUT',
      body: { path: selectedFilePath.value, content: rawFileContent.value },
    })
    toast(res.message || '配置文件已通过预检并生效')
    fetchAll()
  } catch (err: any) {
    toast(err.message, 'error')
  } finally {
    savingRaw.value = false
  }
}

function openCreateSite() {
  workbenchSite.value = createDefaultSite()
}

function openEditSite(site: ManagedSite) {
  workbenchSite.value = JSON.parse(JSON.stringify(site))
}

function onWorkbenchSaved() {
  workbenchSite.value = null
  fetchAll()
}

async function deleteSite(id: number) {
  if (!confirm('确认删除该托管网站及全部子路径配置并重载 Nginx 吗？')) return
  try {
    await api(`/api/v1/nginx/sites/${id}`, { method: 'DELETE' })
    toast('网站已删除并完成配置同步')
    fetchAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function updateDiscoveredWafMode(host: string, mode: string) {
  try {
    await api('/api/v1/waf/site-override', {
      method: 'POST',
      body: { host, mode, cc_threshold: 0 },
    })
    toast(`域名 ${host} 的 WAF 模式已热更新为 ${mode}（免 Reload 生效）`)
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function rollbackSnapshot(id: string) {
  if (!confirm(`确定要将 Nginx 配置回滚到快照 [${id}] 并重载吗？`)) return
  try {
    const res = await api<{ message: string }>('/api/v1/nginx/snapshots/rollback', {
      method: 'POST',
      body: { id },
    })
    toast(res.message || '已成功回滚至指定快照')
    fetchAll()
    if (activeTab.value === 'editor') loadSelectedRawFile()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

onMounted(fetchAll)
</script>

<template>
  <!-- Full-Width Site + Multi-Path Location Configuration Workbench -->
  <SiteConfigWorkbench
    v-if="workbenchSite"
    :initial-site="workbenchSite"
    :certs="certs"
    @cancel="workbenchSite = null"
    @saved="onWorkbenchSaved"
  />

  <!-- Main Sites & Nginx Management Overview -->
  <div v-else>
    <div v-if="nxStatus" class="card" style="margin-bottom: 16px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px">
        <div>
          <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 4px">
            <strong style="font-size: 15px">Nginx 网关状态</strong>
            <span v-if="nxStatus.binary_available" class="badge badge-success">
              <span class="dot dot-green"></span>检测到本地 Nginx
            </span>
            <span v-else class="badge badge-info">本地开发沙箱模式（支持结构语法校验与完整配置生成）</span>
            <span v-if="nxStatus.module_mounted" class="badge badge-success">WAF 动态模块已声明</span>
            <span v-else class="badge badge-warning">主配置待添加 load_module</span>
          </div>
          <div class="mono" style="font-size: 12px; color: var(--text-dim)">
            主配置文件: {{ nxStatus.main_conf_path }} &nbsp;|&nbsp; 最近预检: {{ nxStatus.last_test_output }}
          </div>
        </div>
        <div style="display: flex; gap: 8px">
          <button class="btn btn-sm" @click="runNginxTest">🔍 执行 nginx -t 预检</button>
          <button class="btn btn-sm btn-primary" @click="runNginxReload">🔄 平滑重载 Nginx</button>
        </div>
      </div>
    </div>

    <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px">
      <div class="tabs">
        <button class="tab-btn" :class="{ active: activeTab === 'managed' }" @click="activeTab = 'managed'">
          🌐 网站与路径管理 ({{ managedSites.length }})
        </button>
        <button class="tab-btn" :class="{ active: activeTab === 'discovered' }" @click="activeTab = 'discovered'">
          🔎 已有 Nginx 站点识别 ({{ discoveredSites.length }})
        </button>
        <button class="tab-btn" :class="{ active: activeTab === 'editor' }" @click="activeTab = 'editor'">
          📝 源码专家编辑器
        </button>
        <button class="tab-btn" :class="{ active: activeTab === 'snapshots' }" @click="activeTab = 'snapshots'">
          ⏪ 配置备份快照 ({{ snapshots.length }})
        </button>
      </div>
      <button v-if="activeTab === 'managed'" class="btn btn-primary" @click="openCreateSite">
        + 新建网站与路径配置
      </button>
    </div>

    <!-- Tab 1: Managed Websites & Sub-path Locations -->
    <div v-if="activeTab === 'managed'">
      <div v-if="!managedSites.length" class="card empty-state">
        <div style="font-size: 15px; color: var(--text-main); margin-bottom: 6px">暂未创建可视化托管网站</div>
        <div style="margin-bottom: 16px">
          支持精细配置网站级参数（HTTP/2/3、TLS 套件、HSTS、连接缓冲、Gzip、限流、Rewrite）以及网站下的多条子路径
          <code>location</code>（反向代理、多组 Upstream 负载均衡、SPA 静态目录、防盗链、路径级独立 WAF 模式与上传大小）。
        </div>
        <button class="btn btn-primary" @click="openCreateSite">+ 立即创建第一个网站</button>
      </div>

      <div v-else class="card">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>网站名称 / 域名</th>
                <th>端口 & TLS 协议</th>
                <th>已配置路径 (Locations)</th>
                <th>负载均衡池 & 调优</th>
                <th>整站 WAF 模式</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in managedSites" :key="s.id">
                <td>
                  <div><strong>{{ s.name }}</strong></div>
                  <div class="mono" style="font-size: 12px; color: var(--text-muted)">
                    {{ (s.domains || []).join(', ') }}
                  </div>
                </td>
                <td class="mono">
                  <div>
                    HTTP :{{ s.listen_port || 80 }}
                    <template v-if="s.enable_ssl">
                      / HTTPS :{{ s.ssl_port || 443 }}
                    </template>
                  </div>
                  <div style="display: flex; gap: 4px; margin-top: 3px; flex-wrap: wrap">
                    <span v-if="s.enable_ssl" class="badge badge-success">SSL</span>
                    <span v-if="s.enable_ssl && s.enable_http2" class="badge badge-info">H2</span>
                    <span v-if="s.enable_ssl && s.enable_http3" class="badge badge-purple">H3/QUIC</span>
                    <span v-if="s.enable_ipv6" class="badge badge-muted">IPv6</span>
                  </div>
                </td>
                <td>
                  <div style="display: flex; gap: 5px; flex-wrap: wrap; max-width: 320px">
                    <span
                      v-for="loc in s.locations || []"
                      :key="loc.id"
                      class="badge mono"
                      :class="loc.enabled ? 'badge-info' : 'badge-muted'"
                      :title="`${loc.name || ''} (${loc.handler_type})`"
                    >
                      {{ loc.modifier ? loc.modifier + ' ' : '' }}{{ loc.path }}
                    </span>
                  </div>
                </td>
                <td class="mono" style="font-size: 12px; color: var(--text-muted)">
                  <div>{{ (s.upstream_pools || []).length }} 组 Upstream 集群</div>
                  <div>Body ≤ {{ s.client_max_body_size || '50m' }} · {{ s.enable_gzip ? 'Gzip开' : 'Gzip关' }}</div>
                </td>
                <td>
                  <span v-if="s.waf_mode === 'off'" class="badge badge-danger">已关闭</span>
                  <span v-else-if="s.waf_mode === 'monitor'" class="badge badge-warning">仅观察记录</span>
                  <span v-else-if="s.waf_mode === 'block'" class="badge badge-success">防护拦截中</span>
                  <span v-else class="badge badge-info">继承全局策略</span>
                </td>
                <td>
                  <span v-if="s.enabled" class="badge badge-success">启用中</span>
                  <span v-else class="badge badge-muted">已停用</span>
                </td>
                <td>
                  <div style="display: flex; gap: 6px">
                    <button class="btn btn-sm btn-primary" @click="openEditSite(s)">配置网站与路径</button>
                    <button class="btn btn-sm btn-danger" @click="deleteSite(s.id)">删除</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Tab 2: Non-invasive Discovered Existing Sites -->
    <div v-else-if="activeTab === 'discovered'">
      <div v-if="!discoveredSites.length" class="card empty-state">
        未在外部 nginx.conf / conf.d 中扫描到额外的手写 server{} 块。<br />
        当部署在已有 Nginx 服务器上时，此处会自动列出所有现存业务站点，无需修改原配置文件即可按域名独立开关 WAF 防护模式。
      </div>
      <div v-else class="card">
        <div class="card-header">
          <div class="card-title">
            自动识别的现有 Nginx 站点（零侵入模式：切换 WAF 策略直接同步共享内存，绝不篡改原配置文件）
          </div>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>域名 (server_name)</th>
                <th>监听端口</th>
                <th>目标上游/根目录</th>
                <th>所在原配置文件</th>
                <th>WAF 模式热切换</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(d, idx) in discoveredSites" :key="idx">
                <td class="mono">{{ (d.server_names || []).join(', ') || '(默认站点)' }}</td>
                <td class="mono">
                  {{ (d.listen || []).join(', ') }}
                  <span v-if="d.ssl" class="badge badge-success">SSL</span>
                </td>
                <td class="mono" style="font-size: 12px">
                  {{ d.proxy_pass ? `反代: ${d.proxy_pass}` : `目录: ${d.root || '-'}` }}
                </td>
                <td class="mono" style="font-size: 12px; color: var(--text-dim)">{{ d.source_file }}</td>
                <td>
                  <select
                    v-if="d.server_names?.[0] && d.server_names[0] !== '_'"
                    v-model="d.waf_mode"
                    class="select"
                    style="width: 140px; padding: 4px 8px"
                    @change="updateDiscoveredWafMode(d.server_names[0], d.waf_mode)"
                  >
                    <option value="block">🛡️ 防护拦截</option>
                    <option value="monitor">👁️ 仅观察记录</option>
                    <option value="off">⏸️ 关闭 WAF</option>
                  </select>
                  <span v-else class="badge badge-muted">跟随全局</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Tab 3: Expert Raw Config Editor -->
    <div v-else-if="activeTab === 'editor'" class="card">
      <div class="card-header" style="flex-wrap: wrap">
        <div style="display: flex; align-items: center; gap: 10px; flex: 1; min-width: 260px">
          <span style="font-weight: 600; white-space: nowrap">选择配置文件：</span>
          <select v-model="selectedFilePath" class="select" style="max-width: 480px">
            <option v-for="f in files" :key="f.path" :value="f.path">{{ f.name }} — {{ f.path }}</option>
          </select>
        </div>
        <button class="btn btn-primary" :disabled="savingRaw" @click="saveRawConfig">
          {{ savingRaw ? '预检保存中...' : '💾 原子保存并执行预检重载' }}
        </button>
      </div>
      <div class="form-hint" style="margin-bottom: 10px">
        安全保护机制：点击保存后系统会自动先创建快照备份，再执行 <code>nginx -t</code> 语法校验；若存在括号未闭合或无效指令将自动回滚原文件并提示具体行号。
      </div>
      <NginxCodeEditor v-model="rawFileContent" />
    </div>

    <!-- Tab 4: Config Snapshots -->
    <div v-else-if="activeTab === 'snapshots'">
      <div v-if="!snapshots.length" class="card empty-state">
        暂无配置快照记录（每次新建/修改站点或源码保存时会自动生成快照）
      </div>
      <div v-else class="card">
        <div class="card-header">
          <div class="card-title">Nginx 配置事务快照库（自动保留最近 30 次变更）</div>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>快照版本号</th>
                <th>变更原因</th>
                <th>备份时间</th>
                <th>包含配置数</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in snapshots" :key="s.id">
                <td class="mono">{{ s.id }}</td>
                <td>{{ s.reason }}</td>
                <td>{{ new Date(s.created_at).toLocaleString('zh-CN') }}</td>
                <td>{{ s.file_count }} 个托管文件</td>
                <td>
                  <button class="btn btn-sm btn-warning" @click="rollbackSnapshot(s.id)">
                    ⏪ 一键回滚至此版本
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</template>
