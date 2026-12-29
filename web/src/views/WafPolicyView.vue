<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import type { WafGlobalPolicy } from '@/types'
import { api } from '@/api/client'
import { toast } from '@/composables/useToast'

const policy = ref<WafGlobalPolicy | null>(null)
const trustedProxiesText = ref('')
const uriWhitelistText = ref('')
const saving = ref(false)

const tplVarsHint = '{{REQUEST_ID}} / {{CLIENT_IP}} / {{RULE_ID}}'

type EnabledKey =
  | 'sqli_enabled'
  | 'xss_enabled'
  | 'rce_enabled'
  | 'traversal_enabled'
  | 'sensitive_enabled'
  | 'scanner_enabled'
  | 'upload_enabled'

type BanSecKey =
  | 'sqli_ban_sec'
  | 'xss_ban_sec'
  | 'rce_ban_sec'
  | 'traversal_ban_sec'
  | 'sensitive_ban_sec'
  | 'scanner_ban_sec'
  | 'upload_ban_sec'

type PermBanKey =
  | 'sqli_permanent_ban'
  | 'xss_permanent_ban'
  | 'rce_permanent_ban'
  | 'traversal_permanent_ban'
  | 'sensitive_permanent_ban'
  | 'scanner_permanent_ban'
  | 'upload_permanent_ban'

type EngineBanMode = 'none' | 'temp' | 'permanent'

interface BuiltInEngineMeta {
  key: EnabledKey
  banSecKey: BanSecKey
  permKey: PermBanKey
  id: string
  title: string
  desc: string
}

const engines: BuiltInEngineMeta[] = [
  {
    key: 'sqli_enabled',
    banSecKey: 'sqli_ban_sec',
    permKey: 'sqli_permanent_ban',
    id: 'SQLI-SEMANTIC',
    title: 'SQL 注入语义引擎',
    desc: '双层 URL 解码 + SQL 注释折叠 + 多词元结构分析，零正则回溯卡死且低误报',
  },
  {
    key: 'xss_enabled',
    banSecKey: 'xss_ban_sec',
    permKey: 'xss_permanent_ban',
    id: 'XSS-SEMANTIC',
    title: 'XSS 跨站脚本语义引擎',
    desc: '识别 HTML 可执行标签、DOM 事件处理器与伪协议注入上下文',
  },
  {
    key: 'rce_enabled',
    banSecKey: 'rce_ban_sec',
    permKey: 'rce_permanent_ban',
    id: 'RCE-CMD',
    title: 'RCE 远程命令与代码执行',
    desc: '拦截 Shell 管道拼接、Log4Shell JNDI 注入、PHP 伪协议与 Webshell 执行',
  },
  {
    key: 'traversal_enabled',
    banSecKey: 'traversal_ban_sec',
    permKey: 'traversal_permanent_ban',
    id: 'PATH-TRAVERSAL',
    title: '目录穿越与任意文件读取',
    desc: '拦截 ../ 跨目录遍历及 /etc/passwd、/proc/self/environ 等系统敏感读取',
  },
  {
    key: 'sensitive_enabled',
    banSecKey: 'sensitive_ban_sec',
    permKey: 'sensitive_permanent_ban',
    id: 'SENSITIVE-FILE',
    title: '敏感源码与配置防泄漏',
    desc: '阻断 /.git/、/.env、/.svn/、Actuator Heapdump、.sql.gz 备份探测',
  },
  {
    key: 'scanner_enabled',
    banSecKey: 'scanner_ban_sec',
    permKey: 'scanner_permanent_ban',
    id: 'SCANNER-UA',
    title: '自动化漏扫工具识别',
    desc: '识别 sqlmap、nuclei、nikto、xray、awvs、masscan 等自动化漏洞扫描器',
  },
  {
    key: 'upload_enabled',
    banSecKey: 'upload_ban_sec',
    permKey: 'upload_permanent_ban',
    id: 'UPLOAD-EXT',
    title: '恶意脚本文件上传拦截',
    desc: '检测 Multipart 文件名后缀 (.php/.jsp/.aspx/.war/.sh) 及 Webshell 文件头魔数',
  },
]

function getEngineBanMode(eng: BuiltInEngineMeta): EngineBanMode {
  if (!policy.value) return 'none'
  if (policy.value[eng.permKey]) return 'permanent'
  if ((policy.value[eng.banSecKey] || 0) > 0) return 'temp'
  return 'none'
}

function setEngineBanMode(eng: BuiltInEngineMeta, mode: EngineBanMode) {
  if (!policy.value) return
  if (mode === 'permanent') {
    policy.value[eng.permKey] = true
  } else if (mode === 'temp') {
    policy.value[eng.permKey] = false
    if (!policy.value[eng.banSecKey] || policy.value[eng.banSecKey] <= 0) {
      policy.value[eng.banSecKey] = 1800
    }
  } else {
    policy.value[eng.permKey] = false
    policy.value[eng.banSecKey] = 0
  }
}

function applyBatchBanMode(mode: EngineBanMode, tempSec = 1800) {
  if (!policy.value) return
  for (const eng of engines) {
    if (mode === 'permanent') {
      policy.value[eng.permKey] = true
    } else if (mode === 'temp') {
      policy.value[eng.permKey] = false
      policy.value[eng.banSecKey] = tempSec
    } else {
      policy.value[eng.permKey] = false
      policy.value[eng.banSecKey] = 0
    }
  }
  toast('已批量填充 7 大引擎拉黑策略，点击右上角“保存并热下发全部策略”生效', 'info')
}

const previewHTML = computed(() => {
  if (!policy.value?.block_html) return ''
  return policy.value.block_html
    .replace(/\{\{REQUEST_ID\}\}/g, '676fc0a8001f')
    .replace(/\{\{CLIENT_IP\}\}/g, '203.0.113.88')
    .replace(/\{\{RULE_ID\}\}/g, 'SQLI-SEMANTIC')
})

async function loadPolicy() {
  try {
    const pol = await api<WafGlobalPolicy>('/api/v1/waf/policy')
    policy.value = {
      cc_permanent_ban: false,
      sqli_ban_sec: 0,
      sqli_permanent_ban: false,
      xss_ban_sec: 0,
      xss_permanent_ban: false,
      rce_ban_sec: 0,
      rce_permanent_ban: false,
      traversal_ban_sec: 0,
      traversal_permanent_ban: false,
      sensitive_ban_sec: 0,
      sensitive_permanent_ban: false,
      scanner_ban_sec: 0,
      scanner_permanent_ban: false,
      upload_ban_sec: 0,
      upload_permanent_ban: false,
      ...pol,
    }
    trustedProxiesText.value = (pol.trusted_proxies || []).join('\n')
    uriWhitelistText.value = (pol.uri_whitelist || []).join('\n')
  } catch (err: any) {
    toast(err.message || '加载策略失败', 'error')
  }
}

async function savePolicy() {
  if (!policy.value) return
  saving.value = true
  try {
    policy.value.trusted_proxies = trustedProxiesText.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
    policy.value.uri_whitelist = uriWhitelistText.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)

    const res = await api<{ policy: WafGlobalPolicy }>('/api/v1/waf/policy', {
      method: 'PUT',
      body: policy.value,
    })
    policy.value = res.policy
    toast('全局 WAF 防护与引擎拉黑策略已保存并热同步！')
  } catch (err: any) {
    toast(err.message, 'error')
  } finally {
    saving.value = false
  }
}

onMounted(loadPolicy)
</script>

<template>
  <div v-if="!policy" class="empty-state">加载 WAF 策略中...</div>
  <div v-else>
    <div class="card" style="margin-bottom: 16px">
      <div class="card-header">
        <div class="card-title">⚡ 全局 WAF 运行模式（保存后毫秒级热同步至 Nginx 共享内存，无需 Reload）</div>
        <button class="btn btn-primary" :disabled="saving" @click="savePolicy">
          {{ saving ? '热下发中...' : '💾 保存并热下发全部策略' }}
        </button>
      </div>
      <div class="mode-cards">
        <div
          class="mode-card"
          :class="{ 'selected-block': policy.global_mode === 'block' }"
          @click="policy.global_mode = 'block'"
        >
          <div style="font-weight: 700; color: #34d399; margin-bottom: 4px">🛡️ 防护拦截模式 (Block)</div>
          <div style="font-size: 12px; color: var(--text-muted)">
            实时阻断命中规则的恶意请求并返回自定义 403 拦截页，按各引擎拉黑配置自动临时或永久封禁攻击 IP。
          </div>
        </div>

        <div
          class="mode-card"
          :class="{ 'selected-monitor': policy.global_mode === 'monitor' }"
          @click="policy.global_mode = 'monitor'"
        >
          <div style="font-weight: 700; color: #fbbf24; margin-bottom: 4px">👁️ 仅观察记录模式 (Dry-Run)</div>
          <div style="font-size: 12px; color: var(--text-muted)">
            不阻断任何线上业务流量、不执行 IP 拉黑，仅记录告警日志，适合新业务上线排查误报。
          </div>
        </div>

        <div
          class="mode-card"
          :class="{ 'selected-off': policy.global_mode === 'off' }"
          @click="policy.global_mode = 'off'"
        >
          <div style="font-weight: 700; color: #f87171; margin-bottom: 4px">⏸️ 全局直通关闭 (Off)</div>
          <div style="font-size: 12px; color: var(--text-muted)">
            在 PREACCESS 阶段直接短路放行所有流量（有独立覆盖配置的站点除外）。
          </div>
        </div>
      </div>
    </div>

    <div class="card" style="margin-bottom: 16px">
      <div class="card-header" style="flex-wrap: wrap; gap: 10px">
        <div class="card-title">🧬 内置 Web 漏洞检测引擎分项开关与 IP 拉黑策略</div>
        <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
          <span style="font-size: 12px; color: var(--text-muted)">快捷批量设置拉黑方式：</span>
          <button type="button" class="btn btn-sm" @click="applyBatchBanMode('none')">
            仅拦截请求不封 IP
          </button>
          <button type="button" class="btn btn-sm" @click="applyBatchBanMode('temp', 1800)">
            全部临时拉黑 30 分钟
          </button>
          <button type="button" class="btn btn-sm btn-danger" @click="applyBatchBanMode('permanent')">
            全部永久拉黑 IP
          </button>
        </div>
      </div>

      <div class="grid-2">
        <div
          v-for="eng in engines"
          :key="eng.key"
          class="card"
          style="background: var(--bg-input); padding: 14px 16px"
        >
          <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px; gap: 8px">
            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <strong>{{ eng.title }}</strong>
              <span class="badge badge-muted mono">{{ eng.id }}</span>
              <template v-if="policy[eng.key]">
                <span v-if="policy[eng.permKey]" class="badge badge-danger">命中永久拉黑</span>
                <span v-else-if="policy[eng.banSecKey] > 0" class="badge badge-warning mono">
                  临时拉黑 {{ policy[eng.banSecKey] }}s
                </span>
                <span v-else class="badge badge-info">仅拦截单次请求</span>
              </template>
            </div>
            <label class="switch">
              <input v-model="policy[eng.key]" type="checkbox" />
              <span class="switch-track"></span>
            </label>
          </div>

          <div style="font-size: 12px; color: var(--text-dim); margin-bottom: 10px">{{ eng.desc }}</div>

          <div
            v-if="policy[eng.key]"
            style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 9px; border-top: 1px dashed var(--border)"
          >
            <span style="font-size: 12px; color: var(--text-muted)">命中后拉黑策略：</span>
            <select
              :value="getEngineBanMode(eng)"
              class="select"
              style="width: auto; min-width: 195px; padding: 5px 10px; font-size: 12px"
              @change="setEngineBanMode(eng, ($event.target as HTMLSelectElement).value as EngineBanMode)"
            >
              <option value="none">仅 403 拦截请求（不拉黑 IP）</option>
              <option value="temp">⏱️ 临时拉黑 IP（到期自动解封）</option>
              <option value="permanent">🚫 永久拉黑 IP（自动写入黑名单库）</option>
            </select>

            <template v-if="getEngineBanMode(eng) === 'temp'">
              <div style="display: flex; align-items: center; gap: 5px">
                <input
                  v-model.number="policy[eng.banSecKey]"
                  class="input mono"
                  type="number"
                  min="1"
                  style="width: 96px; padding: 5px 8px; font-size: 12px"
                />
                <span style="font-size: 12px; color: var(--text-muted)">秒</span>
                <button
                  type="button"
                  class="btn btn-sm"
                  style="padding: 3px 7px; font-size: 11px"
                  @click="policy[eng.banSecKey] = 600"
                >
                  10分
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  style="padding: 3px 7px; font-size: 11px"
                  @click="policy[eng.banSecKey] = 3600"
                >
                  1小时
                </button>
                <button
                  type="button"
                  class="btn btn-sm"
                  style="padding: 3px 7px; font-size: 11px"
                  @click="policy[eng.banSecKey] = 86400"
                >
                  24小时
                </button>
              </div>
            </template>
          </div>
        </div>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom: 16px">
      <div class="card">
        <div class="card-header">
          <div class="card-title">🌊 全局 CC 频率攻击防护（共享内存滑动窗口）</div>
          <label class="switch">
            <input v-model="policy.cc_enabled" type="checkbox" />
            <span class="switch-track"></span>
            <span>启用</span>
          </label>
        </div>
        <div class="grid-3">
          <div class="form-group">
            <label class="form-label">统计时间窗口 (秒)</label>
            <input v-model.number="policy.cc_window_sec" class="input mono" type="number" min="1" />
          </div>
          <div class="form-group">
            <label class="form-label">窗口最大请求阈值</label>
            <input v-model.number="policy.cc_threshold" class="input mono" type="number" min="5" />
          </div>
          <div class="form-group">
            <label class="form-label">超限拉黑方式</label>
            <select v-model="policy.cc_permanent_ban" class="select">
              <option :value="false">临时拉黑 (自动解封)</option>
              <option :value="true">永久拉黑 (写黑名单)</option>
            </select>
          </div>
        </div>
        <div v-if="!policy.cc_permanent_ban" class="form-group">
          <label class="form-label">超限临时封禁时长 (秒)</label>
          <input v-model.number="policy.cc_ban_sec" class="input mono" type="number" min="10" />
        </div>
        <div class="form-hint">
          说明：单个客户端 IP 在 <strong>{{ policy.cc_window_sec }} 秒</strong> 内请求超过
          <strong>{{ policy.cc_threshold }} 次</strong> 时，自动
          <strong v-if="policy.cc_permanent_ban" style="color: #f87171">永久写入 IP 黑名单拉黑</strong>
          <strong v-else>在共享内存动态封禁 {{ policy.cc_ban_sec }} 秒（到期自动解封）</strong>。
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title">🔐 真实 IP 可信代理与全局 URL 白名单</div>
        </div>
        <div class="form-group">
          <label class="form-label">
            可信代理 / CDN 网段（每行一个 CIDR，仅当直连 IP 在此范围内才信任 X-Forwarded-For）
          </label>
          <textarea v-model="trustedProxiesText" class="textarea" style="min-height: 68px" />
        </div>
        <div class="form-group" style="margin-bottom: 0">
          <label class="form-label">全局 URI 前缀白名单（每行一个路径前缀，直接跳过后续检测）</label>
          <textarea v-model="uriWhitelistText" class="textarea" style="min-height: 68px" />
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <div class="card-title">🎨 自定义 403 拦截响应页（支持 {{ tplVarsHint }} 变量注入）</div>
      </div>
      <div class="grid-2">
        <div>
          <textarea v-model="policy.block_html" class="textarea" style="height: 270px" />
        </div>
        <div>
          <iframe
            sandbox=""
            :srcdoc="previewHTML"
            style="width: 100%; height: 270px; border: 1px solid var(--border); border-radius: 8px; background: #0f172a"
          />
        </div>
      </div>
    </div>
  </div>
</template>
