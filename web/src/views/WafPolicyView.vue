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

const engines: {
  key: keyof Pick<
    WafGlobalPolicy,
    | 'sqli_enabled'
    | 'xss_enabled'
    | 'rce_enabled'
    | 'traversal_enabled'
    | 'sensitive_enabled'
    | 'scanner_enabled'
    | 'upload_enabled'
  >
  id: string
  title: string
  desc: string
}[] = [
  {
    key: 'sqli_enabled',
    id: 'SQLI-SEMANTIC',
    title: 'SQL 注入语义引擎',
    desc: '双层 URL 解码 + SQL 注释折叠 + 多词元结构分析，零正则回溯卡死且低误报',
  },
  {
    key: 'xss_enabled',
    id: 'XSS-SEMANTIC',
    title: 'XSS 跨站脚本语义引擎',
    desc: '识别 HTML 可执行标签、DOM 事件处理器与伪协议注入上下文',
  },
  {
    key: 'rce_enabled',
    id: 'RCE-CMD',
    title: 'RCE 远程命令与代码执行',
    desc: '拦截 Shell 管道拼接、Log4Shell JNDI 注入、PHP 伪协议与 Webshell 执行',
  },
  {
    key: 'traversal_enabled',
    id: 'PATH-TRAVERSAL',
    title: '目录穿越与任意文件读取',
    desc: '拦截 ../ 跨目录遍历及 /etc/passwd、/proc/self/environ 等系统敏感读取',
  },
  {
    key: 'sensitive_enabled',
    id: 'SENSITIVE-FILE',
    title: '敏感源码与配置防泄漏',
    desc: '阻断 /.git/、/.env、/.svn/、Actuator Heapdump、.sql.gz 备份探测',
  },
  {
    key: 'scanner_enabled',
    id: 'SCANNER-UA',
    title: '自动化漏扫工具识别',
    desc: '识别并自动临时封禁 sqlmap、nuclei、nikto、xray、awvs、masscan 等扫描器',
  },
  {
    key: 'upload_enabled',
    id: 'UPLOAD-EXT',
    title: '恶意脚本文件上传拦截',
    desc: '检测 Multipart 文件名后缀 (.php/.jsp/.aspx/.war/.sh) 及 Webshell 文件头魔数',
  },
]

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
    policy.value = pol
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
    toast('全局 WAF 防护策略已保存并同步！')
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
            实时阻断命中规则的恶意请求并返回自定义 403 拦截页，异步记录审计日志。
          </div>
        </div>

        <div
          class="mode-card"
          :class="{ 'selected-monitor': policy.global_mode === 'monitor' }"
          @click="policy.global_mode = 'monitor'"
        >
          <div style="font-weight: 700; color: #fbbf24; margin-bottom: 4px">👁️ 仅观察记录模式 (Dry-Run)</div>
          <div style="font-size: 12px; color: var(--text-muted)">
            不阻断任何线上业务流量，仅对命中规则的请求记录告警日志，适合新业务上线排误报。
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
      <div class="card-header">
        <div class="card-title">🧬 内置 Web 漏洞检测引擎分项开关</div>
      </div>
      <div class="grid-2">
        <div
          v-for="eng in engines"
          :key="eng.key"
          class="card"
          style="background: var(--bg-input); padding: 14px 16px"
        >
          <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 6px">
            <div style="display: flex; align-items: center; gap: 8px">
              <strong>{{ eng.title }}</strong>
              <span class="badge badge-muted mono">{{ eng.id }}</span>
            </div>
            <label class="switch">
              <input v-model="policy[eng.key]" type="checkbox" />
              <span class="switch-track"></span>
            </label>
          </div>
          <div style="font-size: 12px; color: var(--text-dim)">{{ eng.desc }}</div>
        </div>
      </div>
    </div>

    <div class="grid-2" style="margin-bottom: 16px">
      <div class="card">
        <div class="card-header">
          <div class="card-title">🌊 CC 频率攻击防护（共享内存滑动窗口）</div>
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
            <label class="form-label">超限自动封禁 (秒)</label>
            <input v-model.number="policy.cc_ban_sec" class="input mono" type="number" min="10" />
          </div>
        </div>
        <div class="form-hint">
          说明：单个客户端 IP 在 <strong>{{ policy.cc_window_sec }} 秒</strong> 内请求超过
          <strong>{{ policy.cc_threshold }} 次</strong> 时，Nginx 共享内存自动将其封禁
          <strong>{{ policy.cc_ban_sec }} 秒</strong>（到期自动解封）。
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
