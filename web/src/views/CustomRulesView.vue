<script setup lang="ts">
import { ref, reactive, onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import type { CustomRule, IPRule, DynamicBanEntry, RuleExemption, SimulateResponse } from '@/types'
import { api, fmtTime, getAttackMeta } from '@/api/client'
import { toast } from '@/composables/useToast'

const route = useRoute()

type RuleTab = 'builder' | 'ip' | 'exemptions' | 'simulator'
const activeTab = ref<RuleTab>((route.query.tab as RuleTab) || 'builder')

watch(
  () => route.query.tab,
  (val) => {
    if (val) activeTab.value = val as RuleTab
  }
)

const customRules = ref<CustomRule[]>([])
const ipRules = ref<IPRule[]>([])
const dynBans = ref<DynamicBanEntry[]>([])
const exemptions = ref<RuleExemption[]>([])

const fieldLabelMap: Record<string, string> = {
  host: '域名(Host)',
  uri: 'URI路径',
  args: 'Query参数',
  body: 'Body',
  method: 'Method',
  ua: 'UA',
  cookie: 'Cookie',
  ip: '源IP',
}

const opLabelMap: Record<string, string> = {
  contains: '包含',
  not_contains: '不包含',
  eq: '等于',
  neq: '不等于',
  prefix: '前缀为',
  suffix: '后缀为',
  regex: '正则匹配',
}

// Custom Rule Modal state
const ruleModalOpen = ref(false)
const savingRule = ref(false)
const editingRule = reactive<CustomRule>({
  id: '',
  name: '',
  enabled: true,
  action: 'block',
  logic: 'and',
  ban_sec: 0,
  permanent_ban: false,
  rate_window_sec: 1,
  rate_threshold: 10,
  priority: 50,
  conditions: [{ field: 'uri', op: 'contains', value: '' }],
})

// IP & Ban Form state
const newDynIP = ref('')
const newDynTTL = ref(1800)
const newCIDR = ref('')
const newIPType = ref<'black' | 'white'>('black')
const newIPRemark = ref('')

// Exemption Form state
const newExURI = ref('')
const newExRuleID = ref('')
const newExRemark = ref('')

// Simulator state
const simForm = reactive({
  method: 'GET',
  host: 'shop.demo.local',
  client_ip: '203.0.113.66',
  uri: "/product/detail?id=102'/**/UnIoN/**/SeLeCt/**/1,password/**/FrOm/**/users--",
  ua: 'Mozilla/5.0',
  body: '',
  repeat_count: 1,
  record_to_db: true,
})
const simResult = ref<SimulateResponse | null>(null)
const simRunning = ref(false)

interface SimPreset {
  label: string
  method: string
  host?: string
  client_ip?: string
  uri: string
  ua: string
  body: string
  repeat_count?: number
}

const simPresets: SimPreset[] = [
  {
    label: '🌊 域名+路径 CC 压测 (1s 连发 12 次触发拉黑)',
    method: 'POST',
    host: 'shop.demo.local',
    client_ip: '198.51.100.88',
    uri: '/api/sms/send?phone=13800138000',
    ua: 'Mozilla/5.0 Chrome/131.0',
    body: '{"phone":"13800138000"}',
    repeat_count: 12,
  },
  {
    label: 'SQL 注入 (注释混淆 UNION)',
    method: 'GET',
    uri: "/product/detail?id=102'/**/UnIoN/**/SeLeCt/**/1,password/**/FrOm/**/users--",
    ua: 'Mozilla/5.0',
    body: '',
    repeat_count: 1,
  },
  {
    label: 'XSS 跨站脚本注入',
    method: 'GET',
    uri: '/comment/preview?html=%3Csvg%2Fonload%3Dalert(document.cookie)%3E',
    ua: 'Mozilla/5.0',
    body: '',
    repeat_count: 1,
  },
  {
    label: 'RCE 远程命令执行 (POST)',
    method: 'POST',
    uri: '/api/ping',
    ua: 'Mozilla/5.0',
    body: 'target=127.0.0.1;cat /etc/passwd',
    repeat_count: 1,
  },
  {
    label: '目录遍历任意文件读取',
    method: 'GET',
    uri: '/download?file=..%2F..%2F..%2Fetc%2Fpasswd',
    ua: 'Mozilla/5.0',
    body: '',
    repeat_count: 1,
  },
  {
    label: '自动化漏扫工具 (sqlmap)',
    method: 'GET',
    uri: '/index.php?id=1',
    ua: 'sqlmap/1.8.4#stable (https://sqlmap.org)',
    body: '',
    repeat_count: 1,
  },
  {
    label: '正常业务请求 (放行对照)',
    method: 'GET',
    uri: '/api/v1/products?category=books&page=1',
    ua: 'Mozilla/5.0 Chrome/131.0',
    body: '',
    repeat_count: 1,
  },
]

async function loadAll() {
  try {
    const [cr, ipr, db, ex] = await Promise.all([
      api<CustomRule[]>('/api/v1/waf/custom-rules'),
      api<IPRule[]>('/api/v1/waf/ip-rules'),
      api<DynamicBanEntry[]>('/api/v1/waf/dynamic-bans'),
      api<RuleExemption[]>('/api/v1/waf/exemptions'),
    ])
    customRules.value = cr || []
    ipRules.value = ipr || []
    dynBans.value = db || []
    exemptions.value = ex || []
  } catch (err: any) {
    toast(err.message || '加载规则数据失败', 'error')
  }
}

function openCreateRule() {
  Object.assign(editingRule, {
    id: '',
    name: '',
    enabled: true,
    action: 'block',
    logic: 'and',
    ban_sec: 0,
    permanent_ban: false,
    rate_window_sec: 1,
    rate_threshold: 10,
    priority: 50,
    conditions: [{ field: 'uri', op: 'contains', value: '' }],
  })
  ruleModalOpen.value = true
}

function openCreateCCRule() {
  Object.assign(editingRule, {
    id: '',
    name: '指定域名接口每秒超 10 次自动拉黑 IP',
    enabled: true,
    action: 'rate_limit',
    logic: 'and',
    ban_sec: 3600,
    permanent_ban: false,
    rate_window_sec: 1,
    rate_threshold: 10,
    priority: 20,
    conditions: [
      { field: 'host', op: 'eq', value: 'shop.demo.local' },
      { field: 'uri', op: 'prefix', value: '/api/login' },
    ],
  })
  ruleModalOpen.value = true
}

function applyRuleTemplate(tpl: 'domain_cc' | 'admin_ip' | 'bad_bot') {
  if (tpl === 'domain_cc') {
    editingRule.name = editingRule.name || '指定域名路径每秒超 10 次自动拉黑 IP'
    editingRule.logic = 'and'
    editingRule.action = 'rate_limit'
    editingRule.rate_window_sec = 1
    editingRule.rate_threshold = 10
    editingRule.ban_sec = 3600
    editingRule.permanent_ban = false
    editingRule.priority = 20
    editingRule.conditions = [
      { field: 'host', op: 'eq', value: 'api.example.com' },
      { field: 'uri', op: 'prefix', value: '/api/sms/send' },
    ]
  } else if (tpl === 'admin_ip') {
    editingRule.name = '后台路径非运维 IP 直接拦截'
    editingRule.logic = 'and'
    editingRule.action = 'block'
    editingRule.ban_sec = 1800
    editingRule.permanent_ban = false
    editingRule.priority = 30
    editingRule.conditions = [
      { field: 'uri', op: 'prefix', value: '/admin/' },
      { field: 'ip', op: 'neq', value: '127.0.0.1' },
    ]
  } else if (tpl === 'bad_bot') {
    editingRule.name = '恶意爬虫 UA 命中永久拉黑'
    editingRule.logic = 'and'
    editingRule.action = 'block'
    editingRule.ban_sec = 3600
    editingRule.permanent_ban = true
    editingRule.priority = 40
    editingRule.conditions = [{ field: 'ua', op: 'contains', value: 'python-requests' }]
  }
}

function openEditRule(rule: CustomRule) {
  const cloned = JSON.parse(JSON.stringify(rule)) as CustomRule
  Object.assign(editingRule, {
    permanent_ban: false,
    rate_window_sec: 1,
    rate_threshold: 10,
    ...cloned,
  })
  ruleModalOpen.value = true
}

function addRuleCondition() {
  if (editingRule.conditions.length < 5) {
    editingRule.conditions.push({ field: 'uri', op: 'prefix', value: '' })
  }
}

function removeRuleCondition(idx: number) {
  if (editingRule.conditions.length > 1) {
    editingRule.conditions.splice(idx, 1)
  }
}

async function submitCustomRule() {
  savingRule.value = true
  try {
    await api('/api/v1/waf/custom-rules', { method: 'POST', body: editingRule })
    toast('自定义规则保存并热同步至 Nginx 共享内存成功')
    ruleModalOpen.value = false
    loadAll()
  } catch (err: any) {
    toast(err.message, 'error')
  } finally {
    savingRule.value = false
  }
}

async function toggleCustomRule(rule: CustomRule) {
  try {
    await api('/api/v1/waf/custom-rules', { method: 'POST', body: rule })
    toast(`规则 ${rule.id} 已${rule.enabled ? '启用' : '停用'}并热同步`)
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function deleteCustomRule(id: string) {
  if (!confirm(`确认删除自定义规则 ${id} 吗？`)) return
  try {
    await api(`/api/v1/waf/custom-rules/${encodeURIComponent(id)}`, { method: 'DELETE' })
    toast('规则已删除')
    loadAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function addDynamicBan() {
  if (!newDynIP.value.trim()) return toast('请输入 IP 地址', 'warn')
  try {
    await api('/api/v1/waf/dynamic-bans', {
      method: 'POST',
      body: { ip: newDynIP.value.trim(), ttl_sec: newDynTTL.value || 1800, reason: 'MANUAL-BAN' },
    })
    toast(`IP ${newDynIP.value} 已加入动态封禁池`)
    newDynIP.value = ''
    loadAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function unbanDynamicIP(ip: string) {
  try {
    await api('/api/v1/waf/dynamic-bans/unban', { method: 'POST', body: { ip } })
    toast(`IP ${ip} 已秒级解封`)
    loadAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function addPersistentIPRule() {
  if (!newCIDR.value.trim()) return toast('请输入 IP 或 CIDR 网段', 'warn')
  try {
    await api('/api/v1/waf/ip-rules', {
      method: 'POST',
      body: { cidr: newCIDR.value.trim(), list_type: newIPType.value, remark: newIPRemark.value.trim() },
    })
    toast('黑白名单已更新并热下发')
    newCIDR.value = ''
    newIPRemark.value = ''
    loadAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function deleteIPRule(id: number) {
  try {
    await api(`/api/v1/waf/ip-rules/${id}`, { method: 'DELETE' })
    toast('已移除')
    loadAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function addExemption() {
  try {
    await api('/api/v1/waf/exemptions', {
      method: 'POST',
      body: {
        uri: newExURI.value.trim(),
        rule_id: newExRuleID.value.trim(),
        remark: newExRemark.value.trim(),
      },
    })
    toast('豁免策略已生效')
    newExURI.value = ''
    newExRuleID.value = ''
    newExRemark.value = ''
    loadAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function deleteExemption(id: number) {
  try {
    await api(`/api/v1/waf/exemptions/${id}`, { method: 'DELETE' })
    toast('豁免已移除')
    loadAll()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

function applyPreset(p: SimPreset) {
  simForm.method = p.method
  if (p.host) simForm.host = p.host
  if (p.client_ip) simForm.client_ip = p.client_ip
  simForm.uri = p.uri
  simForm.ua = p.ua
  simForm.body = p.body
  simForm.repeat_count = p.repeat_count || 1
}

async function runSimulation() {
  simRunning.value = true
  try {
    const res = await api<SimulateResponse>('/api/v1/waf/simulate', {
      method: 'POST',
      body: {
        method: simForm.method,
        host: simForm.host.trim(),
        client_ip: simForm.client_ip.trim(),
        uri: simForm.uri.trim(),
        headers: { 'User-Agent': simForm.ua },
        body: simForm.body,
        repeat_count: simForm.repeat_count || 1,
        record_to_db: simForm.record_to_db,
      },
    })
    simResult.value = res
    if (simForm.record_to_db && (res.auto_banned_sec || res.permanent_banned)) {
      await loadAll()
    }
  } catch (err: any) {
    toast(err.message, 'error')
  } finally {
    simRunning.value = false
  }
}

function remainSec(expireAt: number) {
  return Math.max(0, expireAt - Math.floor(Date.now() / 1000))
}

onMounted(loadAll)
</script>

<template>
  <div>
    <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px">
      <div class="tabs">
        <button class="tab-btn" :class="{ active: activeTab === 'builder' }" @click="activeTab = 'builder'">
          🧩 自定义组合 &amp; CC 规则 ({{ customRules.length }})
        </button>
        <button class="tab-btn" :class="{ active: activeTab === 'ip' }" @click="activeTab = 'ip'">
          🚫 IP 黑白名单 &amp; 动态封禁 ({{ ipRules.length + dynBans.length }})
        </button>
        <button class="tab-btn" :class="{ active: activeTab === 'exemptions' }" @click="activeTab = 'exemptions'">
          ✅ 误报精准豁免 ({{ exemptions.length }})
        </button>
        <button class="tab-btn" :class="{ active: activeTab === 'simulator' }" @click="activeTab = 'simulator'">
          🧪 在线 Payload / CC 仿真演练
        </button>
      </div>
      <div v-if="activeTab === 'builder'" style="display: flex; gap: 8px">
        <button class="btn" style="border-color: rgba(56, 189, 248, 0.45); color: #38bdf8" @click="openCreateCCRule">
          🌊 + 新建域名/路径 CC 限流规则
        </button>
        <button class="btn btn-primary" @click="openCreateRule">
          + 新建自定义规则
        </button>
      </div>
    </div>

    <!-- Tab 1: Custom Rules Builder -->
    <div v-if="activeTab === 'builder'">
      <div v-if="!customRules.length" class="card empty-state">
        暂无自定义组合规则，点击右上角“新建域名/路径 CC 限流规则”或“新建自定义规则”按多条件搭积木创建
      </div>
      <div v-else class="card">
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>规则 ID</th>
                <th>规则名称</th>
                <th>匹配条件组合 (支持域名 + URL 路径精准定位)</th>
                <th>处置动作 / CC 频率阈值</th>
                <th>启用</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in customRules" :key="r.id">
                <td class="mono">{{ r.id }}</td>
                <td><strong>{{ r.name }}</strong></td>
                <td>
                  <template v-for="(c, ci) in r.conditions" :key="ci">
                    <strong v-if="ci > 0" style="color: #60a5fa; margin: 0 4px">
                      {{ r.logic === 'or' ? 'OR' : 'AND' }}
                    </strong>
                    <span class="badge badge-muted mono">
                      {{ fieldLabelMap[c.field] || c.field }} {{ opLabelMap[c.op] || c.op }} "{{ c.value }}"
                    </span>
                  </template>
                </td>
                <td>
                  <span v-if="r.action === 'allow'" class="badge badge-success">直接放行</span>
                  <span v-else-if="r.action === 'monitor'" class="badge badge-warning">仅记录日志</span>
                  <template v-else-if="r.action === 'rate_limit'">
                    <span class="badge badge-info mono">
                      🌊 {{ r.rate_window_sec || 1 }}s &gt; {{ r.rate_threshold || 10 }}次
                    </span>
                    <span v-if="r.permanent_ban" class="badge badge-danger" style="margin-left: 4px">
                      永久拉黑 IP
                    </span>
                    <span v-else-if="r.ban_sec > 0" class="badge badge-danger" style="margin-left: 4px">
                      拉黑 {{ r.ban_sec }}s
                    </span>
                    <span v-else class="badge badge-warning" style="margin-left: 4px">
                      仅拦截超频请求
                    </span>
                  </template>
                  <template v-else>
                    <span class="badge badge-danger">
                      403 拦截{{ r.permanent_ban ? ' + 永久拉黑 IP' : r.ban_sec > 0 ? ` + 封禁 ${r.ban_sec}s` : '' }}
                    </span>
                  </template>
                </td>
                <td>
                  <label class="switch">
                    <input v-model="r.enabled" type="checkbox" @change="toggleCustomRule(r)" />
                    <span class="switch-track"></span>
                  </label>
                </td>
                <td>
                  <div style="display: flex; gap: 6px">
                    <button class="btn btn-sm" @click="openEditRule(r)">编辑</button>
                    <button class="btn btn-sm btn-danger" @click="deleteCustomRule(r.id)">删除</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Tab 2: IP Lists & Dynamic Bans -->
    <div v-else-if="activeTab === 'ip'" class="grid-2">
      <div class="card">
        <div class="card-header">
          <div class="card-title">🔥 实时动态封禁池（Nginx 共享内存 TTL 自动解封）</div>
        </div>
        <div style="display: flex; gap: 8px; margin-bottom: 12px">
          <input v-model="newDynIP" class="input mono" placeholder="输入临时封禁 IP，如 203.0.113.50" />
          <input
            v-model.number="newDynTTL"
            class="input mono"
            type="number"
            style="width: 120px"
            title="封禁秒数"
          />
          <button class="btn btn-danger" @click="addDynamicBan">临时封禁</button>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>被封禁 IP</th>
                <th>触发规则 / 原因</th>
                <th>拦截次数</th>
                <th>剩余时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!dynBans.length">
                <td colspan="5" class="empty-state">当前共享内存动态封禁池为空</td>
              </tr>
              <tr v-for="b in dynBans" :key="b.ip">
                <td class="mono" style="color: #f87171; font-weight: 600">{{ b.ip }}</td>
                <td><span class="badge badge-danger">{{ b.reason || 'CC-LIMIT' }}</span></td>
                <td class="mono">{{ b.hits || 1 }} 次</td>
                <td class="mono">{{ remainSec(b.expire_at) }} 秒后自动解封</td>
                <td>
                  <button class="btn btn-sm btn-success" @click="unbanDynamicIP(b.ip)">立即解封</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title">📋 持久化 IP / CIDR 网段黑白名单</div>
        </div>
        <div style="display: grid; grid-template-columns: 1.5fr 1fr 1.2fr auto; gap: 8px; margin-bottom: 12px">
          <input v-model="newCIDR" class="input mono" placeholder="IP 或网段，如 10.0.0.0/8" />
          <select v-model="newIPType" class="select">
            <option value="black">黑名单拦截</option>
            <option value="white">白名单放行</option>
          </select>
          <input v-model="newIPRemark" class="input" placeholder="备注说明" />
          <button class="btn btn-primary" @click="addPersistentIPRule">添加</button>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>IP / CIDR</th>
                <th>类型</th>
                <th>备注</th>
                <th>有效期</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!ipRules.length">
                <td colspan="5" class="empty-state">暂未配置持久化 IP 黑白名单</td>
              </tr>
              <tr v-for="r in ipRules" :key="r.id">
                <td class="mono">{{ r.cidr }}</td>
                <td>
                  <span v-if="r.list_type === 'white'" class="badge badge-success">IP 白名单</span>
                  <span v-else class="badge badge-danger">IP 黑名单</span>
                </td>
                <td>{{ r.remark || '-' }}</td>
                <td class="mono">{{ r.expires_at > 0 ? fmtTime(r.expires_at) : '永久有效' }}</td>
                <td>
                  <button class="btn btn-sm btn-danger" @click="deleteIPRule(r.id)">移除</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Tab 3: False-positive Exemptions -->
    <div v-else-if="activeTab === 'exemptions'" class="card">
      <div class="card-header">
        <div class="card-title">精准路径 + 规则 ID 豁免白名单（避免一刀切关闭整条防护规则）</div>
      </div>
      <div style="display: grid; grid-template-columns: 1.5fr 1fr 1.5fr auto; gap: 8px; margin-bottom: 14px">
        <input v-model="newExURI" class="input mono" placeholder="豁免 URI 前缀，如 /api/v1/article/save" />
        <input v-model="newExRuleID" class="input mono" placeholder="规则 ID，如 XSS-SEMANTIC 或 *" />
        <input v-model="newExRemark" class="input" placeholder="业务豁免原因备注" />
        <button class="btn btn-primary" @click="addExemption">+ 添加豁免</button>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>URI 路径前缀</th>
              <th>豁免规则 ID</th>
              <th>备注</th>
              <th>创建时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!exemptions.length">
              <td colspan="5" class="empty-state">
                暂无豁免规则（可在“攻击审计日志”详情抽屉点击“误报一键加白”，或在上方手动添加）
              </td>
            </tr>
            <tr v-for="ex in exemptions" :key="ex.id">
              <td class="mono">{{ ex.uri }}</td>
              <td><span class="badge badge-info mono">{{ ex.rule_id }}</span></td>
              <td>{{ ex.remark || '误报一键加白' }}</td>
              <td>{{ new Date(ex.created_at).toLocaleString('zh-CN') }}</td>
              <td>
                <button class="btn btn-sm btn-danger" @click="deleteExemption(ex.id)">取消豁免</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Tab 4: Online Payload & CC Burst Simulator -->
    <div v-else-if="activeTab === 'simulator'" class="card">
      <div class="card-header">
        <div class="card-title">🧪 WAF 规则同构仿真演练器（支持 Payload 词法检测与单接口高频 CC 连发压测）</div>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 14px">
        <span style="font-size: 12.5px; color: var(--text-muted); align-self: center">快捷填充测试样本：</span>
        <button
          v-for="(p, pi) in simPresets"
          :key="pi"
          class="btn btn-sm"
          @click="applyPreset(p)"
        >
          {{ p.label }}
        </button>
      </div>

      <div style="display: grid; grid-template-columns: 0.8fr 1.4fr 1.3fr 1fr; gap: 12px">
        <div class="form-group">
          <label class="form-label">HTTP Method</label>
          <select v-model="simForm.method" class="select">
            <option>GET</option>
            <option>POST</option>
            <option>PUT</option>
            <option>DELETE</option>
          </select>
        </div>
        <div class="form-group">
          <label class="form-label">目标站点域名 (Host)</label>
          <input v-model="simForm.host" class="input mono" placeholder="如 shop.demo.local" />
        </div>
        <div class="form-group">
          <label class="form-label">模拟源客户端 IP</label>
          <input v-model="simForm.client_ip" class="input mono" />
        </div>
        <div class="form-group">
          <label class="form-label">连发请求次数 (测试 CC 限流)</label>
          <input v-model.number="simForm.repeat_count" class="input mono" type="number" min="1" max="200" />
        </div>
      </div>

      <div class="form-group">
        <label class="form-label">请求 URI 与 Query 参数</label>
        <input v-model="simForm.uri" class="input mono" />
      </div>

      <div class="grid-2">
        <div class="form-group">
          <label class="form-label">User-Agent 请求头</label>
          <input v-model="simForm.ua" class="input mono" />
        </div>
        <div class="form-group">
          <label class="form-label">请求体 Body (POST / JSON / Multipart)</label>
          <input v-model="simForm.body" class="input mono" placeholder="可选 POST 请求体..." />
        </div>
      </div>

      <div style="display: flex; align-items: center; justify-content: space-between; margin-top: 4px; flex-wrap: wrap; gap: 10px">
        <label class="switch">
          <input v-model="simForm.record_to_db" type="checkbox" />
          <span class="switch-track"></span>
          <span>若命中规则，真实执行动态拉黑 / 永久黑名单写入并记录审计日志</span>
        </label>
        <button class="btn btn-primary" :disabled="simRunning" @click="runSimulation">
          {{ simRunning ? '检测中...' : simForm.repeat_count > 1 ? `🚀 连发 ${simForm.repeat_count} 次执行 CC 检测` : '🚀 执行引擎检测' }}
        </button>
      </div>

      <div v-if="simResult" style="margin-top: 16px">
        <div
          v-if="!simResult.matched"
          class="card"
          style="background: rgba(16, 185, 129, 0.09); border-color: rgba(16, 185, 129, 0.35)"
        >
          <div style="font-weight: 700; color: #34d399; margin-bottom: 6px">
            ✅ 检测结果：允许放行 (ALLOW)
            <span v-if="simResult.rule_id"> — 命中白名单 {{ simResult.rule_id }}</span>
            <span v-if="simResult.rate_threshold" class="badge badge-info mono" style="margin-left: 8px">
              当前窗口计数: {{ simResult.current_hits }} / {{ simResult.rate_threshold }} 次 ({{ simResult.rate_window_sec || 1 }}s)
            </span>
          </div>
          <div class="mono" style="font-size: 12px; color: var(--text-muted)">
            归一化后 URI: {{ simResult.normalized_uri }} &nbsp;|&nbsp; 归一化后参数:
            {{ simResult.normalized_args || '(空)' }}
          </div>
        </div>

        <div
          v-else
          class="card"
          style="background: rgba(239, 68, 68, 0.09); border-color: rgba(239, 68, 68, 0.38)"
        >
          <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: wrap">
            <strong style="color: #f87171; font-size: 15px">
              🛑 检测到威胁特征：{{ simResult.action === 'block' ? '403 阻断拦截' : '观察记录 (Dry-Run)' }}
            </strong>
            <span class="badge" :class="getAttackMeta(simResult.attack_type).cls">
              {{ getAttackMeta(simResult.attack_type).name }}
            </span>
            <span class="badge badge-muted mono">规则 ID: {{ simResult.rule_id }}</span>
            <span v-if="simResult.burst_tested && simResult.burst_tested > 1" class="badge badge-info mono">
              连发压测: {{ simResult.burst_tested }} 次
            </span>
            <span v-if="simResult.permanent_banned" class="badge badge-danger">
              🚫 已自动加入永久 IP 黑名单
            </span>
            <span v-else-if="simResult.auto_banned_sec" class="badge badge-danger">
              🔒 已动态封禁该 IP {{ simResult.auto_banned_sec }} 秒
            </span>
          </div>
          <div class="mono" style="font-size: 12.5px; margin-bottom: 4px">
            命中位置：<strong>{{ simResult.matched_field }}</strong> &nbsp;|&nbsp; 命中详情：
            <span class="payload-mark">{{ simResult.matched_payload }}</span>
          </div>
          <div class="mono" style="font-size: 12px; color: var(--text-dim)">
            解码归一化后路径：{{ simResult.normalized_uri }}
            <span v-if="simResult.normalized_args"> | 参数：{{ simResult.normalized_args }}</span>
          </div>
        </div>
      </div>
    </div>

    <!-- Custom Rule Create/Edit Modal -->
    <div v-if="ruleModalOpen" class="modal-backdrop">
      <div class="modal-panel" style="max-width: 760px">
        <div class="modal-header">
          <span>{{ editingRule.id ? `编辑自定义规则 (${editingRule.id})` : '新建自定义组合 / 细粒度 CC 防护规则' }}</span>
          <button class="btn btn-sm" @click="ruleModalOpen = false">✕</button>
        </div>
        <div class="modal-body">
          <!-- 1-Click Scenario Templates -->
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 14px">
            <span style="font-size: 12px; color: var(--text-muted)">⚡ 快捷场景模板：</span>
            <button type="button" class="btn btn-sm" @click="applyRuleTemplate('domain_cc')">
              🌊 指定域名 + URL 路径每秒超 10 次拉黑 IP
            </button>
            <button type="button" class="btn btn-sm" @click="applyRuleTemplate('admin_ip')">
              🔐 敏感后台仅允许指定运维 IP
            </button>
            <button type="button" class="btn btn-sm" @click="applyRuleTemplate('bad_bot')">
              🤖 恶意爬虫 UA 命中永久拉黑
            </button>
          </div>

          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">规则名称 *</label>
              <input v-model="editingRule.name" class="input" placeholder="例如：指定域名登录接口每秒超10次自动拉黑" />
            </div>
            <div class="form-group">
              <label class="form-label">条件逻辑组合关系</label>
              <select v-model="editingRule.logic" class="select">
                <option value="and">同时满足全部条件 (AND) — 适合“某域名 + 某路径”</option>
                <option value="or">满足任一条件即可 (OR)</option>
              </select>
            </div>
          </div>

          <div class="card" style="background: var(--bg-input); padding: 12px 14px; margin-bottom: 14px">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px">
              <span style="font-weight: 600; font-size: 12.5px">匹配条件列表（最多 5 条，可组合域名 Host、URI 路径、Method 等）</span>
              <button
                type="button"
                class="btn btn-sm"
                :disabled="editingRule.conditions.length >= 5"
                @click="addRuleCondition"
              >
                + 添加条件
              </button>
            </div>
            <div
              v-for="(c, idx) in editingRule.conditions"
              :key="idx"
              style="display: grid; grid-template-columns: 1.35fr 1.1fr 2fr auto; gap: 8px; margin-bottom: 8px"
            >
              <select v-model="c.field" class="select">
                <option value="host">域名 (Host)</option>
                <option value="uri">URI 路径</option>
                <option value="args">Query 参数</option>
                <option value="body">请求体 Body</option>
                <option value="method">HTTP Method</option>
                <option value="ua">User-Agent</option>
                <option value="cookie">Cookie</option>
                <option value="ip">客户端 IP</option>
                <option value="header:Referer">Header: Referer</option>
                <option value="header:X-Token">Header: X-Token</option>
              </select>
              <select v-model="c.op" class="select">
                <option value="eq">等于</option>
                <option value="prefix">前缀为</option>
                <option value="contains">包含</option>
                <option value="not_contains">不包含</option>
                <option value="suffix">后缀为</option>
                <option value="neq">不等于</option>
                <option value="regex">正则 (PCRE)</option>
              </select>
              <input
                v-model="c.value"
                class="input mono"
                :placeholder="c.field === 'host' ? '如 api.example.com' : c.field === 'uri' ? '如 /api/sms/send' : '匹配值...'"
              />
              <button
                type="button"
                class="btn btn-sm btn-danger"
                :disabled="editingRule.conditions.length <= 1"
                @click="removeRuleCondition(idx)"
              >
                删
              </button>
            </div>
          </div>

          <div class="grid-2">
            <div class="form-group">
              <label class="form-label">命中后处置模式</label>
              <select v-model="editingRule.action" class="select">
                <option value="rate_limit">🌊 频率限流 / 自定义 CC 防护（超阈值自动拉黑 IP）</option>
                <option value="block">🛑 403 立即拦截请求（单次命中即阻断）</option>
                <option value="monitor">👁️ 仅记录审计日志（观察模式）</option>
                <option value="allow">✅ 白名单直接放行</option>
              </select>
            </div>
            <div class="form-group">
              <label class="form-label">执行优先级 (数字越小越优先执行)</label>
              <input v-model.number="editingRule.priority" class="input mono" type="number" />
            </div>
          </div>

          <!-- Dedicated CC Rate-Limiting & Auto-Blacklist Config Panel -->
          <div
            v-if="editingRule.action === 'rate_limit'"
            class="card"
            style="background: rgba(56, 189, 248, 0.07); border-color: rgba(56, 189, 248, 0.32); padding: 14px; margin-top: 4px"
          >
            <div style="font-weight: 600; color: #38bdf8; font-size: 13px; margin-bottom: 10px">
              🌊 CC 频率统计窗口与 IP 自动拉黑参数（Nginx 共享内存零延迟滑动计数）
            </div>
            <div class="grid-3">
              <div class="form-group" style="margin-bottom: 8px">
                <label class="form-label">统计时间窗口 (秒)</label>
                <input v-model.number="editingRule.rate_window_sec" class="input mono" type="number" min="1" />
              </div>
              <div class="form-group" style="margin-bottom: 8px">
                <label class="form-label">窗口内最大请求数 (超出即拉黑)</label>
                <input v-model.number="editingRule.rate_threshold" class="input mono" type="number" min="1" />
              </div>
              <div class="form-group" style="margin-bottom: 8px">
                <label class="form-label">拉黑方式</label>
                <select v-model="editingRule.permanent_ban" class="select">
                  <option :value="false">临时动态封禁 (到期自动解封)</option>
                  <option :value="true">永久拉黑 (自动写入 IP 黑名单库)</option>
                </select>
              </div>
            </div>

            <div v-if="!editingRule.permanent_ban" class="form-group" style="margin-bottom: 6px">
              <label class="form-label">动态封禁 IP 时长 (秒，如 3600 秒 = 1 小时；填 0 为仅阻断当前窗口超频请求不封 IP)</label>
              <input v-model.number="editingRule.ban_sec" class="input mono" type="number" min="0" />
            </div>

            <div style="font-size: 12px; color: var(--text-muted); margin-top: 6px">
              💡 生效效果：当匹配上述条件时，同一客户端 IP 在
              <strong style="color: #e2e8f0">{{ editingRule.rate_window_sec || 1 }} 秒</strong> 内请求超过
              <strong style="color: #e2e8f0">{{ editingRule.rate_threshold || 10 }} 次</strong>（即第
              {{ (editingRule.rate_threshold || 10) + 1 }} 次起），Nginx 将立即返回 403 阻断，并
              <strong v-if="editingRule.permanent_ban" style="color: #f87171">将该 IP 永久加入黑名单</strong>
              <strong v-else-if="editingRule.ban_sec > 0" style="color: #fbbf24">
                将该 IP 加入共享内存封禁池拉黑 {{ editingRule.ban_sec }} 秒
              </strong>
              <strong v-else style="color: #34d399">仅限流拦截本窗口后续请求</strong>。
            </div>
          </div>

          <!-- Optional IP ban options for direct 403 block rules -->
          <div
            v-else-if="editingRule.action === 'block'"
            class="grid-2"
            style="margin-top: 4px"
          >
            <div class="form-group">
              <label class="form-label">连带拉黑方式</label>
              <select v-model="editingRule.permanent_ban" class="select">
                <option :value="false">按秒数临时封禁 (0 为仅拦截当前请求)</option>
                <option :value="true">命中即永久加入 IP 黑名单</option>
              </select>
            </div>
            <div v-if="!editingRule.permanent_ban" class="form-group">
              <label class="form-label">连带临时封禁 IP 时长 (秒)</label>
              <input v-model.number="editingRule.ban_sec" class="input mono" type="number" min="0" />
            </div>
          </div>
        </div>
        <div class="modal-footer">
          <button class="btn" @click="ruleModalOpen = false">取消</button>
          <button class="btn btn-primary" :disabled="savingRule" @click="submitCustomRule">
            {{ savingRule ? '保存中...' : '保存并热同步' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
