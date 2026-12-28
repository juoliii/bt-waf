<script setup lang="ts">
import { ref, reactive, onMounted } from 'vue'
import type { SSLCertificate, CertAutoRenewConfig } from '@/types'
import { api } from '@/api/client'
import { toast } from '@/composables/useToast'

const certs = ref<SSLCertificate[]>([])
const schedulerRunning = ref(false)
const fullSettings = ref<any>({})

const autoCfg = reactive<CertAutoRenewConfig>({
  enabled: false,
  email: '',
  directory_url: 'https://acme-v02.api.letsencrypt.org/directory',
  webroot_path: './data/acme-webroot',
  renew_before_days: 30,
  check_interval_hours: 12,
})

const uploadModalOpen = ref(false)
const uploadForm = reactive({
  name: '',
  cert_pem: '',
  key_pem: '',
})

async function loadData() {
  try {
    const [cd, st] = await Promise.all([
      api<{ items: SSLCertificate[]; auto_renew_config: CertAutoRenewConfig; scheduler_running: boolean }>(
        '/api/v1/certs'
      ),
      api('/api/v1/settings'),
    ])
    certs.value = cd.items || []
    schedulerRunning.value = Boolean(cd.scheduler_running)
    if (cd.auto_renew_config) {
      Object.assign(autoCfg, cd.auto_renew_config)
    }
    fullSettings.value = st
  } catch (err: any) {
    toast(err.message || '加载证书列表失败', 'error')
  }
}

async function saveAutoRenewSettings() {
  try {
    await api('/api/v1/settings', {
      method: 'PUT',
      body: {
        database: fullSettings.value.database,
        nginx: fullSettings.value.nginx,
        log_storage: fullSettings.value.log_storage,
        cert_auto_renew: autoCfg,
      },
    })
    toast(autoCfg.enabled ? '可选证书自动续签调度器已开启' : '证书自动续签调度器已停止并关闭')
    loadData()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function generateSelfSigned() {
  const dom = prompt('请输入测试证书绑定域名（多个用空格分隔）：', 'demo.local *.demo.local')
  if (!dom) return
  try {
    await api('/api/v1/certs/self-signed', {
      method: 'POST',
      body: { domains: dom.split(/[\s,]+/).filter(Boolean) },
    })
    toast('365 天测试自签名证书已生成，可在站点管理中直接绑定 HTTPS！')
    loadData()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function submitManualCert() {
  try {
    await api('/api/v1/certs/upload', {
      method: 'POST',
      body: {
        name: uploadForm.name.trim(),
        cert_pem: uploadForm.cert_pem.trim(),
        key_pem: uploadForm.key_pem.trim(),
        auto_renew: false,
      },
    })
    toast('SSL 证书校验通过并已入库！')
    uploadModalOpen.value = false
    uploadForm.name = ''
    uploadForm.cert_pem = ''
    uploadForm.key_pem = ''
    loadData()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function triggerRenewCheck() {
  try {
    const res = await api<{ renewed_count: number }>('/api/v1/certs/renew-check', { method: 'POST' })
    toast(`巡检完成，本次自动续签证书数：${res.renewed_count}`)
    loadData()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function issueACMECert() {
  const dom = prompt("请输入需要向 Let's Encrypt 申请证书的公网域名（请确保域名 80 端口已解析至本机 Nginx）：")
  if (!dom) return
  try {
    await api('/api/v1/certs/acme-issue', {
      method: 'POST',
      body: { domains: dom.split(/[\s,]+/).filter(Boolean) },
    })
    toast('ACME 证书签发成功！')
    loadData()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

async function deleteCert(id: number) {
  if (!confirm('确认删除该证书记录吗？（若已被托管站点引用请先解绑）')) return
  try {
    await api(`/api/v1/certs/${id}`, { method: 'DELETE' })
    toast('证书已删除')
    loadData()
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

function expiryBadgeClass(daysLeft: number) {
  if (daysLeft <= 14) return 'badge-danger'
  if (daysLeft <= 30) return 'badge-warning'
  return 'badge-success'
}

onMounted(loadData)
</script>

<template>
  <div>
    <div class="card" style="margin-bottom: 16px">
      <div class="card-header" style="flex-wrap: wrap">
        <div class="card-title">🔐 SSL / TLS 证书托管库</div>
        <div style="display: flex; gap: 8px">
          <button class="btn btn-sm" @click="generateSelfSigned">⚡ 生成测试自签名证书</button>
          <button class="btn btn-sm btn-primary" @click="uploadModalOpen = true">+ 手动上传 PEM 证书</button>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>证书名称</th>
              <th>覆盖域名 (SAN)</th>
              <th>颁发机构</th>
              <th>来源</th>
              <th>到期状态</th>
              <th>自动续签标记</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!certs.length">
              <td colspan="7" class="empty-state">
                暂未添加 SSL 证书（支持上传已有 PEM/KEY 证书或一键生成测试自签名证书）
              </td>
            </tr>
            <tr v-for="c in certs" :key="c.id">
              <td><strong>{{ c.name }}</strong></td>
              <td class="mono">{{ (c.domains || []).join(', ') }}</td>
              <td>{{ c.issuer }}</td>
              <td>
                <span v-if="c.source === 'acme'" class="badge badge-info">ACME 签发</span>
                <span v-else class="badge badge-muted">手动上传</span>
              </td>
              <td>
                <span class="badge" :class="expiryBadgeClass(c.days_left)">剩余 {{ c.days_left }} 天</span>
                <span class="mono" style="font-size: 11.5px; color: var(--text-dim); margin-left: 4px">
                  ({{ new Date(c.not_after).toLocaleDateString('zh-CN') }})
                </span>
              </td>
              <td>
                <span v-if="c.auto_renew" class="badge badge-success">参与自动续签</span>
                <span v-else class="badge badge-muted">仅手动管理</span>
              </td>
              <td>
                <button class="btn btn-sm btn-danger" @click="deleteCert(c.id)">删除</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="card-header" style="flex-wrap: wrap">
        <div class="card-title">
          🔄 可选模块：ACME / Let's Encrypt 证书自动续签服务
          <span v-if="schedulerRunning" class="badge badge-success">
            <span class="dot dot-green"></span>后台续签调度已启动
          </span>
          <span v-else class="badge badge-muted">默认未启动（按需开启，不强制运行）</span>
        </div>
        <div style="display: flex; align-items: center; gap: 12px">
          <label class="switch">
            <input v-model="autoCfg.enabled" type="checkbox" />
            <span class="switch-track"></span>
            <span>启用自动续签后台调度</span>
          </label>
          <button class="btn btn-sm btn-primary" @click="saveAutoRenewSettings">保存续签设置</button>
        </div>
      </div>

      <div class="form-hint" style="margin-bottom: 14px">
        设计说明：该模块为<strong>非强制可选能力</strong>。关闭状态下系统启动时不会拉起任何续签定时协程或发起外部
        ACME 网络请求；仅在你开启后才按周期自动检查剩余天数不足的证书并执行 HTTP-01 自动续期与平滑重载 Nginx。
      </div>

      <div class="grid-3">
        <div class="form-group">
          <label class="form-label">ACME 账户联系邮箱</label>
          <input v-model="autoCfg.email" class="input mono" placeholder="security@yourdomain.com" />
        </div>
        <div class="form-group">
          <label class="form-label">HTTP-01 验证 Webroot 目录</label>
          <input v-model="autoCfg.webroot_path" class="input mono" />
        </div>
        <div class="form-group">
          <label class="form-label">到期前多少天自动触发续签</label>
          <input v-model.number="autoCfg.renew_before_days" class="input mono" type="number" />
        </div>
      </div>

      <div style="display: flex; gap: 8px; justify-content: flex-end">
        <button class="btn btn-sm" :disabled="!schedulerRunning" @click="triggerRenewCheck">
          立即执行到期巡检
        </button>
        <button class="btn btn-sm" @click="issueACMECert">申请新 Let's Encrypt 证书</button>
      </div>
    </div>

    <!-- Upload PEM Modal -->
    <div v-if="uploadModalOpen" class="modal-backdrop">
      <div class="modal-panel">
        <div class="modal-header">
          <span>上传 PEM 格式 SSL 证书与私钥</span>
          <button class="btn btn-sm" @click="uploadModalOpen = false">✕</button>
        </div>
        <div class="modal-body">
          <div class="form-group">
            <label class="form-label">证书备注名称（留空则自动提取证书域名）</label>
            <input v-model="uploadForm.name" class="input" placeholder="例如：主站泛域名证书" />
          </div>
          <div class="form-group">
            <label class="form-label">证书链内容 (fullchain.pem / .crt) *</label>
            <textarea
              v-model="uploadForm.cert_pem"
              class="textarea"
              style="height: 130px"
              placeholder="-----BEGIN CERTIFICATE-----..."
            />
          </div>
          <div class="form-group" style="margin-bottom: 0">
            <label class="form-label">私钥内容 (privkey.pem / .key) *</label>
            <textarea
              v-model="uploadForm.key_pem"
              class="textarea"
              style="height: 130px"
              placeholder="-----BEGIN PRIVATE KEY-----..."
            />
          </div>
        </div>
        <div class="modal-footer">
          <button class="btn" @click="uploadModalOpen = false">取消</button>
          <button class="btn btn-primary" @click="submitManualCert">校验并保存证书</button>
        </div>
      </div>
    </div>
  </div>
</template>
