<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '@/api/client'
import { useAuth } from '@/composables/useAuth'
import { toast } from '@/composables/useToast'

const router = useRouter()
const { setAuth } = useAuth()

const checkingStatus = ref(true)
const initialized = ref(true)

const loginUser = ref('')
const loginPass = ref('')
const confirmPass = ref('')
const loading = ref(false)

async function checkAuthStatus() {
  checkingStatus.value = true
  try {
    const res = await api<{ initialized: boolean }>('/api/v1/auth/status')
    initialized.value = Boolean(res.initialized)
  } catch {
    initialized.value = true
  } finally {
    checkingStatus.value = false
  }
}

async function handleSubmit() {
  const user = loginUser.value.trim()
  if (!user || !loginPass.value) {
    return toast('请输入管理员账号与密码', 'warn')
  }

  if (!initialized.value) {
    if (loginPass.value.length < 6) {
      return toast('管理员密码长度不能少于 6 位', 'warn')
    }
    if (loginPass.value !== confirmPass.value) {
      return toast('两次输入的密码不一致', 'warn')
    }
  }

  loading.value = true
  try {
    const endpoint = initialized.value ? '/api/v1/auth/login' : '/api/v1/auth/setup'
    const res = await api<{ ok: boolean; token: string; username: string }>(endpoint, {
      method: 'POST',
      body: {
        username: user,
        password: loginPass.value,
      },
    })
    setAuth(res.token, res.username)
    toast(initialized.value ? '登录成功' : '管理员账号初始化完成，欢迎进入控制台')
    router.push('/dashboard')
  } catch (err: any) {
    toast(err.message || '操作失败', 'error')
  } finally {
    loading.value = false
  }
}

onMounted(checkAuthStatus)
</script>

<template>
  <div class="login-screen">
    <div class="login-card">
      <div class="brand-logo" style="margin-bottom: 8px">
        <div class="brand-icon">🛡️</div>
        <div>
          <div>BT-WAF 控制中心</div>
          <div style="font-size: 11.5px; color: var(--text-dim); font-weight: 400">
            Nginx 原生动态模块 · Vue 3 可视化网关与防火墙
          </div>
        </div>
      </div>

      <div style="height: 1px; background: var(--border); margin: 20px 0"></div>

      <div v-if="checkingStatus" class="empty-state" style="padding: 24px 0">正在检查系统状态...</div>

      <form v-else @submit.prevent="handleSubmit">
        <div
          v-if="!initialized"
          class="card"
          style="background: rgba(59, 130, 246, 0.09); border-color: rgba(59, 130, 246, 0.35); padding: 10px 12px; margin-bottom: 16px; font-size: 12.5px; color: #93c5fd"
        >
          首次启动系统，请创建控制台管理员账号与登录密码。
        </div>

        <div class="form-group">
          <label class="form-label">管理员账号</label>
          <input
            v-model="loginUser"
            class="input"
            placeholder="请输入管理员账号"
            autocomplete="username"
            required
          />
        </div>

        <div class="form-group">
          <label class="form-label">{{ initialized ? '登录密码' : '设置登录密码（不少于 6 位）' }}</label>
          <input
            v-model="loginPass"
            class="input"
            type="password"
            placeholder="请输入密码"
            :autocomplete="initialized ? 'current-password' : 'new-password'"
            required
          />
        </div>

        <div v-if="!initialized" class="form-group">
          <label class="form-label">确认登录密码</label>
          <input
            v-model="confirmPass"
            class="input"
            type="password"
            placeholder="请再次输入密码"
            autocomplete="new-password"
            required
          />
        </div>

        <button
          type="submit"
          class="btn btn-primary"
          style="width: 100%; padding: 10px; margin-top: 8px"
          :disabled="loading"
        >
          {{ loading ? '提交中...' : initialized ? '登录安全控制台' : '完成初始化并进入控制台' }}
        </button>
      </form>
    </div>
  </div>
</template>
