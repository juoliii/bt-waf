<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '@/api/client'
import { useAuth } from '@/composables/useAuth'
import { toast } from '@/composables/useToast'

const router = useRouter()
const { setAuth } = useAuth()

const loginUser = ref('admin')
const loginPass = ref('btwaf123')
const loading = ref(false)

async function handleSubmit() {
  loading.value = true
  try {
    const res = await api<{ ok: boolean; token: string; username: string }>('/api/v1/auth/login', {
      method: 'POST',
      body: {
        username: loginUser.value.trim(),
        password: loginPass.value,
      },
    })
    setAuth(res.token, res.username)
    toast('登录成功，欢迎进入 BT-WAF 控制台')
    router.push('/dashboard')
  } catch (err: any) {
    toast(err.message || '登录失败', 'error')
  } finally {
    loading.value = false
  }
}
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

      <form @submit.prevent="handleSubmit">
        <div class="form-group">
          <label class="form-label">管理员账号</label>
          <input v-model="loginUser" class="input" autocomplete="username" required />
        </div>
        <div class="form-group">
          <label class="form-label">登录密码</label>
          <input v-model="loginPass" class="input" type="password" autocomplete="current-password" required />
          <div class="form-hint">初始默认账号密码：<code>admin</code> / <code>btwaf123</code></div>
        </div>
        <button
          type="submit"
          class="btn btn-primary"
          style="width: 100%; padding: 10px; margin-top: 8px"
          :disabled="loading"
        >
          {{ loading ? '登录验证中...' : '登录安全控制台' }}
        </button>
      </form>
    </div>
  </div>
</template>
