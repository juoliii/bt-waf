import { useAuth } from '@/composables/useAuth'

export interface ApiOptions {
  method?: string
  body?: unknown
  headers?: Record<string, string>
}

export async function api<T = any>(path: string, options: ApiOptions = {}): Promise<T> {
  const { token, clearAuth } = useAuth()
  const headers: Record<string, string> = { ...(options.headers || {}) }

  if (token.value) {
    headers['Authorization'] = `Bearer ${token.value}`
  }

  let body: BodyInit | undefined
  if (options.body !== undefined && options.body !== null) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(options.body)
  }

  const resp = await fetch(path, {
    method: options.method || 'GET',
    headers,
    body,
  })

  if (resp.status === 401 && !path.includes('/auth/login')) {
    clearAuth()
    window.location.hash = '#/login'
    throw new Error('会话已过期，请重新登录')
  }

  const data = await resp.json().catch(() => ({}))
  if (!resp.ok || data?.ok === false) {
    throw new Error(data?.error || data?.warning || `请求失败 (${resp.status})`)
  }
  return data as T
}

export function fmtTime(unixSec?: number): string {
  if (!unixSec) return '-'
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function fmtShortTime(unixSec: number): string {
  const d = new Date(unixSec * 1000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function fmtNum(n?: number): string {
  return Number(n || 0).toLocaleString('zh-CN')
}

export const ATTACK_LABELS: Record<string, { name: string; cls: string; color: string }> = {
  sqli: { name: 'SQL 注入', cls: 'badge-danger', color: '#ef4444' },
  xss: { name: 'XSS 跨站', cls: 'badge-warning', color: '#f59e0b' },
  rce: { name: 'RCE 命令执行', cls: 'badge-purple', color: '#8b5cf6' },
  traversal: { name: '目录遍历', cls: 'badge-info', color: '#3b82f6' },
  sensitive: { name: '敏感文件探测', cls: 'badge-info', color: '#06b6d4' },
  scanner: { name: '恶意扫描器', cls: 'badge-warning', color: '#eab308' },
  upload: { name: '恶意文件上传', cls: 'badge-danger', color: '#f43f5e' },
  cc: { name: 'CC 频率攻击', cls: 'badge-purple', color: '#a855f7' },
  blacklist: { name: 'IP 黑名单', cls: 'badge-muted', color: '#64748b' },
  custom: { name: '自定义规则', cls: 'badge-success', color: '#10b981' },
}

export function getAttackMeta(type: string) {
  return ATTACK_LABELS[type] || { name: type || '未知', cls: 'badge-muted', color: '#38bdf8' }
}
