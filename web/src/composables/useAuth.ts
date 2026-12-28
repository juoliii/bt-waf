import { ref, computed } from 'vue'

const TOKEN_KEY = 'btwaf_token'
const USER_KEY = 'btwaf_user'

const token = ref<string>(localStorage.getItem(TOKEN_KEY) || '')
const username = ref<string>(localStorage.getItem(USER_KEY) || 'admin')

export function useAuth() {
  const isAuthenticated = computed(() => Boolean(token.value))

  function setAuth(newToken: string, user: string) {
    token.value = newToken
    username.value = user || 'admin'
    localStorage.setItem(TOKEN_KEY, newToken)
    localStorage.setItem(USER_KEY, username.value)
  }

  function clearAuth() {
    token.value = ''
    localStorage.removeItem(TOKEN_KEY)
    localStorage.removeItem(USER_KEY)
  }

  return {
    token,
    username,
    isAuthenticated,
    setAuth,
    clearAuth,
  }
}
