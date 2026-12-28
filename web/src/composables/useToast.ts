import { ref } from 'vue'

export interface ToastItem {
  id: number
  message: string
  type: 'success' | 'error' | 'warn'
}

const toasts = ref<ToastItem[]>([])
let seq = 1

export function toast(message: string, type: 'success' | 'error' | 'warn' = 'success') {
  const id = seq++
  toasts.value.push({ id, message, type })
  setTimeout(() => {
    toasts.value = toasts.value.filter((t) => t.id !== id)
  }, 3400)
}

export function useToast() {
  return {
    toasts,
    toast,
  }
}
