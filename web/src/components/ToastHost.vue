<script setup lang="ts">
import { useToast } from '@/composables/useToast'

const { toasts } = useToast()
</script>

<template>
  <div class="toast-container">
    <div
      v-for="item in toasts"
      :key="item.id"
      class="toast-item"
      :class="{
        'toast-success': item.type === 'success',
        'toast-error': item.type === 'error',
        'toast-warn': item.type === 'warn',
      }"
    >
      {{ item.message }}
    </div>
  </div>
</template>
