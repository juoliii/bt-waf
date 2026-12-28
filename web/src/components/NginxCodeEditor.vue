<script setup lang="ts">
import { computed, ref } from 'vue'

const props = defineProps<{
  modelValue: string
  height?: string
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', val: string): void
}>()

const gutterRef = ref<HTMLDivElement | null>(null)
const textareaRef = ref<HTMLTextAreaElement | null>(null)

const lineNumbersText = computed(() => {
  const count = (props.modelValue || '').split('\n').length
  let out = ''
  for (let i = 1; i <= count; i++) {
    out += i + '\n'
  }
  return out
})

function onScroll() {
  if (gutterRef.value && textareaRef.value) {
    gutterRef.value.scrollTop = textareaRef.value.scrollTop
  }
}

function onInput(e: Event) {
  emit('update:modelValue', (e.target as HTMLTextAreaElement).value)
}

function onKeyDown(e: KeyboardEvent) {
  if (e.key === 'Tab' && textareaRef.value) {
    e.preventDefault()
    const ta = textareaRef.value
    const start = ta.selectionStart
    const end = ta.selectionEnd
    const nextVal = props.modelValue.substring(0, start) + '    ' + props.modelValue.substring(end)
    emit('update:modelValue', nextVal)
    requestAnimationFrame(() => {
      ta.selectionStart = ta.selectionEnd = start + 4
    })
  }
}
</script>

<template>
  <div class="code-editor-box" :style="{ height: height || '460px' }">
    <div ref="gutterRef" class="code-gutter" style="white-space: pre">{{ lineNumbersText }}</div>
    <textarea
      ref="textareaRef"
      class="code-textarea"
      spellcheck="false"
      :value="modelValue"
      @input="onInput"
      @scroll="onScroll"
      @keydown="onKeyDown"
    />
  </div>
</template>
