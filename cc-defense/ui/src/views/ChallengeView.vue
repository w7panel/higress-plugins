<template>
  <section class="page">
    <h1>人机验证</h1>
    <a-alert v-if="pluginState.configScope !== 'global'" type="info">验证等级由管理员在全局配置中设置。</a-alert>
    <template v-else>
      <a-form layout="vertical">
        <a-form-item label="验证等级"><a-select v-model="level"><a-option value="basic">一般防护</a-option><a-option value="click">点击验证</a-option><a-option value="slider">滑动验证</a-option></a-select></a-form-item>
        <a-form-item label="通过后有效期（秒）"><a-input-number v-model="ttlSeconds" :min="1" :max="2592000" /></a-form-item>
        <a-form-item label="共享密钥">{{ hasSecret ? '已配置，保存时保留' : '首次保存时自动生成' }}</a-form-item>
      </a-form>
      <a-button type="primary" :loading="saving" @click="save">保存配置</a-button>
    </template>
  </section>
</template>

<script>
import { clone, persistPluginConfig, pluginState } from '@/utils/plugin-config'

export default {
  data() { return { pluginState, level: pluginState.config.challenge?.level || 'slider', ttlSeconds: pluginState.config.challenge?.ttl_seconds ?? 1800, saving: false } },
  computed: { hasSecret() { return !!pluginState.config.challenge?.secret } },
  methods: {
    async save() {
      if (!Number.isInteger(this.ttlSeconds) || this.ttlSeconds < 1 || this.ttlSeconds > 2592000) {
        this.$message.error('通过后有效期须为 1 到 2592000 秒'); return
      }
      this.saving = true
      try {
        const config = clone(pluginState.config)
        const bytes = new Uint8Array(32)
        if (!config.challenge?.secret) crypto.getRandomValues(bytes)
        config.challenge = { level: this.level, ttl_seconds: this.ttlSeconds, secret: config.challenge?.secret || Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('') }
        await persistPluginConfig(config)
        this.$message.success('验证配置已保存')
      } catch (error) { this.$message.error(error?.message || '保存失败') }
      finally { this.saving = false }
    },
  },
}
</script>

<style scoped>.page{max-width:760px;padding:24px}</style>
