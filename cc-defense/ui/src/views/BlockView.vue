<template>
  <section class="page">
    <h1>直接封禁</h1>
    <p>按请求值直接封禁，无需设置限流阈值。每条规则可选择禁止访问或人机验证。</p>
    <a-alert v-if="!redisConfigured" type="warning">请先在全局配置中设置 Redis。</a-alert>
    <article v-for="(item, index) in items" :key="item.id" class="card">
      <div class="row"><strong>规则 {{ index + 1 }}</strong><a-button status="danger" type="text" @click="items.splice(index, 1)">删除</a-button></div>
      <a-form layout="vertical">
        <a-form-item label="封禁条件">
          <a-select v-model="item.type" @change="item.name = ''">
            <a-option value="limit_by_header">请求 Header</a-option>
            <a-option value="limit_by_param">URL 参数</a-option>
            <a-option value="limit_by_cookie">Cookie</a-option>
            <a-option value="limit_by_consumer">Consumer</a-option>
            <a-option value="limit_by_per_ip">源 IP</a-option>
          </a-select>
        </a-form-item>
        <a-form-item v-if="item.type !== 'limit_by_consumer'" label="匹配名称">
          <a-select v-if="item.type === 'limit_by_per_ip'" v-model="item.name"><a-option value="from-remote-addr">连接来源 IP</a-option><a-option value="from-header-x-forwarded-for">X-Forwarded-For</a-option></a-select>
          <a-input v-else v-model="item.name" placeholder="Header、参数或 Cookie 名称" />
        </a-form-item>
        <a-form-item label="匹配值"><a-input v-model="item.value" :placeholder="item.type === 'limit_by_per_ip' ? 'IP 或 CIDR' : '需要封禁的值'" /></a-form-item>
        <a-form-item label="封禁期（秒）"><a-input-number v-model="item.duration_seconds" :min="1" /></a-form-item>
        <a-form-item label="处理动作"><a-select v-model="item.action"><a-option value="block">禁止访问</a-option><a-option value="challenge">人机验证</a-option></a-select></a-form-item>
      </a-form>
    </article>
    <div class="row"><a-button @click="add">新增规则</a-button><a-button type="primary" :loading="saving" :disabled="!redisConfigured" @click="save">保存配置</a-button></div>
  </section>
</template>

<script>
import { clone, persistPluginConfig, pluginState } from '@/utils/plugin-config'

const fresh = () => ({ id: `${Date.now()}-${Math.random()}`, type: 'limit_by_header', name: '', value: '', duration_seconds: 300, action: 'block' })

export default {
  data() {
    return {
      saving: false,
      items: (pluginState.config.block_items || []).map(item => {
        const type = Object.keys(item).find(key => key.startsWith('limit_by_')) || 'limit_by_header'
        return { id: `${Date.now()}-${Math.random()}`, type, name: item[type], value: item.limit_keys?.[0]?.key || '', duration_seconds: item.duration_seconds || 300, action: item.action || 'block' }
      }),
    }
  },
  computed: { redisConfigured() { return pluginState.configScope === 'rule' ? pluginState.sharedRedisConfigured : !!pluginState.config.redis?.service_name } },
  methods: {
    add() { this.items.push(fresh()) },
    async save() {
      if (this.items.some(item => item.action === 'challenge') && !(pluginState.configScope === 'rule' ? pluginState.sharedChallengeConfigured : pluginState.config.challenge?.secret)) {
        this.$message.error('请先配置人机验证'); return
      }
      for (const [index, item] of this.items.entries()) {
        if ((!item.name && item.type !== 'limit_by_consumer') || !item.value || !Number.isInteger(item.duration_seconds) || item.duration_seconds < 1) {
          this.$message.error(`请补全规则 ${index + 1}`); return
        }
      }
      this.saving = true
      try {
        const config = clone(pluginState.config)
        config.block_items = this.items.map(item => ({ [item.type]: item.type === 'limit_by_consumer' ? '' : item.name, limit_keys: [{ key: item.value }], duration_seconds: item.duration_seconds, action: item.action }))
        await persistPluginConfig(config)
        this.$message.success('配置已保存')
      } catch (error) { this.$message.error(error?.message || '保存失败') }
      finally { this.saving = false }
    },
  },
}
</script>

<style scoped>.page{max-width:760px;padding:24px}.card{padding:20px;margin:16px 0;border:1px solid #e5e6eb;border-radius:8px}.row{display:flex;align-items:center;justify-content:space-between;gap:16px}</style>
