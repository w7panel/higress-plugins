<template>
  <section class="settings-page">
    <a-alert v-if="pluginState.configScope !== 'global'" type="info">系统配置由管理员在全局配置中设置。</a-alert>
    <template v-else>
    <div class="settings-section">
      <h2>系统配置 · Redis</h2>
      <a-form :model="form" layout="vertical" class="settings-form">
        <div class="form-grid">
          <a-form-item label="服务地址或 IP" class="grid-span-2">
            <a-input
              v-model="form.redis.service_name"
              :spellcheck="false"
              placeholder="例如：redis.default.svc.cluster.local 或 10.0.0.8"
            />
          </a-form-item>
          <a-form-item label="服务端口">
            <a-input-number v-model="form.redis.service_port" :min="1" :max="65535" class="full-control" />
          </a-form-item>
          <a-form-item label="超时时间（ms）">
            <a-input-number v-model="form.redis.timeout" :min="1" class="full-control" />
          </a-form-item>
          <a-form-item label="用户名">
            <a-input v-model="form.redis.username" :spellcheck="false" placeholder="可选" />
          </a-form-item>
          <a-form-item label="密码">
            <a-input-password v-model="form.redis.password" :spellcheck="false" placeholder="可选" />
          </a-form-item>
          <a-form-item label="数据库编号">
            <a-input-number v-model="form.redis.database" :min="0" class="full-control" />
          </a-form-item>
        </div>
      </a-form>
    </div>
    <div class="settings-section">
      <h2>系统配置 · 防护统计</h2>
      <a-form :model="form" layout="vertical" class="settings-form">
        <a-form-item label="Redis 故障时"><a-select popup-container="#app" v-model="form.failure_mode"><a-option value="fail_open">放行请求</a-option><a-option value="fail_closed">拒绝请求</a-option></a-select></a-form-item>
        <a-form-item label="错误页状态码">
          <a-select popup-container="#app" v-model="form.error_status_codes" multiple allow-create placeholder="选择或输入状态码">
            <a-option v-for="code in [400, 401, 403, 404, 405, 429, 444]" :key="code" :value="String(code)">{{ code }}</a-option>
          </a-select>
          <template #extra>可选择常用状态码或输入 100–599 的状态码；用于按错误页次数限流。</template>
        </a-form-item>
        <a-form-item label="客户端 IP 来源"><a-select popup-container="#app" v-model="form.ip_source"><a-option value="from-header-x-forwarded-for">from-header-x-forwarded-for</a-option><a-option value="from-remote-addr">from-remote-addr</a-option></a-select></a-form-item>
      </a-form>
    </div>
    <div class="settings-section">
      <h2>系统配置 · 公共 DNS 服务</h2>
      <a-alert type="info" class="doh-tip">未配置DoH服务时，可信IP采集功能无法使用。</a-alert>
      <a-form layout="vertical" class="settings-form">
        <a-form-item label="DoH 服务">
          <a-auto-complete
            v-model="form.doh_authority"
            :data="dohHosts"
            :filter-option="false"
            :disabled="saving"
            popup-container="#app"
            class="full-control"
            aria-label="DoH 服务"
            placeholder="选择或输入 Host"
            :spellcheck="false"
          >
            <template #prepend>https://</template>
          </a-auto-complete>
        </a-form-item>
      </a-form>
    </div>
    </template>

    <div v-if="pluginState.configScope === 'global'" class="page-actions">
      <a-button type="primary" :loading="saving" @click="submit">保存配置</a-button>
    </div>
  </section>
</template>

<script>
import { clone, getPluginProps, persistPluginConfig, pluginState } from '@/utils/plugin-config'
import { DOH_CLUSTER, DOH_HOSTS, saveDohBridge } from '@/utils/doh.mjs'

const isHostname = value => value.length <= 253 && value.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label))

export default {
  data() {
    const config = clone(pluginState.config)
    return {
      saving: false,
      dohHosts: DOH_HOSTS,
      pluginState,
      form: {
        failure_mode: config.failure_mode || 'fail_open',
        error_status_codes: (config.error_status_codes || [403, 404]).map(String),
        ip_source: config.ip_source || 'from-header-x-forwarded-for',
        doh_authority: config.doh_authority || '',
        redis: {
          service_name: config?.redis?.service_name || '',
          service_port: Number(config?.redis?.service_port || 6379),
          username: config?.redis?.username || '',
          password: config?.redis?.password || '',
          timeout: Number(config?.redis?.timeout || 1000),
          database: Number(config?.redis?.database || 0),
        },
      },
    }
  },
  methods: {
    validate() {
      if (!this.form.redis.service_name) {
        this.$message.error('请输入 Redis 服务地址或 IP')
        return false
      }
      const codes = this.form.error_status_codes
      if (!codes.length || codes.some(code => !/^[1-5]\d{2}$/.test(String(code)))) {
        this.$message.error('请选择或输入 100–599 的状态码')
        return false
      }
      const host = this.form.doh_authority.trim()
      if ((host || pluginState.config.doh_authority) && !isHostname(host)) {
        this.$message.error('请输入有效的 DoH Host')
        return false
      }
      return true
    },
    buildConfig() {
      const host = this.form.doh_authority.trim().toLowerCase()
      const config = {
        ...clone(pluginState.config),
        failure_mode: this.form.failure_mode,
        error_status_codes: [...new Set(this.form.error_status_codes.map(Number))],
        ip_source: this.form.ip_source,
        doh_cluster: host ? DOH_CLUSTER : '',
        doh_authority: host,
        redis: {
          ...clone(pluginState.config.redis),
          service_name: this.form.redis.service_name,
          service_port: Number(this.form.redis.service_port || 6379),
          timeout: Number(this.form.redis.timeout || 1000),
          database: Number(this.form.redis.database || 0),
        },
      }
      for (const key of ['username', 'password']) {
        if (this.form.redis[key]) config.redis[key] = this.form.redis[key]
        else delete config.redis[key]
      }
      return config
    },
    async submit() {
      if (pluginState.configScope !== 'global' || this.saving) return
      if (!this.validate()) return
      this.saving = true
      try {
        const config = this.buildConfig()
        if (config.doh_authority) await saveDohBridge(getPluginProps(), config.doh_authority)
        try {
          await persistPluginConfig(config, ['redis', 'failure_mode', 'error_status_codes', 'ip_source', 'doh_cluster', 'doh_authority'])
        } catch (error) {
          if (!config.doh_authority) throw error
          throw new Error(`DoH 上游已同步，插件配置保存失败，请重试（${error?.message || '未知错误'}）`)
        }
        this.form.doh_authority = config.doh_authority
        this.$message.success('配置已保存')
      } catch (error) {
        this.$message.error(error?.message || '配置保存失败')
      } finally {
        this.saving = false
      }
    },
  },
}
</script>

<style scoped>
.settings-page {
  width: 100%;
}

.settings-section {
  padding: 16px;
  border: 1px solid #e5e6eb;
  border-radius: 4px;
}

.settings-section + .settings-section {
  margin-top: 20px;
}

.settings-section h2 {
  margin: 0 0 18px;
  font-size: 16px;
  line-height: 24px;
}

.settings-form {
  width: 100%;
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 20px;
}

.grid-span-2 {
  grid-column: span 2;
}

.full-control {
  width: 100%;
}

.doh-tip {
  margin-bottom: 16px;
}

.page-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 20px;
}

@media (max-width: 760px) {
  .form-grid {
    grid-template-columns: 1fr;
  }

  .grid-span-2 {
    grid-column: span 1;
  }
}
</style>
