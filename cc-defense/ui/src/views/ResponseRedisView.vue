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
    <div class="settings-section">
      <h2>系统配置 · 页面混淆 <code class="config-key">ssukka</code></h2>
      <a-form :model="form" layout="vertical" class="settings-form">
        <fieldset v-for="group in ssukkaGroups" :key="group.label" class="ssukka-group">
          <legend>{{ group.label }}</legend>
          <div class="form-grid ssukka-options">
            <div v-for="[key, label, , description] in group.options" :key="key">
              <a-checkbox v-model="form.ssukka[key]" :aria-describedby="'ssukka-' + key">
                {{ label }} <code class="config-key">{{ key }}</code>
              </a-checkbox>
              <p :id="'ssukka-' + key" class="config-description">{{ description }}</p>
            </div>
          </div>
        </fieldset>
        <fieldset class="ssukka-group">
          <legend>JS 字符串与运行限制</legend>
          <div class="form-grid">
            <a-form-item>
              <template #label>字符串编码方式 <code class="config-key">js_string_encoding</code></template>
              <a-select v-model="form.ssukka.js_string_encoding" popup-container="#app">
                <a-option value="none">关闭</a-option>
                <a-option value="escapes">字符转义</a-option>
                <a-option value="array">字符串数组</a-option>
              </a-select>
              <template #extra>字符串数组需要开启 ssukka AST 模式，关闭 AST 时回退为字符转义。</template>
            </a-form-item>
            <a-form-item>
              <template #label>字符串数组编码比例 <code class="config-key">string_array_threshold</code></template>
              <a-input-number v-model="form.ssukka.string_array_threshold" :min="0" :max="1" :step="0.1" class="full-control" />
              <template #extra>0 至 1。控制符合条件的字符串有多少进入数组，默认 1。</template>
            </a-form-item>
            <a-form-item>
              <template #label>保留字符串 <code class="config-key">reserved_strings</code></template>
              <a-textarea v-model="form.ssukka.reserved_strings" :auto-size="{ minRows: 2, maxRows: 6 }" />
              <template #extra>每行一个值。完全匹配的字符串不会进入字符串数组。</template>
            </a-form-item>
            <a-form-item>
              <template #label>死代码插入比例 <code class="config-key">dead_code_threshold</code></template>
              <a-input-number v-model="form.ssukka.dead_code_threshold" :min="0" :max="1" :step="0.1" class="full-control" />
              <template #extra>0 至 1。仅在开启死代码注入时生效，默认 0.4。</template>
            </a-form-item>
            <a-form-item>
              <template #label>允许的域名 <code class="config-key">domain_lock</code></template>
              <a-textarea v-model="form.ssukka.domain_lock" :auto-size="{ minRows: 2, maxRows: 6 }" placeholder="example.com" />
              <template #extra>每行一个域名，允许该域名及子域名运行脚本。留空表示不限域名。</template>
            </a-form-item>
            <a-form-item>
              <template #label>到期时间 <code class="config-key">lock_expiry_secs</code></template>
              <a-input-number v-model="form.ssukka.lock_expiry_secs" :min="0" :max="maxLockExpiry" :precision="0" class="full-control" />
              <template #extra>Unix 时间戳，单位秒。到期后脚本停止运行，留空表示永久有效。</template>
            </a-form-item>
          </div>
        </fieldset>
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

const ssukkaGroups = [
  { label: 'HTML', options: [
    ['structural', '结构混淆', false, '把部分可见文本放入编码后的数据属性，由浏览器运行脚本恢复。'],
    ['remove_comments', '移除注释', true, '删除 HTML 注释。'],
    ['collapse_whitespace', '合并空白字符', true, '压缩普通 HTML 文本中的连续空格和换行。'],
    ['encode_text_entities', '编码文本实体', true, '将正文字符转成 HTML 实体。页面显示 &amp; 或 &#数字; 原文时，可关闭此项。'],
    ['encode_attr_entities', '编码属性实体', true, '将 HTML 属性值中的字符转成实体。'],
    ['shuffle_attributes', '打乱属性顺序', true, '随机调整同一标签内各属性的排列顺序。'],
    ['randomize_tag_case', '随机化标签大小写', true, '随机调整 HTML 标签名中各字母的大小写。'],
    ['rename_classes', '重命名 class', false, '替换 class 名及内嵌引用。需同时开启域名规则的内嵌 CSS 和 JS，可能影响外链资源。'],
    ['rename_ids', '重命名 ID', false, '替换元素 ID 及内嵌引用。需同时开启域名规则的内嵌 CSS 和 JS，可能影响外链资源。'],
  ] },
  { label: '内嵌 CSS', options: [
    ['minify_css', '压缩 CSS', true, '域名规则开启内嵌 CSS 时，压缩页面内的样式。'],
    ['unicode_escape_selectors', 'Unicode 转义选择器', true, '域名规则开启内嵌 CSS 时，将选择器字符写成 Unicode 转义。'],
  ] },
  { label: '内嵌 JS', options: [
    ['minify_js', '压缩 JS', true, '域名规则开启内嵌 JS 时，由 Oxc 解析并压缩脚本，保留语句边界。'],
    ['js_ast', 'ssukka AST 模式', true, '域名规则开启内嵌 JS 时，允许使用下面的语法树变换和运行限制。Oxc 压缩由「压缩 JS」单独控制。'],
  ] },
  { label: 'JS 语法树变换', options: [
    ['mangle_identifiers', '缩短局部变量名', false, '将局部变量替换为较短的名字，保留顶层名称。'],
    ['poison_names', '替换局部变量名', false, '为局部变量生成具有误导性的名字。'],
    ['property_keys', '改写对象属性键', false, '改成计算属性，使字符串数组可以编码属性名。'],
    ['control_flow_flattening', '控制流平坦化', false, '将符合条件的顺序语句改成由 switch 分派执行。'],
    ['virtualize', '控制流虚拟化', false, '将符合条件的语句转换为由 JavaScript 解释器执行的字节码。'],
    ['dead_code_injection', '注入死代码', false, '插入受恒假条件保护的代码。'],
    ['mba', '改写整数常量', false, '用等价的布尔算术表达式替换整数。'],
    ['opaque_predicates', '插入恒真条件', false, '给符合条件的语句加上结果恒真的分支。'],
    ['self_defending', '检测格式化或篡改', false, '插入自检脚本，检测到改动时禁用 console。开启后跳过 Oxc 压缩，以保留自检校验。'],
  ] },
]

const maxLockExpiry = Math.floor(Number.MAX_SAFE_INTEGER / 1000)
const isHostname = value => value.length <= 253 && value.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label))

export default {
  data() {
    const config = clone(pluginState.config)
    const settings = config.ssukka || {}
    return {
      saving: false,
      dohHosts: DOH_HOSTS,
      ssukkaGroups,
      maxLockExpiry,
      pluginState,
      form: {
        failure_mode: config.failure_mode || 'fail_open',
        error_status_codes: (config.error_status_codes || [403, 404]).map(String),
        ip_source: config.ip_source || 'from-header-x-forwarded-for',
        doh_authority: config.doh_authority || '',
        ssukka: {
          ...Object.fromEntries(ssukkaGroups.flatMap(group => group.options)
            .map(([key, , defaultValue]) => [key, settings[key] ?? defaultValue])),
          js_string_encoding: settings.js_string_encoding ?? (settings.encode_js_strings === false ? 'none' : 'escapes'),
          string_array_threshold: settings.string_array_threshold ?? 1,
          dead_code_threshold: settings.dead_code_threshold ?? 0.4,
          reserved_strings: (settings.reserved_strings || []).join('\n'),
          domain_lock: (settings.domain_lock || []).join('\n'),
          lock_expiry_secs: settings.lock_expiry_secs ?? undefined,
        },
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
      const { string_array_threshold, dead_code_threshold, lock_expiry_secs, domain_lock } = this.form.ssukka
      if ([string_array_threshold, dead_code_threshold].some(value => !Number.isFinite(value) || value < 0 || value > 1)) {
        this.$message.error('字符串数组和死代码比例必须在 0 至 1 之间')
        return false
      }
      if (domain_lock.split(/\s+/).filter(Boolean).some(value => !isHostname(value))) {
        this.$message.error('请输入有效的脚本允许域名')
        return false
      }
      if (lock_expiry_secs != null && (!Number.isInteger(lock_expiry_secs) || lock_expiry_secs < 0 || lock_expiry_secs > maxLockExpiry)) {
        this.$message.error('请输入有效的 Unix 到期时间戳')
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
        ssukka: {
          ...clone(pluginState.config.ssukka),
          ...this.form.ssukka,
          encode_js_strings: this.form.ssukka.js_string_encoding !== 'none',
          reserved_strings: this.form.ssukka.reserved_strings.split(/\r?\n/).filter(Boolean),
          domain_lock: this.form.ssukka.domain_lock.toLowerCase().split(/\s+/).filter(Boolean),
          lock_expiry_secs: this.form.ssukka.lock_expiry_secs ?? null,
        },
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
          await persistPluginConfig(config, ['redis', 'failure_mode', 'error_status_codes', 'ip_source', 'doh_cluster', 'doh_authority', 'ssukka'])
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

.ssukka-group {
  min-width: 0;
  margin: 0 0 16px;
  padding: 0;
  border: 0;
}

.ssukka-group legend {
  margin-bottom: 8px;
  font-weight: 500;
}

.ssukka-options {
  row-gap: 8px;
}

.config-key {
  margin-inline-start: 6px;
  color: #4e5969;
  font-size: 12px;
  font-weight: normal;
  overflow-wrap: anywhere;
}

.config-description {
  margin: 2px 0 0 22px;
  color: #4e5969;
  font-size: 12px;
  line-height: 1.5;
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
