<template>
  <section>
    <a-spin v-if="model.checkingMetrics" tip="正在检查流量监测应用" />
    <a-alert v-else-if="model.metricsError" type="error">{{ model.metricsError }} <a-link @click="model.loadLogs">重试</a-link></a-alert>
    <div v-else-if="!model.hasMetrics" class="metrics-empty">
      <a-empty>流量监测应用未安装，<a-link @click="model.installTraffic">点击安装</a-link></a-empty>
    </div>
    <template v-else>
      <div class="log-filters">
        <div class="log-filter-fields">
        <a-input v-if="model.scope === 'global'" v-model="model.logDomain" placeholder="域名" allow-clear @press-enter="model.searchLogs" />
        <a-input v-model="model.logSourceIp" placeholder="源 IP" allow-clear @press-enter="model.searchLogs" />
        <a-input class="log-address" v-model="model.logPath" placeholder="请求地址（路径或文件）" allow-clear @press-enter="model.searchLogs" />
        <a-input v-model="model.logStatus" placeholder="状态码，如 403" allow-clear @press-enter="model.searchLogs" />
        <a-input-number v-if="model.logView === 'events'" v-model="model.logMinAttacks" :min="1" :precision="0" placeholder="攻击次数 ≥" allow-clear @press-enter="model.searchLogs" />
        <a-select v-model="model.logAction" placeholder="处理动作" allow-clear>
          <a-option value="block">拦截</a-option>
          <a-option value="observe">观察</a-option>
        </a-select>
        </div>
        <a-button type="primary" @click="model.searchLogs"><template #icon><icon-search /></template>查询</a-button>
      </div>
      <a-tabs class="log-tabs" v-model:active-key="model.logView">
        <template #extra>
          <div class="log-tools">
            <a-range-picker v-model="model.logRange" show-time value-format="YYYY-MM-DD HH:mm:ss" :disabled-date="model.logDateDisabled" :placeholder="['开始时间', '结束时间']" @select="value => model.logPickingStart = value?.[0] || ''" @change="model.searchLogs" />
            <a-select v-model="model.refreshInterval" aria-label="自动刷新间隔">
              <a-option :value="0">关闭刷新</a-option><a-option :value="30">30 秒刷新</a-option><a-option :value="60">1 分钟刷新</a-option><a-option :value="300">5 分钟刷新</a-option>
            </a-select>
            <a-button :loading="model.loadingLogs" @click="model.loadLogs">刷新</a-button>
          </div>
        </template>
        <a-tab-pane key="events" title="攻击事件">
          <a-table :columns="model.eventColumns" :data="model.logs" row-key="key" :loading="model.loadingLogs" :pagination="false">
            <template #source="{ record }">
              <div class="log-ip">{{ record.sourceIp || '—' }}</div>
              <ip-region :ip="record.sourceIp" />
            </template>
            <template #request="{ record }"><div>{{ record.domain || '—' }}{{ record.path || '—' }}</div></template>
            <template #rules="{ record }"><div>{{ record.ruleIds?.join('、') || '—' }}</div><small>{{ model.ruleNames(record.ruleIds) }}</small></template>
          </a-table>
        </a-tab-pane>
        <a-tab-pane key="logs" title="攻击日志">
          <a-table :columns="model.logColumns" :data="model.logs" row-key="key" :loading="model.loadingLogs" :pagination="false">
            <template #source="{ record }">
              <div class="log-ip">{{ record.sourceIp || '—' }}</div>
              <ip-region :ip="record.sourceIp" />
            </template>
            <template #request="{ record }"><div>{{ record.domain || '—' }}{{ record.path || '—' }}</div><small>请求方法：{{ record.method || '—' }}　状态码：{{ record.status || '—' }}</small></template>
            <template #action="{ record }"><a-link @click="model.openDetail(record)">误报处理</a-link></template>
          </a-table>
        </a-tab-pane>
      </a-tabs>
      <div class="log-pagination"><a-button :disabled="model.logPage <= 1 || model.loadingLogs" @click="model.changeLogPage(-1)">上一页</a-button><span>第 {{ model.logPage }} 页</span><a-button :disabled="!model.logHasMore || model.loadingLogs" @click="model.changeLogPage(1)">下一页</a-button></div>
    </template>
  </section>
  <a-modal v-model:visible="model.detailVisible" title="误报处理" :footer="false" width="760px" :render-to-body="!!hostDrawer" :popup-container="hostDrawer || undefined">
    <template v-if="model.detail">
      <p>IP 和路径例外只跳过规则 {{ model.detail.ruleId || '—' }}，其他防护规则仍会生效。</p>
      <p>来源 IP：{{ model.detail.sourceIp || '未采集' }} <a-link :disabled="!model.canHandleDetail || !model.detail.sourceIp" @click="model.addException('ip')">按来源 IP 跳过本规则</a-link></p>
      <p>请求地址：{{ model.detail.domain }}{{ model.detail.path }} <a-link :disabled="!model.canHandleDetail || !model.detail.path" @click="model.addException('path')">按路径跳过本规则</a-link></p>
      <p>规则 ID：{{ model.detail.ruleId || '未采集' }} <a-link :disabled="!model.canHandleDetail" @click="model.addException('disable')">禁用规则</a-link></p>
      <p>请求报文</p><pre>{{ model.detail.requestRaw || '未采集' }}</pre>
      <p>响应报文</p><pre>{{ model.detail.responseRaw || '未采集' }}</pre>
    </template>
  </a-modal>
</template>

<script>
import { IconSearch } from '@arco-design/web-vue/es/icon'
import IpRegion from '../../../../shared/ip-region/IpRegion.vue'

export default {
  components: { IconSearch, IpRegion },
  props: { model: { type: Object, required: true } },
  computed: {
    hostDrawer() { return window.$wujie?.shadowRoot?.host?.closest('.arco-drawer-container') || null },
  },
}
</script>

<style scoped>
.log-ip { overflow-wrap: anywhere; }
.metrics-empty { display: flex; align-items: center; justify-content: center; min-height: 360px; }
</style>
