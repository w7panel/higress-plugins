<template>
    <section>
        <a-spin v-if="model.checkingMetrics" tip="正在检查流量监测应用" />
        <a-alert v-else-if="model.metricsError" type="error">{{ model.metricsError }} <a-link @click="model.loadLogs">重试</a-link></a-alert>
        <a-alert v-else-if="!model.hasMetrics" type="warning">未安装流量监测应用。<a-link @click="model.installTraffic">去安装</a-link></a-alert>
        <template v-else>
          <a-alert type="info" class="log-note">报文只展示脱敏头摘要和状态；查询参数与报文体不采集。</a-alert>
          <div class="log-filters">
            <a-range-picker v-model="model.logRange" show-time value-format="YYYY-MM-DD HH:mm:ss" :placeholder="['开始时间', '结束时间']" />
            <a-input v-if="model.scope === 'global'" v-model="model.logDomain" placeholder="域名" allow-clear />
            <a-input v-model="model.logPath" placeholder="路径关键词" allow-clear @press-enter="model.searchLogs" />
            <a-input v-model="model.logStatus" placeholder="状态码，如 403" allow-clear @press-enter="model.searchLogs" />
            <a-button type="primary" :loading="model.loadingLogs" @click="model.searchLogs">查询</a-button>
            <a-button :loading="model.loadingLogs" @click="model.loadLogs">刷新</a-button>
            <span>自动刷新 <a-switch v-model="model.autoRefresh" /></span>
          </div>
          <p class="log-note">默认查询最近一小时；自定义时间范围最长 30 天。</p>
          <a-tabs v-model:active-key="model.logView">
            <a-tab-pane key="events" title="攻击事件">
              <a-table :columns="model.eventColumns" :data="model.logs" row-key="key" :loading="model.loadingLogs" :pagination="false">
                <template #request="{ record }"><div>{{ record.domain }}{{ record.path }}</div><small>{{ record.method || '—' }}　{{ record.status || '—' }}</small></template>
              </a-table>
            </a-tab-pane>
            <a-tab-pane key="logs" title="攻击日志">
              <a-table :columns="model.logColumns" :data="model.logs" row-key="key" :loading="model.loadingLogs" :pagination="false" :expandable="{}">
                <template #request="{ record }"><div>{{ record.domain }}{{ record.path }}</div><small>{{ record.method || '—' }}　{{ record.status || '—' }}</small></template>
                <template #action="{ record }"><a-link @click="model.openDetail(record)">误报处理</a-link></template>
                <template #expand-row="{ record }"><div>请求方法：{{ record.method || '—' }}　时间：{{ record.time }}　域名：{{ record.domain }}　路径：{{ record.path }}　状态码：{{ record.status }}</div><p>请求报文</p><pre>{{ record.requestRaw || '未采集' }}</pre><p>响应报文</p><pre>{{ record.responseRaw || '未采集' }}</pre></template>
              </a-table>
            </a-tab-pane>
          </a-tabs>
          <div class="log-pagination"><a-button :disabled="model.logPage <= 1 || model.loadingLogs" @click="model.changeLogPage(-1)">上一页</a-button><span>第 {{ model.logPage }} 页</span><a-button :disabled="!model.logHasMore || model.loadingLogs" @click="model.changeLogPage(1)">下一页</a-button></div>
        </template>
    </section>
    <a-modal v-model:visible="model.detailVisible" title="误报处理" :footer="false" width="760px">
      <template v-if="model.detail">
        <p>来源 IP：{{ model.detail.sourceIp || '未采集' }} <a-button size="mini" :disabled="!model.canHandleDetail || !model.detail.sourceIp" @click="model.addException('ip')">按来源 IP 加白</a-button></p>
        <p>请求地址：{{ model.detail.domain }}{{ model.detail.path }} <a-button size="mini" :disabled="!model.canHandleDetail || !model.detail.path" @click="model.addException('path')">按路径加白</a-button></p>
        <p>规则 ID：{{ model.detail.ruleId || '未采集' }} <a-button size="mini" :disabled="!model.canHandleDetail" @click="model.addException('disable')">禁用规则</a-button></p>
        <p>请求报文</p><pre>{{ model.detail.requestRaw || '未采集' }}</pre>
        <p>响应报文</p><pre>{{ model.detail.responseRaw || '未采集' }}</pre>
      </template>
    </a-modal>
</template>

<script>
export default { props: { model: { type: Object, required: true } } }
</script>
