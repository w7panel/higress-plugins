<template>
  <div>
  <a-link href="#/protection">返回防护配置</a-link>
  <section class="settings">
    <div class="setting-row">
      <strong>客户端 IP 来源</strong>
      <a-select :model-value="model.global.ipSource" style="width: 240px" @change="value => model.updateSetting('ipSource', value)">
        <a-option value="from-remote-addr">连接地址（REMOTE_ADDR）</a-option>
        <a-option value="from-header-x-forwarded-for">X-Forwarded-For 第一项</a-option>
      </a-select>
    </div>
  </section>
  </div>
</template>

<script>
export default { props: { model: { type: Object, required: true } } }
</script>
