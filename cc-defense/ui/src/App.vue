<template>
  <main class="plugin-page">
    <nav class="nav"><router-link to="/rate-limit">限流管理</router-link><router-link to="/blocks">直接封禁</router-link><router-link to="/challenge">人机验证</router-link><router-link to="/response-redis">响应与 Redis</router-link><router-link to="/logs">防护日志</router-link></nav>
    <router-view />
  </main>
</template>

<script>
import { loadPluginState } from '@/utils/plugin-config'

export default {
  created() {
    loadPluginState()
  },
}
</script>

<style>
* {
  box-sizing: border-box;
}

html,
body,
#app {
  min-height: 100%;
  margin: 0;
}

body {
  color: #1d2129;
  background: #fff;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}

.plugin-page {
  min-height: 100%;
  background: #fff;
}
.nav{display:flex;gap:24px;padding:16px 24px;border-bottom:1px solid #e5e6eb}.nav a{color:#4e5969;text-decoration:none}.nav a.router-link-active{color:#165dff;font-weight:600}
</style>
