<template>
  <small v-if="region" class="ip-region">{{ region }}</small>
</template>

<script>
import { lookupIpRegion } from './browser.mjs'

export default {
  props: { ip: { type: String, default: '' } },
  data() { return { region: '' } },
  watch: {
    ip: {
      immediate: true,
      async handler(ip, previousIp, onCleanup) {
        this.region = ''
        let current = true
        onCleanup(() => { current = false })
        const region = await lookupIpRegion(ip)
        if (current) this.region = region
      },
    },
  },
}
</script>

<style scoped>
.ip-region { display: block; color: #4e5969; overflow-wrap: anywhere; }
</style>
