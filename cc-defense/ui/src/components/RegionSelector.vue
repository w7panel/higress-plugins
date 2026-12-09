<template>
  <div class="selector">
    <a-select popup-container=".arco-modal" :model-value="kind" @change="changeKind">
      <a-option value="country">国家</a-option><a-option value="region">地区</a-option><a-option value="isp">运营商</a-option>
    </a-select>
    <a-select v-if="kind === 'country'" popup-container=".arco-modal" allow-search :model-value="countryCode" @change="value => update('country', value)" placeholder="选择国家">
      <a-option v-for="item in options.countries" :key="item.code" :value="item.code">{{ item.code }} - {{ item.name }}</a-option>
    </a-select>
    <template v-else-if="kind === 'region'">
      <a-select popup-container=".arco-modal" allow-search :model-value="province" @change="value => update('province', value)" placeholder="选择省份">
        <a-option v-for="name in provinces" :key="name" :value="name">{{ name }}</a-option>
      </a-select>
      <a-select popup-container=".arco-modal" allow-search allow-clear :disabled="!province" :model-value="city" @change="changeCity" placeholder="城市（可选）">
        <a-option v-for="name in cities" :key="name" :value="name">{{ name }}</a-option>
      </a-select>
    </template>
    <a-select v-else popup-container=".arco-modal" allow-search :model-value="modelValue.value" @change="value => update('isp', value)" placeholder="选择运营商">
      <a-option v-for="name in options.isps" :key="name" :value="name">{{ name }}</a-option>
    </a-select>
  </div>
</template>

<script>
import options from '@/utils/region-options.json'

export default {
  props: { modelValue: { type: Object, required: true } },
  emits: ['update:modelValue'],
  data: () => ({ options }),
  computed: {
    kind() { return ['province', 'city'].includes(this.modelValue.field) ? 'region' : this.modelValue.field },
    countryCode() { return options.countries.find(item => item.code === this.modelValue.value || item.name === this.modelValue.value || item.aliases?.includes(this.modelValue.value))?.code },
    provinces() { return Object.keys(options.provinces) },
    province() {
      if (this.modelValue.field === 'province') return this.modelValue.value
      if (this.modelValue.province) return this.modelValue.province
      return this.provinces.find(name => options.provinces[name].includes(this.modelValue.value)) || ''
    },
    city() { return this.modelValue.field === 'city' ? this.modelValue.value : '' },
    cities() { return options.provinces[this.province] || [] },
  },
  methods: {
    update(field, value, province) { this.$emit('update:modelValue', { field, value, ...(province ? { province } : {}), exclude: this.modelValue.exclude }) },
    changeKind(kind) { this.update(kind === 'region' ? 'province' : kind, kind === 'country' ? 'CN' : '') },
    changeCity(city) { this.update(city ? 'city' : 'province', city || this.province, city ? this.province : '') },
  },
}
</script>

<style scoped>
.selector{display:flex;flex:1;gap:8px;min-width:0}.selector>:first-child{width:110px;flex:none}.selector>:not(:first-child){flex:1;min-width:0}
@media(max-width:640px){.selector{flex-wrap:wrap}.selector>:not(:first-child){min-width:120px}}
</style>
