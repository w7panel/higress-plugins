import { createRouter, createWebHashHistory } from 'vue-router'
import RateLimitView from '@/views/RateLimitView.vue'
import ResponseRedisView from '@/views/ResponseRedisView.vue'
import BlockView from '@/views/BlockView.vue'
import ObfuscatorView from '@/views/ObfuscatorView.vue'
import ChallengeView from '@/views/ChallengeView.vue'
import LogsView from '@/views/LogsView.vue'
import IpGroupsView from '@/views/IpGroupsView.vue'
import SpiderView from '@/views/SpiderView.vue'

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    {
      path: '/',
      redirect: '/rate-limit',
    },
    {
      path: '/rate-limit',
      name: 'rate-limit',
      component: RateLimitView,
      meta: { title: '限流管理' },
    },
    {
      path: '/blocks',
      name: 'blocks',
      component: BlockView,
      meta: { title: '黑白名单' },
    },
    {
      path: '/obfuscator',
      name: 'obfuscator',
      component: ObfuscatorView,
      meta: { title: '防抓取管理' },
    },
    {
      path: '/ip-groups',
      name: 'ip-groups',
      component: IpGroupsView,
      meta: { title: 'IP 组管理' },
    },
    {
      path: '/spiders',
      name: 'spiders',
      component: SpiderView,
      meta: { title: '爬虫治理' },
    },
    {
      path: '/challenge',
      name: 'challenge',
      component: ChallengeView,
      meta: { title: '人机验证' },
    },
    {
      path: '/system-config',
      name: 'system-config',
      component: ResponseRedisView,
      meta: { title: '系统配置' },
    },
    {
      path: '/logs',
      name: 'logs',
      component: LogsView,
      meta: { title: '防护日志' },
    },
  ],
})

export default router
