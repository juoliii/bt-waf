import { createRouter, createWebHashHistory } from 'vue-router'
import { useAuth } from '@/composables/useAuth'

import LoginView from '@/views/LoginView.vue'
import DashboardView from '@/views/DashboardView.vue'
import TrafficStatsView from '@/views/TrafficStatsView.vue'
import SiteStatsView from '@/views/SiteStatsView.vue'
import AttackLogsView from '@/views/AttackLogsView.vue'
import SitesView from '@/views/SitesView.vue'
import CertsView from '@/views/CertsView.vue'
import WafPolicyView from '@/views/WafPolicyView.vue'
import CustomRulesView from '@/views/CustomRulesView.vue'
import SettingsView from '@/views/SettingsView.vue'

export const NAV_ITEMS = [
  { path: '/dashboard', group: '监控与审计', title: '安全态势大屏', icon: '📊' },
  { path: '/stats', group: '监控与审计', title: '访问统计报表', icon: '📈' },
  { path: '/site-stats', group: '监控与审计', title: '站点统计报表', icon: '🏢' },
  { path: '/logs', group: '监控与审计', title: '攻击审计日志', icon: '📜' },
  { path: '/sites', group: '网关与证书', title: '站点与 Nginx 配置', icon: '🌐' },
  { path: '/certs', group: '网关与证书', title: 'SSL 证书与可选续签', icon: '🔐' },
  { path: '/policy', group: 'WAF 防护中心', title: '全局防护与拦截页', icon: '🛡️' },
  { path: '/rules', group: 'WAF 防护中心', title: '自定义规则与名单', icon: '🧩' },
  { path: '/settings', group: '系统运维', title: '数据库与系统设置', icon: '⚙️' },
]

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/login', name: 'login', component: LoginView, meta: { public: true, title: '登录' } },
    { path: '/', redirect: '/dashboard' },
    { path: '/dashboard', name: 'dashboard', component: DashboardView, meta: { title: '📊 安全态势大屏' } },
    { path: '/stats', name: 'stats', component: TrafficStatsView, meta: { title: '📈 访问统计报表（日/周/月/自定义时段）' } },
    { path: '/site-stats', name: 'site-stats', component: SiteStatsView, meta: { title: '🏢 站点统计报表（多站点 PV / UV / 正常与拦截）' } },
    { path: '/logs', name: 'logs', component: AttackLogsView, meta: { title: '📜 攻击审计日志' } },
    { path: '/sites', name: 'sites', component: SitesView, meta: { title: '🌐 站点与 Nginx 配置' } },
    { path: '/certs', name: 'certs', component: CertsView, meta: { title: '🔐 SSL 证书与可选续签' } },
    { path: '/policy', name: 'policy', component: WafPolicyView, meta: { title: '🛡️ 全局防护与拦截页' } },
    { path: '/rules', name: 'rules', component: CustomRulesView, meta: { title: '🧩 自定义规则与黑白名单' } },
    { path: '/settings', name: 'settings', component: SettingsView, meta: { title: '⚙️ 数据库与系统设置' } },
  ],
})

router.beforeEach((to) => {
  const { isAuthenticated } = useAuth()
  if (!to.meta.public && !isAuthenticated.value) {
    return { path: '/login' }
  }
  if (to.path === '/login' && isAuthenticated.value) {
    return { path: '/dashboard' }
  }
  return true
})

export default router
