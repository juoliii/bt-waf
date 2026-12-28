<script setup lang="ts">
import { ref, reactive, computed, onMounted } from 'vue'
import type { DatabaseConfig } from '@/types'
import { api } from '@/api/client'
import { toast } from '@/composables/useToast'

const activeDBDriver = ref('sqlite')
const activeLogDriver = ref('sqlite_sharded')
const certAutoRenewBackup = ref<any>({})
const testingMySQL = ref(false)
const mysqlTestResult = ref<{ ok: boolean; msg: string } | null>(null)

const dbCfg = reactive<DatabaseConfig>({
  driver: 'sqlite',
  mysql: {
    host: '127.0.0.1',
    port: 3306,
    user: 'root',
    password: '',
    database: 'btwaf',
    charset: 'utf8mb4',
    max_open_conns: 25,
    max_idle_conns: 10,
  },
})

const logStorage = reactive({
  driver: 'sqlite_sharded',
  retention_days: 30,
  batch_flush_ms: 500,
  dedup_window_sec: 10,
  clickhouse_url: 'http://127.0.0.1:8123',
  clickhouse_database: 'btwaf',
  clickhouse_user: 'default',
  clickhouse_password: '',
  victorialogs_url: 'http://127.0.0.1:9428',
})

const nginxCfg = reactive({
  binary_path: '',
  main_conf_path: '',
  managed_sites_dir: '',
  certs_dir: '',
  backup_dir: '',
  admin_api_url: '',
  admin_token: '',
  log_listen_addr: '',
})

const oldPassword = ref('')
const newPassword = ref('')
const saving = ref(false)

const mountSnippet = computed(() => {
  const dir = (nginxCfg.managed_sites_dir || '/opt/btwaf/data/nginx/sites').replace(/\\/g, '/')
  return `# 1) 放在 nginx.conf 最顶部：\nload_module modules/ngx_http_btwaf_module.so;\n\n# 2) 放在 http { ... } 块内部：\ninclude ${dir}/*.conf;`
})

function onDBDriverChange() {
  mysqlTestResult.value = null
  if (dbCfg.driver === 'mysql' && logStorage.driver === 'sqlite_sharded') {
    logStorage.driver = 'mysql'
  } else if (dbCfg.driver === 'sqlite' && logStorage.driver === 'mysql') {
    logStorage.driver = 'sqlite_sharded'
  }
}

async function testMySQLConn() {
  testingMySQL.value = true
  mysqlTestResult.value = null
  try {
    const res = await api<{ message: string; version: string }>('/api/v1/settings/test-mysql', {
      method: 'POST',
      body: dbCfg.mysql,
    })
    mysqlTestResult.value = { ok: true, msg: res.message || `MySQL ${res.version} 连接成功` }
    toast(mysqlTestResult.value.msg)
  } catch (err: any) {
    mysqlTestResult.value = { ok: false, msg: err.message || '连接失败' }
    toast(mysqlTestResult.value.msg, 'error')
  } finally {
    testingMySQL.value = false
  }
}

async function loadSettings() {
  try {
    const res = await api('/api/v1/settings')
    activeDBDriver.value = res.active_db_driver || 'sqlite'
    activeLogDriver.value = res.active_log_driver || 'sqlite_sharded'
    if (res.database) {
      dbCfg.driver = res.database.driver || 'sqlite'
      if (res.database.mysql) Object.assign(dbCfg.mysql, res.database.mysql)
    }
    if (res.log_storage) Object.assign(logStorage, res.log_storage)
    if (res.nginx) Object.assign(nginxCfg, res.nginx)
    certAutoRenewBackup.value = res.cert_auto_renew || {}
  } catch (err: any) {
    toast(err.message || '加载系统设置失败', 'error')
  }
}

async function saveSettings() {
  saving.value = true
  try {
    const res = await api<{ active_db_driver: string; active_log_driver: string }>('/api/v1/settings', {
      method: 'PUT',
      body: {
        database: dbCfg,
        nginx: nginxCfg,
        log_storage: logStorage,
        cert_auto_renew: certAutoRenewBackup.value,
      },
    })
    activeDBDriver.value = res.active_db_driver
    activeLogDriver.value = res.active_log_driver
    toast(`设置已生效！当前主数据库: ${res.active_db_driver.toUpperCase()}，日志驱动: ${res.active_log_driver}`)
  } catch (err: any) {
    toast(err.message, 'error')
  } finally {
    saving.value = false
  }
}

async function changePassword() {
  try {
    await api('/api/v1/auth/password', {
      method: 'POST',
      body: {
        old_password: oldPassword.value,
        new_password: newPassword.value,
      },
    })
    toast('管理员密码修改成功')
    oldPassword.value = ''
    newPassword.value = ''
  } catch (err: any) {
    toast(err.message, 'error')
  }
}

onMounted(loadSettings)
</script>

<template>
  <div>
    <!-- Primary Database Configuration Card (Custom MySQL / SQLite) -->
    <div class="card" style="margin-bottom: 16px">
      <div class="card-header" style="flex-wrap: wrap">
        <div class="card-title">
          🐬 主数据库与访问统计库配置（支持自定义 MySQL / MariaDB 无损热切换）
          <span class="badge badge-success mono">当前激活主库: {{ activeDBDriver.toUpperCase() }}</span>
        </div>
        <div v-if="dbCfg.driver === 'mysql'" style="display: flex; align-items: center; gap: 10px">
          <span
            v-if="mysqlTestResult"
            class="badge"
            :class="mysqlTestResult.ok ? 'badge-success' : 'badge-danger'"
          >
            {{ mysqlTestResult.msg }}
          </span>
          <button class="btn btn-sm" :disabled="testingMySQL" @click="testMySQLConn">
            {{ testingMySQL ? '正在连接 MySQL...' : '🔌 测试 MySQL 连接' }}
          </button>
        </div>
      </div>

      <div class="grid-3">
        <div class="form-group">
          <label class="form-label">主数据库类型（存放站点、WAF 策略、证书与每日访问统计报表）</label>
          <select v-model="dbCfg.driver" class="select" @change="onDBDriverChange">
            <option value="mysql">MySQL / MariaDB（推荐生产环境 · 支持自定义连接配置）</option>
            <option value="sqlite">SQLite（本地单机开箱即用 · 零外部依赖）</option>
          </select>
        </div>

        <template v-if="dbCfg.driver === 'mysql'">
          <div class="form-group">
            <label class="form-label">MySQL 主机地址 (Host) *</label>
            <input v-model="dbCfg.mysql.host" class="input mono" placeholder="127.0.0.1 或 mysql.internal" />
          </div>
          <div class="form-group">
            <label class="form-label">MySQL 端口 (Port) *</label>
            <input v-model.number="dbCfg.mysql.port" class="input mono" type="number" placeholder="3306" />
          </div>
        </template>
      </div>

      <div v-if="dbCfg.driver === 'mysql'" class="grid-4">
        <div class="form-group">
          <label class="form-label">数据库名称 (若账号有权限将自动创建) *</label>
          <input v-model="dbCfg.mysql.database" class="input mono" placeholder="btwaf" />
        </div>
        <div class="form-group">
          <label class="form-label">用户名 (User) *</label>
          <input v-model="dbCfg.mysql.user" class="input mono" placeholder="root" />
        </div>
        <div class="form-group">
          <label class="form-label">密码 (Password)</label>
          <input v-model="dbCfg.mysql.password" class="input mono" type="password" placeholder="输入 MySQL 密码" />
        </div>
        <div class="form-group">
          <label class="form-label">最大连接池 (MaxOpenConns)</label>
          <input v-model.number="dbCfg.mysql.max_open_conns" class="input mono" type="number" min="2" />
        </div>
      </div>

      <div v-if="dbCfg.driver === 'mysql'" class="form-hint">
        切换说明：首次从本地 SQLite 切换至新创建的空 MySQL 库时，系统会<strong>自动建表并将现有的管理员账号、站点、路径参数、自定义 WAF 规则及历史访问统计平滑迁移至 MySQL</strong>，无需重启进程。
      </div>
    </div>

    <div class="grid-2" style="margin-bottom: 16px">
      <div class="card">
        <div class="card-header">
          <div class="card-title">🗄️ 攻击审计日志存储引擎与削峰设置</div>
          <span class="badge badge-info mono">当前日志驱动: {{ activeLogDriver }}</span>
        </div>

        <div class="form-group">
          <label class="form-label">攻击日志底层存储驱动</label>
          <select v-model="logStorage.driver" class="select">
            <option value="mysql">
              方案 A：MySQL 关系型数据库 (自动复用上方自定义 MySQL 配置 · 多行批量写入)
            </option>
            <option value="sqlite_sharded">
              方案 B：按天分片 SQLite (WAL批量事务 + 零锁删文件清理 · 本地零依赖)
            </option>
            <option value="clickhouse">
              方案 C：ClickHouse 列式分析引擎 (亿级日志毫秒聚合 + ZSTD 高压缩)
            </option>
            <option value="victorialogs">
              方案 D：VictoriaLogs 轻量高速日志库 (低内存高吞吐)
            </option>
          </select>
        </div>

        <div v-if="logStorage.driver === 'clickhouse'" class="grid-2">
          <div class="form-group">
            <label class="form-label">ClickHouse HTTP 地址</label>
            <input v-model="logStorage.clickhouse_url" class="input mono" />
          </div>
          <div class="form-group">
            <label class="form-label">数据库名 (自动建表与 TTL)</label>
            <input v-model="logStorage.clickhouse_database" class="input mono" />
          </div>
          <div class="form-group">
            <label class="form-label">用户名</label>
            <input v-model="logStorage.clickhouse_user" class="input mono" />
          </div>
          <div class="form-group">
            <label class="form-label">密码</label>
            <input v-model="logStorage.clickhouse_password" class="input mono" type="password" />
          </div>
        </div>

        <div v-else-if="logStorage.driver === 'victorialogs'" class="form-group">
          <label class="form-label">VictoriaLogs HTTP 地址</label>
          <input v-model="logStorage.victorialogs_url" class="input mono" />
        </div>

        <div class="grid-2">
          <div class="form-group">
            <label class="form-label">CC / 高频攻击内存折叠窗口 (秒)</label>
            <input v-model.number="logStorage.dedup_window_sec" class="input mono" type="number" min="1" />
            <div class="form-hint">同一 IP + 规则在窗口内触发上万次仅合并落盘 1 条并累加 hit_count</div>
          </div>
          <div class="form-group">
            <label class="form-label">历史攻击日志保留天数</label>
            <input v-model.number="logStorage.retention_days" class="input mono" type="number" min="1" />
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title">⚙️ 已有 Nginx 进程与模块内部通信配置</div>
        </div>
        <div class="grid-2">
          <div class="form-group">
            <label class="form-label">Nginx 可执行文件路径</label>
            <input v-model="nginxCfg.binary_path" class="input mono" />
          </div>
          <div class="form-group">
            <label class="form-label">主配置文件 nginx.conf 路径</label>
            <input v-model="nginxCfg.main_conf_path" class="input mono" />
          </div>
        </div>
        <div class="grid-2">
          <div class="form-group">
            <label class="form-label">模块共享内存热同步接口 (仅限本机)</label>
            <input v-model="nginxCfg.admin_api_url" class="input mono" />
          </div>
          <div class="form-group">
            <label class="form-label">模块异步日志接收地址 (UDP / Unix DGRAM)</label>
            <input v-model="nginxCfg.log_listen_addr" class="input mono" />
          </div>
        </div>
        <div class="form-group" style="margin-bottom: 0">
          <label class="form-label">内部热更新鉴权密钥 (btwaf_admin_token)</label>
          <input v-model="nginxCfg.admin_token" class="input mono" />
        </div>
      </div>
    </div>

    <div style="display: flex; justify-content: flex-end; margin-bottom: 18px">
      <button class="btn btn-primary" :disabled="saving" @click="saveSettings">
        {{ saving ? '正在连接并热切换...' : '💾 保存数据库与系统设置并立即生效' }}
      </button>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div class="card-title">📖 零侵入挂载到已有 Linux Nginx 指引</div>
        </div>
        <div style="font-size: 12.5px; color: var(--text-muted); margin-bottom: 8px">
          1. 在装有现有 Nginx 的 Linux 服务器上执行自动适配编译脚本（自动匹配 <code>nginx -V</code> 版本编译
          <code>.so</code>，不替换原二进制）：
        </div>
        <div class="http-raw-box" style="margin-bottom: 10px; padding: 10px">bash scripts/build_nginx_module.sh</div>
        <div style="font-size: 12.5px; color: var(--text-muted); margin-bottom: 8px">
          2. 在现有 <code>nginx.conf</code> 中添加以下两行即可完成接入（注释掉即可无损卸载）：
        </div>
        <div class="http-raw-box" style="padding: 10px">{{ mountSnippet }}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title">🔑 修改控制台管理员密码</div>
        </div>
        <div class="form-group">
          <label class="form-label">当前旧密码</label>
          <input v-model="oldPassword" class="input" type="password" />
        </div>
        <div class="form-group">
          <label class="form-label">新密码（不少于 6 位）</label>
          <input v-model="newPassword" class="input" type="password" />
        </div>
        <button class="btn" @click="changePassword">更新管理员密码</button>
      </div>
    </div>
  </div>
</template>
