# BT-WAF · 原生 Nginx WAF 动态模块与可视化管理平台

面向**已有 Nginx 环境**设计的零侵入 Web 应用防火墙（WAF）与可视化网关配置平台。采用 **“原生 C 动态模块数据面 + Go 单二进制控制面 + 内置可视化控制台”** 解耦架构，不替换原有 Nginx 可执行文件、不破坏原有手写站点配置。

---

## 一、 核心架构特性

1. **数据面 —— 原生 Nginx C 动态模块 ([nginx-module/](nginx-module/))**
   - 通过 `load_module modules/ngx_http_btwaf_module.so;` 动态挂载至现有 Nginx（支持 Nginx `1.12+` ~ `1.28+`），零第三方动态库依赖。
   - **双缓冲免 Reload 规则热更新**：在 `ngx_shm_zone` 共享内存中维护双快照槽位（`snapshots[2]`），Worker 读取规则全程无锁（零多核锁竞争），控制面通过仅限本机访问的 `127.0.0.1` 内部接口毫秒级热切换规则，**无需执行 `nginx -s reload`**。
   - **分层检测引擎**：
     - `PREACCESS` 阶段：可信代理真实 IP 提取（防 `X-Forwarded-For` 伪造）、CIDR 黑白名单、共享内存 4 路组相联哈希 CC 滑动窗口限流与动态 TTL 封禁池。
     - `ACCESS` 阶段：双层 URL/HTML 实体解码与 SQL 注释折叠归一化、**词法多词元 SQLi / XSS 语义引擎（O(N) 线性复杂度，免疫 ReDoS 正则回溯卡死）**、RCE / 目录穿越 / 敏感文件 / 恶意扫描器 / 恶意文件上传检测、多条件（AND/OR）自定义组合规则及**按指定域名 + URL 路径的细粒度自定义 CC 频率限流与自动拉黑 IP（支持临时封禁或永久加入黑名单）**。
     - **请求体安全截断**：异步读取 Request Body 并默认仅检测前 `64KB`（跳过超大文件全量缓冲，杜绝大包打爆内存）。
     - **非阻塞异步日志**：通过 `MSG_DONTWAIT` 本地 UDP / Unix DGRAM 异步发送拦截报文，绝不阻塞 Nginx Worker。

2. **支持自定义 MySQL 数据库与高性能多驱动日志流水线 ([server/internal/store/](server/internal/store/))**
   - **主数据库与访问统计库支持自定义 MySQL / MariaDB**：既可零依赖使用本地 SQLite，也可在 `config.yaml` 或可视化控制台 **“数据库与系统设置”** 中自定义配置远程/本地 MySQL（Host、Port、库名、账号密码、连接池大小），支持在线 **测试 MySQL 连接**、**自动建库建表** 以及 **从本地 SQLite 一键无损热迁移现有配置与统计至 MySQL**。
   - **访问统计报表页面（按天 / 按周 / 按月 / 自定义时间段）**：Nginx 动态模块在 `NGX_HTTP_LOG_PHASE` 阶段按域名实时统计 PV、估算独立访客 UV、响应流量与 `2xx/3xx/4xx/5xx` 状态码分布；前端提供 **今日/昨日（小时级）、近 7 天（周视图）、近 30 天（月视图）及任意自定义起止日期** 多维报表与 CSV 导出。
   - **内存高频折叠削峰**：同一攻击 IP + 规则在窗口期（默认 10 秒）内触发的上万次 CC/扫描请求自动在内存合并为 1 条记录并累加 `hit_count`，削减 95%~99% 垃圾写入。
   - **攻击日志四驱动热切换**：支持 `mysql`（多行批量写入）、`sqlite_sharded`（按天分库 + WAL 批量事务 + 零锁删文件清理）、`clickhouse`（MergeTree + ZSTD 列式压缩 + TTL）与 `victorialogs`。

3. **Nginx 可视化运维与防炸服事务引擎 ([server/internal/nginxmgr/](server/internal/nginxmgr/))**
   - **已有站点零侵入识别**：自动递归扫描现有 `nginx.conf` 及 `include` 目录中的 `server {}` 站点，无需改动原文件即可按域名独立绑定 WAF 模式（拦截 / 观察 / 关闭）。
   - **网站与多路径 (`location`) 全参数可视化工作台**：
     - **子路径路由精细管理**：单个网站下支持配置任意多条子路径 `location`（支持普通前缀、`^~` 高优前缀、`=` 精确匹配、`~` / `~*` 正则匹配），每条路径可独立选择反向代理、静态 `root`/`alias`（含 SPA `try_files` 回退、浏览器 `expires` 缓存、`valid_referers` 防盗链）、`301/302/307/308` 跳转或固定内容直接响应，并可**按路径独立覆盖 WAF 防护模式、`client_max_body_size`、下载限速 `limit_rate`、`proxy_buffering`（支持 SSE/AI 流式无缓冲）、超时三件套、IP 黑白名单及自定义请求/响应头**。
     - **多命名负载均衡集群 (`Upstream Pools`)**：单个网站可定义多个命名后端集群（支持加权轮询、`least_conn`、`ip_hash`、URI 一致性哈希、空闲长连接 `keepalive`、`max_conns`、`backup` 备用与 `down` 摘流节点），供不同子路径按需引用。
     - **整站深度参数与实时预览**：涵盖 IPv6 双栈、HTTP/2、HTTP/3 (QUIC)、TLS 协议与套件、HSTS、OCSP Stapling、连接与请求体缓冲区、Gzip 级别与 MIME、独立日志、Nginx 原生 `limit_conn`/`limit_req` 限流、正则 `rewrite` 及**实时生成标准 Nginx `.conf` 预览**。
   - **四步防炸服事务**：`自动生成版本快照` -> `落盘配置` -> `执行 nginx -t 预检` -> `通过则平滑 Reload / 失败则自动回滚上一版快照并报错`。
   - **源码专家编辑器**：支持在线编辑配置文件与历史快照一键回滚。

3. **SSL 证书管理与【可选】自动续签 ([server/internal/certmgr/](server/internal/certmgr/))**
   - 支持手动上传 PEM 证书链与私钥（自动校验公私钥匹配并解析到期剩余天数）、ACME 公网签发及生成内网自签名证书。
   - **可选 ACME 自动续签**：默认 `enabled: false`（**启动时不强制拉起任何后台续签协程或外部请求**），可在 UI 证书页面按需动态开启或关闭。

---

## 二、 目录结构

```text
bt-waf/
├── nginx-module/                 # 原生 Nginx C 动态模块源码 (ngx_http_btwaf_module)
│   ├── config
│   ├── ngx_http_btwaf_module.h
│   ├── ngx_http_btwaf_module.c   # Nginx 阶段挂载、异步 Body 读取、127.0.0.1 热同步管理接口
│   ├── ngx_http_btwaf_shm.c      # 共享内存双缓冲快照、CC 滑窗计数、动态封禁池
│   ├── ngx_http_btwaf_engine.c   # 解码归一化、SQLi/XSS 语义检测与自定义规则引擎
│   ├── ngx_http_btwaf_json.c     # 零依赖轻量 JSON 解析器
│   └── ngx_http_btwaf_log.c      # 非阻塞 UDP / Unix DGRAM 异步攻击日志吐出
├── server/                       # Go 控制面守护进程 (go:embed 内置前端 UI，纯 Go 零 CGO)
│   ├── main.go
│   ├── config/                   # YAML 配置管理（可选证书续签默认关闭）
│   └── internal/
│       ├── store/                # 元数据存储 + 内存折叠预聚合 + SQLite分片/ClickHouse/VictoriaLogs
│       ├── wafsync/              # 免 Reload 规则热推送、UDP/Socket 非阻塞日志采集与联动拉黑
│       ├── nginxmgr/             # 现有站点扫描、配置生成、快照备份、nginx -t 预检与自动回滚
│       ├── certmgr/              # PEM 证书解析、自签名生成与可选 ACME HTTP-01 自动续签
│       └── api/                  # RESTful API + SSE 实时事件流 + 端到端集成测试
├── web/                          # Vue 3 + Vue Router 4 + TypeScript + Vite 5 前端工程源码
│   ├── vite.config.ts            # 构建直出至 ../server/webdist 供 go:embed 单二进制内置
│   └── src/
│       ├── App.vue               # 主壳层、导航栏与 SSE 实时威胁通知监听
│       ├── components/           # TrendAreaChart / AttackDonutChart / NginxCodeEditor / ToastHost
│       ├── composables/          # useAuth / useToast 响应式组合式函数
│       └── views/                # 8 个功能视图 (.vue 单文件组件)
├── scripts/
│   ├── build_all.ps1             # Windows 一键编译 Vue 3 前端 + Windows/Linux 双端单二进制程序
│   ├── build_go.sh               # Linux 编译 Go 控制面单二进制脚本（自动内置 Vue 3 前端或 --skip-web）
│   ├── build_nginx_module.sh     # Linux 自动识别现有 nginx -V 编译 .so 动态模块脚本
│   ├── install.sh                # Linux 非侵入挂载到现有 Nginx 并注册 systemd 服务脚本
│   └── uninstall.sh              # Linux 无损卸载模块与 systemd 服务脚本（含 nginx -t 回滚保护）
└── dist/                         # 编译产物目录
```

---

## 三、 编译与部署指南

### 1. Windows 本地编译与启动控制面

```powershell
# 一键编译 Vue 3 前端及 Windows / Linux 双平台单二进制文件
powershell -ExecutionPolicy Bypass -File .\scripts\build_all.ps1

# 启动控制台服务
.\dist\bt-waf-server.exe -listen :9443
```

浏览器首次访问 `http://127.0.0.1:9443` 时，页面会引导**初始化创建管理员账号与密码**（系统不内置任何默认弱口令或模拟数据；也可在启动前通过环境变量 `BTWAF_ADMIN_USER` 与 `BTWAF_ADMIN_PASS` 非交互初始化）。

### 2. 部署挂载到你现有的 Linux Nginx 服务器

#### 第一步：安装 Nginx 动态模块编译依赖环境

在编译 `.so` 动态模块前，请先安装 C 编译工具链及 Nginx 依赖头文件（PCRE、zlib、OpenSSL）：

```bash
# Ubuntu / Debian 系统：
sudo apt update
sudo apt install -y build-essential
sudo apt install -y libpcre3-dev zlib1g-dev libssl-dev

# CentOS / RHEL / Rocky / AlmaLinux 系统：
sudo yum install -y gcc make pcre-devel zlib-devel openssl-devel
```

> 说明：部分新版 Ubuntu（如 24.04）若提示 `libpcre2-dev`，也可同时安装 `sudo apt install -y libpcre2-dev`。

#### 第二步：编译 Go 服务端与 Nginx 动态模块并一键挂载

将整个项目上传（或 `git clone`）至已有 Nginx 的 Linux 服务器：

```bash
# 1. 在 Linux 本地编译 Go 控制面单二进制（默认自动构建 Vue 3 前端并嵌入；若仅改了 Go 代码可加 --skip-web）
bash scripts/build_go.sh

# 2. 自动识别本机现有 nginx -V 版本与参数，仅编译动态模块 ngx_http_btwaf_module.so（不替换原 nginx 二进制）
bash scripts/build_nginx_module.sh

# 3. 自动备份原 nginx.conf、挂载动态模块、注册 bt-waf systemd 服务并执行 nginx -t 安全校验
sudo bash scripts/install.sh
```

如果需要手动挂载，只需在现有 `nginx.conf` 中加入两行（随时注释即可无损卸载）：

```nginx
# 1) 放在 nginx.conf 最顶部：
load_module modules/ngx_http_btwaf_module.so;

# 2) 放在 http { ... } 块内：
include /opt/btwaf/data/nginx/sites/*.conf;
```

### 3. 无损卸载服务与动态模块

```bash
# 安全卸载模块与 systemd 服务（默认保留 /opt/btwaf/data 中的规则库、日志与 SSL 证书）
sudo bash scripts/uninstall.sh

# 彻底卸载并同时清空 /opt/btwaf/data 全部数据（可加 -y 免交互确认）
sudo bash scripts/uninstall.sh --purge
```
