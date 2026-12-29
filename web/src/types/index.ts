export interface MinuteMetric {
  minute_ts: number
  total_reqs: number
  blocked_reqs: number
  monitored_reqs: number
  sqli_count: number
  xss_count: number
  rce_count: number
  cc_count: number
  other_count: number
}

export interface TopItem {
  key: string
  count: number
}

export interface DynamicBanEntry {
  ip: string
  expire_at: number
  hits: number
  reason: string
}

export interface ModuleLiveStats {
  connected: boolean
  last_sync_error?: string
  rule_version: number
  total_requests: number
  blocked_requests: number
  monitored_hits: number
  sqli_hits: number
  xss_hits: number
  rce_hits: number
  traversal_hits: number
  sensitive_hits: number
  scanner_hits: number
  upload_hits: number
  cc_hits: number
  custom_hits: number
  blacklist_hits: number
  active_dynamic_bans: DynamicBanEntry[]
}

export interface DashboardOverview {
  current_qps: number
  today_requests: number
  today_blocked: number
  today_monitored: number
  active_bans_count: number
  managed_sites_count: number
  database_driver: string
  log_driver: string
  cert_auto_renew_on: boolean
  module_stats: ModuleLiveStats
  trend_series: MinuteMetric[]
  attack_breakdown: TopItem[]
  top_attack_ips: TopItem[]
  top_attacked_hosts: TopItem[]
}

export interface MySQLConfig {
  host: string
  port: number
  user: string
  password: string
  database: string
  charset: string
  max_open_conns: number
  max_idle_conns: number
}

export interface DatabaseConfig {
  driver: 'sqlite' | 'mysql'
  mysql: MySQLConfig
}

export interface TrafficBucketPoint {
  bucket_label: string
  bucket_ts: number
  total_reqs: number
  normal_reqs: number
  blocked_reqs: number
  monitored_reqs: number
  uv_count: number
  bytes_sent: number
  status_2xx: number
  status_3xx: number
  status_4xx: number
  status_5xx: number
}

export interface HostTrafficRank {
  host: string
  total_reqs: number
  normal_reqs: number
  blocked_reqs: number
  uv_count: number
  bytes_sent: number
}

export interface TrafficStatsReport {
  period: string
  granularity: 'hour' | 'day'
  start_date: string
  end_date: string
  days_count: number
  host: string
  database_driver: string
  available_hosts: string[]
  summary: TrafficBucketPoint
  series: TrafficBucketPoint[]
  daily_rows: TrafficBucketPoint[]
  top_hosts: HostTrafficRank[]
}

export interface SiteTrafficStatItem {
  host: string
  site_name: string
  managed: boolean
  waf_mode: string
  total_reqs: number
  normal_reqs: number
  blocked_reqs: number
  monitored_reqs: number
  uv_count: number
  bytes_sent: number
  status_2xx: number
  status_3xx: number
  status_4xx: number
  status_5xx: number
}

export interface SiteTrafficReport {
  period: string
  start_date: string
  end_date: string
  days_count: number
  database_driver: string
  total_sites: number
  active_sites: number
  summary: TrafficBucketPoint
  sites: SiteTrafficStatItem[]
}

export interface WafGlobalPolicy {
  version: number
  global_mode: 'block' | 'monitor' | 'off'
  cc_enabled: boolean
  cc_window_sec: number
  cc_threshold: number
  cc_ban_sec: number
  cc_permanent_ban: boolean
  sqli_enabled: boolean
  sqli_ban_sec: number
  sqli_permanent_ban: boolean
  xss_enabled: boolean
  xss_ban_sec: number
  xss_permanent_ban: boolean
  rce_enabled: boolean
  rce_ban_sec: number
  rce_permanent_ban: boolean
  traversal_enabled: boolean
  traversal_ban_sec: number
  traversal_permanent_ban: boolean
  sensitive_enabled: boolean
  sensitive_ban_sec: number
  sensitive_permanent_ban: boolean
  scanner_enabled: boolean
  scanner_ban_sec: number
  scanner_permanent_ban: boolean
  upload_enabled: boolean
  upload_ban_sec: number
  upload_permanent_ban: boolean
  block_html: string
  trusted_proxies: string[]
  uri_whitelist: string[]
}

export interface IPRule {
  id: number
  cidr: string
  list_type: 'white' | 'black'
  remark: string
  expires_at: number
  created_at: string
}

export interface RuleExemption {
  id: number
  uri: string
  rule_id: string
  remark: string
  created_at: string
}

export interface RuleCondition {
  field: string
  op: string
  value: string
}

export interface CustomRule {
  id: string
  name: string
  enabled: boolean
  action: 'block' | 'monitor' | 'allow' | 'rate_limit'
  logic: 'and' | 'or'
  ban_sec: number
  permanent_ban: boolean
  rate_window_sec: number
  rate_threshold: number
  priority: number
  conditions: RuleCondition[]
  created_at?: string
}

export interface HeaderKV {
  key: string
  value: string
}

export interface RewriteRule {
  pattern: string
  replacement: string
  flag: 'last' | 'break' | 'redirect' | 'permanent' | ''
}

export interface UpstreamNode {
  address: string
  weight: number
  max_fails: number
  fail_timeout: number
  max_conns: number
  backup: boolean
  down: boolean
}

export interface UpstreamPool {
  name: string
  algorithm: 'round_robin' | 'least_conn' | 'ip_hash' | 'uri_hash'
  keepalive: number
  keepalive_timeout: number
  nodes: UpstreamNode[]
}

export interface SiteLocation {
  id: string
  name: string
  enabled: boolean
  modifier: '' | '^~' | '=' | '~' | '~*'
  path: string
  handler_type: 'proxy' | 'static' | 'redirect' | 'return'

  // Proxy parameters
  proxy_pass: string
  proxy_host: string
  enable_websocket: boolean
  connect_timeout: number
  send_timeout: number
  read_timeout: number
  proxy_buffering: boolean
  proxy_buffer_size: string
  proxy_buffers: string
  proxy_next_upstream: string
  proxy_ssl_verify: boolean
  proxy_headers: HeaderKV[]

  // Static / Alias parameters
  static_mode: 'root' | 'alias'
  static_dir: string
  index_files: string
  try_files: string
  auto_index: boolean
  expires: string
  anti_leech_enabled: boolean
  anti_leech_domains: string[]
  anti_leech_allow_none: boolean

  // Redirect parameters
  redirect_code: number
  redirect_url: string

  // Direct return parameters
  return_code: number
  return_content_type: string
  return_body: string

  // Per-path security, limits, CORS & custom snippet
  waf_mode: 'inherit' | 'block' | 'monitor' | 'off'
  client_max_body_size: string
  limit_rate: string
  enable_cors: boolean
  cors_origin: string
  response_headers: HeaderKV[]
  allow_ips: string[]
  deny_ips: string[]
  custom_snippet: string
}

export interface ManagedSite {
  id: number
  name: string
  domains: string[]
  enabled: boolean

  // Listen & Basic
  listen_port: number
  ssl_port: number
  enable_ipv6: boolean
  default_server: boolean
  charset: string
  server_tokens_off: boolean

  // SSL / TLS
  enable_ssl: boolean
  force_https: boolean
  cert_id: number
  enable_http2: boolean
  enable_http3: boolean
  tls_protocols: string[]
  ssl_ciphers: string
  prefer_server_ciphers: boolean
  enable_hsts: boolean
  hsts_max_age: number
  ssl_session_timeout: string
  ocsp_stapling: boolean

  // Tuning
  client_max_body_size: string
  client_body_buffer_size: string
  client_header_timeout: number
  client_body_timeout: number
  keepalive_timeout: number
  keepalive_requests: number

  // Gzip
  enable_gzip: boolean
  gzip_comp_level: number
  gzip_min_length: string
  gzip_types: string

  // Logging
  access_log_off: boolean
  access_log_path: string
  error_log_path: string
  error_log_level: string

  // Site-level WAF, Limits & ACL
  waf_mode: 'inherit' | 'block' | 'monitor' | 'off'
  cc_threshold: number
  security_headers: boolean
  enable_cors: boolean
  conn_limit_per_ip: number
  req_rate_per_sec: number
  req_burst: number
  allow_ips: string[]
  deny_ips: string[]
  custom_headers: HeaderKV[]

  // Multi-path routing & Upstreams
  upstream_pools: UpstreamPool[]
  rewrites: RewriteRule[]
  locations: SiteLocation[]
  custom_snippet: string
  updated_at?: string
}

export interface DiscoveredSite {
  server_names: string[]
  listen: string[]
  ssl: boolean
  proxy_pass: string
  root: string
  source_file: string
  waf_mode: string
}

export interface ConfigFileItem {
  name: string
  path: string
  editable: boolean
  category: string
}

export interface ConfigSnapshot {
  id: string
  reason: string
  created_at: string
  file_count: number
}

export interface NginxStatus {
  binary_available: boolean
  binary_path: string
  main_conf_path: string
  version_info: string
  module_mounted: boolean
  include_mounted: boolean
  last_test_output: string
}

export interface AttackLogEvent {
  id: number
  request_id: string
  timestamp: number
  last_seen_at: number
  hit_count: number
  client_ip: string
  host: string
  method: string
  uri: string
  user_agent: string
  rule_id: string
  attack_type: string
  action: 'block' | 'monitor'
  matched_field: string
  matched_payload: string
  raw_request: string
}

export interface SSLCertificate {
  id: number
  name: string
  domains: string[]
  issuer: string
  source: 'manual' | 'acme'
  auto_renew: boolean
  cert_path: string
  key_path: string
  not_before: string
  not_after: string
  days_left: number
  last_renew_at: string
  last_error: string
  created_at: string
}

export interface CertAutoRenewConfig {
  enabled: boolean
  email: string
  directory_url: string
  webroot_path: string
  renew_before_days: number
  check_interval_hours: number
}
