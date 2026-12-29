package model

import (
	"fmt"
	"strings"
	"time"
)

// WafGlobalPolicy defines the global WAF configuration synced into Nginx shared memory.
type WafGlobalPolicy struct {
	Version               int64    `json:"version"`
	GlobalMode            string   `json:"global_mode"` // "block" | "monitor" | "off"
	CCEnabled             bool     `json:"cc_enabled"`
	CCWindowSec           int      `json:"cc_window_sec"`
	CCThreshold           int      `json:"cc_threshold"`
	CCBanSec              int      `json:"cc_ban_sec"`
	CCPermanentBan        bool     `json:"cc_permanent_ban"`
	SQLiEnabled           bool     `json:"sqli_enabled"`
	SQLiBanSec            int      `json:"sqli_ban_sec"`
	SQLiPermanentBan      bool     `json:"sqli_permanent_ban"`
	XSSEnabled            bool     `json:"xss_enabled"`
	XSSBanSec             int      `json:"xss_ban_sec"`
	XSSPermanentBan       bool     `json:"xss_permanent_ban"`
	RCEEnabled            bool     `json:"rce_enabled"`
	RCEBanSec             int      `json:"rce_ban_sec"`
	RCEPermanentBan       bool     `json:"rce_permanent_ban"`
	TraversalEnabled      bool     `json:"traversal_enabled"`
	TraversalBanSec       int      `json:"traversal_ban_sec"`
	TraversalPermanentBan bool     `json:"traversal_permanent_ban"`
	SensitiveEnabled      bool     `json:"sensitive_enabled"`
	SensitiveBanSec       int      `json:"sensitive_ban_sec"`
	SensitivePermanentBan bool     `json:"sensitive_permanent_ban"`
	ScannerEnabled        bool     `json:"scanner_enabled"`
	ScannerBanSec         int      `json:"scanner_ban_sec"`
	ScannerPermanentBan   bool     `json:"scanner_permanent_ban"`
	UploadEnabled         bool     `json:"upload_enabled"`
	UploadBanSec          int      `json:"upload_ban_sec"`
	UploadPermanentBan    bool     `json:"upload_permanent_ban"`
	BlockHTML             string   `json:"block_html"`
	TrustedProxies        []string `json:"trusted_proxies"`
	URIWhitelist          []string `json:"uri_whitelist"`
}

// IPRule represents a manual IP/CIDR whitelist or blacklist entry.
type IPRule struct {
	ID        int64     `json:"id"`
	CIDR      string    `json:"cidr"`
	ListType  string    `json:"list_type"` // "white" | "black"
	Remark    string    `json:"remark"`
	ExpiresAt int64     `json:"expires_at"` // 0 = permanent, >0 = unix timestamp
	CreatedAt time.Time `json:"created_at"`
}

// RuleExemption allows a specific URI prefix to bypass a specific rule ID.
type RuleExemption struct {
	ID        int64     `json:"id"`
	URI       string    `json:"uri"`
	RuleID    string    `json:"rule_id"`
	Remark    string    `json:"remark"`
	CreatedAt time.Time `json:"created_at"`
}

// RuleCondition is one condition inside a CustomRule.
type RuleCondition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// CustomRule is a user-defined multi-condition WAF or fine-grained CC rate-limiting rule.
type CustomRule struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Enabled       bool            `json:"enabled"`
	Action        string          `json:"action"` // block, monitor, allow, rate_limit
	Logic         string          `json:"logic"`  // and, or
	BanSec        int             `json:"ban_sec"`
	PermanentBan  bool            `json:"permanent_ban"`
	RateWindowSec int             `json:"rate_window_sec"` // e.g. 1 second
	RateThreshold int             `json:"rate_threshold"`  // e.g. 10 requests within window
	Priority      int             `json:"priority"`
	Conditions    []RuleCondition `json:"conditions"`
	CreatedAt     time.Time       `json:"created_at"`
}

// HeaderKV represents a key-value HTTP header directive (proxy_set_header or add_header).
type HeaderKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// RewriteRule represents a server-level URL rewrite directive.
type RewriteRule struct {
	Pattern     string `json:"pattern"`     // e.g. ^/old/(.*)$
	Replacement string `json:"replacement"` // e.g. /new/$1
	Flag        string `json:"flag"`        // last | break | redirect | permanent
}

// UpstreamNode represents a backend server node inside an Nginx upstream block.
type UpstreamNode struct {
	Address     string `json:"address"` // e.g. "127.0.0.1:8080"
	Weight      int    `json:"weight"`
	MaxFails    int    `json:"max_fails"`
	FailTimeout int    `json:"fail_timeout"`
	MaxConns    int    `json:"max_conns"`
	Backup      bool   `json:"backup"`
	Down        bool   `json:"down"`
}

// UpstreamPool defines a named backend load-balancing cluster within a ManagedSite.
type UpstreamPool struct {
	Name             string         `json:"name"`      // e.g. "api_cluster"
	Algorithm        string         `json:"algorithm"` // "round_robin" | "least_conn" | "ip_hash" | "uri_hash"
	Keepalive        int            `json:"keepalive"` // idle keepalive connections per worker, e.g. 32
	KeepaliveTimeout int            `json:"keepalive_timeout"`
	Nodes            []UpstreamNode `json:"nodes"`
}

// SiteLocation defines fine-grained routing and parameters for a specific path (location block) under a website.
type SiteLocation struct {
	ID          string `json:"id"`
	Name        string `json:"name"` // Human-readable remark, e.g. "后端 API 接口"
	Enabled     bool   `json:"enabled"`
	Modifier    string `json:"modifier"`     // "" | "^~" | "=" | "~" | "~*"
	Path        string `json:"path"`         // e.g. "/", "/api/", "/ws/", "\\.(jpg|png|webp)$"
	HandlerType string `json:"handler_type"` // "proxy" | "static" | "redirect" | "return"

	// --- Reverse Proxy / Upstream options (handler_type == "proxy") ---
	ProxyPass         string     `json:"proxy_pass"` // e.g. "http://127.0.0.1:8080", "http://127.0.0.1:8080/", "upstream://api_cluster"
	ProxyHost         string     `json:"proxy_host"` // default "$host", or "$proxy_host" / custom SNI host
	EnableWebsocket   bool       `json:"enable_websocket"`
	ConnectTimeout    int        `json:"connect_timeout"` // proxy_connect_timeout (sec)
	SendTimeout       int        `json:"send_timeout"`    // proxy_send_timeout (sec)
	ReadTimeout       int        `json:"read_timeout"`    // proxy_read_timeout (sec)
	ProxyBuffering    bool       `json:"proxy_buffering"` // false for SSE / AI streaming
	ProxyBufferSize   string     `json:"proxy_buffer_size"`
	ProxyBuffers      string     `json:"proxy_buffers"`
	ProxyNextUpstream string     `json:"proxy_next_upstream"` // e.g. "error timeout http_502 http_503 http_504"
	ProxySSLVerify    bool       `json:"proxy_ssl_verify"`
	ProxyHeaders      []HeaderKV `json:"proxy_headers"`

	// --- Static Directory / Alias options (handler_type == "static") ---
	StaticMode         string   `json:"static_mode"` // "root" | "alias"
	StaticDir          string   `json:"static_dir"`
	IndexFiles         string   `json:"index_files"` // e.g. "index.html index.htm"
	TryFiles           string   `json:"try_files"`   // e.g. "$uri $uri/ /index.html" or "$uri $uri/ =404"
	AutoIndex          bool     `json:"auto_index"`
	Expires            string   `json:"expires"` // "" | "off" | "1h" | "1d" | "7d" | "30d" | "365d"
	AntiLeechEnabled   bool     `json:"anti_leech_enabled"`
	AntiLeechDomains   []string `json:"anti_leech_domains"`
	AntiLeechAllowNone bool     `json:"anti_leech_allow_none"`

	// --- Redirect options (handler_type == "redirect") ---
	RedirectCode int    `json:"redirect_code"` // 301 | 302 | 307 | 308
	RedirectURL  string `json:"redirect_url"`

	// --- Direct Return options (handler_type == "return") ---
	ReturnCode        int    `json:"return_code"` // 200 | 204 | 403 | 404 | 503
	ReturnContentType string `json:"return_content_type"`
	ReturnBody        string `json:"return_body"`

	// --- Per-Path Security, Body Limit, CORS, Custom Headers & Snippet ---
	WafMode           string     `json:"waf_mode"`             // "inherit" | "block" | "monitor" | "off"
	ClientMaxBodySize string     `json:"client_max_body_size"` // overrides site limit if non-empty, e.g. "200m"
	LimitRate         string     `json:"limit_rate"`           // bandwidth limit per conn, e.g. "2m"
	EnableCORS        bool       `json:"enable_cors"`
	CORSOrigin        string     `json:"cors_origin"`
	ResponseHeaders   []HeaderKV `json:"response_headers"`
	AllowIPs          []string   `json:"allow_ips"`
	DenyIPs           []string   `json:"deny_ips"`
	CustomSnippet     string     `json:"custom_snippet"`
}

// ManagedSite represents a full-featured Nginx virtual host (website + multiple location paths + upstream pools + tuning).
type ManagedSite struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
	Enabled bool     `json:"enabled"`

	// --- Network & Listen ---
	ListenPort      int    `json:"listen_port"`       // HTTP port, default 80
	SSLPort         int    `json:"ssl_port"`          // HTTPS port, default 443
	EnableIPv6      bool   `json:"enable_ipv6"`       // listen [::]:80 / [::]:443
	DefaultServer   bool   `json:"default_server"`    // default_server flag
	Charset         string `json:"charset"`           // e.g. "utf-8" or ""
	ServerTokensOff bool   `json:"server_tokens_off"` // server_tokens off;

	// --- TLS / SSL Deep Parameters ---
	EnableSSL           bool     `json:"enable_ssl"`
	ForceHTTPS          bool     `json:"force_https"`
	CertID              int64    `json:"cert_id"`
	EnableHTTP2         bool     `json:"enable_http2"`
	EnableHTTP3         bool     `json:"enable_http3"`
	TLSProtocols        []string `json:"tls_protocols"` // ["TLSv1.2", "TLSv1.3"]
	SSLCiphers          string   `json:"ssl_ciphers"`
	PreferServerCiphers bool     `json:"prefer_server_ciphers"`
	EnableHSTS          bool     `json:"enable_hsts"`
	HSTSMaxAge          int      `json:"hsts_max_age"`        // seconds, e.g. 31536000
	SSLSessionTimeout   string   `json:"ssl_session_timeout"` // e.g. "10m"
	OCSPStapling        bool     `json:"ocsp_stapling"`

	// --- Connection, Body & Buffer Tuning ---
	ClientMaxBodySize    string `json:"client_max_body_size"`    // e.g. "50m"
	ClientBodyBufferSize string `json:"client_body_buffer_size"` // e.g. "128k"
	ClientHeaderTimeout  int    `json:"client_header_timeout"`   // seconds, e.g. 30
	ClientBodyTimeout    int    `json:"client_body_timeout"`     // seconds, e.g. 60
	KeepaliveTimeout     int    `json:"keepalive_timeout"`       // seconds, e.g. 65
	KeepaliveRequests    int    `json:"keepalive_requests"`      // e.g. 1000

	// --- Gzip Compression Parameters ---
	EnableGzip    bool   `json:"enable_gzip"`
	GzipCompLevel int    `json:"gzip_comp_level"` // 1-9
	GzipMinLength string `json:"gzip_min_length"` // e.g. "1k"
	GzipTypes     string `json:"gzip_types"`

	// --- Logging ---
	AccessLogOff  bool   `json:"access_log_off"`
	AccessLogPath string `json:"access_log_path"`
	ErrorLogPath  string `json:"error_log_path"`
	ErrorLogLevel string `json:"error_log_level"` // warn | error | notice | crit

	// --- Site-Level WAF, Rate/Conn Limits & Access Control ---
	WafMode        string     `json:"waf_mode"` // "inherit" | "block" | "monitor" | "off"
	CCThreshold    int        `json:"cc_threshold"`
	SecurityHdrs   bool       `json:"security_headers"`
	EnableCORS     bool       `json:"enable_cors"`
	ConnLimitPerIP int        `json:"conn_limit_per_ip"` // limit_conn per IP (0 = off)
	ReqRatePerSec  int        `json:"req_rate_per_sec"`  // limit_req rate r/s per IP (0 = off)
	ReqBurst       int        `json:"req_burst"`         // limit_req burst
	AllowIPs       []string   `json:"allow_ips"`
	DenyIPs        []string   `json:"deny_ips"`
	CustomHeaders  []HeaderKV `json:"custom_headers"`

	// --- Named Upstream Clusters, Rewrites & Multi-Path Locations ---
	UpstreamPools []UpstreamPool `json:"upstream_pools"`
	Rewrites      []RewriteRule  `json:"rewrites"`
	Locations     []SiteLocation `json:"locations"`
	CustomSnippet string         `json:"custom_snippet"`

	// --- Legacy top-level fields kept for seamless migration & quick API compatibility ---
	SiteType       string         `json:"site_type,omitempty"`
	StaticRoot     string         `json:"static_root,omitempty"`
	ProxyPass      string         `json:"proxy_pass,omitempty"`
	LoadBalanceAlg string         `json:"load_balance_alg,omitempty"`
	Upstreams      []UpstreamNode `json:"upstreams,omitempty"`

	UpdatedAt time.Time `json:"updated_at"`
}

// Normalize fills sensible defaults and seamlessly migrates legacy single-route sites into multi-location structure.
func (s *ManagedSite) Normalize() {
	if s.Domains == nil {
		s.Domains = []string{}
	}
	if s.ListenPort <= 0 {
		s.ListenPort = 80
	}
	if s.SSLPort <= 0 {
		if s.EnableSSL && s.ListenPort != 80 {
			s.SSLPort = s.ListenPort
			s.ListenPort = 80
		} else {
			s.SSLPort = 443
		}
	}
	if len(s.TLSProtocols) == 0 {
		s.TLSProtocols = []string{"TLSv1.2", "TLSv1.3"}
	}
	if s.ClientMaxBodySize == "" {
		s.ClientMaxBodySize = "50m"
	}
	if s.KeepaliveTimeout <= 0 {
		s.KeepaliveTimeout = 65
	}
	if s.GzipCompLevel <= 0 || s.GzipCompLevel > 9 {
		s.GzipCompLevel = 5
	}
	if s.GzipMinLength == "" {
		s.GzipMinLength = "1k"
	}
	if s.GzipTypes == "" {
		s.GzipTypes = "text/plain text/css application/json application/javascript text/xml application/xml image/svg+xml"
	}
	if s.HSTSMaxAge <= 0 {
		s.HSTSMaxAge = 31536000
	}
	if s.WafMode == "" {
		s.WafMode = "inherit"
	}

	// Migrate legacy top-level Upstreams[] into UpstreamPools[] if needed
	if len(s.UpstreamPools) == 0 && len(s.Upstreams) > 0 {
		alg := s.LoadBalanceAlg
		if alg == "" {
			alg = "round_robin"
		}
		s.UpstreamPools = []UpstreamPool{
			{
				Name:      "default_backend",
				Algorithm: alg,
				Keepalive: 32,
				Nodes:     s.Upstreams,
			},
		}
	}
	if s.UpstreamPools == nil {
		s.UpstreamPools = []UpstreamPool{}
	}
	if s.Rewrites == nil {
		s.Rewrites = []RewriteRule{}
	}
	if s.AllowIPs == nil {
		s.AllowIPs = []string{}
	}
	if s.DenyIPs == nil {
		s.DenyIPs = []string{}
	}
	if s.CustomHeaders == nil {
		s.CustomHeaders = []HeaderKV{}
	}

	// Migrate or seed default root "/" location if Locations[] is empty
	if len(s.Locations) == 0 {
		loc := SiteLocation{
			ID:              "loc-root",
			Name:            "默认根路径",
			Enabled:         true,
			Modifier:        "",
			Path:            "/",
			HandlerType:     "proxy",
			ProxyPass:       "http://127.0.0.1:8080",
			ProxyHost:       "$host",
			EnableWebsocket: true,
			ConnectTimeout:  15,
			SendTimeout:     60,
			ReadTimeout:     60,
			ProxyBuffering:  true,
			WafMode:         "inherit",
		}
		if s.SiteType == "static" {
			loc.HandlerType = "static"
			loc.StaticMode = "root"
			if s.StaticRoot != "" {
				loc.StaticDir = s.StaticRoot
			} else {
				loc.StaticDir = "/var/www/html"
			}
			loc.IndexFiles = "index.html index.htm"
			loc.TryFiles = "$uri $uri/ /index.html"
		} else {
			if len(s.UpstreamPools) > 0 {
				loc.ProxyPass = "upstream://" + s.UpstreamPools[0].Name
			} else if strings.TrimSpace(s.ProxyPass) != "" {
				loc.ProxyPass = strings.TrimSpace(s.ProxyPass)
			}
		}
		s.Locations = []SiteLocation{loc}
	}

	for i := range s.Locations {
		loc := &s.Locations[i]
		if loc.ID == "" {
			loc.ID = fmt.Sprintf("loc-%d", i+1)
		}
		if loc.Path == "" {
			loc.Path = "/"
		}
		if loc.HandlerType == "" {
			loc.HandlerType = "proxy"
		}
		if loc.ProxyHost == "" {
			loc.ProxyHost = "$host"
		}
		if loc.ConnectTimeout <= 0 {
			loc.ConnectTimeout = 15
		}
		if loc.SendTimeout <= 0 {
			loc.SendTimeout = 60
		}
		if loc.ReadTimeout <= 0 {
			loc.ReadTimeout = 60
		}
		if loc.StaticMode == "" {
			loc.StaticMode = "root"
		}
		if loc.IndexFiles == "" {
			loc.IndexFiles = "index.html index.htm"
		}
		if loc.WafMode == "" {
			loc.WafMode = "inherit"
		}
		if loc.ProxyHeaders == nil {
			loc.ProxyHeaders = []HeaderKV{}
		}
		if loc.ResponseHeaders == nil {
			loc.ResponseHeaders = []HeaderKV{}
		}
		if loc.AllowIPs == nil {
			loc.AllowIPs = []string{}
		}
		if loc.DenyIPs == nil {
			loc.DenyIPs = []string{}
		}
		if loc.AntiLeechDomains == nil {
			loc.AntiLeechDomains = []string{}
		}
	}
}

// DiscoveredSite represents an existing unmanaged server{} block parsed from the user's original nginx.conf.
type DiscoveredSite struct {
	ServerNames []string `json:"server_names"`
	Listen      []string `json:"listen"`
	SSL         bool     `json:"ssl"`
	ProxyPass   string   `json:"proxy_pass"`
	Root        string   `json:"root"`
	SourceFile  string   `json:"source_file"`
	WafMode     string   `json:"waf_mode"`
}

// SiteWafOverride stores WAF mode override for any domain (including unmanaged existing Nginx sites).
type SiteWafOverride struct {
	Host        string `json:"host"`
	Mode        string `json:"mode"`
	CCThreshold int    `json:"cc_threshold"`
}

// NginxSyncPayload is the exact JSON payload pushed to ngx_http_btwaf_module /__btwaf_admin/sync.
type NginxSyncPayload struct {
	Version               int64             `json:"version"`
	GlobalMode            string            `json:"global_mode"`
	CCEnabled             bool              `json:"cc_enabled"`
	CCWindowSec           int               `json:"cc_window_sec"`
	CCThreshold           int               `json:"cc_threshold"`
	CCBanSec              int               `json:"cc_ban_sec"`
	CCPermanentBan        bool              `json:"cc_permanent_ban"`
	SQLiEnabled           bool              `json:"sqli_enabled"`
	SQLiBanSec            int               `json:"sqli_ban_sec"`
	SQLiPermanentBan      bool              `json:"sqli_permanent_ban"`
	XSSEnabled            bool              `json:"xss_enabled"`
	XSSBanSec             int               `json:"xss_ban_sec"`
	XSSPermanentBan       bool              `json:"xss_permanent_ban"`
	RCEEnabled            bool              `json:"rce_enabled"`
	RCEBanSec             int               `json:"rce_ban_sec"`
	RCEPermanentBan       bool              `json:"rce_permanent_ban"`
	TraversalEnabled      bool              `json:"traversal_enabled"`
	TraversalBanSec       int               `json:"traversal_ban_sec"`
	TraversalPermanentBan bool              `json:"traversal_permanent_ban"`
	SensitiveEnabled      bool              `json:"sensitive_enabled"`
	SensitiveBanSec       int               `json:"sensitive_ban_sec"`
	SensitivePermanentBan bool              `json:"sensitive_permanent_ban"`
	ScannerEnabled        bool              `json:"scanner_enabled"`
	ScannerBanSec         int               `json:"scanner_ban_sec"`
	ScannerPermanentBan   bool              `json:"scanner_permanent_ban"`
	UploadEnabled         bool              `json:"upload_enabled"`
	UploadBanSec          int               `json:"upload_ban_sec"`
	UploadPermanentBan    bool              `json:"upload_permanent_ban"`
	BlockHTML             string            `json:"block_html"`
	TrustedProxies        []string          `json:"trusted_proxies"`
	IPWhitelist           []string          `json:"ip_whitelist"`
	IPBlacklist           []string          `json:"ip_blacklist"`
	URIWhitelist          []string          `json:"uri_whitelist"`
	Exemptions            []ExemptionWire   `json:"exemptions"`
	SiteModes             []SiteWafOverride `json:"site_modes"`
	CustomRules           []CustomRule      `json:"custom_rules"`
}

type ExemptionWire struct {
	URI    string `json:"uri"`
	RuleID string `json:"rule_id"`
}

// DynamicBanEntry represents a live banned IP inside Nginx shared memory.
type DynamicBanEntry struct {
	IP       string `json:"ip"`
	ExpireAt int64  `json:"expire_at"`
	Hits     int64  `json:"hits"`
	Reason   string `json:"reason"`
}

type SiteTrafficRaw struct {
	Host        string `json:"host"`
	TotalReqs   int64  `json:"total_reqs"`
	BlockedReqs int64  `json:"blocked_reqs"`
	UVApprox    int64  `json:"uv_approx"`
	BytesSent   int64  `json:"bytes_sent"`
	Status2xx   int64  `json:"status_2xx"`
	Status3xx   int64  `json:"status_3xx"`
	Status4xx   int64  `json:"status_4xx"`
	Status5xx   int64  `json:"status_5xx"`
}

// ModuleLiveStats represents real-time counters returned by /__btwaf_admin/stats.
type ModuleLiveStats struct {
	Connected         bool              `json:"connected"`
	LastSyncError     string            `json:"last_sync_error,omitempty"`
	RuleVersion       uint64            `json:"rule_version"`
	TotalRequests     int64             `json:"total_requests"`
	BlockedRequests   int64             `json:"blocked_requests"`
	MonitoredHits     int64             `json:"monitored_hits"`
	SQLiHits          int64             `json:"sqli_hits"`
	XSSHits           int64             `json:"xss_hits"`
	RCEHits           int64             `json:"rce_hits"`
	TraversalHits     int64             `json:"traversal_hits"`
	SensitiveHits     int64             `json:"sensitive_hits"`
	ScannerHits       int64             `json:"scanner_hits"`
	UploadHits        int64             `json:"upload_hits"`
	CCHits            int64             `json:"cc_hits"`
	CustomHits        int64             `json:"custom_hits"`
	BlacklistHits     int64             `json:"blacklist_hits"`
	ActiveDynamicBans []DynamicBanEntry `json:"active_dynamic_bans"`
	SiteTraffic       []SiteTrafficRaw  `json:"site_traffic,omitempty"`
}

// AttackLogEvent is emitted asynchronously by the Nginx module and persisted after burst deduplication.
type AttackLogEvent struct {
	ID             int64  `json:"id"`
	RequestID      string `json:"request_id"`
	Timestamp      int64  `json:"timestamp"`
	LastSeenAt     int64  `json:"last_seen_at"`
	HitCount       int64  `json:"hit_count"`
	ClientIP       string `json:"client_ip"`
	Host           string `json:"host"`
	Method         string `json:"method"`
	URI            string `json:"uri"`
	UserAgent      string `json:"user_agent"`
	RuleID         string `json:"rule_id"`
	AttackType     string `json:"attack_type"`
	Action         string `json:"action"`
	MatchedField   string `json:"matched_field"`
	MatchedPayload string `json:"matched_payload"`
	RawRequest     string `json:"raw_request"`
}

type LogQueryFilter struct {
	StartTime  int64  `json:"start_time"`
	EndTime    int64  `json:"end_time"`
	ClientIP   string `json:"client_ip"`
	Host       string `json:"host"`
	AttackType string `json:"attack_type"`
	Action     string `json:"action"`
	RuleID     string `json:"rule_id"`
	Keyword    string `json:"keyword"`
	Page       int    `json:"page"`
	PageSize   int    `json:"page_size"`
}

type MinuteMetric struct {
	MinuteTS      int64 `json:"minute_ts"`
	TotalReqs     int64 `json:"total_reqs"`
	BlockedReqs   int64 `json:"blocked_reqs"`
	MonitoredReqs int64 `json:"monitored_reqs"`
	SQLiCount     int64 `json:"sqli_count"`
	XSSCount      int64 `json:"xss_count"`
	RCECount      int64 `json:"rce_count"`
	CCCount       int64 `json:"cc_count"`
	OtherCount    int64 `json:"other_count"`
}

type TopItem struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

type DashboardOverview struct {
	CurrentQPS        int64           `json:"current_qps"`
	TodayRequests     int64           `json:"today_requests"`
	TodayBlocked      int64           `json:"today_blocked"`
	TodayMonitored    int64           `json:"today_monitored"`
	ActiveBansCount   int             `json:"active_bans_count"`
	ManagedSitesCount int             `json:"managed_sites_count"`
	DatabaseDriver    string          `json:"database_driver"`
	LogDriver         string          `json:"log_driver"`
	CertAutoRenewOn   bool            `json:"cert_auto_renew_on"`
	ModuleStats       ModuleLiveStats `json:"module_stats"`
	TrendSeries       []MinuteMetric  `json:"trend_series"`
	AttackBreakdown   []TopItem       `json:"attack_breakdown"`
	TopAttackIPs      []TopItem       `json:"top_attack_ips"`
	TopAttackedHosts  []TopItem       `json:"top_attacked_hosts"`
}

type SSLCertificate struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Domains     []string  `json:"domains"`
	Issuer      string    `json:"issuer"`
	Source      string    `json:"source"`
	AutoRenew   bool      `json:"auto_renew"`
	CertPath    string    `json:"cert_path"`
	KeyPath     string    `json:"key_path"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	DaysLeft    int       `json:"days_left"`
	LastRenewAt string    `json:"last_renew_at"`
	LastError   string    `json:"last_error"`
	CreatedAt   time.Time `json:"created_at"`
}

type ConfigSnapshot struct {
	ID        string    `json:"id"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	FileCount int       `json:"file_count"`
}

// TrafficBucketPoint represents an hourly or daily aggregated access & WAF traffic record.
type TrafficBucketPoint struct {
	BucketLabel   string `json:"bucket_label"` // e.g. "14:00" or "2026-12-28"
	BucketTS      int64  `json:"bucket_ts"`
	TotalReqs     int64  `json:"total_reqs"`
	NormalReqs    int64  `json:"normal_reqs"`
	BlockedReqs   int64  `json:"blocked_reqs"`
	MonitoredReqs int64  `json:"monitored_reqs"`
	UVCount       int64  `json:"uv_count"`
	BytesSent     int64  `json:"bytes_sent"`
	Status2xx     int64  `json:"status_2xx"`
	Status3xx     int64  `json:"status_3xx"`
	Status4xx     int64  `json:"status_4xx"`
	Status5xx     int64  `json:"status_5xx"`
}

type HostTrafficRank struct {
	Host        string `json:"host"`
	TotalReqs   int64  `json:"total_reqs"`
	NormalReqs  int64  `json:"normal_reqs"`
	BlockedReqs int64  `json:"blocked_reqs"`
	UVCount     int64  `json:"uv_count"`
	BytesSent   int64  `json:"bytes_sent"`
}

type TrafficStatsQuery struct {
	Period      string `json:"period"`      // "today" | "yesterday" | "7d" | "30d" | "custom"
	StartDate   string `json:"start_date"`  // "YYYY-MM-DD"
	EndDate     string `json:"end_date"`    // "YYYY-MM-DD"
	Granularity string `json:"granularity"` // "auto" | "hour" | "day"
	Host        string `json:"host"`        // "" = all hosts
}

type TrafficStatsReport struct {
	Period         string               `json:"period"`
	Granularity    string               `json:"granularity"` // "hour" | "day"
	StartDate      string               `json:"start_date"`
	EndDate        string               `json:"end_date"`
	DaysCount      int                  `json:"days_count"`
	Host           string               `json:"host"`
	DatabaseDriver string               `json:"database_driver"`
	AvailableHosts []string             `json:"available_hosts"`
	Summary        TrafficBucketPoint   `json:"summary"`
	Series         []TrafficBucketPoint `json:"series"`
	DailyRows      []TrafficBucketPoint `json:"daily_rows"`
	TopHosts       []HostTrafficRank    `json:"top_hosts"`
}

// SiteTrafficStatItem represents multi-metric aggregated traffic & WAF stats for a single site/domain.
type SiteTrafficStatItem struct {
	Host          string `json:"host"`
	SiteName      string `json:"site_name"`
	Managed       bool   `json:"managed"`
	WafMode       string `json:"waf_mode"`
	TotalReqs     int64  `json:"total_reqs"`
	NormalReqs    int64  `json:"normal_reqs"`
	BlockedReqs   int64  `json:"blocked_reqs"`
	MonitoredReqs int64  `json:"monitored_reqs"`
	UVCount       int64  `json:"uv_count"`
	BytesSent     int64  `json:"bytes_sent"`
	Status2xx     int64  `json:"status_2xx"`
	Status3xx     int64  `json:"status_3xx"`
	Status4xx     int64  `json:"status_4xx"`
	Status5xx     int64  `json:"status_5xx"`
}

type SiteTrafficReport struct {
	Period         string                `json:"period"`
	StartDate      string                `json:"start_date"`
	EndDate        string                `json:"end_date"`
	DaysCount      int                   `json:"days_count"`
	DatabaseDriver string                `json:"database_driver"`
	TotalSites     int                   `json:"total_sites"`
	ActiveSites    int                   `json:"active_sites"`
	Summary        TrafficBucketPoint    `json:"summary"`
	Sites          []SiteTrafficStatItem `json:"sites"`
}
