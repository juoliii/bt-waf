package nginxmgr

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"btwaf/server/config"
	"btwaf/server/internal/model"
)

var safeIdentRe = regexp.MustCompile(`[^a-zA-Z0-9_]+`)

func sanitizeIdent(raw string) string {
	cleaned := safeIdentRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(raw)), "_")
	cleaned = strings.Trim(cleaned, "_")
	if cleaned == "" {
		cleaned = "pool"
	}
	return cleaned
}

func scopedUpstreamName(siteID int64, poolName string) string {
	return fmt.Sprintf("btwaf_s%d_%s", siteID, sanitizeIdent(poolName))
}

// RenderCoreWafConf generates the drop-in include file that configures ngx_http_btwaf_module
// and exposes the 127.0.0.1 internal zero-reload management endpoint.
func RenderCoreWafConf(cfg config.AppConfig) string {
	adminPort := "18089"
	if idx := strings.LastIndex(cfg.Nginx.AdminAPIURL, ":"); idx > 0 {
		rest := cfg.Nginx.AdminAPIURL[idx+1:]
		if slash := strings.Index(rest, "/"); slash > 0 {
			adminPort = rest[:slash]
		}
	}

	var b strings.Builder
	b.WriteString("# Managed by BT-WAF Control Plane - Core WAF & Internal Sync Endpoint\n")
	b.WriteString("# Mount dynamic module at top of main nginx.conf:\n")
	b.WriteString("#   load_module modules/ngx_http_btwaf_module.so;\n\n")
	b.WriteString("btwaf on;\n")
	b.WriteString("btwaf_shm_size 16m;\n")
	b.WriteString("btwaf_max_body_inspect 64k;\n")
	fmt.Fprintf(&b, "btwaf_log_server %s;\n", cfg.Nginx.LogListenAddr)
	if cfg.Nginx.AdminToken != "" {
		fmt.Fprintf(&b, "btwaf_admin_token %s;\n", cfg.Nginx.AdminToken)
	}
	b.WriteString("\nserver {\n")
	fmt.Fprintf(&b, "    listen 127.0.0.1:%s;\n", adminPort)
	b.WriteString("    server_name localhost;\n")
	b.WriteString("    access_log off;\n\n")
	b.WriteString("    location /__btwaf_admin {\n")
	b.WriteString("        allow 127.0.0.1;\n")
	b.WriteString("        deny all;\n")
	b.WriteString("        btwaf_admin_api;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

// RenderSiteConf renders a complete production Nginx configuration for a website, including
// rate/conn zones, multiple named upstream clusters, TLS/HTTP2/HTTP3 tuning, rewrites, and multi-path locations.
func RenderSiteConf(site model.ManagedSite, cert *model.SSLCertificate, acmeWebroot string, emitWafDirectives bool) string {
	site.Normalize()
	siteID := site.ID
	if siteID <= 0 {
		siteID = 1
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by BT-WAF - Site #%d (%s)\n\n", siteID, site.Name)

	// 1. Optional per-site connection & request rate limit zones (http context)
	connZone := fmt.Sprintf("btwaf_conn_%d", siteID)
	reqZone := fmt.Sprintf("btwaf_req_%d", siteID)
	if site.ConnLimitPerIP > 0 {
		fmt.Fprintf(&b, "limit_conn_zone $binary_remote_addr zone=%s:10m;\n", connZone)
	}
	if site.ReqRatePerSec > 0 {
		fmt.Fprintf(&b, "limit_req_zone $binary_remote_addr zone=%s:10m rate=%dr/s;\n", reqZone, site.ReqRatePerSec)
	}
	if site.ConnLimitPerIP > 0 || site.ReqRatePerSec > 0 {
		b.WriteString("\n")
	}

	// 2. Named Upstream Load-Balancing Pools
	poolMap := make(map[string]string)
	for _, pool := range site.UpstreamPools {
		validNodes := 0
		for _, n := range pool.Nodes {
			if strings.TrimSpace(n.Address) != "" {
				validNodes++
			}
		}
		if validNodes == 0 || strings.TrimSpace(pool.Name) == "" {
			continue
		}

		realUpName := scopedUpstreamName(siteID, pool.Name)
		poolMap[strings.ToLower(strings.TrimSpace(pool.Name))] = realUpName

		fmt.Fprintf(&b, "upstream %s {\n", realUpName)
		switch pool.Algorithm {
		case "least_conn":
			b.WriteString("    least_conn;\n")
		case "ip_hash":
			b.WriteString("    ip_hash;\n")
		case "uri_hash":
			b.WriteString("    hash $request_uri consistent;\n")
		}

		for _, node := range pool.Nodes {
			addr := strings.TrimSpace(node.Address)
			if addr == "" {
				continue
			}
			w := node.Weight
			if w <= 0 {
				w = 1
			}
			mf := node.MaxFails
			if mf < 0 {
				mf = 3
			}
			ft := node.FailTimeout
			if ft <= 0 {
				ft = 15
			}
			var flags strings.Builder
			fmt.Fprintf(&flags, " weight=%d max_fails=%d fail_timeout=%ds", w, mf, ft)
			if node.MaxConns > 0 {
				fmt.Fprintf(&flags, " max_conns=%d", node.MaxConns)
			}
			if node.Backup {
				flags.WriteString(" backup")
			}
			if node.Down {
				flags.WriteString(" down")
			}
			fmt.Fprintf(&b, "    server %s%s;\n", addr, flags.String())
		}

		ka := pool.Keepalive
		if ka <= 0 {
			ka = 32
		}
		fmt.Fprintf(&b, "    keepalive %d;\n", ka)
		if pool.KeepaliveTimeout > 0 {
			fmt.Fprintf(&b, "    keepalive_timeout %ds;\n", pool.KeepaliveTimeout)
		}
		b.WriteString("}\n\n")
	}

	domains := strings.Join(site.Domains, " ")
	if strings.TrimSpace(domains) == "" {
		domains = "_"
	}
	httpPort := site.ListenPort
	if httpPort <= 0 {
		httpPort = 80
	}
	sslPort := site.SSLPort
	if sslPort <= 0 {
		sslPort = 443
	}
	defFlag := ""
	if site.DefaultServer {
		defFlag = " default_server"
	}

	hasValidSSL := site.EnableSSL && cert != nil && cert.CertPath != "" && cert.KeyPath != ""

	// 3. Optional HTTP -> HTTPS 301 Redirect Server Block
	if hasValidSSL && site.ForceHTTPS && httpPort != sslPort {
		b.WriteString("server {\n")
		fmt.Fprintf(&b, "    listen %d%s;\n", httpPort, defFlag)
		if site.EnableIPv6 {
			fmt.Fprintf(&b, "    listen [::]:%d%s;\n", httpPort, defFlag)
		}
		fmt.Fprintf(&b, "    server_name %s;\n", domains)
		if acmeWebroot != "" {
			b.WriteString("    location ^~ /.well-known/acme-challenge/ {\n")
			fmt.Fprintf(&b, "        root %s;\n", filepath.ToSlash(acmeWebroot))
			b.WriteString("    }\n")
		}
		portSuffix := ""
		if sslPort != 443 {
			portSuffix = fmt.Sprintf(":%d", sslPort)
		}
		b.WriteString("    location / {\n")
		fmt.Fprintf(&b, "        return 301 https://$host%s$request_uri;\n", portSuffix)
		b.WriteString("    }\n")
		b.WriteString("}\n\n")
	}

	// 4. Main Server Block
	b.WriteString("server {\n")
	if hasValidSSL {
		if !site.ForceHTTPS && httpPort != sslPort {
			fmt.Fprintf(&b, "    listen %d%s;\n", httpPort, defFlag)
			if site.EnableIPv6 {
				fmt.Fprintf(&b, "    listen [::]:%d%s;\n", httpPort, defFlag)
			}
		}
		fmt.Fprintf(&b, "    listen %d ssl%s;\n", sslPort, defFlag)
		if site.EnableIPv6 {
			fmt.Fprintf(&b, "    listen [::]:%d ssl%s;\n", sslPort, defFlag)
		}
		if site.EnableHTTP2 {
			b.WriteString("    http2 on;\n")
		}
		if site.EnableHTTP3 {
			fmt.Fprintf(&b, "    listen %d quic;\n", sslPort)
			b.WriteString("    http3 on;\n")
			fmt.Fprintf(&b, "    add_header Alt-Svc 'h3=\":%d\"; ma=86400' always;\n", sslPort)
		}
		fmt.Fprintf(&b, "    ssl_certificate %s;\n", filepath.ToSlash(cert.CertPath))
		fmt.Fprintf(&b, "    ssl_certificate_key %s;\n", filepath.ToSlash(cert.KeyPath))

		protos := "TLSv1.2 TLSv1.3"
		if len(site.TLSProtocols) > 0 {
			protos = strings.Join(site.TLSProtocols, " ")
		}
		fmt.Fprintf(&b, "    ssl_protocols %s;\n", protos)
		if strings.TrimSpace(site.SSLCiphers) != "" {
			fmt.Fprintf(&b, "    ssl_ciphers %s;\n", strings.TrimSpace(site.SSLCiphers))
		}
		if site.PreferServerCiphers {
			b.WriteString("    ssl_prefer_server_ciphers on;\n")
		}
		b.WriteString("    ssl_session_cache shared:SSL:10m;\n")
		sessTimeout := strings.TrimSpace(site.SSLSessionTimeout)
		if sessTimeout == "" {
			sessTimeout = "10m"
		}
		fmt.Fprintf(&b, "    ssl_session_timeout %s;\n", sessTimeout)
		if site.OCSPStapling {
			b.WriteString("    ssl_stapling on;\n")
			b.WriteString("    ssl_stapling_verify on;\n")
		}
		if site.EnableHSTS {
			maxAge := site.HSTSMaxAge
			if maxAge <= 0 {
				maxAge = 31536000
			}
			fmt.Fprintf(&b, "    add_header Strict-Transport-Security \"max-age=%d; includeSubDomains\" always;\n", maxAge)
		}
	} else {
		fmt.Fprintf(&b, "    listen %d%s;\n", httpPort, defFlag)
		if site.EnableIPv6 {
			fmt.Fprintf(&b, "    listen [::]:%d%s;\n", httpPort, defFlag)
		}
	}

	fmt.Fprintf(&b, "    server_name %s;\n", domains)
	if strings.TrimSpace(site.Charset) != "" {
		fmt.Fprintf(&b, "    charset %s;\n", strings.TrimSpace(site.Charset))
	}
	if site.ServerTokensOff {
		b.WriteString("    server_tokens off;\n")
	}
	b.WriteString("\n")

	// Connection & Request Body Tuning
	if strings.TrimSpace(site.ClientMaxBodySize) != "" {
		fmt.Fprintf(&b, "    client_max_body_size %s;\n", strings.TrimSpace(site.ClientMaxBodySize))
	}
	if strings.TrimSpace(site.ClientBodyBufferSize) != "" {
		fmt.Fprintf(&b, "    client_body_buffer_size %s;\n", strings.TrimSpace(site.ClientBodyBufferSize))
	}
	if site.ClientHeaderTimeout > 0 {
		fmt.Fprintf(&b, "    client_header_timeout %ds;\n", site.ClientHeaderTimeout)
	}
	if site.ClientBodyTimeout > 0 {
		fmt.Fprintf(&b, "    client_body_timeout %ds;\n", site.ClientBodyTimeout)
	}
	if site.KeepaliveTimeout > 0 {
		fmt.Fprintf(&b, "    keepalive_timeout %ds;\n", site.KeepaliveTimeout)
	}
	if site.KeepaliveRequests > 0 {
		fmt.Fprintf(&b, "    keepalive_requests %d;\n", site.KeepaliveRequests)
	}

	// Logging
	if site.AccessLogOff {
		b.WriteString("    access_log off;\n")
	} else if strings.TrimSpace(site.AccessLogPath) != "" {
		fmt.Fprintf(&b, "    access_log %s;\n", filepath.ToSlash(strings.TrimSpace(site.AccessLogPath)))
	}
	if strings.TrimSpace(site.ErrorLogPath) != "" {
		lvl := strings.TrimSpace(site.ErrorLogLevel)
		if lvl == "" {
			lvl = "warn"
		}
		fmt.Fprintf(&b, "    error_log %s %s;\n", filepath.ToSlash(strings.TrimSpace(site.ErrorLogPath)), lvl)
	}
	b.WriteString("\n")

	// Site-level WAF Mode
	writeWafMode(&b, "    ", site.WafMode, emitWafDirectives)

	// Site-level Rate / Conn Limits & IP ACLs
	if site.ConnLimitPerIP > 0 {
		fmt.Fprintf(&b, "    limit_conn %s %d;\n", connZone, site.ConnLimitPerIP)
	}
	if site.ReqRatePerSec > 0 {
		burst := site.ReqBurst
		if burst <= 0 {
			burst = 20
		}
		fmt.Fprintf(&b, "    limit_req zone=%s burst=%d nodelay;\n", reqZone, burst)
	}
	writeIPACLs(&b, "    ", site.AllowIPs, site.DenyIPs)

	// Gzip Compression
	if site.EnableGzip {
		b.WriteString("    gzip on;\n")
		b.WriteString("    gzip_vary on;\n")
		minLen := strings.TrimSpace(site.GzipMinLength)
		if minLen == "" {
			minLen = "1k"
		}
		fmt.Fprintf(&b, "    gzip_min_length %s;\n", minLen)
		lvl := site.GzipCompLevel
		if lvl <= 0 || lvl > 9 {
			lvl = 5
		}
		fmt.Fprintf(&b, "    gzip_comp_level %d;\n", lvl)
		types := strings.TrimSpace(site.GzipTypes)
		if types == "" {
			types = "text/plain text/css application/json application/javascript application/xml image/svg+xml"
		}
		fmt.Fprintf(&b, "    gzip_types %s;\n\n", types)
	}

	// Site-level Security, CORS & Custom Response Headers
	if site.SecurityHdrs {
		b.WriteString("    add_header X-Frame-Options \"SAMEORIGIN\" always;\n")
		b.WriteString("    add_header X-Content-Type-Options \"nosniff\" always;\n")
		b.WriteString("    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n")
	}
	if site.EnableCORS {
		writeCORSHeaders(&b, "    ", "*")
	}
	for _, h := range site.CustomHeaders {
		if strings.TrimSpace(h.Key) != "" {
			fmt.Fprintf(&b, "    add_header %s %q always;\n", strings.TrimSpace(h.Key), h.Value)
		}
	}

	// Server-level URL Rewrites
	for _, rw := range site.Rewrites {
		pat := strings.TrimSpace(rw.Pattern)
		rep := strings.TrimSpace(rw.Replacement)
		if pat == "" || rep == "" {
			continue
		}
		flag := strings.TrimSpace(rw.Flag)
		if flag != "" {
			fmt.Fprintf(&b, "    rewrite %s %s %s;\n", pat, rep, flag)
		} else {
			fmt.Fprintf(&b, "    rewrite %s %s;\n", pat, rep)
		}
	}

	// ACME HTTP-01 Challenge Location
	if acmeWebroot != "" {
		b.WriteString("\n    location ^~ /.well-known/acme-challenge/ {\n")
		fmt.Fprintf(&b, "        root %s;\n", filepath.ToSlash(acmeWebroot))
		b.WriteString("    }\n")
	}

	// 5. Multi-Path Locations (Website sub-paths & parameters)
	for _, loc := range site.Locations {
		if !loc.Enabled {
			continue
		}
		renderLocationBlock(&b, loc, poolMap, emitWafDirectives)
	}

	if strings.TrimSpace(site.CustomSnippet) != "" {
		b.WriteString("\n    # Server Custom Snippet\n")
		for _, line := range strings.Split(strings.TrimRight(site.CustomSnippet, "\r\n"), "\n") {
			fmt.Fprintf(&b, "    %s\n", line)
		}
	}

	b.WriteString("}\n")
	return b.String()
}

func renderLocationBlock(b *strings.Builder, loc model.SiteLocation, poolMap map[string]string, emitWafDirectives bool) {
	pathStr := strings.TrimSpace(loc.Path)
	if pathStr == "" {
		pathStr = "/"
	}
	mod := strings.TrimSpace(loc.Modifier)
	locHeader := pathStr
	if mod != "" {
		locHeader = mod + " " + pathStr
	}

	b.WriteString("\n")
	if strings.TrimSpace(loc.Name) != "" {
		fmt.Fprintf(b, "    # Path: %s\n", strings.TrimSpace(loc.Name))
	}
	fmt.Fprintf(b, "    location %s {\n", locHeader)

	// Per-location WAF override
	writeWafMode(b, "        ", loc.WafMode, emitWafDirectives)

	// Per-location body limit, speed limit & IP ACL
	if strings.TrimSpace(loc.ClientMaxBodySize) != "" {
		fmt.Fprintf(b, "        client_max_body_size %s;\n", strings.TrimSpace(loc.ClientMaxBodySize))
	}
	if strings.TrimSpace(loc.LimitRate) != "" {
		fmt.Fprintf(b, "        limit_rate %s;\n", strings.TrimSpace(loc.LimitRate))
	}
	writeIPACLs(b, "        ", loc.AllowIPs, loc.DenyIPs)

	if loc.EnableCORS {
		origin := strings.TrimSpace(loc.CORSOrigin)
		if origin == "" {
			origin = "*"
		}
		writeCORSHeaders(b, "        ", origin)
	}
	for _, h := range loc.ResponseHeaders {
		if strings.TrimSpace(h.Key) != "" {
			fmt.Fprintf(b, "        add_header %s %q always;\n", strings.TrimSpace(h.Key), h.Value)
		}
	}

	switch loc.HandlerType {
	case "static":
		dir := filepath.ToSlash(strings.TrimSpace(loc.StaticDir))
		if dir == "" {
			dir = "/var/www/html"
		}
		if loc.StaticMode == "alias" {
			if strings.HasSuffix(pathStr, "/") && !strings.HasSuffix(dir, "/") {
				dir += "/"
			}
			fmt.Fprintf(b, "        alias %s;\n", dir)
		} else {
			fmt.Fprintf(b, "        root %s;\n", dir)
		}
		if strings.TrimSpace(loc.IndexFiles) != "" {
			fmt.Fprintf(b, "        index %s;\n", strings.TrimSpace(loc.IndexFiles))
		}
		if loc.AutoIndex {
			b.WriteString("        autoindex on;\n")
		}
		if strings.TrimSpace(loc.TryFiles) != "" {
			fmt.Fprintf(b, "        try_files %s;\n", strings.TrimSpace(loc.TryFiles))
		}
		if strings.TrimSpace(loc.Expires) != "" {
			fmt.Fprintf(b, "        expires %s;\n", strings.TrimSpace(loc.Expires))
		}
		if loc.AntiLeechEnabled && len(loc.AntiLeechDomains) > 0 {
			noneFlag := ""
			if loc.AntiLeechAllowNone {
				noneFlag = "none "
			}
			fmt.Fprintf(b, "        valid_referers %sblocked server_names %s;\n",
				noneFlag, strings.Join(loc.AntiLeechDomains, " "))
			b.WriteString("        if ($invalid_referer) {\n")
			b.WriteString("            return 403;\n")
			b.WriteString("        }\n")
		}

	case "redirect":
		code := loc.RedirectCode
		if code != 301 && code != 302 && code != 307 && code != 308 {
			code = 301
		}
		targetURL := strings.TrimSpace(loc.RedirectURL)
		if targetURL == "" {
			targetURL = "/"
		}
		fmt.Fprintf(b, "        return %d %s;\n", code, targetURL)

	case "return":
		code := loc.ReturnCode
		if code <= 0 {
			code = 200
		}
		ct := strings.TrimSpace(loc.ReturnContentType)
		if ct != "" {
			fmt.Fprintf(b, "        default_type %s;\n", ct)
		}
		if loc.ReturnBody != "" {
			escaped := strings.ReplaceAll(loc.ReturnBody, `'`, `\'`)
			escaped = strings.ReplaceAll(escaped, "\n", `\n`)
			escaped = strings.ReplaceAll(escaped, "\r", "")
			fmt.Fprintf(b, "        return %d '%s';\n", code, escaped)
		} else {
			fmt.Fprintf(b, "        return %d;\n", code)
		}

	default: // "proxy"
		target := resolveProxyTarget(loc.ProxyPass, poolMap)
		fmt.Fprintf(b, "        proxy_pass %s;\n", target)
		b.WriteString("        proxy_http_version 1.1;\n")

		proxyHost := strings.TrimSpace(loc.ProxyHost)
		if proxyHost == "" {
			proxyHost = "$host"
		}
		fmt.Fprintf(b, "        proxy_set_header Host %s;\n", proxyHost)
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")

		if loc.EnableWebsocket {
			b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
			b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		} else {
			b.WriteString("        proxy_set_header Connection \"\";\n")
		}

		for _, ph := range loc.ProxyHeaders {
			if strings.TrimSpace(ph.Key) != "" {
				fmt.Fprintf(b, "        proxy_set_header %s %s;\n", strings.TrimSpace(ph.Key), ph.Value)
			}
		}

		if loc.ConnectTimeout > 0 {
			fmt.Fprintf(b, "        proxy_connect_timeout %ds;\n", loc.ConnectTimeout)
		}
		if loc.SendTimeout > 0 {
			fmt.Fprintf(b, "        proxy_send_timeout %ds;\n", loc.SendTimeout)
		}
		if loc.ReadTimeout > 0 {
			fmt.Fprintf(b, "        proxy_read_timeout %ds;\n", loc.ReadTimeout)
		}

		if !loc.ProxyBuffering {
			b.WriteString("        proxy_buffering off;\n")
			b.WriteString("        proxy_cache off;\n")
		} else {
			if strings.TrimSpace(loc.ProxyBufferSize) != "" {
				fmt.Fprintf(b, "        proxy_buffer_size %s;\n", strings.TrimSpace(loc.ProxyBufferSize))
			}
			if strings.TrimSpace(loc.ProxyBuffers) != "" {
				fmt.Fprintf(b, "        proxy_buffers %s;\n", strings.TrimSpace(loc.ProxyBuffers))
			}
		}

		if strings.TrimSpace(loc.ProxyNextUpstream) != "" {
			fmt.Fprintf(b, "        proxy_next_upstream %s;\n", strings.TrimSpace(loc.ProxyNextUpstream))
		}

		if strings.HasPrefix(strings.ToLower(target), "https://") {
			b.WriteString("        proxy_ssl_server_name on;\n")
			if loc.ProxySSLVerify {
				b.WriteString("        proxy_ssl_verify on;\n")
			} else {
				b.WriteString("        proxy_ssl_verify off;\n")
			}
		}
	}

	if strings.TrimSpace(loc.CustomSnippet) != "" {
		b.WriteString("        # Path Custom Snippet\n")
		for _, line := range strings.Split(strings.TrimRight(loc.CustomSnippet, "\r\n"), "\n") {
			fmt.Fprintf(b, "        %s\n", line)
		}
	}

	b.WriteString("    }\n")
}

func resolveProxyTarget(raw string, poolMap map[string]string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "http://127.0.0.1:8080"
	}
	if strings.HasPrefix(strings.ToLower(t), "upstream://") {
		rest := t[len("upstream://"):]
		poolName := rest
		suffix := ""
		if slashIdx := strings.Index(rest, "/"); slashIdx >= 0 {
			poolName = rest[:slashIdx]
			suffix = rest[slashIdx:]
		}
		if realName, ok := poolMap[strings.ToLower(strings.TrimSpace(poolName))]; ok {
			return "http://" + realName + suffix
		}
		return "http://" + sanitizeIdent(poolName) + suffix
	}
	if !strings.HasPrefix(t, "http://") && !strings.HasPrefix(t, "https://") {
		return "http://" + t
	}
	return t
}

func writeWafMode(b *strings.Builder, indent, mode string, emitDirective bool) {
	if mode != "block" && mode != "monitor" && mode != "off" {
		return
	}
	if emitDirective {
		fmt.Fprintf(b, "%sbtwaf_mode %s;\n", indent, mode)
	} else {
		fmt.Fprintf(b, "%s# btwaf_mode %s; (active once load_module is mounted)\n", indent, mode)
	}
}

func writeIPACLs(b *strings.Builder, indent string, allowIPs, denyIPs []string) {
	for _, ip := range allowIPs {
		if strings.TrimSpace(ip) != "" {
			fmt.Fprintf(b, "%sallow %s;\n", indent, strings.TrimSpace(ip))
		}
	}
	for _, ip := range denyIPs {
		if strings.TrimSpace(ip) != "" {
			fmt.Fprintf(b, "%sdeny %s;\n", indent, strings.TrimSpace(ip))
		}
	}
}

func writeCORSHeaders(b *strings.Builder, indent, origin string) {
	fmt.Fprintf(b, "%sadd_header Access-Control-Allow-Origin %q always;\n", indent, origin)
	fmt.Fprintf(b, "%sadd_header Access-Control-Allow-Methods \"GET, POST, PUT, PATCH, DELETE, OPTIONS\" always;\n", indent)
	fmt.Fprintf(b, "%sadd_header Access-Control-Allow-Headers \"Authorization, Content-Type, X-Requested-With\" always;\n", indent)
}
