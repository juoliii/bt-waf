package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/api"
	"btwaf/server/internal/certmgr"
	"btwaf/server/internal/model"
	"btwaf/server/internal/nginxmgr"
	"btwaf/server/internal/store"
	"btwaf/server/internal/wafsync"
)

func doJSON(t *testing.T, ts *httptest.Server, token, method, path string, body any) (int, map[string]any, []byte) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}

	req, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do req: %v", err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(buf.Bytes(), &m)
	return resp.StatusCode, m, buf.Bytes()
}

func TestEndToEndControlPlane(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.yaml")

	cfg, err := config.LoadOrInit(cfgPath, tmpDir)
	if err != nil {
		t.Fatalf("LoadOrInit failed: %v", err)
	}
	// Speed up batch flush for fast unit testing
	_ = cfg.Update(func(c *config.AppConfig) {
		c.LogStorage.BatchFlushMs = 120
		c.LogStorage.DedupWindowSec = 10
		c.Nginx.MainConfPath = filepath.Join(tmpDir, "nginx", "nginx.conf")
	})

	meta, err := store.NewMetaStore(cfg.Database, cfg.DataDir)
	if err != nil {
		t.Fatalf("NewMetaStore failed: %v", err)
	}
	defer meta.Close()

	traffic, err := store.NewTrafficStatsStore(cfg.Database, cfg.DataDir)
	if err != nil {
		t.Fatalf("NewTrafficStatsStore failed: %v", err)
	}
	defer traffic.Close()

	logs, err := store.NewLogPipeline(cfg.LogStorage, cfg.Database.MySQL, cfg.DataDir)
	if err != nil {
		t.Fatalf("NewLogPipeline failed: %v", err)
	}
	defer logs.Close()

	nxMgr := nginxmgr.NewManager(cfg, meta)
	pusher := wafsync.NewRulePusher(cfg, meta, logs, traffic)
	certManager := certmgr.NewCertManager(cfg, meta, nxMgr)
	certManager.StartIfEnabled()
	defer certManager.StopScheduler()

	// 1. Verify SSL certificate auto-renewal is OPTIONAL and NOT started by default
	if certManager.IsRunning() {
		t.Fatalf("expected optional SSL auto-renewal scheduler to be disabled by default on startup")
	}

	mockWeb := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html>BT-WAF Console</html>")},
	}
	srv := api.NewServer(cfg, meta, logs, traffic, pusher, nxMgr, certManager, mockWeb)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 2. Unauthorized check & Login
	code, _, _ := doJSON(t, ts, "", http.MethodGet, "/api/v1/waf/policy", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthorized, got %d", code)
	}

	code, loginResp, _ := doJSON(t, ts, "", http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin",
		"password": "btwaf123",
	})
	if code != http.StatusOK {
		t.Fatalf("login failed with %d: %v", code, loginResp)
	}
	tok, _ := loginResp["token"].(string)
	if tok == "" {
		t.Fatalf("missing auth token")
	}

	// 3. Verify settings report cert_scheduler_running == false, then toggle ON and OFF dynamically
	code, stResp, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/settings", nil)
	if code != http.StatusOK || stResp["cert_scheduler_running"] != false {
		t.Fatalf("unexpected initial settings: %v", stResp)
	}

	snapCfg := cfg.Snapshot()
	snapCfg.CertAutoRenew.Enabled = true
	snapCfg.CertAutoRenew.Email = "ops@example.com"
	code, toggleOnResp, _ := doJSON(t, ts, tok, http.MethodPut, "/api/v1/settings", map[string]any{
		"nginx":           snapCfg.Nginx,
		"log_storage":     snapCfg.LogStorage,
		"cert_auto_renew": snapCfg.CertAutoRenew,
	})
	if code != http.StatusOK || toggleOnResp["cert_scheduler_running"] != true {
		t.Fatalf("expected cert scheduler to start when toggled on: %v", toggleOnResp)
	}

	snapCfg.CertAutoRenew.Enabled = false
	code, toggleOffResp, _ := doJSON(t, ts, tok, http.MethodPut, "/api/v1/settings", map[string]any{
		"nginx":           snapCfg.Nginx,
		"log_storage":     snapCfg.LogStorage,
		"cert_auto_renew": snapCfg.CertAutoRenew,
	})
	if code != http.StatusOK || toggleOffResp["cert_scheduler_running"] != false {
		t.Fatalf("expected cert scheduler to stop when toggled off: %v", toggleOffResp)
	}

	// 4. Test WAF Simulator + Burst Deduplication (25 identical SQLi hits -> 1 folded DB row with hit_count=25!)
	for i := 0; i < 25; i++ {
		code, simResp, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/simulate", map[string]any{
			"client_ip":    "198.51.100.77",
			"host":         "shop.example.com",
			"method":       "GET",
			"uri":          "/product/detail?id=99'/**/UnIoN/**/SeLeCt/**/1,password/**/FrOm/**/users--",
			"headers":      map[string]string{"User-Agent": "Mozilla/5.0"},
			"record_to_db": true,
		})
		if code != http.StatusOK || simResp["matched"] != true || simResp["rule_id"] != "SQLI-SEMANTIC" {
			t.Fatalf("expected SQLI-SEMANTIC block, got %v", simResp)
		}
	}

	// Wait for 120ms batch flush ticker to flush deduplicated record into sharded SQLite
	time.Sleep(320 * time.Millisecond)

	code, logsResp, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/logs?attack_type=sqli", nil)
	if code != http.StatusOK {
		t.Fatalf("query logs failed: %d", code)
	}
	if int(logsResp["total"].(float64)) != 1 {
		t.Fatalf("expected 25 burst hits to fold into 1 deduplicated SQLite row, got total=%v", logsResp["total"])
	}
	items := logsResp["items"].([]any)
	firstRow := items[0].(map[string]any)
	if int(firstRow["hit_count"].(float64)) != 25 {
		t.Fatalf("expected folded hit_count=25, got %v", firstRow["hit_count"])
	}

	// Verify dashboard pre-aggregated metrics reflect all 25 blocked hits instantly
	code, dashResp, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/dashboard/overview?hours=1", nil)
	if code != http.StatusOK || int(dashResp["today_blocked"].(float64)) != 25 {
		t.Fatalf("expected today_blocked=25 in pre-aggregated dashboard, got %v", dashResp["today_blocked"])
	}

	// 5. Test False-Positive One-Click Exemption
	code, _, _ = doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/exemptions", map[string]string{
		"uri":     "/product/detail",
		"rule_id": "SQLI-SEMANTIC",
		"remark":  "Unit test exemption",
	})
	if code != http.StatusOK {
		t.Fatalf("failed to create exemption")
	}

	_, exemptedSim, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/simulate", map[string]any{
		"client_ip": "198.51.100.77",
		"host":      "shop.example.com",
		"method":    "GET",
		"uri":       "/product/detail?id=99' UNION SELECT 1,2--",
	})
	if exemptedSim["matched"] != false {
		t.Fatalf("expected exempted URI to pass, got %v", exemptedSim)
	}

	// Non-exempted URI must still block SQLi
	_, stillBlockedSim, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/simulate", map[string]any{
		"client_ip": "198.51.100.77",
		"host":      "shop.example.com",
		"method":    "GET",
		"uri":       "/orders/list?id=99' UNION SELECT 1,2--",
	})
	if stillBlockedSim["matched"] != true {
		t.Fatalf("expected non-exempted URI to still block SQLi")
	}

	// 6. Test Self-Signed Cert + Managed Site with Upstream Load Balancer + Atomic Rollback on Syntax Error
	code, certResp, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/certs/self-signed", map[string]any{
		"name":    "Test HTTPS Cert",
		"domains": []string{"gateway.demo.local"},
	})
	if code != http.StatusOK {
		t.Fatalf("self-signed cert generation failed: %v", certResp)
	}
	certObj := certResp["cert"].(map[string]any)
	certID := int64(certObj["id"].(float64))

	siteReq := model.ManagedSite{
		Name:              "Demo Multi-Path Gateway",
		Domains:           []string{"gateway.demo.local", "www.gateway.demo.local"},
		ListenPort:        80,
		SSLPort:           443,
		EnableIPv6:        true,
		ServerTokensOff:   true,
		EnableSSL:         true,
		ForceHTTPS:        true,
		CertID:            certID,
		EnableHTTP2:       true,
		EnableHSTS:        true,
		HSTSMaxAge:        31536000,
		ClientMaxBodySize: "50m",
		ConnLimitPerIP:    100,
		ReqRatePerSec:     30,
		ReqBurst:          60,
		WafMode:           "block",
		EnableGzip:        true,
		GzipCompLevel:     6,
		SecurityHdrs:      true,
		Enabled:           true,
		UpstreamPools: []model.UpstreamPool{
			{
				Name:      "order_api",
				Algorithm: "least_conn",
				Keepalive: 64,
				Nodes: []model.UpstreamNode{
					{Address: "127.0.0.1:9001", Weight: 2, MaxFails: 3, FailTimeout: 15},
					{Address: "127.0.0.1:9002", Weight: 1, Backup: true},
				},
			},
		},
		Rewrites: []model.RewriteRule{
			{Pattern: "^/v0/(.*)$", Replacement: "/api/$1", Flag: "permanent"},
		},
		Locations: []model.SiteLocation{
			{
				ID:          "loc-spa",
				Name:        "Frontend SPA",
				Enabled:     true,
				Modifier:    "",
				Path:        "/",
				HandlerType: "static",
				StaticMode:  "root",
				StaticDir:   "/var/www/gateway/dist",
				IndexFiles:  "index.html",
				TryFiles:    "$uri $uri/ /index.html",
				WafMode:     "inherit",
			},
			{
				ID:                "loc-api",
				Name:              "Order Service API",
				Enabled:           true,
				Modifier:          "^~",
				Path:              "/api/",
				HandlerType:       "proxy",
				ProxyPass:         "upstream://order_api/",
				ProxyHost:         "$host",
				ProxyBuffering:    true,
				ConnectTimeout:    10,
				ReadTimeout:       45,
				ClientMaxBodySize: "200m",
				WafMode:           "block",
				ProxyHeaders: []model.HeaderKV{
					{Key: "X-Gateway-Route", Value: "order_api"},
				},
			},
			{
				ID:              "loc-sse",
				Name:            "AI Stream Endpoint",
				Enabled:         true,
				Modifier:        "^~",
				Path:            "/api/stream",
				HandlerType:     "proxy",
				ProxyPass:       "http://127.0.0.1:9100",
				EnableWebsocket: true,
				ProxyBuffering:  false,
				ReadTimeout:     300,
				WafMode:         "monitor",
				AllowIPs:        []string{"10.0.0.0/8"},
				DenyIPs:         []string{"all"},
			},
			{
				ID:                 "loc-assets",
				Name:               "Static Assets Anti-Leech",
				Enabled:            true,
				Modifier:           "~*",
				Path:               `\.(png|jpg|webp|css|js)$`,
				HandlerType:        "static",
				StaticMode:         "root",
				StaticDir:          "/var/www/gateway/dist",
				Expires:            "30d",
				AntiLeechEnabled:   true,
				AntiLeechDomains:   []string{"gateway.demo.local", "*.demo.local"},
				AntiLeechAllowNone: true,
				WafMode:            "off",
			},
		},
	}

	// Verify live preview endpoint generates multi-location, upstream, limit_req_zone & per-location WAF directives
	code, prevResp, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/nginx/sites/preview", siteReq)
	if code != http.StatusOK {
		t.Fatalf("preview site conf failed: %v", prevResp)
	}
	prevText, _ := prevResp["content"].(string)
	for _, mustContain := range []string{
		"limit_req_zone $binary_remote_addr",
		"upstream btwaf_s1_order_api",
		"location ^~ /api/",
		"proxy_pass http://btwaf_s1_order_api/;",
		"client_max_body_size 200m;",
		"proxy_buffering off;",
		"btwaf_mode monitor;",
		"valid_referers none blocked server_names",
		"expires 30d;",
	} {
		if !strings.Contains(prevText, mustContain) {
			t.Fatalf("expected preview config to contain %q, got:\n%s", mustContain, prevText)
		}
	}

	code, siteResp, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/nginx/sites", siteReq)
	if code != http.StatusOK {
		t.Fatalf("save managed site failed: %v", siteResp)
	}

	// Attempt saving broken raw config (unclosed brace '{') and verify atomic rollback restores intact file!
	mainConf := cfg.Snapshot().Nginx.MainConfPath
	origBytes, _ := os.ReadFile(mainConf)

	code, badSaveResp, _ := doJSON(t, ts, tok, http.MethodPut, "/api/v1/nginx/file-content", map[string]string{
		"path":    mainConf,
		"content": "http {\n    server {\n        listen 80;\n", // deliberately missing closing braces!
	})
	if code == http.StatusOK {
		t.Fatalf("expected syntax error rejection on unclosed braces, got 200: %v", badSaveResp)
	}

	afterRollbackBytes, _ := os.ReadFile(mainConf)
	if strings.TrimSpace(string(afterRollbackBytes)) != strings.TrimSpace(string(origBytes)) {
		t.Fatalf("atomic rollback failed: main nginx.conf was not restored to original snapshot!")
	}

	// 7. Test Traffic Statistics Page APIs (Day / Week / Month / Custom Date Range & Host Filter)
	code, seedResp, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/stats/demo-seed", map[string]int{"days": 30})
	if code != http.StatusOK {
		t.Fatalf("demo-seed failed: %v", seedResp)
	}

	// Today (hourly 24 buckets)
	code, todayRep, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/stats/traffic?period=today", nil)
	if code != http.StatusOK || todayRep["granularity"] != "hour" || len(todayRep["series"].([]any)) != 24 {
		t.Fatalf("unexpected today report: %v", todayRep)
	}

	// Week (7d -> 7 daily rows)
	code, weekRep, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/stats/traffic?period=7d", nil)
	if code != http.StatusOK || weekRep["granularity"] != "day" || len(weekRep["daily_rows"].([]any)) != 7 {
		t.Fatalf("unexpected 7d report: %v", weekRep)
	}

	// Month (30d -> 30 daily rows)
	code, monthRep, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/stats/traffic?period=30d&host=shop.demo.local", nil)
	if code != http.StatusOK || len(monthRep["daily_rows"].([]any)) != 30 {
		t.Fatalf("unexpected 30d host report: %v", monthRep)
	}

	// Custom date range (5 days)
	now := time.Now()
	sDate := now.AddDate(0, 0, -4).Format("2006-01-02")
	eDate := now.Format("2006-01-02")
	code, customRep, _ := doJSON(t, ts, tok, http.MethodGet,
		"/api/v1/stats/traffic?period=custom&start_date="+sDate+"&end_date="+eDate, nil)
	if code != http.StatusOK || int(customRep["days_count"].(float64)) != 5 || len(customRep["series"].([]any)) != 5 {
		t.Fatalf("unexpected custom range report: %v", customRep)
	}

	// 8. Test Custom MySQL Connectivity Endpoint validation (invalid DB name rejected cleanly)
	code, mysqlErrResp, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/settings/test-mysql", map[string]any{
		"host":     "127.0.0.1",
		"port":     3306,
		"user":     "root",
		"database": "bad db;DROP",
	})
	if code == http.StatusOK {
		t.Fatalf("expected invalid database name to be rejected, got 200: %v", mysqlErrResp)
	}

	// 9. Test Custom Per-Domain + URL Path CC Protection (>10 reqs -> Auto IP Blacklist)
	code, ccSaveResp, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/custom-rules", map[string]any{
		"id":              "CR-CC-SMS",
		"name":            "指定域名短信接口超10次自动永久拉黑IP",
		"enabled":         true,
		"action":          "rate_limit",
		"logic":           "and",
		"rate_window_sec": 3,
		"rate_threshold":  10,
		"permanent_ban":   true,
		"priority":        10,
		"conditions": []map[string]string{
			{"field": "host", "op": "eq", "value": "api.shop.local"},
			{"field": "uri", "op": "prefix", "value": "/api/sms/send"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("save custom CC rule failed: %v", ccSaveResp)
	}

	// Other domain with same URI path should NOT match CR-CC-SMS even at 15 burst requests
	code, otherDomSim, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/simulate", map[string]any{
		"client_ip":    "198.51.100.20",
		"host":         "other.shop.local",
		"method":       "POST",
		"uri":          "/api/sms/send",
		"repeat_count": 15,
		"record_to_db": true,
	})
	if code != http.StatusOK || otherDomSim["matched"] == true {
		t.Fatalf("expected non-matching host to pass without triggering domain CC rule: %v", otherDomSim)
	}

	// First 10 requests within window from 198.51.100.99 to api.shop.local/api/sms/send MUST pass
	for i := 1; i <= 10; i++ {
		code, okSim, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/simulate", map[string]any{
			"client_ip":    "198.51.100.99",
			"host":         "api.shop.local",
			"method":       "POST",
			"uri":          "/api/sms/send?phone=13800000000",
			"record_to_db": true,
		})
		if code != http.StatusOK || okSim["matched"] == true {
			t.Fatalf("expected request #%d (<=10 threshold) to be allowed, got: %v", i, okSim)
		}
	}

	// 11th request exceeds 10 threshold -> MUST block with attack_type="cc" and permanently blacklist IP!
	code, hit11Sim, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/simulate", map[string]any{
		"client_ip":    "198.51.100.99",
		"host":         "api.shop.local",
		"method":       "POST",
		"uri":          "/api/sms/send?phone=13800000000",
		"record_to_db": true,
	})
	if code != http.StatusOK || hit11Sim["matched"] != true || hit11Sim["rule_id"] != "CR-CC-SMS" || hit11Sim["attack_type"] != "cc" {
		t.Fatalf("expected 11th request to trigger CR-CC-SMS CC block, got: %v", hit11Sim)
	}

	// Subsequent request from 198.51.100.99 to ANY normal page must now hit IP-BLACKLIST
	code, afterBanSim, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/simulate", map[string]any{
		"client_ip": "198.51.100.99",
		"host":      "api.shop.local",
		"method":    "GET",
		"uri":       "/index.html",
	})
	if code != http.StatusOK || afterBanSim["matched"] != true || afterBanSim["rule_id"] != "IP-BLACKLIST" {
		t.Fatalf("expected auto-blacklisted IP 198.51.100.99 to hit IP-BLACKLIST, got: %v", afterBanSim)
	}

	// Test seeded 1-second >10 reqs temporary dynamic ban rule (CR-1003) via burst repeat_count=12
	code, burstSim, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/waf/simulate", map[string]any{
		"client_ip":    "198.51.100.55",
		"host":         "shop.demo.local",
		"method":       "POST",
		"uri":          "/api/sms/send",
		"repeat_count": 12,
		"record_to_db": true,
	})
	if code != http.StatusOK || burstSim["matched"] != true || burstSim["rule_id"] != "CR-1003" {
		t.Fatalf("expected burst 12 req/s to trigger CR-1003 dynamic ban, got: %v", burstSim)
	}
}
