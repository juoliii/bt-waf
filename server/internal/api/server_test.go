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

	webFS := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html>BT-WAF Console</html>")},
	}
	srv := api.NewServer(cfg, meta, logs, traffic, pusher, nxMgr, certManager, webFS)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 2. Verify NO default/hardcoded account exists on fresh install; test first-time setup & lock
	code, statusResp, _ := doJSON(t, ts, "", http.MethodGet, "/api/v1/auth/status", nil)
	if code != http.StatusOK || statusResp["initialized"] != false {
		t.Fatalf("expected fresh install initialized=false, got %d: %v", code, statusResp)
	}

	code, _, _ = doJSON(t, ts, "", http.MethodGet, "/api/v1/waf/policy", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthorized, got %d", code)
	}

	code, setupResp, _ := doJSON(t, ts, "", http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "secadmin",
		"password": "StrongPass!2026",
	})
	if code != http.StatusOK {
		t.Fatalf("first-time admin setup failed with %d: %v", code, setupResp)
	}
	tok, _ := setupResp["token"].(string)
	if tok == "" {
		t.Fatalf("missing auth token from setup")
	}

	// Second setup attempt must be rejected with 403 Forbidden
	code, _, _ = doJSON(t, ts, "", http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "hacker",
		"password": "StrongPass!2026",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected second /api/v1/auth/setup call to return 403, got %d", code)
	}

	// Verify fresh custom rules list is clean (0 pre-seeded rules)
	code, _, rawRules := doJSON(t, ts, tok, http.MethodGet, "/api/v1/waf/custom-rules", nil)
	var initRules []model.CustomRule
	_ = json.Unmarshal(rawRules, &initRules)
	if code != http.StatusOK || len(initRules) != 0 {
		t.Fatalf("expected 0 pre-seeded custom rules on clean install, got %d", len(initRules))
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

	// 4. Test WAF Engine + Burst Deduplication (25 identical SQLi hits -> 1 folded DB row with hit_count=25!)
	syncSnap, err := meta.BuildSyncPayload()
	if err != nil {
		t.Fatalf("BuildSyncPayload failed: %v", err)
	}
	for i := 0; i < 25; i++ {
		simRes, ev := wafsync.Simulate(syncSnap, wafsync.SimulateRequest{
			ClientIP: "198.51.100.77",
			Host:     "shop.example.com",
			Method:   "GET",
			URI:      "/product/detail?id=99'/**/UnIoN/**/SeLeCt/**/1,password/**/FrOm/**/users--",
			Headers:  map[string]string{"User-Agent": "Mozilla/5.0"},
		})
		if !simRes.Matched || simRes.RuleID != "SQLI-SEMANTIC" {
			t.Fatalf("expected SQLI-SEMANTIC block, got %+v", simRes)
		}
		logs.Ingest(ev)
	}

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
		"remark":  "False positive exemption",
	})
	if code != http.StatusOK {
		t.Fatalf("failed to create exemption")
	}

	syncSnap, _ = meta.BuildSyncPayload()
	exemptedRes, _ := wafsync.Simulate(syncSnap, wafsync.SimulateRequest{
		ClientIP: "198.51.100.77",
		Host:     "shop.example.com",
		Method:   "GET",
		URI:      "/product/detail?id=99' UNION SELECT 1,2--",
	})
	if exemptedRes.Matched {
		t.Fatalf("expected exempted URI to pass, got %+v", exemptedRes)
	}

	stillBlockedRes, _ := wafsync.Simulate(syncSnap, wafsync.SimulateRequest{
		ClientIP: "198.51.100.77",
		Host:     "shop.example.com",
		Method:   "GET",
		URI:      "/orders/list?id=99' UNION SELECT 1,2--",
	})
	if !stillBlockedRes.Matched {
		t.Fatalf("expected non-exempted URI to still block SQLi")
	}

	// 6. Test Self-Signed Cert + Managed Site with Upstream Load Balancer + Atomic Rollback on Syntax Error
	code, certResp, _ := doJSON(t, ts, tok, http.MethodPost, "/api/v1/certs/self-signed", map[string]any{
		"name":    "Gateway HTTPS Cert",
		"domains": []string{"gateway.example.com"},
	})
	if code != http.StatusOK {
		t.Fatalf("self-signed cert generation failed: %v", certResp)
	}
	certObj := certResp["cert"].(map[string]any)
	certID := int64(certObj["id"].(float64))

	siteReq := model.ManagedSite{
		Name:              "Multi-Path Gateway",
		Domains:           []string{"gateway.example.com", "www.gateway.example.com"},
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
				AntiLeechDomains:   []string{"gateway.example.com", "*.example.com"},
				AntiLeechAllowNone: true,
				WafMode:            "off",
			},
		},
	}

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

	// Attempt saving broken raw config (unclosed brace '{') and verify atomic rollback restores intact file
	mainConf := cfg.Snapshot().Nginx.MainConfPath
	origBytes, _ := os.ReadFile(mainConf)

	code, badSaveResp, _ := doJSON(t, ts, tok, http.MethodPut, "/api/v1/nginx/file-content", map[string]string{
		"path":    mainConf,
		"content": "http {\n    server {\n        listen 80;\n",
	})
	if code == http.StatusOK {
		t.Fatalf("expected syntax error rejection on unclosed braces, got 200: %v", badSaveResp)
	}

	afterRollbackBytes, _ := os.ReadFile(mainConf)
	if strings.TrimSpace(string(afterRollbackBytes)) != strings.TrimSpace(string(origBytes)) {
		t.Fatalf("atomic rollback failed: main nginx.conf was not restored to original snapshot!")
	}

	// 7. Test Traffic Statistics Page APIs (Day / Week / Month / Custom Date Range & Host Filter)
	now := time.Now()
	traffic.RecordDelta(store.TrafficDelta{
		Timestamp:   now.Unix(),
		Host:        "gateway.example.com",
		TotalReqs:   120,
		BlockedReqs: 8,
		UVDelta:     35,
		BytesSent:   512000,
		Status2xx:   110,
		Status3xx:   2,
		Status4xx:   8,
	})

	code, todayRep, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/stats/traffic?period=today", nil)
	if code != http.StatusOK || todayRep["granularity"] != "hour" || len(todayRep["series"].([]any)) != 24 {
		t.Fatalf("unexpected today report: %v", todayRep)
	}
	todaySummary := todayRep["summary"].(map[string]any)
	if int(todaySummary["total_reqs"].(float64)) != 120 {
		t.Fatalf("expected recorded traffic total_reqs=120, got %v", todaySummary["total_reqs"])
	}

	// Verify Dashboard today_requests matches Traffic Stats today summary.total_reqs identically (120 == 120)
	code, dashSyncResp, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/dashboard/overview?hours=6", nil)
	if code != http.StatusOK || int(dashSyncResp["today_requests"].(float64)) != 120 {
		t.Fatalf("expected dashboard today_requests=120 to match traffic report, got %v", dashSyncResp["today_requests"])
	}

	// Verify Nginx /stats multi-day cumulative counters & RulePusher restart checkpointing never double-count or diverge
	curSiteTotal := int64(5000) // e.g., Nginx running since yesterday with 5000 lifetime requests
	ngxStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(model.ModuleLiveStats{
			RuleVersion:   2,
			TotalRequests: 88888, // multi-day lifetime counter
			SiteTraffic: []model.SiteTrafficRaw{
				{Host: "gateway.example.com", TotalReqs: curSiteTotal, BlockedReqs: 10, Status2xx: curSiteTotal - 10, Status4xx: 10},
			},
		})
	}))
	defer ngxStub.Close()

	_ = cfg.Update(func(c *config.AppConfig) {
		c.Nginx.AdminAPIURL = ngxStub.URL
	})
	// First poll on upgrade with existing DB rows establishes baseline (delta = 0, keeps 120)
	if err := pusher.RefreshStats(); err != nil {
		t.Fatalf("RefreshStats baseline poll failed: %v", err)
	}
	// Simulate 35 new real requests arriving in Nginx
	curSiteTotal += 35
	if err := pusher.RefreshStats(); err != nil {
		t.Fatalf("RefreshStats delta poll failed: %v", err)
	}
	// Simulate bt-waf-server restart reloading traffic_checkpoint.json with 5 more requests during restart
	curSiteTotal += 5
	restartedPusher := wafsync.NewRulePusher(cfg, meta, logs, traffic)
	if err := restartedPusher.RefreshStats(); err != nil {
		t.Fatalf("Restarted RefreshStats poll failed: %v", err)
	}

	// Expected today total: 120 + 35 + 5 = 160 on BOTH Traffic Stats AND Dashboard!
	_, todayAfter, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/stats/traffic?period=today", nil)
	_, dashAfter, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/dashboard/overview?hours=6", nil)
	repTot := int(todayAfter["summary"].(map[string]any)["total_reqs"].(float64))
	dashTot := int(dashAfter["today_requests"].(float64))
	if repTot != 160 || dashTot != 160 {
		t.Fatalf("expected unified today_requests=160 across both pages, got report=%d dashboard=%d", repTot, dashTot)
	}

	code, weekRep, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/stats/traffic?period=7d", nil)
	if code != http.StatusOK || weekRep["granularity"] != "day" || len(weekRep["daily_rows"].([]any)) != 7 {
		t.Fatalf("unexpected 7d report: %v", weekRep)
	}

	code, monthRep, _ := doJSON(t, ts, tok, http.MethodGet, "/api/v1/stats/traffic?period=30d&host=gateway.example.com", nil)
	if code != http.StatusOK || len(monthRep["daily_rows"].([]any)) != 30 {
		t.Fatalf("unexpected 30d host report: %v", monthRep)
	}

	sDate := now.AddDate(0, 0, -4).Format("2006-01-02")
	eDate := now.Format("2006-01-02")
	code, customRep, _ := doJSON(t, ts, tok, http.MethodGet,
		"/api/v1/stats/traffic?period=custom&start_date="+sDate+"&end_date="+eDate, nil)
	if code != http.StatusOK || int(customRep["days_count"].(float64)) != 5 || len(customRep["series"].([]any)) != 5 {
		t.Fatalf("unexpected custom range report: %v", customRep)
	}

	// 7b. Test Site-Dimension Statistics Report (/api/v1/stats/sites) across Today / Week / Month / Custom
	traffic.RecordDelta(store.TrafficDelta{
		Timestamp:   now.Unix(),
		Host:        "shop.example.com",
		TotalReqs:   80,
		BlockedReqs: 5,
		UVDelta:     22,
		BytesSent:   204800,
		Status2xx:   75,
		Status4xx:   5,
	})

	for _, p := range []string{
		"today",
		"7d",
		"30d",
		"custom&start_date=" + sDate + "&end_date=" + eDate,
	} {
		code, siteStatsResp, rawSiteBytes := doJSON(t, ts, tok, http.MethodGet, "/api/v1/stats/sites?period="+p, nil)
		if code != http.StatusOK {
			t.Fatalf("site stats period=%s failed: %v", p, siteStatsResp)
		}
		var parsed model.SiteTrafficReport
		if err := json.Unmarshal(rawSiteBytes, &parsed); err != nil {
			t.Fatalf("unmarshal site stats failed: %v", err)
		}
		// Should include gateway.example.com (160 PV), shop.example.com (80 PV), and www.gateway.example.com (managed 0 PV)
		if parsed.Summary.TotalReqs != 240 || parsed.ActiveSites != 2 || parsed.TotalSites < 3 {
			t.Fatalf("unexpected site stats summary for %s: %+v", p, parsed)
		}
		if parsed.Sites[0].Host != "gateway.example.com" || !parsed.Sites[0].Managed || parsed.Sites[0].TotalReqs != 160 {
			t.Fatalf("unexpected top site row: %+v", parsed.Sites[0])
		}
		if parsed.Sites[1].Host != "shop.example.com" || parsed.Sites[1].NormalReqs != 75 || parsed.Sites[1].UVCount != 22 {
			t.Fatalf("unexpected second site row: %+v", parsed.Sites[1])
		}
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
	wafsync.ResetSimulatorCounters()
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
			{"field": "host", "op": "eq", "value": "api.example.com"},
			{"field": "uri", "op": "prefix", "value": "/api/sms/send"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("save custom CC rule failed: %v", ccSaveResp)
	}

	ccSnap, _ := meta.BuildSyncPayload()

	// Other domain with same URI path must NOT match CR-CC-SMS
	for i := 0; i < 15; i++ {
		otherRes, _ := wafsync.Simulate(ccSnap, wafsync.SimulateRequest{
			ClientIP: "198.51.100.20",
			Host:     "other.example.com",
			Method:   "POST",
			URI:      "/api/sms/send",
		})
		if otherRes.Matched {
			t.Fatalf("expected non-matching host to pass without triggering domain CC rule: %+v", otherRes)
		}
	}

	// First 10 requests within window from 198.51.100.99 to api.example.com/api/sms/send MUST pass
	for i := 1; i <= 10; i++ {
		okRes, _ := wafsync.Simulate(ccSnap, wafsync.SimulateRequest{
			ClientIP: "198.51.100.99",
			Host:     "api.example.com",
			Method:   "POST",
			URI:      "/api/sms/send?phone=13800000000",
		})
		if okRes.Matched {
			t.Fatalf("expected request #%d (<=10 threshold) to be allowed, got: %+v", i, okRes)
		}
	}

	// 11th request exceeds 10 threshold -> MUST block with attack_type="cc" and auto-persist permanent IP blacklist
	hit11Res, hit11Ev := wafsync.Simulate(ccSnap, wafsync.SimulateRequest{
		ClientIP: "198.51.100.99",
		Host:     "api.example.com",
		Method:   "POST",
		URI:      "/api/sms/send?phone=13800000000",
	})
	if !hit11Res.Matched || hit11Res.RuleID != "CR-CC-SMS" || hit11Res.AttackType != "cc" {
		t.Fatalf("expected 11th request to trigger CR-CC-SMS CC block, got: %+v", hit11Res)
	}
	pusher.HandleModuleEvent(hit11Ev)

	// Subsequent request from 198.51.100.99 to ANY normal page must now hit IP-BLACKLIST
	afterBanSnap, _ := meta.BuildSyncPayload()
	afterBanRes, _ := wafsync.Simulate(afterBanSnap, wafsync.SimulateRequest{
		ClientIP: "198.51.100.99",
		Host:     "api.example.com",
		Method:   "GET",
		URI:      "/index.html",
	})
	if !afterBanRes.Matched || afterBanRes.RuleID != "IP-BLACKLIST" {
		t.Fatalf("expected auto-blacklisted IP 198.51.100.99 to hit IP-BLACKLIST, got: %+v", afterBanRes)
	}

	// 10. Test Built-in Web Vulnerability Engine Permanent vs Temporary IP Ban Policies
	curPol, _ := meta.GetGlobalPolicy()
	curPol.SQLiPermanentBan = true
	curPol.XSSPermanentBan = false
	curPol.XSSBanSec = 1200
	code, polSaveResp, _ := doJSON(t, ts, tok, http.MethodPut, "/api/v1/waf/policy", curPol)
	if code != http.StatusOK {
		t.Fatalf("save built-in engine ban policy failed: %v", polSaveResp)
	}

	engSnap, _ := meta.BuildSyncPayload()
	if !engSnap.SQLiPermanentBan || engSnap.XSSBanSec != 1200 {
		t.Fatalf("expected sync payload to include per-engine ban fields, got sqli_perm=%v xss_ban=%d",
			engSnap.SQLiPermanentBan, engSnap.XSSBanSec)
	}

	sqliHitRes, sqliHitEv := wafsync.Simulate(engSnap, wafsync.SimulateRequest{
		ClientIP: "203.0.113.150",
		Host:     "api.example.com",
		Method:   "GET",
		URI:      "/items?id=1' UNION SELECT 1,2--",
	})
	if !sqliHitRes.Matched || !sqliHitRes.PermanentBanned {
		t.Fatalf("expected SQLI-SEMANTIC permanent ban flag, got: %+v", sqliHitRes)
	}
	pusher.HandleModuleEvent(sqliHitEv)

	afterSQLiSnap, _ := meta.BuildSyncPayload()
	checkPermRes, _ := wafsync.Simulate(afterSQLiSnap, wafsync.SimulateRequest{
		ClientIP: "203.0.113.150",
		Host:     "api.example.com",
		Method:   "GET",
		URI:      "/",
	})
	if !checkPermRes.Matched || checkPermRes.RuleID != "IP-BLACKLIST" {
		t.Fatalf("expected SQLi attacker 203.0.113.150 to be permanently blacklisted, got: %+v", checkPermRes)
	}
}
