package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/certmgr"
	"btwaf/server/internal/model"
	"btwaf/server/internal/nginxmgr"
	"btwaf/server/internal/store"
	"btwaf/server/internal/wafsync"
)

type Server struct {
	cfg      *config.AppConfig
	meta     *store.MetaStore
	logs     *store.LogPipeline
	traffic  *store.TrafficStatsStore
	pusher   *wafsync.RulePusher
	nginxMgr *nginxmgr.Manager
	certMgr  *certmgr.CertManager
	webFS    fs.FS
}

func NewServer(
	cfg *config.AppConfig,
	meta *store.MetaStore,
	logs *store.LogPipeline,
	traffic *store.TrafficStatsStore,
	pusher *wafsync.RulePusher,
	nginxMgr *nginxmgr.Manager,
	certMgr *certmgr.CertManager,
	webFS fs.FS,
) *Server {
	return &Server{
		cfg:      cfg,
		meta:     meta,
		logs:     logs,
		traffic:  traffic,
		pusher:   pusher,
		nginxMgr: nginxMgr,
		certMgr:  certMgr,
		webFS:    webFS,
	}
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func decodeBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4*1024*1024)).Decode(dst)
}

func (s *Server) signToken(username string, exp int64) string {
	payload := fmt.Sprintf("%s|%d", username, exp)
	b64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, []byte(s.cfg.AuthSecret))
	mac.Write([]byte(b64))
	sig := hex.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig
}

func (s *Server) verifyToken(tok string) (string, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 2 {
		return "", false
	}
	mac := hmac.New(sha256.New, []byte(s.cfg.AuthSecret))
	mac.Write([]byte(parts[0]))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	fields := strings.Split(string(raw), "|")
	if len(fields) != 2 {
		return "", false
	}
	exp, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	return fields[0], true
}

func (s *Server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		authHdr := r.Header.Get("Authorization")
		if strings.HasPrefix(authHdr, "Bearer ") {
			tok = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		}
		if tok == "" {
			tok = r.URL.Query().Get("token")
		}
		user, ok := s.verifyToken(tok)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "未登录或会话已过期")
			return
		}
		r.Header.Set("X-Admin-User", user)
		next(w, r)
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Auth & First-Time Initialization endpoints
	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/password", s.authMiddleware(s.handleChangePassword))

	// Dashboard & SSE Real-time Event Stream
	mux.HandleFunc("GET /api/v1/dashboard/overview", s.authMiddleware(s.handleDashboardOverview))
	mux.HandleFunc("GET /api/v1/events/stream", s.authMiddleware(s.handleEventStream))

	// WAF Policies, Rules, Lists, Exemptions & Bans
	mux.HandleFunc("GET /api/v1/waf/policy", s.authMiddleware(s.handleGetPolicy))
	mux.HandleFunc("PUT /api/v1/waf/policy", s.authMiddleware(s.handleSavePolicy))
	mux.HandleFunc("POST /api/v1/waf/sync", s.authMiddleware(s.handleForceSync))

	mux.HandleFunc("GET /api/v1/waf/ip-rules", s.authMiddleware(s.handleListIPRules))
	mux.HandleFunc("POST /api/v1/waf/ip-rules", s.authMiddleware(s.handleAddIPRule))
	mux.HandleFunc("DELETE /api/v1/waf/ip-rules/{id}", s.authMiddleware(s.handleDeleteIPRule))

	mux.HandleFunc("GET /api/v1/waf/dynamic-bans", s.authMiddleware(s.handleListDynamicBans))
	mux.HandleFunc("POST /api/v1/waf/dynamic-bans", s.authMiddleware(s.handleBanIP))
	mux.HandleFunc("POST /api/v1/waf/dynamic-bans/unban", s.authMiddleware(s.handleUnbanIP))

	mux.HandleFunc("GET /api/v1/waf/exemptions", s.authMiddleware(s.handleListExemptions))
	mux.HandleFunc("POST /api/v1/waf/exemptions", s.authMiddleware(s.handleAddExemption))
	mux.HandleFunc("DELETE /api/v1/waf/exemptions/{id}", s.authMiddleware(s.handleDeleteExemption))

	mux.HandleFunc("GET /api/v1/waf/custom-rules", s.authMiddleware(s.handleListCustomRules))
	mux.HandleFunc("POST /api/v1/waf/custom-rules", s.authMiddleware(s.handleSaveCustomRule))
	mux.HandleFunc("DELETE /api/v1/waf/custom-rules/{id}", s.authMiddleware(s.handleDeleteCustomRule))

	mux.HandleFunc("POST /api/v1/waf/site-override", s.authMiddleware(s.handleSaveSiteOverride))

	// Nginx Sites, Config Editor & Atomic Snapshots
	mux.HandleFunc("GET /api/v1/nginx/status", s.authMiddleware(s.handleNginxStatus))
	mux.HandleFunc("POST /api/v1/nginx/test", s.authMiddleware(s.handleNginxTest))
	mux.HandleFunc("POST /api/v1/nginx/reload", s.authMiddleware(s.handleNginxReload))

	mux.HandleFunc("GET /api/v1/nginx/sites", s.authMiddleware(s.handleListSites))
	mux.HandleFunc("POST /api/v1/nginx/sites", s.authMiddleware(s.handleSaveSite))
	mux.HandleFunc("POST /api/v1/nginx/sites/preview", s.authMiddleware(s.handlePreviewSite))
	mux.HandleFunc("DELETE /api/v1/nginx/sites/{id}", s.authMiddleware(s.handleDeleteSite))

	mux.HandleFunc("GET /api/v1/nginx/files", s.authMiddleware(s.handleListNginxFiles))
	mux.HandleFunc("GET /api/v1/nginx/file-content", s.authMiddleware(s.handleReadNginxFile))
	mux.HandleFunc("PUT /api/v1/nginx/file-content", s.authMiddleware(s.handleSaveNginxFile))

	mux.HandleFunc("GET /api/v1/nginx/snapshots", s.authMiddleware(s.handleListSnapshots))
	mux.HandleFunc("POST /api/v1/nginx/snapshots/rollback", s.authMiddleware(s.handleRollbackSnapshot))

	// Attack Audit Logs & Access Traffic Statistics
	mux.HandleFunc("GET /api/v1/logs", s.authMiddleware(s.handleQueryLogs))
	mux.HandleFunc("GET /api/v1/stats/traffic", s.authMiddleware(s.handleTrafficStats))
	mux.HandleFunc("GET /api/v1/stats/sites", s.authMiddleware(s.handleSiteTrafficStats))

	// SSL Certificates & Optional Auto-Renewal
	mux.HandleFunc("GET /api/v1/certs", s.authMiddleware(s.handleListCerts))
	mux.HandleFunc("POST /api/v1/certs/upload", s.authMiddleware(s.handleUploadCert))
	mux.HandleFunc("POST /api/v1/certs/self-signed", s.authMiddleware(s.handleSelfSignedCert))
	mux.HandleFunc("POST /api/v1/certs/acme-issue", s.authMiddleware(s.handleACMEIssue))
	mux.HandleFunc("POST /api/v1/certs/renew-check", s.authMiddleware(s.handleRenewCheck))
	mux.HandleFunc("DELETE /api/v1/certs/{id}", s.authMiddleware(s.handleDeleteCert))

	// System Settings (MySQL Database, Log Storage Driver & Optional ACME Scheduler Toggle)
	mux.HandleFunc("GET /api/v1/settings", s.authMiddleware(s.handleGetSettings))
	mux.HandleFunc("PUT /api/v1/settings", s.authMiddleware(s.handleSaveSettings))
	mux.HandleFunc("POST /api/v1/settings/test-mysql", s.authMiddleware(s.handleTestMySQL))

	// Embedded SPA Static Frontend Fallback
	mux.HandleFunc("/", s.handleSPA)

	return s.corsMiddleware(mux)
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if s.webFS == nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("BT-WAF Control Plane API is running."))
		return
	}
	cleanPath := strings.TrimPrefix(r.URL.Path, "/")
	if cleanPath == "" {
		cleanPath = "index.html"
	}
	if _, err := fs.Stat(s.webFS, cleanPath); err != nil {
		// SPA history mode fallback
		raw, err2 := fs.ReadFile(s.webFS, "index.html")
		if err2 != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(raw)
		return
	}
	http.FileServer(http.FS(s.webFS)).ServeHTTP(w, r)
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized": s.meta.HasAdminUser(),
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if s.meta.HasAdminUser() {
		writeErr(w, http.StatusForbidden, "系统已完成管理员初始化，请直接登录")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	user := strings.TrimSpace(req.Username)
	if err := s.meta.InitFirstAdmin(user, req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tok := s.signToken(user, time.Now().Add(24*time.Hour).Unix())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"token":    tok,
		"username": user,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if !s.meta.VerifyAdmin(req.Username, req.Password) {
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	tok := s.signToken(req.Username, time.Now().Add(24*time.Hour).Unix())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"token":    tok,
		"username": req.Username,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	user := r.Header.Get("X-Admin-User")
	if !s.meta.VerifyAdmin(user, req.OldPassword) {
		writeErr(w, http.StatusBadRequest, "原密码不正确")
		return
	}
	if err := s.meta.UpdateAdminPassword(user, req.NewPassword); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDashboardOverview(w http.ResponseWriter, r *http.Request) {
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 || hours > 168 {
		hours = 6
	}

	if s.pusher != nil {
		s.pusher.RefreshStatsIfStale(500 * time.Millisecond)
	}

	logTodayReq, todayBlk, todayMon, attackQPS, series, breakdown, topIPs, topHosts := s.logs.GetDashboardMetrics(hours)
	modStats := s.pusher.GetLiveStats()

	todayReq := logTodayReq
	if s.traffic != nil {
		if todaySum, err := s.traffic.TodaySummary(); err == nil {
			if todaySum.TotalReqs > 0 || logTodayReq == 0 {
				todayReq = todaySum.TotalReqs
			}
			if todaySum.BlockedReqs > todayBlk {
				todayBlk = todaySum.BlockedReqs
			}
			if todaySum.MonitoredReqs > todayMon {
				todayMon = todaySum.MonitoredReqs
			}
		}
	}

	curQPS := attackQPS
	if s.pusher != nil {
		if liveQPS := s.pusher.GetCurrentQPS(); liveQPS > curQPS {
			curQPS = liveQPS
		}
	}

	sites, _ := s.meta.ListManagedSites()

	ov := model.DashboardOverview{
		CurrentQPS:        curQPS,
		TodayRequests:     todayReq,
		TodayBlocked:      todayBlk,
		TodayMonitored:    todayMon,
		ActiveBansCount:   len(modStats.ActiveDynamicBans),
		ManagedSitesCount: len(sites),
		DatabaseDriver:    s.meta.Dialect(),
		LogDriver:         s.logs.DriverName(),
		CertAutoRenewOn:   s.certMgr.IsRunning(),
		ModuleStats:       modStats,
		TrendSeries:       series,
		AttackBreakdown:   breakdown,
		TopAttackIPs:      topIPs,
		TopAttackedHosts:  topHosts,
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	sub := s.logs.Subscribe()
	defer s.logs.Unsubscribe(sub)

	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"ok\":true}\n\n")
	flusher.Flush()

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case ev, ok := <-sub:
			if !ok {
				return
			}
			raw, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "event: attack\ndata: %s\n\n", string(raw))
			flusher.Flush()
		}
	}
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"database":               snap.Database,
		"active_db_driver":       s.meta.Dialect(),
		"nginx":                  snap.Nginx,
		"log_storage":            snap.LogStorage,
		"active_log_driver":      s.logs.DriverName(),
		"cert_auto_renew":        snap.CertAutoRenew,
		"cert_scheduler_running": s.certMgr.IsRunning(),
	})
}

func (s *Server) handleTestMySQL(w http.ResponseWriter, r *http.Request) {
	var mcfg config.MySQLConfig
	if err := decodeBody(r, &mcfg); err != nil {
		writeErr(w, http.StatusBadRequest, "MySQL 参数格式无效")
		return
	}
	ver, err := store.TestMySQLConnection(mcfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"version": ver,
		"message": fmt.Sprintf("MySQL 连接成功 (Server: %s, 库: %s)", ver, mcfg.Database),
	})
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Database      *config.DatabaseConfig     `json:"database"`
		Nginx         config.NginxConfig         `json:"nginx"`
		LogStorage    config.LogStorageConfig    `json:"log_storage"`
		CertAutoRenew config.CertAutoRenewConfig `json:"cert_auto_renew"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "参数解析失败")
		return
	}

	snap := s.cfg.Snapshot()
	effectiveDB := snap.Database
	if req.Database != nil {
		effectiveDB = *req.Database
		if effectiveDB.Driver != "mysql" && effectiveDB.Driver != "sqlite" {
			effectiveDB.Driver = "sqlite"
		}
		if effectiveDB.Driver != s.meta.Dialect() || effectiveDB.Driver == "mysql" {
			if err := s.meta.SwitchDatabase(effectiveDB, snap.DataDir); err != nil {
				writeErr(w, http.StatusBadRequest, "切换主数据库失败: "+err.Error())
				return
			}
			if s.traffic != nil {
				if err := s.traffic.SwitchDatabase(effectiveDB, snap.DataDir); err != nil {
					writeErr(w, http.StatusBadRequest, "切换访问统计库失败: "+err.Error())
					return
				}
			}
		}
	}

	// Validate & hot-switch log storage driver if specified
	if req.LogStorage.Driver != "" {
		if err := s.logs.SwitchDriver(req.LogStorage, effectiveDB.MySQL); err != nil {
			writeErr(w, http.StatusBadRequest, "切换日志存储引擎失败: "+err.Error())
			return
		}
	}

	err := s.cfg.Update(func(c *config.AppConfig) {
		if req.Database != nil {
			c.Database = effectiveDB
		}
		if req.Nginx.BinaryPath != "" {
			c.Nginx.BinaryPath = req.Nginx.BinaryPath
		}
		if req.Nginx.MainConfPath != "" {
			c.Nginx.MainConfPath = req.Nginx.MainConfPath
		}
		if req.Nginx.AdminAPIURL != "" {
			c.Nginx.AdminAPIURL = req.Nginx.AdminAPIURL
		}
		if req.Nginx.AdminToken != "" {
			c.Nginx.AdminToken = req.Nginx.AdminToken
		}
		if req.Nginx.LogListenAddr != "" {
			c.Nginx.LogListenAddr = req.Nginx.LogListenAddr
		}
		c.LogStorage = req.LogStorage
		c.CertAutoRenew = req.CertAutoRenew
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Apply optional certificate auto-renewal scheduler toggle dynamically
	s.certMgr.ApplyConfig(req.CertAutoRenew.Enabled)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                     true,
		"active_db_driver":       s.meta.Dialect(),
		"active_log_driver":      s.logs.DriverName(),
		"cert_scheduler_running": s.certMgr.IsRunning(),
	})
}

func (s *Server) handleTrafficStats(w http.ResponseWriter, r *http.Request) {
	if s.traffic == nil {
		writeErr(w, http.StatusInternalServerError, "traffic statistics store not initialized")
		return
	}
	if s.pusher != nil {
		s.pusher.RefreshStatsIfStale(500 * time.Millisecond)
	}
	q := r.URL.Query()
	report, err := s.traffic.QueryReport(model.TrafficStatsQuery{
		Period:      q.Get("period"),
		StartDate:   q.Get("start_date"),
		EndDate:     q.Get("end_date"),
		Granularity: q.Get("granularity"),
		Host:        q.Get("host"),
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleSiteTrafficStats(w http.ResponseWriter, r *http.Request) {
	if s.traffic == nil {
		writeErr(w, http.StatusInternalServerError, "traffic statistics store not initialized")
		return
	}
	if s.pusher != nil {
		s.pusher.RefreshStatsIfStale(500 * time.Millisecond)
	}

	globalMode := "block"
	if pol, err := s.meta.GetGlobalPolicy(); err == nil && pol.GlobalMode != "" {
		globalMode = pol.GlobalMode
	}

	overrideMap := make(map[string]string)
	if ovs, err := s.meta.ListSiteWafOverrides(); err == nil {
		for _, ov := range ovs {
			overrideMap[strings.ToLower(strings.TrimSpace(ov.Host))] = ov.Mode
		}
	}

	known := make(map[string]model.SiteTrafficStatItem)
	if s.nginxMgr != nil {
		for _, ds := range s.nginxMgr.DiscoverExistingSites() {
			for _, dom := range ds.ServerNames {
				clean := strings.ToLower(strings.TrimSpace(dom))
				if clean == "" || clean == "_" || strings.Contains(clean, "*") {
					continue
				}
				mode := ds.WafMode
				if ovMode, ok := overrideMap[clean]; ok && ovMode != "" {
					mode = ovMode
				}
				if mode == "" || mode == "inherit" {
					mode = globalMode
				}
				known[clean] = model.SiteTrafficStatItem{
					Host:     clean,
					SiteName: clean,
					Managed:  false,
					WafMode:  mode,
				}
			}
		}
	}

	if managed, err := s.meta.ListManagedSites(); err == nil {
		for _, ms := range managed {
			mode := ms.WafMode
			if mode == "" || mode == "inherit" {
				mode = globalMode
			}
			for _, dom := range ms.Domains {
				clean := strings.ToLower(strings.TrimSpace(dom))
				if clean == "" || clean == "_" || strings.Contains(clean, "*") {
					continue
				}
				if ovMode, ok := overrideMap[clean]; ok && ovMode != "" {
					mode = ovMode
				}
				known[clean] = model.SiteTrafficStatItem{
					Host:     clean,
					SiteName: ms.Name,
					Managed:  true,
					WafMode:  mode,
				}
			}
		}
	}

	q := r.URL.Query()
	report, err := s.traffic.QuerySiteReport(model.TrafficStatsQuery{
		Period:    q.Get("period"),
		StartDate: q.Get("start_date"),
		EndDate:   q.Get("end_date"),
	}, known)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}
