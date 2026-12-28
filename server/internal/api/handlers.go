package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"btwaf/server/internal/model"
	"btwaf/server/internal/store"
	"btwaf/server/internal/wafsync"
)

// --- WAF Policy & Rules Handlers ---

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	pol, err := s.meta.GetGlobalPolicy()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleSavePolicy(w http.ResponseWriter, r *http.Request) {
	var pol model.WafGlobalPolicy
	if err := decodeBody(r, &pol); err != nil {
		writeErr(w, http.StatusBadRequest, "参数解析失败")
		return
	}
	saved, err := s.meta.SaveGlobalPolicy(pol)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	syncErr := s.pusher.SyncNow()
	resp := map[string]any{"ok": true, "policy": saved}
	if syncErr != nil {
		resp["sync_warning"] = "配置已持久化，但 Nginx 模块热同步暂未连接: " + syncErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleForceSync(w http.ResponseWriter, r *http.Request) {
	err := s.pusher.SyncNow()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      false,
			"warning": "规则已就绪，待 Nginx 动态模块上线后将自动同步 (" + err.Error() + ")",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	var req wafsync.SimulateRequest
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求参数无效")
		return
	}
	repeat := req.RepeatCount
	if repeat <= 0 {
		repeat = 1
	}
	if repeat > 200 {
		repeat = 200
	}

	snap, err := s.meta.BuildSyncPayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var lastRes wafsync.SimulateResponse
	var firstHitRes *wafsync.SimulateResponse
	var totalReqs, blkReqs, monReqs, s2Reqs, s4Reqs int64

	for i := 0; i < repeat; i++ {
		dynBans := s.pusher.GetLiveStats().ActiveDynamicBans
		simRes, ev := wafsync.SimulateWithBans(snap, req, dynBans)
		lastRes = simRes

		if simRes.Matched && firstHitRes == nil {
			copied := simRes
			firstHitRes = &copied
		}

		if req.RecordToDB {
			totalReqs++
			if simRes.Matched {
				s.logs.Ingest(ev)
			}
			if simRes.Matched && simRes.Action == "block" {
				blkReqs++
				s4Reqs++
				if simRes.AutoBannedSec > 0 || simRes.PermanentBanned {
					ttl := simRes.AutoBannedSec
					if ttl <= 0 {
						ttl = 3600
					}
					if simRes.PermanentBanned {
						ttl = 86400 * 365
					}
					clientIP := req.ClientIP
					if clientIP == "" {
						clientIP = ev.ClientIP
					}
					_ = s.pusher.BanIP(clientIP, ttl, simRes.RuleID)
				}
				if simRes.PermanentBanned {
					s.pusher.HandleModuleEvent(ev)
					if nextSnap, err := s.meta.BuildSyncPayload(); err == nil {
						snap = nextSnap
					}
				}
			} else {
				if simRes.Matched {
					monReqs++
				}
				s2Reqs++
			}
		}
	}

	if req.RecordToDB && s.traffic != nil && totalReqs > 0 {
		s.traffic.RecordDelta(store.TrafficDelta{
			Timestamp:     time.Now().Unix(),
			Host:          req.Host,
			TotalReqs:     totalReqs,
			BlockedReqs:   blkReqs,
			MonitoredReqs: monReqs,
			UVDelta:       1,
			BytesSent:     totalReqs * 4096,
			Status2xx:     s2Reqs,
			Status4xx:     s4Reqs,
		})
	}

	finalRes := lastRes
	if firstHitRes != nil {
		finalRes = *firstHitRes
	}
	finalRes.BurstTested = repeat
	writeJSON(w, http.StatusOK, finalRes)
}

func (s *Server) handleListIPRules(w http.ResponseWriter, r *http.Request) {
	listType := r.URL.Query().Get("type")
	items, err := s.meta.ListIPRules(listType)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleAddIPRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDR     string `json:"cidr"`
		ListType string `json:"list_type"`
		Remark   string `json:"remark"`
		TTLSec   int64  `json:"ttl_sec"`
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.CIDR) == "" {
		writeErr(w, http.StatusBadRequest, "请填写有效的 IP 或 CIDR 网段")
		return
	}
	if req.ListType != "white" && req.ListType != "black" {
		req.ListType = "black"
	}
	var exp int64
	if req.TTLSec > 0 {
		exp = time.Now().Unix() + req.TTLSec
	}
	err := s.meta.AddIPRule(model.IPRule{
		CIDR:      strings.TrimSpace(req.CIDR),
		ListType:  req.ListType,
		Remark:    req.Remark,
		ExpiresAt: exp,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteIPRule(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.meta.DeleteIPRule(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListDynamicBans(w http.ResponseWriter, r *http.Request) {
	_ = s.pusher.RefreshStats()
	st := s.pusher.GetLiveStats()
	writeJSON(w, http.StatusOK, st.ActiveDynamicBans)
}

func (s *Server) handleBanIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP     string `json:"ip"`
		TTLSec int    `json:"ttl_sec"`
		Reason string `json:"reason"`
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.IP) == "" {
		writeErr(w, http.StatusBadRequest, "IP 地址不能为空")
		return
	}
	if err := s.pusher.BanIP(strings.TrimSpace(req.IP), req.TTLSec, req.Reason); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUnbanIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.IP) == "" {
		writeErr(w, http.StatusBadRequest, "IP 地址不能为空")
		return
	}
	if err := s.pusher.UnbanIP(strings.TrimSpace(req.IP)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListExemptions(w http.ResponseWriter, r *http.Request) {
	items, err := s.meta.ListExemptions()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleAddExemption(w http.ResponseWriter, r *http.Request) {
	var ex model.RuleExemption
	if err := decodeBody(r, &ex); err != nil || strings.TrimSpace(ex.URI) == "" || strings.TrimSpace(ex.RuleID) == "" {
		writeErr(w, http.StatusBadRequest, "URI 路径与规则 ID 不能为空")
		return
	}
	// Strip query string when creating false-positive exemption from full request URI
	if qIdx := strings.Index(ex.URI, "?"); qIdx > 0 {
		ex.URI = ex.URI[:qIdx]
	}
	if err := s.meta.AddExemption(ex); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteExemption(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.meta.DeleteExemption(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListCustomRules(w http.ResponseWriter, r *http.Request) {
	items, err := s.meta.ListCustomRules()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleSaveCustomRule(w http.ResponseWriter, r *http.Request) {
	var cr model.CustomRule
	if err := decodeBody(r, &cr); err != nil {
		writeErr(w, http.StatusBadRequest, "规则格式错误")
		return
	}
	if strings.TrimSpace(cr.ID) == "" {
		cr.ID = fmt.Sprintf("CR-%d", time.Now().Unix()%100000)
	}
	if strings.TrimSpace(cr.Name) == "" {
		writeErr(w, http.StatusBadRequest, "规则名称不能为空")
		return
	}
	if len(cr.Conditions) == 0 {
		writeErr(w, http.StatusBadRequest, "至少需要配置 1 个匹配条件")
		return
	}
	switch cr.Action {
	case "allow", "monitor", "block", "rate_limit":
	default:
		cr.Action = "block"
	}
	if cr.BanSec < 0 {
		cr.BanSec = 0
	}
	if cr.Action == "rate_limit" {
		if cr.RateWindowSec <= 0 {
			cr.RateWindowSec = 1
		}
		if cr.RateThreshold <= 0 {
			cr.RateThreshold = 10
		}
	}
	if err := s.meta.SaveCustomRule(cr); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	wafsync.ResetSimulatorCounters()
	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": cr.ID})
}

func (s *Server) handleDeleteCustomRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.meta.DeleteCustomRule(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSaveSiteOverride(w http.ResponseWriter, r *http.Request) {
	var ov model.SiteWafOverride
	if err := decodeBody(r, &ov); err != nil || strings.TrimSpace(ov.Host) == "" {
		writeErr(w, http.StatusBadRequest, "域名不能为空")
		return
	}
	if err := s.meta.SaveSiteWafOverride(ov); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Nginx Sites, Raw Editor & Snapshots Handlers ---

func (s *Server) handleNginxStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.nginxMgr.GetStatus())
}

func (s *Server) handleNginxTest(w http.ResponseWriter, r *http.Request) {
	ok, output := s.nginxMgr.TestConfig()
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "output": output})
}

func (s *Server) handleNginxReload(w http.ResponseWriter, r *http.Request) {
	msg, err := s.nginxMgr.Reload()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request) {
	managed, err := s.meta.ListManagedSites()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	discovered := s.nginxMgr.DiscoverExistingSites()
	overrides, _ := s.meta.ListSiteWafOverrides()

	writeJSON(w, http.StatusOK, map[string]any{
		"managed_sites":    managed,
		"discovered_sites": discovered,
		"waf_overrides":    overrides,
	})
}

func (s *Server) handlePreviewSite(w http.ResponseWriter, r *http.Request) {
	var site model.ManagedSite
	if err := decodeBody(r, &site); err != nil {
		writeErr(w, http.StatusBadRequest, "站点参数格式错误")
		return
	}
	site.Normalize()
	confText := s.nginxMgr.PreviewSiteConf(site)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"content": confText,
	})
}

func (s *Server) handleSaveSite(w http.ResponseWriter, r *http.Request) {
	var site model.ManagedSite
	if err := decodeBody(r, &site); err != nil {
		writeErr(w, http.StatusBadRequest, "站点配置格式错误")
		return
	}
	if strings.TrimSpace(site.Name) == "" {
		writeErr(w, http.StatusBadRequest, "站点名称不能为空")
		return
	}
	if len(site.Domains) == 0 {
		writeErr(w, http.StatusBadRequest, "请至少填写一个域名")
		return
	}
	site.Normalize()

	isNew := site.ID == 0
	var prevSite model.ManagedSite
	if !isNew {
		prevSite, _ = s.meta.GetManagedSite(site.ID)
	}

	saved, err := s.meta.SaveManagedSite(site)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "保存站点失败: "+err.Error())
		return
	}

	msg, reloadErr := s.nginxMgr.SyncManagedSitesAndReload("保存托管站点 " + saved.Name)
	if reloadErr != nil {
		// Revert DB record as well so DB and Nginx config files remain 100% consistent
		if isNew {
			_ = s.meta.DeleteManagedSite(saved.ID)
		} else if prevSite.ID > 0 {
			_, _ = s.meta.SaveManagedSite(prevSite)
		}
		writeErr(w, http.StatusBadRequest, reloadErr.Error())
		return
	}

	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"site":    saved,
		"message": msg,
	})
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	site, err := s.meta.GetManagedSite(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "站点不存在")
		return
	}
	if err := s.meta.DeleteManagedSite(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	msg, reloadErr := s.nginxMgr.SyncManagedSitesAndReload("删除托管站点 " + site.Name)
	if reloadErr != nil {
		writeErr(w, http.StatusBadRequest, reloadErr.Error())
		return
	}
	_ = s.pusher.SyncNow()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *Server) handleListNginxFiles(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.nginxMgr.ListConfigFiles())
}

func (s *Server) handleReadNginxFile(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	content, err := s.nginxMgr.ReadConfigFile(p)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": p, "content": content})
}

func (s *Server) handleSaveNginxFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	msg, err := s.nginxMgr.SaveRawConfigFile(req.Path, req.Content)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	snaps, err := s.nginxMgr.ListSnapshots()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snaps)
}

func (s *Server) handleRollbackSnapshot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeBody(r, &req); err != nil || req.ID == "" {
		writeErr(w, http.StatusBadRequest, "缺少快照 ID")
		return
	}
	msg, err := s.nginxMgr.RollbackToSnapshot(req.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

// --- Attack Audit Logs Handler ---

func (s *Server) handleQueryLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	startTS, _ := strconv.ParseInt(q.Get("start_time"), 10, 64)
	endTS, _ := strconv.ParseInt(q.Get("end_time"), 10, 64)

	filter := model.LogQueryFilter{
		StartTime:  startTS,
		EndTime:    endTS,
		ClientIP:   strings.TrimSpace(q.Get("client_ip")),
		Host:       strings.TrimSpace(q.Get("host")),
		AttackType: strings.TrimSpace(q.Get("attack_type")),
		Action:     strings.TrimSpace(q.Get("action")),
		RuleID:     strings.TrimSpace(q.Get("rule_id")),
		Keyword:    strings.TrimSpace(q.Get("keyword")),
		Page:       page,
		PageSize:   pageSize,
	}

	items, total, err := s.logs.QueryLogs(filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"total":  total,
		"driver": s.logs.DriverName(),
	})
}

// --- SSL Certificates & Optional Auto-Renewal Handlers ---

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	certs, err := s.meta.ListCertificates()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	snap := s.cfg.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"items":             certs,
		"auto_renew_config": snap.CertAutoRenew,
		"scheduler_running": s.certMgr.IsRunning(),
	})
}

func (s *Server) handleUploadCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		CertPEM   string `json:"cert_pem"`
		KeyPEM    string `json:"key_pem"`
		AutoRenew bool   `json:"auto_renew"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	cert, err := s.certMgr.UploadManualCertificate(req.Name, req.CertPEM, req.KeyPEM, req.AutoRenew)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cert": cert})
}

func (s *Server) handleSelfSignedCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string   `json:"name"`
		Domains []string `json:"domains"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	cert, err := s.certMgr.GenerateSelfSignedCertificate(req.Name, req.Domains)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cert": cert})
}

func (s *Server) handleACMEIssue(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      int64    `json:"id"`
		Name    string   `json:"name"`
		Domains []string `json:"domains"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	cert, err := s.certMgr.IssueOrRenewACME(req.ID, req.Name, req.Domains)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cert": cert})
}

func (s *Server) handleRenewCheck(w http.ResponseWriter, r *http.Request) {
	renewed := s.certMgr.CheckAndRenewDueCertificates()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "renewed_count": renewed})
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.meta.DeleteCertificate(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
