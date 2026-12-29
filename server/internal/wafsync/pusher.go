package wafsync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"
	"btwaf/server/internal/store"
)

type trafficCheckpoint struct {
	TotalRequests int64                          `json:"total_requests"`
	SiteTraffic   map[string]model.SiteTrafficRaw `json:"site_traffic"`
}

// RulePusher synchronizes WAF policy snapshots into Nginx shared memory without reloading Nginx,
// polls live module counters, and manages dynamic IP bans.
type RulePusher struct {
	cfg            *config.AppConfig
	meta           *store.MetaStore
	pipeline       *store.LogPipeline
	traffic        *store.TrafficStatsStore
	client         *http.Client
	checkpointPath string

	refreshMu sync.Mutex

	mu               sync.RWMutex
	lastStats        model.ModuleLiveStats
	lastRefreshAt    time.Time
	liveQPS          int64
	checkpointLoaded bool
	prevTotalReqs    int64
	prevSiteTraffic  map[string]model.SiteTrafficRaw
	pendingBans      map[string]model.DynamicBanEntry
	permBanSeen      map[string]int64
	stopCh           chan struct{}
	wg               sync.WaitGroup
}

func NewRulePusher(cfg *config.AppConfig, meta *store.MetaStore, pipeline *store.LogPipeline, traffic *store.TrafficStatsStore) *RulePusher {
	dataDir := cfg.Snapshot().DataDir
	cpPath := filepath.Join(dataDir, "traffic_checkpoint.json")

	p := &RulePusher{
		cfg:             cfg,
		meta:            meta,
		pipeline:        pipeline,
		traffic:         traffic,
		client:          &http.Client{Timeout: 3 * time.Second},
		checkpointPath:  cpPath,
		prevSiteTraffic: make(map[string]model.SiteTrafficRaw),
		pendingBans:     make(map[string]model.DynamicBanEntry),
		permBanSeen:     make(map[string]int64),
		stopCh:          make(chan struct{}),
	}
	p.loadCheckpoint()
	return p
}

func (p *RulePusher) loadCheckpoint() {
	raw, err := os.ReadFile(p.checkpointPath)
	if err != nil || len(raw) == 0 {
		return
	}
	var cp trafficCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return
	}
	p.prevTotalReqs = cp.TotalRequests
	if cp.SiteTraffic != nil {
		p.prevSiteTraffic = cp.SiteTraffic
	}
	p.checkpointLoaded = true
}

func (p *RulePusher) saveCheckpointLocked() {
	if p.checkpointPath == "" {
		return
	}
	cp := trafficCheckpoint{
		TotalRequests: p.prevTotalReqs,
		SiteTraffic:   p.prevSiteTraffic,
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p.checkpointPath), 0755)
	tmp := p.checkpointPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0644); err == nil {
		_ = os.Rename(tmp, p.checkpointPath)
	}
}

func (p *RulePusher) Start() {
	_ = p.SyncNow()
	_ = p.RefreshStats()
	p.wg.Add(1)
	go p.pollLoop()
}

func (p *RulePusher) Stop() {
	close(p.stopCh)
	p.wg.Wait()
}

func (p *RulePusher) adminEndpoint(path string) (string, string) {
	snap := p.cfg.Snapshot()
	base := strings.TrimRight(snap.Nginx.AdminAPIURL, "/")
	return base + path, snap.Nginx.AdminToken
}

func (p *RulePusher) doAdminReq(method, suffix string, body any) ([]byte, error) {
	u, token := p.adminEndpoint(suffix)
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, u, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-BTWAF-Token", token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("module admin HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// SyncNow pushes the latest policy snapshot into Nginx shared memory (<5ms, zero reload).
func (p *RulePusher) SyncNow() error {
	payload, err := p.meta.BuildSyncPayload()
	if err != nil {
		return err
	}
	_, err = p.doAdminReq(http.MethodPost, "/sync", payload)
	p.mu.Lock()
	if err != nil {
		p.lastStats.Connected = false
		p.lastStats.LastSyncError = err.Error()
	} else {
		p.lastStats.Connected = true
		p.lastStats.LastSyncError = ""
		p.lastStats.RuleVersion = uint64(payload.Version)
	}
	p.mu.Unlock()
	return err
}

func (p *RulePusher) BanIP(ip string, ttlSec int, reason string) error {
	if ttlSec <= 0 {
		ttlSec = 1800
	}
	if reason == "" {
		reason = "MANUAL-BAN"
	}
	_, err := p.doAdminReq(http.MethodPost, "/ban", map[string]any{
		"ip":      ip,
		"ttl_sec": ttlSec,
		"reason":  reason,
	})
	if err != nil {
		// Cache pending ban locally until Nginx dynamic module connects
		p.mu.Lock()
		p.pendingBans[ip] = model.DynamicBanEntry{
			IP:       ip,
			ExpireAt: time.Now().Unix() + int64(ttlSec),
			Hits:     1,
			Reason:   reason,
		}
		p.mu.Unlock()
		return nil
	}
	_ = p.RefreshStats()
	return nil
}

func (p *RulePusher) UnbanIP(ip string) error {
	ip = strings.TrimSpace(ip)
	prefix := ip + "|"
	p.mu.Lock()
	delete(p.pendingBans, ip)
	for k := range p.permBanSeen {
		if k == ip || strings.HasPrefix(k, prefix) {
			delete(p.permBanSeen, k)
		}
	}
	p.mu.Unlock()

	_, err := p.doAdminReq(http.MethodPost, "/unban", map[string]any{"ip": ip})
	if err != nil {
		return nil
	}
	_ = p.RefreshStats()
	return nil
}

func (p *RulePusher) markBanCooldown(key string, now int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now-p.permBanSeen[key] < 30 {
		return false
	}
	if len(p.permBanSeen) > 4096 {
		p.permBanSeen = make(map[string]int64)
	}
	p.permBanSeen[key] = now
	return true
}

func (p *RulePusher) enforceEventBan(ip, ruleID, remark string, perm bool, banSec int) {
	if perm {
		_ = p.BanIP(ip, 86400*365, ruleID)
		if err := p.meta.AddIPRule(model.IPRule{
			CIDR:      ip,
			ListType:  "black",
			Remark:    remark,
			ExpiresAt: 0,
		}); err == nil {
			_ = p.SyncNow()
		}
	} else if banSec > 0 {
		_ = p.BanIP(ip, banSec, ruleID)
	}
}

// HandleModuleEvent synchronizes monitor-mode traffic counters and enforces temporary / permanent
// IP blacklisting when Nginx reports a block hit on a built-in engine or custom rule.
func (p *RulePusher) HandleModuleEvent(ev model.AttackLogEvent) {
	if ev.Action == "monitor" && p.traffic != nil {
		hits := ev.HitCount
		if hits <= 0 {
			hits = 1
		}
		p.traffic.RecordMonitoredHit(ev.Timestamp, ev.Host, hits)
		return
	}
	if ev.Action != "block" || ev.ClientIP == "" || ev.RuleID == "" {
		return
	}
	ip := strings.TrimSpace(ev.ClientIP)
	now := time.Now().Unix()
	key := ip + "|" + ev.RuleID

	// 1. Check Built-in Web Vulnerability Engines & Global CC Policy
	if pol, err := p.meta.GetGlobalPolicy(); err == nil {
		var isBuiltIn, perm bool
		var banSec int
		switch ev.RuleID {
		case "SQLI-SEMANTIC":
			isBuiltIn, perm, banSec = true, pol.SQLiPermanentBan, pol.SQLiBanSec
		case "XSS-SEMANTIC":
			isBuiltIn, perm, banSec = true, pol.XSSPermanentBan, pol.XSSBanSec
		case "RCE-CMD":
			isBuiltIn, perm, banSec = true, pol.RCEPermanentBan, pol.RCEBanSec
		case "PATH-TRAVERSAL":
			isBuiltIn, perm, banSec = true, pol.TraversalPermanentBan, pol.TraversalBanSec
		case "SENSITIVE-FILE":
			isBuiltIn, perm, banSec = true, pol.SensitivePermanentBan, pol.SensitiveBanSec
		case "SCANNER-UA":
			isBuiltIn, perm, banSec = true, pol.ScannerPermanentBan, pol.ScannerBanSec
		case "UPLOAD-EXT":
			isBuiltIn, perm, banSec = true, pol.UploadPermanentBan, pol.UploadBanSec
		case "CC-RATE-LIMIT":
			isBuiltIn, perm, banSec = true, pol.CCPermanentBan, pol.CCBanSec
		}
		if isBuiltIn {
			if (perm || banSec > 0) && p.markBanCooldown(key, now) {
				remark := fmt.Sprintf("触发内置防护引擎[%s]自动永久拉黑 (%s%s)", ev.RuleID, ev.Host, ev.URI)
				p.enforceEventBan(ip, ev.RuleID, remark, perm, banSec)
			}
			return
		}
	}

	// 2. Check Custom Multi-Condition & Custom CC Rules
	rules, err := p.meta.ListCustomRules()
	if err != nil {
		return
	}
	for _, cr := range rules {
		if cr.Enabled && cr.ID == ev.RuleID {
			if (cr.PermanentBan || cr.BanSec > 0) && p.markBanCooldown(key, now) {
				remark := fmt.Sprintf("触发自定义规则[%s]永久拉黑 (%s%s)", cr.ID, ev.Host, ev.URI)
				p.enforceEventBan(ip, cr.ID, remark, cr.PermanentBan, cr.BanSec)
			}
			return
		}
	}
}

func (p *RulePusher) RefreshStatsIfStale(maxAge time.Duration) {
	p.mu.RLock()
	last := p.lastRefreshAt
	p.mu.RUnlock()
	if !last.IsZero() && time.Since(last) < maxAge {
		return
	}
	_ = p.RefreshStats()
}

func (p *RulePusher) RefreshStats() error {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()

	now := time.Now()
	nowTS := now.Unix()

	raw, err := p.doAdminReq(http.MethodGet, "/stats", nil)
	if err != nil {
		p.mu.Lock()
		p.lastStats.Connected = false
		p.lastStats.LastSyncError = err.Error()
		p.lastRefreshAt = now
		p.liveQPS = 0
		p.mu.Unlock()
		return err
	}

	var st model.ModuleLiveStats
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	st.Connected = true
	if st.ActiveDynamicBans == nil {
		st.ActiveDynamicBans = []model.DynamicBanEntry{}
	}

	// Determine if existing DB already has historical traffic prior to first checkpoint creation
	hasExistingTrafficDB := false
	p.mu.RLock()
	firstUncachedBoot := !p.checkpointLoaded
	p.mu.RUnlock()
	if firstUncachedBoot && p.traffic != nil {
		hasExistingTrafficDB = p.traffic.HasAnyRecords()
	}

	var hostDeltas []store.TrafficDelta
	var unifiedTotalDelta int64
	needSaveCheckpoint := false

	p.mu.Lock()
	elapsedSec := 0.0
	if !p.lastRefreshAt.IsZero() {
		elapsedSec = now.Sub(p.lastRefreshAt).Seconds()
	}
	p.lastRefreshAt = now

	if !p.checkpointLoaded {
		p.checkpointLoaded = true
		needSaveCheckpoint = true
		if hasExistingTrafficDB {
			// Upgrade/restart safety: DB already recorded prior traffic, so treat current Nginx shm counters
			// as baseline to prevent re-adding multi-day cumulative counters into today's hour bucket.
			p.prevTotalReqs = st.TotalRequests
			for _, tf := range st.SiteTraffic {
				p.prevSiteTraffic[tf.Host] = tf
			}
		} else {
			// Brand-new installation with empty traffic DB: capture initial requests since module loaded.
			p.prevTotalReqs = st.TotalRequests
			for _, tf := range st.SiteTraffic {
				p.prevSiteTraffic[tf.Host] = tf
				if tf.TotalReqs > 0 {
					hostDeltas = append(hostDeltas, store.TrafficDelta{
						Timestamp:   nowTS,
						Host:        tf.Host,
						TotalReqs:   tf.TotalReqs,
						BlockedReqs: tf.BlockedReqs,
						UVDelta:     tf.UVApprox,
						BytesSent:   tf.BytesSent,
						Status2xx:   tf.Status2xx,
						Status3xx:   tf.Status3xx,
						Status4xx:   tf.Status4xx,
						Status5xx:   tf.Status5xx,
					})
					unifiedTotalDelta += tf.TotalReqs
				}
			}
		}
	} else {
		rawReqDelta := st.TotalRequests - p.prevTotalReqs
		if st.TotalRequests < p.prevTotalReqs {
			rawReqDelta = st.TotalRequests
		}
		if rawReqDelta != 0 {
			needSaveCheckpoint = true
		}
		p.prevTotalReqs = st.TotalRequests

		for _, tf := range st.SiteTraffic {
			prev, seen := p.prevSiteTraffic[tf.Host]
			p.prevSiteTraffic[tf.Host] = tf

			if !seen || tf.TotalReqs < prev.TotalReqs {
				// Brand-new domain appeared OR Nginx restarted and reset shm counters to 0
				if tf.TotalReqs > 0 {
					hostDeltas = append(hostDeltas, store.TrafficDelta{
						Timestamp:   nowTS,
						Host:        tf.Host,
						TotalReqs:   tf.TotalReqs,
						BlockedReqs: tf.BlockedReqs,
						UVDelta:     tf.UVApprox,
						BytesSent:   tf.BytesSent,
						Status2xx:   tf.Status2xx,
						Status3xx:   tf.Status3xx,
						Status4xx:   tf.Status4xx,
						Status5xx:   tf.Status5xx,
					})
					unifiedTotalDelta += tf.TotalReqs
					needSaveCheckpoint = true
				}
				continue
			}

			dTot := tf.TotalReqs - prev.TotalReqs
			if dTot > 0 {
				dBlk := max64(0, tf.BlockedReqs-prev.BlockedReqs)
				dUV := max64(0, tf.UVApprox-prev.UVApprox)
				dBytes := max64(0, tf.BytesSent-prev.BytesSent)
				d2 := max64(0, tf.Status2xx-prev.Status2xx)
				d3 := max64(0, tf.Status3xx-prev.Status3xx)
				d4 := max64(0, tf.Status4xx-prev.Status4xx)
				d5 := max64(0, tf.Status5xx-prev.Status5xx)
				hostDeltas = append(hostDeltas, store.TrafficDelta{
					Timestamp:   nowTS,
					Host:        tf.Host,
					TotalReqs:   dTot,
					BlockedReqs: dBlk,
					UVDelta:     dUV,
					BytesSent:   dBytes,
					Status2xx:   d2,
					Status3xx:   d3,
					Status4xx:   d4,
					Status5xx:   d5,
				})
				unifiedTotalDelta += dTot
				needSaveCheckpoint = true
			}
		}

		// Fallback if Nginx module version did not report site_traffic slots
		if len(st.SiteTraffic) == 0 && rawReqDelta > 0 {
			unifiedTotalDelta = rawReqDelta
		}
	}

	if elapsedSec >= 0.2 && unifiedTotalDelta >= 0 {
		p.liveQPS = int64(math.Round(float64(unifiedTotalDelta) / elapsedSec))
	} else {
		p.liveQPS = 0
	}

	if needSaveCheckpoint {
		p.saveCheckpointLocked()
	}
	p.lastStats = st
	p.mu.Unlock()

	if p.traffic != nil {
		for _, hd := range hostDeltas {
			p.traffic.RecordDelta(hd)
		}
	}
	if unifiedTotalDelta > 0 && p.pipeline != nil {
		p.pipeline.RecordTrafficDelta(unifiedTotalDelta)
	}

	// Auto re-sync if Nginx restarted with default rules (version 1)
	if pol, err := p.meta.GetGlobalPolicy(); err == nil {
		if st.RuleVersion <= 1 && pol.Version > 1 {
			_ = p.SyncNow()
		}
	}

	return nil
}

func (p *RulePusher) GetCurrentQPS() int64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if time.Since(p.lastRefreshAt) > 10*time.Second {
		return 0
	}
	return p.liveQPS
}

func (p *RulePusher) GetLiveStats() model.ModuleLiveStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	st := p.lastStats
	if !st.Connected {
		now := time.Now().Unix()
		bans := make([]model.DynamicBanEntry, 0, len(p.pendingBans))
		for _, b := range p.pendingBans {
			if b.ExpireAt > now {
				bans = append(bans, b)
			}
		}
		st.ActiveDynamicBans = bans
	} else if st.ActiveDynamicBans == nil {
		st.ActiveDynamicBans = []model.DynamicBanEntry{}
	}
	return st
}

func (p *RulePusher) pollLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			_ = p.RefreshStats()
		}
	}
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
