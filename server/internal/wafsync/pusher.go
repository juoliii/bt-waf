package wafsync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"
	"btwaf/server/internal/store"
)

// RulePusher synchronizes WAF policy snapshots into Nginx shared memory without reloading Nginx,
// polls live module counters, and manages dynamic IP bans.
type RulePusher struct {
	cfg      *config.AppConfig
	meta     *store.MetaStore
	pipeline *store.LogPipeline
	traffic  *store.TrafficStatsStore
	client   *http.Client

	mu              sync.RWMutex
	lastStats       model.ModuleLiveStats
	prevTotalReqs   int64
	prevSiteTraffic map[string]model.SiteTrafficRaw
	localMockBans   map[string]model.DynamicBanEntry
	permBanSeen     map[string]int64
	stopCh          chan struct{}
	wg              sync.WaitGroup
}

func NewRulePusher(cfg *config.AppConfig, meta *store.MetaStore, pipeline *store.LogPipeline, traffic *store.TrafficStatsStore) *RulePusher {
	return &RulePusher{
		cfg:             cfg,
		meta:            meta,
		pipeline:        pipeline,
		traffic:         traffic,
		client:          &http.Client{Timeout: 3 * time.Second},
		prevSiteTraffic: make(map[string]model.SiteTrafficRaw),
		localMockBans:   make(map[string]model.DynamicBanEntry),
		permBanSeen:     make(map[string]int64),
		stopCh:          make(chan struct{}),
	}
}

func (p *RulePusher) Start() {
	_ = p.SyncNow()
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
		// Mirror locally when Nginx module is offline (e.g., local Windows dev)
		p.mu.Lock()
		p.localMockBans[ip] = model.DynamicBanEntry{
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
	p.mu.Lock()
	delete(p.localMockBans, ip)
	delete(p.permBanSeen, ip)
	p.mu.Unlock()

	_, err := p.doAdminReq(http.MethodPost, "/unban", map[string]any{"ip": ip})
	if err != nil {
		return nil
	}
	_ = p.RefreshStats()
	return nil
}

// HandleModuleEvent persists permanent IP blacklist entries when Nginx reports a block hit
// on a custom rule configured with PermanentBan=true.
func (p *RulePusher) HandleModuleEvent(ev model.AttackLogEvent) {
	if ev.Action != "block" || ev.ClientIP == "" || ev.RuleID == "" {
		return
	}
	ip := strings.TrimSpace(ev.ClientIP)
	now := time.Now().Unix()

	p.mu.RLock()
	lastTS := p.permBanSeen[ip+"|"+ev.RuleID]
	p.mu.RUnlock()
	if now-lastTS < 30 {
		return
	}

	rules, err := p.meta.ListCustomRules()
	if err != nil {
		return
	}
	for _, cr := range rules {
		if cr.Enabled && cr.PermanentBan && cr.ID == ev.RuleID {
			p.mu.Lock()
			if len(p.permBanSeen) > 4096 {
				p.permBanSeen = make(map[string]int64)
			}
			p.permBanSeen[ip+"|"+ev.RuleID] = now
			p.mu.Unlock()

			remark := fmt.Sprintf("触发自定义规则[%s]永久拉黑 (%s%s)", cr.ID, ev.Host, ev.URI)
			if err := p.meta.AddIPRule(model.IPRule{
				CIDR:      ip,
				ListType:  "black",
				Remark:    remark,
				ExpiresAt: 0,
			}); err == nil {
				_ = p.SyncNow()
			}
			return
		}
	}
}

func (p *RulePusher) RefreshStats() error {
	raw, err := p.doAdminReq(http.MethodGet, "/stats", nil)
	if err != nil {
		p.mu.Lock()
		p.lastStats.Connected = false
		p.lastStats.LastSyncError = err.Error()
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

	var hostDeltas []store.TrafficDelta
	nowTS := time.Now().Unix()

	p.mu.Lock()
	delta := st.TotalRequests - p.prevTotalReqs
	if p.prevTotalReqs == 0 || delta < 0 {
		delta = 0
	}
	p.prevTotalReqs = st.TotalRequests

	for _, tf := range st.SiteTraffic {
		prev, seen := p.prevSiteTraffic[tf.Host]
		p.prevSiteTraffic[tf.Host] = tf
		if !seen {
			// On first connection after boot, record initial counter if non-zero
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
		}
	}

	p.lastStats = st
	p.mu.Unlock()

	if delta > 0 && p.pipeline != nil {
		p.pipeline.RecordTrafficDelta(delta)
	}
	if p.traffic != nil {
		for _, hd := range hostDeltas {
			p.traffic.RecordDelta(hd)
		}
	}

	// Auto re-sync if Nginx restarted with default rules (version 1)
	if pol, err := p.meta.GetGlobalPolicy(); err == nil {
		if st.RuleVersion <= 1 && pol.Version > 1 {
			_ = p.SyncNow()
		}
	}

	return nil
}

func (p *RulePusher) GetLiveStats() model.ModuleLiveStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	st := p.lastStats
	if !st.Connected {
		now := time.Now().Unix()
		bans := make([]model.DynamicBanEntry, 0, len(p.localMockBans))
		for _, b := range p.localMockBans {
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
	ticker := time.NewTicker(5 * time.Second)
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
