package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"
)

// LogBackendDriver abstracts raw attack log persistence (Day-sharded SQLite, ClickHouse, or VictoriaLogs).
type LogBackendDriver interface {
	DriverName() string
	WriteBatch(events []model.AttackLogEvent) error
	QueryLogs(filter model.LogQueryFilter) ([]model.AttackLogEvent, int64, error)
	PurgeExpired(retentionDays int) error
	Close() error
}

type dedupKey struct {
	clientIP string
	host     string
	ruleID   string
	action   string
}

// LogPipeline sits in front of LogBackendDriver providing:
// 1. High-frequency CC / burst log deduplication (collapses 10,000 duplicate hits into 1 record with hit_count)
// 2. 1-minute time-series pre-aggregation so Dashboard charts query O(1) summary rows instead of raw logs
// 3. Asynchronous batch transaction flushing & real-time SSE subscriber broadcast
type LogPipeline struct {
	dataDir string
	ingCh   chan model.AttackLogEvent
	stopCh  chan struct{}
	wg      sync.WaitGroup

	driverMu sync.RWMutex
	driver   LogBackendDriver

	dedupWindowSec int64
	batchFlushMs   int
	retentionDays  int

	metricsDB *sql.DB
	memMu     sync.RWMutex
	curMin    model.MinuteMetric
	ipCounts  map[string]int64
	hostCnts  map[string]int64
	typeCnts  map[string]int64
	dayKey    string

	recentSecHits [10]atomic.Int64
	lastSecIdx    atomic.Int64

	subMu       sync.RWMutex
	subscribers map[chan model.AttackLogEvent]struct{}
}

func NewLogPipeline(cfg config.LogStorageConfig, mysqlCfg config.MySQLConfig, dataDir string) (*LogPipeline, error) {
	mdbPath := filepath.Join(dataDir, "metrics_summary.db")
	dsn := mdbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	mdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	mdb.SetMaxOpenConns(2)

	_, err = mdb.Exec(`
CREATE TABLE IF NOT EXISTS metrics_1min (
	minute_ts INTEGER PRIMARY KEY,
	total_reqs INTEGER NOT NULL DEFAULT 0,
	blocked_reqs INTEGER NOT NULL DEFAULT 0,
	monitored_reqs INTEGER NOT NULL DEFAULT 0,
	sqli_count INTEGER NOT NULL DEFAULT 0,
	xss_count INTEGER NOT NULL DEFAULT 0,
	rce_count INTEGER NOT NULL DEFAULT 0,
	cc_count INTEGER NOT NULL DEFAULT 0,
	other_count INTEGER NOT NULL DEFAULT 0
);`)
	if err != nil {
		_ = mdb.Close()
		return nil, err
	}

	drv, err := buildLogDriver(cfg, mysqlCfg, dataDir)
	if err != nil {
		// Fallback gracefully to sqlite_sharded so server always boots cleanly
		drv, _ = NewShardedSQLiteDriver(filepath.Join(dataDir, "logs"))
	}

	p := &LogPipeline{
		dataDir:        dataDir,
		ingCh:          make(chan model.AttackLogEvent, 32768),
		stopCh:         make(chan struct{}),
		driver:         drv,
		dedupWindowSec: int64(cfg.DedupWindowSec),
		batchFlushMs:   cfg.BatchFlushMs,
		retentionDays:  cfg.RetentionDays,
		metricsDB:      mdb,
		ipCounts:       make(map[string]int64),
		hostCnts:       make(map[string]int64),
		typeCnts:       make(map[string]int64),
		dayKey:         time.Now().Format("2006-01-02"),
		subscribers:    make(map[chan model.AttackLogEvent]struct{}),
	}
	if p.dedupWindowSec <= 0 {
		p.dedupWindowSec = 10
	}
	if p.batchFlushMs <= 0 {
		p.batchFlushMs = 500
	}
	if p.retentionDays <= 0 {
		p.retentionDays = 30
	}

	p.hydrateTodayAggregates()
	p.wg.Add(1)
	go p.loop()
	return p, nil
}

func buildLogDriver(cfg config.LogStorageConfig, mysqlCfg config.MySQLConfig, dataDir string) (LogBackendDriver, error) {
	switch cfg.Driver {
	case "mysql":
		return NewMySQLLogDriver(mysqlCfg)
	case "clickhouse":
		return NewClickHouseDriver(cfg)
	case "victorialogs":
		return NewVictoriaLogsDriver(cfg)
	default:
		return NewShardedSQLiteDriver(filepath.Join(dataDir, "logs"))
	}
}

func (p *LogPipeline) SwitchDriver(cfg config.LogStorageConfig, mysqlCfg config.MySQLConfig) error {
	drv, err := buildLogDriver(cfg, mysqlCfg, p.dataDir)
	if err != nil {
		return err
	}
	p.driverMu.Lock()
	old := p.driver
	p.driver = drv
	p.dedupWindowSec = int64(cfg.DedupWindowSec)
	p.retentionDays = cfg.RetentionDays
	p.driverMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (p *LogPipeline) DriverName() string {
	p.driverMu.RLock()
	defer p.driverMu.RUnlock()
	if p.driver == nil {
		return "sqlite_sharded"
	}
	return p.driver.DriverName()
}

// Ingest enqueues an attack event asynchronously without ever blocking the UDP/Socket listener.
func (p *LogPipeline) Ingest(ev model.AttackLogEvent) {
	if ev.Timestamp <= 0 {
		ev.Timestamp = time.Now().Unix()
	}
	if ev.LastSeenAt <= 0 {
		ev.LastSeenAt = ev.Timestamp
	}
	if ev.HitCount <= 0 {
		ev.HitCount = 1
	}

	// Track sliding 1-second hit rate
	nowSec := time.Now().Unix()
	idx := nowSec % 10
	prev := p.lastSecIdx.Swap(nowSec)
	if prev != nowSec {
		p.recentSecHits[idx].Store(0)
	}
	p.recentSecHits[idx].Add(ev.HitCount)

	p.recordMinuteMetric(ev)

	select {
	case p.ingCh <- ev:
	default:
		// Drop raw log only under extreme queue saturation (>32k pending); metrics already counted
	}
}

// RecordTrafficDelta updates pre-aggregated total request counters polled from Nginx shared memory.
func (p *LogPipeline) RecordTrafficDelta(deltaTotal int64) {
	if deltaTotal <= 0 {
		return
	}
	nowMin := (time.Now().Unix() / 60) * 60
	p.memMu.Lock()
	if p.curMin.MinuteTS != nowMin {
		p.flushMinuteLocked()
		p.curMin = model.MinuteMetric{MinuteTS: nowMin}
	}
	p.curMin.TotalReqs += deltaTotal
	p.memMu.Unlock()
}

func (p *LogPipeline) recordMinuteMetric(ev model.AttackLogEvent) {
	now := time.Now()
	today := now.Format("2006-01-02")
	nowMin := (now.Unix() / 60) * 60

	p.memMu.Lock()
	defer p.memMu.Unlock()

	if p.dayKey != today {
		p.dayKey = today
		p.ipCounts = make(map[string]int64)
		p.hostCnts = make(map[string]int64)
		p.typeCnts = make(map[string]int64)
	}

	if p.curMin.MinuteTS == 0 {
		p.curMin.MinuteTS = nowMin
	} else if p.curMin.MinuteTS != nowMin {
		p.flushMinuteLocked()
		p.curMin = model.MinuteMetric{MinuteTS: nowMin}
	}

	if ev.Action == "block" {
		p.curMin.BlockedReqs += ev.HitCount
	} else {
		p.curMin.MonitoredReqs += ev.HitCount
	}

	switch ev.AttackType {
	case "sqli":
		p.curMin.SQLiCount += ev.HitCount
	case "xss":
		p.curMin.XSSCount += ev.HitCount
	case "rce":
		p.curMin.RCECount += ev.HitCount
	case "cc":
		p.curMin.CCCount += ev.HitCount
	default:
		p.curMin.OtherCount += ev.HitCount
	}

	if ev.ClientIP != "" {
		p.ipCounts[ev.ClientIP] += ev.HitCount
	}
	if ev.Host != "" {
		p.hostCnts[ev.Host] += ev.HitCount
	}
	if ev.AttackType != "" {
		p.typeCnts[ev.AttackType] += ev.HitCount
	}
}

func (p *LogPipeline) flushMinuteLocked() {
	m := p.curMin
	if m.MinuteTS <= 0 {
		return
	}
	_, _ = p.metricsDB.Exec(`
INSERT INTO metrics_1min(minute_ts, total_reqs, blocked_reqs, monitored_reqs, sqli_count, xss_count, rce_count, cc_count, other_count)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(minute_ts) DO UPDATE SET
	total_reqs = metrics_1min.total_reqs + excluded.total_reqs,
	blocked_reqs = metrics_1min.blocked_reqs + excluded.blocked_reqs,
	monitored_reqs = metrics_1min.monitored_reqs + excluded.monitored_reqs,
	sqli_count = metrics_1min.sqli_count + excluded.sqli_count,
	xss_count = metrics_1min.xss_count + excluded.xss_count,
	rce_count = metrics_1min.rce_count + excluded.rce_count,
	cc_count = metrics_1min.cc_count + excluded.cc_count,
	other_count = metrics_1min.other_count + excluded.other_count`,
		m.MinuteTS, m.TotalReqs, m.BlockedReqs, m.MonitoredReqs,
		m.SQLiCount, m.XSSCount, m.RCECount, m.CCCount, m.OtherCount)
	p.curMin = model.MinuteMetric{}
}

func (p *LogPipeline) hydrateTodayAggregates() {
	now := time.Now()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	logs, _, err := p.QueryLogs(model.LogQueryFilter{
		StartTime: dayStart,
		EndTime:   now.Unix() + 60,
		Page:      1,
		PageSize:  500,
	})
	if err != nil {
		return
	}
	p.memMu.Lock()
	defer p.memMu.Unlock()
	for _, ev := range logs {
		if ev.ClientIP != "" {
			p.ipCounts[ev.ClientIP] += ev.HitCount
		}
		if ev.Host != "" {
			p.hostCnts[ev.Host] += ev.HitCount
		}
		if ev.AttackType != "" {
			p.typeCnts[ev.AttackType] += ev.HitCount
		}
	}
}

func (p *LogPipeline) loop() {
	defer p.wg.Done()

	flushTicker := time.NewTicker(time.Duration(p.batchFlushMs) * time.Millisecond)
	minTicker := time.NewTicker(15 * time.Second)
	purgeTicker := time.NewTicker(6 * time.Hour)
	defer flushTicker.Stop()
	defer minTicker.Stop()
	defer purgeTicker.Stop()

	dedup := make(map[dedupKey]*model.AttackLogEvent)

	flushDedup := func(forceAll bool) {
		if len(dedup) == 0 {
			return
		}
		now := time.Now().Unix()
		batch := make([]model.AttackLogEvent, 0, len(dedup))
		for k, ev := range dedup {
			if forceAll || (now-ev.Timestamp) >= p.dedupWindowSec || len(dedup) > 1000 {
				batch = append(batch, *ev)
				delete(dedup, k)
			}
		}
		if len(batch) == 0 {
			return
		}
		sort.Slice(batch, func(i, j int) bool {
			return batch[i].Timestamp < batch[j].Timestamp
		})
		p.driverMu.RLock()
		drv := p.driver
		p.driverMu.RUnlock()
		if drv != nil {
			_ = drv.WriteBatch(batch)
		}
		for _, item := range batch {
			p.broadcast(item)
		}
	}

	for {
		select {
		case <-p.stopCh:
			// Drain channel
			for {
				select {
				case ev := <-p.ingCh:
					k := dedupKey{ev.ClientIP, ev.Host, ev.RuleID, ev.Action}
					if existing, ok := dedup[k]; ok {
						existing.HitCount += ev.HitCount
						existing.LastSeenAt = ev.LastSeenAt
					} else {
						cp := ev
						dedup[k] = &cp
					}
				default:
					flushDedup(true)
					p.memMu.Lock()
					p.flushMinuteLocked()
					p.memMu.Unlock()
					return
				}
			}

		case ev := <-p.ingCh:
			k := dedupKey{ev.ClientIP, ev.Host, ev.RuleID, ev.Action}
			if existing, ok := dedup[k]; ok && (ev.Timestamp-existing.Timestamp) < p.dedupWindowSec {
				existing.HitCount += ev.HitCount
				if ev.LastSeenAt > existing.LastSeenAt {
					existing.LastSeenAt = ev.LastSeenAt
				}
			} else {
				if ok {
					// Flush older window entry immediately
					p.driverMu.RLock()
					drv := p.driver
					p.driverMu.RUnlock()
					if drv != nil {
						_ = drv.WriteBatch([]model.AttackLogEvent{*existing})
					}
					p.broadcast(*existing)
				}
				cp := ev
				dedup[k] = &cp
			}
			if len(dedup) >= 500 {
				flushDedup(false)
			}

		case <-flushTicker.C:
			flushDedup(true)

		case <-minTicker.C:
			p.memMu.Lock()
			nowMin := (time.Now().Unix() / 60) * 60
			if p.curMin.MinuteTS > 0 && p.curMin.MinuteTS < nowMin {
				p.flushMinuteLocked()
			}
			p.memMu.Unlock()

		case <-purgeTicker.C:
			p.driverMu.RLock()
			drv := p.driver
			ret := p.retentionDays
			p.driverMu.RUnlock()
			if drv != nil {
				_ = drv.PurgeExpired(ret)
			}
			cutoff := time.Now().AddDate(0, 0, -ret).Unix()
			_, _ = p.metricsDB.Exec(`DELETE FROM metrics_1min WHERE minute_ts < ?`, cutoff)
		}
	}
}

func (p *LogPipeline) QueryLogs(filter model.LogQueryFilter) ([]model.AttackLogEvent, int64, error) {
	p.driverMu.RLock()
	drv := p.driver
	p.driverMu.RUnlock()
	if drv == nil {
		return []model.AttackLogEvent{}, 0, fmt.Errorf("no log storage driver initialized")
	}
	return drv.QueryLogs(filter)
}

func (p *LogPipeline) GetDashboardMetrics(hours int) (
	todayReq, todayBlk, todayMon, curQPS int64,
	series []model.MinuteMetric,
	breakdown, topIPs, topHosts []model.TopItem,
) {
	now := time.Now()
	if hours <= 0 {
		hours = 6
	}
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	seriesStart := ((now.Unix() - int64(hours*3600)) / 60) * 60

	// Snapshot active minute in memory
	p.memMu.RLock()
	activeMin := p.curMin
	breakdown = topMapItems(p.typeCnts, 8)
	topIPs = topMapItems(p.ipCounts, 10)
	topHosts = topMapItems(p.hostCnts, 10)
	p.memMu.RUnlock()

	_ = p.metricsDB.QueryRow(`
		SELECT COALESCE(SUM(total_reqs),0), COALESCE(SUM(blocked_reqs),0), COALESCE(SUM(monitored_reqs),0)
		FROM metrics_1min WHERE minute_ts >= ?`, dayStart).Scan(&todayReq, &todayBlk, &todayMon)

	if activeMin.MinuteTS >= dayStart {
		todayReq += activeMin.TotalReqs
		todayBlk += activeMin.BlockedReqs
		todayMon += activeMin.MonitoredReqs
	}
	if todayReq < todayBlk+todayMon {
		todayReq = todayBlk + todayMon
	}

	// Build dense minute series for the last N hours (cap to 120 points by 1m or bucketed)
	stepSec := int64(60)
	if hours > 2 {
		stepSec = int64((hours * 3600) / 60)
		if stepSec < 60 {
			stepSec = 60
		}
		stepSec = (stepSec / 60) * 60
	}

	bucketMap := make(map[int64]*model.MinuteMetric)
	rows, err := p.metricsDB.Query(`
		SELECT minute_ts, total_reqs, blocked_reqs, monitored_reqs, sqli_count, xss_count, rce_count, cc_count, other_count
		FROM metrics_1min WHERE minute_ts >= ? ORDER BY minute_ts ASC`, seriesStart)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var m model.MinuteMetric
			if err := rows.Scan(&m.MinuteTS, &m.TotalReqs, &m.BlockedReqs, &m.MonitoredReqs,
				&m.SQLiCount, &m.XSSCount, &m.RCECount, &m.CCCount, &m.OtherCount); err == nil {
				b := (m.MinuteTS / stepSec) * stepSec
				if ex, ok := bucketMap[b]; ok {
					ex.TotalReqs += m.TotalReqs
					ex.BlockedReqs += m.BlockedReqs
					ex.MonitoredReqs += m.MonitoredReqs
					ex.SQLiCount += m.SQLiCount
					ex.XSSCount += m.XSSCount
					ex.RCECount += m.RCECount
					ex.CCCount += m.CCCount
					ex.OtherCount += m.OtherCount
				} else {
					cp := m
					cp.MinuteTS = b
					bucketMap[b] = &cp
				}
			}
		}
	}

	if activeMin.MinuteTS >= seriesStart {
		b := (activeMin.MinuteTS / stepSec) * stepSec
		if ex, ok := bucketMap[b]; ok {
			ex.TotalReqs += activeMin.TotalReqs
			ex.BlockedReqs += activeMin.BlockedReqs
			ex.MonitoredReqs += activeMin.MonitoredReqs
		} else {
			cp := activeMin
			cp.MinuteTS = b
			bucketMap[b] = &cp
		}
	}

	nowBucket := (now.Unix() / stepSec) * stepSec
	series = make([]model.MinuteMetric, 0, 72)
	for ts := (seriesStart / stepSec) * stepSec; ts <= nowBucket; ts += stepSec {
		if m, ok := bucketMap[ts]; ok {
			pt := *m
			if pt.TotalReqs < pt.BlockedReqs+pt.MonitoredReqs {
				pt.TotalReqs = pt.BlockedReqs + pt.MonitoredReqs
			}
			series = append(series, pt)
		} else {
			series = append(series, model.MinuteMetric{MinuteTS: ts})
		}
	}

	// Estimate current attack/traffic QPS over recent seconds
	prevSec := (now.Unix() - 1) % 10
	if now.Unix()-p.lastSecIdx.Load() <= 2 {
		curQPS = p.recentSecHits[prevSec].Load()
		if cur := p.recentSecHits[now.Unix()%10].Load(); cur > curQPS {
			curQPS = cur
		}
	}

	return
}

func topMapItems(m map[string]int64, limit int) []model.TopItem {
	items := make([]model.TopItem, 0, len(m))
	for k, v := range m {
		items = append(items, model.TopItem{Key: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Count > items[j].Count
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}

func (p *LogPipeline) Subscribe() chan model.AttackLogEvent {
	ch := make(chan model.AttackLogEvent, 64)
	p.subMu.Lock()
	p.subscribers[ch] = struct{}{}
	p.subMu.Unlock()
	return ch
}

func (p *LogPipeline) Unsubscribe(ch chan model.AttackLogEvent) {
	p.subMu.Lock()
	delete(p.subscribers, ch)
	p.subMu.Unlock()
	close(ch)
}

func (p *LogPipeline) broadcast(ev model.AttackLogEvent) {
	p.subMu.RLock()
	defer p.subMu.RUnlock()
	for ch := range p.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (p *LogPipeline) Close() error {
	close(p.stopCh)
	p.wg.Wait()
	p.driverMu.Lock()
	drv := p.driver
	p.driver = nil
	p.driverMu.Unlock()
	if drv != nil {
		_ = drv.Close()
	}
	return p.metricsDB.Close()
}
