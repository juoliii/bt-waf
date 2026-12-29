package store

import (
	"database/sql"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"
)

type TrafficDelta struct {
	Timestamp     int64
	Host          string
	TotalReqs     int64
	BlockedReqs   int64
	MonitoredReqs int64
	UVDelta       int64
	BytesSent     int64
	Status2xx     int64
	Status3xx     int64
	Status4xx     int64
	Status5xx     int64
}

// TrafficStatsStore persists hourly & daily access request statistics per website in MySQL or SQLite.
type TrafficStatsStore struct {
	mu      sync.RWMutex
	db      *sql.DB
	dialect string // "sqlite" | "mysql"
}

func openTrafficBackend(dbCfg config.DatabaseConfig, dataDir string) (*sql.DB, string, error) {
	if dbCfg.Driver == "mysql" {
		db, _, err := OpenAndEnsureMySQL(dbCfg.MySQL)
		if err != nil {
			return nil, "", err
		}
		return db, "mysql", nil
	}
	dbPath := filepath.Join(dataDir, "traffic_stats.db")
	dsn := dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, "", err
	}
	db.SetMaxOpenConns(4)
	return db, "sqlite", nil
}

func migrateTrafficSchema(db *sql.DB, dialect string) error {
	if dialect == "mysql" {
		_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS btwaf_traffic_hourly (
	hour_ts BIGINT NOT NULL,
	stat_date VARCHAR(16) NOT NULL,
	host VARCHAR(191) NOT NULL,
	total_reqs BIGINT NOT NULL DEFAULT 0,
	normal_reqs BIGINT NOT NULL DEFAULT 0,
	blocked_reqs BIGINT NOT NULL DEFAULT 0,
	monitored_reqs BIGINT NOT NULL DEFAULT 0,
	uv_count BIGINT NOT NULL DEFAULT 0,
	bytes_sent BIGINT NOT NULL DEFAULT 0,
	status_2xx BIGINT NOT NULL DEFAULT 0,
	status_3xx BIGINT NOT NULL DEFAULT 0,
	status_4xx BIGINT NOT NULL DEFAULT 0,
	status_5xx BIGINT NOT NULL DEFAULT 0,
	PRIMARY KEY (hour_ts, host),
	INDEX idx_traffic_date (stat_date),
	INDEX idx_traffic_host (host)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`)
		return err
	}

	if _, err := db.Exec(`
CREATE TABLE IF NOT EXISTS btwaf_traffic_hourly (
	hour_ts INTEGER NOT NULL,
	stat_date TEXT NOT NULL,
	host TEXT NOT NULL,
	total_reqs INTEGER NOT NULL DEFAULT 0,
	normal_reqs INTEGER NOT NULL DEFAULT 0,
	blocked_reqs INTEGER NOT NULL DEFAULT 0,
	monitored_reqs INTEGER NOT NULL DEFAULT 0,
	uv_count INTEGER NOT NULL DEFAULT 0,
	bytes_sent INTEGER NOT NULL DEFAULT 0,
	status_2xx INTEGER NOT NULL DEFAULT 0,
	status_3xx INTEGER NOT NULL DEFAULT 0,
	status_4xx INTEGER NOT NULL DEFAULT 0,
	status_5xx INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (hour_ts, host)
)`); err != nil {
		return err
	}
	_, _ = db.Exec(`CREATE INDEX IF NOT EXISTS idx_traffic_date ON btwaf_traffic_hourly(stat_date)`)
	return nil
}

func NewTrafficStatsStore(dbCfg config.DatabaseConfig, dataDir string) (*TrafficStatsStore, error) {
	db, dialect, err := openTrafficBackend(dbCfg, dataDir)
	if err != nil {
		if dbCfg.Driver == "mysql" {
			db, dialect, err = openTrafficBackend(config.DatabaseConfig{Driver: "sqlite"}, dataDir)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := migrateTrafficSchema(db, dialect); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &TrafficStatsStore{db: db, dialect: dialect}, nil
}

func (s *TrafficStatsStore) Dialect() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dialect
}

func (s *TrafficStatsStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *TrafficStatsStore) SwitchDatabase(dbCfg config.DatabaseConfig, dataDir string) error {
	type rawRow struct {
		hourTS        int64
		statDate      string
		host          string
		total, normal int64
		blk, mon      int64
		uv, bytes     int64
		s2, s3, s4, s5 int64
	}
	var snapshot []rawRow

	s.mu.RLock()
	if rows, err := s.db.Query(`
		SELECT hour_ts, stat_date, host, total_reqs, normal_reqs, blocked_reqs, monitored_reqs,
		       uv_count, bytes_sent, status_2xx, status_3xx, status_4xx, status_5xx
		FROM btwaf_traffic_hourly`); err == nil {
		for rows.Next() {
			var r rawRow
			if rows.Scan(&r.hourTS, &r.statDate, &r.host, &r.total, &r.normal, &r.blk, &r.mon,
				&r.uv, &r.bytes, &r.s2, &r.s3, &r.s4, &r.s5) == nil {
				snapshot = append(snapshot, r)
			}
		}
		_ = rows.Close()
	}
	s.mu.RUnlock()

	newDB, newDialect, err := openTrafficBackend(dbCfg, dataDir)
	if err != nil {
		return err
	}
	if err := migrateTrafficSchema(newDB, newDialect); err != nil {
		_ = newDB.Close()
		return err
	}

	var existing int
	_ = newDB.QueryRow(`SELECT COUNT(*) FROM btwaf_traffic_hourly`).Scan(&existing)

	s.mu.Lock()
	oldDB := s.db
	s.db = newDB
	s.dialect = newDialect
	s.mu.Unlock()

	if oldDB != nil {
		_ = oldDB.Close()
	}

	if existing == 0 && len(snapshot) > 0 {
		for _, r := range snapshot {
			s.RecordDelta(TrafficDelta{
				Timestamp:     r.hourTS,
				Host:          r.host,
				TotalReqs:     r.total,
				BlockedReqs:   r.blk,
				MonitoredReqs: r.mon,
				UVDelta:       r.uv,
				BytesSent:     r.bytes,
				Status2xx:     r.s2,
				Status3xx:     r.s3,
				Status4xx:     r.s4,
				Status5xx:     r.s5,
			})
		}
	}
	return nil
}

func truncateLocalHour(ts int64) (int64, string) {
	t := time.Unix(ts, 0).In(time.Local)
	hr := time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.Local)
	return hr.Unix(), hr.Format("2006-01-02")
}

func (s *TrafficStatsStore) RecordDelta(d TrafficDelta) {
	if d.TotalReqs <= 0 && d.BlockedReqs <= 0 && d.MonitoredReqs <= 0 {
		return
	}
	if d.Timestamp <= 0 {
		d.Timestamp = time.Now().Unix()
	}
	host := strings.ToLower(strings.TrimSpace(d.Host))
	if host == "" {
		host = "default"
	}
	if colon := strings.IndexByte(host, ':'); colon > 0 {
		host = host[:colon]
	}

	if d.TotalReqs < d.BlockedReqs+d.MonitoredReqs {
		d.TotalReqs = d.BlockedReqs + d.MonitoredReqs
	}
	normal := d.TotalReqs - d.BlockedReqs
	if normal < 0 {
		normal = 0
	}

	hourTS, statDate := truncateLocalHour(d.Timestamp)

	s.mu.RLock()
	db := s.db
	dialect := s.dialect
	s.mu.RUnlock()

	var q string
	if dialect == "mysql" {
		q = `
INSERT INTO btwaf_traffic_hourly(
	hour_ts, stat_date, host, total_reqs, normal_reqs, blocked_reqs, monitored_reqs,
	uv_count, bytes_sent, status_2xx, status_3xx, status_4xx, status_5xx
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
	total_reqs = total_reqs + VALUES(total_reqs),
	normal_reqs = normal_reqs + VALUES(normal_reqs),
	blocked_reqs = blocked_reqs + VALUES(blocked_reqs),
	monitored_reqs = monitored_reqs + VALUES(monitored_reqs),
	uv_count = uv_count + VALUES(uv_count),
	bytes_sent = bytes_sent + VALUES(bytes_sent),
	status_2xx = status_2xx + VALUES(status_2xx),
	status_3xx = status_3xx + VALUES(status_3xx),
	status_4xx = status_4xx + VALUES(status_4xx),
	status_5xx = status_5xx + VALUES(status_5xx)`
	} else {
		q = `
INSERT INTO btwaf_traffic_hourly(
	hour_ts, stat_date, host, total_reqs, normal_reqs, blocked_reqs, monitored_reqs,
	uv_count, bytes_sent, status_2xx, status_3xx, status_4xx, status_5xx
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(hour_ts, host) DO UPDATE SET
	total_reqs = btwaf_traffic_hourly.total_reqs + excluded.total_reqs,
	normal_reqs = btwaf_traffic_hourly.normal_reqs + excluded.normal_reqs,
	blocked_reqs = btwaf_traffic_hourly.blocked_reqs + excluded.blocked_reqs,
	monitored_reqs = btwaf_traffic_hourly.monitored_reqs + excluded.monitored_reqs,
	uv_count = btwaf_traffic_hourly.uv_count + excluded.uv_count,
	bytes_sent = btwaf_traffic_hourly.bytes_sent + excluded.bytes_sent,
	status_2xx = btwaf_traffic_hourly.status_2xx + excluded.status_2xx,
	status_3xx = btwaf_traffic_hourly.status_3xx + excluded.status_3xx,
	status_4xx = btwaf_traffic_hourly.status_4xx + excluded.status_4xx,
	status_5xx = btwaf_traffic_hourly.status_5xx + excluded.status_5xx`
	}

	_, _ = db.Exec(q,
		hourTS, statDate, host,
		d.TotalReqs, normal, d.BlockedReqs, d.MonitoredReqs,
		d.UVDelta, d.BytesSent,
		d.Status2xx, d.Status3xx, d.Status4xx, d.Status5xx,
	)
}

func (s *TrafficStatsStore) HasAnyRecords() bool {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	var cnt int
	_ = db.QueryRow(`SELECT COUNT(*) FROM btwaf_traffic_hourly`).Scan(&cnt)
	return cnt > 0
}

func (s *TrafficStatsStore) TodaySummary() (model.TrafficBucketPoint, error) {
	rep, err := s.QueryReport(model.TrafficStatsQuery{
		Period:      "today",
		Granularity: "hour",
	})
	return rep.Summary, err
}

// RecordMonitoredHit increments monitored_reqs without double-counting total_reqs
// (since Nginx LOG_PHASE already counts total_reqs for monitored requests).
func (s *TrafficStatsStore) RecordMonitoredHit(ts int64, host string, count int64) {
	if count <= 0 {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		host = "default"
	}
	if colon := strings.IndexByte(host, ':'); colon > 0 {
		host = host[:colon]
	}
	hourTS, statDate := truncateLocalHour(ts)

	s.mu.RLock()
	db := s.db
	dialect := s.dialect
	s.mu.RUnlock()

	var q string
	if dialect == "mysql" {
		q = `
INSERT INTO btwaf_traffic_hourly(hour_ts, stat_date, host, monitored_reqs)
VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE monitored_reqs = monitored_reqs + VALUES(monitored_reqs)`
	} else {
		q = `
INSERT INTO btwaf_traffic_hourly(hour_ts, stat_date, host, monitored_reqs)
VALUES (?, ?, ?, ?)
ON CONFLICT(hour_ts, host) DO UPDATE SET monitored_reqs = btwaf_traffic_hourly.monitored_reqs + excluded.monitored_reqs`
	}
	_, _ = db.Exec(q, hourTS, statDate, host, count)
}

func resolveDateRange(q model.TrafficStatsQuery) (time.Time, time.Time, string, string) {
	now := time.Now().In(time.Local)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)

	period := strings.ToLower(strings.TrimSpace(q.Period))
	if period == "" {
		period = "7d"
	}

	var startDay, endDay time.Time
	switch period {
	case "today":
		startDay, endDay = today, today
	case "yesterday":
		y := today.AddDate(0, 0, -1)
		startDay, endDay = y, y
	case "7d", "week":
		period = "7d"
		startDay, endDay = today.AddDate(0, 0, -6), today
	case "30d", "month":
		period = "30d"
		startDay, endDay = today.AddDate(0, 0, -29), today
	case "custom":
		s, err1 := time.ParseInLocation("2006-01-02", strings.TrimSpace(q.StartDate), time.Local)
		e, err2 := time.ParseInLocation("2006-01-02", strings.TrimSpace(q.EndDate), time.Local)
		if err1 != nil || err2 != nil {
			startDay, endDay = today.AddDate(0, 0, -6), today
		} else {
			if e.Before(s) {
				s, e = e, s
			}
			// Cap custom query span to 366 days for responsive charting
			if e.Sub(s) > 366*24*time.Hour {
				s = e.AddDate(0, 0, -366)
			}
			startDay, endDay = s, e
		}
	default:
		period = "7d"
		startDay, endDay = today.AddDate(0, 0, -6), today
	}

	daysCount := int(endDay.Sub(startDay).Hours()/24) + 1
	gran := strings.ToLower(strings.TrimSpace(q.Granularity))
	if gran != "hour" && gran != "day" {
		if daysCount == 1 {
			gran = "hour"
		} else {
			gran = "day"
		}
	}
	if daysCount > 3 && gran == "hour" {
		gran = "day"
	}

	return startDay, endDay, period, gran
}

func (s *TrafficStatsStore) QueryReport(q model.TrafficStatsQuery) (model.TrafficStatsReport, error) {
	startDay, endDay, period, gran := resolveDateRange(q)
	startStr := startDay.Format("2006-01-02")
	endStr := endDay.Format("2006-01-02")
	daysCount := int(endDay.Sub(startDay).Hours()/24) + 1
	filterHost := strings.ToLower(strings.TrimSpace(q.Host))

	s.mu.RLock()
	db := s.db
	dialect := s.dialect
	s.mu.RUnlock()

	report := model.TrafficStatsReport{
		Period:         period,
		Granularity:    gran,
		StartDate:      startStr,
		EndDate:        endStr,
		DaysCount:      daysCount,
		Host:           filterHost,
		DatabaseDriver: dialect,
		AvailableHosts: []string{},
		Series:         []model.TrafficBucketPoint{},
		DailyRows:      []model.TrafficBucketPoint{},
		TopHosts:       []model.HostTrafficRank{},
	}

	// 1. Fetch distinct available hosts
	if hRows, err := db.Query(`SELECT DISTINCT host FROM btwaf_traffic_hourly ORDER BY host ASC`); err == nil {
		for hRows.Next() {
			var h string
			if hRows.Scan(&h) == nil && h != "" {
				report.AvailableHosts = append(report.AvailableHosts, h)
			}
		}
		_ = hRows.Close()
	}

	// 2. Query all matching hourly rows within [startStr, endStr]
	where := ` WHERE stat_date >= ? AND stat_date <= ?`
	args := []any{startStr, endStr}
	if filterHost != "" {
		where += ` AND host = ?`
		args = append(args, filterHost)
	}

	rows, err := db.Query(`
		SELECT hour_ts, stat_date, host, total_reqs, normal_reqs, blocked_reqs, monitored_reqs,
		       uv_count, bytes_sent, status_2xx, status_3xx, status_4xx, status_5xx
		FROM btwaf_traffic_hourly`+where+` ORDER BY hour_ts ASC`, args...)
	if err != nil {
		return report, err
	}
	defer rows.Close()

	hourBuckets := make(map[int64]*model.TrafficBucketPoint)
	dayBuckets := make(map[string]*model.TrafficBucketPoint)
	hostRanks := make(map[string]*model.HostTrafficRank)

	addToPoint := func(dst *model.TrafficBucketPoint, tot, norm, blk, mon, uv, bytes, s2, s3, s4, s5 int64) {
		dst.TotalReqs += tot
		dst.NormalReqs += norm
		dst.BlockedReqs += blk
		dst.MonitoredReqs += mon
		dst.UVCount += uv
		dst.BytesSent += bytes
		dst.Status2xx += s2
		dst.Status3xx += s3
		dst.Status4xx += s4
		dst.Status5xx += s5
	}

	for rows.Next() {
		var hTS int64
		var sDate, host string
		var tot, norm, blk, mon, uv, bytes, s2, s3, s4, s5 int64
		if err := rows.Scan(&hTS, &sDate, &host, &tot, &norm, &blk, &mon, &uv, &bytes, &s2, &s3, &s4, &s5); err != nil {
			continue
		}

		addToPoint(&report.Summary, tot, norm, blk, mon, uv, bytes, s2, s3, s4, s5)

		hb, ok := hourBuckets[hTS]
		if !ok {
			t := time.Unix(hTS, 0).In(time.Local)
			lbl := t.Format("15:00")
			if daysCount > 1 {
				lbl = t.Format("01-02 15:00")
			}
			hb = &model.TrafficBucketPoint{BucketLabel: lbl, BucketTS: hTS}
			hourBuckets[hTS] = hb
		}
		addToPoint(hb, tot, norm, blk, mon, uv, bytes, s2, s3, s4, s5)

		dbk, ok := dayBuckets[sDate]
		if !ok {
			dTime, _ := time.ParseInLocation("2006-01-02", sDate, time.Local)
			dbk = &model.TrafficBucketPoint{BucketLabel: sDate, BucketTS: dTime.Unix()}
			dayBuckets[sDate] = dbk
		}
		addToPoint(dbk, tot, norm, blk, mon, uv, bytes, s2, s3, s4, s5)

		hrk, ok := hostRanks[host]
		if !ok {
			hrk = &model.HostTrafficRank{Host: host}
			hostRanks[host] = hrk
		}
		hrk.TotalReqs += tot
		hrk.NormalReqs += norm
		hrk.BlockedReqs += blk
		hrk.UVCount += uv
		hrk.BytesSent += bytes
	}

	// 3. Build dense zero-gap time series (Hourly or Daily)
	if gran == "hour" {
		endExclusive := endDay.AddDate(0, 0, 1)
		for cur := startDay; cur.Before(endExclusive); cur = cur.Add(time.Hour) {
			ts := cur.Unix()
			if pt, ok := hourBuckets[ts]; ok {
				report.Series = append(report.Series, *pt)
			} else {
				lbl := cur.Format("15:00")
				if daysCount > 1 {
					lbl = cur.Format("01-02 15:00")
				}
				report.Series = append(report.Series, model.TrafficBucketPoint{
					BucketLabel: lbl,
					BucketTS:    ts,
				})
			}
		}
	} else {
		for cur := startDay; !cur.After(endDay); cur = cur.AddDate(0, 0, 1) {
			dStr := cur.Format("2006-01-02")
			if pt, ok := dayBuckets[dStr]; ok {
				report.Series = append(report.Series, *pt)
			} else {
				report.Series = append(report.Series, model.TrafficBucketPoint{
					BucketLabel: dStr,
					BucketTS:    cur.Unix(),
				})
			}
		}
	}

	// 4. Build daily breakdown rows in reverse chronological order (newest date first)
	for cur := endDay; !cur.Before(startDay); cur = cur.AddDate(0, 0, -1) {
		dStr := cur.Format("2006-01-02")
		if pt, ok := dayBuckets[dStr]; ok {
			report.DailyRows = append(report.DailyRows, *pt)
		} else {
			report.DailyRows = append(report.DailyRows, model.TrafficBucketPoint{
				BucketLabel: dStr,
				BucketTS:    cur.Unix(),
			})
		}
	}

	// 5. Build top hosts ranking
	for _, rk := range hostRanks {
		report.TopHosts = append(report.TopHosts, *rk)
	}
	sort.Slice(report.TopHosts, func(i, j int) bool {
		return report.TopHosts[i].TotalReqs > report.TopHosts[j].TotalReqs
	})
	if len(report.TopHosts) > 15 {
		report.TopHosts = report.TopHosts[:15]
	}

	return report, nil
}

// QuerySiteReport aggregates PV, UV, normal requests, WAF blocks, status codes, and bandwidth
// grouped by site/domain over the selected period (today / yesterday / 7d / 30d / custom).
func (s *TrafficStatsStore) QuerySiteReport(
	q model.TrafficStatsQuery,
	knownSites map[string]model.SiteTrafficStatItem,
) (model.SiteTrafficReport, error) {
	startDay, endDay, period, _ := resolveDateRange(q)
	startStr := startDay.Format("2006-01-02")
	endStr := endDay.Format("2006-01-02")
	daysCount := int(endDay.Sub(startDay).Hours()/24) + 1

	s.mu.RLock()
	db := s.db
	dialect := s.dialect
	s.mu.RUnlock()

	report := model.SiteTrafficReport{
		Period:         period,
		StartDate:      startStr,
		EndDate:        endStr,
		DaysCount:      daysCount,
		DatabaseDriver: dialect,
		Sites:          []model.SiteTrafficStatItem{},
	}

	siteMap := make(map[string]*model.SiteTrafficStatItem)
	for h, meta := range knownSites {
		clean := strings.ToLower(strings.TrimSpace(h))
		if clean == "" || clean == "_" || strings.Contains(clean, "*") {
			continue
		}
		cp := meta
		cp.Host = clean
		siteMap[clean] = &cp
	}

	rows, err := db.Query(`
		SELECT host,
		       COALESCE(SUM(total_reqs), 0),
		       COALESCE(SUM(normal_reqs), 0),
		       COALESCE(SUM(blocked_reqs), 0),
		       COALESCE(SUM(monitored_reqs), 0),
		       COALESCE(SUM(uv_count), 0),
		       COALESCE(SUM(bytes_sent), 0),
		       COALESCE(SUM(status_2xx), 0),
		       COALESCE(SUM(status_3xx), 0),
		       COALESCE(SUM(status_4xx), 0),
		       COALESCE(SUM(status_5xx), 0)
		FROM btwaf_traffic_hourly
		WHERE stat_date >= ? AND stat_date <= ?
		GROUP BY host`, startStr, endStr)
	if err != nil {
		return report, err
	}
	defer rows.Close()

	for rows.Next() {
		var host string
		var tot, norm, blk, mon, uv, bytes, s2, s3, s4, s5 int64
		if err := rows.Scan(&host, &tot, &norm, &blk, &mon, &uv, &bytes, &s2, &s3, &s4, &s5); err != nil {
			continue
		}
		clean := strings.ToLower(strings.TrimSpace(host))
		if clean == "" {
			clean = "default"
		}
		it, ok := siteMap[clean]
		if !ok {
			it = &model.SiteTrafficStatItem{
				Host:     clean,
				SiteName: clean,
			}
			if clean == "default" {
				it.SiteName = "默认未绑定域名请求"
			}
			siteMap[clean] = it
		}
		it.TotalReqs += tot
		it.NormalReqs += norm
		it.BlockedReqs += blk
		it.MonitoredReqs += mon
		it.UVCount += uv
		it.BytesSent += bytes
		it.Status2xx += s2
		it.Status3xx += s3
		it.Status4xx += s4
		it.Status5xx += s5

		report.Summary.TotalReqs += tot
		report.Summary.NormalReqs += norm
		report.Summary.BlockedReqs += blk
		report.Summary.MonitoredReqs += mon
		report.Summary.UVCount += uv
		report.Summary.BytesSent += bytes
		report.Summary.Status2xx += s2
		report.Summary.Status3xx += s3
		report.Summary.Status4xx += s4
		report.Summary.Status5xx += s5
	}

	for _, it := range siteMap {
		if it.TotalReqs > 0 {
			report.ActiveSites++
		}
		report.Sites = append(report.Sites, *it)
	}

	sort.Slice(report.Sites, func(i, j int) bool {
		if report.Sites[i].TotalReqs != report.Sites[j].TotalReqs {
			return report.Sites[i].TotalReqs > report.Sites[j].TotalReqs
		}
		return report.Sites[i].Host < report.Sites[j].Host
	})
	report.TotalSites = len(report.Sites)

	return report, nil
}
