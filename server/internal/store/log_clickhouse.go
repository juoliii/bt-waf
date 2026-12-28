package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"
)

// ClickHouseDriver persists high-throughput WAF logs to ClickHouse over its native HTTP JSONEachRow API.
type ClickHouseDriver struct {
	baseURL  string
	database string
	user     string
	password string
	client   *http.Client
}

func NewClickHouseDriver(cfg config.LogStorageConfig) (*ClickHouseDriver, error) {
	base := strings.TrimRight(cfg.ClickHouseURL, "/")
	if base == "" {
		return nil, fmt.Errorf("ClickHouse URL 不能为空")
	}
	db := cfg.ClickHouseDatabase
	if db == "" {
		db = "btwaf"
	}
	ret := cfg.RetentionDays
	if ret <= 0 {
		ret = 30
	}

	d := &ClickHouseDriver{
		baseURL:  base,
		database: db,
		user:     cfg.ClickHouseUser,
		password: cfg.ClickHousePassword,
		client:   &http.Client{Timeout: 8 * time.Second},
	}

	if err := d.execSQL(fmt.Sprintf("CREATE DATABASE IF NOT EXISTS %s", db)); err != nil {
		return nil, fmt.Errorf("连接 ClickHouse 失败: %w", err)
	}

	ddl := fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS %s.attack_logs (
	request_id String,
	timestamp Int64,
	last_seen_at Int64,
	hit_count Int64,
	client_ip String,
	host String,
	method String,
	uri String,
	user_agent String,
	rule_id String,
	attack_type LowCardinality(String),
	action LowCardinality(String),
	matched_field String,
	matched_payload String,
	raw_request String CODEC(ZSTD(3)),
	event_date Date DEFAULT toDate(fromUnixTimestamp(timestamp))
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_date)
ORDER BY (timestamp, host, attack_type, client_ip)
TTL event_date + INTERVAL %d DAY
`, db, ret)

	if err := d.execSQL(ddl); err != nil {
		return nil, fmt.Errorf("初始化 ClickHouse 表结构失败: %w", err)
	}

	return d, nil
}

func (d *ClickHouseDriver) DriverName() string {
	return "clickhouse"
}

func (d *ClickHouseDriver) doRequest(query string, body io.Reader) ([]byte, error) {
	u := d.baseURL + "/?query=" + url.QueryEscape(query)
	req, err := http.NewRequest(http.MethodPost, u, body)
	if err != nil {
		return nil, err
	}
	if d.user != "" {
		req.Header.Set("X-ClickHouse-User", d.user)
	}
	if d.password != "" {
		req.Header.Set("X-ClickHouse-Key", d.password)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ClickHouse HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (d *ClickHouseDriver) execSQL(sqlStr string) error {
	_, err := d.doRequest(sqlStr, nil)
	return err
}

func (d *ClickHouseDriver) WriteBatch(events []model.AttackLogEvent) error {
	if len(events) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, ev := range events {
		_ = enc.Encode(ev)
	}
	q := fmt.Sprintf("INSERT INTO %s.attack_logs FORMAT JSONEachRow", d.database)
	_, err := d.doRequest(q, &buf)
	return err
}

func chEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

func (d *ClickHouseDriver) QueryLogs(f model.LogQueryFilter) ([]model.AttackLogEvent, int64, error) {
	if f.Page <= 0 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 200 {
		f.PageSize = 20
	}

	var conds []string
	if f.StartTime > 0 {
		conds = append(conds, fmt.Sprintf("timestamp >= %d", f.StartTime))
	}
	if f.EndTime > 0 {
		conds = append(conds, fmt.Sprintf("timestamp <= %d", f.EndTime))
	}
	if f.ClientIP != "" {
		conds = append(conds, fmt.Sprintf("positionCaseInsensitive(client_ip, '%s') > 0", chEscape(f.ClientIP)))
	}
	if f.Host != "" {
		conds = append(conds, fmt.Sprintf("positionCaseInsensitive(host, '%s') > 0", chEscape(f.Host)))
	}
	if f.AttackType != "" {
		conds = append(conds, fmt.Sprintf("attack_type = '%s'", chEscape(f.AttackType)))
	}
	if f.Action != "" {
		conds = append(conds, fmt.Sprintf("action = '%s'", chEscape(f.Action)))
	}
	if f.RuleID != "" {
		conds = append(conds, fmt.Sprintf("rule_id = '%s'", chEscape(f.RuleID)))
	}
	if f.Keyword != "" {
		kw := chEscape(f.Keyword)
		conds = append(conds, fmt.Sprintf("(positionCaseInsensitive(uri, '%s') > 0 OR positionCaseInsensitive(matched_payload, '%s') > 0 OR request_id = '%s')", kw, kw, kw))
	}

	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	var countResp struct {
		Data []struct {
			Cnt int64 `json:"cnt"`
		} `json:"data"`
	}
	cntRaw, err := d.doRequest(fmt.Sprintf("SELECT toInt64(count()) AS cnt FROM %s.attack_logs%s FORMAT JSON", d.database, where), nil)
	if err != nil {
		return nil, 0, err
	}
	_ = json.Unmarshal(cntRaw, &countResp)
	var total int64
	if len(countResp.Data) > 0 {
		total = countResp.Data[0].Cnt
	}

	offset := (f.Page - 1) * f.PageSize
	listSQL := fmt.Sprintf(`
SELECT request_id, timestamp, last_seen_at, hit_count, client_ip, host, method, uri,
       user_agent, rule_id, attack_type, action, matched_field, matched_payload, raw_request
FROM %s.attack_logs%s
ORDER BY timestamp DESC
LIMIT %d OFFSET %d
FORMAT JSONEachRow`, d.database, where, f.PageSize, offset)

	raw, err := d.doRequest(listSQL, nil)
	if err != nil {
		return nil, 0, err
	}

	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	results := make([]model.AttackLogEvent, 0, len(lines))
	for i, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ev model.AttackLogEvent
		if err := json.Unmarshal(line, &ev); err == nil {
			ev.ID = int64(offset + i + 1)
			results = append(results, ev)
		}
	}
	return results, total, nil
}

func (d *ClickHouseDriver) PurgeExpired(retentionDays int) error {
	// Handled natively by ClickHouse MergeTree partition TTL
	return nil
}

func (d *ClickHouseDriver) Close() error {
	return nil
}

// VictoriaLogsDriver provides lightweight high-speed log ingestion/querying via VictoriaLogs HTTP API.
type VictoriaLogsDriver struct {
	baseURL string
	client  *http.Client
}

func NewVictoriaLogsDriver(cfg config.LogStorageConfig) (*VictoriaLogsDriver, error) {
	base := strings.TrimRight(cfg.VictoriaLogsURL, "/")
	if base == "" {
		return nil, fmt.Errorf("VictoriaLogs URL 不能为空")
	}
	d := &VictoriaLogsDriver{
		baseURL: base,
		client:  &http.Client{Timeout: 8 * time.Second},
	}
	resp, err := d.client.Get(base + "/health")
	if err != nil {
		return nil, fmt.Errorf("连接 VictoriaLogs 失败: %w", err)
	}
	_ = resp.Body.Close()
	return d, nil
}

func (d *VictoriaLogsDriver) DriverName() string {
	return "victorialogs"
}

func (d *VictoriaLogsDriver) WriteBatch(events []model.AttackLogEvent) error {
	if len(events) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, ev := range events {
		row := map[string]any{
			"_msg":            ev.RuleID + " " + ev.URI,
			"_time":           time.Unix(ev.Timestamp, 0).UTC().Format(time.RFC3339),
			"request_id":      ev.RequestID,
			"timestamp":       ev.Timestamp,
			"last_seen_at":    ev.LastSeenAt,
			"hit_count":       ev.HitCount,
			"client_ip":       ev.ClientIP,
			"host":            ev.Host,
			"method":          ev.Method,
			"uri":             ev.URI,
			"user_agent":      ev.UserAgent,
			"rule_id":         ev.RuleID,
			"attack_type":     ev.AttackType,
			"action":          ev.Action,
			"matched_field":   ev.MatchedField,
			"matched_payload": ev.MatchedPayload,
			"raw_request":     ev.RawRequest,
		}
		_ = enc.Encode(row)
	}

	u := d.baseURL + "/insert/jsonline?_stream_fields=host,attack_type,action"
	resp, err := d.client.Post(u, "application/stream+json", &buf)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("VictoriaLogs HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return nil
}

func (d *VictoriaLogsDriver) QueryLogs(f model.LogQueryFilter) ([]model.AttackLogEvent, int64, error) {
	if f.Page <= 0 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 200 {
		f.PageSize = 20
	}
	parts := []string{"*"}
	if f.AttackType != "" {
		parts = append(parts, fmt.Sprintf("attack_type:%q", f.AttackType))
	}
	if f.Action != "" {
		parts = append(parts, fmt.Sprintf("action:%q", f.Action))
	}
	if f.ClientIP != "" {
		parts = append(parts, fmt.Sprintf("client_ip:%q", f.ClientIP))
	}
	if f.Host != "" {
		parts = append(parts, fmt.Sprintf("host:%q", f.Host))
	}
	if f.Keyword != "" {
		parts = append(parts, fmt.Sprintf("%q", f.Keyword))
	}
	limit := f.Page * f.PageSize
	q := strings.Join(parts, " AND ") + fmt.Sprintf(" | sort by (_time) desc | limit %d", limit)

	form := url.Values{}
	form.Set("query", q)
	resp, err := d.client.PostForm(d.baseURL+"/select/logsql/query", form)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, 0, fmt.Errorf("VictoriaLogs query HTTP %d: %s", resp.StatusCode, string(raw))
	}

	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	all := make([]model.AttackLogEvent, 0, len(lines))
	for i, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ev model.AttackLogEvent
		if err := json.Unmarshal(line, &ev); err == nil {
			ev.ID = int64(i + 1)
			all = append(all, ev)
		}
	}
	start := (f.Page - 1) * f.PageSize
	if start >= len(all) {
		return []model.AttackLogEvent{}, int64(len(all)), nil
	}
	end := start + f.PageSize
	if end > len(all) {
		end = len(all)
	}
	return all[start:end], int64(len(all)), nil
}

func (d *VictoriaLogsDriver) PurgeExpired(retentionDays int) error {
	return nil
}

func (d *VictoriaLogsDriver) Close() error {
	return nil
}
