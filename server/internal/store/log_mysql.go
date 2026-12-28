package store

import (
	"database/sql"
	"strings"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"
)

// MySQLLogDriver persists deduplicated WAF attack logs into MySQL / MariaDB using multi-row batch inserts.
type MySQLLogDriver struct {
	db *sql.DB
}

func NewMySQLLogDriver(mcfg config.MySQLConfig) (*MySQLLogDriver, error) {
	db, _, err := OpenAndEnsureMySQL(mcfg)
	if err != nil {
		return nil, err
	}

	ddl := `
CREATE TABLE IF NOT EXISTS btwaf_attack_logs (
	id BIGINT PRIMARY KEY AUTO_INCREMENT,
	request_id VARCHAR(48) NOT NULL,
	timestamp BIGINT NOT NULL,
	last_seen_at BIGINT NOT NULL,
	hit_count BIGINT NOT NULL DEFAULT 1,
	client_ip VARCHAR(64) NOT NULL,
	host VARCHAR(191) NOT NULL,
	method VARCHAR(24) NOT NULL,
	uri VARCHAR(1024) NOT NULL,
	user_agent VARCHAR(512) NOT NULL,
	rule_id VARCHAR(64) NOT NULL,
	attack_type VARCHAR(32) NOT NULL,
	action VARCHAR(24) NOT NULL,
	matched_field VARCHAR(64) NOT NULL,
	matched_payload VARCHAR(512) NOT NULL,
	raw_request LONGTEXT NOT NULL,
	INDEX idx_btwaf_log_ts (timestamp),
	INDEX idx_btwaf_log_ip (client_ip),
	INDEX idx_btwaf_log_host (host),
	INDEX idx_btwaf_log_type (attack_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

	if _, err := db.Exec(ddl); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &MySQLLogDriver{db: db}, nil
}

func (d *MySQLLogDriver) DriverName() string {
	return "mysql"
}

func (d *MySQLLogDriver) WriteBatch(events []model.AttackLogEvent) error {
	if len(events) == 0 {
		return nil
	}

	const chunkSize = 200
	for start := 0; start < len(events); start += chunkSize {
		end := start + chunkSize
		if end > len(events) {
			end = len(events)
		}
		chunk := events[start:end]

		var sb strings.Builder
		sb.WriteString(`INSERT INTO btwaf_attack_logs(
			request_id, timestamp, last_seen_at, hit_count, client_ip, host, method, uri,
			user_agent, rule_id, attack_type, action, matched_field, matched_payload, raw_request
		) VALUES `)

		args := make([]any, 0, len(chunk)*15)
		for i, ev := range chunk {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString("(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")

			uri := ev.URI
			if len(uri) > 1000 {
				uri = uri[:1000]
			}
			ua := ev.UserAgent
			if len(ua) > 500 {
				ua = ua[:500]
			}
			mp := ev.MatchedPayload
			if len(mp) > 500 {
				mp = mp[:500]
			}

			args = append(args,
				ev.RequestID, ev.Timestamp, ev.LastSeenAt, ev.HitCount,
				ev.ClientIP, ev.Host, ev.Method, uri,
				ua, ev.RuleID, ev.AttackType, ev.Action,
				ev.MatchedField, mp, ev.RawRequest,
			)
		}

		if _, err := d.db.Exec(sb.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

func (d *MySQLLogDriver) QueryLogs(f model.LogQueryFilter) ([]model.AttackLogEvent, int64, error) {
	if f.Page <= 0 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 200 {
		f.PageSize = 20
	}

	whereSQL, whereArgs := buildWhereClause(f)

	var total int64
	if err := d.db.QueryRow("SELECT COUNT(*) FROM btwaf_attack_logs"+whereSQL, whereArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 {
		return []model.AttackLogEvent{}, 0, nil
	}

	offset := (f.Page - 1) * f.PageSize
	q := `SELECT id, request_id, timestamp, last_seen_at, hit_count, client_ip, host, method, uri,
	             user_agent, rule_id, attack_type, action, matched_field, matched_payload, raw_request
	      FROM btwaf_attack_logs` + whereSQL + ` ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?`
	qArgs := append(append([]any{}, whereArgs...), f.PageSize, offset)

	rows, err := d.db.Query(q, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	results := make([]model.AttackLogEvent, 0, f.PageSize)
	for rows.Next() {
		var ev model.AttackLogEvent
		if err := rows.Scan(
			&ev.ID, &ev.RequestID, &ev.Timestamp, &ev.LastSeenAt, &ev.HitCount,
			&ev.ClientIP, &ev.Host, &ev.Method, &ev.URI,
			&ev.UserAgent, &ev.RuleID, &ev.AttackType, &ev.Action,
			&ev.MatchedField, &ev.MatchedPayload, &ev.RawRequest,
		); err == nil {
			results = append(results, ev)
		}
	}
	return results, total, nil
}

func (d *MySQLLogDriver) PurgeExpired(retentionDays int) error {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := time.Now().AddDate(0, 0, -retentionDays).Unix()
	_, err := d.db.Exec(`DELETE FROM btwaf_attack_logs WHERE timestamp < ? LIMIT 50000`, cutoff)
	return err
}

func (d *MySQLLogDriver) Close() error {
	if d.db != nil {
		return d.db.Close()
	}
	return nil
}
