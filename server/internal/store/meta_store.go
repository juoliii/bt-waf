package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

const DefaultBlockHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>403 安全拦截 - BT-WAF</title>
<style>
  body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}
  .card{max-width:520px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:36px;box-shadow:0 20px 40px rgba(0,0,0,.4)}
  .badge{display:inline-block;background:#ef444420;color:#f87171;border:1px solid #ef444450;padding:4px 12px;border-radius:999px;font-size:13px;font-weight:600}
  h1{margin:16px 0 10px;font-size:22px;color:#f8fafc}
  p{margin:0 0 20px;color:#94a3b8;line-height:1.6;font-size:14px}
  .meta{background:#0f172a;border-radius:8px;padding:14px;font-family:monospace;font-size:12px;color:#cbd5e1}
  .meta div{margin:4px 0}
</style>
</head>
<body>
  <div class="card">
    <span class="badge">BT-WAF Web 应用防火墙</span>
    <h1>您的请求存在安全风险已被拦截</h1>
    <p>当前访问触发了 Web 安全防护策略。如果您确认这是正常业务请求，请将下方事件 ID 提供给网站管理员排查加白。</p>
    <div class="meta">
      <div>Event ID: {{REQUEST_ID}}</div>
      <div>Client IP: {{CLIENT_IP}}</div>
      <div>Rule ID: {{RULE_ID}}</div>
    </div>
  </div>
</body>
</html>`

type MetaStore struct {
	mu      sync.RWMutex
	db      *sql.DB
	dialect string // "sqlite" | "mysql"
}

func openMetaBackend(dbCfg config.DatabaseConfig, dataDir string) (*sql.DB, string, error) {
	if dbCfg.Driver == "mysql" {
		db, ver, err := OpenAndEnsureMySQL(dbCfg.MySQL)
		if err != nil {
			return nil, "", err
		}
		log.Printf("[store] MetaStore connected to MySQL (%s:%d/%s, server=%s)",
			dbCfg.MySQL.Host, dbCfg.MySQL.Port, dbCfg.MySQL.Database, ver)
		return db, "mysql", nil
	}

	dbPath := filepath.Join(dataDir, "meta.db")
	dsn := dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, "", err
	}
	db.SetMaxOpenConns(4)
	return db, "sqlite", nil
}

func NewMetaStore(dbCfg config.DatabaseConfig, dataDir string) (*MetaStore, error) {
	db, dialect, err := openMetaBackend(dbCfg, dataDir)
	if err != nil {
		// Graceful fallback to local SQLite if configured MySQL is unreachable at boot
		if dbCfg.Driver == "mysql" {
			log.Printf("[store] Warning: MySQL unreachable on boot (%v), falling back to local SQLite until reconfigured", err)
			db, dialect, err = openMetaBackend(config.DatabaseConfig{Driver: "sqlite"}, dataDir)
		}
		if err != nil {
			return nil, err
		}
	}

	if err := migrateMetaSchema(db, dialect); err != nil {
		_ = db.Close()
		return nil, err
	}
	ms := &MetaStore{db: db, dialect: dialect}
	if err := ms.seedDefaults(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return ms, nil
}

func (s *MetaStore) Dialect() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dialect
}

func (s *MetaStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func migrateMetaSchema(db *sql.DB, dialect string) error {
	var stmts []string
	if dialect == "mysql" {
		stmts = []string{
			`CREATE TABLE IF NOT EXISTS admin_users (
				username VARCHAR(128) PRIMARY KEY,
				password_hash VARCHAR(255) NOT NULL,
				updated_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

			`CREATE TABLE IF NOT EXISTS waf_policy (
				id INT PRIMARY KEY,
				payload LONGTEXT NOT NULL,
				updated_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

			`CREATE TABLE IF NOT EXISTS ip_rules (
				id BIGINT PRIMARY KEY AUTO_INCREMENT,
				cidr VARCHAR(64) NOT NULL UNIQUE,
				list_type VARCHAR(16) NOT NULL,
				remark VARCHAR(255) NOT NULL DEFAULT '',
				expires_at BIGINT NOT NULL DEFAULT 0,
				created_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

			`CREATE TABLE IF NOT EXISTS rule_exemptions (
				id BIGINT PRIMARY KEY AUTO_INCREMENT,
				uri VARCHAR(191) NOT NULL,
				rule_id VARCHAR(64) NOT NULL,
				remark VARCHAR(255) NOT NULL DEFAULT '',
				created_at BIGINT NOT NULL,
				UNIQUE KEY uk_uri_rule (uri, rule_id)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

			`CREATE TABLE IF NOT EXISTS custom_rules (
				id VARCHAR(64) PRIMARY KEY,
				name VARCHAR(191) NOT NULL,
				enabled TINYINT NOT NULL DEFAULT 1,
				action VARCHAR(24) NOT NULL,
				logic VARCHAR(16) NOT NULL,
				ban_sec INT NOT NULL DEFAULT 0,
				permanent_ban TINYINT NOT NULL DEFAULT 0,
				rate_window_sec INT NOT NULL DEFAULT 1,
				rate_threshold INT NOT NULL DEFAULT 10,
				priority INT NOT NULL DEFAULT 100,
				conditions_json LONGTEXT NOT NULL,
				created_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

			`CREATE TABLE IF NOT EXISTS managed_sites (
				id BIGINT PRIMARY KEY AUTO_INCREMENT,
				name VARCHAR(191) NOT NULL UNIQUE,
				payload LONGTEXT NOT NULL,
				enabled TINYINT NOT NULL DEFAULT 1,
				updated_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

			`CREATE TABLE IF NOT EXISTS site_waf_overrides (
				host VARCHAR(191) PRIMARY KEY,
				mode VARCHAR(24) NOT NULL,
				cc_threshold INT NOT NULL DEFAULT 0,
				updated_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

			`CREATE TABLE IF NOT EXISTS ssl_certs (
				id BIGINT PRIMARY KEY AUTO_INCREMENT,
				name VARCHAR(191) NOT NULL,
				domains_json TEXT NOT NULL,
				issuer VARCHAR(191) NOT NULL,
				source VARCHAR(32) NOT NULL,
				auto_renew TINYINT NOT NULL DEFAULT 0,
				cert_path VARCHAR(512) NOT NULL,
				key_path VARCHAR(512) NOT NULL,
				not_before BIGINT NOT NULL,
				not_after BIGINT NOT NULL,
				last_renew_at VARCHAR(64) NOT NULL DEFAULT '',
				last_error TEXT NOT NULL,
				created_at BIGINT NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		}
	} else {
		stmts = []string{
			`CREATE TABLE IF NOT EXISTS admin_users (
				username TEXT PRIMARY KEY,
				password_hash TEXT NOT NULL,
				updated_at INTEGER NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS waf_policy (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				payload TEXT NOT NULL,
				updated_at INTEGER NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS ip_rules (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				cidr TEXT NOT NULL UNIQUE,
				list_type TEXT NOT NULL,
				remark TEXT NOT NULL DEFAULT '',
				expires_at INTEGER NOT NULL DEFAULT 0,
				created_at INTEGER NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS rule_exemptions (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				uri TEXT NOT NULL,
				rule_id TEXT NOT NULL,
				remark TEXT NOT NULL DEFAULT '',
				created_at INTEGER NOT NULL,
				UNIQUE(uri, rule_id)
			)`,
			`CREATE TABLE IF NOT EXISTS custom_rules (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				action TEXT NOT NULL,
				logic TEXT NOT NULL,
				ban_sec INTEGER NOT NULL DEFAULT 0,
				permanent_ban INTEGER NOT NULL DEFAULT 0,
				rate_window_sec INTEGER NOT NULL DEFAULT 1,
				rate_threshold INTEGER NOT NULL DEFAULT 10,
				priority INTEGER NOT NULL DEFAULT 100,
				conditions_json TEXT NOT NULL,
				created_at INTEGER NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS managed_sites (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				name TEXT NOT NULL UNIQUE,
				payload TEXT NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				updated_at INTEGER NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS site_waf_overrides (
				host TEXT PRIMARY KEY,
				mode TEXT NOT NULL,
				cc_threshold INTEGER NOT NULL DEFAULT 0,
				updated_at INTEGER NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS ssl_certs (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				name TEXT NOT NULL,
				domains_json TEXT NOT NULL,
				issuer TEXT NOT NULL,
				source TEXT NOT NULL,
				auto_renew INTEGER NOT NULL DEFAULT 0,
				cert_path TEXT NOT NULL,
				key_path TEXT NOT NULL,
				not_before INTEGER NOT NULL,
				not_after INTEGER NOT NULL,
				last_renew_at TEXT NOT NULL DEFAULT '',
				last_error TEXT NOT NULL DEFAULT '',
				created_at INTEGER NOT NULL
			)`,
		}
	}

	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}

	// Non-destructive column upgrades for pre-existing databases
	alterCols := []string{
		`ALTER TABLE custom_rules ADD COLUMN permanent_ban INT NOT NULL DEFAULT 0`,
		`ALTER TABLE custom_rules ADD COLUMN rate_window_sec INT NOT NULL DEFAULT 1`,
		`ALTER TABLE custom_rules ADD COLUMN rate_threshold INT NOT NULL DEFAULT 10`,
	}
	for _, aq := range alterCols {
		_, _ = db.Exec(aq)
	}
	return nil
}

func (s *MetaStore) seedDefaults() error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	var userCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM admin_users`).Scan(&userCount)
	if userCount == 0 {
		initUser := strings.TrimSpace(os.Getenv("BTWAF_ADMIN_USER"))
		initPass := os.Getenv("BTWAF_ADMIN_PASS")
		if initUser != "" && len(initPass) >= 6 {
			hash, err := bcrypt.GenerateFromPassword([]byte(initPass), bcrypt.DefaultCost)
			if err != nil {
				return err
			}
			_, err = db.Exec(`INSERT INTO admin_users(username, password_hash, updated_at) VALUES(?, ?, ?)`,
				initUser, string(hash), time.Now().Unix())
			if err != nil {
				return err
			}
		}
	}

	var polCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM waf_policy`).Scan(&polCount)
	if polCount == 0 {
		defPol := model.WafGlobalPolicy{
			Version:          time.Now().Unix(),
			GlobalMode:       "block",
			CCEnabled:        true,
			CCWindowSec:      10,
			CCThreshold:      150,
			CCBanSec:         600,
			SQLiEnabled:      true,
			XSSEnabled:       true,
			RCEEnabled:       true,
			RCEBanSec:        600,
			TraversalEnabled: true,
			SensitiveEnabled: true,
			ScannerEnabled:   true,
			ScannerBanSec:    300,
			UploadEnabled:    true,
			BlockHTML:        DefaultBlockHTML,
			TrustedProxies:   []string{"127.0.0.1/32"},
			URIWhitelist:     []string{"/healthz", "/.well-known/acme-challenge/"},
		}
		raw, _ := json.Marshal(defPol)
		_, err := db.Exec(`INSERT INTO waf_policy(id, payload, updated_at) VALUES(1, ?, ?)`,
			string(raw), time.Now().Unix())
		if err != nil {
			return err
		}
	}

	return nil
}

// SwitchDatabase dynamically switches MetaStore between SQLite and MySQL at runtime,
// automatically migrating existing configuration into the target database if empty!
func (s *MetaStore) SwitchDatabase(dbCfg config.DatabaseConfig, dataDir string) error {
	// Snapshot current configuration before switching so nothing is lost when migrating to fresh MySQL
	curPol, _ := s.GetGlobalPolicy()
	curIPs, _ := s.ListIPRules("")
	curExs, _ := s.ListExemptions()
	curRules, _ := s.ListCustomRules()
	curSites, _ := s.ListManagedSites()
	curOvs, _ := s.ListSiteWafOverrides()
	curCerts, _ := s.ListCertificates()

	var adminUsers []struct {
		u string
		h string
		t int64
	}
	s.mu.RLock()
	if rows, err := s.db.Query(`SELECT username, password_hash, updated_at FROM admin_users`); err == nil {
		for rows.Next() {
			var u, h string
			var t int64
			if rows.Scan(&u, &h, &t) == nil {
				adminUsers = append(adminUsers, struct {
					u string
					h string
					t int64
				}{u, h, t})
			}
		}
		_ = rows.Close()
	}
	s.mu.RUnlock()

	newDB, newDialect, err := openMetaBackend(dbCfg, dataDir)
	if err != nil {
		return err
	}
	if err := migrateMetaSchema(newDB, newDialect); err != nil {
		_ = newDB.Close()
		return err
	}

	// Check if target DB is brand new (0 sites & 0 users)
	var targetUsers, targetSites int
	_ = newDB.QueryRow(`SELECT COUNT(*) FROM admin_users`).Scan(&targetUsers)
	_ = newDB.QueryRow(`SELECT COUNT(*) FROM managed_sites`).Scan(&targetSites)
	isFreshTarget := targetUsers == 0 && targetSites == 0

	s.mu.Lock()
	oldDB := s.db
	s.db = newDB
	s.dialect = newDialect
	s.mu.Unlock()

	if oldDB != nil {
		_ = oldDB.Close()
	}

	if isFreshTarget {
		for _, au := range adminUsers {
			_, _ = newDB.Exec(`INSERT INTO admin_users(username, password_hash, updated_at) VALUES(?, ?, ?)`, au.u, au.h, au.t)
		}
		rawPol, _ := json.Marshal(curPol)
		_, _ = newDB.Exec(`INSERT INTO waf_policy(id, payload, updated_at) VALUES(1, ?, ?)`, string(rawPol), time.Now().Unix())
		for _, ipr := range curIPs {
			_ = s.AddIPRule(ipr)
		}
		for _, ex := range curExs {
			_ = s.AddExemption(ex)
		}
		for _, cr := range curRules {
			_ = s.SaveCustomRule(cr)
		}
		for _, cert := range curCerts {
			cert.ID = 0
			_, _ = s.SaveCertificate(cert)
		}
		for _, site := range curSites {
			site.ID = 0
			_, _ = s.SaveManagedSite(site)
		}
		for _, ov := range curOvs {
			_ = s.SaveSiteWafOverride(ov)
		}
	}

	return s.seedDefaults()
}

func (s *MetaStore) VerifyAdmin(username, password string) bool {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	var hash string
	err := db.QueryRow(`SELECT password_hash FROM admin_users WHERE username = ?`, username).Scan(&hash)
	if err != nil {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func (s *MetaStore) HasAdminUser() bool {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	var count int
	_ = db.QueryRow(`SELECT COUNT(*) FROM admin_users`).Scan(&count)
	return count > 0
}

func (s *MetaStore) InitFirstAdmin(username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("管理员用户名不能为空")
	}
	if len(password) < 6 {
		return errors.New("密码长度不能少于 6 位")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM admin_users`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return errors.New("系统已完成管理员初始化，请直接登录")
	}
	_, err = s.db.Exec(`INSERT INTO admin_users(username, password_hash, updated_at) VALUES(?, ?, ?)`,
		username, string(hash), time.Now().Unix())
	return err
}

func (s *MetaStore) UpdateAdminPassword(username, newPassword string) error {
	if len(newPassword) < 6 {
		return errors.New("密码长度不能少于 6 位")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	_, err = db.Exec(`UPDATE admin_users SET password_hash = ?, updated_at = ? WHERE username = ?`,
		string(hash), time.Now().Unix(), username)
	return err
}

func (s *MetaStore) GetGlobalPolicy() (model.WafGlobalPolicy, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	var raw string
	var pol model.WafGlobalPolicy
	err := db.QueryRow(`SELECT payload FROM waf_policy WHERE id = 1`).Scan(&raw)
	if err != nil {
		return pol, err
	}
	err = json.Unmarshal([]byte(raw), &pol)
	return pol, err
}

func (s *MetaStore) SaveGlobalPolicy(pol model.WafGlobalPolicy) (model.WafGlobalPolicy, error) {
	pol.Version = time.Now().UnixNano() / 1e6
	if pol.BlockHTML == "" {
		pol.BlockHTML = DefaultBlockHTML
	}
	if pol.TrustedProxies == nil {
		pol.TrustedProxies = []string{"127.0.0.1/32"}
	}
	if pol.URIWhitelist == nil {
		pol.URIWhitelist = []string{}
	}
	raw, err := json.Marshal(pol)
	if err != nil {
		return pol, err
	}
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	_, err = db.Exec(`UPDATE waf_policy SET payload = ?, updated_at = ? WHERE id = 1`,
		string(raw), time.Now().Unix())
	return pol, err
}

func (s *MetaStore) BumpPolicyVersion() {
	if pol, err := s.GetGlobalPolicy(); err == nil {
		_, _ = s.SaveGlobalPolicy(pol)
	}
}

func (s *MetaStore) ListIPRules(listType string) ([]model.IPRule, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	now := time.Now().Unix()
	_, _ = db.Exec(`DELETE FROM ip_rules WHERE expires_at > 0 AND expires_at <= ?`, now)

	query := `SELECT id, cidr, list_type, remark, expires_at, created_at FROM ip_rules`
	var args []any
	if listType != "" {
		query += ` WHERE list_type = ?`
		args = append(args, listType)
	}
	query += ` ORDER BY id DESC`

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := []model.IPRule{}
	for rows.Next() {
		var r model.IPRule
		var ts int64
		if err := rows.Scan(&r.ID, &r.CIDR, &r.ListType, &r.Remark, &r.ExpiresAt, &ts); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(ts, 0)
		res = append(res, r)
	}
	return res, nil
}

func (s *MetaStore) AddIPRule(r model.IPRule) error {
	s.mu.RLock()
	db := s.db
	dialect := s.dialect
	s.mu.RUnlock()

	now := time.Now().Unix()
	var q string
	if dialect == "mysql" {
		q = `INSERT INTO ip_rules(cidr, list_type, remark, expires_at, created_at)
		     VALUES(?, ?, ?, ?, ?)
		     ON DUPLICATE KEY UPDATE list_type=VALUES(list_type), remark=VALUES(remark), expires_at=VALUES(expires_at)`
	} else {
		q = `INSERT INTO ip_rules(cidr, list_type, remark, expires_at, created_at)
		     VALUES(?, ?, ?, ?, ?)
		     ON CONFLICT(cidr) DO UPDATE SET list_type=excluded.list_type, remark=excluded.remark, expires_at=excluded.expires_at`
	}
	_, err := db.Exec(q, r.CIDR, r.ListType, r.Remark, r.ExpiresAt, now)
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) DeleteIPRule(id int64) error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	_, err := db.Exec(`DELETE FROM ip_rules WHERE id = ?`, id)
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) ListExemptions() ([]model.RuleExemption, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	rows, err := db.Query(`SELECT id, uri, rule_id, remark, created_at FROM rule_exemptions ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := []model.RuleExemption{}
	for rows.Next() {
		var ex model.RuleExemption
		var ts int64
		if err := rows.Scan(&ex.ID, &ex.URI, &ex.RuleID, &ex.Remark, &ts); err != nil {
			return nil, err
		}
		ex.CreatedAt = time.Unix(ts, 0)
		res = append(res, ex)
	}
	return res, nil
}

func (s *MetaStore) AddExemption(ex model.RuleExemption) error {
	s.mu.RLock()
	db := s.db
	dialect := s.dialect
	s.mu.RUnlock()

	var q string
	if dialect == "mysql" {
		q = `INSERT INTO rule_exemptions(uri, rule_id, remark, created_at)
		     VALUES(?, ?, ?, ?)
		     ON DUPLICATE KEY UPDATE remark=VALUES(remark)`
	} else {
		q = `INSERT INTO rule_exemptions(uri, rule_id, remark, created_at)
		     VALUES(?, ?, ?, ?)
		     ON CONFLICT(uri, rule_id) DO UPDATE SET remark=excluded.remark`
	}
	_, err := db.Exec(q, ex.URI, ex.RuleID, ex.Remark, time.Now().Unix())
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) DeleteExemption(id int64) error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	_, err := db.Exec(`DELETE FROM rule_exemptions WHERE id = ?`, id)
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) ListCustomRules() ([]model.CustomRule, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	rows, err := db.Query(`
		SELECT id, name, enabled, action, logic, ban_sec, permanent_ban, rate_window_sec, rate_threshold,
		       priority, conditions_json, created_at
		FROM custom_rules ORDER BY priority ASC, created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := []model.CustomRule{}
	for rows.Next() {
		var r model.CustomRule
		var en, perm int
		var condRaw string
		var ts int64
		if err := rows.Scan(
			&r.ID, &r.Name, &en, &r.Action, &r.Logic, &r.BanSec,
			&perm, &r.RateWindowSec, &r.RateThreshold,
			&r.Priority, &condRaw, &ts,
		); err != nil {
			return nil, err
		}
		r.Enabled = en == 1
		r.PermanentBan = perm == 1
		if r.RateWindowSec <= 0 {
			r.RateWindowSec = 1
		}
		if r.RateThreshold <= 0 {
			r.RateThreshold = 10
		}
		r.CreatedAt = time.Unix(ts, 0)
		_ = json.Unmarshal([]byte(condRaw), &r.Conditions)
		if r.Conditions == nil {
			r.Conditions = []model.RuleCondition{}
		}
		res = append(res, r)
	}
	return res, nil
}

func (s *MetaStore) SaveCustomRule(r model.CustomRule) error {
	if r.Conditions == nil {
		r.Conditions = []model.RuleCondition{}
	}
	if r.RateWindowSec <= 0 {
		r.RateWindowSec = 1
	}
	if r.RateThreshold <= 0 {
		r.RateThreshold = 10
	}
	condRaw, err := json.Marshal(r.Conditions)
	if err != nil {
		return err
	}
	en := 0
	if r.Enabled {
		en = 1
	}
	perm := 0
	if r.PermanentBan {
		perm = 1
	}
	ts := r.CreatedAt.Unix()
	if ts <= 0 {
		ts = time.Now().Unix()
	}

	s.mu.RLock()
	db := s.db
	dialect := s.dialect
	s.mu.RUnlock()

	var q string
	if dialect == "mysql" {
		q = `INSERT INTO custom_rules(
			id, name, enabled, action, logic, ban_sec, permanent_ban, rate_window_sec, rate_threshold,
			priority, conditions_json, created_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			name=VALUES(name), enabled=VALUES(enabled), action=VALUES(action),
			logic=VALUES(logic), ban_sec=VALUES(ban_sec), permanent_ban=VALUES(permanent_ban),
			rate_window_sec=VALUES(rate_window_sec), rate_threshold=VALUES(rate_threshold),
			priority=VALUES(priority), conditions_json=VALUES(conditions_json)`
	} else {
		q = `INSERT INTO custom_rules(
			id, name, enabled, action, logic, ban_sec, permanent_ban, rate_window_sec, rate_threshold,
			priority, conditions_json, created_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name, enabled=excluded.enabled, action=excluded.action,
			logic=excluded.logic, ban_sec=excluded.ban_sec, permanent_ban=excluded.permanent_ban,
			rate_window_sec=excluded.rate_window_sec, rate_threshold=excluded.rate_threshold,
			priority=excluded.priority, conditions_json=excluded.conditions_json`
	}
	_, err = db.Exec(q,
		r.ID, r.Name, en, r.Action, r.Logic, r.BanSec, perm, r.RateWindowSec, r.RateThreshold,
		r.Priority, string(condRaw), ts,
	)
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) DeleteCustomRule(id string) error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	_, err := db.Exec(`DELETE FROM custom_rules WHERE id = ?`, id)
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) ListManagedSites() ([]model.ManagedSite, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	rows, err := db.Query(`SELECT id, payload, enabled, updated_at FROM managed_sites ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := []model.ManagedSite{}
	for rows.Next() {
		var id int64
		var raw string
		var en int
		var ts int64
		if err := rows.Scan(&id, &raw, &en, &ts); err != nil {
			return nil, err
		}
		var site model.ManagedSite
		if err := json.Unmarshal([]byte(raw), &site); err == nil {
			site.ID = id
			site.Enabled = en == 1
			site.UpdatedAt = time.Unix(ts, 0)
			site.Normalize()
			res = append(res, site)
		}
	}
	return res, nil
}

func (s *MetaStore) GetManagedSite(id int64) (model.ManagedSite, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	var raw string
	var en int
	var ts int64
	var site model.ManagedSite
	err := db.QueryRow(`SELECT payload, enabled, updated_at FROM managed_sites WHERE id = ?`, id).Scan(&raw, &en, &ts)
	if err != nil {
		return site, err
	}
	err = json.Unmarshal([]byte(raw), &site)
	site.ID = id
	site.Enabled = en == 1
	site.UpdatedAt = time.Unix(ts, 0)
	site.Normalize()
	return site, err
}

func (s *MetaStore) SaveManagedSite(site model.ManagedSite) (model.ManagedSite, error) {
	site.Normalize()
	now := time.Now()
	site.UpdatedAt = now
	en := 0
	if site.Enabled {
		en = 1
	}
	raw, err := json.Marshal(site)
	if err != nil {
		return site, err
	}

	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if site.ID == 0 {
		res, err := db.Exec(`INSERT INTO managed_sites(name, payload, enabled, updated_at) VALUES(?, ?, ?, ?)`,
			site.Name, string(raw), en, now.Unix())
		if err != nil {
			return site, err
		}
		site.ID, _ = res.LastInsertId()
		raw2, _ := json.Marshal(site)
		_, _ = db.Exec(`UPDATE managed_sites SET payload = ? WHERE id = ?`, string(raw2), site.ID)
	} else {
		_, err := db.Exec(`UPDATE managed_sites SET name = ?, payload = ?, enabled = ?, updated_at = ? WHERE id = ?`,
			site.Name, string(raw), en, now.Unix(), site.ID)
		if err != nil {
			return site, err
		}
	}
	s.BumpPolicyVersion()
	return site, nil
}

func (s *MetaStore) DeleteManagedSite(id int64) error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	_, err := db.Exec(`DELETE FROM managed_sites WHERE id = ?`, id)
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) ListSiteWafOverrides() ([]model.SiteWafOverride, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	rows, err := db.Query(`SELECT host, mode, cc_threshold FROM site_waf_overrides ORDER BY host ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := []model.SiteWafOverride{}
	for rows.Next() {
		var o model.SiteWafOverride
		if err := rows.Scan(&o.Host, &o.Mode, &o.CCThreshold); err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

func (s *MetaStore) SaveSiteWafOverride(o model.SiteWafOverride) error {
	s.mu.RLock()
	db := s.db
	dialect := s.dialect
	s.mu.RUnlock()

	var q string
	if dialect == "mysql" {
		q = `INSERT INTO site_waf_overrides(host, mode, cc_threshold, updated_at)
		     VALUES(?, ?, ?, ?)
		     ON DUPLICATE KEY UPDATE mode=VALUES(mode), cc_threshold=VALUES(cc_threshold), updated_at=VALUES(updated_at)`
	} else {
		q = `INSERT INTO site_waf_overrides(host, mode, cc_threshold, updated_at)
		     VALUES(?, ?, ?, ?)
		     ON CONFLICT(host) DO UPDATE SET mode=excluded.mode, cc_threshold=excluded.cc_threshold, updated_at=excluded.updated_at`
	}
	_, err := db.Exec(q, o.Host, o.Mode, o.CCThreshold, time.Now().Unix())
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) DeleteSiteWafOverride(host string) error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	_, err := db.Exec(`DELETE FROM site_waf_overrides WHERE host = ?`, host)
	if err == nil {
		s.BumpPolicyVersion()
	}
	return err
}

func (s *MetaStore) ListCertificates() ([]model.SSLCertificate, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	rows, err := db.Query(`
		SELECT id, name, domains_json, issuer, source, auto_renew, cert_path, key_path,
		       not_before, not_after, last_renew_at, last_error, created_at
		FROM ssl_certs ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := time.Now()
	res := []model.SSLCertificate{}
	for rows.Next() {
		var c model.SSLCertificate
		var domRaw string
		var ar int
		var nb, na, ca int64
		if err := rows.Scan(&c.ID, &c.Name, &domRaw, &c.Issuer, &c.Source, &ar,
			&c.CertPath, &c.KeyPath, &nb, &na, &c.LastRenewAt, &c.LastError, &ca); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(domRaw), &c.Domains)
		c.AutoRenew = ar == 1
		c.NotBefore = time.Unix(nb, 0)
		c.NotAfter = time.Unix(na, 0)
		c.CreatedAt = time.Unix(ca, 0)
		c.DaysLeft = int(c.NotAfter.Sub(now).Hours() / 24)
		res = append(res, c)
	}
	return res, nil
}

func (s *MetaStore) GetCertificate(id int64) (model.SSLCertificate, error) {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	var c model.SSLCertificate
	var domRaw string
	var ar int
	var nb, na, ca int64
	err := db.QueryRow(`
		SELECT id, name, domains_json, issuer, source, auto_renew, cert_path, key_path,
		       not_before, not_after, last_renew_at, last_error, created_at
		FROM ssl_certs WHERE id = ?`, id).Scan(&c.ID, &c.Name, &domRaw, &c.Issuer, &c.Source, &ar,
		&c.CertPath, &c.KeyPath, &nb, &na, &c.LastRenewAt, &c.LastError, &ca)
	if err != nil {
		return c, err
	}
	_ = json.Unmarshal([]byte(domRaw), &c.Domains)
	c.AutoRenew = ar == 1
	c.NotBefore = time.Unix(nb, 0)
	c.NotAfter = time.Unix(na, 0)
	c.CreatedAt = time.Unix(ca, 0)
	c.DaysLeft = int(c.NotAfter.Sub(time.Now()).Hours() / 24)
	return c, nil
}

func (s *MetaStore) SaveCertificate(c model.SSLCertificate) (model.SSLCertificate, error) {
	domRaw, _ := json.Marshal(c.Domains)
	ar := 0
	if c.AutoRenew {
		ar = 1
	}

	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	if c.ID == 0 {
		now := time.Now().Unix()
		res, err := db.Exec(`
			INSERT INTO ssl_certs(name, domains_json, issuer, source, auto_renew, cert_path, key_path,
			                      not_before, not_after, last_renew_at, last_error, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.Name, string(domRaw), c.Issuer, c.Source, ar, c.CertPath, c.KeyPath,
			c.NotBefore.Unix(), c.NotAfter.Unix(), c.LastRenewAt, c.LastError, now)
		if err != nil {
			return c, err
		}
		c.ID, _ = res.LastInsertId()
	} else {
		_, err := db.Exec(`
			UPDATE ssl_certs SET name=?, domains_json=?, issuer=?, auto_renew=?, cert_path=?, key_path=?,
			                     not_before=?, not_after=?, last_renew_at=?, last_error=?
			WHERE id=?`,
			c.Name, string(domRaw), c.Issuer, ar, c.CertPath, c.KeyPath,
			c.NotBefore.Unix(), c.NotAfter.Unix(), c.LastRenewAt, c.LastError, c.ID)
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

func (s *MetaStore) DeleteCertificate(id int64) error {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()

	_, err := db.Exec(`DELETE FROM ssl_certs WHERE id = ?`, id)
	return err
}

func (s *MetaStore) BuildSyncPayload() (model.NginxSyncPayload, error) {
	pol, err := s.GetGlobalPolicy()
	if err != nil {
		return model.NginxSyncPayload{}, err
	}
	ipRules, _ := s.ListIPRules("")
	wl := []string{}
	bl := []string{}
	for _, r := range ipRules {
		if r.ListType == "white" {
			wl = append(wl, r.CIDR)
		} else if r.ListType == "black" {
			bl = append(bl, r.CIDR)
		}
	}

	exs, _ := s.ListExemptions()
	exWire := make([]model.ExemptionWire, 0, len(exs))
	for _, ex := range exs {
		exWire = append(exWire, model.ExemptionWire{URI: ex.URI, RuleID: ex.RuleID})
	}

	siteModeMap := map[string]model.SiteWafOverride{}
	overrides, _ := s.ListSiteWafOverrides()
	for _, o := range overrides {
		siteModeMap[o.Host] = o
	}
	managedSites, _ := s.ListManagedSites()
	for _, ms := range managedSites {
		if !ms.Enabled {
			continue
		}
		mode := ms.WafMode
		if mode == "" || mode == "inherit" {
			if ms.CCThreshold <= 0 {
				continue
			}
			mode = pol.GlobalMode
		}
		for _, dom := range ms.Domains {
			if dom != "" && dom != "_" {
				siteModeMap[dom] = model.SiteWafOverride{
					Host:        dom,
					Mode:        mode,
					CCThreshold: ms.CCThreshold,
				}
			}
		}
	}
	siteModes := make([]model.SiteWafOverride, 0, len(siteModeMap))
	for _, v := range siteModeMap {
		siteModes = append(siteModes, v)
	}

	customRules, _ := s.ListCustomRules()
	activeCustom := make([]model.CustomRule, 0, len(customRules))
	for _, cr := range customRules {
		if cr.Enabled {
			activeCustom = append(activeCustom, cr)
		}
	}

	return model.NginxSyncPayload{
		Version:               pol.Version,
		GlobalMode:            pol.GlobalMode,
		CCEnabled:             pol.CCEnabled,
		CCWindowSec:           pol.CCWindowSec,
		CCThreshold:           pol.CCThreshold,
		CCBanSec:              pol.CCBanSec,
		CCPermanentBan:        pol.CCPermanentBan,
		SQLiEnabled:           pol.SQLiEnabled,
		SQLiBanSec:            pol.SQLiBanSec,
		SQLiPermanentBan:      pol.SQLiPermanentBan,
		XSSEnabled:            pol.XSSEnabled,
		XSSBanSec:             pol.XSSBanSec,
		XSSPermanentBan:       pol.XSSPermanentBan,
		RCEEnabled:            pol.RCEEnabled,
		RCEBanSec:             pol.RCEBanSec,
		RCEPermanentBan:       pol.RCEPermanentBan,
		TraversalEnabled:      pol.TraversalEnabled,
		TraversalBanSec:       pol.TraversalBanSec,
		TraversalPermanentBan: pol.TraversalPermanentBan,
		SensitiveEnabled:      pol.SensitiveEnabled,
		SensitiveBanSec:       pol.SensitiveBanSec,
		SensitivePermanentBan: pol.SensitivePermanentBan,
		ScannerEnabled:        pol.ScannerEnabled,
		ScannerBanSec:         pol.ScannerBanSec,
		ScannerPermanentBan:   pol.ScannerPermanentBan,
		UploadEnabled:         pol.UploadEnabled,
		UploadBanSec:          pol.UploadBanSec,
		UploadPermanentBan:    pol.UploadPermanentBan,
		BlockHTML:             pol.BlockHTML,
		TrustedProxies:        pol.TrustedProxies,
		IPWhitelist:           wl,
		IPBlacklist:           bl,
		URIWhitelist:          pol.URIWhitelist,
		Exemptions:            exWire,
		SiteModes:             siteModes,
		CustomRules:           activeCustom,
	}, nil
}
