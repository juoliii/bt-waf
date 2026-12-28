package config

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"gopkg.in/yaml.v3"
)

type MySQLConfig struct {
	Host         string `yaml:"host" json:"host"`
	Port         int    `yaml:"port" json:"port"`
	User         string `yaml:"user" json:"user"`
	Password     string `yaml:"password" json:"password"`
	Database     string `yaml:"database" json:"database"`
	Charset      string `yaml:"charset" json:"charset"`
	MaxOpenConns int    `yaml:"max_open_conns" json:"max_open_conns"`
	MaxIdleConns int    `yaml:"max_idle_conns" json:"max_idle_conns"`
}

type DatabaseConfig struct {
	Driver string      `yaml:"driver" json:"driver"` // "sqlite" | "mysql"
	MySQL  MySQLConfig `yaml:"mysql" json:"mysql"`
}

type NginxConfig struct {
	BinaryPath      string `yaml:"binary_path" json:"binary_path"`
	MainConfPath    string `yaml:"main_conf_path" json:"main_conf_path"`
	ManagedSitesDir string `yaml:"managed_sites_dir" json:"managed_sites_dir"`
	CertsDir        string `yaml:"certs_dir" json:"certs_dir"`
	BackupDir       string `yaml:"backup_dir" json:"backup_dir"`
	AdminAPIURL     string `yaml:"admin_api_url" json:"admin_api_url"`
	AdminToken      string `yaml:"admin_token" json:"admin_token"`
	LogListenAddr   string `yaml:"log_listen_addr" json:"log_listen_addr"`
}

type LogStorageConfig struct {
	Driver             string `yaml:"driver" json:"driver"` // "mysql" | "sqlite_sharded" | "clickhouse" | "victorialogs"
	RetentionDays      int    `yaml:"retention_days" json:"retention_days"`
	BatchFlushMs       int    `yaml:"batch_flush_ms" json:"batch_flush_ms"`
	DedupWindowSec     int    `yaml:"dedup_window_sec" json:"dedup_window_sec"`
	ClickHouseURL      string `yaml:"clickhouse_url" json:"clickhouse_url"`
	ClickHouseDatabase string `yaml:"clickhouse_database" json:"clickhouse_database"`
	ClickHouseUser     string `yaml:"clickhouse_user" json:"clickhouse_user"`
	ClickHousePassword string `yaml:"clickhouse_password" json:"clickhouse_password"`
	VictoriaLogsURL    string `yaml:"victorialogs_url" json:"victorialogs_url"`
}

// CertAutoRenewConfig controls the optional ACME/Let's Encrypt auto-renewal worker.
// Disabled by default (Enabled: false) so startup never forces certificate renewal.
type CertAutoRenewConfig struct {
	Enabled            bool   `yaml:"enabled" json:"enabled"`
	Email              string `yaml:"email" json:"email"`
	DirectoryURL       string `yaml:"directory_url" json:"directory_url"`
	WebrootPath        string `yaml:"webroot_path" json:"webroot_path"`
	RenewBeforeDays    int    `yaml:"renew_before_days" json:"renew_before_days"`
	CheckIntervalHours int    `yaml:"check_interval_hours" json:"check_interval_hours"`
}

type AppConfig struct {
	mu            sync.RWMutex        `yaml:"-" json:"-"`
	ConfigPath    string              `yaml:"-" json:"-"`
	ListenAddr    string              `yaml:"listen_addr" json:"listen_addr"`
	DataDir       string              `yaml:"data_dir" json:"data_dir"`
	AuthSecret    string              `yaml:"auth_secret" json:"-"`
	Database      DatabaseConfig      `yaml:"database" json:"database"`
	Nginx         NginxConfig         `yaml:"nginx" json:"nginx"`
	LogStorage    LogStorageConfig    `yaml:"log_storage" json:"log_storage"`
	CertAutoRenew CertAutoRenewConfig `yaml:"cert_auto_renew" json:"cert_auto_renew"`
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func detectNginxBinary() (string, string) {
	if runtime.GOOS == "windows" {
		return "nginx.exe", "./data/nginx/nginx.conf"
	}
	candidates := []struct {
		bin  string
		conf string
	}{
		{"/usr/sbin/nginx", "/etc/nginx/nginx.conf"},
		{"/usr/local/nginx/sbin/nginx", "/usr/local/nginx/conf/nginx.conf"},
		{"/www/server/nginx/sbin/nginx", "/www/server/nginx/conf/nginx.conf"},
	}
	for _, c := range candidates {
		if _, err := os.Stat(c.bin); err == nil {
			return c.bin, c.conf
		}
	}
	return "nginx", "/etc/nginx/nginx.conf"
}

func DefaultConfig(dataDir string) *AppConfig {
	bin, conf := detectNginxBinary()
	return &AppConfig{
		ListenAddr: ":9443",
		DataDir:    dataDir,
		AuthSecret: randomHex(24),
		Database: DatabaseConfig{
			Driver: "sqlite",
			MySQL: MySQLConfig{
				Host:         "127.0.0.1",
				Port:         3306,
				User:         "root",
				Password:     "",
				Database:     "btwaf",
				Charset:      "utf8mb4",
				MaxOpenConns: 25,
				MaxIdleConns: 10,
			},
		},
		Nginx: NginxConfig{
			BinaryPath:      bin,
			MainConfPath:    conf,
			ManagedSitesDir: filepath.Join(dataDir, "nginx", "sites"),
			CertsDir:        filepath.Join(dataDir, "nginx", "certs"),
			BackupDir:       filepath.Join(dataDir, "nginx", "backups"),
			AdminAPIURL:     "http://127.0.0.1:18089/__btwaf_admin",
			AdminToken:      randomHex(16),
			LogListenAddr:   "127.0.0.1:19514",
		},
		LogStorage: LogStorageConfig{
			Driver:             "sqlite_sharded",
			RetentionDays:      30,
			BatchFlushMs:       500,
			DedupWindowSec:     10,
			ClickHouseURL:      "http://127.0.0.1:8123",
			ClickHouseDatabase: "btwaf",
			ClickHouseUser:     "default",
			VictoriaLogsURL:    "http://127.0.0.1:9428",
		},
		CertAutoRenew: CertAutoRenewConfig{
			Enabled:            false,
			Email:              "",
			DirectoryURL:       "https://acme-v02.api.letsencrypt.org/directory",
			WebrootPath:        filepath.Join(dataDir, "acme-webroot"),
			RenewBeforeDays:    30,
			CheckIntervalHours: 12,
		},
	}
}

func LoadOrInit(configPath string, dataDir string) (*AppConfig, error) {
	cfg := DefaultConfig(dataDir)
	cfg.ConfigPath = configPath

	if raw, err := os.ReadFile(configPath); err == nil {
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, err
		}
	}

	if cfg.AuthSecret == "" {
		cfg.AuthSecret = randomHex(24)
	}
	if cfg.Nginx.AdminToken == "" {
		cfg.Nginx.AdminToken = randomHex(16)
	}
	if cfg.Database.Driver == "" {
		cfg.Database.Driver = "sqlite"
	}
	if cfg.Database.MySQL.Host == "" {
		cfg.Database.MySQL.Host = "127.0.0.1"
	}
	if cfg.Database.MySQL.Port <= 0 {
		cfg.Database.MySQL.Port = 3306
	}
	if cfg.Database.MySQL.Database == "" {
		cfg.Database.MySQL.Database = "btwaf"
	}
	if cfg.Database.MySQL.Charset == "" {
		cfg.Database.MySQL.Charset = "utf8mb4"
	}
	if cfg.Database.MySQL.MaxOpenConns <= 0 {
		cfg.Database.MySQL.MaxOpenConns = 25
	}
	if cfg.Database.MySQL.MaxIdleConns <= 0 {
		cfg.Database.MySQL.MaxIdleConns = 10
	}
	if cfg.LogStorage.Driver == "" {
		if cfg.Database.Driver == "mysql" {
			cfg.LogStorage.Driver = "mysql"
		} else {
			cfg.LogStorage.Driver = "sqlite_sharded"
		}
	}
	if cfg.LogStorage.RetentionDays <= 0 {
		cfg.LogStorage.RetentionDays = 30
	}
	if cfg.LogStorage.BatchFlushMs <= 0 {
		cfg.LogStorage.BatchFlushMs = 500
	}
	if cfg.LogStorage.DedupWindowSec <= 0 {
		cfg.LogStorage.DedupWindowSec = 10
	}

	dirs := []string{
		cfg.DataDir,
		filepath.Join(cfg.DataDir, "logs"),
		cfg.Nginx.ManagedSitesDir,
		cfg.Nginx.CertsDir,
		cfg.Nginx.BackupDir,
		cfg.CertAutoRenew.WebrootPath,
	}
	for _, d := range dirs {
		if d != "" {
			if err := os.MkdirAll(d, 0755); err != nil {
				return nil, err
			}
		}
	}

	_ = cfg.Save()
	return cfg, nil
}

func (c *AppConfig) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ConfigPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.ConfigPath), 0755); err != nil {
		return err
	}
	out, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(c.ConfigPath, out, 0600)
}

func (c *AppConfig) Snapshot() AppConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return AppConfig{
		ListenAddr:    c.ListenAddr,
		DataDir:       c.DataDir,
		Database:      c.Database,
		Nginx:         c.Nginx,
		LogStorage:    c.LogStorage,
		CertAutoRenew: c.CertAutoRenew,
	}
}

func (c *AppConfig) Update(fn func(*AppConfig)) error {
	c.mu.Lock()
	fn(c)
	c.mu.Unlock()
	return c.Save()
}
