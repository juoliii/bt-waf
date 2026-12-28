package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"

	"btwaf/server/config"

	"github.com/go-sql-driver/mysql"
)

var validDBNameRe = regexp.MustCompile(`^[a-zA-Z0-9_$-]+$`)

func buildMySQLDSN(mcfg config.MySQLConfig, includeDB bool) string {
	host := strings.TrimSpace(mcfg.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := mcfg.Port
	if port <= 0 {
		port = 3306
	}
	charset := strings.TrimSpace(mcfg.Charset)
	if charset == "" {
		charset = "utf8mb4"
	}

	mc := mysql.NewConfig()
	mc.User = strings.TrimSpace(mcfg.User)
	mc.Passwd = mcfg.Password
	mc.Net = "tcp"
	mc.Addr = fmt.Sprintf("%s:%d", host, port)
	if includeDB {
		mc.DBName = strings.TrimSpace(mcfg.Database)
	}
	mc.ParseTime = true
	mc.Loc = time.Local
	mc.Timeout = 5 * time.Second
	mc.ReadTimeout = 15 * time.Second
	mc.WriteTimeout = 15 * time.Second
	mc.Params = map[string]string{
		"charset": charset,
	}
	return mc.FormatDSN()
}

// OpenAndEnsureMySQL connects to MySQL, creates the target database if permitted, configures pooling, and verifies connectivity.
func OpenAndEnsureMySQL(mcfg config.MySQLConfig) (*sql.DB, string, error) {
	dbName := strings.TrimSpace(mcfg.Database)
	if dbName == "" {
		return nil, "", fmt.Errorf("MySQL 数据库名称不能为空")
	}
	if !validDBNameRe.MatchString(dbName) {
		return nil, "", fmt.Errorf("MySQL 数据库名称 %q 包含非法字符", dbName)
	}

	// Step 1: Attempt auto-creating database if user has CREATE privilege
	if bootDB, err := sql.Open("mysql", buildMySQLDSN(mcfg, false)); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		createSQL := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci", dbName)
		_, _ = bootDB.ExecContext(ctx, createSQL)
		cancel()
		_ = bootDB.Close()
	}

	// Step 2: Connect to target database
	db, err := sql.Open("mysql", buildMySQLDSN(mcfg, true))
	if err != nil {
		return nil, "", fmt.Errorf("打开 MySQL 连接失败: %w", err)
	}

	maxOpen := mcfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 25
	}
	maxIdle := mcfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 10
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(15 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, "", fmt.Errorf("无法连接至 MySQL (%s:%d/%s): %w", mcfg.Host, mcfg.Port, dbName, err)
	}

	var version string
	_ = db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version)
	return db, version, nil
}

// TestMySQLConnection tests connectivity and privilege on the target MySQL database without keeping the pool open.
func TestMySQLConnection(mcfg config.MySQLConfig) (string, error) {
	db, ver, err := OpenAndEnsureMySQL(mcfg)
	if err != nil {
		return "", err
	}
	_ = db.Close()
	return ver, nil
}
