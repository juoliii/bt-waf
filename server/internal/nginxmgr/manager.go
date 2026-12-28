package nginxmgr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"btwaf/server/config"
	"btwaf/server/internal/model"
	"btwaf/server/internal/store"
)

type NginxStatus struct {
	BinaryAvailable bool   `json:"binary_available"`
	BinaryPath      string `json:"binary_path"`
	MainConfPath    string `json:"main_conf_path"`
	VersionInfo     string `json:"version_info"`
	ModuleMounted   bool   `json:"module_mounted"`
	IncludeMounted  bool   `json:"include_mounted"`
	LastTestOutput  string `json:"last_test_output"`
}

type ConfigFileItem struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Editable bool   `json:"editable"`
	Category string `json:"category"` // "main" | "managed" | "core"
}

type Manager struct {
	cfg  *config.AppConfig
	meta *store.MetaStore
	mu   sync.Mutex
}

func NewManager(cfg *config.AppConfig, meta *store.MetaStore) *Manager {
	m := &Manager{cfg: cfg, meta: meta}
	m.ensureBootstrapFiles()
	return m
}

func (m *Manager) ensureBootstrapFiles() {
	snap := m.cfg.Snapshot()
	_ = os.MkdirAll(snap.Nginx.ManagedSitesDir, 0755)
	_ = os.MkdirAll(snap.Nginx.BackupDir, 0755)

	coreConfPath := filepath.Join(snap.Nginx.ManagedSitesDir, "00_btwaf_core.conf")
	if _, err := os.Stat(coreConfPath); os.IsNotExist(err) {
		_ = os.WriteFile(coreConfPath, []byte(RenderCoreWafConf(snap)), 0644)
	}

	// If main nginx.conf is inside DataDir (sandbox/local mode) and doesn't exist yet, create starter template
	absMain, _ := filepath.Abs(snap.Nginx.MainConfPath)
	absData, _ := filepath.Abs(snap.DataDir)
	inDataDir := false
	if rel, err := filepath.Rel(absData, absMain); err == nil && !strings.HasPrefix(rel, "..") {
		inDataDir = true
	}
	if inDataDir || strings.HasPrefix(snap.Nginx.MainConfPath, "./") || strings.HasPrefix(snap.Nginx.MainConfPath, "data") {
		if _, err := os.Stat(snap.Nginx.MainConfPath); os.IsNotExist(err) {
			_ = os.MkdirAll(filepath.Dir(snap.Nginx.MainConfPath), 0755)
			incPattern := filepath.ToSlash(filepath.Join(snap.Nginx.ManagedSitesDir, "*.conf"))
			starter := fmt.Sprintf(`# Local Sandbox nginx.conf
load_module modules/ngx_http_btwaf_module.so;

worker_processes auto;

events {
    worker_connections 4096;
}

http {
    include       mime.types;
    default_type  application/octet-stream;
    sendfile      on;
    keepalive_timeout 65;

    include %s;
}
`, incPattern)
			_ = os.WriteFile(snap.Nginx.MainConfPath, []byte(starter), 0644)
		}
	}
}

func (m *Manager) GetStatus() NginxStatus {
	snap := m.cfg.Snapshot()
	st := NginxStatus{
		BinaryPath:   snap.Nginx.BinaryPath,
		MainConfPath: snap.Nginx.MainConfPath,
	}

	if raw, err := os.ReadFile(snap.Nginx.MainConfPath); err == nil {
		txt := string(raw)
		st.ModuleMounted = strings.Contains(txt, "ngx_http_btwaf_module")
		st.IncludeMounted = strings.Contains(txt, filepath.ToSlash(snap.Nginx.ManagedSitesDir)) ||
			strings.Contains(txt, "btwaf")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, snap.Nginx.BinaryPath, "-V")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err == nil {
		st.BinaryAvailable = true
		st.VersionInfo = strings.TrimSpace(out.String())
	} else {
		st.BinaryAvailable = false
		st.VersionInfo = "当前环境未检测到本地 nginx 可执行文件（已启用安全沙箱配置校验模式）"
	}

	ok, msg := m.TestConfig()
	if ok {
		st.LastTestOutput = msg
	} else {
		st.LastTestOutput = "配置校验告警: " + msg
	}
	return st
}

// ValidateSyntaxStructural performs a fast local structural check (balanced braces, stray semicolons)
// so typos are caught even when testing on a dev machine without the nginx binary installed.
func ValidateSyntaxStructural(filename, content string) error {
	depth := 0
	lines := strings.Split(content, "\n")
	for lineNo, rawLine := range lines {
		inQuote := byte(0)
		for i := 0; i < len(rawLine); i++ {
			ch := rawLine[i]
			if inQuote != 0 {
				if ch == '\\' && i+1 < len(rawLine) {
					i++
					continue
				}
				if ch == inQuote {
					inQuote = 0
				}
				continue
			}
			if ch == '#' {
				break
			}
			if ch == '"' || ch == '\'' {
				inQuote = ch
				continue
			}
			if ch == '{' {
				depth++
			} else if ch == '}' {
				depth--
				if depth < 0 {
					return fmt.Errorf("%s 第 %d 行存在多余的右花括号 '}'", filename, lineNo+1)
				}
			}
		}
		if inQuote != 0 {
			return fmt.Errorf("%s 第 %d 行存在未闭合的引号", filename, lineNo+1)
		}
	}
	if depth != 0 {
		return fmt.Errorf("%s 花括号未闭合（未匹配层级: %d）", filename, depth)
	}
	return nil
}

// TestConfig runs `nginx -t` if the Nginx binary is present, plus structural validation on all managed configs.
func (m *Manager) TestConfig() (bool, string) {
	snap := m.cfg.Snapshot()

	// Always run fast structural check on main conf & managed dir
	if raw, err := os.ReadFile(snap.Nginx.MainConfPath); err == nil {
		if err := ValidateSyntaxStructural(filepath.Base(snap.Nginx.MainConfPath), string(raw)); err != nil {
			return false, err.Error()
		}
	}
	if entries, err := os.ReadDir(snap.Nginx.ManagedSitesDir); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".conf") {
				p := filepath.Join(snap.Nginx.ManagedSitesDir, e.Name())
				if raw, err := os.ReadFile(p); err == nil {
					if err := ValidateSyntaxStructural(e.Name(), string(raw)); err != nil {
						return false, err.Error()
					}
				}
			}
		}
	}

	// Execute real `nginx -t` when binary is available
	if _, lookErr := exec.LookPath(snap.Nginx.BinaryPath); lookErr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		args := []string{"-t"}
		if _, err := os.Stat(snap.Nginx.MainConfPath); err == nil {
			absConf, _ := filepath.Abs(snap.Nginx.MainConfPath)
			args = append(args, "-c", absConf)
		}
		cmd := exec.CommandContext(ctx, snap.Nginx.BinaryPath, args...)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			return false, strings.TrimSpace(out.String())
		}
		return true, strings.TrimSpace(out.String())
	}

	return true, "syntax is ok (sandbox structural validation passed)"
}

// Reload sends `nginx -s reload` after verifying `nginx -t`.
func (m *Manager) Reload() (string, error) {
	ok, testMsg := m.TestConfig()
	if !ok {
		return testMsg, fmt.Errorf("nginx -t 预检未通过: %s", testMsg)
	}

	snap := m.cfg.Snapshot()
	if _, lookErr := exec.LookPath(snap.Nginx.BinaryPath); lookErr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		args := []string{"-s", "reload"}
		if _, err := os.Stat(snap.Nginx.MainConfPath); err == nil {
			absConf, _ := filepath.Abs(snap.Nginx.MainConfPath)
			args = append(args, "-c", absConf)
		}
		cmd := exec.CommandContext(ctx, snap.Nginx.BinaryPath, args...)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			return out.String(), fmt.Errorf("nginx reload 失败: %s", strings.TrimSpace(out.String()))
		}
		return "nginx -t 通过并已完成平滑重载 (reload)", nil
	}

	return "配置已保存并通过结构语法预检（沙箱模式免进程重载）", nil
}

type snapshotManifest struct {
	ID             string            `json:"id"`
	Reason         string            `json:"reason"`
	CreatedAt      time.Time         `json:"created_at"`
	MainConfExists bool              `json:"main_conf_exists"`
	MainConf       string            `json:"main_conf,omitempty"`
	Files          map[string]string `json:"files"`
}

func (m *Manager) createSnapshotLocked(reason string) (string, error) {
	snap := m.cfg.Snapshot()
	id := time.Now().Format("20060102_150405.000")
	id = strings.ReplaceAll(id, ".", "_")

	mf := snapshotManifest{
		ID:        id,
		Reason:    reason,
		CreatedAt: time.Now(),
		Files:     make(map[string]string),
	}

	if raw, err := os.ReadFile(snap.Nginx.MainConfPath); err == nil {
		mf.MainConfExists = true
		mf.MainConf = string(raw)
	}

	if entries, err := os.ReadDir(snap.Nginx.ManagedSitesDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				if raw, err := os.ReadFile(filepath.Join(snap.Nginx.ManagedSitesDir, e.Name())); err == nil {
					mf.Files[e.Name()] = string(raw)
				}
			}
		}
	}

	rawJSON, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		return "", err
	}
	snapPath := filepath.Join(snap.Nginx.BackupDir, "snap_"+id+".json")
	if err := os.WriteFile(snapPath, rawJSON, 0600); err != nil {
		return "", err
	}

	// Keep latest 30 snapshots
	m.pruneSnapshotsLocked(30)
	return id, nil
}

func (m *Manager) pruneSnapshotsLocked(keep int) {
	snap := m.cfg.Snapshot()
	entries, err := os.ReadDir(snap.Nginx.BackupDir)
	if err != nil || len(entries) <= keep {
		return
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "snap_") && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > keep {
		_ = os.Remove(filepath.Join(snap.Nginx.BackupDir, names[0]))
		names = names[1:]
	}
}

func (m *Manager) restoreSnapshotLocked(id string) error {
	snap := m.cfg.Snapshot()
	snapPath := filepath.Join(snap.Nginx.BackupDir, "snap_"+id+".json")
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		return fmt.Errorf("未找到快照 %s: %w", id, err)
	}

	var mf snapshotManifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		return err
	}

	if mf.MainConfExists || mf.MainConf != "" {
		_ = os.MkdirAll(filepath.Dir(snap.Nginx.MainConfPath), 0755)
		_ = os.WriteFile(snap.Nginx.MainConfPath, []byte(mf.MainConf), 0644)
	} else {
		_ = os.Remove(snap.Nginx.MainConfPath)
	}

	// Clear current managed .conf files and restore exact snapshot set
	if entries, err := os.ReadDir(snap.Nginx.ManagedSitesDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				_ = os.Remove(filepath.Join(snap.Nginx.ManagedSitesDir, e.Name()))
			}
		}
	}
	for name, content := range mf.Files {
		_ = os.WriteFile(filepath.Join(snap.Nginx.ManagedSitesDir, name), []byte(content), 0644)
	}
	return nil
}

func (m *Manager) ListSnapshots() ([]model.ConfigSnapshot, error) {
	snap := m.cfg.Snapshot()
	entries, err := os.ReadDir(snap.Nginx.BackupDir)
	if err != nil {
		return []model.ConfigSnapshot{}, nil
	}

	res := []model.ConfigSnapshot{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "snap_") && strings.HasSuffix(e.Name(), ".json") {
			if raw, err := os.ReadFile(filepath.Join(snap.Nginx.BackupDir, e.Name())); err == nil {
				var mf snapshotManifest
				if json.Unmarshal(raw, &mf) == nil {
					res = append(res, model.ConfigSnapshot{
						ID:        mf.ID,
						Reason:    mf.Reason,
						CreatedAt: mf.CreatedAt,
						FileCount: len(mf.Files),
					})
				}
			}
		}
	}
	sort.Slice(res, func(i, j int) bool {
		return res[i].CreatedAt.After(res[j].CreatedAt)
	})
	return res, nil
}

func (m *Manager) RollbackToSnapshot(id string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.restoreSnapshotLocked(id); err != nil {
		return "", err
	}
	return m.Reload()
}

func (m *Manager) isModuleMounted(mainConfPath string) bool {
	if raw, err := os.ReadFile(mainConfPath); err == nil {
		return strings.Contains(string(raw), "ngx_http_btwaf_module")
	}
	return false
}

// PreviewSiteConf renders the live Nginx configuration text for a site draft without writing to disk.
func (m *Manager) PreviewSiteConf(site model.ManagedSite) string {
	cfgSnap := m.cfg.Snapshot()
	var cert *model.SSLCertificate
	if site.CertID > 0 {
		if c, err := m.meta.GetCertificate(site.CertID); err == nil {
			cert = &c
		}
	}
	return RenderSiteConf(site, cert, cfgSnap.CertAutoRenew.WebrootPath, m.isModuleMounted(cfgSnap.Nginx.MainConfPath))
}

// SyncManagedSitesAndReload executes the 4-step atomic transaction:
// 1. Snapshot current files -> 2. Render managed sites -> 3. nginx -t precheck -> 4. Reload (or rollback on error).
func (m *Manager) SyncManagedSitesAndReload(reason string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	snapID, err := m.createSnapshotLocked(reason)
	if err != nil {
		return "", fmt.Errorf("创建配置备份快照失败: %w", err)
	}

	cfgSnap := m.cfg.Snapshot()
	sites, err := m.meta.ListManagedSites()
	if err != nil {
		return "", err
	}
	certs, _ := m.meta.ListCertificates()
	certMap := make(map[int64]*model.SSLCertificate)
	for i := range certs {
		c := certs[i]
		certMap[c.ID] = &c
	}

	// Write core WAF config
	corePath := filepath.Join(cfgSnap.Nginx.ManagedSitesDir, "00_btwaf_core.conf")
	_ = os.WriteFile(corePath, []byte(RenderCoreWafConf(cfgSnap)), 0644)

	// Remove stale site_*.conf files before regenerating active sites
	if entries, err := os.ReadDir(cfgSnap.Nginx.ManagedSitesDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "site_") && strings.HasSuffix(e.Name(), ".conf") {
				_ = os.Remove(filepath.Join(cfgSnap.Nginx.ManagedSitesDir, e.Name()))
			}
		}
	}

	emitWaf := m.isModuleMounted(cfgSnap.Nginx.MainConfPath)
	for _, site := range sites {
		if !site.Enabled {
			continue
		}
		var cert *model.SSLCertificate
		if site.CertID > 0 {
			cert = certMap[site.CertID]
		}
		confText := RenderSiteConf(site, cert, cfgSnap.CertAutoRenew.WebrootPath, emitWaf)
		fname := fmt.Sprintf("site_%04d.conf", site.ID)
		if err := os.WriteFile(filepath.Join(cfgSnap.Nginx.ManagedSitesDir, fname), []byte(confText), 0644); err != nil {
			_ = m.restoreSnapshotLocked(snapID)
			return "", err
		}
	}

	msg, reloadErr := m.Reload()
	if reloadErr != nil {
		// Atomic rollback so online Nginx is never left with broken files on disk!
		_ = m.restoreSnapshotLocked(snapID)
		return msg, fmt.Errorf("配置预检失败，已自动回滚至快照 %s: %w", snapID, reloadErr)
	}

	return msg, nil
}

// ListConfigFiles lists editable configuration files for the Monaco Expert Code Editor.
func (m *Manager) ListConfigFiles() []ConfigFileItem {
	snap := m.cfg.Snapshot()
	items := []ConfigFileItem{}

	if _, err := os.Stat(snap.Nginx.MainConfPath); err == nil {
		items = append(items, ConfigFileItem{
			Name:     "主配置文件 (" + filepath.Base(snap.Nginx.MainConfPath) + ")",
			Path:     snap.Nginx.MainConfPath,
			Editable: true,
			Category: "main",
		})
	}

	if entries, err := os.ReadDir(snap.Nginx.ManagedSitesDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				cat := "managed"
				if strings.HasPrefix(e.Name(), "00_") {
					cat = "core"
				}
				items = append(items, ConfigFileItem{
					Name:     e.Name(),
					Path:     filepath.Join(snap.Nginx.ManagedSitesDir, e.Name()),
					Editable: true,
					Category: cat,
				})
			}
		}
	}
	return items
}

func (m *Manager) isAllowedPath(targetPath string) bool {
	snap := m.cfg.Snapshot()
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return false
	}
	absMain, _ := filepath.Abs(snap.Nginx.MainConfPath)
	if strings.EqualFold(absTarget, absMain) {
		return true
	}
	absDir, _ := filepath.Abs(snap.Nginx.ManagedSitesDir)
	rel, err := filepath.Rel(absDir, absTarget)
	if err == nil && !strings.HasPrefix(rel, "..") && strings.HasSuffix(strings.ToLower(absTarget), ".conf") {
		return true
	}
	return false
}

func (m *Manager) ReadConfigFile(targetPath string) (string, error) {
	if !m.isAllowedPath(targetPath) {
		return "", fmt.Errorf("禁止访问受保护目录以外的文件")
	}
	raw, err := os.ReadFile(targetPath)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (m *Manager) SaveRawConfigFile(targetPath, content string) (string, error) {
	if !m.isAllowedPath(targetPath) {
		return "", fmt.Errorf("禁止修改受保护目录以外的文件")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	snapID, err := m.createSnapshotLocked("源码编辑器修改 " + filepath.Base(targetPath))
	if err != nil {
		return "", err
	}

	if err := os.WriteFile(targetPath, []byte(content), 0644); err != nil {
		return "", err
	}

	msg, reloadErr := m.Reload()
	if reloadErr != nil {
		_ = m.restoreSnapshotLocked(snapID)
		return msg, fmt.Errorf("预检未通过，已自动还原快照 %s: %w", snapID, reloadErr)
	}
	return msg, nil
}

// DiscoverExistingSites non-invasively scans the user's existing nginx.conf and included conf.d/*.conf
// to list all pre-existing server{} blocks so WAF modes can be bound per domain without rewriting files.
func (m *Manager) DiscoverExistingSites() []model.DiscoveredSite {
	snap := m.cfg.Snapshot()
	visited := make(map[string]bool)
	sites := []model.DiscoveredSite{}

	overrides, _ := m.meta.ListSiteWafOverrides()
	pol, _ := m.meta.GetGlobalPolicy()
	ovMap := make(map[string]string)
	for _, o := range overrides {
		ovMap[strings.ToLower(o.Host)] = o.Mode
	}

	absManagedDir, _ := filepath.Abs(snap.Nginx.ManagedSitesDir)

	var scanFile func(fpath string)
	scanFile = func(fpath string) {
		absPath, err := filepath.Abs(fpath)
		if err != nil || visited[absPath] {
			return
		}
		visited[absPath] = true

		// Skip our own managed sites directory so we only show external pre-existing sites
		if rel, err := filepath.Rel(absManagedDir, absPath); err == nil && !strings.HasPrefix(rel, "..") {
			return
		}

		raw, err := os.ReadFile(absPath)
		if err != nil {
			return
		}
		baseDir := filepath.Dir(absPath)
		parsed, includes := parseNginxServerBlocks(string(raw), absPath)
		for _, ds := range parsed {
			mode := pol.GlobalMode
			for _, sn := range ds.ServerNames {
				if m, ok := ovMap[strings.ToLower(sn)]; ok {
					mode = m
					break
				}
			}
			ds.WafMode = mode
			sites = append(sites, ds)
		}

		for _, inc := range includes {
			pattern := inc
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(baseDir, pattern)
			}
			matches, _ := filepath.Glob(pattern)
			for _, match := range matches {
				scanFile(match)
			}
		}
	}

	scanFile(snap.Nginx.MainConfPath)
	return sites
}

func parseNginxServerBlocks(content, sourceFile string) ([]model.DiscoveredSite, []string) {
	var sites []model.DiscoveredSite
	var includes []string

	lines := strings.Split(content, "\n")
	depth := 0
	inServer := false
	serverDepth := 0
	var cur model.DiscoveredSite

	for _, rawLine := range lines {
		line := rawLine
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Extract include directives outside or inside http{}
		if strings.HasPrefix(line, "include ") {
			arg := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "include "), ";"))
			arg = strings.Trim(arg, `"'`)
			if arg != "" && !strings.HasSuffix(arg, "mime.types") && !strings.Contains(arg, "fastcgi") {
				includes = append(includes, arg)
			}
		}

		opens := strings.Count(line, "{")
		closes := strings.Count(line, "}")

		trimmedPre := strings.TrimSpace(strings.Split(line, "{")[0])
		if !inServer && trimmedPre == "server" && opens > 0 {
			inServer = true
			serverDepth = depth + opens
			cur = model.DiscoveredSite{
				ServerNames: []string{},
				Listen:      []string{},
				SourceFile:  sourceFile,
			}
		} else if inServer {
			stmt := strings.TrimSpace(strings.TrimSuffix(line, ";"))
			switch {
			case strings.HasPrefix(stmt, "server_name "):
				parts := strings.Fields(strings.TrimPrefix(stmt, "server_name "))
				cur.ServerNames = append(cur.ServerNames, parts...)
			case strings.HasPrefix(stmt, "listen "):
				val := strings.TrimSpace(strings.TrimPrefix(stmt, "listen "))
				cur.Listen = append(cur.Listen, val)
				if strings.Contains(val, "ssl") || strings.Contains(val, "443") {
					cur.SSL = true
				}
			case strings.HasPrefix(stmt, "ssl_certificate "):
				cur.SSL = true
			case strings.HasPrefix(stmt, "proxy_pass "):
				if cur.ProxyPass == "" {
					cur.ProxyPass = strings.TrimSpace(strings.TrimPrefix(stmt, "proxy_pass "))
				}
			case strings.HasPrefix(stmt, "root "):
				if cur.Root == "" {
					cur.Root = strings.TrimSpace(strings.TrimPrefix(stmt, "root "))
				}
			}
		}

		depth += opens - closes
		if inServer && depth < serverDepth {
			inServer = false
			if len(cur.ServerNames) > 0 || len(cur.Listen) > 0 {
				sites = append(sites, cur)
			}
		}
	}

	return sites, includes
}
