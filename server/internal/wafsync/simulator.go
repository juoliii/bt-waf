package wafsync

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"btwaf/server/internal/model"
)

type SimulateRequest struct {
	ClientIP    string            `json:"client_ip"`
	Host        string            `json:"host"`
	Method      string            `json:"method"`
	URI         string            `json:"uri"` // e.g. "/product?id=1' UNION SELECT 1,2--"
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	RecordToDB  bool              `json:"record_to_db"`
	RepeatCount int               `json:"repeat_count,omitempty"`
}

type SimulateResponse struct {
	Matched         bool   `json:"matched"`
	EffectiveMode   string `json:"effective_mode"`
	Action          string `json:"action"` // "allow" | "block" | "monitor"
	RuleID          string `json:"rule_id"`
	AttackType      string `json:"attack_type"`
	MatchedField    string `json:"matched_field"`
	MatchedPayload  string `json:"matched_payload"`
	NormalizedURI   string `json:"normalized_uri"`
	NormalizedArgs  string `json:"normalized_args"`
	RequestID       string `json:"request_id"`
	CurrentHits     int    `json:"current_hits,omitempty"`
	RateThreshold   int    `json:"rate_threshold,omitempty"`
	RateWindowSec   int    `json:"rate_window_sec,omitempty"`
	AutoBannedSec   int    `json:"auto_banned_sec,omitempty"`
	PermanentBanned bool   `json:"permanent_banned,omitempty"`
	BurstTested     int    `json:"burst_tested,omitempty"`
}

type simRateSlot struct {
	winStart int64
	count    int
}

var (
	simRateMu  sync.Mutex
	simRateMap = make(map[string]simRateSlot)
)

// ResetSimulatorCounters clears in-memory custom CC frequency counters used by the simulator.
func ResetSimulatorCounters() {
	simRateMu.Lock()
	simRateMap = make(map[string]simRateSlot)
	simRateMu.Unlock()
}

func checkSimRuleRate(ip, ruleID string, windowSec, threshold int) (int, bool) {
	if windowSec <= 0 {
		windowSec = 1
	}
	if threshold <= 0 {
		threshold = 10
	}
	key := strings.ToLower(strings.TrimSpace(ip)) + "|" + ruleID
	now := time.Now().Unix()

	simRateMu.Lock()
	defer simRateMu.Unlock()

	if len(simRateMap) > 8192 {
		for k, v := range simRateMap {
			if now-v.winStart > 3600 {
				delete(simRateMap, k)
			}
		}
	}

	slot, ok := simRateMap[key]
	if !ok || now-slot.winStart >= int64(windowSec) {
		slot = simRateSlot{winStart: now, count: 1}
	} else {
		slot.count++
	}
	simRateMap[key] = slot
	return slot.count, slot.count > threshold
}

func normalizeInput(s string) string {
	if s == "" {
		return ""
	}
	cur := s
	for i := 0; i < 2; i++ {
		if dec, err := url.QueryUnescape(cur); err == nil {
			cur = dec
		}
	}
	cur = strings.ReplaceAll(cur, "\x00", "")
	replacer := strings.NewReplacer(
		"&lt;", "<", "&LT;", "<",
		"&gt;", ">", "&GT;", ">",
		"&quot;", `"`, "&QUOT;", `"`,
		"&apos;", "'", "&APOS;", "'",
	)
	cur = replacer.Replace(cur)

	// Fold SQL inline comments /* ... */ into single space
	for {
		start := strings.Index(cur, "/*")
		if start < 0 {
			break
		}
		end := strings.Index(cur[start+2:], "*/")
		if end < 0 {
			cur = cur[:start] + " "
			break
		}
		cur = cur[:start] + " " + cur[start+2+end+2:]
	}

	fields := strings.Fields(strings.ToLower(cur))
	return strings.Join(fields, " ")
}

func ipMatchesCIDRs(ipStr string, cidrs []string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			c += "/32"
		}
		if _, netw, err := net.ParseCIDR(c); err == nil && netw.Contains(ip) {
			return true
		}
	}
	return false
}

func isExempt(exemptions []model.ExemptionWire, uriNorm, ruleID string) bool {
	for _, ex := range exemptions {
		if ex.URI != "" && strings.HasPrefix(uriNorm, strings.ToLower(ex.URI)) {
			if ex.RuleID == "*" || strings.EqualFold(ex.RuleID, ruleID) {
				return true
			}
		}
	}
	return false
}

// Simulate evaluates an HTTP request against the active NginxSyncPayload identically to ngx_http_btwaf_module.
func Simulate(snap model.NginxSyncPayload, req SimulateRequest) (SimulateResponse, model.AttackLogEvent) {
	return SimulateWithBans(snap, req, nil)
}

// SimulateWithBans evaluates an HTTP request including active dynamic IP bans and stateful custom CC counters.
func SimulateWithBans(snap model.NginxSyncPayload, req SimulateRequest, dynamicBans []model.DynamicBanEntry) (SimulateResponse, model.AttackLogEvent) {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	reqID := fmt.Sprintf("%x%s", time.Now().Unix(), hex.EncodeToString(b)[:4])

	if req.ClientIP == "" {
		req.ClientIP = "203.0.113.88"
	}
	if req.Host == "" {
		req.Host = "example.com"
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	if req.URI == "" {
		req.URI = "/"
	}

	rawPath := req.URI
	rawArgs := ""
	if qIdx := strings.Index(req.URI, "?"); qIdx >= 0 {
		rawPath = req.URI[:qIdx]
		rawArgs = req.URI[qIdx+1:]
	}

	uriNorm := normalizeInput(rawPath)
	rawURINorm := normalizeInput(req.URI)
	argsNorm := normalizeInput(rawArgs)
	bodyNorm := normalizeInput(req.Body)
	methodNorm := strings.ToLower(strings.TrimSpace(req.Method))

	hdrLower := make(map[string]string)
	for k, v := range req.Headers {
		hdrLower[strings.ToLower(k)] = normalizeInput(v)
	}
	uaNorm := hdrLower["user-agent"]
	cookieNorm := hdrLower["cookie"]

	effMode := snap.GlobalMode
	hostOnly := strings.Split(req.Host, ":")[0]
	hostNorm := normalizeInput(hostOnly)
	for _, sm := range snap.SiteModes {
		if strings.EqualFold(sm.Host, hostOnly) {
			effMode = sm.Mode
			break
		}
	}

	res := SimulateResponse{
		EffectiveMode:  effMode,
		Action:         "allow",
		NormalizedURI:  uriNorm,
		NormalizedArgs: argsNorm,
		RequestID:      reqID,
	}

	if effMode == "off" {
		return res, model.AttackLogEvent{}
	}

	if ipMatchesCIDRs(req.ClientIP, snap.IPWhitelist) {
		res.RuleID = "IP-WHITELIST"
		return res, model.AttackLogEvent{}
	}

	makeHit := func(ruleID, attackType, action, field, payload string) (SimulateResponse, model.AttackLogEvent) {
		effAct := action
		if effMode == "monitor" && effAct == "block" {
			effAct = "monitor"
		}
		res.Matched = true
		res.Action = effAct
		res.RuleID = ruleID
		res.AttackType = attackType
		res.MatchedField = field
		if len(payload) > 180 {
			payload = payload[:180]
		}
		res.MatchedPayload = payload

		var rawB strings.Builder
		fmt.Fprintf(&rawB, "%s %s HTTP/1.1\r\nHost: %s\r\n", strings.ToUpper(req.Method), req.URI, req.Host)
		for k, v := range req.Headers {
			fmt.Fprintf(&rawB, "%s: %s\r\n", k, v)
		}
		if req.Body != "" {
			bodySnap := req.Body
			if len(bodySnap) > 512 {
				bodySnap = bodySnap[:512]
			}
			fmt.Fprintf(&rawB, "\r\n%s", bodySnap)
		}

		now := time.Now().Unix()
		ev := model.AttackLogEvent{
			RequestID:      reqID,
			Timestamp:      now,
			LastSeenAt:     now,
			HitCount:       1,
			ClientIP:       req.ClientIP,
			Host:           hostOnly,
			Method:         strings.ToUpper(req.Method),
			URI:            req.URI,
			UserAgent:      req.Headers["User-Agent"],
			RuleID:         ruleID,
			AttackType:     attackType,
			Action:         effAct,
			MatchedField:   field,
			MatchedPayload: payload,
			RawRequest:     rawB.String(),
		}
		return res, ev
	}

	if ipMatchesCIDRs(req.ClientIP, snap.IPBlacklist) {
		return makeHit("IP-BLACKLIST", "blacklist", "block", "client_ip", req.ClientIP)
	}

	if len(dynamicBans) > 0 {
		nowTS := time.Now().Unix()
		for _, b := range dynamicBans {
			if strings.EqualFold(strings.TrimSpace(b.IP), strings.TrimSpace(req.ClientIP)) && b.ExpireAt > nowTS {
				reason := b.Reason
				if reason == "" {
					reason = "CC-RATE-LIMIT"
				}
				return makeHit(reason, "cc", "block", "client_ip", fmt.Sprintf("IP 动态封禁生效中 (剩余 %ds)", b.ExpireAt-nowTS))
			}
		}
	}

	for _, w := range snap.URIWhitelist {
		if w != "" && strings.HasPrefix(uriNorm, strings.ToLower(w)) {
			res.RuleID = "URI-WHITELIST"
			return res, model.AttackLogEvent{}
		}
	}

	// Custom Multi-Condition Rules (allow / monitor / block / rate_limit CC)
	for _, cr := range snap.CustomRules {
		if !cr.Enabled || isExempt(snap.Exemptions, uriNorm, cr.ID) {
			continue
		}
		isAnd := !strings.EqualFold(cr.Logic, "or")
		hit := isAnd
		for _, cd := range cr.Conditions {
			ok := evalCond(cd, hostNorm, uriNorm, argsNorm, bodyNorm, methodNorm, strings.ToLower(req.ClientIP), uaNorm, cookieNorm, hdrLower)
			if isAnd && !ok {
				hit = false
				break
			}
			if !isAnd && ok {
				hit = true
				break
			}
		}
		if hit {
			if cr.Action == "allow" {
				res.RuleID = cr.ID
				return res, model.AttackLogEvent{}
			}
			field := "custom"
			if len(cr.Conditions) > 0 {
				field = cr.Conditions[0].Field
			}
			if cr.Action == "rate_limit" {
				winSec := cr.RateWindowSec
				if winSec <= 0 {
					winSec = 1
				}
				thresh := cr.RateThreshold
				if thresh <= 0 {
					thresh = 10
				}
				hits, exceeded := checkSimRuleRate(req.ClientIP, cr.ID, winSec, thresh)
				res.CurrentHits = hits
				res.RateThreshold = thresh
				res.RateWindowSec = winSec
				if exceeded {
					res.AutoBannedSec = cr.BanSec
					res.PermanentBanned = cr.PermanentBan
					payload := fmt.Sprintf("%s (%ds 内第 %d 次请求，超阈值 %d 次自动拉黑)", cr.Name, winSec, hits, thresh)
					return makeHit(cr.ID, "cc", "block", field, payload)
				}
				// Below rate threshold: continue inspecting SQLi/XSS/RCE rules
				continue
			}
			if cr.Action == "block" {
				res.AutoBannedSec = cr.BanSec
				res.PermanentBanned = cr.PermanentBan
			}
			return makeHit(cr.ID, "custom", cr.Action, field, cr.Name)
		}
	}

	// Built-in Detectors
	if snap.ScannerEnabled && uaNorm != "" && !isExempt(snap.Exemptions, uriNorm, "SCANNER-UA") {
		for _, p := range []string{"sqlmap", "nikto", "acunetix", "nessus", "nuclei", "awvs", "dirbuster", "gobuster", "masscan", "zgrab", "xray", "w3af"} {
			if idx := strings.Index(uaNorm, p); idx >= 0 {
				res.AutoBannedSec = snap.ScannerBanSec
				res.PermanentBanned = snap.ScannerPermanentBan
				return makeHit("SCANNER-UA", "scanner", "block", "user-agent", uaNorm[idx:])
			}
		}
	}

	if snap.SensitiveEnabled && !isExempt(snap.Exemptions, uriNorm, "SENSITIVE-FILE") {
		for _, p := range []string{"/.git/", "/.git/config", "/.env", "/.svn/", "/.ds_store", "/wp-config.php.bak", "/actuator/env", "/actuator/heapdump", "/phpinfo.php", ".sql.gz", "/server-status"} {
			if idx := strings.Index(uriNorm, p); idx >= 0 {
				res.AutoBannedSec = snap.SensitiveBanSec
				res.PermanentBanned = snap.SensitivePermanentBan
				return makeHit("SENSITIVE-FILE", "sensitive", "block", "uri", uriNorm[idx:])
			}
		}
	}

	if snap.TraversalEnabled && !isExempt(snap.Exemptions, uriNorm, "PATH-TRAVERSAL") {
		for _, p := range []string{"../", `..\`, "/etc/passwd", "/etc/shadow", "/proc/self/environ", "win.ini", "boot.ini"} {
			if idx := strings.Index(rawURINorm, p); idx >= 0 {
				res.AutoBannedSec = snap.TraversalBanSec
				res.PermanentBanned = snap.TraversalPermanentBan
				return makeHit("PATH-TRAVERSAL", "traversal", "block", "uri/args", rawURINorm[idx:])
			}
			if idx := strings.Index(bodyNorm, p); idx >= 0 {
				res.AutoBannedSec = snap.TraversalBanSec
				res.PermanentBanned = snap.TraversalPermanentBan
				return makeHit("PATH-TRAVERSAL", "traversal", "block", "body", bodyNorm[idx:])
			}
		}
	}

	if snap.SQLiEnabled && !isExempt(snap.Exemptions, uriNorm, "SQLI-SEMANTIC") {
		for _, pair := range [][2]string{{"args", argsNorm}, {"cookie", cookieNorm}, {"body", bodyNorm}} {
			if hit := detectSQLi(pair[1]); hit != "" {
				res.AutoBannedSec = snap.SQLiBanSec
				res.PermanentBanned = snap.SQLiPermanentBan
				return makeHit("SQLI-SEMANTIC", "sqli", "block", pair[0], hit)
			}
		}
	}

	if snap.XSSEnabled && !isExempt(snap.Exemptions, uriNorm, "XSS-SEMANTIC") {
		for _, pair := range [][2]string{{"args", argsNorm}, {"uri", uriNorm}, {"body", bodyNorm}} {
			if hit := detectXSS(pair[1]); hit != "" {
				res.AutoBannedSec = snap.XSSBanSec
				res.PermanentBanned = snap.XSSPermanentBan
				return makeHit("XSS-SEMANTIC", "xss", "block", pair[0], hit)
			}
		}
	}

	if snap.RCEEnabled && !isExempt(snap.Exemptions, uriNorm, "RCE-CMD") {
		for _, pair := range [][2]string{{"args", argsNorm}, {"user-agent", uaNorm}, {"body", bodyNorm}} {
			if hit := detectRCE(pair[1]); hit != "" {
				res.AutoBannedSec = snap.RCEBanSec
				res.PermanentBanned = snap.RCEPermanentBan
				return makeHit("RCE-CMD", "rce", "block", pair[0], hit)
			}
		}
	}

	if snap.UploadEnabled && bodyNorm != "" && !isExempt(snap.Exemptions, uriNorm, "UPLOAD-EXT") {
		if strings.Contains(bodyNorm, "filename=") {
			for _, ext := range []string{`.php"`, `.php5"`, `.phtml"`, `.phar"`, `.jsp"`, `.jspx"`, `.asp"`, `.aspx"`, `.war"`, `.sh"`} {
				if idx := strings.Index(bodyNorm, ext); idx >= 0 {
					res.AutoBannedSec = snap.UploadBanSec
					res.PermanentBanned = snap.UploadPermanentBan
					return makeHit("UPLOAD-EXT", "upload", "block", "multipart-body", bodyNorm[idx:])
				}
			}
		}
		if idx := strings.Index(bodyNorm, "<?php"); idx >= 0 {
			res.AutoBannedSec = snap.UploadBanSec
			res.PermanentBanned = snap.UploadPermanentBan
			return makeHit("UPLOAD-EXT", "upload", "block", "multipart-body", bodyNorm[idx:])
		}
	}

	return res, model.AttackLogEvent{}
}

func evalCond(cd model.RuleCondition, host, uri, args, body, method, ip, ua, cookie string, hdrs map[string]string) bool {
	f := strings.ToLower(cd.Field)
	target := ""
	switch {
	case f == "host" || f == "domain":
		target = host
	case f == "uri":
		target = uri
	case f == "args":
		target = args
	case f == "body":
		target = body
	case f == "method":
		target = method
	case f == "ip":
		target = ip
	case f == "ua" || f == "user-agent":
		target = ua
	case f == "cookie":
		target = cookie
	case strings.HasPrefix(f, "header:"):
		target = hdrs[strings.TrimPrefix(f, "header:")]
	}

	val := normalizeInput(cd.Value)
	switch strings.ToLower(cd.Op) {
	case "contains":
		return val != "" && strings.Contains(target, val)
	case "not_contains":
		return val != "" && !strings.Contains(target, val)
	case "eq":
		return strings.EqualFold(target, val)
	case "neq":
		return !strings.EqualFold(target, val)
	case "prefix":
		return val != "" && strings.HasPrefix(target, val)
	case "suffix":
		return val != "" && strings.HasSuffix(target, val)
	case "regex":
		if cd.Value == "" {
			return false
		}
		re, err := regexp.Compile("(?i)" + cd.Value)
		if err != nil {
			return false
		}
		return re.MatchString(target)
	default:
		return false
	}
}

func detectSQLi(s string) string {
	if s == "" {
		return ""
	}
	patterns := []string{
		"union select ", "union all select ", "union distinct select ",
		"' or 1=1", `" or 1=1`, ") or 1=1", "' or '1'='1", `" or "1"="1`,
		"' or 'a'='a", "' or true", "or 1=1--", "or 1=1#",
		"' and sleep(", `" and sleep(`, "sleep(", "pg_sleep(", "benchmark(",
		"waitfor delay ", "information_schema.", "extractvalue(", "updatexml(",
		"into outfile ", "into dumpfile ", "load_file(",
		"; drop table ", "; delete from ", "; insert into ", "; update ",
		"exec xp_cmdshell", "having 1=1",
	}
	for _, p := range patterns {
		if idx := strings.Index(s, p); idx >= 0 {
			return s[idx:]
		}
	}
	for _, quote := range []string{"'", `"`} {
		if qIdx := strings.Index(s, quote); qIdx >= 0 {
			sub := s[qIdx:]
			if (strings.Contains(sub, " or ") || strings.Contains(sub, " and ")) &&
				(strings.Contains(sub, "=") || strings.Contains(sub, "--")) {
				return sub
			}
			if strings.Contains(sub, "select ") && strings.Contains(sub, " from ") {
				return sub
			}
		}
	}
	return ""
}

func detectXSS(s string) string {
	if s == "" {
		return ""
	}
	patterns := []string{
		"<script", "</script", "javascript:", "vbscript:", "data:text/html",
		"<iframe", "<object", "<embed", "<svg/", "<svg ",
		"onerror=", "onload=", "onclick=", "onmouseover=", "onfocus=",
		"ontoggle=", "onanimationstart=", "document.cookie", "eval(atob(", "fromcharcode(",
	}
	for _, p := range patterns {
		if idx := strings.Index(s, p); idx >= 0 {
			return s[idx:]
		}
	}
	return ""
}

func detectRCE(s string) string {
	if s == "" {
		return ""
	}
	patterns := []string{
		"/bin/sh", "/bin/bash", "cmd.exe", "powershell", "${jndi:",
		"$(whoami)", "$(id)", "`whoami`", "`id`",
		";cat /etc/", "|cat /etc/", "&&cat /etc/",
		";wget ", "|wget ", ";curl ", "|curl ",
		"php://input", "php://filter", "eval($_post", "eval($_get", "system($_", "passthru(", "base64_decode(",
	}
	for _, p := range patterns {
		if idx := strings.Index(s, p); idx >= 0 {
			return s[idx:]
		}
	}
	return ""
}
