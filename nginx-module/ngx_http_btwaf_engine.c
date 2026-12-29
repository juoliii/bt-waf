#include "ngx_http_btwaf_module.h"

static int
btwaf_hex_val(u_char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/*
 * Multi-stage normalization:
 * 1. Two-pass URL percent decoding (+ -> space, %XX)
 * 2. Common HTML entity decoding (&lt; &gt; &quot; &apos; &#xXX;)
 * 3. Strip null bytes, fold SQL comments, collapse consecutive whitespace, lowercase
 */
static size_t
btwaf_normalize(u_char *dst, size_t dst_cap, const u_char *src, size_t src_len)
{
    if (dst_cap < 4 || src == NULL || src_len == 0) {
        if (dst_cap > 0) dst[0] = '\0';
        return 0;
    }

    size_t limit = src_len < (dst_cap - 1) ? src_len : (dst_cap - 1);
    u_char tmp[8192];
    size_t cap1 = sizeof(tmp) - 1;
    if (limit > cap1) limit = cap1;

    /* Pass 1 & 2 URL decode */
    ngx_memcpy(tmp, src, limit);
    size_t cur_len = limit;
    int pass;
    for (pass = 0; pass < 2; pass++) {
        size_t r = 0, w = 0;
        while (r < cur_len) {
            u_char c = tmp[r];
            if (c == '+') {
                tmp[w++] = ' ';
                r++;
            } else if (c == '%' && r + 2 < cur_len) {
                int h1 = btwaf_hex_val(tmp[r + 1]);
                int h2 = btwaf_hex_val(tmp[r + 2]);
                if (h1 >= 0 && h2 >= 0) {
                    u_char decoded = (u_char)((h1 << 4) | h2);
                    if (decoded != 0) {
                        tmp[w++] = decoded;
                    }
                    r += 3;
                    continue;
                }
                tmp[w++] = c;
                r++;
            } else if (c == 0) {
                r++;
            } else {
                tmp[w++] = c;
                r++;
            }
        }
        cur_len = w;
    }

    /* Pass 3: HTML entities, SQL comment folding, lowercase & whitespace collapse */
    size_t r = 0, w = 0;
    ngx_flag_t prev_space = 0;
    while (r < cur_len && w + 1 < dst_cap) {
        /* Fold SQL block comment slash-star ... star-slash into a single space */
        if (r + 3 < cur_len && tmp[r] == '/' && tmp[r + 1] == '*') {
            r += 2;
            while (r + 1 < cur_len && !(tmp[r] == '*' && tmp[r + 1] == '/')) {
                r++;
            }
            if (r + 1 < cur_len) r += 2;
            if (!prev_space) {
                dst[w++] = ' ';
                prev_space = 1;
            }
            continue;
        }

        /* Basic HTML entities */
        if (tmp[r] == '&') {
            if (r + 3 < cur_len && ngx_strncasecmp(&tmp[r], (u_char *)"&lt;", 4) == 0) {
                dst[w++] = '<'; r += 4; prev_space = 0; continue;
            }
            if (r + 3 < cur_len && ngx_strncasecmp(&tmp[r], (u_char *)"&gt;", 4) == 0) {
                dst[w++] = '>'; r += 4; prev_space = 0; continue;
            }
            if (r + 5 < cur_len && ngx_strncasecmp(&tmp[r], (u_char *)"&quot;", 6) == 0) {
                dst[w++] = '"'; r += 6; prev_space = 0; continue;
            }
            if (r + 5 < cur_len && ngx_strncasecmp(&tmp[r], (u_char *)"&apos;", 6) == 0) {
                dst[w++] = '\''; r += 6; prev_space = 0; continue;
            }
        }

        u_char c = tmp[r++];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == 0x0b || c == 0x0c) {
            if (!prev_space) {
                dst[w++] = ' ';
                prev_space = 1;
            }
            continue;
        }

        prev_space = 0;
        if (c >= 'A' && c <= 'Z') {
            c = (u_char)(c - 'A' + 'a');
        }
        dst[w++] = c;
    }

    dst[w] = '\0';
    return w;
}

static const char *
btwaf_find_substr(const char *haystack, const char *needle)
{
    if (haystack == NULL || needle == NULL || needle[0] == '\0') {
        return NULL;
    }
    return strstr(haystack, needle);
}

static void
btwaf_record_hit(btwaf_match_result_t *res, const char *rule_id, const char *attack_type,
    uint8_t action, uint32_t ban_sec, const char *field, const char *snippet)
{
    res->matched = 1;
    res->action = action;
    res->ban_sec = ban_sec;

    size_t n = ngx_strlen(rule_id);
    if (n >= sizeof(res->rule_id)) n = sizeof(res->rule_id) - 1;
    ngx_memcpy(res->rule_id, rule_id, n);
    res->rule_id[n] = '\0';

    n = ngx_strlen(attack_type);
    if (n >= sizeof(res->attack_type)) n = sizeof(res->attack_type) - 1;
    ngx_memcpy(res->attack_type, attack_type, n);
    res->attack_type[n] = '\0';

    n = ngx_strlen(field);
    if (n >= sizeof(res->matched_field)) n = sizeof(res->matched_field) - 1;
    ngx_memcpy(res->matched_field, field, n);
    res->matched_field[n] = '\0';

    if (snippet != NULL) {
        n = ngx_strlen(snippet);
        if (n >= sizeof(res->matched_payload)) n = sizeof(res->matched_payload) - 1;
        ngx_memcpy(res->matched_payload, snippet, n);
        res->matched_payload[n] = '\0';
    } else {
        res->matched_payload[0] = '\0';
    }
}

static ngx_flag_t
btwaf_is_rule_exempt(const btwaf_rule_snapshot_t *snap, const char *uri_norm, const char *rule_id)
{
    uint16_t i;
    for (i = 0; i < snap->exemption_count; i++) {
        const btwaf_exemption_t *ex = &snap->exemptions[i];
        size_t ulen = ngx_strlen(ex->uri);
        if (ulen > 0 && ngx_strncasecmp((u_char *)uri_norm, (u_char *)ex->uri, ulen) == 0) {
            if (ex->rule_id[0] == '*' ||
                ngx_strcasecmp((u_char *)ex->rule_id, (u_char *)rule_id) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

/*
 * Lexical & Multi-token Semantic SQLi Detector (O(N), zero regex backtracking)
 */
static const char *
btwaf_detect_sqli_semantic(const char *s)
{
    static const char *patterns[] = {
        "union select ",
        "union all select ",
        "union distinct select ",
        "' or 1=1",
        "\" or 1=1",
        ") or 1=1",
        "' or '1'='1",
        "\" or \"1\"=\"1",
        "' or 'a'='a",
        "' or true",
        "or 1=1--",
        "or 1=1#",
        "' and sleep(",
        "\" and sleep(",
        "sleep(",
        "pg_sleep(",
        "benchmark(",
        "waitfor delay ",
        "information_schema.",
        "extractvalue(",
        "updatexml(",
        "into outfile ",
        "into dumpfile ",
        "load_file(",
        "; drop table ",
        "; delete from ",
        "; insert into ",
        "; update ",
        "exec xp_cmdshell",
        "having 1=1",
        "group by 1--",
        "order by 99",
        NULL
    };

    ngx_uint_t i;
    for (i = 0; patterns[i] != NULL; i++) {
        const char *hit = btwaf_find_substr(s, patterns[i]);
        if (hit != NULL) {
            return hit;
        }
    }

    /* Structural check: quote break followed by boolean operator and comparison */
    const char *q = strchr(s, '\'');
    if (q == NULL) q = strchr(s, '"');
    if (q != NULL) {
        if ((strstr(q, " or ") != NULL || strstr(q, " and ") != NULL) &&
            (strchr(q, '=') != NULL || strstr(q, "--") != NULL || strstr(q, " char(") != NULL)) {
            return q;
        }
        if (strstr(q, "select ") != NULL && strstr(q, " from ") != NULL) {
            return q;
        }
    }

    return NULL;
}

/*
 * Lexical & Context-aware XSS Detector (O(N), zero regex backtracking)
 */
static const char *
btwaf_detect_xss_semantic(const char *s)
{
    static const char *patterns[] = {
        "<script",
        "</script",
        "javascript:",
        "vbscript:",
        "data:text/html",
        "<iframe",
        "<object",
        "<embed",
        "<svg/",
        "<svg ",
        "onerror=",
        "onload=",
        "onclick=",
        "onmouseover=",
        "onfocus=",
        "onmouseenter=",
        "ontoggle=",
        "onanimationstart=",
        "document.cookie",
        "window.location",
        "eval(atob(",
        "fromcharcode(",
        "alert(",
        "prompt(",
        NULL
    };

    /* For alert(/prompt( require HTML/JS indicator nearby to avoid prose false positives */
    ngx_uint_t i;
    for (i = 0; patterns[i] != NULL; i++) {
        const char *hit = btwaf_find_substr(s, patterns[i]);
        if (hit != NULL) {
            if (ngx_strncmp(patterns[i], "alert(", 6) == 0 ||
                ngx_strncmp(patterns[i], "prompt(", 7) == 0) {
                if (strchr(s, '<') == NULL && strchr(s, '>') == NULL &&
                    strstr(s, "script") == NULL && strchr(s, ';') == NULL) {
                    continue;
                }
            }
            return hit;
        }
    }
    return NULL;
}

static const char *
btwaf_detect_rce(const char *s)
{
    static const char *patterns[] = {
        "/bin/sh",
        "/bin/bash",
        "cmd.exe",
        "powershell",
        "${jndi:",
        "$(whoami)",
        "$(id)",
        "`whoami`",
        "`id`",
        ";cat /etc/",
        "|cat /etc/",
        "&&cat /etc/",
        ";wget ",
        "|wget ",
        ";curl ",
        "|curl ",
        "php://input",
        "php://filter",
        "eval($_post",
        "eval($_get",
        "eval($_request",
        "system($_",
        "passthru(",
        "base64_decode(",
        NULL
    };

    ngx_uint_t i;
    for (i = 0; patterns[i] != NULL; i++) {
        const char *hit = btwaf_find_substr(s, patterns[i]);
        if (hit != NULL) {
            return hit;
        }
    }
    return NULL;
}

static const char *
btwaf_detect_traversal(const char *s)
{
    static const char *patterns[] = {
        "../",
        "..\\",
        "/etc/passwd",
        "/etc/shadow",
        "/proc/self/environ",
        "/proc/self/cmdline",
        "win.ini",
        "boot.ini",
        NULL
    };

    ngx_uint_t i;
    for (i = 0; patterns[i] != NULL; i++) {
        const char *hit = btwaf_find_substr(s, patterns[i]);
        if (hit != NULL) {
            return hit;
        }
    }
    return NULL;
}

static const char *
btwaf_detect_sensitive_uri(const char *uri_s)
{
    static const char *patterns[] = {
        "/.git/",
        "/.git/config",
        "/.env",
        "/.svn/",
        "/.ds_store",
        "/wp-config.php.bak",
        "/actuator/env",
        "/actuator/heapdump",
        "/phpinfo.php",
        ".sql.gz",
        ".tar.gz",
        "/server-status",
        NULL
    };

    ngx_uint_t i;
    for (i = 0; patterns[i] != NULL; i++) {
        const char *hit = btwaf_find_substr(uri_s, patterns[i]);
        if (hit != NULL) {
            return hit;
        }
    }
    return NULL;
}

static const char *
btwaf_detect_scanner_ua(const char *ua_s)
{
    static const char *patterns[] = {
        "sqlmap",
        "nikto",
        "acunetix",
        "nessus",
        "nuclei",
        "awvs",
        "dirbuster",
        "gobuster",
        "masscan",
        "zgrab",
        "xray",
        "w3af",
        "havij",
        NULL
    };

    ngx_uint_t i;
    for (i = 0; patterns[i] != NULL; i++) {
        const char *hit = btwaf_find_substr(ua_s, patterns[i]);
        if (hit != NULL) {
            return hit;
        }
    }
    return NULL;
}

static const char *
btwaf_detect_malicious_upload(const char *body_s)
{
    static const char *exts[] = {
        ".php\"", ".php5\"", ".phtml\"", ".phar\"",
        ".jsp\"", ".jspx\"", ".asp\"", ".aspx\"",
        ".war\"", ".sh\"",
        NULL
    };

    if (strstr(body_s, "filename=") != NULL) {
        ngx_uint_t i;
        for (i = 0; exts[i] != NULL; i++) {
            const char *hit = btwaf_find_substr(body_s, exts[i]);
            if (hit != NULL) {
                return hit;
            }
        }
    }
    const char *php_tag = btwaf_find_substr(body_s, "<?php");
    if (php_tag != NULL) {
        return php_tag;
    }
    return NULL;
}

uint32_t
btwaf_extract_client_ip(ngx_http_request_t *r, const btwaf_rule_snapshot_t *snap,
    char *ip_str_out, size_t ip_str_sz)
{
    uint32_t conn_ip = 0;
    if (r->connection != NULL && r->connection->sockaddr != NULL &&
        r->connection->sockaddr->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)r->connection->sockaddr;
        conn_ip = ntohl(sin->sin_addr.s_addr);
    }

    size_t clen = r->connection->addr_text.len < (ip_str_sz - 1)
                  ? r->connection->addr_text.len : (ip_str_sz - 1);
    ngx_memcpy(ip_str_out, r->connection->addr_text.data, clen);
    ip_str_out[clen] = '\0';

    /* Only trust X-Forwarded-For / X-Real-IP if connection peer is in trusted_proxies */
    if (conn_ip != 0 && snap != NULL &&
        btwaf_ip_in_cidrs(conn_ip, snap->trusted_proxies, snap->trusted_proxy_count)) {

        ngx_list_part_t *part = &r->headers_in.headers.part;
        ngx_table_elt_t *h = part->elts;
        ngx_uint_t i;

        for (i = 0; /* void */; i++) {
            if (i >= part->nelts) {
                if (part->next == NULL) break;
                part = part->next;
                h = part->elts;
                i = 0;
            }
            if ((h[i].key.len == 15 && ngx_strncasecmp(h[i].key.data, (u_char *)"X-Forwarded-For", 15) == 0) ||
                (h[i].key.len == 9 && ngx_strncasecmp(h[i].key.data, (u_char *)"X-Real-IP", 9) == 0)) {
                u_char *val = h[i].value.data;
                size_t vlen = h[i].value.len;
                /* Take first IP before comma */
                size_t k = 0;
                while (k < vlen && val[k] == ' ') k++;
                size_t start = k;
                while (k < vlen && val[k] != ',' && val[k] != ' ') k++;
                size_t tok_len = k - start;
                if (tok_len > 0 && tok_len < ip_str_sz) {
                    in_addr_t parsed = ngx_inet_addr(val + start, tok_len);
                    if (parsed != INADDR_NONE) {
                        ngx_memcpy(ip_str_out, val + start, tok_len);
                        ip_str_out[tok_len] = '\0';
                        return ntohl(parsed);
                    }
                }
            }
        }
    }

    return conn_ip;
}

uint8_t
btwaf_resolve_effective_mode(ngx_http_request_t *r, const btwaf_rule_snapshot_t *snap,
    ngx_uint_t loc_mode, uint32_t *site_cc_threshold)
{
    if (site_cc_threshold != NULL) {
        *site_cc_threshold = snap->cc_threshold;
    }

    if (loc_mode != NGX_CONF_UNSET_UINT && loc_mode != BTWAF_MODE_UNSET) {
        return (uint8_t)loc_mode;
    }

    if (r->headers_in.host != NULL && r->headers_in.host->value.len > 0) {
        u_char *hdata = r->headers_in.host->value.data;
        size_t hlen = r->headers_in.host->value.len;
        /* Strip optional :port */
        size_t i;
        for (i = 0; i < hlen; i++) {
            if (hdata[i] == ':') {
                hlen = i;
                break;
            }
        }
        uint16_t s;
        for (s = 0; s < snap->site_mode_count; s++) {
            size_t slen = ngx_strlen(snap->site_modes[s].host);
            if (slen == hlen && ngx_strncasecmp(hdata, (u_char *)snap->site_modes[s].host, hlen) == 0) {
                if (site_cc_threshold != NULL && snap->site_modes[s].cc_threshold > 0) {
                    *site_cc_threshold = snap->site_modes[s].cc_threshold;
                }
                return snap->site_modes[s].mode;
            }
        }
    }

    return snap->global_mode;
}

static ngx_int_t
btwaf_get_header_value(ngx_http_request_t *r, const char *header_name, u_char *dst, size_t dst_cap)
{
    size_t nlen = ngx_strlen(header_name);
    ngx_list_part_t *part = &r->headers_in.headers.part;
    ngx_table_elt_t *h = part->elts;
    ngx_uint_t i;

    for (i = 0; /* void */; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) break;
            part = part->next;
            h = part->elts;
            i = 0;
        }
        if (h[i].key.len == nlen &&
            ngx_strncasecmp(h[i].key.data, (u_char *)header_name, nlen) == 0) {
            return (ngx_int_t)btwaf_normalize(dst, dst_cap, h[i].value.data, h[i].value.len);
        }
    }
    dst[0] = '\0';
    return 0;
}

static ngx_flag_t
btwaf_eval_condition(ngx_http_request_t *r, const btwaf_rule_cond_t *cond,
    const char *host_s, const char *uri_s, const char *args_s, const char *body_s,
    const char *method_s, const char *ip_s, const char *ua_s, const char *cookie_s)
{
    const char *target = "";
    u_char hdr_buf[1024];

    if (ngx_strcasecmp((u_char *)cond->field, (u_char *)"host") == 0) {
        target = host_s;
    } else if (ngx_strcasecmp((u_char *)cond->field, (u_char *)"uri") == 0) {
        target = uri_s;
    } else if (ngx_strcasecmp((u_char *)cond->field, (u_char *)"args") == 0) {
        target = args_s;
    } else if (ngx_strcasecmp((u_char *)cond->field, (u_char *)"body") == 0) {
        target = body_s;
    } else if (ngx_strcasecmp((u_char *)cond->field, (u_char *)"method") == 0) {
        target = method_s;
    } else if (ngx_strcasecmp((u_char *)cond->field, (u_char *)"ip") == 0) {
        target = ip_s;
    } else if (ngx_strcasecmp((u_char *)cond->field, (u_char *)"ua") == 0 ||
               ngx_strcasecmp((u_char *)cond->field, (u_char *)"user-agent") == 0) {
        target = ua_s;
    } else if (ngx_strcasecmp((u_char *)cond->field, (u_char *)"cookie") == 0) {
        target = cookie_s;
    } else if (ngx_strncasecmp((u_char *)cond->field, (u_char *)"header:", 7) == 0) {
        btwaf_get_header_value(r, cond->field + 7, hdr_buf, sizeof(hdr_buf));
        target = (const char *)hdr_buf;
    }

    u_char val_norm[256];
    btwaf_normalize(val_norm, sizeof(val_norm), (const u_char *)cond->value, ngx_strlen(cond->value));
    const char *val_s = (const char *)val_norm;
    size_t tlen = ngx_strlen(target);
    size_t vlen = ngx_strlen(val_s);

    switch (cond->op) {
        case BTWAF_OP_CONTAINS:
            return (vlen > 0 && strstr(target, val_s) != NULL) ? 1 : 0;
        case BTWAF_OP_NOT_CONTAINS:
            return (vlen > 0 && strstr(target, val_s) == NULL) ? 1 : 0;
        case BTWAF_OP_EQ:
            return (tlen == vlen && ngx_strcasecmp((u_char *)target, (u_char *)val_s) == 0) ? 1 : 0;
        case BTWAF_OP_NEQ:
            return (tlen != vlen || ngx_strcasecmp((u_char *)target, (u_char *)val_s) != 0) ? 1 : 0;
        case BTWAF_OP_PREFIX:
            return (vlen > 0 && tlen >= vlen && ngx_strncasecmp((u_char *)target, (u_char *)val_s, vlen) == 0) ? 1 : 0;
        case BTWAF_OP_SUFFIX:
            return (vlen > 0 && tlen >= vlen &&
                    ngx_strncasecmp((u_char *)(target + tlen - vlen), (u_char *)val_s, vlen) == 0) ? 1 : 0;
        case BTWAF_OP_REGEX:
#if (NGX_PCRE)
            if (cond->value[0] != '\0') {
                ngx_regex_compile_t rc;
                u_char errstr[NGX_MAX_CONF_ERRSTR];
                ngx_memzero(&rc, sizeof(ngx_regex_compile_t));
                rc.pattern.len = ngx_strlen(cond->value);
                rc.pattern.data = (u_char *)cond->value;
                rc.pool = r->pool;
                rc.options = NGX_REGEX_CASELESS;
                rc.err.len = NGX_MAX_CONF_ERRSTR;
                rc.err.data = errstr;
                if (ngx_regex_compile(&rc) == NGX_OK) {
                    ngx_str_t subj;
                    subj.data = (u_char *)target;
                    subj.len = tlen;
                    if (ngx_regex_exec(rc.regex, &subj, NULL, 0) >= 0) {
                        return 1;
                    }
                }
            }
#endif
            return 0;
        default:
            return 0;
    }
}

ngx_int_t
btwaf_inspect_request(ngx_http_request_t *r, ngx_shm_zone_t *shm_zone,
    const btwaf_rule_snapshot_t *snap, uint32_t client_ip,
    const char *client_ip_str, const u_char *body_buf, size_t body_len,
    btwaf_match_result_t *res)
{
    ngx_memzero(res, sizeof(btwaf_match_result_t));

    u_char host_norm[256];
    u_char uri_norm[2048];
    u_char args_norm[4096];
    u_char ua_norm[1024];
    u_char cookie_norm[2048];
    u_char method_norm[32];
    u_char *body_norm = NULL;

    if (r->headers_in.host != NULL && r->headers_in.host->value.len > 0) {
        u_char *hd = r->headers_in.host->value.data;
        size_t hl = r->headers_in.host->value.len;
        size_t hi;
        for (hi = 0; hi < hl; hi++) {
            if (hd[hi] == ':') {
                hl = hi;
                break;
            }
        }
        btwaf_normalize(host_norm, sizeof(host_norm), hd, hl);
    } else {
        host_norm[0] = '\0';
    }

    btwaf_normalize(uri_norm, sizeof(uri_norm), r->uri.data, r->uri.len);
    btwaf_normalize(args_norm, sizeof(args_norm), r->args.data, r->args.len);
    btwaf_normalize(method_norm, sizeof(method_norm), r->method_name.data, r->method_name.len);

    if (r->headers_in.user_agent != NULL) {
        btwaf_normalize(ua_norm, sizeof(ua_norm),
                        r->headers_in.user_agent->value.data,
                        r->headers_in.user_agent->value.len);
    } else {
        ua_norm[0] = '\0';
    }

    btwaf_get_header_value(r, "Cookie", cookie_norm, sizeof(cookie_norm));

    if (body_buf != NULL && body_len > 0) {
        body_norm = ngx_pnalloc(r->pool, body_len + 4);
        if (body_norm != NULL) {
            btwaf_normalize(body_norm, body_len + 2, body_buf, body_len);
        }
    }
    const char *host_s = (const char *)host_norm;
    const char *body_s = (body_norm != NULL) ? (const char *)body_norm : "";
    const char *uri_s = (const char *)uri_norm;
    const char *args_s = (const char *)args_norm;
    const char *ua_s = (const char *)ua_norm;
    const char *cookie_s = (const char *)cookie_norm;
    const char *method_s = (const char *)method_norm;

    /* 1. URI Whitelist short-circuit */
    uint16_t i;
    for (i = 0; i < snap->uri_whitelist_count; i++) {
        size_t wlen = ngx_strlen(snap->uri_whitelist[i]);
        if (wlen > 0 && ngx_strncasecmp(uri_norm, (u_char *)snap->uri_whitelist[i], wlen) == 0) {
            return NGX_OK;
        }
    }

    /* 2. Custom Multi-Condition Rules (allow / monitor / block / rate_limit CC) */
    for (i = 0; i < snap->custom_rule_count; i++) {
        const btwaf_custom_rule_t *cr = &snap->custom_rules[i];
        if (btwaf_is_rule_exempt(snap, uri_s, cr->id)) {
            continue;
        }

        ngx_flag_t rule_hit = (cr->logic == BTWAF_LOGIC_AND) ? 1 : 0;
        uint8_t c;
        for (c = 0; c < cr->cond_count; c++) {
            ngx_flag_t ok = btwaf_eval_condition(r, &cr->conds[c],
                                                 host_s, uri_s, args_s, body_s,
                                                 method_s, client_ip_str, ua_s, cookie_s);
            if (cr->logic == BTWAF_LOGIC_AND && !ok) {
                rule_hit = 0;
                break;
            }
            if (cr->logic == BTWAF_LOGIC_OR && ok) {
                rule_hit = 1;
                break;
            }
        }

        if (rule_hit) {
            if (cr->action == BTWAF_ACTION_ALLOW) {
                return NGX_OK;
            }
            if (cr->action == BTWAF_ACTION_RATE_LIMIT) {
                if (client_ip != 0 &&
                    btwaf_shm_check_rule_rate(shm_zone, client_ip, cr->id,
                                              cr->rate_window_sec, cr->rate_threshold, cr->ban_sec) == NGX_DECLINED) {
                    btwaf_record_hit(res, cr->id, "cc", BTWAF_ACTION_BLOCK, cr->ban_sec,
                                     cr->conds[0].field, cr->name);
                    return NGX_DECLINED;
                }
                /* Below rate threshold: continue inspecting SQLi/XSS/RCE rules */
                continue;
            }
            btwaf_record_hit(res, cr->id, "custom", cr->action, cr->ban_sec,
                             cr->conds[0].field, cr->name);
            return NGX_DECLINED;
        }
    }

    const char *hit = NULL;

    /* 3. Scanner User-Agent detection */
    if (snap->scanner_enabled && ua_s[0] != '\0' && !btwaf_is_rule_exempt(snap, uri_s, "SCANNER-UA")) {
        hit = btwaf_detect_scanner_ua(ua_s);
        if (hit != NULL) {
            btwaf_record_hit(res, "SCANNER-UA", "scanner", BTWAF_ACTION_BLOCK, snap->scanner_ban_sec, "user-agent", hit);
            return NGX_DECLINED;
        }
    }

    /* 4. Sensitive file probing */
    if (snap->sensitive_enabled && !btwaf_is_rule_exempt(snap, uri_s, "SENSITIVE-FILE")) {
        hit = btwaf_detect_sensitive_uri(uri_s);
        if (hit != NULL) {
            btwaf_record_hit(res, "SENSITIVE-FILE", "sensitive", BTWAF_ACTION_BLOCK, snap->sensitive_ban_sec, "uri", hit);
            return NGX_DECLINED;
        }
    }

    /* 5. Path traversal */
    if (snap->traversal_enabled && !btwaf_is_rule_exempt(snap, uri_s, "PATH-TRAVERSAL")) {
        /* Check raw unparsed URI as well since Nginx normalizes r->uri */
        u_char raw_uri_norm[2048];
        btwaf_normalize(raw_uri_norm, sizeof(raw_uri_norm), r->unparsed_uri.data, r->unparsed_uri.len);
        hit = btwaf_detect_traversal((const char *)raw_uri_norm);
        if (hit == NULL && body_s[0] != '\0') hit = btwaf_detect_traversal(body_s);
        if (hit != NULL) {
            btwaf_record_hit(res, "PATH-TRAVERSAL", "traversal", BTWAF_ACTION_BLOCK, snap->traversal_ban_sec, "uri/args", hit);
            return NGX_DECLINED;
        }
    }

    /* 6. SQL Injection Semantic Engine */
    if (snap->sqli_enabled && !btwaf_is_rule_exempt(snap, uri_s, "SQLI-SEMANTIC")) {
        if (args_s[0] != '\0') {
            hit = btwaf_detect_sqli_semantic(args_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "SQLI-SEMANTIC", "sqli", BTWAF_ACTION_BLOCK, snap->sqli_ban_sec, "args", hit);
                return NGX_DECLINED;
            }
        }
        if (cookie_s[0] != '\0') {
            hit = btwaf_detect_sqli_semantic(cookie_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "SQLI-SEMANTIC", "sqli", BTWAF_ACTION_BLOCK, snap->sqli_ban_sec, "cookie", hit);
                return NGX_DECLINED;
            }
        }
        if (body_s[0] != '\0') {
            hit = btwaf_detect_sqli_semantic(body_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "SQLI-SEMANTIC", "sqli", BTWAF_ACTION_BLOCK, snap->sqli_ban_sec, "body", hit);
                return NGX_DECLINED;
            }
        }
    }

    /* 7. XSS Semantic Engine */
    if (snap->xss_enabled && !btwaf_is_rule_exempt(snap, uri_s, "XSS-SEMANTIC")) {
        if (args_s[0] != '\0') {
            hit = btwaf_detect_xss_semantic(args_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "XSS-SEMANTIC", "xss", BTWAF_ACTION_BLOCK, snap->xss_ban_sec, "args", hit);
                return NGX_DECLINED;
            }
        }
        if (uri_s[0] != '\0') {
            hit = btwaf_detect_xss_semantic(uri_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "XSS-SEMANTIC", "xss", BTWAF_ACTION_BLOCK, snap->xss_ban_sec, "uri", hit);
                return NGX_DECLINED;
            }
        }
        if (body_s[0] != '\0') {
            hit = btwaf_detect_xss_semantic(body_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "XSS-SEMANTIC", "xss", BTWAF_ACTION_BLOCK, snap->xss_ban_sec, "body", hit);
                return NGX_DECLINED;
            }
        }
    }

    /* 8. RCE / Command Execution */
    if (snap->rce_enabled && !btwaf_is_rule_exempt(snap, uri_s, "RCE-CMD")) {
        if (args_s[0] != '\0') {
            hit = btwaf_detect_rce(args_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "RCE-CMD", "rce", BTWAF_ACTION_BLOCK, snap->rce_ban_sec, "args", hit);
                return NGX_DECLINED;
            }
        }
        if (ua_s[0] != '\0') {
            /* Log4Shell / Shellshock via User-Agent */
            hit = btwaf_detect_rce(ua_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "RCE-CMD", "rce", BTWAF_ACTION_BLOCK, snap->rce_ban_sec, "user-agent", hit);
                return NGX_DECLINED;
            }
        }
        if (body_s[0] != '\0') {
            hit = btwaf_detect_rce(body_s);
            if (hit != NULL) {
                btwaf_record_hit(res, "RCE-CMD", "rce", BTWAF_ACTION_BLOCK, snap->rce_ban_sec, "body", hit);
                return NGX_DECLINED;
            }
        }
    }

    /* 9. Malicious File Upload Inspection */
    if (snap->upload_enabled && body_s[0] != '\0' && !btwaf_is_rule_exempt(snap, uri_s, "UPLOAD-EXT")) {
        hit = btwaf_detect_malicious_upload(body_s);
        if (hit != NULL) {
            btwaf_record_hit(res, "UPLOAD-EXT", "upload", BTWAF_ACTION_BLOCK, snap->upload_ban_sec, "multipart-body", hit);
            return NGX_DECLINED;
        }
    }

    return NGX_OK;
}
