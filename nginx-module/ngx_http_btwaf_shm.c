#include "ngx_http_btwaf_module.h"

static const char *BTWAF_DEFAULT_BLOCK_HTML =
    "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"UTF-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    "<title>403 安全拦截 - BT-WAF</title>"
    "<style>body{margin:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;"
    "background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh}"
    ".card{max-width:520px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:36px;"
    "box-shadow:0 20px 40px rgba(0,0,0,.4)}.badge{display:inline-block;background:#ef444420;color:#f87171;"
    "border:1px solid #ef444450;padding:4px 12px;border-radius:999px;font-size:13px;font-weight:600}"
    "h1{margin:16px 0 10px;font-size:22px;color:#f8fafc}p{margin:0 0 20px;color:#94a3b8;line-height:1.6;font-size:14px}"
    ".meta{background:#0f172a;border-radius:8px;padding:14px;font-family:monospace;font-size:12px;color:#cbd5e1}"
    ".meta div{margin:4px 0}</style></head><body><div class=\"card\">"
    "<span class=\"badge\">BT-WAF Web 应用防火墙</span>"
    "<h1>您的请求存在安全风险已被拦截</h1>"
    "<p>当前访问触发了 Web 安全防护策略。如果您确认这是正常业务请求，请将下方事件 ID 提供给网站管理员排查加白。</p>"
    "<div class=\"meta\"><div>Event ID: {{REQUEST_ID}}</div><div>Client IP: {{CLIENT_IP}}</div>"
    "<div>Rule ID: {{RULE_ID}}</div></div></div></body></html>";

static uint8_t
btwaf_parse_mode_str(const char *s)
{
    if (s == NULL) return BTWAF_MODE_BLOCK;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"off") == 0) return BTWAF_MODE_OFF;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"monitor") == 0) return BTWAF_MODE_MONITOR;
    return BTWAF_MODE_BLOCK;
}

static uint8_t
btwaf_parse_action_str(const char *s)
{
    if (s == NULL) return BTWAF_ACTION_BLOCK;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"allow") == 0) return BTWAF_ACTION_ALLOW;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"monitor") == 0) return BTWAF_ACTION_MONITOR;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"rate_limit") == 0) return BTWAF_ACTION_RATE_LIMIT;
    return BTWAF_ACTION_BLOCK;
}

static uint8_t
btwaf_parse_op_str(const char *s)
{
    if (s == NULL) return BTWAF_OP_CONTAINS;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"not_contains") == 0) return BTWAF_OP_NOT_CONTAINS;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"eq") == 0) return BTWAF_OP_EQ;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"neq") == 0) return BTWAF_OP_NEQ;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"prefix") == 0) return BTWAF_OP_PREFIX;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"suffix") == 0) return BTWAF_OP_SUFFIX;
    if (ngx_strcasecmp((u_char *)s, (u_char *)"regex") == 0) return BTWAF_OP_REGEX;
    return BTWAF_OP_CONTAINS;
}

ngx_int_t
btwaf_parse_cidr(const char *str, btwaf_cidr_t *out)
{
    if (str == NULL || out == NULL) {
        return NGX_ERROR;
    }

    char ip_part[32];
    int prefix_bits = 32;
    const char *slash = strchr(str, '/');
    if (slash != NULL) {
        size_t iplen = (size_t)(slash - str);
        if (iplen == 0 || iplen >= sizeof(ip_part)) {
            return NGX_ERROR;
        }
        ngx_memcpy(ip_part, str, iplen);
        ip_part[iplen] = '\0';
        prefix_bits = ngx_atoi((u_char *)(slash + 1), ngx_strlen(slash + 1));
        if (prefix_bits < 0 || prefix_bits > 32) {
            return NGX_ERROR;
        }
    } else {
        size_t iplen = ngx_strlen(str);
        if (iplen == 0 || iplen >= sizeof(ip_part)) {
            return NGX_ERROR;
        }
        ngx_memcpy(ip_part, str, iplen + 1);
    }

    in_addr_t net_ip = ngx_inet_addr((u_char *)ip_part, ngx_strlen(ip_part));
    if (net_ip == INADDR_NONE) {
        return NGX_ERROR;
    }

    uint32_t host_ip = ntohl(net_ip);
    uint32_t mask = (prefix_bits == 0) ? 0 : (~0U << (32 - prefix_bits));
    out->addr = host_ip & mask;
    out->mask = mask;
    return NGX_OK;
}

ngx_int_t
btwaf_ip_in_cidrs(uint32_t ip, const btwaf_cidr_t *list, uint16_t count)
{
    if (ip == 0 || list == NULL) {
        return 0;
    }
    uint16_t i;
    for (i = 0; i < count; i++) {
        if ((ip & list[i].mask) == list[i].addr) {
            return 1;
        }
    }
    return 0;
}

void
btwaf_shm_init_defaults(btwaf_rule_snapshot_t *snap)
{
    ngx_memzero(snap, sizeof(btwaf_rule_snapshot_t));
    snap->version = 1;
    snap->global_mode = BTWAF_MODE_BLOCK;
    snap->cc_enabled = 1;
    snap->cc_window_sec = 10;
    snap->cc_threshold = 150;
    snap->cc_ban_sec = 600;

    snap->sqli_enabled = 1;
    snap->xss_enabled = 1;
    snap->rce_enabled = 1;
    snap->traversal_enabled = 1;
    snap->sensitive_enabled = 1;
    snap->scanner_enabled = 1;
    snap->upload_enabled = 1;

    snap->rce_ban_sec = 600;
    snap->scanner_ban_sec = 300;

    if (btwaf_parse_cidr("127.0.0.1/32", &snap->trusted_proxies[0]) == NGX_OK) {
        snap->trusted_proxy_count = 1;
    }

    size_t hlen = ngx_strlen(BTWAF_DEFAULT_BLOCK_HTML);
    if (hlen >= BTWAF_MAX_BLOCK_HTML) {
        hlen = BTWAF_MAX_BLOCK_HTML - 1;
    }
    ngx_memcpy(snap->block_html, BTWAF_DEFAULT_BLOCK_HTML, hlen);
    snap->block_html[hlen] = '\0';
    snap->block_html_len = (uint16_t)hlen;
}

ngx_int_t
btwaf_shm_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    btwaf_shm_data_t *old_shm = data;
    if (old_shm != NULL) {
        /* Preserve active rules, CC counters, and dynamic IP bans across nginx -s reload */
        shm_zone->data = old_shm;
        return NGX_OK;
    }

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
    btwaf_shm_data_t *shm = ngx_slab_alloc(shpool, sizeof(btwaf_shm_data_t));
    if (shm == NULL) {
        ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                      "[btwaf] failed to allocate %uz bytes in shared memory, increase btwaf_shm_size",
                      sizeof(btwaf_shm_data_t));
        return NGX_ERROR;
    }

    ngx_memzero(shm, sizeof(btwaf_shm_data_t));
    btwaf_shm_init_defaults(&shm->snapshots[0]);
    btwaf_shm_init_defaults(&shm->snapshots[1]);
    shm->active_slot = 0;

    shm_zone->data = shm;
    return NGX_OK;
}

static void
btwaf_load_cidr_array(btwaf_json_val_t *arr_val, btwaf_cidr_t *dst, uint16_t max_items, uint16_t *out_count)
{
    *out_count = 0;
    if (arr_val == NULL || arr_val->type != BTWAF_JSON_ARRAY || arr_val->arr == NULL) {
        return;
    }
    btwaf_json_val_t **items = arr_val->arr->elts;
    ngx_uint_t i;
    for (i = 0; i < arr_val->arr->nelts && *out_count < max_items; i++) {
        if (items[i] != NULL && items[i]->type == BTWAF_JSON_STRING) {
            if (btwaf_parse_cidr((const char *)items[i]->sval.data, &dst[*out_count]) == NGX_OK) {
                (*out_count)++;
            }
        }
    }
}

ngx_int_t
btwaf_shm_apply_sync_json(ngx_shm_zone_t *shm_zone, btwaf_json_val_t *root)
{
    if (shm_zone == NULL || shm_zone->data == NULL || root == NULL || root->type != BTWAF_JSON_OBJECT) {
        return NGX_ERROR;
    }

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
    btwaf_shm_data_t *shm = shm_zone->data;

    ngx_shmtx_lock(&shpool->mutex);

    ngx_uint_t next_slot = (shm->active_slot == 0) ? 1 : 0;
    btwaf_rule_snapshot_t *snap = &shm->snapshots[next_slot];
    btwaf_shm_init_defaults(snap);

    snap->version = (uint64_t)btwaf_json_get_int(root, "version", (int64_t)(shm->snapshots[shm->active_slot].version + 1));

    char mode_buf[24];
    if (btwaf_json_get_str(root, "global_mode", mode_buf, sizeof(mode_buf)) == NGX_OK) {
        snap->global_mode = btwaf_parse_mode_str(mode_buf);
    }

    snap->cc_enabled = (uint8_t)btwaf_json_get_bool(root, "cc_enabled", 1);
    snap->cc_window_sec = (uint32_t)btwaf_json_get_int(root, "cc_window_sec", 10);
    if (snap->cc_window_sec == 0) snap->cc_window_sec = 10;
    snap->cc_threshold = (uint32_t)btwaf_json_get_int(root, "cc_threshold", 150);
    snap->cc_ban_sec = (uint32_t)btwaf_json_get_int(root, "cc_ban_sec", 600);
    if (btwaf_json_get_bool(root, "cc_permanent_ban", 0)) {
        snap->cc_ban_sec = 86400 * 365;
    }

    snap->sqli_enabled = (uint8_t)btwaf_json_get_bool(root, "sqli_enabled", 1);
    snap->xss_enabled = (uint8_t)btwaf_json_get_bool(root, "xss_enabled", 1);
    snap->rce_enabled = (uint8_t)btwaf_json_get_bool(root, "rce_enabled", 1);
    snap->traversal_enabled = (uint8_t)btwaf_json_get_bool(root, "traversal_enabled", 1);
    snap->sensitive_enabled = (uint8_t)btwaf_json_get_bool(root, "sensitive_enabled", 1);
    snap->scanner_enabled = (uint8_t)btwaf_json_get_bool(root, "scanner_enabled", 1);
    snap->upload_enabled = (uint8_t)btwaf_json_get_bool(root, "upload_enabled", 1);

    snap->sqli_ban_sec = btwaf_json_get_bool(root, "sqli_permanent_ban", 0) ? (86400 * 365) : (uint32_t)btwaf_json_get_int(root, "sqli_ban_sec", 0);
    snap->xss_ban_sec = btwaf_json_get_bool(root, "xss_permanent_ban", 0) ? (86400 * 365) : (uint32_t)btwaf_json_get_int(root, "xss_ban_sec", 0);
    snap->rce_ban_sec = btwaf_json_get_bool(root, "rce_permanent_ban", 0) ? (86400 * 365) : (uint32_t)btwaf_json_get_int(root, "rce_ban_sec", 0);
    snap->traversal_ban_sec = btwaf_json_get_bool(root, "traversal_permanent_ban", 0) ? (86400 * 365) : (uint32_t)btwaf_json_get_int(root, "traversal_ban_sec", 0);
    snap->sensitive_ban_sec = btwaf_json_get_bool(root, "sensitive_permanent_ban", 0) ? (86400 * 365) : (uint32_t)btwaf_json_get_int(root, "sensitive_ban_sec", 0);
    snap->scanner_ban_sec = btwaf_json_get_bool(root, "scanner_permanent_ban", 0) ? (86400 * 365) : (uint32_t)btwaf_json_get_int(root, "scanner_ban_sec", 0);
    snap->upload_ban_sec = btwaf_json_get_bool(root, "upload_permanent_ban", 0) ? (86400 * 365) : (uint32_t)btwaf_json_get_int(root, "upload_ban_sec", 0);

    btwaf_json_val_t *html_val = btwaf_json_get(root, "block_html");
    if (html_val != NULL && html_val->type == BTWAF_JSON_STRING && html_val->sval.len > 0) {
        size_t hlen = html_val->sval.len < (BTWAF_MAX_BLOCK_HTML - 1) ? html_val->sval.len : (BTWAF_MAX_BLOCK_HTML - 1);
        ngx_memcpy(snap->block_html, html_val->sval.data, hlen);
        snap->block_html[hlen] = '\0';
        snap->block_html_len = (uint16_t)hlen;
    }

    btwaf_load_cidr_array(btwaf_json_get(root, "trusted_proxies"),
                          snap->trusted_proxies, BTWAF_MAX_TRUSTED_PROXIES, &snap->trusted_proxy_count);
    btwaf_load_cidr_array(btwaf_json_get(root, "ip_whitelist"),
                          snap->ip_whitelist, BTWAF_MAX_IP_WHITELIST, &snap->ip_whitelist_count);
    btwaf_load_cidr_array(btwaf_json_get(root, "ip_blacklist"),
                          snap->ip_blacklist, BTWAF_MAX_IP_BLACKLIST, &snap->ip_blacklist_count);

    /* URI whitelist */
    btwaf_json_val_t *uri_wl = btwaf_json_get(root, "uri_whitelist");
    if (uri_wl != NULL && uri_wl->type == BTWAF_JSON_ARRAY && uri_wl->arr != NULL) {
        btwaf_json_val_t **items = uri_wl->arr->elts;
        ngx_uint_t i;
        for (i = 0; i < uri_wl->arr->nelts && snap->uri_whitelist_count < BTWAF_MAX_URI_WHITELIST; i++) {
            if (items[i] != NULL && items[i]->type == BTWAF_JSON_STRING && items[i]->sval.len > 0) {
                size_t n = items[i]->sval.len < 127 ? items[i]->sval.len : 127;
                ngx_memcpy(snap->uri_whitelist[snap->uri_whitelist_count], items[i]->sval.data, n);
                snap->uri_whitelist[snap->uri_whitelist_count][n] = '\0';
                snap->uri_whitelist_count++;
            }
        }
    }

    /* Rule exemptions (false-positive one-click allowlist) */
    btwaf_json_val_t *ex_arr = btwaf_json_get(root, "exemptions");
    if (ex_arr != NULL && ex_arr->type == BTWAF_JSON_ARRAY && ex_arr->arr != NULL) {
        btwaf_json_val_t **items = ex_arr->arr->elts;
        ngx_uint_t i;
        for (i = 0; i < ex_arr->arr->nelts && snap->exemption_count < BTWAF_MAX_EXEMPTIONS; i++) {
            if (items[i] != NULL && items[i]->type == BTWAF_JSON_OBJECT) {
                btwaf_exemption_t *ex = &snap->exemptions[snap->exemption_count];
                if (btwaf_json_get_str(items[i], "uri", ex->uri, sizeof(ex->uri)) == NGX_OK &&
                    btwaf_json_get_str(items[i], "rule_id", ex->rule_id, sizeof(ex->rule_id)) == NGX_OK) {
                    snap->exemption_count++;
                }
            }
        }
    }

    /* Per-site modes */
    btwaf_json_val_t *sm_arr = btwaf_json_get(root, "site_modes");
    if (sm_arr != NULL && sm_arr->type == BTWAF_JSON_ARRAY && sm_arr->arr != NULL) {
        btwaf_json_val_t **items = sm_arr->arr->elts;
        ngx_uint_t i;
        for (i = 0; i < sm_arr->arr->nelts && snap->site_mode_count < BTWAF_MAX_SITE_MODES; i++) {
            if (items[i] != NULL && items[i]->type == BTWAF_JSON_OBJECT) {
                btwaf_site_mode_t *sm = &snap->site_modes[snap->site_mode_count];
                char sm_mode[24];
                if (btwaf_json_get_str(items[i], "host", sm->host, sizeof(sm->host)) == NGX_OK) {
                    if (btwaf_json_get_str(items[i], "mode", sm_mode, sizeof(sm_mode)) == NGX_OK) {
                        sm->mode = btwaf_parse_mode_str(sm_mode);
                    } else {
                        sm->mode = snap->global_mode;
                    }
                    sm->cc_threshold = (uint32_t)btwaf_json_get_int(items[i], "cc_threshold", 0);
                    snap->site_mode_count++;
                }
            }
        }
    }

    /* Custom multi-condition rules */
    btwaf_json_val_t *cr_arr = btwaf_json_get(root, "custom_rules");
    if (cr_arr != NULL && cr_arr->type == BTWAF_JSON_ARRAY && cr_arr->arr != NULL) {
        btwaf_json_val_t **items = cr_arr->arr->elts;
        ngx_uint_t i;
        for (i = 0; i < cr_arr->arr->nelts && snap->custom_rule_count < BTWAF_MAX_CUSTOM_RULES; i++) {
            btwaf_json_val_t *robj = items[i];
            if (robj == NULL || robj->type != BTWAF_JSON_OBJECT) continue;
            if (!btwaf_json_get_bool(robj, "enabled", 1)) continue;

            btwaf_custom_rule_t *cr = &snap->custom_rules[snap->custom_rule_count];
            ngx_memzero(cr, sizeof(btwaf_custom_rule_t));
            btwaf_json_get_str(robj, "id", cr->id, sizeof(cr->id));
            btwaf_json_get_str(robj, "name", cr->name, sizeof(cr->name));

            char act_str[24], logic_str[16];
            btwaf_json_get_str(robj, "action", act_str, sizeof(act_str));
            cr->action = btwaf_parse_action_str(act_str);

            if (btwaf_json_get_str(robj, "logic", logic_str, sizeof(logic_str)) == NGX_OK &&
                ngx_strcasecmp((u_char *)logic_str, (u_char *)"or") == 0) {
                cr->logic = BTWAF_LOGIC_OR;
            } else {
                cr->logic = BTWAF_LOGIC_AND;
            }
            cr->ban_sec = (uint32_t)btwaf_json_get_int(robj, "ban_sec", 0);
            if (btwaf_json_get_bool(robj, "permanent_ban", 0)) {
                cr->ban_sec = 86400 * 365;
            }
            cr->rate_window_sec = (uint32_t)btwaf_json_get_int(robj, "rate_window_sec", 1);
            if (cr->rate_window_sec == 0) cr->rate_window_sec = 1;
            cr->rate_threshold = (uint32_t)btwaf_json_get_int(robj, "rate_threshold", 10);
            if (cr->rate_threshold == 0) cr->rate_threshold = 10;

            btwaf_json_val_t *conds = btwaf_json_get(robj, "conditions");
            if (conds != NULL && conds->type == BTWAF_JSON_ARRAY && conds->arr != NULL) {
                btwaf_json_val_t **citems = conds->arr->elts;
                ngx_uint_t j;
                for (j = 0; j < conds->arr->nelts && cr->cond_count < BTWAF_MAX_RULE_CONDS; j++) {
                    if (citems[j] != NULL && citems[j]->type == BTWAF_JSON_OBJECT) {
                        btwaf_rule_cond_t *cd = &cr->conds[cr->cond_count];
                        char op_str[24];
                        btwaf_json_get_str(citems[j], "field", cd->field, sizeof(cd->field));
                        btwaf_json_get_str(citems[j], "op", op_str, sizeof(op_str));
                        btwaf_json_get_str(citems[j], "value", cd->value, sizeof(cd->value));
                        cd->op = btwaf_parse_op_str(op_str);
                        if (cd->field[0] != '\0') {
                            cr->cond_count++;
                        }
                    }
                }
            }

            if (cr->id[0] != '\0' && cr->cond_count > 0) {
                snap->custom_rule_count++;
            }
        }
    }

    ngx_memory_barrier();
    shm->active_slot = next_slot;

    ngx_shmtx_unlock(&shpool->mutex);
    return NGX_OK;
}

static btwaf_ip_state_t *
btwaf_find_or_alloc_ip_slot(btwaf_shm_data_t *shm, uint32_t ip, time_t now, ngx_flag_t create)
{
    /* 4-way set-associative hash table with LRU/expired slot reuse */
    uint32_t h = (ip * 2654435761U) & (BTWAF_IP_STATE_BUCKETS - 4);
    btwaf_ip_state_t *oldest = &shm->ip_states[h];
    time_t oldest_ts = oldest->window_start;
    uint32_t i;

    for (i = 0; i < 4; i++) {
        btwaf_ip_state_t *st = &shm->ip_states[h + i];
        if (st->ip == ip) {
            return st;
        }
    }

    if (!create) {
        return NULL;
    }

    for (i = 0; i < 4; i++) {
        btwaf_ip_state_t *st = &shm->ip_states[h + i];
        if (st->ip == 0 || (st->ban_expire_at <= now && (now - st->window_start) > 120)) {
            ngx_memzero(st, sizeof(btwaf_ip_state_t));
            st->ip = ip;
            st->window_start = now;
            return st;
        }
        if (st->ban_expire_at <= now && st->window_start < oldest_ts) {
            oldest = st;
            oldest_ts = st->window_start;
        }
    }

    ngx_memzero(oldest, sizeof(btwaf_ip_state_t));
    oldest->ip = ip;
    oldest->window_start = now;
    return oldest;
}

ngx_int_t
btwaf_shm_check_ban_and_cc(ngx_shm_zone_t *shm_zone, uint32_t ip,
    uint8_t cc_enabled, uint32_t window_sec, uint32_t threshold, uint32_t ban_sec,
    char *reason_out, size_t reason_sz)
{
    if (shm_zone == NULL || shm_zone->data == NULL || ip == 0) {
        return NGX_OK;
    }

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
    btwaf_shm_data_t *shm = shm_zone->data;
    time_t now = ngx_time();
    ngx_int_t rc = NGX_OK;

    ngx_shmtx_lock(&shpool->mutex);

    btwaf_ip_state_t *st = btwaf_find_or_alloc_ip_slot(shm, ip, now, cc_enabled ? 1 : 0);
    if (st != NULL) {
        if (st->ban_expire_at > now) {
            st->ban_hits++;
            if (reason_out != NULL && reason_sz > 0) {
                size_t rlen = ngx_strlen(st->ban_reason);
                if (rlen >= reason_sz) rlen = reason_sz - 1;
                ngx_memcpy(reason_out, st->ban_reason, rlen);
                reason_out[rlen] = '\0';
            }
            rc = NGX_DECLINED;
        } else if (cc_enabled && threshold > 0) {
            if ((uint32_t)(now - st->window_start) >= window_sec) {
                st->window_start = now;
                st->req_count = 1;
            } else {
                st->req_count++;
                if (st->req_count > threshold) {
                    st->ban_expire_at = now + (ban_sec > 0 ? ban_sec : 600);
                    st->ban_hits = 1;
                    ngx_memcpy(st->ban_reason, "CC-RATE-LIMIT", sizeof("CC-RATE-LIMIT"));
                    (void)ngx_atomic_fetch_add(&shm->cc_hits, 1);
                    if (reason_out != NULL && reason_sz > 0) {
                        ngx_snprintf((u_char *)reason_out, reason_sz - 1, "CC-RATE-LIMIT");
                        reason_out[reason_sz - 1] = '\0';
                    }
                    rc = NGX_DECLINED;
                }
            }
        }
    }

    ngx_shmtx_unlock(&shpool->mutex);
    return rc;
}

static uint32_t
btwaf_fnv1a_32(const char *s)
{
    uint32_t h = 2166136261U;
    while (s != NULL && *s != '\0') {
        h ^= (uint32_t)(u_char)(*s++);
        h *= 16777619U;
    }
    return h;
}

ngx_int_t
btwaf_shm_check_rule_rate(ngx_shm_zone_t *shm_zone, uint32_t ip, const char *rule_id,
    uint32_t window_sec, uint32_t threshold, uint32_t ban_sec)
{
    if (shm_zone == NULL || shm_zone->data == NULL || ip == 0 || threshold == 0) {
        return NGX_OK;
    }
    if (window_sec == 0) {
        window_sec = 1;
    }

    uint32_t rhash = btwaf_fnv1a_32(rule_id);
    uint32_t bucket = ((ip ^ rhash) * 2654435761U) & (BTWAF_RULE_RATE_BUCKETS - 4);

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
    btwaf_shm_data_t *shm = shm_zone->data;
    time_t now = ngx_time();
    ngx_int_t rc = NGX_OK;

    ngx_shmtx_lock(&shpool->mutex);

    btwaf_rule_rate_state_t *slot = NULL;
    btwaf_rule_rate_state_t *oldest = &shm->rule_rates[bucket];
    time_t oldest_ts = oldest->window_start;
    uint32_t i;

    for (i = 0; i < 4; i++) {
        btwaf_rule_rate_state_t *cur = &shm->rule_rates[bucket + i];
        if (cur->ip == ip && cur->rule_hash == rhash) {
            slot = cur;
            break;
        }
        if (slot == NULL && (cur->ip == 0 || (uint32_t)(now - cur->window_start) >= window_sec)) {
            slot = cur;
        }
        if (cur->window_start < oldest_ts) {
            oldest = cur;
            oldest_ts = cur->window_start;
        }
    }

    if (slot == NULL) {
        slot = oldest;
    }

    if (slot->ip != ip || slot->rule_hash != rhash || (uint32_t)(now - slot->window_start) >= window_sec) {
        slot->ip = ip;
        slot->rule_hash = rhash;
        slot->window_start = now;
        slot->hit_count = 1;
    } else {
        slot->hit_count++;
        if (slot->hit_count > threshold) {
            rc = NGX_DECLINED;
        }
    }

    (void)ban_sec;
    ngx_shmtx_unlock(&shpool->mutex);
    return rc;
}

ngx_int_t
btwaf_shm_ban_ip(ngx_shm_zone_t *shm_zone, uint32_t ip, uint32_t ttl_sec, const char *reason)
{
    if (shm_zone == NULL || shm_zone->data == NULL || ip == 0) {
        return NGX_ERROR;
    }

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
    btwaf_shm_data_t *shm = shm_zone->data;
    time_t now = ngx_time();

    ngx_shmtx_lock(&shpool->mutex);
    btwaf_ip_state_t *st = btwaf_find_or_alloc_ip_slot(shm, ip, now, 1);
    if (st != NULL) {
        st->ban_expire_at = now + (ttl_sec > 0 ? ttl_sec : 1800);
        size_t rlen = reason ? ngx_strlen(reason) : 0;
        if (rlen == 0) {
            ngx_memcpy(st->ban_reason, "MANUAL-BAN", sizeof("MANUAL-BAN"));
        } else {
            if (rlen >= sizeof(st->ban_reason)) rlen = sizeof(st->ban_reason) - 1;
            ngx_memcpy(st->ban_reason, reason, rlen);
            st->ban_reason[rlen] = '\0';
        }
    }
    ngx_shmtx_unlock(&shpool->mutex);
    return NGX_OK;
}

ngx_int_t
btwaf_shm_unban_ip(ngx_shm_zone_t *shm_zone, uint32_t ip)
{
    if (shm_zone == NULL || shm_zone->data == NULL || ip == 0) {
        return NGX_ERROR;
    }

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
    btwaf_shm_data_t *shm = shm_zone->data;
    time_t now = ngx_time();

    ngx_shmtx_lock(&shpool->mutex);
    btwaf_ip_state_t *st = btwaf_find_or_alloc_ip_slot(shm, ip, now, 0);
    if (st != NULL) {
        st->ban_expire_at = 0;
        st->req_count = 0;
        st->ban_hits = 0;
        st->ban_reason[0] = '\0';
    }
    ngx_shmtx_unlock(&shpool->mutex);
    return NGX_OK;
}

void
btwaf_shm_record_access(ngx_shm_zone_t *shm_zone, const u_char *host_data, size_t host_len,
    uint32_t client_ip, ngx_uint_t status, off_t bytes_sent, ngx_flag_t blocked)
{
    if (shm_zone == NULL || shm_zone->data == NULL) {
        return;
    }

    char hbuf[96];
    if (host_data == NULL || host_len == 0) {
        ngx_memcpy(hbuf, "default", 8);
    } else {
        size_t i;
        for (i = 0; i < host_len; i++) {
            if (host_data[i] == ':') {
                host_len = i;
                break;
            }
        }
        if (host_len >= sizeof(hbuf)) host_len = sizeof(hbuf) - 1;
        for (i = 0; i < host_len; i++) {
            u_char c = host_data[i];
            hbuf[i] = (char)((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
        }
        hbuf[host_len] = '\0';
    }

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
    btwaf_shm_data_t *shm = shm_zone->data;
    uint32_t cur_day = (uint32_t)(ngx_time() / 86400);

    ngx_shmtx_lock(&shpool->mutex);

    btwaf_site_traffic_t *slot = NULL;
    uint32_t idx;
    for (idx = 0; idx < BTWAF_SITE_TRAFFIC_SLOTS; idx++) {
        if (shm->site_traffic[idx].host[0] == '\0') {
            ngx_memcpy(shm->site_traffic[idx].host, hbuf, ngx_strlen(hbuf) + 1);
            shm->site_traffic[idx].uv_day = cur_day;
            slot = &shm->site_traffic[idx];
            break;
        }
        if (ngx_strcmp(shm->site_traffic[idx].host, hbuf) == 0) {
            slot = &shm->site_traffic[idx];
            break;
        }
    }
    if (slot == NULL) {
        slot = &shm->site_traffic[BTWAF_SITE_TRAFFIC_SLOTS - 1];
    }

    if (slot->uv_day != cur_day) {
        slot->uv_day = cur_day;
        ngx_memzero(slot->uv_bitmap, sizeof(slot->uv_bitmap));
    }

    slot->total_reqs++;
    if (blocked) {
        slot->blocked_reqs++;
    }
    if (bytes_sent > 0) {
        slot->bytes_sent += (uint64_t)bytes_sent;
    }
    if (status >= 200 && status < 300) slot->status_2xx++;
    else if (status >= 300 && status < 400) slot->status_3xx++;
    else if (status >= 400 && status < 500) slot->status_4xx++;
    else if (status >= 500) slot->status_5xx++;

    if (client_ip != 0) {
        uint32_t bit = (client_ip * 2654435761U) & 1023U;
        uint64_t mask = (uint64_t)1 << (bit & 63U);
        if ((slot->uv_bitmap[bit >> 6] & mask) == 0) {
            slot->uv_bitmap[bit >> 6] |= mask;
            slot->uv_approx++;
        }
    }

    ngx_shmtx_unlock(&shpool->mutex);
}

u_char *
btwaf_shm_export_stats(ngx_pool_t *pool, ngx_shm_zone_t *shm_zone, size_t *out_len)
{
    if (shm_zone == NULL || shm_zone->data == NULL) {
        return NULL;
    }

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;
    btwaf_shm_data_t *shm = shm_zone->data;
    size_t cap = 65536;
    u_char *buf = ngx_pnalloc(pool, cap);
    if (buf == NULL) {
        return NULL;
    }

    ngx_uint_t slot = shm->active_slot;
    uint64_t ver = shm->snapshots[slot].version;

    u_char *p = ngx_snprintf(buf, cap - 1024,
        "{\"rule_version\":%uL,\"total_requests\":%uA,\"blocked_requests\":%uA,"
        "\"monitored_hits\":%uA,\"sqli_hits\":%uA,\"xss_hits\":%uA,\"rce_hits\":%uA,"
        "\"traversal_hits\":%uA,\"sensitive_hits\":%uA,\"scanner_hits\":%uA,"
        "\"upload_hits\":%uA,\"cc_hits\":%uA,\"custom_hits\":%uA,\"blacklist_hits\":%uA,"
        "\"active_dynamic_bans\":[",
        ver, shm->total_requests, shm->blocked_requests,
        shm->monitored_hits, shm->sqli_hits, shm->xss_hits, shm->rce_hits,
        shm->traversal_hits, shm->sensitive_hits, shm->scanner_hits,
        shm->upload_hits, shm->cc_hits, shm->custom_hits, shm->blacklist_hits);

    time_t now = ngx_time();
    ngx_flag_t first = 1;
    uint32_t i;

    ngx_shmtx_lock(&shpool->mutex);
    for (i = 0; i < BTWAF_IP_STATE_BUCKETS && (size_t)(p - buf) < cap - 4096; i++) {
        btwaf_ip_state_t *st = &shm->ip_states[i];
        if (st->ip != 0 && st->ban_expire_at > now) {
            uint32_t ip = st->ip;
            char esc_reason[64];
            btwaf_json_escape(esc_reason, sizeof(esc_reason),
                              (const u_char *)st->ban_reason, ngx_strlen(st->ban_reason));
            p = ngx_snprintf(p, cap - (size_t)(p - buf) - 16,
                "%s{\"ip\":\"%ud.%ud.%ud.%ud\",\"expire_at\":%T,\"hits\":%ud,\"reason\":\"%s\"}",
                first ? "" : ",",
                (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF,
                st->ban_expire_at, st->ban_hits, esc_reason);
            first = 0;
        }
    }

    p = ngx_snprintf(p, cap - (size_t)(p - buf) - 64, "],\"site_traffic\":[");
    first = 1;
    for (i = 0; i < BTWAF_SITE_TRAFFIC_SLOTS && (size_t)(p - buf) < cap - 256; i++) {
        btwaf_site_traffic_t *tf = &shm->site_traffic[i];
        if (tf->host[0] == '\0') break;
        char esc_host[128];
        btwaf_json_escape(esc_host, sizeof(esc_host),
                          (const u_char *)tf->host, ngx_strlen(tf->host));
        p = ngx_snprintf(p, cap - (size_t)(p - buf) - 16,
            "%s{\"host\":\"%s\",\"total_reqs\":%uL,\"blocked_reqs\":%uL,\"uv_approx\":%uL,"
            "\"bytes_sent\":%uL,\"status_2xx\":%uL,\"status_3xx\":%uL,\"status_4xx\":%uL,\"status_5xx\":%uL}",
            first ? "" : ",", esc_host, tf->total_reqs, tf->blocked_reqs, tf->uv_approx,
            tf->bytes_sent, tf->status_2xx, tf->status_3xx, tf->status_4xx, tf->status_5xx);
        first = 0;
    }
    ngx_shmtx_unlock(&shpool->mutex);

    p = ngx_snprintf(p, cap - (size_t)(p - buf), "]}");
    *out_len = (size_t)(p - buf);
    return buf;
}
