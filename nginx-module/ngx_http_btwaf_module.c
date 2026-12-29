#include "ngx_http_btwaf_module.h"

static void *ngx_http_btwaf_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_btwaf_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_http_btwaf_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_btwaf_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child);
static ngx_int_t ngx_http_btwaf_postconfig(ngx_conf_t *cf);
static char *ngx_http_btwaf_set_mode(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_btwaf_set_admin_api(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

static ngx_int_t ngx_http_btwaf_preaccess_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_btwaf_access_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_btwaf_admin_handler(ngx_http_request_t *r);

static ngx_command_t ngx_http_btwaf_commands[] = {
    { ngx_string("btwaf"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_btwaf_loc_conf_t, enable),
      NULL },

    { ngx_string("btwaf_mode"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_btwaf_set_mode,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("btwaf_shm_size"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_btwaf_main_conf_t, shm_size),
      NULL },

    { ngx_string("btwaf_max_body_inspect"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_btwaf_main_conf_t, max_body_inspect),
      NULL },

    { ngx_string("btwaf_log_server"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_btwaf_main_conf_t, log_server),
      NULL },

    { ngx_string("btwaf_admin_token"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_btwaf_main_conf_t, admin_token),
      NULL },

    { ngx_string("btwaf_admin_api"),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_btwaf_set_admin_api,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    ngx_null_command
};

static ngx_http_module_t ngx_http_btwaf_module_ctx = {
    NULL,                               /* preconfiguration */
    ngx_http_btwaf_postconfig,          /* postconfiguration */
    ngx_http_btwaf_create_main_conf,    /* create main configuration */
    ngx_http_btwaf_init_main_conf,      /* init main configuration */
    NULL,                               /* create server configuration */
    NULL,                               /* merge server configuration */
    ngx_http_btwaf_create_loc_conf,     /* create location configuration */
    ngx_http_btwaf_merge_loc_conf       /* merge location configuration */
};

ngx_module_t ngx_http_btwaf_module = {
    NGX_MODULE_V1,
    &ngx_http_btwaf_module_ctx,         /* module context */
    ngx_http_btwaf_commands,            /* module directives */
    NGX_HTTP_MODULE,                    /* module type */
    NULL,                               /* init master */
    NULL,                               /* init module */
    NULL,                               /* init process */
    NULL,                               /* init thread */
    NULL,                               /* exit thread */
    NULL,                               /* exit process */
    NULL,                               /* exit master */
    NGX_MODULE_V1_PADDING
};

static void *
ngx_http_btwaf_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_btwaf_main_conf_t *mcf;

    mcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_btwaf_main_conf_t));
    if (mcf == NULL) {
        return NULL;
    }

    mcf->enable = NGX_CONF_UNSET;
    mcf->shm_size = NGX_CONF_UNSET_SIZE;
    mcf->max_body_inspect = NGX_CONF_UNSET_SIZE;
    mcf->log_fd = -1;

    return mcf;
}

static char *
ngx_http_btwaf_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_btwaf_main_conf_t *mcf = conf;

    if (mcf->shm_size == NGX_CONF_UNSET_SIZE) {
        mcf->shm_size = 16 * 1024 * 1024; /* default 16MB shared memory */
    }
    if (mcf->shm_size < 2 * 1024 * 1024) {
        mcf->shm_size = 2 * 1024 * 1024;
    }

    if (mcf->max_body_inspect == NGX_CONF_UNSET_SIZE) {
        mcf->max_body_inspect = 64 * 1024; /* default inspect first 64KB of request body */
    }

    if (mcf->log_server.len == 0) {
        ngx_str_set(&mcf->log_server, "127.0.0.1:19514");
    }

    ngx_str_t shm_name = ngx_string("btwaf_shared_zone");
    mcf->shm_zone = ngx_shared_memory_add(cf, &shm_name, mcf->shm_size, &ngx_http_btwaf_module);
    if (mcf->shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }
    mcf->shm_zone->init = btwaf_shm_init_zone;
    mcf->shm_zone->data = NULL;

    return NGX_CONF_OK;
}

static void *
ngx_http_btwaf_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_btwaf_loc_conf_t *lcf;

    lcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_btwaf_loc_conf_t));
    if (lcf == NULL) {
        return NULL;
    }

    lcf->enable = NGX_CONF_UNSET;
    lcf->mode = NGX_CONF_UNSET_UINT;
    lcf->is_admin_api = NGX_CONF_UNSET;

    return lcf;
}

static char *
ngx_http_btwaf_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_btwaf_loc_conf_t *prev = parent;
    ngx_http_btwaf_loc_conf_t *conf = child;

    ngx_conf_merge_value(conf->enable, prev->enable, 1);
    ngx_conf_merge_uint_value(conf->mode, prev->mode, BTWAF_MODE_UNSET);
    ngx_conf_merge_value(conf->is_admin_api, prev->is_admin_api, 0);

    return NGX_CONF_OK;
}

static char *
ngx_http_btwaf_set_mode(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_btwaf_loc_conf_t *lcf = conf;
    ngx_str_t *value = cf->args->elts;

    if (ngx_strcasecmp(value[1].data, (u_char *)"off") == 0) {
        lcf->mode = BTWAF_MODE_OFF;
    } else if (ngx_strcasecmp(value[1].data, (u_char *)"monitor") == 0) {
        lcf->mode = BTWAF_MODE_MONITOR;
    } else if (ngx_strcasecmp(value[1].data, (u_char *)"block") == 0) {
        lcf->mode = BTWAF_MODE_BLOCK;
    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "[btwaf] invalid btwaf_mode \"%V\" (expected block|monitor|off)",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}

static char *
ngx_http_btwaf_set_admin_api(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_btwaf_loc_conf_t *lcf = conf;
    ngx_http_core_loc_conf_t *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_btwaf_admin_handler;
    lcf->is_admin_api = 1;
    lcf->enable = 0; /* Bypass WAF inspection on internal admin API */

    return NGX_CONF_OK;
}

static ngx_http_btwaf_ctx_t *
btwaf_get_or_create_ctx(ngx_http_request_t *r)
{
    ngx_http_btwaf_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_btwaf_module);
    if (ctx != NULL) {
        return ctx;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_btwaf_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }

    uint64_t ts = (uint64_t)ngx_time();
    uint64_t cid = (r->connection != NULL) ? (uint64_t)r->connection->number : 0;
    u_char *end = ngx_snprintf((u_char *)ctx->request_id, sizeof(ctx->request_id) - 1,
                               "%uxL%04uxL", ts, cid & 0xFFFF);
    *end = '\0';

    ngx_http_set_ctx(r, ctx, ngx_http_btwaf_module);
    return ctx;
}

static void
btwaf_bump_attack_counter(btwaf_shm_data_t *shm, const char *attack_type)
{
    if (ngx_strcmp(attack_type, "sqli") == 0) {
        (void)ngx_atomic_fetch_add(&shm->sqli_hits, 1);
    } else if (ngx_strcmp(attack_type, "xss") == 0) {
        (void)ngx_atomic_fetch_add(&shm->xss_hits, 1);
    } else if (ngx_strcmp(attack_type, "rce") == 0) {
        (void)ngx_atomic_fetch_add(&shm->rce_hits, 1);
    } else if (ngx_strcmp(attack_type, "traversal") == 0) {
        (void)ngx_atomic_fetch_add(&shm->traversal_hits, 1);
    } else if (ngx_strcmp(attack_type, "sensitive") == 0) {
        (void)ngx_atomic_fetch_add(&shm->sensitive_hits, 1);
    } else if (ngx_strcmp(attack_type, "scanner") == 0) {
        (void)ngx_atomic_fetch_add(&shm->scanner_hits, 1);
    } else if (ngx_strcmp(attack_type, "upload") == 0) {
        (void)ngx_atomic_fetch_add(&shm->upload_hits, 1);
    } else if (ngx_strcmp(attack_type, "blacklist") == 0) {
        (void)ngx_atomic_fetch_add(&shm->blacklist_hits, 1);
    } else if (ngx_strcmp(attack_type, "custom") == 0) {
        (void)ngx_atomic_fetch_add(&shm->custom_hits, 1);
    } else if (ngx_strcmp(attack_type, "cc") == 0) {
        (void)ngx_atomic_fetch_add(&shm->cc_hits, 1);
    }
}

static size_t
btwaf_render_template(char *dst, size_t dst_cap, const char *tpl,
    const char *req_id, const char *client_ip, const char *rule_id)
{
    size_t w = 0;
    const char *p = tpl;
    while (*p != '\0' && w + 1 < dst_cap) {
        if (ngx_strncmp(p, "{{REQUEST_ID}}", 14) == 0) {
            size_t n = ngx_strlen(req_id);
            if (w + n >= dst_cap) break;
            ngx_memcpy(dst + w, req_id, n);
            w += n;
            p += 14;
        } else if (ngx_strncmp(p, "{{CLIENT_IP}}", 13) == 0) {
            size_t n = ngx_strlen(client_ip);
            if (w + n >= dst_cap) break;
            ngx_memcpy(dst + w, client_ip, n);
            w += n;
            p += 13;
        } else if (ngx_strncmp(p, "{{RULE_ID}}", 11) == 0) {
            size_t n = ngx_strlen(rule_id);
            if (w + n >= dst_cap) break;
            ngx_memcpy(dst + w, rule_id, n);
            w += n;
            p += 11;
        } else {
            dst[w++] = *p++;
        }
    }
    dst[w] = '\0';
    return w;
}

static ngx_int_t
btwaf_send_block_page(ngx_http_request_t *r, const btwaf_rule_snapshot_t *snap,
    ngx_http_btwaf_ctx_t *ctx, const char *rule_id)
{
    ctx->was_blocked = 1;

    if (!ctx->body_read) {
        (void)ngx_http_discard_request_body(r);
    }

    /* Check if client expects JSON API error rather than HTML */
    ngx_flag_t want_json = 0;
    ngx_list_part_t *part = &r->headers_in.headers.part;
    ngx_table_elt_t *hdrs = part->elts;
    ngx_uint_t i;
    for (i = 0; /* void */; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) break;
            part = part->next;
            hdrs = part->elts;
            i = 0;
        }
        if (hdrs[i].key.len == 6 &&
            ngx_strncasecmp(hdrs[i].key.data, (u_char *)"Accept", 6) == 0) {
            if (ngx_strnstr(hdrs[i].value.data, "application/json", hdrs[i].value.len) != NULL &&
                ngx_strnstr(hdrs[i].value.data, "text/html", hdrs[i].value.len) == NULL) {
                want_json = 1;
            }
            break;
        }
    }

    u_char *out_buf;
    size_t out_len;

    if (want_json) {
        out_buf = ngx_pnalloc(r->pool, 256);
        if (out_buf == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        u_char *end = ngx_snprintf(out_buf, 255,
            "{\"code\":403,\"error\":\"Blocked by BT-WAF\",\"request_id\":\"%s\",\"rule_id\":\"%s\"}",
            ctx->request_id, rule_id);
        out_len = (size_t)(end - out_buf);
        ngx_str_set(&r->headers_out.content_type, "application/json; charset=utf-8");
    } else {
        size_t cap = (size_t)snap->block_html_len + 256;
        out_buf = ngx_pnalloc(r->pool, cap);
        if (out_buf == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        out_len = btwaf_render_template((char *)out_buf, cap, snap->block_html,
                                        ctx->request_id, ctx->client_ip_str, rule_id);
        ngx_str_set(&r->headers_out.content_type, "text/html; charset=utf-8");
    }

    ngx_table_elt_t *ev_hdr = ngx_list_push(&r->headers_out.headers);
    if (ev_hdr != NULL) {
        ev_hdr->hash = 1;
        ngx_str_set(&ev_hdr->key, "X-BTWAF-Event-ID");
        ev_hdr->value.len = ngx_strlen(ctx->request_id);
        ev_hdr->value.data = (u_char *)ctx->request_id;
    }

    r->headers_out.status = NGX_HTTP_FORBIDDEN;
    r->headers_out.content_length_n = (off_t)out_len;
    r->headers_out.content_type_len = r->headers_out.content_type.len;

    ngx_int_t rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        ngx_http_finalize_request(r, rc);
        return NGX_DONE;
    }

    ngx_buf_t *b = ngx_calloc_buf(r->pool);
    if (b == NULL) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return NGX_DONE;
    }
    b->pos = out_buf;
    b->last = out_buf + out_len;
    b->memory = 1;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    ngx_chain_t out;
    out.buf = b;
    out.next = NULL;

    rc = ngx_http_output_filter(r, &out);
    ngx_http_finalize_request(r, rc);
    return NGX_DONE;
}

/*
 * Phase 1: PREACCESS
 * Fast O(1) client IP resolution, IP whitelist pass, IP static/dynamic blacklist & CC rate limit
 */
static ngx_int_t
ngx_http_btwaf_preaccess_handler(ngx_http_request_t *r)
{
    if (r != r->main) {
        return NGX_DECLINED;
    }

    ngx_http_btwaf_loc_conf_t *lcf = ngx_http_get_module_loc_conf(r, ngx_http_btwaf_module);
    if (!lcf->enable || lcf->is_admin_api) {
        return NGX_DECLINED;
    }

    ngx_http_btwaf_main_conf_t *mcf = ngx_http_get_module_main_conf(r, ngx_http_btwaf_module);
    if (mcf->shm_zone == NULL || mcf->shm_zone->data == NULL) {
        return NGX_DECLINED;
    }

    btwaf_shm_data_t *shm = mcf->shm_zone->data;
    const btwaf_rule_snapshot_t *snap = &shm->snapshots[shm->active_slot];

    ngx_http_btwaf_ctx_t *ctx = btwaf_get_or_create_ctx(r);
    if (ctx == NULL || ctx->checked_preaccess) {
        return NGX_DECLINED;
    }
    ctx->checked_preaccess = 1;

    (void)ngx_atomic_fetch_add(&shm->total_requests, 1);

    uint32_t site_cc_threshold = snap->cc_threshold;
    uint8_t mode = btwaf_resolve_effective_mode(r, snap, lcf->mode, &site_cc_threshold);
    if (mode == BTWAF_MODE_OFF) {
        ctx->bypassed = 1;
        return NGX_DECLINED;
    }

    ctx->client_ip = btwaf_extract_client_ip(r, snap, ctx->client_ip_str, sizeof(ctx->client_ip_str));

    /* 1. IP Whitelist immediate bypass */
    if (ctx->client_ip != 0 &&
        btwaf_ip_in_cidrs(ctx->client_ip, snap->ip_whitelist, snap->ip_whitelist_count)) {
        ctx->bypassed = 1;
        return NGX_DECLINED;
    }

    /* 2. Static IP Blacklist */
    if (ctx->client_ip != 0 &&
        btwaf_ip_in_cidrs(ctx->client_ip, snap->ip_blacklist, snap->ip_blacklist_count)) {
        btwaf_match_result_t res;
        ngx_memzero(&res, sizeof(res));
        res.matched = 1;
        res.action = BTWAF_ACTION_BLOCK;
        ngx_memcpy(res.rule_id, "IP-BLACKLIST", sizeof("IP-BLACKLIST"));
        ngx_memcpy(res.attack_type, "blacklist", sizeof("blacklist"));
        ngx_memcpy(res.matched_field, "client_ip", sizeof("client_ip"));
        ngx_snprintf((u_char *)res.matched_payload, sizeof(res.matched_payload) - 1,
                     "%s", ctx->client_ip_str);

        btwaf_bump_attack_counter(shm, "blacklist");

        if (mode == BTWAF_MODE_BLOCK) {
            (void)ngx_atomic_fetch_add(&shm->blocked_requests, 1);
            btwaf_log_emit_event(r, mcf, ctx, &res, NULL, 0, "block");
            return btwaf_send_block_page(r, snap, ctx, res.rule_id);
        }
        (void)ngx_atomic_fetch_add(&shm->monitored_hits, 1);
        btwaf_log_emit_event(r, mcf, ctx, &res, NULL, 0, "monitor");
        return NGX_DECLINED;
    }

    /* 3. Dynamic Ban Table & CC Sliding Window Rate Limiter */
    char ban_reason[32];
    ban_reason[0] = '\0';
    if (ctx->client_ip != 0 &&
        btwaf_shm_check_ban_and_cc(mcf->shm_zone, ctx->client_ip,
                                   snap->cc_enabled, snap->cc_window_sec,
                                   site_cc_threshold, snap->cc_ban_sec,
                                   ban_reason, sizeof(ban_reason)) == NGX_DECLINED) {
        btwaf_match_result_t res;
        ngx_memzero(&res, sizeof(res));
        res.matched = 1;
        res.action = BTWAF_ACTION_BLOCK;
        size_t rlen = ngx_strlen(ban_reason);
        if (rlen == 0) {
            ngx_memcpy(res.rule_id, "CC-RATE-LIMIT", sizeof("CC-RATE-LIMIT"));
        } else {
            if (rlen >= sizeof(res.rule_id)) rlen = sizeof(res.rule_id) - 1;
            ngx_memcpy(res.rule_id, ban_reason, rlen);
            res.rule_id[rlen] = '\0';
        }
        ngx_memcpy(res.attack_type, "cc", sizeof("cc"));
        ngx_memcpy(res.matched_field, "client_ip", sizeof("client_ip"));
        ngx_snprintf((u_char *)res.matched_payload, sizeof(res.matched_payload) - 1,
                     "%s", ctx->client_ip_str);

        if (mode == BTWAF_MODE_BLOCK) {
            (void)ngx_atomic_fetch_add(&shm->blocked_requests, 1);
            btwaf_log_emit_event(r, mcf, ctx, &res, NULL, 0, "block");
            return btwaf_send_block_page(r, snap, ctx, res.rule_id);
        }
        (void)ngx_atomic_fetch_add(&shm->monitored_hits, 1);
        btwaf_log_emit_event(r, mcf, ctx, &res, NULL, 0, "monitor");
    }

    return NGX_DECLINED;
}

static size_t
btwaf_collect_body_prefix(ngx_http_request_t *r, size_t max_bytes, u_char **out_buf)
{
    *out_buf = NULL;
    if (r->request_body == NULL || r->request_body->bufs == NULL || max_bytes == 0) {
        return 0;
    }

    u_char *buf = ngx_pnalloc(r->pool, max_bytes + 1);
    if (buf == NULL) {
        return 0;
    }

    size_t copied = 0;
    ngx_chain_t *cl;
    for (cl = r->request_body->bufs; cl != NULL && copied < max_bytes; cl = cl->next) {
        if (cl->buf == NULL || !ngx_buf_in_memory(cl->buf)) {
            continue;
        }
        size_t chunk = (size_t)(cl->buf->last - cl->buf->pos);
        if (chunk == 0) {
            continue;
        }
        if (copied + chunk > max_bytes) {
            chunk = max_bytes - copied;
        }
        ngx_memcpy(buf + copied, cl->buf->pos, chunk);
        copied += chunk;
    }

    buf[copied] = '\0';
    *out_buf = buf;
    return copied;
}

static void
ngx_http_btwaf_body_post_handler(ngx_http_request_t *r)
{
    ngx_http_btwaf_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_btwaf_module);
    r->main->count--;

    if (ctx != NULL) {
        ctx->body_read = 1;
        if (ctx->waiting_more_body) {
            ctx->waiting_more_body = 0;
            ngx_http_core_run_phases(r);
        }
    }
}

/*
 * Phase 2: ACCESS
 * Deep Packet Inspection (URI / Args / Headers / Truncated Body)
 */
static ngx_int_t
ngx_http_btwaf_access_handler(ngx_http_request_t *r)
{
    if (r != r->main) {
        return NGX_DECLINED;
    }

    ngx_http_btwaf_loc_conf_t *lcf = ngx_http_get_module_loc_conf(r, ngx_http_btwaf_module);
    if (!lcf->enable || lcf->is_admin_api) {
        return NGX_DECLINED;
    }

    ngx_http_btwaf_main_conf_t *mcf = ngx_http_get_module_main_conf(r, ngx_http_btwaf_module);
    if (mcf->shm_zone == NULL || mcf->shm_zone->data == NULL) {
        return NGX_DECLINED;
    }

    ngx_http_btwaf_ctx_t *ctx = btwaf_get_or_create_ctx(r);
    if (ctx == NULL || ctx->bypassed) {
        return NGX_DECLINED;
    }
    if (ctx->waiting_more_body) {
        return NGX_DONE;
    }

    btwaf_shm_data_t *shm = mcf->shm_zone->data;
    const btwaf_rule_snapshot_t *snap = &shm->snapshots[shm->active_slot];
    uint8_t mode = btwaf_resolve_effective_mode(r, snap, lcf->mode, NULL);
    if (mode == BTWAF_MODE_OFF) {
        return NGX_DECLINED;
    }

    /*
     * Safely read small/medium request bodies asynchronously before inspection.
     * Skip full buffering if Content-Length > 4MB to prevent large upload memory spikes.
     */
    if (!ctx->body_read &&
        (r->method & (NGX_HTTP_POST | NGX_HTTP_PUT | NGX_HTTP_PATCH)) &&
        r->headers_in.content_length_n > 0 &&
        r->headers_in.content_length_n <= 4 * 1024 * 1024) {

        ngx_int_t rc = ngx_http_read_client_request_body(r, ngx_http_btwaf_body_post_handler);
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            return rc;
        }
        if (rc == NGX_AGAIN) {
            ctx->waiting_more_body = 1;
            return NGX_DONE;
        }
        ctx->body_read = 1;
    }

    u_char *body_buf = NULL;
    size_t body_len = 0;
    if (ctx->body_read) {
        body_len = btwaf_collect_body_prefix(r, mcf->max_body_inspect, &body_buf);
    }

    btwaf_match_result_t res;
    if (btwaf_inspect_request(r, mcf->shm_zone, snap, ctx->client_ip, ctx->client_ip_str, body_buf, body_len, &res) == NGX_DECLINED &&
        res.matched) {

        btwaf_bump_attack_counter(shm, res.attack_type);

        if (mode == BTWAF_MODE_BLOCK && res.action == BTWAF_ACTION_BLOCK) {
            if (res.ban_sec > 0 && ctx->client_ip != 0) {
                (void)btwaf_shm_ban_ip(mcf->shm_zone, ctx->client_ip, res.ban_sec, res.rule_id);
            }
            (void)ngx_atomic_fetch_add(&shm->blocked_requests, 1);
            btwaf_log_emit_event(r, mcf, ctx, &res, body_buf, body_len, "block");
            return btwaf_send_block_page(r, snap, ctx, res.rule_id);
        }

        (void)ngx_atomic_fetch_add(&shm->monitored_hits, 1);
        btwaf_log_emit_event(r, mcf, ctx, &res, body_buf, body_len, "monitor");
    }

    return NGX_DECLINED;
}

/*
 * Internal Control-Plane Admin Endpoint (127.0.0.1 only, zero-reload rule updates & live stats)
 */
static ngx_int_t
btwaf_admin_send_json(ngx_http_request_t *r, ngx_uint_t status, const u_char *json, size_t len)
{
    ngx_str_set(&r->headers_out.content_type, "application/json; charset=utf-8");
    r->headers_out.status = status;
    r->headers_out.content_length_n = (off_t)len;
    r->headers_out.content_type_len = r->headers_out.content_type.len;

    ngx_int_t rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    ngx_buf_t *b = ngx_calloc_buf(r->pool);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    u_char *copy = ngx_pnalloc(r->pool, len + 1);
    if (copy == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ngx_memcpy(copy, json, len);
    b->pos = copy;
    b->last = copy + len;
    b->memory = 1;
    b->last_buf = 1;
    b->last_in_chain = 1;

    ngx_chain_t out;
    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}

static void
ngx_http_btwaf_admin_body_handler(ngx_http_request_t *r)
{
    ngx_http_btwaf_main_conf_t *mcf = ngx_http_get_module_main_conf(r, ngx_http_btwaf_module);
    u_char *body_buf = NULL;
    size_t body_len = btwaf_collect_body_prefix(r, 512 * 1024, &body_buf);

    if (body_buf == NULL || body_len == 0) {
        static const u_char err[] = "{\"ok\":false,\"error\":\"empty body\"}";
        ngx_http_finalize_request(r, btwaf_admin_send_json(r, NGX_HTTP_BAD_REQUEST, err, sizeof(err) - 1));
        return;
    }

    btwaf_json_val_t *root = btwaf_json_parse(r->pool, body_buf, body_len);
    if (root == NULL || root->type != BTWAF_JSON_OBJECT) {
        static const u_char err[] = "{\"ok\":false,\"error\":\"invalid json\"}";
        ngx_http_finalize_request(r, btwaf_admin_send_json(r, NGX_HTTP_BAD_REQUEST, err, sizeof(err) - 1));
        return;
    }

    /* Dispatch by URI suffix: /sync, /ban, /unban */
    if (ngx_strnstr(r->uri.data, "/ban", r->uri.len) != NULL &&
        ngx_strnstr(r->uri.data, "/unban", r->uri.len) == NULL) {
        char ip_str[32], reason[32];
        if (btwaf_json_get_str(root, "ip", ip_str, sizeof(ip_str)) == NGX_OK) {
            in_addr_t nip = ngx_inet_addr((u_char *)ip_str, ngx_strlen(ip_str));
            if (nip != INADDR_NONE) {
                uint32_t ttl = (uint32_t)btwaf_json_get_int(root, "ttl_sec", 1800);
                btwaf_json_get_str(root, "reason", reason, sizeof(reason));
                (void)btwaf_shm_ban_ip(mcf->shm_zone, ntohl(nip), ttl, reason);
                static const u_char ok[] = "{\"ok\":true}";
                ngx_http_finalize_request(r, btwaf_admin_send_json(r, NGX_HTTP_OK, ok, sizeof(ok) - 1));
                return;
            }
        }
        static const u_char err[] = "{\"ok\":false,\"error\":\"invalid ip\"}";
        ngx_http_finalize_request(r, btwaf_admin_send_json(r, NGX_HTTP_BAD_REQUEST, err, sizeof(err) - 1));
        return;
    }

    if (ngx_strnstr(r->uri.data, "/unban", r->uri.len) != NULL) {
        char ip_str[32];
        if (btwaf_json_get_str(root, "ip", ip_str, sizeof(ip_str)) == NGX_OK) {
            in_addr_t nip = ngx_inet_addr((u_char *)ip_str, ngx_strlen(ip_str));
            if (nip != INADDR_NONE) {
                (void)btwaf_shm_unban_ip(mcf->shm_zone, ntohl(nip));
                static const u_char ok[] = "{\"ok\":true}";
                ngx_http_finalize_request(r, btwaf_admin_send_json(r, NGX_HTTP_OK, ok, sizeof(ok) - 1));
                return;
            }
        }
        static const u_char err[] = "{\"ok\":false,\"error\":\"invalid ip\"}";
        ngx_http_finalize_request(r, btwaf_admin_send_json(r, NGX_HTTP_BAD_REQUEST, err, sizeof(err) - 1));
        return;
    }

    /* Default POST: hot-sync rule snapshot */
    if (btwaf_shm_apply_sync_json(mcf->shm_zone, root) != NGX_OK) {
        static const u_char err[] = "{\"ok\":false,\"error\":\"sync failed\"}";
        ngx_http_finalize_request(r, btwaf_admin_send_json(r, NGX_HTTP_INTERNAL_SERVER_ERROR, err, sizeof(err) - 1));
        return;
    }

    btwaf_shm_data_t *shm = mcf->shm_zone->data;
    uint64_t ver = shm->snapshots[shm->active_slot].version;
    u_char resp[128];
    u_char *end = ngx_snprintf(resp, sizeof(resp) - 1, "{\"ok\":true,\"version\":%uL}", ver);
    ngx_http_finalize_request(r, btwaf_admin_send_json(r, NGX_HTTP_OK, resp, (size_t)(end - resp)));
}

static ngx_flag_t
btwaf_is_loopback_peer(ngx_http_request_t *r)
{
    if (r->connection == NULL || r->connection->sockaddr == NULL) {
        return 0;
    }
    if (r->connection->sockaddr->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)r->connection->sockaddr;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        return ((ip & 0xFF000000U) == 0x7F000000U) ? 1 : 0; /* 127.0.0.0/8 */
    }
#if (NGX_HAVE_INET6)
    if (r->connection->sockaddr->sa_family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)r->connection->sockaddr;
        return IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr) ? 1 : 0;
    }
#endif
    return 0;
}

static ngx_int_t
ngx_http_btwaf_admin_handler(ngx_http_request_t *r)
{
    /* Strictly restrict admin endpoint to local loopback */
    if (!btwaf_is_loopback_peer(r)) {
        return NGX_HTTP_FORBIDDEN;
    }

    ngx_http_btwaf_main_conf_t *mcf = ngx_http_get_module_main_conf(r, ngx_http_btwaf_module);

    /* Optional shared token verification via X-BTWAF-Token header */
    if (mcf->admin_token.len > 0) {
        ngx_flag_t auth_ok = 0;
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
            if (h[i].key.len == 13 &&
                ngx_strncasecmp(h[i].key.data, (u_char *)"X-BTWAF-Token", 13) == 0) {
                if (h[i].value.len == mcf->admin_token.len &&
                    ngx_strncmp(h[i].value.data, mcf->admin_token.data, mcf->admin_token.len) == 0) {
                    auth_ok = 1;
                }
                break;
            }
        }
        if (!auth_ok) {
            static const u_char err[] = "{\"ok\":false,\"error\":\"unauthorized\"}";
            return btwaf_admin_send_json(r, NGX_HTTP_UNAUTHORIZED, err, sizeof(err) - 1);
        }
    }

    if (r->method == NGX_HTTP_GET) {
        (void)ngx_http_discard_request_body(r);
        size_t len = 0;
        u_char *stats = btwaf_shm_export_stats(r->pool, mcf->shm_zone, &len);
        if (stats == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        return btwaf_admin_send_json(r, NGX_HTTP_OK, stats, len);
    }

    if (r->method == NGX_HTTP_POST) {
        ngx_int_t rc = ngx_http_read_client_request_body(r, ngx_http_btwaf_admin_body_handler);
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            return rc;
        }
        return NGX_DONE;
    }

    return NGX_HTTP_NOT_ALLOWED;
}

static ngx_int_t
ngx_http_btwaf_log_phase_handler(ngx_http_request_t *r)
{
    if (r != r->main) {
        return NGX_OK;
    }

    ngx_http_btwaf_loc_conf_t *lcf = ngx_http_get_module_loc_conf(r, ngx_http_btwaf_module);
    if (lcf->is_admin_api) {
        return NGX_OK;
    }

    ngx_http_btwaf_main_conf_t *mcf = ngx_http_get_module_main_conf(r, ngx_http_btwaf_module);
    if (mcf->shm_zone == NULL || mcf->shm_zone->data == NULL) {
        return NGX_OK;
    }

    ngx_http_btwaf_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_btwaf_module);
    uint32_t cip = (ctx != NULL) ? ctx->client_ip : 0;
    if (cip == 0 && r->connection != NULL && r->connection->sockaddr != NULL &&
        r->connection->sockaddr->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)r->connection->sockaddr;
        cip = ntohl(sin->sin_addr.s_addr);
    }
    ngx_flag_t blocked = (ctx != NULL && ctx->was_blocked) ? 1 : 0;

    const u_char *hdata = NULL;
    size_t hlen = 0;
    if (r->headers_in.host != NULL && r->headers_in.host->value.len > 0) {
        hdata = r->headers_in.host->value.data;
        hlen = r->headers_in.host->value.len;
    }

    ngx_uint_t status = r->headers_out.status;
    if (status == 0 && r->err_status != 0) {
        status = r->err_status;
    }
    off_t sent = (r->connection != NULL) ? r->connection->sent : 0;

    btwaf_shm_record_access(mcf->shm_zone, hdata, hlen, cip, status, sent, blocked);
    return NGX_OK;
}

static ngx_int_t
ngx_http_btwaf_postconfig(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t *cmcf;
    ngx_http_handler_pt       *h;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_btwaf_preaccess_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_btwaf_access_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_LOG_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_btwaf_log_phase_handler;

    return NGX_OK;
}
