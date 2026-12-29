#ifndef _NGX_HTTP_BTWAF_MODULE_H_INCLUDED_
#define _NGX_HTTP_BTWAF_MODULE_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

/* WAF operating modes */
#define BTWAF_MODE_UNSET    0
#define BTWAF_MODE_OFF      1
#define BTWAF_MODE_MONITOR  2
#define BTWAF_MODE_BLOCK    3

/* Rule actions */
#define BTWAF_ACTION_ALLOW      0
#define BTWAF_ACTION_MONITOR    1
#define BTWAF_ACTION_BLOCK      2
#define BTWAF_ACTION_RATE_LIMIT 3

/* Condition operators */
#define BTWAF_OP_CONTAINS     0
#define BTWAF_OP_NOT_CONTAINS 1
#define BTWAF_OP_EQ           2
#define BTWAF_OP_NEQ          3
#define BTWAF_OP_PREFIX       4
#define BTWAF_OP_SUFFIX       5
#define BTWAF_OP_REGEX        6

/* Logic combinators */
#define BTWAF_LOGIC_AND       0
#define BTWAF_LOGIC_OR        1

/* Snapshot capacity limits (double-buffered in shared memory, zero lock for readers) */
#define BTWAF_MAX_TRUSTED_PROXIES  64
#define BTWAF_MAX_IP_WHITELIST     256
#define BTWAF_MAX_IP_BLACKLIST     512
#define BTWAF_MAX_URI_WHITELIST    128
#define BTWAF_MAX_EXEMPTIONS       128
#define BTWAF_MAX_SITE_MODES       64
#define BTWAF_MAX_CUSTOM_RULES     128
#define BTWAF_MAX_RULE_CONDS       5
#define BTWAF_MAX_BLOCK_HTML       16384

/* Dynamic IP state table (CC rate limit & dynamic ban pool) */
#define BTWAF_IP_STATE_BUCKETS     4096
#define BTWAF_RULE_RATE_BUCKETS    4096
#define BTWAF_SITE_TRAFFIC_SLOTS   64

typedef struct {
    char     host[96];
    uint64_t total_reqs;
    uint64_t blocked_reqs;
    uint64_t status_2xx;
    uint64_t status_3xx;
    uint64_t status_4xx;
    uint64_t status_5xx;
    uint64_t bytes_sent;
    uint64_t uv_approx;
    uint32_t uv_day;
    uint64_t uv_bitmap[16]; /* 1024-bit lightweight daily IP bloom sketch */
} btwaf_site_traffic_t;

typedef struct {
    uint32_t addr;   /* host byte order IPv4 */
    uint32_t mask;   /* host byte order netmask */
} btwaf_cidr_t;

typedef struct {
    char     uri[128];
    char     rule_id[32];
} btwaf_exemption_t;

typedef struct {
    char     host[96];
    uint8_t  mode;
    uint32_t cc_threshold;
} btwaf_site_mode_t;

typedef struct {
    char     field[48];   /* uri, args, body, method, ip, ua, cookie, header:X-Name */
    uint8_t  op;
    char     value[160];
} btwaf_rule_cond_t;

typedef struct {
    char              id[32];
    char              name[64];
    uint8_t           action;
    uint8_t           logic;
    uint8_t           cond_count;
    uint32_t          ban_sec;
    uint32_t          rate_window_sec;
    uint32_t          rate_threshold;
    btwaf_rule_cond_t conds[BTWAF_MAX_RULE_CONDS];
} btwaf_custom_rule_t;

/* Immutable rule snapshot slot (2 slots for lock-free double-buffered hot swap) */
typedef struct {
    uint64_t            version;
    uint8_t             global_mode;
    uint8_t             cc_enabled;
    uint32_t            cc_window_sec;
    uint32_t            cc_threshold;
    uint32_t            cc_ban_sec;

    uint8_t             sqli_enabled;
    uint8_t             xss_enabled;
    uint8_t             rce_enabled;
    uint8_t             traversal_enabled;
    uint8_t             sensitive_enabled;
    uint8_t             scanner_enabled;
    uint8_t             upload_enabled;

    uint32_t            sqli_ban_sec;
    uint32_t            xss_ban_sec;
    uint32_t            rce_ban_sec;
    uint32_t            traversal_ban_sec;
    uint32_t            sensitive_ban_sec;
    uint32_t            scanner_ban_sec;
    uint32_t            upload_ban_sec;

    uint16_t            trusted_proxy_count;
    btwaf_cidr_t        trusted_proxies[BTWAF_MAX_TRUSTED_PROXIES];

    uint16_t            ip_whitelist_count;
    btwaf_cidr_t        ip_whitelist[BTWAF_MAX_IP_WHITELIST];

    uint16_t            ip_blacklist_count;
    btwaf_cidr_t        ip_blacklist[BTWAF_MAX_IP_BLACKLIST];

    uint16_t            uri_whitelist_count;
    char                uri_whitelist[BTWAF_MAX_URI_WHITELIST][128];

    uint16_t            exemption_count;
    btwaf_exemption_t   exemptions[BTWAF_MAX_EXEMPTIONS];

    uint16_t            site_mode_count;
    btwaf_site_mode_t   site_modes[BTWAF_MAX_SITE_MODES];

    uint16_t            custom_rule_count;
    btwaf_custom_rule_t custom_rules[BTWAF_MAX_CUSTOM_RULES];

    uint16_t            block_html_len;
    char                block_html[BTWAF_MAX_BLOCK_HTML];
} btwaf_rule_snapshot_t;

/* Per-IP CC window & dynamic ban state entry */
typedef struct {
    uint32_t ip;              /* host byte order IPv4, 0 = empty slot */
    time_t   window_start;
    uint32_t req_count;
    time_t   ban_expire_at;   /* > now means dynamically banned */
    uint32_t ban_hits;
    char     ban_reason[32];
} btwaf_ip_state_t;

/* Per-Rule + Per-IP fine-grained custom CC frequency counter entry */
typedef struct {
    uint32_t ip;
    uint32_t rule_hash;
    time_t   window_start;
    uint32_t hit_count;
} btwaf_rule_rate_state_t;

/* Root shared memory layout */
typedef struct {
    ngx_atomic_t          active_slot;
    ngx_atomic_t          total_requests;
    ngx_atomic_t          blocked_requests;
    ngx_atomic_t          monitored_hits;
    ngx_atomic_t          sqli_hits;
    ngx_atomic_t          xss_hits;
    ngx_atomic_t          rce_hits;
    ngx_atomic_t          traversal_hits;
    ngx_atomic_t          sensitive_hits;
    ngx_atomic_t          scanner_hits;
    ngx_atomic_t          upload_hits;
    ngx_atomic_t          cc_hits;
    ngx_atomic_t          custom_hits;
    ngx_atomic_t          blacklist_hits;

    btwaf_rule_snapshot_t   snapshots[2];
    btwaf_ip_state_t        ip_states[BTWAF_IP_STATE_BUCKETS];
    btwaf_rule_rate_state_t rule_rates[BTWAF_RULE_RATE_BUCKETS];
    btwaf_site_traffic_t    site_traffic[BTWAF_SITE_TRAFFIC_SLOTS];
} btwaf_shm_data_t;

/* HTTP Main configuration */
typedef struct {
    ngx_flag_t       enable;
    size_t           shm_size;
    size_t           max_body_inspect;
    ngx_str_t        log_server;     /* unix:/path/to.sock or 127.0.0.1:19514 */
    ngx_str_t        admin_token;
    ngx_shm_zone_t  *shm_zone;
    int              log_fd;
    struct sockaddr_storage log_addr;
    socklen_t        log_addr_len;
} ngx_http_btwaf_main_conf_t;

/* HTTP Server/Location configuration */
typedef struct {
    ngx_flag_t       enable;
    ngx_uint_t       mode;
    ngx_flag_t       is_admin_api;
} ngx_http_btwaf_loc_conf_t;

/* Per-request context */
typedef struct {
    unsigned         checked_preaccess:1;
    unsigned         waiting_more_body:1;
    unsigned         body_read:1;
    unsigned         bypassed:1;
    unsigned         was_blocked:1;
    uint32_t         client_ip;
    char             client_ip_str[48];
    char             request_id[24];
} ngx_http_btwaf_ctx_t;

/* Match result details */
typedef struct {
    ngx_int_t        matched;
    uint8_t          action;
    uint32_t         ban_sec;
    char             rule_id[32];
    char             attack_type[24];
    char             matched_field[48];
    char             matched_payload[256];
} btwaf_match_result_t;

/* Minimal DOM-style JSON parser for admin sync API */
typedef enum {
    BTWAF_JSON_NULL = 0,
    BTWAF_JSON_BOOL,
    BTWAF_JSON_NUMBER,
    BTWAF_JSON_STRING,
    BTWAF_JSON_ARRAY,
    BTWAF_JSON_OBJECT
} btwaf_json_type_t;

typedef struct btwaf_json_val_s btwaf_json_val_t;

typedef struct {
    ngx_str_t         key;
    btwaf_json_val_t *val;
} btwaf_json_kv_t;

struct btwaf_json_val_s {
    btwaf_json_type_t  type;
    ngx_flag_t         bval;
    int64_t            ival;
    ngx_str_t          sval;
    ngx_array_t       *arr;   /* array of btwaf_json_val_t* */
    ngx_array_t       *obj;   /* array of btwaf_json_kv_t */
};

extern ngx_module_t ngx_http_btwaf_module;

/* JSON helpers (ngx_http_btwaf_json.c) */
btwaf_json_val_t *btwaf_json_parse(ngx_pool_t *pool, const u_char *buf, size_t len);
btwaf_json_val_t *btwaf_json_get(btwaf_json_val_t *obj, const char *key);
ngx_int_t btwaf_json_get_str(btwaf_json_val_t *obj, const char *key, char *dst, size_t dst_sz);
int64_t btwaf_json_get_int(btwaf_json_val_t *obj, const char *key, int64_t def_val);
ngx_flag_t btwaf_json_get_bool(btwaf_json_val_t *obj, const char *key, ngx_flag_t def_val);
size_t btwaf_json_escape(char *dst, size_t dst_sz, const u_char *src, size_t src_len);

/* Shared memory & dynamic state (ngx_http_btwaf_shm.c) */
ngx_int_t btwaf_shm_init_zone(ngx_shm_zone_t *shm_zone, void *data);
void btwaf_shm_init_defaults(btwaf_rule_snapshot_t *snap);
ngx_int_t btwaf_parse_cidr(const char *str, btwaf_cidr_t *out);
ngx_int_t btwaf_ip_in_cidrs(uint32_t ip, const btwaf_cidr_t *list, uint16_t count);
ngx_int_t btwaf_shm_apply_sync_json(ngx_shm_zone_t *shm_zone, btwaf_json_val_t *root);
ngx_int_t btwaf_shm_check_ban_and_cc(ngx_shm_zone_t *shm_zone, uint32_t ip,
    uint8_t cc_enabled, uint32_t window_sec, uint32_t threshold, uint32_t ban_sec,
    char *reason_out, size_t reason_sz);
ngx_int_t btwaf_shm_check_rule_rate(ngx_shm_zone_t *shm_zone, uint32_t ip, const char *rule_id,
    uint32_t window_sec, uint32_t threshold, uint32_t ban_sec);
ngx_int_t btwaf_shm_ban_ip(ngx_shm_zone_t *shm_zone, uint32_t ip, uint32_t ttl_sec, const char *reason);
ngx_int_t btwaf_shm_unban_ip(ngx_shm_zone_t *shm_zone, uint32_t ip);
void btwaf_shm_record_access(ngx_shm_zone_t *shm_zone, const u_char *host_data, size_t host_len,
    uint32_t client_ip, ngx_uint_t status, off_t bytes_sent, ngx_flag_t blocked);
u_char *btwaf_shm_export_stats(ngx_pool_t *pool, ngx_shm_zone_t *shm_zone, size_t *out_len);

/* Inspection & normalization engine (ngx_http_btwaf_engine.c) */
uint32_t btwaf_extract_client_ip(ngx_http_request_t *r, const btwaf_rule_snapshot_t *snap,
    char *ip_str_out, size_t ip_str_sz);
uint8_t btwaf_resolve_effective_mode(ngx_http_request_t *r, const btwaf_rule_snapshot_t *snap,
    ngx_uint_t loc_mode, uint32_t *site_cc_threshold);
ngx_int_t btwaf_inspect_request(ngx_http_request_t *r, ngx_shm_zone_t *shm_zone,
    const btwaf_rule_snapshot_t *snap, uint32_t client_ip,
    const char *client_ip_str, const u_char *body_buf, size_t body_len,
    btwaf_match_result_t *res);

/* Async non-blocking attack log emitter (ngx_http_btwaf_log.c) */
ngx_int_t btwaf_log_init_socket(ngx_http_btwaf_main_conf_t *mcf, ngx_log_t *log);
void btwaf_log_emit_event(ngx_http_request_t *r, ngx_http_btwaf_main_conf_t *mcf,
    ngx_http_btwaf_ctx_t *ctx, const btwaf_match_result_t *res,
    const u_char *body_buf, size_t body_len, const char *effective_action);

#endif /* _NGX_HTTP_BTWAF_MODULE_H_INCLUDED_ */
