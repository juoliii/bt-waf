#include "ngx_http_btwaf_module.h"

typedef struct {
    ngx_pool_t   *pool;
    const u_char *p;
    const u_char *end;
    ngx_uint_t    depth;
} btwaf_json_parser_t;

static btwaf_json_val_t *btwaf_json_parse_val(btwaf_json_parser_t *ps);

static void
btwaf_json_skip_ws(btwaf_json_parser_t *ps)
{
    while (ps->p < ps->end) {
        u_char c = *ps->p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            ps->p++;
        } else {
            break;
        }
    }
}

static ngx_int_t
btwaf_json_parse_string_raw(btwaf_json_parser_t *ps, ngx_str_t *out)
{
    if (ps->p >= ps->end || *ps->p != '"') {
        return NGX_ERROR;
    }
    ps->p++; /* skip opening quote */

    const u_char *start = ps->p;
    size_t max_len = (size_t)(ps->end - start);
    u_char *buf = ngx_pnalloc(ps->pool, max_len + 1);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    size_t w = 0;
    while (ps->p < ps->end) {
        u_char c = *ps->p++;
        if (c == '"') {
            buf[w] = '\0';
            out->data = buf;
            out->len = w;
            return NGX_OK;
        }
        if (c == '\\') {
            if (ps->p >= ps->end) {
                return NGX_ERROR;
            }
            u_char esc = *ps->p++;
            switch (esc) {
                case '"':  buf[w++] = '"'; break;
                case '\\': buf[w++] = '\\'; break;
                case '/':  buf[w++] = '/'; break;
                case 'b':  buf[w++] = '\b'; break;
                case 'f':  buf[w++] = '\f'; break;
                case 'n':  buf[w++] = '\n'; break;
                case 'r':  buf[w++] = '\r'; break;
                case 't':  buf[w++] = '\t'; break;
                case 'u':
                    /* Basic BMP ASCII fallback for \u00XX */
                    if (ps->end - ps->p >= 4) {
                        uint32_t cp = 0;
                        ngx_uint_t i;
                        for (i = 0; i < 4; i++) {
                            u_char h = ps->p[i];
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= (uint32_t)(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= (uint32_t)(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= (uint32_t)(h - 'A' + 10);
                        }
                        ps->p += 4;
                        if (cp < 0x80) {
                            buf[w++] = (u_char)cp;
                        } else if (cp < 0x800) {
                            buf[w++] = (u_char)(0xC0 | (cp >> 6));
                            buf[w++] = (u_char)(0x80 | (cp & 0x3F));
                        } else {
                            buf[w++] = (u_char)(0xE0 | (cp >> 12));
                            buf[w++] = (u_char)(0x80 | ((cp >> 6) & 0x3F));
                            buf[w++] = (u_char)(0x80 | (cp & 0x3F));
                        }
                    }
                    break;
                default:
                    buf[w++] = esc;
                    break;
            }
        } else {
            buf[w++] = c;
        }
    }

    return NGX_ERROR;
}

static btwaf_json_val_t *
btwaf_json_parse_object(btwaf_json_parser_t *ps)
{
    if (ps->depth > 16) {
        return NULL;
    }
    ps->depth++;
    ps->p++; /* skip '{' */

    btwaf_json_val_t *v = ngx_pcalloc(ps->pool, sizeof(btwaf_json_val_t));
    if (v == NULL) {
        return NULL;
    }
    v->type = BTWAF_JSON_OBJECT;
    v->obj = ngx_array_create(ps->pool, 8, sizeof(btwaf_json_kv_t));
    if (v->obj == NULL) {
        return NULL;
    }

    btwaf_json_skip_ws(ps);
    if (ps->p < ps->end && *ps->p == '}') {
        ps->p++;
        ps->depth--;
        return v;
    }

    while (ps->p < ps->end) {
        btwaf_json_skip_ws(ps);
        ngx_str_t key;
        if (btwaf_json_parse_string_raw(ps, &key) != NGX_OK) {
            return NULL;
        }
        btwaf_json_skip_ws(ps);
        if (ps->p >= ps->end || *ps->p != ':') {
            return NULL;
        }
        ps->p++;

        btwaf_json_val_t *child = btwaf_json_parse_val(ps);
        if (child == NULL) {
            return NULL;
        }

        btwaf_json_kv_t *kv = ngx_array_push(v->obj);
        if (kv == NULL) {
            return NULL;
        }
        kv->key = key;
        kv->val = child;

        btwaf_json_skip_ws(ps);
        if (ps->p >= ps->end) {
            return NULL;
        }
        if (*ps->p == '}') {
            ps->p++;
            ps->depth--;
            return v;
        }
        if (*ps->p != ',') {
            return NULL;
        }
        ps->p++;
    }

    return NULL;
}

static btwaf_json_val_t *
btwaf_json_parse_array(btwaf_json_parser_t *ps)
{
    if (ps->depth > 16) {
        return NULL;
    }
    ps->depth++;
    ps->p++; /* skip '[' */

    btwaf_json_val_t *v = ngx_pcalloc(ps->pool, sizeof(btwaf_json_val_t));
    if (v == NULL) {
        return NULL;
    }
    v->type = BTWAF_JSON_ARRAY;
    v->arr = ngx_array_create(ps->pool, 8, sizeof(btwaf_json_val_t *));
    if (v->arr == NULL) {
        return NULL;
    }

    btwaf_json_skip_ws(ps);
    if (ps->p < ps->end && *ps->p == ']') {
        ps->p++;
        ps->depth--;
        return v;
    }

    while (ps->p < ps->end) {
        btwaf_json_val_t *item = btwaf_json_parse_val(ps);
        if (item == NULL) {
            return NULL;
        }
        btwaf_json_val_t **slot = ngx_array_push(v->arr);
        if (slot == NULL) {
            return NULL;
        }
        *slot = item;

        btwaf_json_skip_ws(ps);
        if (ps->p >= ps->end) {
            return NULL;
        }
        if (*ps->p == ']') {
            ps->p++;
            ps->depth--;
            return v;
        }
        if (*ps->p != ',') {
            return NULL;
        }
        ps->p++;
    }

    return NULL;
}

static btwaf_json_val_t *
btwaf_json_parse_val(btwaf_json_parser_t *ps)
{
    btwaf_json_skip_ws(ps);
    if (ps->p >= ps->end) {
        return NULL;
    }

    u_char c = *ps->p;
    if (c == '{') {
        return btwaf_json_parse_object(ps);
    }
    if (c == '[') {
        return btwaf_json_parse_array(ps);
    }
    if (c == '"') {
        btwaf_json_val_t *v = ngx_pcalloc(ps->pool, sizeof(btwaf_json_val_t));
        if (v == NULL) {
            return NULL;
        }
        v->type = BTWAF_JSON_STRING;
        if (btwaf_json_parse_string_raw(ps, &v->sval) != NGX_OK) {
            return NULL;
        }
        return v;
    }
    if (c == 't' && (ps->end - ps->p) >= 4 && ngx_strncmp(ps->p, "true", 4) == 0) {
        ps->p += 4;
        btwaf_json_val_t *v = ngx_pcalloc(ps->pool, sizeof(btwaf_json_val_t));
        if (v == NULL) return NULL;
        v->type = BTWAF_JSON_BOOL;
        v->bval = 1;
        return v;
    }
    if (c == 'f' && (ps->end - ps->p) >= 5 && ngx_strncmp(ps->p, "false", 5) == 0) {
        ps->p += 5;
        btwaf_json_val_t *v = ngx_pcalloc(ps->pool, sizeof(btwaf_json_val_t));
        if (v == NULL) return NULL;
        v->type = BTWAF_JSON_BOOL;
        v->bval = 0;
        return v;
    }
    if (c == 'n' && (ps->end - ps->p) >= 4 && ngx_strncmp(ps->p, "null", 4) == 0) {
        ps->p += 4;
        btwaf_json_val_t *v = ngx_pcalloc(ps->pool, sizeof(btwaf_json_val_t));
        if (v == NULL) return NULL;
        v->type = BTWAF_JSON_NULL;
        return v;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        int64_t sign = 1;
        if (c == '-') {
            sign = -1;
            ps->p++;
        }
        int64_t num = 0;
        ngx_flag_t has_digit = 0;
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
            num = num * 10 + (*ps->p - '0');
            ps->p++;
            has_digit = 1;
        }
        if (!has_digit) {
            return NULL;
        }
        /* Skip optional fractional/exponent part */
        if (ps->p < ps->end && *ps->p == '.') {
            ps->p++;
            while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
                ps->p++;
            }
        }
        btwaf_json_val_t *v = ngx_pcalloc(ps->pool, sizeof(btwaf_json_val_t));
        if (v == NULL) return NULL;
        v->type = BTWAF_JSON_NUMBER;
        v->ival = num * sign;
        return v;
    }

    return NULL;
}

btwaf_json_val_t *
btwaf_json_parse(ngx_pool_t *pool, const u_char *buf, size_t len)
{
    btwaf_json_parser_t ps;
    ps.pool = pool;
    ps.p = buf;
    ps.end = buf + len;
    ps.depth = 0;

    return btwaf_json_parse_val(&ps);
}

btwaf_json_val_t *
btwaf_json_get(btwaf_json_val_t *obj, const char *key)
{
    if (obj == NULL || obj->type != BTWAF_JSON_OBJECT || obj->obj == NULL) {
        return NULL;
    }
    size_t klen = ngx_strlen(key);
    btwaf_json_kv_t *kvs = obj->obj->elts;
    ngx_uint_t i;
    for (i = 0; i < obj->obj->nelts; i++) {
        if (kvs[i].key.len == klen && ngx_strncmp(kvs[i].key.data, key, klen) == 0) {
            return kvs[i].val;
        }
    }
    return NULL;
}

ngx_int_t
btwaf_json_get_str(btwaf_json_val_t *obj, const char *key, char *dst, size_t dst_sz)
{
    if (dst_sz == 0) {
        return NGX_ERROR;
    }
    btwaf_json_val_t *v = btwaf_json_get(obj, key);
    if (v == NULL || v->type != BTWAF_JSON_STRING) {
        dst[0] = '\0';
        return NGX_DECLINED;
    }
    size_t n = v->sval.len < (dst_sz - 1) ? v->sval.len : (dst_sz - 1);
    ngx_memcpy(dst, v->sval.data, n);
    dst[n] = '\0';
    return NGX_OK;
}

int64_t
btwaf_json_get_int(btwaf_json_val_t *obj, const char *key, int64_t def_val)
{
    btwaf_json_val_t *v = btwaf_json_get(obj, key);
    if (v == NULL || v->type != BTWAF_JSON_NUMBER) {
        return def_val;
    }
    return v->ival;
}

ngx_flag_t
btwaf_json_get_bool(btwaf_json_val_t *obj, const char *key, ngx_flag_t def_val)
{
    btwaf_json_val_t *v = btwaf_json_get(obj, key);
    if (v == NULL || v->type != BTWAF_JSON_BOOL) {
        return def_val;
    }
    return v->bval;
}

size_t
btwaf_json_escape(char *dst, size_t dst_sz, const u_char *src, size_t src_len)
{
    if (dst_sz == 0) {
        return 0;
    }
    size_t w = 0;
    size_t i;
    for (i = 0; i < src_len && w + 2 < dst_sz; i++) {
        u_char c = src[i];
        switch (c) {
            case '"':
                if (w + 3 >= dst_sz) goto done;
                dst[w++] = '\\'; dst[w++] = '"';
                break;
            case '\\':
                if (w + 3 >= dst_sz) goto done;
                dst[w++] = '\\'; dst[w++] = '\\';
                break;
            case '\n':
                if (w + 3 >= dst_sz) goto done;
                dst[w++] = '\\'; dst[w++] = 'n';
                break;
            case '\r':
                if (w + 3 >= dst_sz) goto done;
                dst[w++] = '\\'; dst[w++] = 'r';
                break;
            case '\t':
                if (w + 3 >= dst_sz) goto done;
                dst[w++] = '\\'; dst[w++] = 't';
                break;
            default:
                if (c < 0x20) {
                    if (w + 7 >= dst_sz) goto done;
                    static const char hex[] = "0123456789abcdef";
                    dst[w++] = '\\';
                    dst[w++] = 'u';
                    dst[w++] = '0';
                    dst[w++] = '0';
                    dst[w++] = hex[(c >> 4) & 0x0F];
                    dst[w++] = hex[c & 0x0F];
                } else {
                    dst[w++] = (char)c;
                }
                break;
        }
    }
done:
    dst[w] = '\0';
    return w;
}
