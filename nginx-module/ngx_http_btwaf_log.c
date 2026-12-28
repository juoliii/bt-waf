#include "ngx_http_btwaf_module.h"
#include <sys/socket.h>
#include <sys/un.h>

ngx_int_t
btwaf_log_init_socket(ngx_http_btwaf_main_conf_t *mcf, ngx_log_t *log)
{
    if (mcf == NULL || mcf->log_server.len == 0) {
        return NGX_OK;
    }

    if (mcf->log_fd >= 0) {
        return NGX_OK;
    }

    ngx_memzero(&mcf->log_addr, sizeof(mcf->log_addr));

    if (mcf->log_server.len > 5 &&
        ngx_strncmp(mcf->log_server.data, "unix:", 5) == 0) {
        struct sockaddr_un *sun = (struct sockaddr_un *)&mcf->log_addr;
        size_t plen = mcf->log_server.len - 5;
        if (plen >= sizeof(sun->sun_path)) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "[btwaf] unix socket path too long");
            return NGX_ERROR;
        }
        int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (fd < 0) {
            return NGX_ERROR;
        }
        if (ngx_nonblocking(fd) == -1) {
            close(fd);
            return NGX_ERROR;
        }
        sun->sun_family = AF_UNIX;
        ngx_memcpy(sun->sun_path, mcf->log_server.data + 5, plen);
        sun->sun_path[plen] = '\0';
        mcf->log_addr_len = sizeof(struct sockaddr_un);
        mcf->log_fd = fd;
        return NGX_OK;
    }

    /* Parse IPv4 host:port (e.g. 127.0.0.1:19514) */
    u_char *colon = ngx_strlchr(mcf->log_server.data,
                                mcf->log_server.data + mcf->log_server.len, ':');
    if (colon == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "[btwaf] invalid btwaf_log_server format");
        return NGX_ERROR;
    }

    size_t host_len = (size_t)(colon - mcf->log_server.data);
    size_t port_len = mcf->log_server.len - host_len - 1;
    in_addr_t addr = ngx_inet_addr(mcf->log_server.data, host_len);
    ngx_int_t port = ngx_atoi(colon + 1, port_len);
    if (addr == INADDR_NONE || port <= 0 || port > 65535) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "[btwaf] invalid IPv4/port in btwaf_log_server");
        return NGX_ERROR;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return NGX_ERROR;
    }
    if (ngx_nonblocking(fd) == -1) {
        close(fd);
        return NGX_ERROR;
    }

    struct sockaddr_in *sin = (struct sockaddr_in *)&mcf->log_addr;
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = addr;
    sin->sin_port = htons((uint16_t)port);
    mcf->log_addr_len = sizeof(struct sockaddr_in);
    mcf->log_fd = fd;

    return NGX_OK;
}

void
btwaf_log_emit_event(ngx_http_request_t *r, ngx_http_btwaf_main_conf_t *mcf,
    ngx_http_btwaf_ctx_t *ctx, const btwaf_match_result_t *res,
    const u_char *body_buf, size_t body_len, const char *effective_action)
{
    if (mcf == NULL) {
        return;
    }
    if (mcf->log_fd < 0) {
        if (btwaf_log_init_socket(mcf, r->connection->log) != NGX_OK || mcf->log_fd < 0) {
            return;
        }
    }

    /* Reconstruct concise raw HTTP request snapshot (max ~2KB) */
    u_char raw_req[2048];
    u_char *rp = raw_req;
    u_char *rend = raw_req + sizeof(raw_req) - 4;

    if (r->request_line.len > 0) {
        rp = ngx_snprintf(rp, (size_t)(rend - rp), "%V\r\n", &r->request_line);
    } else {
        rp = ngx_snprintf(rp, (size_t)(rend - rp), "%V %V HTTP/1.1\r\n",
                          &r->method_name, &r->unparsed_uri);
    }

    ngx_list_part_t *part = &r->headers_in.headers.part;
    ngx_table_elt_t *h = part->elts;
    ngx_uint_t i;
    for (i = 0; rp < rend - 64; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) break;
            part = part->next;
            h = part->elts;
            i = 0;
        }
        rp = ngx_snprintf(rp, (size_t)(rend - rp), "%V: %V\r\n", &h[i].key, &h[i].value);
    }

    if (body_buf != NULL && body_len > 0 && rp < rend - 16) {
        size_t blim = body_len < 512 ? body_len : 512;
        if ((size_t)(rend - rp) < blim + 8) {
            blim = (size_t)(rend - rp) - 8;
        }
        rp = ngx_snprintf(rp, (size_t)(rend - rp), "\r\n");
        ngx_memcpy(rp, body_buf, blim);
        rp += blim;
    }

    char esc_host[192], esc_method[32], esc_uri[1024], esc_ua[512];
    char esc_payload[512], esc_raw[4096], esc_field[96];

    if (r->headers_in.host != NULL) {
        btwaf_json_escape(esc_host, sizeof(esc_host),
                          r->headers_in.host->value.data, r->headers_in.host->value.len);
    } else {
        ngx_memcpy(esc_host, "default", 8);
    }

    btwaf_json_escape(esc_method, sizeof(esc_method), r->method_name.data, r->method_name.len);
    btwaf_json_escape(esc_uri, sizeof(esc_uri), r->unparsed_uri.data, r->unparsed_uri.len);

    if (r->headers_in.user_agent != NULL) {
        btwaf_json_escape(esc_ua, sizeof(esc_ua),
                          r->headers_in.user_agent->value.data,
                          r->headers_in.user_agent->value.len);
    } else {
        esc_ua[0] = '\0';
    }

    btwaf_json_escape(esc_field, sizeof(esc_field),
                      (const u_char *)res->matched_field, ngx_strlen(res->matched_field));
    btwaf_json_escape(esc_payload, sizeof(esc_payload),
                      (const u_char *)res->matched_payload, ngx_strlen(res->matched_payload));
    btwaf_json_escape(esc_raw, sizeof(esc_raw), raw_req, (size_t)(rp - raw_req));

    u_char pkt[8192];
    u_char *end = ngx_snprintf(pkt, sizeof(pkt) - 2,
        "{\"request_id\":\"%s\",\"timestamp\":%T,\"client_ip\":\"%s\","
        "\"host\":\"%s\",\"method\":\"%s\",\"uri\":\"%s\",\"user_agent\":\"%s\","
        "\"rule_id\":\"%s\",\"attack_type\":\"%s\",\"action\":\"%s\","
        "\"matched_field\":\"%s\",\"matched_payload\":\"%s\",\"raw_request\":\"%s\"}",
        ctx->request_id, ngx_time(), ctx->client_ip_str,
        esc_host, esc_method, esc_uri, esc_ua,
        res->rule_id, res->attack_type, effective_action,
        esc_field, esc_payload, esc_raw);

    /* Non-blocking fire-and-forget datagram send: never stalls Nginx worker */
#ifdef MSG_DONTWAIT
    (void)sendto(mcf->log_fd, pkt, (size_t)(end - pkt), MSG_DONTWAIT,
                 (struct sockaddr *)&mcf->log_addr, mcf->log_addr_len);
#else
    (void)sendto(mcf->log_fd, pkt, (size_t)(end - pkt), 0,
                 (struct sockaddr *)&mcf->log_addr, mcf->log_addr_len);
#endif
}
