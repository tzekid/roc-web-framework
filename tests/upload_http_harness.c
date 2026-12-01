/*
 * Minimal loopback HTTP/1.1 harness demonstrating the exact transport adapter
 * lifecycle of native/upload.h for real TCP E2E testing (interrupted uploads,
 * large streaming binary payloads, concurrent aggregate disk quota).
 *
 * Usage:
 *   ROC_WEB_STAGE_PATH=/upload \
 *   ROC_WEB_STAGE_ROOT=/tmp/stage \
 *   RF_UPLOAD_TEST_PUBLISH_ROOT=/tmp/pub \
 *   ./upload_http_harness <port>
 *
 * Routes:
 *   GET /stats                   -> JSON from rf_upload_effect(store, "upload.stats", "{}")
 *   POST|PUT|PATCH <stage_path>  -> streamed via rf_upload_writer_*; handler inspects
 *                                   metadata JSON, optionally publishes ?publish_part=N&dest=...
 *                                   via rf_upload_effect("upload.publish"), returns compact JSON,
 *                                   and unconditionally calls rf_upload_release(handle).
 *   anything else                -> 200 {"staged":false}
 */

#define _POSIX_C_SOURCE 200809L

#include "upload.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

static rf_upload_store *g_store = NULL;
static const char *g_pub_root = NULL;

static void write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (w == 0) return;
        off += (size_t)w;
    }
}

static void send_json(int fd, unsigned status, const char *reason, const char *body) {
    size_t blen = body ? strlen(body) : 0;
    char hdr[512];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %u %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n",
                     status, reason, blen);
    if (n > 0) {
        write_all(fd, hdr, (size_t)n);
    }
    if (blen > 0) {
        write_all(fd, body, blen);
    }
}

static void send_early_error_and_close(int fd, unsigned status, const char *reason, const char *body) {
    send_json(fd, status, reason, body);
    (void)shutdown(fd, SHUT_WR);
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 100000; /* 100ms linger drain so client reads 413/507 before TCP RST */
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t drain[4096];
    for (int i = 0; i < 64; i++) {
        ssize_t r = read(fd, drain, sizeof(drain));
        if (r <= 0) break;
    }
    close(fd);
}

static bool extract_query_param(const char *target, const char *key, char *out, size_t cap) {
    const char *q = strchr(target, '?');
    if (!q) return false;
    q++;
    size_t klen = strlen(key);
    while (*q) {
        const char *amp = strchr(q, '&');
        size_t slen = amp ? (size_t)(amp - q) : strlen(q);
        if (slen > klen + 1 && memcmp(q, key, klen) == 0 && q[klen] == '=') {
            size_t vlen = slen - (klen + 1);
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, q + klen + 1, vlen);
            out[vlen] = '\0';
            return true;
        }
        if (!amp) break;
        q = amp + 1;
    }
    return false;
}

static int ci_cmp_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = (a[i] >= 'A' && a[i] <= 'Z') ? (a[i] - 'A' + 'a') : a[i];
        int cb = (b[i] >= 'A' && b[i] <= 'Z') ? (b[i] - 'A' + 'a') : b[i];
        if (ca != cb) return ca - cb;
    }
    return 0;
}

static void *handle_client(void *arg) {
    int cfd = *(int *)arg;
    free(arg);

    uint8_t hbuf[16384];
    size_t hlen = 0;
    const uint8_t *hdr_end = NULL;

    while (hlen < sizeof(hbuf)) {
        ssize_t r = read(cfd, hbuf + hlen, sizeof(hbuf) - hlen);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(cfd);
            return NULL;
        }
        if (r == 0) {
            close(cfd);
            return NULL;
        }
        hlen += (size_t)r;
        for (size_t i = 0; i + 3 < hlen; i++) {
            if (hbuf[i] == '\r' && hbuf[i + 1] == '\n' &&
                hbuf[i + 2] == '\r' && hbuf[i + 3] == '\n') {
                hdr_end = hbuf + i + 4;
                break;
            }
        }
        if (hdr_end) break;
    }

    if (!hdr_end) {
        send_json(cfd, 431, "Headers Too Large", "{\"error\":\"headers_too_large\"}");
        close(cfd);
        return NULL;
    }

    size_t head_bytes = (size_t)(hdr_end - hbuf);
    size_t body_prefill_len = hlen - head_bytes;
    const uint8_t *body_prefill = hdr_end;

    /* Parse request line: METHOD SP TARGET SP HTTP/1.1\r\n */
    const char *p = (const char *)hbuf;
    const char *eol = strstr(p, "\r\n");
    if (!eol || eol >= (const char *)hdr_end) {
        send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request_line\"}");
        close(cfd);
        return NULL;
    }
    const char *sp1 = (const char *)memchr(p, ' ', (size_t)(eol - p));
    if (!sp1) {
        send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request_line\"}");
        close(cfd);
        return NULL;
    }
    const char *sp2 = (const char *)memchr(sp1 + 1, ' ', (size_t)(eol - (sp1 + 1)));
    if (!sp2) {
        send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request_line\"}");
        close(cfd);
        return NULL;
    }

    char method[32];
    char target[1024];
    size_t mlen = (size_t)(sp1 - p);
    size_t tlen = (size_t)(sp2 - (sp1 + 1));
    if (mlen >= sizeof(method) || tlen >= sizeof(target)) {
        send_json(cfd, 400, "Bad Request", "{\"error\":\"line_too_long\"}");
        close(cfd);
        return NULL;
    }
    memcpy(method, p, mlen);
    method[mlen] = '\0';
    memcpy(target, sp1 + 1, tlen);
    target[tlen] = '\0';

    /* Parse headers: Content-Type, Content-Length, strip reserved header! */
    char content_type[512] = {0};
    int64_t content_length = -1;
    bool client_sent_reserved = false;

    const char *cur = eol + 2;
    while (cur + 2 <= (const char *)hdr_end) {
        if (cur[0] == '\r' && cur[1] == '\n') break;
        const char *neol = strstr(cur, "\r\n");
        if (!neol || neol >= (const char *)hdr_end) break;
        const char *col = (const char *)memchr(cur, ':', (size_t)(neol - cur));
        if (col) {
            size_t klen = (size_t)(col - cur);
            const char *v = col + 1;
            while (v < neol && (*v == ' ' || *v == '\t')) v++;
            size_t vlen = (size_t)(neol - v);
            rf_slice hname = { (const uint8_t *)cur, klen };
            if (rf_upload_is_reserved_header(hname)) {
                client_sent_reserved = true;
            } else if (klen == 12 && ci_cmp_n(cur, "content-type", 12) == 0) {
                if (vlen >= sizeof(content_type)) vlen = sizeof(content_type) - 1;
                memcpy(content_type, v, vlen);
                content_type[vlen] = '\0';
            } else if (klen == 14 && ci_cmp_n(cur, "content-length", 14) == 0) {
                char clbuf[32];
                if (vlen < sizeof(clbuf)) {
                    memcpy(clbuf, v, vlen);
                    clbuf[vlen] = '\0';
                    content_length = strtoll(clbuf, NULL, 10);
                }
            }
        }
        cur = neol + 2;
    }

    if (strcmp(method, "GET") == 0 && strcmp(target, "/stats") == 0) {
        char *stats_json = rf_upload_effect(g_store, "upload.stats", "{}");
        send_json(cfd, 200, "OK", stats_json ? stats_json : "{\"error\":\"oom\"}");
        free(stats_json);
        close(cfd);
        return NULL;
    }

    rf_slice m_sl = { (const uint8_t *)method, mlen };
    rf_slice t_sl = { (const uint8_t *)target, tlen };
    if (!rf_upload_should_stage(g_store, m_sl, t_sl)) {
        char resp[256];
        snprintf(resp, sizeof(resp),
                 "{\"staged\":false,\"stripped_reserved\":%s}",
                 client_sent_reserved ? "true" : "false");
        send_json(cfd, 200, "OK", resp);
        close(cfd);
        return NULL;
    }

    if (content_length < 0) {
        send_json(cfd, 411, "Length Required", "{\"error\":\"content_length_required\"}");
        close(cfd);
        return NULL;
    }

    char err[256];
    err[0] = '\0';
    rf_upload_writer *writer = NULL;
    rf_slice ct_sl = { (const uint8_t *)content_type, strlen(content_type) };
    rf_upload_status st = rf_upload_writer_begin(g_store, ct_sl, content_length, &writer, err, sizeof(err));
    if (st != RF_UPLOAD_OK) {
        char resp[512];
        snprintf(resp, sizeof(resp), "{\"error\":\"%s: %s\"}", rf_upload_status_code(st), err);
        send_early_error_and_close(cfd, rf_upload_http_status(st), "Error", resp);
        return NULL;
    }

    /* Stream prefetched bytes + remaining wire bytes incrementally. */
    uint64_t remaining = (uint64_t)content_length;
    if (body_prefill_len > 0) {
        size_t take = (uint64_t)body_prefill_len > remaining ? (size_t)remaining : body_prefill_len;
        st = rf_upload_writer_feed(writer, body_prefill, take, err, sizeof(err));
        if (st != RF_UPLOAD_OK) {
            rf_upload_writer_abort(writer);
            char resp[512];
            snprintf(resp, sizeof(resp), "{\"error\":\"%s: %s\"}", rf_upload_status_code(st), err);
            send_early_error_and_close(cfd, rf_upload_http_status(st), "Error", resp);
            return NULL;
        }
        remaining -= take;
    }

    uint8_t wire_buf[32768];
    while (remaining > 0) {
        size_t want = remaining > sizeof(wire_buf) ? sizeof(wire_buf) : (size_t)remaining;
        ssize_t r = read(cfd, wire_buf, want);
        if (r < 0) {
            if (errno == EINTR) continue;
            /* Network error / RST -> abort & clean up all staged temp files! */
            rf_upload_writer_abort(writer);
            close(cfd);
            return NULL;
        }
        if (r == 0) {
            /* Abrupt client disconnect mid-upload -> abort & clean up! */
            rf_upload_writer_abort(writer);
            close(cfd);
            return NULL;
        }
        st = rf_upload_writer_feed(writer, wire_buf, (size_t)r, err, sizeof(err));
        if (st != RF_UPLOAD_OK) {
            rf_upload_writer_abort(writer);
            char resp[512];
            snprintf(resp, sizeof(resp), "{\"error\":\"%s: %s\"}", rf_upload_status_code(st), err);
            send_early_error_and_close(cfd, rf_upload_http_status(st), "Error", resp);
            return NULL;
        }
        remaining -= (uint64_t)r;
    }

    rf_upload_handle *handle = NULL;
    st = rf_upload_writer_finish(writer, &handle, err, sizeof(err));
    if (st != RF_UPLOAD_OK) {
        char resp[512];
        snprintf(resp, sizeof(resp), "{\"error\":\"%s: %s\"}", rf_upload_status_code(st), err);
        send_json(cfd, rf_upload_http_status(st), "Error", resp);
        close(cfd);
        return NULL;
    }

    /* Normal handler receives ONLY compact metadata JSON + private request-scoped token! */
    const char *tok = rf_upload_handle_token(handle);
    char *meta = rf_upload_handle_metadata_json(handle);

    char pub_part_s[32] = {0};
    char pub_dest[256] = {0};
    char *pub_res = NULL;
    if (g_pub_root &&
        extract_query_param(target, "publish_part", pub_part_s, sizeof(pub_part_s)) &&
        extract_query_param(target, "dest", pub_dest, sizeof(pub_dest))) {
        char eff_in[1024];
        snprintf(eff_in, sizeof(eff_in),
                 "{\"handle\":\"%s\",\"part\":%s,\"root\":\"%s\",\"path\":\"%s\","
                 "\"create_dirs\":true,\"overwrite\":false}",
                 tok, pub_part_s, g_pub_root, pub_dest);
        pub_res = rf_upload_effect(g_store, "upload.publish", eff_in);
    }

    char *body_out = NULL;
    size_t out_cap = (meta ? strlen(meta) : 4) + (pub_res ? strlen(pub_res) : 4) + 256;
    body_out = (char *)malloc(out_cap);
    if (body_out) {
        snprintf(body_out, out_cap,
                 "{\"staged\":true,\"stripped_reserved\":%s,\"metadata\":%s,\"publish\":%s}",
                 client_sent_reserved ? "true" : "false",
                 meta ? meta : "null",
                 pub_res ? pub_res : "null");
        send_json(cfd, 200, "OK", body_out);
        free(body_out);
    }

    free(pub_res);
    free(meta);

    /* Explicit request-end release: revokes token and unlinks every unpublished part! */
    rf_upload_release(handle);
    close(cfd);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <port>\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);

    g_pub_root = getenv("RF_UPLOAD_TEST_PUBLISH_ROOT");
    g_store = rf_upload_default_store();
    if (!g_store) {
        fprintf(stderr, "rf_upload_default_store() returned NULL (check ROC_WEB_STAGE_PATH/ROOT)\n");
        return 1;
    }

    int port = atoi(argv[1]);
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    (void)setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    (void)inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    addr.sin_port = htons((uint16_t)port);
    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(sfd);
        return 1;
    }
    if (listen(sfd, 32) != 0) {
        perror("listen");
        close(sfd);
        return 1;
    }

    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    if (getsockname(sfd, (struct sockaddr *)&bound, &blen) == 0) {
        printf("READY %u\n", (unsigned)ntohs(bound.sin_port));
        fflush(stdout);
    }

    for (;;) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int *pfd = (int *)malloc(sizeof(int));
        if (!pfd) {
            close(cfd);
            continue;
        }
        *pfd = cfd;
        pthread_t th;
        if (pthread_create(&th, NULL, handle_client, pfd) == 0) {
            pthread_detach(th);
        } else {
            free(pfd);
            close(cfd);
        }
    }

    close(sfd);
    return 0;
}
