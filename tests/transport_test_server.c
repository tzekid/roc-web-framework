#define _POSIX_C_SOURCE 200809L

#include "rf.h"
#include "transport_scheduler.h"
#include "upload.h"

#include <ctype.h>
#include <openssl/ssl.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern void rf_heap_pressure(uint64_t active);
extern void rf_request_stop(void);

static atomic_uint_fast64_t g_total_requests = 0;
static atomic_uint_fast64_t g_in_flight = 0;
static atomic_uint_fast64_t g_peak_in_flight = 0;

static atomic_uint_fast64_t g_obs_complete = 0;
static atomic_uint_fast64_t g_obs_disconnect = 0;
static atomic_uint_fast64_t g_obs_error = 0;
static atomic_uint_fast64_t g_obs_bytes = 0;

static atomic_int_fast64_t g_producers_open = 0;
static atomic_uint_fast64_t g_total_pulls = 0;
static atomic_uint_fast64_t g_timer_pulls = 0;
static atomic_uint_fast64_t g_pub_revision = 0;
static atomic_uint_fast64_t g_tls_cfg_calls = 0;
static atomic_uint_fast64_t g_drain_calls = 0;
static atomic_uint_fast64_t g_pressure_calls = 0;
static atomic_uint_fast64_t g_pressure_peak = 0;
static atomic_uint_fast64_t g_pressure_last = 0;

static SSL_CTX *g_rot_ctxs[2] = {NULL, NULL};
static atomic_int g_rot_active = 0;

static void test_observe(unsigned status, uint64_t bytes, unsigned terminal) {
    (void)status;
    atomic_fetch_add(&g_obs_bytes, bytes);
    if (terminal == 0) {
        atomic_fetch_add(&g_obs_complete, 1);
    } else if (terminal == 1) {
        atomic_fetch_add(&g_obs_disconnect, 1);
    } else {
        atomic_fetch_add(&g_obs_error, 1);
    }
}

static void test_on_drain(void) {
    atomic_fetch_add(&g_drain_calls, 1);
}

static void test_heap_pressure(uint64_t active) {
    atomic_fetch_add(&g_pressure_calls, 1);
    atomic_store(&g_pressure_last, active);
    uint64_t prev = atomic_load(&g_pressure_peak);
    while (active > prev &&
           !atomic_compare_exchange_weak(&g_pressure_peak, &prev, active)) {
    }
    rf_heap_pressure(active);
}

static int test_select_cert_cb(SSL *ssl, void *arg) {
    (void)arg;
    int idx = atomic_load(&g_rot_active) & 1;
    SSL_CTX *ctx = g_rot_ctxs[idx];
    if (!ctx) {
        return 0;
    }
    STACK_OF(X509) *chain = NULL;
    SSL_CTX_get0_chain_certs(ctx, &chain);
    SSL_certs_clear(ssl);
    return SSL_use_cert_and_key(ssl, SSL_CTX_get0_certificate(ctx),
                                SSL_CTX_get0_privatekey(ctx), chain, 1);
}

static SSL_CTX *load_cert_pair(const char *cert_path, const char *key_path) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        return NULL;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static void test_configure_tls(void *ssl_ctx) {
    if (ssl_ctx != NULL) {
        atomic_fetch_add(&g_tls_cfg_calls, 1);
        if (g_rot_ctxs[0] && g_rot_ctxs[1]) {
            SSL_CTX_set_cert_cb((SSL_CTX *)ssl_ctx, test_select_cert_cb, NULL);
        }
    }
}

static uint8_t *dup_bytes(const void *src, size_t len) {
    uint8_t *p = (uint8_t *)malloc(len ? len : 1u);
    if (!p) {
        return NULL;
    }
    if (len > 0 && src) {
        memcpy(p, src, len);
    }
    return p;
}

static rf_slice dup_str_slice(const char *s) {
    size_t len = strlen(s);
    rf_slice out;
    out.ptr = dup_bytes(s, len);
    out.len = out.ptr ? len : 0;
    return out;
}

static rf_slice dup_raw_slice(const uint8_t *p, size_t len) {
    rf_slice out;
    out.ptr = dup_bytes(p, len);
    out.len = out.ptr ? len : 0;
    return out;
}

static bool add_header(rf_response *res, size_t *cap,
                       const char *name, const uint8_t *val, size_t val_len) {
    if (res->header_count == *cap) {
        size_t new_cap = *cap ? *cap * 2u : 8u;
        rf_header *nh = (rf_header *)realloc(res->headers, new_cap * sizeof(rf_header));
        if (!nh) {
            return false;
        }
        res->headers = nh;
        *cap = new_cap;
    }
    rf_slice ns = dup_str_slice(name);
    rf_slice vs = dup_raw_slice(val, val_len);
    if (!ns.ptr || !vs.ptr) {
        free((void *)ns.ptr);
        free((void *)vs.ptr);
        return false;
    }
    res->headers[res->header_count].name = ns;
    res->headers[res->header_count].value = vs;
    res->header_count++;
    return true;
}

static bool add_header_str(rf_response *res, size_t *cap, const char *name, const char *val) {
    return add_header(res, cap, name, (const uint8_t *)val, strlen(val));
}

static bool slice_starts_with(rf_slice s, const char *prefix) {
    size_t plen = strlen(prefix);
    return s.len >= plen && memcmp(s.ptr, prefix, plen) == 0;
}

static bool slice_eq(rf_slice s, const char *lit) {
    size_t llen = strlen(lit);
    return s.len == llen && memcmp(s.ptr, lit, llen) == 0;
}

static bool slice_eq_ci(rf_slice s, const char *lit) {
    size_t llen = strlen(lit);
    if (s.len != llen) {
        return false;
    }
    for (size_t i = 0; i < llen; i++) {
        if (tolower(s.ptr[i]) != tolower((unsigned char)lit[i])) {
            return false;
        }
    }
    return true;
}

static const rf_header *find_header(const rf_request *req, const char *name) {
    for (size_t i = 0; i < req->header_count; i++) {
        if (slice_eq_ci(req->headers[i].name, name)) {
            return &req->headers[i];
        }
    }
    return NULL;
}

static bool parse_query_str(rf_slice target, const char *key, char *out, size_t cap) {
    if (!out || cap == 0) {
        return false;
    }
    out[0] = '\0';
    size_t klen = strlen(key);
    for (size_t i = 0; i < target.len; i++) {
        if (target.ptr[i] == '?' || target.ptr[i] == '&') {
            size_t pos = i + 1;
            if (pos + klen + 1 <= target.len &&
                memcmp(target.ptr + pos, key, klen) == 0 &&
                target.ptr[pos + klen] == '=') {
                size_t vpos = pos + klen + 1;
                size_t n = 0;
                while (vpos + n < target.len && target.ptr[vpos + n] != '&') {
                    if (n + 1 < cap) {
                        out[n] = (char)target.ptr[vpos + n];
                    }
                    n++;
                }
                if (n >= cap) {
                    return false;
                }
                out[n] = '\0';
                return true;
            }
        }
    }
    return false;
}

static uint64_t parse_query_u64(rf_slice target, const char *key, uint64_t def_val) {
    size_t klen = strlen(key);
    for (size_t i = 0; i + klen + 1u < target.len; i++) {
        if ((target.ptr[i] == '?' || target.ptr[i] == '&') &&
            i + 1u + klen + 1u <= target.len &&
            memcmp(target.ptr + i + 1u, key, klen) == 0 &&
            target.ptr[i + 1u + klen] == '=') {
            size_t pos = i + 2u + klen;
            uint64_t val = 0;
            bool any = false;
            while (pos < target.len && target.ptr[pos] >= '0' && target.ptr[pos] <= '9') {
                val = val * 10u + (uint64_t)(target.ptr[pos] - '0');
                pos++;
                any = true;
            }
            return any ? val : def_val;
        }
    }
    return def_val;
}

static void sleep_ms(uint64_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&ts, &ts) == -1) {
    }
}

/* ---- Test Producers ---- */

typedef struct {
    size_t total;
    size_t offset;
    size_t chunk_max;
    atomic_bool in_pull;
} fixed_stream_ctx;

static rf_pull_result fixed_stream_pull(void *raw, uint8_t *out, size_t cap,
                                        size_t *written, unsigned *wait) {
    fixed_stream_ctx *ctx = (fixed_stream_ctx *)raw;
    if (atomic_exchange(&ctx->in_pull, true)) {
        abort(); /* Violated single-reader invariant! */
    }
    atomic_fetch_add(&g_total_pulls, 1);
    *written = 0;
    *wait = 0;
    if (ctx->offset >= ctx->total) {
        atomic_store(&ctx->in_pull, false);
        return RF_END;
    }
    size_t rem = ctx->total - ctx->offset;
    size_t want = rem < cap ? rem : cap;
    if (ctx->chunk_max > 0 && want > ctx->chunk_max) {
        want = ctx->chunk_max;
    }
    for (size_t i = 0; i < want; i++) {
        out[i] = (uint8_t)(((ctx->offset + i) * 131u + 17u) & 0xffu);
    }
    ctx->offset += want;
    *written = want;
    atomic_store(&ctx->in_pull, false);
    return RF_DATA;
}

static void fixed_stream_close(void *raw) {
    fixed_stream_ctx *ctx = (fixed_stream_ctx *)raw;
    if (atomic_load(&ctx->in_pull)) {
        abort();
    }
    atomic_fetch_sub(&g_producers_open, 1);
    free(ctx);
}

typedef struct {
    unsigned total_events;
    unsigned emitted;
    unsigned wait_ms;
    bool need_wait;
    unsigned slow_pull_ms;
    bool fail_after_first;
    bool track_timer;
    atomic_bool in_pull;
} sse_stream_ctx;

static rf_pull_result sse_stream_pull(void *raw, uint8_t *out, size_t cap,
                                      size_t *written, unsigned *wait) {
    sse_stream_ctx *ctx = (sse_stream_ctx *)raw;
    if (atomic_exchange(&ctx->in_pull, true)) {
        abort();
    }
    atomic_fetch_add(&g_total_pulls, 1);
    if (ctx->track_timer) {
        atomic_fetch_add(&g_timer_pulls, 1);
    }
    *written = 0;
    *wait = 0;

    if (ctx->slow_pull_ms > 0) {
        sleep_ms(ctx->slow_pull_ms);
    }
    if (ctx->fail_after_first && ctx->emitted >= 1) {
        atomic_store(&ctx->in_pull, false);
        return RF_ERROR;
    }
    if (ctx->emitted >= ctx->total_events) {
        atomic_store(&ctx->in_pull, false);
        return RF_END;
    }
    if (ctx->need_wait) {
        ctx->need_wait = false;
        *wait = ctx->wait_ms;
        atomic_store(&ctx->in_pull, false);
        return RF_WAIT;
    }

    char msg[64];
    int n = snprintf(msg, sizeof(msg), "data: event-%u\n\n", ctx->emitted);
    if (n <= 0 || (size_t)n > cap) {
        atomic_store(&ctx->in_pull, false);
        return RF_ERROR;
    }
    memcpy(out, msg, (size_t)n);
    *written = (size_t)n;
    ctx->emitted++;
    if (ctx->wait_ms > 0 && ctx->emitted < ctx->total_events) {
        ctx->need_wait = true;
    }
    atomic_store(&ctx->in_pull, false);
    return RF_DATA;
}

static void sse_stream_close(void *raw) {
    sse_stream_ctx *ctx = (sse_stream_ctx *)raw;
    if (atomic_load(&ctx->in_pull)) {
        abort();
    }
    atomic_fetch_sub(&g_producers_open, 1);
    free(ctx);
}

typedef struct {
    rf_producer *prod;
    uint64_t seen_rev;
    uint64_t target_delta;
    uint64_t emitted_revs;
    unsigned hb_ms;
    unsigned race_ms;
    bool sent_ready;
    bool raced_once;
    size_t pad_bytes;
    atomic_bool in_pull;
} rev_stream_ctx;

static rf_pull_result rev_stream_pull(void *raw, uint8_t *out, size_t cap,
                                      size_t *written, unsigned *wait) {
    rev_stream_ctx *ctx = (rev_stream_ctx *)raw;
    if (atomic_exchange(&ctx->in_pull, true)) {
        abort();
    }
    atomic_fetch_add(&g_total_pulls, 1);
    *written = 0;
    *wait = 0;

    if (!ctx->sent_ready) {
        ctx->sent_ready = true;
        static const char ready[] = "data: ready\n\n";
        size_t len = sizeof(ready) - 1;
        if (len > cap) {
            atomic_store(&ctx->in_pull, false);
            return RF_ERROR;
        }
        memcpy(out, ready, len);
        *written = len;
        atomic_store(&ctx->in_pull, false);
        return RF_DATA;
    }

    if (ctx->target_delta > 0 && ctx->emitted_revs >= ctx->target_delta) {
        atomic_store(&ctx->in_pull, false);
        return RF_END;
    }

    /* Snapshot wake epoch BEFORE reading durable state (matches Zig/SQLite contract). */
    uint64_t snap = rf_wake_epoch();
    uint64_t cur = atomic_load(&g_pub_revision);

    if (cur > ctx->seen_rev) {
        ctx->seen_rev = cur;
        ctx->emitted_revs++;
        int n = snprintf((char *)out, cap, "data: rev-%llu", (unsigned long long)cur);
        if (n <= 0 || (size_t)n + 2u > cap) {
            atomic_store(&ctx->in_pull, false);
            return RF_ERROR;
        }
        size_t pos = (size_t)n;
        if (ctx->pad_bytes > 0) {
            size_t avail = cap - pos - 2u;
            size_t pad = ctx->pad_bytes < avail ? ctx->pad_bytes : avail;
            memset(out + pos, 'x', pad);
            pos += pad;
        }
        out[pos++] = '\n';
        out[pos++] = '\n';
        *written = pos;
        atomic_store(&ctx->in_pull, false);
        return RF_DATA;
    }

    /* Optional race window between snapshot/read and returning RF_WAIT_REVISION. */
    if (ctx->race_ms > 0 && !ctx->raced_once) {
        ctx->raced_once = true;
        sleep_ms(ctx->race_ms);
    }

    ctx->prod->wake_epoch = snap;
    *wait = ctx->hb_ms;
    atomic_store(&ctx->in_pull, false);
    return RF_WAIT_REVISION;
}

static void rev_stream_close(void *raw) {
    rev_stream_ctx *ctx = (rev_stream_ctx *)raw;
    if (atomic_load(&ctx->in_pull)) {
        abort();
    }
    atomic_fetch_sub(&g_producers_open, 1);
    free(ctx);
}

static void test_handler(const rf_request *req, rf_response *res) {
    uint64_t req_num = atomic_fetch_add(&g_total_requests, 1) + 1;
    uint64_t cur = atomic_fetch_add(&g_in_flight, 1) + 1;
    uint64_t prev_peak = atomic_load(&g_peak_in_flight);
    while (cur > prev_peak &&
           !atomic_compare_exchange_weak(&g_peak_in_flight, &prev_peak, cur)) {
    }

    size_t hcap = 0;

    if (slice_eq(req->target, "/echo") || slice_starts_with(req->target, "/echo?")) {
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "application/octet-stream");
        add_header(res, &hcap, "X-Echo-Method", req->method.ptr, req->method.len);
        add_header(res, &hcap, "X-Echo-Target", req->target.ptr, req->target.len);

        char numbuf[64];
        snprintf(numbuf, sizeof(numbuf), "%zu", req->body.len);
        add_header_str(res, &hcap, "X-Echo-Body-Len", numbuf);
        snprintf(numbuf, sizeof(numbuf), "%zu", req->header_count);
        add_header_str(res, &hcap, "X-Echo-Header-Count", numbuf);

        const rf_header *h_test = find_header(req, "x-test-header");
        if (h_test) {
            add_header(res, &hcap, "X-Echo-Test-Header", h_test->value.ptr, h_test->value.len);
        }
        const rf_header *h_host = find_header(req, "host");
        if (h_host) {
            add_header(res, &hcap, "X-Echo-Host", h_host->value.ptr, h_host->value.len);
        }

        if (req->body.len > 0) {
            res->body = dup_raw_slice(req->body.ptr, req->body.len);
        }
    } else if (slice_eq(req->target, "/publish") || slice_starts_with(req->target, "/publish?")) {
        uint64_t count = parse_query_u64(req->target, "n", 1);
        if (count > 1000) {
            count = 1000;
        }
        uint64_t rev = 0;
        for (uint64_t i = 0; i < count; i++) {
            rev = atomic_fetch_add(&g_pub_revision, 1) + 1;
            rf_notify_commit();
        }
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        char body[64];
        snprintf(body, sizeof(body), "rev=%llu\n", (unsigned long long)rev);
        res->body = dup_str_slice(body);
    } else if (slice_starts_with(req->target, "/stream-rev")) {
        rev_stream_ctx *ctx = (rev_stream_ctx *)calloc(1, sizeof(*ctx));
        rf_producer *prod = (rf_producer *)calloc(1, sizeof(*prod));
        if (ctx && prod) {
            ctx->prod = prod;
            ctx->seen_rev = atomic_load(&g_pub_revision);
            ctx->target_delta = parse_query_u64(req->target, "target", 1);
            ctx->hb_ms = (unsigned)parse_query_u64(req->target, "hb", 30000);
            ctx->race_ms = (unsigned)parse_query_u64(req->target, "race_ms", 0);
            ctx->pad_bytes = (size_t)parse_query_u64(req->target, "pad", 0);
            ctx->sent_ready = (parse_query_u64(req->target, "ready", 1) == 0);
            atomic_init(&ctx->in_pull, false);
            atomic_fetch_add(&g_producers_open, 1);
            *prod = (rf_producer){ctx, -1, rev_stream_pull, rev_stream_close, 0};
            res->status = 200;
            add_header_str(res, &hcap, "Content-Type", "text/event-stream");
            res->producer = prod;
        } else {
            free(ctx);
            free(prod);
            res->status = 500;
        }
    } else if (slice_starts_with(req->target, "/slow")) {
        uint64_t ms = parse_query_u64(req->target, "ms", 100);
        if (ms > 5000) {
            ms = 5000;
        }
        sleep_ms(ms);
        uint64_t peak_now = atomic_load(&g_peak_in_flight);

        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        char numbuf[64];
        snprintf(numbuf, sizeof(numbuf), "%llu", (unsigned long long)cur);
        add_header_str(res, &hcap, "X-Active-Concurrency", numbuf);
        snprintf(numbuf, sizeof(numbuf), "%llu", (unsigned long long)peak_now);
        add_header_str(res, &hcap, "X-Peak-Concurrency", numbuf);
        snprintf(numbuf, sizeof(numbuf), "%llu", (unsigned long long)req_num);
        add_header_str(res, &hcap, "X-Request-Num", numbuf);

        char body[128];
        snprintf(body, sizeof(body), "slept=%llu cur=%llu peak=%llu\n",
                 (unsigned long long)ms,
                 (unsigned long long)cur,
                 (unsigned long long)peak_now);
        res->body = dup_str_slice(body);
    } else if (slice_starts_with(req->target, "/large")) {
        uint64_t nbytes = parse_query_u64(req->target, "bytes", 262144);
        if (nbytes > 8u * 1024u * 1024u) {
            nbytes = 8u * 1024u * 1024u;
        }
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "application/octet-stream");
        uint8_t *buf = (uint8_t *)malloc(nbytes ? (size_t)nbytes : 1u);
        if (buf) {
            for (size_t i = 0; i < (size_t)nbytes; i++) {
                buf[i] = (uint8_t)((i * 131u + 17u) & 0xffu);
            }
            res->body.ptr = buf;
            res->body.len = (size_t)nbytes;
        } else {
            res->status = 500;
        }
    } else if (slice_starts_with(req->target, "/stream-fixed")) {
        uint64_t nbytes = parse_query_u64(req->target, "bytes", 131072);
        uint64_t chunk = parse_query_u64(req->target, "chunk", 4096);
        fixed_stream_ctx *ctx = (fixed_stream_ctx *)calloc(1, sizeof(*ctx));
        rf_producer *prod = (rf_producer *)calloc(1, sizeof(*prod));
        if (ctx && prod) {
            ctx->total = (size_t)nbytes;
            ctx->chunk_max = (size_t)chunk;
            atomic_init(&ctx->in_pull, false);
            atomic_fetch_add(&g_producers_open, 1);
            *prod = (rf_producer){ctx, (int64_t)nbytes, fixed_stream_pull, fixed_stream_close, 0};
            res->status = 200;
            add_header_str(res, &hcap, "Content-Type", "application/octet-stream");
            res->producer = prod;
        } else {
            free(ctx);
            free(prod);
            res->status = 500;
        }
    } else if (slice_starts_with(req->target, "/stream-sse") ||
               slice_starts_with(req->target, "/stream-timer-only") ||
               slice_starts_with(req->target, "/stream-err") ||
               slice_starts_with(req->target, "/stream-slow-pull")) {
        sse_stream_ctx *ctx = (sse_stream_ctx *)calloc(1, sizeof(*ctx));
        rf_producer *prod = (rf_producer *)calloc(1, sizeof(*prod));
        if (ctx && prod) {
            ctx->total_events = (unsigned)parse_query_u64(req->target, "events", 4);
            ctx->wait_ms = (unsigned)parse_query_u64(req->target, "wait", 25);
            ctx->track_timer = slice_starts_with(req->target, "/stream-timer-only");
            if (slice_starts_with(req->target, "/stream-err")) {
                ctx->fail_after_first = true;
                ctx->wait_ms = 0;
            }
            if (slice_starts_with(req->target, "/stream-slow-pull")) {
                ctx->slow_pull_ms = (unsigned)parse_query_u64(req->target, "ms", 120);
                ctx->wait_ms = 0;
            }
            atomic_init(&ctx->in_pull, false);
            atomic_fetch_add(&g_producers_open, 1);
            *prod = (rf_producer){ctx, -1, sse_stream_pull, sse_stream_close, 0};
            res->status = 200;
            add_header_str(res, &hcap, "Content-Type", "text/event-stream");
            res->producer = prod;
        } else {
            free(ctx);
            free(prod);
            res->status = 500;
        }
    } else if (slice_starts_with(req->target, "/status/")) {
        unsigned code = 200;
        if (req->target.len >= 11) {
            char tmp[4] = {
                (char)req->target.ptr[8],
                (char)req->target.ptr[9],
                (char)req->target.ptr[10],
                '\0'
            };
            code = (unsigned)atoi(tmp);
        }
        res->status = code;
        add_header_str(res, &hcap, "X-Requested-Status", "yes");
        if (code != 204 && code != 304) {
            res->body = dup_str_slice("status-body\n");
        }
    } else if (slice_eq(req->target, "/headers-edge")) {
        res->status = 200;
        add_header_str(res, &hcap, "X-Mixed-Case", "Works");
        add_header_str(res, &hcap, "Connection", "keep-alive");
        add_header_str(res, &hcap, "Keep-Alive", "timeout=5");
        add_header_str(res, &hcap, "Transfer-Encoding", "chunked");
        add_header_str(res, &hcap, "Upgrade", "example/1");
        add_header_str(res, &hcap, "X-Evil-CRLF", "good\r\nX-Injected: bad");
        add_header_str(res, &hcap, "Set-Cookie", "a=1");
        add_header_str(res, &hcap, "Set-Cookie", "b=2");
        res->body = dup_str_slice("headers-ok\n");
    } else if (slice_eq(req->target, "/head-cl")) {
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "application/octet-stream");
        add_header_str(res, &hcap, "Content-Length", "12345");
    } else if (slice_eq(req->target, "/check-reserved")) {
        bool has_res = false;
        for (size_t i = 0; i < req->header_count; i++) {
            if (rf_upload_is_reserved_header(req->headers[i].name)) {
                has_res = true;
                break;
            }
        }
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        char body[128];
        snprintf(body, sizeof(body), "has_reserved=%d body_len=%zu\n",
                 has_res ? 1 : 0, req->body.len);
        res->body = dup_str_slice(body);
    } else if (slice_eq(req->target, "/upload-stats")) {
        rf_upload_store *store = rf_upload_default_store();
        rf_upload_stats ust;
        memset(&ust, 0, sizeof(ust));
        if (!store || !rf_upload_store_stats(store, &ust)) {
            res->status = 404;
            res->body = dup_str_slice("upload_disabled\n");
        } else {
            res->status = 200;
            add_header_str(res, &hcap, "Content-Type", "text/plain");
            char body[384];
            snprintf(body, sizeof(body),
                     "active_writers=%zu active_handles=%zu active_sessions=%zu "
                     "staged_files=%zu staged_disk_bytes=%llu completed=%llu "
                     "aborted=%llu published=%llu discarded=%llu\n",
                     ust.active_writers, ust.active_handles, ust.active_sessions,
                     ust.staged_files,
                     (unsigned long long)ust.staged_disk_bytes,
                     (unsigned long long)ust.total_completed,
                     (unsigned long long)ust.total_aborted,
                     (unsigned long long)ust.total_published,
                     (unsigned long long)ust.total_discarded);
            res->body = dup_str_slice(body);
        }
    } else if (slice_starts_with(req->target, "/upload-inspect")) {
        rf_upload_store *store = rf_upload_default_store();
        char tok[128];
        if (!store || !parse_query_str(req->target, "token", tok, sizeof(tok))) {
            res->status = 400;
            res->body = dup_str_slice("missing_token\n");
        } else {
            char *meta = rf_upload_lookup_metadata_json(store, tok);
            if (!meta) {
                res->status = 404;
                res->body = dup_str_slice("not_found\n");
            } else {
                res->status = 200;
                add_header_str(res, &hcap, "Content-Type", "application/json");
                res->body.ptr = (uint8_t *)meta;
                res->body.len = strlen(meta);
            }
        }
    } else if (slice_eq(req->target, "/upload") || slice_starts_with(req->target, "/upload?")) {
        rf_upload_store *store = rf_upload_default_store();
        size_t reserved_count = 0;
        const rf_header *h_tok = NULL;
        for (size_t i = 0; i < req->header_count; i++) {
            if (rf_upload_is_reserved_header(req->headers[i].name)) {
                reserved_count++;
                h_tok = &req->headers[i];
            }
        }
        if (!store || !h_tok || reserved_count != 1u || req->body.len != 0 ||
            h_tok->value.len != RF_UPLOAD_TOKEN_LEN) {
            res->status = 500;
            char errb[160];
            snprintf(errb, sizeof(errb),
                     "bad_stage_handoff reserved=%zu body_len=%zu tok_len=%zu\n",
                     reserved_count, req->body.len, h_tok ? h_tok->value.len : 0u);
            res->body = dup_str_slice(errb);
        } else {
            char tok[RF_UPLOAD_TOKEN_LEN + 1];
            memcpy(tok, h_tok->value.ptr, RF_UPLOAD_TOKEN_LEN);
            tok[RF_UPLOAD_TOKEN_LEN] = '\0';

            char *meta = rf_upload_lookup_metadata_json(store, tok);
            if (!meta) {
                res->status = 404;
                res->body = dup_str_slice("token_not_found\n");
            } else {
                char pub_rel[256];
                const char *pub_root = getenv("ROC_WEB_PUBLISH_ROOT");
                if (pub_root && pub_root[0] &&
                    parse_query_str(req->target, "publish", pub_rel, sizeof(pub_rel)) &&
                    pub_rel[0]) {
                    size_t part_idx = (size_t)parse_query_u64(req->target, "part", 0);
                    rf_upload_publish_opts popts;
                    memset(&popts, 0, sizeof(popts));
                    popts.dest_root = pub_root;
                    popts.dest_path = pub_rel;
                    popts.overwrite = true;
                    popts.create_dirs = true;
                    rf_upload_publish_result pres;
                    char perr[192];
                    perr[0] = '\0';
                    rf_upload_status pst = rf_upload_publish(
                        store, tok, part_idx, &popts, &pres, perr, sizeof(perr));
                    if (pst != RF_UPLOAD_OK) {
                        free(meta);
                        res->status = rf_upload_http_status(pst);
                        res->body = dup_str_slice(perr[0] ? perr : rf_upload_status_code(pst));
                        meta = NULL;
                    } else {
                        add_header_str(res, &hcap, "X-Published-Sha256", pres.sha256);
                    }
                }
                if (meta) {
                    res->status = 200;
                    add_header_str(res, &hcap, "Content-Type", "application/json");
                    add_header_str(res, &hcap, "X-Upload-Token", tok);
                    add_header_str(res, &hcap, "X-Upload-Body-Len", "0");
                    res->body.ptr = (uint8_t *)meta;
                    res->body.len = strlen(meta);
                }
            }
        }
    } else if (slice_starts_with(req->target, "/stop")) {
        unsigned ms = (unsigned)parse_query_u64(req->target, "ms", 0);
        if (ms > 0) {
            sleep_ms(ms);
        }
        rf_request_stop();
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        res->body = dup_str_slice("stopping\n");
    } else if (slice_eq(req->target, "/rotate-cert")) {
        int next_idx = (atomic_load(&g_rot_active) + 1) & 1;
        atomic_store(&g_rot_active, next_idx);
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        char rbuf[32];
        snprintf(rbuf, sizeof(rbuf), "active=%d\n", next_idx);
        res->body = dup_str_slice(rbuf);
    } else if (slice_eq(req->target, "/metrics")) {
        size_t need = rf_transport_metrics_format(NULL, 0, 1u);
        uint8_t *buf = (uint8_t *)malloc(need + 1u);
        if (buf) {
            size_t wrote = rf_transport_metrics_format((char *)buf, need + 1u, 1u);
            res->status = 200;
            add_header_str(res, &hcap, "Content-Type",
                           "application/openmetrics-text; version=1.0.0; charset=utf-8");
            add_header_str(res, &hcap, "Cache-Control", "no-store");
            res->body.ptr = buf;
            res->body.len = wrote <= need ? wrote : need;
        } else {
            res->status = 500;
        }
    } else if (slice_eq(req->target, "/stats")) {
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        char body[512];
        snprintf(body, sizeof(body),
                 "requests=%llu peak=%llu active=%llu obs_ok=%llu obs_disc=%llu obs_err=%llu "
                 "obs_bytes=%llu prod_open=%lld pulls=%llu timer_pulls=%llu tls_cfg=%llu epoch=%llu "
                 "drain=%llu p_calls=%llu p_peak=%llu p_last=%llu\n",
                 (unsigned long long)req_num,
                 (unsigned long long)atomic_load(&g_peak_in_flight),
                 (unsigned long long)cur,
                 (unsigned long long)atomic_load(&g_obs_complete),
                 (unsigned long long)atomic_load(&g_obs_disconnect),
                 (unsigned long long)atomic_load(&g_obs_error),
                 (unsigned long long)atomic_load(&g_obs_bytes),
                 (long long)atomic_load(&g_producers_open),
                 (unsigned long long)atomic_load(&g_total_pulls),
                 (unsigned long long)atomic_load(&g_timer_pulls),
                 (unsigned long long)atomic_load(&g_tls_cfg_calls),
                 (unsigned long long)rf_wake_epoch(),
                 (unsigned long long)atomic_load(&g_drain_calls),
                 (unsigned long long)atomic_load(&g_pressure_calls),
                 (unsigned long long)atomic_load(&g_pressure_peak),
                 (unsigned long long)atomic_load(&g_pressure_last));
        res->body = dup_str_slice(body);
    } else {
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        res->body = dup_str_slice("ok\n");
    }

    atomic_fetch_sub(&g_in_flight, 1);
}

static int g_self_test_closed = 0;
static void dummy_close(void *p) {
    free(p);
    g_self_test_closed++;
}

static int run_self_test(void) {
    rf_response_free(NULL);

    uint64_t e0 = rf_wake_epoch();
    rf_notify_commit();
    uint64_t e1 = rf_wake_epoch();
    if (e1 != e0 + 1u) {
        return 1;
    }

    rf_response r;
    memset(&r, 0, sizeof(r));
    r.status = 200;
    r.body = dup_str_slice("hello");
    size_t cap = 0;
    if (!add_header_str(&r, &cap, "X-One", "1") || !add_header_str(&r, &cap, "X-Two", "2")) {
        rf_response_free(&r);
        return 1;
    }
    rf_producer *p = (rf_producer *)calloc(1, sizeof(*p));
    void *ctx = malloc(16);
    if (!p || !ctx) {
        free(p);
        free(ctx);
        rf_response_free(&r);
        return 1;
    }
    *p = (rf_producer){ctx, -1, NULL, dummy_close, 0};
    r.producer = p;

    rf_response_free(&r);
    if (r.status != 0 || r.body.ptr != NULL || r.body.len != 0 ||
        r.headers != NULL || r.header_count != 0 || r.producer != NULL ||
        g_self_test_closed != 1) {
        return 1;
    }
    rf_response_free(&r);
    if (g_self_test_closed != 1) {
        return 1;
    }

    rf_config bad;
    memset(&bad, 0, sizeof(bad));
    if (rf_serve(NULL, test_handler) == 0) {
        return 1;
    }
    if (rf_serve(&bad, NULL) == 0) {
        return 1;
    }
    bad.port = 70000;
    if (rf_serve(&bad, test_handler) == 0) {
        return 1;
    }

    /* Exercise compiled Zig scheduler directly from C and validate OpenMetrics output. */
    rf_scheduler sched;
    rf_sched_config scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.max_connections = 2;
    scfg.max_jobs = 2;
    scfg.max_streams = 2;
    scfg.publish_global = 0;
    rf_sched_init(&sched, &scfg);
    if (sched.max_pull_jobs != 1u) {
        return 1;
    }
    if (!rf_sched_admit_conn(&sched) || !rf_sched_admit_conn(&sched) || rf_sched_admit_conn(&sched)) {
        return 1;
    }
    rf_sched_release_conn(&sched);
    rf_sched_release_conn(&sched);
    if (rf_sched_take_pressure_peak(&sched) != 2u || rf_sched_take_pressure_peak(&sched) != 0u) {
        return 1;
    }
    rf_sched_record_request_duration(&sched, 7);
    rf_transport_metrics m;
    rf_sched_snapshot_metrics(&sched, &m);
    if (m.connections_high_water != 2u || m.connections_active != 0u ||
        m.drops[RF_DROP_MAX_CONNECTIONS] != 1u || m.request_duration_count != 1u ||
        m.request_duration_sum_ms != 7u) {
        return 1;
    }
    char mbuf[8192];
    size_t mn = rf_sched_format_metrics(&m, mbuf, sizeof(mbuf), 1u);
    if (mn == 0 || mn >= sizeof(mbuf) ||
        strstr(mbuf, "roc_web_transport_connections_high_water 2\n") == NULL ||
        strstr(mbuf, "roc_web_transport_drops_total{reason=\"max_connections\"} 1\n") == NULL ||
        strstr(mbuf, "# EOF\n") == NULL) {
        return 1;
    }
    rf_sched_deinit(&sched);
    return 0;
}

static unsigned env_uint(const char *k, unsigned def_val) {
    const char *v = getenv(k);
    return (v && v[0]) ? (unsigned)strtoul(v, NULL, 10) : def_val;
}

static size_t env_size(const char *k, size_t def_val) {
    const char *v = getenv(k);
    return (v && v[0]) ? (size_t)strtoull(v, NULL, 10) : def_val;
}

int main(int argc, char **argv) {
    rf_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    const char *env_addr = getenv("ROC_WEB_ADDRESS");
    cfg.address = (env_addr && env_addr[0]) ? env_addr : "127.0.0.1";
    cfg.port = env_uint("ROC_WEB_PORT", 0);
    cfg.certificate = getenv("ROC_WEB_CERT");
    cfg.private_key = getenv("ROC_WEB_KEY");
    cfg.max_body_bytes = env_size("ROC_WEB_BODY_BYTES", 0);
    cfg.max_connections = env_uint("ROC_WEB_CONNECTIONS", 0);
    cfg.max_jobs = env_uint("ROC_WEB_JOBS", 0);
    cfg.observe = test_observe;
    cfg.configure_tls = test_configure_tls;
    cfg.on_drain = test_on_drain;
    cfg.heap_pressure = test_heap_pressure;

    const char *cert2 = NULL;
    const char *key2 = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            return run_self_test();
        } else if (strcmp(argv[i], "--address") == 0 && i + 1 < argc) {
            cfg.address = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            cfg.port = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            cfg.certificate = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            cfg.private_key = argv[++i];
        } else if (strcmp(argv[i], "--cert2") == 0 && i + 1 < argc) {
            cert2 = argv[++i];
        } else if (strcmp(argv[i], "--key2") == 0 && i + 1 < argc) {
            key2 = argv[++i];
        } else if (strcmp(argv[i], "--max-body") == 0 && i + 1 < argc) {
            cfg.max_body_bytes = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-conns") == 0 && i + 1 < argc) {
            cfg.max_connections = (unsigned)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-jobs") == 0 && i + 1 < argc) {
            cfg.max_jobs = (unsigned)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (cert2 && key2 && cfg.certificate && cfg.private_key) {
        g_rot_ctxs[0] = load_cert_pair(cfg.certificate, cfg.private_key);
        g_rot_ctxs[1] = load_cert_pair(cert2, key2);
        if (!g_rot_ctxs[0] || !g_rot_ctxs[1]) {
            SSL_CTX_free(g_rot_ctxs[0]);
            SSL_CTX_free(g_rot_ctxs[1]);
            g_rot_ctxs[0] = g_rot_ctxs[1] = NULL;
            return 4;
        }
        atomic_store(&g_rot_active, 0);
    }

    int rc = rf_serve(&cfg, test_handler);

    SSL_CTX_free(g_rot_ctxs[0]);
    SSL_CTX_free(g_rot_ctxs[1]);
    g_rot_ctxs[0] = g_rot_ctxs[1] = NULL;

    if (atomic_load(&g_producers_open) != 0) {
        fprintf(stderr, "LEAKED PRODUCERS: %lld\n", (long long)atomic_load(&g_producers_open));
        return 3;
    }
    fprintf(stderr, "DRAIN_COUNT=%llu\n", (unsigned long long)atomic_load(&g_drain_calls));
    return rc == 0 ? 0 : 1;
}
