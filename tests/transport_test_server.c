#define _POSIX_C_SOURCE 200809L

#include "rf.h"

#include <ctype.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static atomic_uint_fast64_t g_total_requests = 0;
static atomic_uint_fast64_t g_in_flight = 0;
static atomic_uint_fast64_t g_peak_in_flight = 0;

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
        /* continue sleeping if interrupted by signal */
    }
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
    } else if (slice_eq(req->target, "/stats")) {
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        char body[160];
        snprintf(body, sizeof(body), "requests=%llu peak=%llu active=%llu\n",
                 (unsigned long long)req_num,
                 (unsigned long long)atomic_load(&g_peak_in_flight),
                 (unsigned long long)cur);
        res->body = dup_str_slice(body);
    } else {
        res->status = 200;
        add_header_str(res, &hcap, "Content-Type", "text/plain");
        res->body = dup_str_slice("ok\n");
    }

    atomic_fetch_sub(&g_in_flight, 1);
}

static int run_self_test(void) {
    /* Verify rf_response_free NULL safety and idempotency. */
    rf_response_free(NULL);

    rf_response r;
    memset(&r, 0, sizeof(r));
    r.status = 200;
    r.body = dup_str_slice("hello");
    size_t cap = 0;
    if (!add_header_str(&r, &cap, "X-One", "1") || !add_header_str(&r, &cap, "X-Two", "2")) {
        rf_response_free(&r);
        return 1;
    }
    rf_response_free(&r);
    if (r.status != 0 || r.body.ptr != NULL || r.body.len != 0 ||
        r.headers != NULL || r.header_count != 0) {
        return 1;
    }
    /* Double-free must be a safe no-op. */
    rf_response_free(&r);

    /* Verify rf_serve rejects invalid arguments cleanly. */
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
    return 0;
}

int main(int argc, char **argv) {
    rf_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.address = "127.0.0.1";
    cfg.port = 0;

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

    int rc = rf_serve(&cfg, test_handler);
    return rc == 0 ? 0 : 1;
}
