#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "storage.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <uv.h>

#define RF_DEFAULT_DB_PATH "roc_web.db"
#define RF_PATH_MAX 4096
#define RF_DEFAULT_MAX_READERS 4
#define RF_MAX_READERS_CAP 16
#define RF_DEFAULT_MAX_READ_WAITERS 32
#define RF_DEFAULT_MAX_WRITE_WAITERS 32
#define RF_MAX_WAITERS_CAP 1024
#define RF_DEFAULT_READ_WAIT_MS 5000u
#define RF_DEFAULT_WRITE_WAIT_MS 5000u
#define RF_DEFAULT_MAX_LEASE_MS 5000u
#define RF_DEFAULT_MAX_STMT_MS 5000u
#define RF_MAX_TIMEOUT_MS 300000u
#define RF_DEFAULT_MAX_ROWS 10000
#define RF_MAX_ROWS_CAP 1000000
#define RF_DEFAULT_MAX_RESULT_BYTES (4u * 1024u * 1024u)
#define RF_MIN_RESULT_BYTES 1024u
#define RF_MAX_RESULT_BYTES_CAP (64u * 1024u * 1024u)
#define RF_JSON_MAX_DEPTH 64
#define RF_BUSY_TIMEOUT_MS 5000
#define RF_DEFAULT_EVENT_LIMIT 100
#define RF_MAX_EVENT_LIMIT 1000
#define RF_EPOCH_HEX_LEN 32
#define RF_LEASE_TOKEN_BYTES 32u
#define RF_LEASE_TOKEN_HEX_LEN 64u
#define RF_EXPIRED_RING_CAP 64u
#define RF_DEFAULT_STMT_CACHE_SIZE 64u
#define RF_MAX_STMT_CACHE_SIZE 256u
#define RF_STMT_CACHE_MAX_SQL_BYTES 16384u

/* ============================================================================
 * Portable OS Helpers (macOS, Linux, Native Windows x64 via libuv)
 * ============================================================================ */

static void rf_gmtime_utc(time_t sec, struct tm *out) {
#if defined(_WIN32)
    gmtime_s(out, &sec);
#else
    gmtime_r(&sec, out);
#endif
}

static bool rf_getenv_copy(const char *name, char *buf, size_t cap) {
    if (!name || !buf || cap == 0) return false;
    size_t sz = cap;
    int rc = uv_os_getenv(name, buf, &sz);
    if (rc != 0 || sz == 0) {
        buf[0] = '\0';
        return false;
    }
    return true;
}

static uint64_t rf_getenv_u64(const char *name, uint64_t fallback, uint64_t min_v, uint64_t max_v) {
    char tmp[64];
    if (!rf_getenv_copy(name, tmp, sizeof(tmp))) return fallback;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(tmp, &end, 10);
    if (errno != 0 || !end || end == tmp || *end != '\0') return fallback;
    if ((uint64_t)v < min_v) return min_v;
    if ((uint64_t)v > max_v) return max_v;
    return (uint64_t)v;
}

static bool rf_fs_stat_regular(const char *path) {
    uv_fs_t req;
    int r = uv_fs_stat(NULL, &req, path, NULL);
    bool is_reg = false;
    if (r == 0) {
        is_reg = ((req.statbuf.st_mode & 0170000u) == 0100000u);
    }
    uv_fs_req_cleanup(&req);
    return is_reg;
}

static void rf_fs_unlink_quiet(const char *path) {
    if (!path || path[0] == '\0') return;
    uv_fs_t req;
    uv_fs_unlink(NULL, &req, path, NULL);
    uv_fs_req_cleanup(&req);
}

static int rf_fs_replace_file(const char *src, const char *dst) {
    uv_fs_t req;
    int r = uv_fs_rename(NULL, &req, src, dst, NULL);
    uv_fs_req_cleanup(&req);
    return r;
}

static void format_utc_now(char out[32]) {
    uv_timeval64_t tv;
    if (uv_gettimeofday(&tv) != 0) {
        tv.tv_sec = (int64_t)time(NULL);
        tv.tv_usec = 0;
    }
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    rf_gmtime_utc((time_t)tv.tv_sec, &tmv);
    int ms = (int)(tv.tv_usec / 1000);
    if (ms < 0) ms = 0;
    if (ms > 999) ms = 999;
    snprintf(out, 32, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec, ms);
}

static int64_t unix_now_seconds(void) {
    uv_timeval64_t tv;
    if (uv_gettimeofday(&tv) == 0) return tv.tv_sec;
    return (int64_t)time(NULL);
}

/* ============================================================================
 * Dynamic Byte Buffer (JSON Builder with Optional Result Byte Cap)
 * ============================================================================ */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t max_bytes; /* 0 = unlimited */
    bool oom;
    bool limit_exceeded;
} rf_buf;

static void buf_init(rf_buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->max_bytes = 0;
    b->oom = false;
    b->limit_exceeded = false;
}

static void buf_init_capped(rf_buf *b, size_t max_bytes) {
    buf_init(b);
    b->max_bytes = max_bytes;
}

static void buf_free(rf_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool buf_reserve(rf_buf *b, size_t extra) {
    if (b->oom || b->limit_exceeded) return false;
    if (extra > SIZE_MAX - b->len - 1) {
        b->oom = true;
        return false;
    }
    if (b->max_bytes > 0 && b->len + extra > b->max_bytes) {
        b->limit_exceeded = true;
        return false;
    }
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return true;
    size_t next = b->cap ? b->cap : 256;
    while (next < need) {
        if (next > SIZE_MAX / 2) {
            next = need;
            break;
        }
        next *= 2;
    }
    if (b->max_bytes > 0 && next > b->max_bytes + 1) {
        next = b->max_bytes + 1;
    }
    char *p = (char *)realloc(b->data, next);
    if (!p) {
        b->oom = true;
        return false;
    }
    b->data = p;
    b->cap = next;
    return true;
}

static void buf_append_mem(rf_buf *b, const char *s, size_t n) {
    if (!s && n > 0) return;
    if (!buf_reserve(b, n)) return;
    if (n > 0) memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void buf_append_cstr(rf_buf *b, const char *s) {
    if (!s) return;
    buf_append_mem(b, s, strlen(s));
}

static void buf_append_char(rf_buf *b, char c) {
    if (!buf_reserve(b, 1)) return;
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
}

static void buf_append_i64(rf_buf *b, int64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRId64, v);
    if (n > 0) buf_append_mem(b, tmp, (size_t)n);
}

static void buf_append_u64(rf_buf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
    if (n > 0) buf_append_mem(b, tmp, (size_t)n);
}

static void buf_append_double(rf_buf *b, double v) {
    if (!isfinite(v)) {
        buf_append_cstr(b, "null");
        return;
    }
    char tmp[64];
    int n = snprintf(tmp, sizeof(tmp), "%.17g", v);
    if (n > 0) buf_append_mem(b, tmp, (size_t)n);
}

static void buf_append_json_str(rf_buf *b, const char *s, size_t len) {
    buf_append_char(b, '"');
    for (size_t i = 0; i < len; i++) {
        if (b->oom || b->limit_exceeded) return;
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  buf_append_mem(b, "\\\"", 2); break;
            case '\\': buf_append_mem(b, "\\\\", 2); break;
            case '\b': buf_append_mem(b, "\\b", 2); break;
            case '\f': buf_append_mem(b, "\\f", 2); break;
            case '\n': buf_append_mem(b, "\\n", 2); break;
            case '\r': buf_append_mem(b, "\\r", 2); break;
            case '\t': buf_append_mem(b, "\\t", 2); break;
            default:
                if (c < 0x20) {
                    char esc[7];
                    snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                    buf_append_mem(b, esc, 6);
                } else {
                    buf_append_char(b, (char)c);
                }
                break;
        }
    }
    buf_append_char(b, '"');
}

static void buf_append_json_cstr(rf_buf *b, const char *s) {
    if (!s) {
        buf_append_cstr(b, "null");
        return;
    }
    buf_append_json_str(b, s, strlen(s));
}

static char *buf_take_or_oom(rf_buf *b) {
    if (b->oom || !b->data) {
        buf_free(b);
        const char *fallback = "{\"error\":\"out of memory\"}";
        char *copy = (char *)malloc(strlen(fallback) + 1);
        if (copy) strcpy(copy, fallback);
        return copy;
    }
    char *out = b->data;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    return out;
}

static char *make_error_json(const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    rf_buf b;
    buf_init(&b);
    buf_append_cstr(&b, "{\"error\":");
    buf_append_json_cstr(&b, msg);
    buf_append_char(&b, '}');
    return buf_take_or_oom(&b);
}

static char *make_ok_wrap_capped(const rf_buf *inner, size_t max_bytes) {
    if (inner->limit_exceeded || (max_bytes > 0 && inner->len + 7 > max_bytes)) {
        return make_error_json("result_bytes_limit: response exceeded maximum size of %zu bytes", max_bytes);
    }
    if (inner->oom) {
        return make_error_json("out of memory");
    }
    rf_buf b;
    buf_init(&b);
    buf_append_cstr(&b, "{\"ok\":");
    if (inner->data && inner->len > 0) {
        buf_append_mem(&b, inner->data, inner->len);
    } else {
        buf_append_cstr(&b, "null");
    }
    buf_append_char(&b, '}');
    return buf_take_or_oom(&b);
}

static char *make_ok_wrap(const rf_buf *inner) {
    return make_ok_wrap_capped(inner, 0);
}

/* ============================================================================
 * FIPS 180-4 SHA-256 (self-contained, constant-time compare, zero deps)
 * ============================================================================ */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} rf_sha256_ctx;

static const uint32_t RF_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t sha_rotr(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(rf_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; i++) {
        m[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = sha_rotr(m[i - 15], 7) ^ sha_rotr(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = sha_rotr(m[i - 2], 17) ^ sha_rotr(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = sha_rotr(e, 6) ^ sha_rotr(e, 11) ^ sha_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + RF_SHA256_K[i] + m[i];
        uint32_t S0 = sha_rotr(a, 2) ^ sha_rotr(a, 13) ^ sha_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(rf_sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void sha256_update(rf_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_update_u8(rf_sha256_ctx *ctx, uint8_t b) {
    sha256_update(ctx, &b, 1);
}

static void sha256_update_le64(rf_sha256_ctx *ctx, uint64_t v) {
    uint8_t buf[8];
    for (int i = 0; i < 8; i++) {
        buf[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    }
    sha256_update(ctx, buf, 8);
}

static void sha256_final(rf_sha256_ctx *ctx, uint8_t out[32]) {
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0;

    for (int shift = 56, idx = 56; shift >= 0; shift -= 8, idx++) {
        ctx->data[idx] = (uint8_t)((ctx->bitlen >> shift) & 0xffu);
    }
    sha256_transform(ctx, ctx->data);

    for (int w = 0; w < 8; w++) {
        out[w * 4]     = (uint8_t)((ctx->state[w] >> 24) & 0xffu);
        out[w * 4 + 1] = (uint8_t)((ctx->state[w] >> 16) & 0xffu);
        out[w * 4 + 2] = (uint8_t)((ctx->state[w] >> 8) & 0xffu);
        out[w * 4 + 3] = (uint8_t)(ctx->state[w] & 0xffu);
    }
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static void sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    rf_sha256_ctx ctx;
    uint8_t digest[32];
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
    bytes_to_hex(digest, 32, out_hex);
}

static bool ct_str_eq(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static bool sha256_file_hex(const char *path, char out_hex[65], int64_t *out_bytes) {
    uv_fs_t open_req;
    int fd = uv_fs_open(NULL, &open_req, path, UV_FS_O_RDONLY, 0, NULL);
    uv_fs_req_cleanup(&open_req);
    if (fd < 0) return false;

    rf_sha256_ctx ctx;
    sha256_init(&ctx);
    char chunk[8192];
    int64_t total = 0;
    bool ok = true;

    for (;;) {
        uv_buf_t ubuf = uv_buf_init(chunk, (unsigned int)sizeof(chunk));
        uv_fs_t read_req;
        int n = uv_fs_read(NULL, &read_req, (uv_file)fd, &ubuf, 1, -1, NULL);
        uv_fs_req_cleanup(&read_req);
        if (n < 0) {
            ok = false;
            break;
        }
        if (n == 0) break;
        sha256_update(&ctx, (const uint8_t *)chunk, (size_t)n);
        total += (int64_t)n;
    }

    uv_fs_t close_req;
    uv_fs_close(NULL, &close_req, (uv_file)fd, NULL);
    uv_fs_req_cleanup(&close_req);

    if (!ok) return false;
    uint8_t digest[32];
    sha256_final(&ctx, digest);
    bytes_to_hex(digest, 32, out_hex);
    if (out_bytes) *out_bytes = total;
    return true;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool hex_decode(const char *s, size_t len, uint8_t **out_bytes, size_t *out_len) {
    if (len % 2 != 0) return false;
    size_t n = len / 2;
    uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
    if (!buf) return false;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(s[i * 2]);
        int lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return false;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_bytes = buf;
    *out_len = n;
    return true;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static bool base64_decode(const char *s, size_t len, uint8_t **out_bytes, size_t *out_len) {
    if (len % 4 != 0) return false;
    size_t cap = (len / 4) * 3;
    uint8_t *buf = (uint8_t *)malloc(cap ? cap : 1);
    if (!buf) return false;
    size_t out_i = 0;
    for (size_t i = 0; i < len; i += 4) {
        int a = b64_val((unsigned char)s[i]);
        int b = b64_val((unsigned char)s[i + 1]);
        if (a < 0 || b < 0) { free(buf); return false; }
        bool pad2 = (s[i + 2] == '=');
        bool pad3 = (s[i + 3] == '=');
        if (pad2 && !pad3) { free(buf); return false; }
        if ((pad2 || pad3) && (i + 4 != len)) { free(buf); return false; }
        int c = pad2 ? 0 : b64_val((unsigned char)s[i + 2]);
        int d = pad3 ? 0 : b64_val((unsigned char)s[i + 3]);
        if ((!pad2 && c < 0) || (!pad3 && d < 0)) { free(buf); return false; }
        uint32_t triple = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        buf[out_i++] = (uint8_t)((triple >> 16) & 0xff);
        if (!pad2) buf[out_i++] = (uint8_t)((triple >> 8) & 0xff);
        if (!pad3) buf[out_i++] = (uint8_t)(triple & 0xff);
    }
    *out_bytes = buf;
    *out_len = out_i;
    return true;
}

static void generate_epoch_hex(char out[RF_EPOCH_HEX_LEN + 1]) {
    uint8_t bytes[16];
    if (uv_random(NULL, NULL, bytes, sizeof(bytes), 0, NULL) != 0) {
        static uint64_t seq = 0;
        uv_timeval64_t tv;
        memset(&tv, 0, sizeof(tv));
        uv_gettimeofday(&tv);
        uint64_t seed[4];
        seed[0] = (uint64_t)tv.tv_sec;
        seed[1] = uv_hrtime();
        seed[2] = (uint64_t)uv_os_getpid();
        seed[3] = ++seq;
        uint8_t digest[32];
        rf_sha256_ctx ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, (const uint8_t *)seed, sizeof(seed));
        sha256_final(&ctx, digest);
        memcpy(bytes, digest, sizeof(bytes));
    }
    bytes_to_hex(bytes, sizeof(bytes), out);
}

/* ============================================================================
 * Minimal RFC 8259 JSON DOM Parser & Typed Collision-Resistant Hasher
 * ============================================================================ */

typedef enum {
    RF_JSON_NULL = 0,
    RF_JSON_BOOL,
    RF_JSON_INT,
    RF_JSON_DOUBLE,
    RF_JSON_STRING,
    RF_JSON_ARRAY,
    RF_JSON_OBJECT
} rf_json_type;

typedef struct rf_json rf_json;

typedef struct {
    char *key;
    size_t key_len;
    rf_json *val;
} rf_json_kv;

struct rf_json {
    rf_json_type type;
    union {
        bool bool_val;
        int64_t int_val;
        double double_val;
        struct {
            char *str;
            size_t len;
        } s;
        struct {
            rf_json **items;
            size_t count;
        } arr;
        struct {
            rf_json_kv *entries;
            size_t count;
        } obj;
    } u;
};

static void json_free(rf_json *v) {
    if (!v) return;
    switch (v->type) {
        case RF_JSON_STRING:
            free(v->u.s.str);
            break;
        case RF_JSON_ARRAY:
            for (size_t i = 0; i < v->u.arr.count; i++) json_free(v->u.arr.items[i]);
            free(v->u.arr.items);
            break;
        case RF_JSON_OBJECT:
            for (size_t i = 0; i < v->u.obj.count; i++) {
                free(v->u.obj.entries[i].key);
                json_free(v->u.obj.entries[i].val);
            }
            free(v->u.obj.entries);
            break;
        default:
            break;
    }
    free(v);
}

typedef struct {
    const char *src;
    size_t pos;
    size_t len;
    int depth;
    char err[256];
} rf_json_parser;

static void jp_skip_ws(rf_json_parser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') p->pos++;
        else break;
    }
}

static bool jp_set_err(rf_json_parser *p, const char *fmt, ...) {
    if (p->err[0] == '\0') {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(p->err, sizeof(p->err), fmt, ap);
        va_end(ap);
    }
    return false;
}

static int jp_parse_hex4(rf_json_parser *p, uint32_t *out) {
    if (p->pos + 4 > p->len) return -1;
    uint32_t val = 0;
    for (int i = 0; i < 4; i++) {
        int nib = hex_nibble(p->src[p->pos + (size_t)i]);
        if (nib < 0) return -1;
        val = (val << 4) | (uint32_t)nib;
    }
    p->pos += 4;
    *out = val;
    return 0;
}

static void buf_append_utf8_cp(rf_buf *b, uint32_t cp) {
    if (cp <= 0x7Fu) {
        buf_append_char(b, (char)cp);
    } else if (cp <= 0x7FFu) {
        buf_append_char(b, (char)(0xC0u | (cp >> 6)));
        buf_append_char(b, (char)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        buf_append_char(b, (char)(0xE0u | (cp >> 12)));
        buf_append_char(b, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        buf_append_char(b, (char)(0x80u | (cp & 0x3Fu)));
    } else {
        buf_append_char(b, (char)(0xF0u | (cp >> 18)));
        buf_append_char(b, (char)(0x80u | ((cp >> 12) & 0x3Fu)));
        buf_append_char(b, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        buf_append_char(b, (char)(0x80u | (cp & 0x3Fu)));
    }
}

static bool jp_parse_string_raw(rf_json_parser *p, char **out_str, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        return jp_set_err(p, "expected '\"' at offset %zu", p->pos);
    }
    p->pos++;
    rf_buf b;
    buf_init(&b);
    buf_reserve(&b, 16);
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            if (b.oom) {
                buf_free(&b);
                return jp_set_err(p, "out of memory parsing string");
            }
            if (!b.data) {
                b.data = (char *)calloc(1, 1);
                if (!b.data) return jp_set_err(p, "out of memory");
            }
            *out_str = b.data;
            *out_len = b.len;
            return true;
        }
        if (c < 0x20) {
            buf_free(&b);
            return jp_set_err(p, "unescaped control character in string at offset %zu", p->pos - 1);
        }
        if (c == '\\') {
            if (p->pos >= p->len) {
                buf_free(&b);
                return jp_set_err(p, "unterminated escape at offset %zu", p->pos);
            }
            char esc = p->src[p->pos++];
            switch (esc) {
                case '"':  buf_append_char(&b, '"'); break;
                case '\\': buf_append_char(&b, '\\'); break;
                case '/':  buf_append_char(&b, '/'); break;
                case 'b':  buf_append_char(&b, '\b'); break;
                case 'f':  buf_append_char(&b, '\f'); break;
                case 'n':  buf_append_char(&b, '\n'); break;
                case 'r':  buf_append_char(&b, '\r'); break;
                case 't':  buf_append_char(&b, '\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (jp_parse_hex4(p, &cp) != 0) {
                        buf_free(&b);
                        return jp_set_err(p, "invalid \\u escape at offset %zu", p->pos);
                    }
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (p->pos + 6 > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1] != 'u') {
                            buf_free(&b);
                            return jp_set_err(p, "unpaired high surrogate at offset %zu", p->pos);
                        }
                        p->pos += 2;
                        uint32_t low = 0;
                        if (jp_parse_hex4(p, &low) != 0 || low < 0xDC00u || low > 0xDFFFu) {
                            buf_free(&b);
                            return jp_set_err(p, "invalid low surrogate at offset %zu", p->pos);
                        }
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        buf_free(&b);
                        return jp_set_err(p, "unexpected low surrogate at offset %zu", p->pos);
                    }
                    buf_append_utf8_cp(&b, cp);
                    break;
                }
                default:
                    buf_free(&b);
                    return jp_set_err(p, "invalid escape '\\%c' at offset %zu", esc, p->pos - 1);
            }
        } else {
            buf_append_char(&b, (char)c);
        }
    }
    buf_free(&b);
    return jp_set_err(p, "unterminated string");
}

static rf_json *jp_parse_value(rf_json_parser *p);

static rf_json *jp_parse_array(rf_json_parser *p) {
    if (p->depth >= RF_JSON_MAX_DEPTH) {
        jp_set_err(p, "json nesting depth exceeded");
        return NULL;
    }
    p->depth++;
    p->pos++; /* '[' */
    jp_skip_ws(p);

    rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
    if (!node) { p->depth--; jp_set_err(p, "out of memory"); return NULL; }
    node->type = RF_JSON_ARRAY;

    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        p->depth--;
        return node;
    }

    size_t cap = 0;
    for (;;) {
        jp_skip_ws(p);
        rf_json *item = jp_parse_value(p);
        if (!item) { json_free(node); p->depth--; return NULL; }
        if (node->u.arr.count == cap) {
            size_t next = cap ? cap * 2 : 4;
            rf_json **grown = (rf_json **)realloc(node->u.arr.items, next * sizeof(rf_json *));
            if (!grown) { json_free(item); json_free(node); p->depth--; jp_set_err(p, "out of memory"); return NULL; }
            node->u.arr.items = grown;
            cap = next;
        }
        node->u.arr.items[node->u.arr.count++] = item;
        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == ']') {
            p->pos++;
            p->depth--;
            return node;
        }
        json_free(node);
        p->depth--;
        jp_set_err(p, "expected ',' or ']' at offset %zu", p->pos);
        return NULL;
    }
}

static rf_json *jp_parse_object(rf_json_parser *p) {
    if (p->depth >= RF_JSON_MAX_DEPTH) {
        jp_set_err(p, "json nesting depth exceeded");
        return NULL;
    }
    p->depth++;
    p->pos++; /* '{' */
    jp_skip_ws(p);

    rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
    if (!node) { p->depth--; jp_set_err(p, "out of memory"); return NULL; }
    node->type = RF_JSON_OBJECT;

    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        p->depth--;
        return node;
    }

    size_t cap = 0;
    for (;;) {
        jp_skip_ws(p);
        char *key = NULL;
        size_t key_len = 0;
        if (!jp_parse_string_raw(p, &key, &key_len)) {
            json_free(node);
            p->depth--;
            return NULL;
        }
        jp_skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            json_free(node);
            p->depth--;
            jp_set_err(p, "expected ':' after object key at offset %zu", p->pos);
            return NULL;
        }
        p->pos++;
        jp_skip_ws(p);
        rf_json *val = jp_parse_value(p);
        if (!val) {
            free(key);
            json_free(node);
            p->depth--;
            return NULL;
        }
        if (node->u.obj.count == cap) {
            size_t next = cap ? cap * 2 : 4;
            rf_json_kv *grown = (rf_json_kv *)realloc(node->u.obj.entries, next * sizeof(rf_json_kv));
            if (!grown) {
                free(key);
                json_free(val);
                json_free(node);
                p->depth--;
                jp_set_err(p, "out of memory");
                return NULL;
            }
            node->u.obj.entries = grown;
            cap = next;
        }
        node->u.obj.entries[node->u.obj.count].key = key;
        node->u.obj.entries[node->u.obj.count].key_len = key_len;
        node->u.obj.entries[node->u.obj.count].val = val;
        node->u.obj.count++;

        jp_skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == '}') {
            p->pos++;
            p->depth--;
            return node;
        }
        json_free(node);
        p->depth--;
        jp_set_err(p, "expected ',' or '}' at offset %zu", p->pos);
        return NULL;
    }
}

static rf_json *jp_parse_number(rf_json_parser *p) {
    size_t start = p->pos;
    if (p->pos < p->len && p->src[p->pos] == '-') p->pos++;
    if (p->pos >= p->len) {
        jp_set_err(p, "invalid number at offset %zu", start);
        return NULL;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
    } else if (p->src[p->pos] >= '1' && p->src[p->pos] <= '9') {
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    } else {
        jp_set_err(p, "invalid number at offset %zu", start);
        return NULL;
    }

    bool is_float = false;
    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_float = true;
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            jp_set_err(p, "invalid fractional number at offset %zu", start);
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_float = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
            jp_set_err(p, "invalid exponent at offset %zu", start);
            return NULL;
        }
        while (p->pos < p->len && isdigit((unsigned char)p->src[p->pos])) p->pos++;
    }

    size_t nlen = p->pos - start;
    if (nlen >= 128) {
        jp_set_err(p, "number literal too long at offset %zu", start);
        return NULL;
    }
    char numbuf[128];
    memcpy(numbuf, p->src + start, nlen);
    numbuf[nlen] = '\0';

    rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
    if (!node) { jp_set_err(p, "out of memory"); return NULL; }

    if (!is_float) {
        errno = 0;
        char *end = NULL;
        long long iv = strtoll(numbuf, &end, 10);
        if (errno == 0 && end == numbuf + nlen) {
            node->type = RF_JSON_INT;
            node->u.int_val = (int64_t)iv;
            return node;
        }
    }

    errno = 0;
    char *end = NULL;
    double dv = strtod(numbuf, &end);
    if (errno == ERANGE || end != numbuf + nlen || !isfinite(dv)) {
        free(node);
        jp_set_err(p, "number out of range at offset %zu", start);
        return NULL;
    }
    node->type = RF_JSON_DOUBLE;
    node->u.double_val = dv;
    return node;
}

static rf_json *jp_parse_value(rf_json_parser *p) {
    jp_skip_ws(p);
    if (p->pos >= p->len) {
        jp_set_err(p, "unexpected end of json input");
        return NULL;
    }
    char c = p->src[p->pos];
    if (c == '{') return jp_parse_object(p);
    if (c == '[') return jp_parse_array(p);
    if (c == '"') {
        rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
        if (!node) { jp_set_err(p, "out of memory"); return NULL; }
        node->type = RF_JSON_STRING;
        if (!jp_parse_string_raw(p, &node->u.s.str, &node->u.s.len)) {
            free(node);
            return NULL;
        }
        return node;
    }
    if (c == '-' || isdigit((unsigned char)c)) return jp_parse_number(p);
    if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) {
        p->pos += 4;
        rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
        if (!node) { jp_set_err(p, "out of memory"); return NULL; }
        node->type = RF_JSON_BOOL;
        node->u.bool_val = true;
        return node;
    }
    if (p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) {
        p->pos += 5;
        rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
        if (!node) { jp_set_err(p, "out of memory"); return NULL; }
        node->type = RF_JSON_BOOL;
        node->u.bool_val = false;
        return node;
    }
    if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) {
        p->pos += 4;
        rf_json *node = (rf_json *)calloc(1, sizeof(rf_json));
        if (!node) { jp_set_err(p, "out of memory"); return NULL; }
        node->type = RF_JSON_NULL;
        return node;
    }
    jp_set_err(p, "unexpected character '%c' at offset %zu", c, p->pos);
    return NULL;
}

static rf_json *json_parse(const char *src, char *err_out, size_t err_cap) {
    rf_json_parser p;
    memset(&p, 0, sizeof(p));
    p.src = src ? src : "";
    p.len = strlen(p.src);

    rf_json *root = jp_parse_value(&p);
    if (!root) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "%s", p.err[0] ? p.err : "invalid json");
        return NULL;
    }
    jp_skip_ws(&p);
    if (p.pos != p.len) {
        json_free(root);
        if (err_out && err_cap) snprintf(err_out, err_cap, "unexpected trailing content at offset %zu", p.pos);
        return NULL;
    }
    return root;
}

static const rf_json *json_obj_get(const rf_json *obj, const char *key) {
    if (!obj || obj->type != RF_JSON_OBJECT || !key) return NULL;
    size_t klen = strlen(key);
    const rf_json *found = NULL;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (obj->u.obj.entries[i].key_len == klen &&
            memcmp(obj->u.obj.entries[i].key, key, klen) == 0) {
            found = obj->u.obj.entries[i].val;
        }
    }
    return found;
}

static const char *json_as_cstr(const rf_json *v) {
    if (!v || v->type != RF_JSON_STRING) return NULL;
    return v->u.s.str;
}

static bool json_as_i64(const rf_json *v, int64_t *out) {
    if (!v || v->type != RF_JSON_INT) return false;
    *out = v->u.int_val;
    return true;
}

static bool json_as_bool(const rf_json *v, bool *out) {
    if (!v || v->type != RF_JSON_BOOL) return false;
    *out = v->u.bool_val;
    return true;
}

typedef struct {
    const rf_json_kv *kv;
    size_t orig_index;
} rf_kv_ref;

static int cmp_kv_ref(const void *a, const void *b) {
    const rf_kv_ref *ra = (const rf_kv_ref *)a;
    const rf_kv_ref *rb = (const rf_kv_ref *)b;
    const rf_json_kv *ka = ra->kv;
    const rf_json_kv *kb = rb->kv;
    size_t minlen = ka->key_len < kb->key_len ? ka->key_len : kb->key_len;
    int r = memcmp(ka->key, kb->key, minlen);
    if (r != 0) return r;
    if (ka->key_len < kb->key_len) return -1;
    if (ka->key_len > kb->key_len) return 1;
    if (ra->orig_index < rb->orig_index) return -1;
    if (ra->orig_index > rb->orig_index) return 1;
    return 0;
}

static void json_serialize(const rf_json *v, rf_buf *b) {
    if (!v) {
        buf_append_cstr(b, "null");
        return;
    }
    switch (v->type) {
        case RF_JSON_NULL:
            buf_append_cstr(b, "null");
            break;
        case RF_JSON_BOOL:
            buf_append_cstr(b, v->u.bool_val ? "true" : "false");
            break;
        case RF_JSON_INT:
            buf_append_i64(b, v->u.int_val);
            break;
        case RF_JSON_DOUBLE:
            buf_append_double(b, v->u.double_val);
            break;
        case RF_JSON_STRING:
            buf_append_json_str(b, v->u.s.str, v->u.s.len);
            break;
        case RF_JSON_ARRAY:
            buf_append_char(b, '[');
            for (size_t i = 0; i < v->u.arr.count; i++) {
                if (i > 0) buf_append_char(b, ',');
                json_serialize(v->u.arr.items[i], b);
            }
            buf_append_char(b, ']');
            break;
        case RF_JSON_OBJECT:
            buf_append_char(b, '{');
            for (size_t i = 0; i < v->u.obj.count; i++) {
                if (i > 0) buf_append_char(b, ',');
                buf_append_json_str(b, v->u.obj.entries[i].key, v->u.obj.entries[i].key_len);
                buf_append_char(b, ':');
                json_serialize(v->u.obj.entries[i].val, b);
            }
            buf_append_char(b, '}');
            break;
    }
}

/*
 * Collision-resistant, type-tagged, length-prefixed canonical SHA-256 encoder
 * over a JSON AST. Object keys are sorted lexicographically and deduplicated
 * (last-wins, matching json_obj_get), -0.0 is normalized to +0.0, and every
 * string/array/object carries an explicit 64-bit length prefix.
 */
static bool sha256_hash_canonical_json(rf_sha256_ctx *ctx, const rf_json *v) {
    if (!v || v->type == RF_JSON_NULL) {
        sha256_update_u8(ctx, (uint8_t)'N');
        return true;
    }
    switch (v->type) {
        case RF_JSON_BOOL:
            sha256_update_u8(ctx, (uint8_t)'B');
            sha256_update_u8(ctx, v->u.bool_val ? 1u : 0u);
            return true;
        case RF_JSON_INT:
            sha256_update_u8(ctx, (uint8_t)'I');
            sha256_update_le64(ctx, (uint64_t)v->u.int_val);
            return true;
        case RF_JSON_DOUBLE: {
            double d = (v->u.double_val == 0.0) ? 0.0 : v->u.double_val;
            uint64_t bits = 0;
            memcpy(&bits, &d, sizeof(bits));
            sha256_update_u8(ctx, (uint8_t)'D');
            sha256_update_le64(ctx, bits);
            return true;
        }
        case RF_JSON_STRING:
            sha256_update_u8(ctx, (uint8_t)'S');
            sha256_update_le64(ctx, (uint64_t)v->u.s.len);
            if (v->u.s.len > 0) {
                sha256_update(ctx, (const uint8_t *)v->u.s.str, v->u.s.len);
            }
            return true;
        case RF_JSON_ARRAY:
            sha256_update_u8(ctx, (uint8_t)'A');
            sha256_update_le64(ctx, (uint64_t)v->u.arr.count);
            for (size_t i = 0; i < v->u.arr.count; i++) {
                if (!sha256_hash_canonical_json(ctx, v->u.arr.items[i])) return false;
            }
            return true;
        case RF_JSON_OBJECT: {
            size_t count = v->u.obj.count;
            if (count == 0) {
                sha256_update_u8(ctx, (uint8_t)'O');
                sha256_update_le64(ctx, 0);
                return true;
            }
            rf_kv_ref *refs = (rf_kv_ref *)malloc(count * sizeof(rf_kv_ref));
            if (!refs) return false;
            for (size_t i = 0; i < count; i++) {
                refs[i].kv = &v->u.obj.entries[i];
                refs[i].orig_index = i;
            }
            qsort(refs, count, sizeof(rf_kv_ref), cmp_kv_ref);
            /* Deduplicate keys keeping the last occurrence (highest orig_index) */
            size_t unique = 0;
            for (size_t i = 0; i < count; i++) {
                if (i + 1 < count &&
                    refs[i].kv->key_len == refs[i + 1].kv->key_len &&
                    memcmp(refs[i].kv->key, refs[i + 1].kv->key, refs[i].kv->key_len) == 0) {
                    continue;
                }
                refs[unique++] = refs[i];
            }
            sha256_update_u8(ctx, (uint8_t)'O');
            sha256_update_le64(ctx, (uint64_t)unique);
            for (size_t i = 0; i < unique; i++) {
                sha256_update_le64(ctx, (uint64_t)refs[i].kv->key_len);
                if (refs[i].kv->key_len > 0) {
                    sha256_update(ctx, (const uint8_t *)refs[i].kv->key, refs[i].kv->key_len);
                }
                if (!sha256_hash_canonical_json(ctx, refs[i].kv->val)) {
                    free(refs);
                    return false;
                }
            }
            free(refs);
            return true;
        }
        default:
            sha256_update_u8(ctx, (uint8_t)'N');
            return true;
    }
}

/* ============================================================================
 * Global Storage Engine State (Portable libuv Locks, Bounded Wait Queues,
 * Request-Scoped Interactive Read/Write Transaction Leases)
 * Lock order: g_init_mu -> g_writer_mu -> g_readers_mu
 * g_scope_mu is a leaf lock (never nests any other mutex).
 * Neither g_writer_mu nor g_readers_mu is ever held across SQLite I/O.
 * ============================================================================ */

typedef struct {
    sqlite3_stmt *stmt;
    char *sql;
    size_t sql_len;
    uint64_t sql_hash;
    int auth_mode;
    uint64_t last_used_seq;
    bool in_use;
} rf_stmt_cache_entry;

typedef struct {
    rf_stmt_cache_entry *entries;
    int cap;
    int count;
    uint64_t lru_clock;
    uint64_t schema_epoch;
    int64_t sqlite_schema_cookie;
    bool has_cookie;
    sqlite3_stmt *cookie_stmt;
} rf_stmt_cache;

typedef struct {
    sqlite3_stmt *stmt;
    rf_stmt_cache *cache; /* NULL if uncached */
    int slot;             /* >= 0 if cached, -1 if uncached */
} rf_prepared_stmt;

typedef struct {
    sqlite3 *db;
    bool in_use;
    rf_stmt_cache stmt_cache;
} rf_reader_slot;

typedef struct rf_scope_frame {
    uint64_t scope_id;
    uint64_t generation_id;
    struct rf_scope_frame *prev;
} rf_scope_frame;

typedef struct {
    bool active;
    bool in_op;
    bool abort_requested;
    bool timed_out;
    bool is_write;
    bool has_writes;
    bool holds_writer;
    int reader_slot;
    sqlite3 *db;
    char token[RF_LEASE_TOKEN_HEX_LEN + 1];
    uint64_t owner_scope;
    uint64_t owner_generation;
    uint64_t started_ns;
    uint64_t deadline_ns;
    uint64_t lease_ms;
} rf_tx_lease;

static uv_once_t g_locks_once = UV_ONCE_INIT;
static uv_mutex_t g_init_mu;
static uv_mutex_t g_writer_mu;
static uv_cond_t  g_writer_cond;
static uv_mutex_t g_readers_mu;
static uv_cond_t  g_readers_cond;
static uv_mutex_t g_scope_mu;
static uv_mutex_t g_cache_stats_mu;
static uv_key_t   g_scope_key;

static uint64_t g_next_scope_id = 1;
static uint64_t g_token_fallback_seq = 0;

static void init_locks_cb(void) {
    uv_mutex_init(&g_init_mu);
    uv_mutex_init(&g_writer_mu);
    uv_cond_init(&g_writer_cond);
    uv_mutex_init(&g_readers_mu);
    uv_cond_init(&g_readers_cond);
    uv_mutex_init(&g_scope_mu);
    uv_mutex_init(&g_cache_stats_mu);
    uv_key_create(&g_scope_key);
}

static void ensure_locks_ready(void) {
    uv_once(&g_locks_once, init_locks_cb);
}

static bool g_initialized = false;
static bool g_is_memory_db = false;
static char g_db_path[RF_PATH_MAX];
static char g_epoch[RF_EPOCH_HEX_LEN + 1];
static sqlite3 *g_writer = NULL;
static rf_stmt_cache g_writer_stmt_cache;

/* Per-connection statement cache global stats & epoch (protected by leaf g_cache_stats_mu) */
static int g_stmt_cache_cap = (int)RF_DEFAULT_STMT_CACHE_SIZE;
static uint64_t g_schema_epoch = 1;
static uint64_t g_stmt_cache_hits = 0;
static uint64_t g_stmt_cache_misses = 0;
static uint64_t g_stmt_cache_evictions = 0;
static uint64_t g_stmt_cache_invalidations = 0;
static int64_t  g_stmt_cache_entries = 0;

static uint64_t hash_sql_fnv1a(const char *sql, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)sql[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void stmt_cache_bump_schema_epoch(void) {
    uv_mutex_lock(&g_cache_stats_mu);
    g_schema_epoch++;
    uv_mutex_unlock(&g_cache_stats_mu);
}

static void stmt_cache_flush_entries(rf_stmt_cache *cache, bool count_invalidation) {
    if (!cache || !cache->entries || cache->cap <= 0) return;
    int64_t removed = 0;
    for (int i = 0; i < cache->cap; i++) {
        if (cache->entries[i].stmt && !cache->entries[i].in_use) {
            sqlite3_finalize(cache->entries[i].stmt);
            free(cache->entries[i].sql);
            memset(&cache->entries[i], 0, sizeof(cache->entries[i]));
            removed++;
        }
    }
    if (removed > 0) {
        cache->count -= (int)removed;
        if (cache->count < 0) cache->count = 0;
        uv_mutex_lock(&g_cache_stats_mu);
        g_stmt_cache_entries -= removed;
        if (g_stmt_cache_entries < 0) g_stmt_cache_entries = 0;
        if (count_invalidation) g_stmt_cache_invalidations++;
        uv_mutex_unlock(&g_cache_stats_mu);
    }
}

static void stmt_cache_destroy(rf_stmt_cache *cache, bool count_invalidation) {
    if (!cache) return;
    if (cache->entries && cache->cap > 0) {
        int64_t removed = 0;
        for (int i = 0; i < cache->cap; i++) {
            if (cache->entries[i].stmt) {
                sqlite3_finalize(cache->entries[i].stmt);
                free(cache->entries[i].sql);
                memset(&cache->entries[i], 0, sizeof(cache->entries[i]));
                removed++;
            }
        }
        if (removed > 0) {
            uv_mutex_lock(&g_cache_stats_mu);
            g_stmt_cache_entries -= removed;
            if (g_stmt_cache_entries < 0) g_stmt_cache_entries = 0;
            if (count_invalidation) g_stmt_cache_invalidations++;
            uv_mutex_unlock(&g_cache_stats_mu);
        }
        free(cache->entries);
    }
    if (cache->cookie_stmt) {
        sqlite3_finalize(cache->cookie_stmt);
    }
    memset(cache, 0, sizeof(*cache));
}

static bool stmt_cache_read_cookie(sqlite3 *db, rf_stmt_cache *cache, int64_t *out_cookie) {
    if (!db || !cache) return false;
    if (!cache->cookie_stmt) {
        if (sqlite3_prepare_v2(db, "PRAGMA schema_version;", -1, &cache->cookie_stmt, NULL) != SQLITE_OK) {
            cache->cookie_stmt = NULL;
            return false;
        }
    }
    int rc = sqlite3_step(cache->cookie_stmt);
    if (rc == SQLITE_ROW) {
        *out_cookie = sqlite3_column_int64(cache->cookie_stmt, 0);
        sqlite3_reset(cache->cookie_stmt);
        return true;
    }
    sqlite3_finalize(cache->cookie_stmt);
    cache->cookie_stmt = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA schema_version;", -1, &cache->cookie_stmt, NULL) != SQLITE_OK) {
        cache->cookie_stmt = NULL;
        return false;
    }
    rc = sqlite3_step(cache->cookie_stmt);
    if (rc == SQLITE_ROW) {
        *out_cookie = sqlite3_column_int64(cache->cookie_stmt, 0);
        sqlite3_reset(cache->cookie_stmt);
        return true;
    }
    sqlite3_reset(cache->cookie_stmt);
    return false;
}

static void stmt_cache_sync_schema(sqlite3 *db, rf_stmt_cache *cache) {
    if (!cache) return;
    uv_mutex_lock(&g_cache_stats_mu);
    uint64_t cur_epoch = g_schema_epoch;
    uv_mutex_unlock(&g_cache_stats_mu);

    int64_t cur_cookie = 0;
    bool got_cookie = stmt_cache_read_cookie(db, cache, &cur_cookie);

    if (cache->has_cookie) {
        if (cache->schema_epoch != cur_epoch ||
            (got_cookie && cache->sqlite_schema_cookie != cur_cookie)) {
            stmt_cache_flush_entries(cache, true);
        }
    }
    cache->schema_epoch = cur_epoch;
    if (got_cookie) {
        cache->sqlite_schema_cookie = cur_cookie;
        cache->has_cookie = true;
    }
}

/* Writer bounded queue + interactive write lease state (protected by g_writer_mu) */
static bool g_writer_busy = false;
static int g_writer_waiters = 0;
static int g_max_write_waiters = RF_DEFAULT_MAX_WRITE_WAITERS;
static uint64_t g_write_wait_ms = RF_DEFAULT_WRITE_WAIT_MS;
static rf_tx_lease g_write_lease;
static char g_expired_write_tokens[RF_EXPIRED_RING_CAP][RF_LEASE_TOKEN_HEX_LEN + 1];
static size_t g_expired_write_head = 0;

/* Reader pool + bounded queue + interactive read lease state (protected by g_readers_mu) */
static rf_reader_slot g_readers[RF_MAX_READERS_CAP];
static rf_tx_lease g_read_leases[RF_MAX_READERS_CAP];
static int g_active_read_leases = 0;
static char g_expired_read_tokens[RF_EXPIRED_RING_CAP][RF_LEASE_TOKEN_HEX_LEN + 1];
static size_t g_expired_read_head = 0;
static int g_max_readers = RF_DEFAULT_MAX_READERS;
static int g_open_readers = 0;
static int g_active_readers = 0;
static int g_reader_waiters = 0;
static int g_max_read_waiters = RF_DEFAULT_MAX_READ_WAITERS;
static uint64_t g_read_wait_ms = RF_DEFAULT_READ_WAIT_MS;
static bool g_draining = false;

/* Global execution resource caps (read on lazy init) */
static uint64_t g_max_lease_ms = RF_DEFAULT_MAX_LEASE_MS;
static uint64_t g_max_stmt_ms = RF_DEFAULT_MAX_STMT_MS;
static int64_t g_max_rows = RF_DEFAULT_MAX_ROWS;
static size_t g_max_result_bytes = RF_DEFAULT_MAX_RESULT_BYTES;

static void generate_lease_token_hex(char out[RF_LEASE_TOKEN_HEX_LEN + 1]) {
    uint8_t bytes[RF_LEASE_TOKEN_BYTES];
    if (uv_random(NULL, NULL, bytes, sizeof(bytes), 0, NULL) != 0) {
        uint64_t seq = 0;
        uv_mutex_lock(&g_scope_mu);
        seq = ++g_token_fallback_seq;
        uv_mutex_unlock(&g_scope_mu);
        uv_timeval64_t tv;
        memset(&tv, 0, sizeof(tv));
        uv_gettimeofday(&tv);
        uint64_t seed[4];
        seed[0] = (uint64_t)tv.tv_sec;
        seed[1] = uv_hrtime();
        seed[2] = (uint64_t)uv_os_getpid();
        seed[3] = seq;
        rf_sha256_ctx ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, (const uint8_t *)seed, sizeof(seed));
        sha256_final(&ctx, bytes);
    }
    bytes_to_hex(bytes, sizeof(bytes), out);
}

static uint64_t fallback_thread_scope_id(void) {
    uv_thread_t tid = uv_thread_self();
    const uint8_t *raw = (const uint8_t *)&tid;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < sizeof(tid); i++) {
        h ^= (uint64_t)raw[i];
        h *= 1099511628211ULL;
    }
    /* High bit marks implicit thread-based scope, disjoint from monotonic scope IDs. */
    return h | (1ULL << 63);
}

static void current_owner_identity(uint64_t *out_scope, uint64_t *out_gen) {
    rf_scope_frame *frame = (rf_scope_frame *)uv_key_get(&g_scope_key);
    if (frame) {
        *out_scope = frame->scope_id;
        *out_gen = frame->generation_id;
    } else {
        *out_scope = fallback_thread_scope_id();
        *out_gen = 0;
    }
}

static void record_expired_write_token_locked(const char *token) {
    if (!token || token[0] == '\0') return;
    snprintf(g_expired_write_tokens[g_expired_write_head], RF_LEASE_TOKEN_HEX_LEN + 1, "%s", token);
    g_expired_write_head = (g_expired_write_head + 1u) % RF_EXPIRED_RING_CAP;
}

static bool is_expired_write_token_locked(const char *token) {
    for (size_t i = 0; i < RF_EXPIRED_RING_CAP; i++) {
        if (g_expired_write_tokens[i][0] != '\0' && ct_str_eq(g_expired_write_tokens[i], token)) {
            return true;
        }
    }
    return false;
}

static void record_expired_read_token_locked(const char *token) {
    if (!token || token[0] == '\0') return;
    snprintf(g_expired_read_tokens[g_expired_read_head], RF_LEASE_TOKEN_HEX_LEN + 1, "%s", token);
    g_expired_read_head = (g_expired_read_head + 1u) % RF_EXPIRED_RING_CAP;
}

static bool is_expired_read_token_locked(const char *token) {
    for (size_t i = 0; i < RF_EXPIRED_RING_CAP; i++) {
        if (g_expired_read_tokens[i][0] != '\0' && ct_str_eq(g_expired_read_tokens[i], token)) {
            return true;
        }
    }
    return false;
}

typedef enum {
    RF_ABORT_SCOPE = 0,
    RF_ABORT_GENERATION = 1,
    RF_ABORT_ALL = 2
} rf_abort_mode;

static bool lease_matches_abort(const rf_tx_lease *l, rf_abort_mode mode, uint64_t target_id) {
    if (!l->active) return false;
    if (mode == RF_ABORT_ALL) return true;
    if (mode == RF_ABORT_SCOPE) return l->owner_scope == target_id;
    return l->owner_generation == target_id;
}

/* Roll back and release any active write or read leases matching (mode, target_id). */
static void abort_leases_matching(rf_abort_mode mode, uint64_t target_id) {
    /* 1. Writer lease (or :memory: read lease borrowing writer) */
    uv_mutex_lock(&g_writer_mu);
    while (lease_matches_abort(&g_write_lease, mode, target_id)) {
        if (g_write_lease.in_op) {
            g_write_lease.abort_requested = true;
            if (g_write_lease.db) sqlite3_interrupt(g_write_lease.db);
            uv_cond_timedwait(&g_writer_cond, &g_writer_mu, 5000000ULL);
        } else {
            sqlite3 *wdb = g_write_lease.db;
            g_write_lease.in_op = true;
            g_write_lease.active = false;
            uv_mutex_unlock(&g_writer_mu);

            if (wdb) sqlite3_exec(wdb, "ROLLBACK;", NULL, NULL, NULL);

            uv_mutex_lock(&g_writer_mu);
            memset(&g_write_lease, 0, sizeof(g_write_lease));
            g_writer_busy = false;
            uv_cond_broadcast(&g_writer_cond);
            break;
        }
    }
    uv_mutex_unlock(&g_writer_mu);

    /* 2. Pooled read leases */
    uv_mutex_lock(&g_readers_mu);
    for (;;) {
        if (g_active_read_leases == 0) break;
        int match_idx = -1;
        for (int i = 0; i < RF_MAX_READERS_CAP; i++) {
            if (lease_matches_abort(&g_read_leases[i], mode, target_id)) {
                match_idx = i;
                break;
            }
        }
        if (match_idx < 0) break;

        if (g_read_leases[match_idx].in_op) {
            g_read_leases[match_idx].abort_requested = true;
            if (g_read_leases[match_idx].db) sqlite3_interrupt(g_read_leases[match_idx].db);
            uv_cond_timedwait(&g_readers_cond, &g_readers_mu, 5000000ULL);
        } else {
            sqlite3 *rdb = g_read_leases[match_idx].db;
            g_read_leases[match_idx].in_op = true;
            g_read_leases[match_idx].active = false;
            g_active_read_leases--;
            uv_mutex_unlock(&g_readers_mu);

            if (rdb) sqlite3_exec(rdb, "ROLLBACK;", NULL, NULL, NULL);

            uv_mutex_lock(&g_readers_mu);
            memset(&g_read_leases[match_idx], 0, sizeof(g_read_leases[match_idx]));
            g_readers[match_idx].in_use = false;
            g_active_readers--;
            uv_cond_broadcast(&g_readers_cond);
        }
    }
    uv_mutex_unlock(&g_readers_mu);
}

/* Reap any idle interactive leases whose deadlines have already passed. */
static void reap_all_expired_idle_leases(void) {
    uint64_t now = uv_hrtime();

    uv_mutex_lock(&g_writer_mu);
    if (g_write_lease.active && !g_write_lease.in_op && now >= g_write_lease.deadline_ns) {
        sqlite3 *wdb = g_write_lease.db;
        record_expired_write_token_locked(g_write_lease.token);
        g_write_lease.in_op = true;
        g_write_lease.active = false;
        uv_mutex_unlock(&g_writer_mu);

        if (wdb) sqlite3_exec(wdb, "ROLLBACK;", NULL, NULL, NULL);

        uv_mutex_lock(&g_writer_mu);
        memset(&g_write_lease, 0, sizeof(g_write_lease));
        g_writer_busy = false;
        uv_cond_broadcast(&g_writer_cond);
    }
    uv_mutex_unlock(&g_writer_mu);

    uv_mutex_lock(&g_readers_mu);
    for (;;) {
        if (g_active_read_leases == 0) break;
        now = uv_hrtime();
        int exp_idx = -1;
        for (int i = 0; i < RF_MAX_READERS_CAP; i++) {
            if (g_read_leases[i].active && !g_read_leases[i].in_op && now >= g_read_leases[i].deadline_ns) {
                exp_idx = i;
                break;
            }
        }
        if (exp_idx < 0) break;

        sqlite3 *rdb = g_read_leases[exp_idx].db;
        record_expired_read_token_locked(g_read_leases[exp_idx].token);
        g_read_leases[exp_idx].in_op = true;
        g_read_leases[exp_idx].active = false;
        g_active_read_leases--;
        uv_mutex_unlock(&g_readers_mu);

        if (rdb) sqlite3_exec(rdb, "ROLLBACK;", NULL, NULL, NULL);

        uv_mutex_lock(&g_readers_mu);
        memset(&g_read_leases[exp_idx], 0, sizeof(g_read_leases[exp_idx]));
        g_readers[exp_idx].in_use = false;
        g_active_readers--;
        uv_cond_broadcast(&g_readers_cond);
    }
    uv_mutex_unlock(&g_readers_mu);
}

uint64_t rf_storage_scope_enter(uint64_t generation_id) {
    ensure_locks_ready();
    rf_scope_frame *frame = (rf_scope_frame *)calloc(1, sizeof(*frame));
    if (!frame) return 0;

    uv_mutex_lock(&g_scope_mu);
    uint64_t sid = g_next_scope_id++;
    if (g_next_scope_id == 0 || (g_next_scope_id & (1ULL << 63)) != 0) {
        g_next_scope_id = 1;
    }
    uv_mutex_unlock(&g_scope_mu);

    frame->scope_id = sid;
    frame->generation_id = generation_id;
    frame->prev = (rf_scope_frame *)uv_key_get(&g_scope_key);
    uv_key_set(&g_scope_key, frame);
    return sid;
}

void rf_storage_scope_leave(uint64_t scope_id) {
    ensure_locks_ready();
    if (scope_id == 0) return;

    rf_scope_frame *head = (rf_scope_frame *)uv_key_get(&g_scope_key);
    rf_scope_frame *prev = NULL;
    rf_scope_frame *cur = head;
    while (cur) {
        if (cur->scope_id == scope_id) {
            if (prev) prev->prev = cur->prev;
            else uv_key_set(&g_scope_key, cur->prev);
            free(cur);
            break;
        }
        prev = cur;
        cur = cur->prev;
    }

    abort_leases_matching(RF_ABORT_SCOPE, scope_id);
}

void rf_storage_abort_scope(uint64_t scope_id) {
    if (!scope_id) return;
    ensure_locks_ready();
    abort_leases_matching(RF_ABORT_SCOPE, scope_id);
}

void rf_storage_abort_generation(uint64_t generation_id) {
    ensure_locks_ready();
    abort_leases_matching(RF_ABORT_GENERATION, generation_id);
}

int rf_storage_scope_has_lease(void) {
    ensure_locks_ready();
    uint64_t cur_scope = 0;
    uint64_t cur_gen = 0;
    current_owner_identity(&cur_scope, &cur_gen);
    (void)cur_gen;

    uint64_t now = uv_hrtime();
    int kind = 0;

    uv_mutex_lock(&g_writer_mu);
    if (g_write_lease.active && g_write_lease.owner_scope == cur_scope && now < g_write_lease.deadline_ns) {
        kind = g_write_lease.is_write ? 2 : 1;
    }
    uv_mutex_unlock(&g_writer_mu);
    if (kind != 0) return kind;

    uv_mutex_lock(&g_readers_mu);
    if (g_active_read_leases > 0) {
        for (int i = 0; i < RF_MAX_READERS_CAP; i++) {
            if (g_read_leases[i].active && g_read_leases[i].owner_scope == cur_scope && now < g_read_leases[i].deadline_ns) {
                kind = 1;
                break;
            }
        }
    }
    uv_mutex_unlock(&g_readers_mu);
    return kind;
}

static bool is_memory_path(const char *path) {
    if (!path || path[0] == '\0') return false;
    if (strcmp(path, ":memory:") == 0) return true;
    if (strncmp(path, "file::memory:", 13) == 0) return true;
    if (strstr(path, "mode=memory") != NULL) return true;
    return false;
}

static bool exec_simple_sql(sqlite3 *db, const char *sql, char *err_out, size_t err_cap) {
    char *errmsg = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "%s", errmsg ? errmsg : sqlite3_errmsg(db));
        }
        sqlite3_free(errmsg);
        return false;
    }
    return true;
}

#include "checkpoint.h"

static bool configure_writer_pragmas(sqlite3 *db, bool is_mem, char *err_out, size_t err_cap) {
    sqlite3_busy_timeout(db, RF_BUSY_TIMEOUT_MS);
    if (!exec_simple_sql(db, "PRAGMA foreign_keys = ON;", err_out, err_cap)) return false;
    if (!exec_simple_sql(db, "PRAGMA temp_store = MEMORY;", err_out, err_cap)) return false;
    if (!is_mem) {
        if (!exec_simple_sql(db, "PRAGMA journal_mode = WAL;", err_out, err_cap)) return false;
        const char *durability = getenv("ROC_WEB_DB_SYNCHRONOUS");
        bool normal = durability && strcmp(durability, "NORMAL") == 0;
        if (durability && *durability && !normal && strcmp(durability, "FULL") != 0) {
            snprintf(err_out, err_cap, "ROC_WEB_DB_SYNCHRONOUS must be FULL or NORMAL");
            return false;
        }
        if (!exec_simple_sql(db, normal ? "PRAGMA synchronous = NORMAL;" : "PRAGMA synchronous = FULL;",
                             err_out, err_cap)) return false;
        sqlite3_stmt *check = NULL;
        bool applied = sqlite3_prepare_v2(db, "PRAGMA synchronous", -1, &check, NULL) == SQLITE_OK &&
                       sqlite3_step(check) == SQLITE_ROW && sqlite3_column_int(check, 0) == (normal ? 1 : 2);
        sqlite3_finalize(check);
        if (!applied) {
            snprintf(err_out, err_cap, "SQLite did not accept the requested durability setting");
            return false;
        }
        if (!checkpoint_attach(db)) { snprintf(err_out, err_cap, "could not start SQLite checkpoint worker"); return false; }
    }
    return true;
}

static bool configure_reader_pragmas(sqlite3 *db, char *err_out, size_t err_cap) {
    sqlite3_busy_timeout(db, RF_BUSY_TIMEOUT_MS);
    if (!exec_simple_sql(db, "PRAGMA query_only = ON;", err_out, err_cap)) return false;
    if (!exec_simple_sql(db, "PRAGMA foreign_keys = ON;", err_out, err_cap)) return false;
    if (!exec_simple_sql(db, "PRAGMA temp_store = MEMORY;", err_out, err_cap)) return false;
    return true;
}

static bool meta_get_str(sqlite3 *db, const char *key, char *out, size_t cap) {
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT value FROM _rf_meta WHERE key = ?1;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return false;
    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_STATIC);
    bool found = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *txt = sqlite3_column_text(stmt, 0);
        if (txt) {
            snprintf(out, cap, "%s", (const char *)txt);
            found = true;
        }
    }
    sqlite3_finalize(stmt);
    return found;
}

static int64_t meta_get_i64(sqlite3 *db, const char *key, int64_t fallback) {
    char tmp[64];
    if (!meta_get_str(db, key, tmp, sizeof(tmp))) return fallback;
    char *end = NULL;
    long long v = strtoll(tmp, &end, 10);
    if (!end || *end != '\0') return fallback;
    return (int64_t)v;
}

static bool meta_set_str(sqlite3 *db, const char *key, const char *val, char *err_out, size_t err_cap) {
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "INSERT INTO _rf_meta (key, value) VALUES (?1, ?2) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "%s", sqlite3_errmsg(db));
        return false;
    }
    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, val, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "%s", sqlite3_errmsg(db));
        return false;
    }
    return true;
}

static bool meta_set_i64(sqlite3 *db, const char *key, int64_t val, char *err_out, size_t err_cap) {
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%" PRId64, val);
    return meta_set_str(db, key, tmp, err_out, err_cap);
}

static bool ensure_internal_schema(sqlite3 *db, char *err_out, size_t err_cap) {
    static const char *DDL =
        "CREATE TABLE IF NOT EXISTS _rf_meta ("
        "  key TEXT PRIMARY KEY,"
        "  value TEXT NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS _rf_migrations ("
        "  version INTEGER PRIMARY KEY,"
        "  name TEXT NOT NULL,"
        "  checksum TEXT NOT NULL,"
        "  applied_at TEXT NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS _rf_idempotency ("
        "  scope TEXT NOT NULL,"
        "  idem_key TEXT NOT NULL,"
        "  request_digest TEXT NOT NULL,"
        "  response_json TEXT NOT NULL,"
        "  revision INTEGER NOT NULL,"
        "  created_at TEXT NOT NULL,"
        "  expires_at INTEGER,"
        "  PRIMARY KEY (scope, idem_key)"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_rf_idempotency_expires "
        "  ON _rf_idempotency (expires_at) WHERE expires_at IS NOT NULL;"
        "CREATE TABLE IF NOT EXISTS _rf_events ("
        "  revision INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  epoch TEXT NOT NULL,"
        "  stream TEXT NOT NULL,"
        "  event_type TEXT NOT NULL,"
        "  entity_id TEXT,"
        "  payload_json TEXT NOT NULL,"
        "  idempotency_scope TEXT,"
        "  idempotency_key TEXT,"
        "  created_at TEXT NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_rf_events_stream_rev "
        "  ON _rf_events (stream, revision);"
        "CREATE INDEX IF NOT EXISTS idx_rf_events_type_rev "
        "  ON _rf_events (event_type, revision);";

    if (!exec_simple_sql(db, "BEGIN IMMEDIATE;", err_out, err_cap)) return false;
    if (!exec_simple_sql(db, DDL, err_out, err_cap)) {
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return false;
    }

    char existing_epoch[64];
    if (!meta_get_str(db, "db_epoch", existing_epoch, sizeof(existing_epoch)) || existing_epoch[0] == '\0') {
        char fresh[RF_EPOCH_HEX_LEN + 1];
        generate_epoch_hex(fresh);
        if (!meta_set_str(db, "db_epoch", fresh, err_out, err_cap)) {
            sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            return false;
        }
        snprintf(g_epoch, sizeof(g_epoch), "%s", fresh);
    } else {
        snprintf(g_epoch, sizeof(g_epoch), "%s", existing_epoch);
    }

    char tmp[64];
    if (!meta_get_str(db, "head_revision", tmp, sizeof(tmp))) {
        int64_t max_rev = 0;
        sqlite3_stmt *s = NULL;
        if (sqlite3_prepare_v2(db, "SELECT COALESCE(MAX(revision), 0) FROM _rf_events;", -1, &s, NULL) == SQLITE_OK) {
            if (sqlite3_step(s) == SQLITE_ROW) max_rev = sqlite3_column_int64(s, 0);
            sqlite3_finalize(s);
        }
        if (!meta_set_i64(db, "head_revision", max_rev, err_out, err_cap)) {
            sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            return false;
        }
    }
    if (!meta_get_str(db, "min_retained_revision", tmp, sizeof(tmp))) {
        if (!meta_set_i64(db, "min_retained_revision", 1, err_out, err_cap)) {
            sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            return false;
        }
    }
    if (!meta_get_str(db, "schema_version", tmp, sizeof(tmp))) {
        int64_t max_ver = 0;
        sqlite3_stmt *s = NULL;
        if (sqlite3_prepare_v2(db, "SELECT COALESCE(MAX(version), 0) FROM _rf_migrations;", -1, &s, NULL) == SQLITE_OK) {
            if (sqlite3_step(s) == SQLITE_ROW) max_ver = sqlite3_column_int64(s, 0);
            sqlite3_finalize(s);
        }
        if (!meta_set_i64(db, "schema_version", max_ver, err_out, err_cap)) {
            sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
            return false;
        }
    }

    if (!exec_simple_sql(db, "COMMIT;", err_out, err_cap)) {
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        return false;
    }
    return true;
}

static bool ensure_initialized(char *err_out, size_t err_cap) {
    ensure_locks_ready();
    uv_mutex_lock(&g_init_mu);
    if (g_initialized) {
        uv_mutex_unlock(&g_init_mu);
        return true;
    }

    char env_path[RF_PATH_MAX];
    if (!rf_getenv_copy("ROC_WEB_DB", env_path, sizeof(env_path)) || env_path[0] == '\0') {
        snprintf(env_path, sizeof(env_path), "%s", RF_DEFAULT_DB_PATH);
    }
    snprintf(g_db_path, sizeof(g_db_path), "%s", env_path);
    g_is_memory_db = is_memory_path(g_db_path);

    g_max_readers = (int)rf_getenv_u64("ROC_WEB_DB_MAX_READERS", RF_DEFAULT_MAX_READERS, 1, RF_MAX_READERS_CAP);
    g_max_read_waiters = (int)rf_getenv_u64("ROC_WEB_DB_MAX_READ_WAITERS", RF_DEFAULT_MAX_READ_WAITERS, 0, RF_MAX_WAITERS_CAP);
    g_read_wait_ms = rf_getenv_u64("ROC_WEB_DB_READ_WAIT_MS", RF_DEFAULT_READ_WAIT_MS, 1, RF_MAX_TIMEOUT_MS);
    g_max_write_waiters = (int)rf_getenv_u64("ROC_WEB_DB_MAX_WRITE_WAITERS", RF_DEFAULT_MAX_WRITE_WAITERS, 0, RF_MAX_WAITERS_CAP);
    g_write_wait_ms = rf_getenv_u64("ROC_WEB_DB_WRITE_WAIT_MS", RF_DEFAULT_WRITE_WAIT_MS, 1, RF_MAX_TIMEOUT_MS);
    g_max_lease_ms = rf_getenv_u64("ROC_WEB_DB_MAX_LEASE_MS", RF_DEFAULT_MAX_LEASE_MS, 1, RF_MAX_TIMEOUT_MS);
    g_stmt_cache_cap = (int)rf_getenv_u64("ROC_WEB_DB_STMT_CACHE_SIZE", RF_DEFAULT_STMT_CACHE_SIZE, 0, RF_MAX_STMT_CACHE_SIZE);
    g_max_stmt_ms = rf_getenv_u64("ROC_WEB_DB_MAX_STMT_MS", RF_DEFAULT_MAX_STMT_MS, 1, RF_MAX_TIMEOUT_MS);
    g_max_rows = (int64_t)rf_getenv_u64("ROC_WEB_DB_MAX_ROWS", RF_DEFAULT_MAX_ROWS, 1, RF_MAX_ROWS_CAP);
    g_max_result_bytes = (size_t)rf_getenv_u64(
        "ROC_WEB_DB_MAX_RESULT_BYTES", RF_DEFAULT_MAX_RESULT_BYTES, RF_MIN_RESULT_BYTES, RF_MAX_RESULT_BYTES_CAP);

    sqlite3 *db = NULL;
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI;
    int rc = sqlite3_open_v2(g_db_path, &db, flags, NULL);
    if (rc != SQLITE_OK) {
        snprintf(err_out, err_cap, "failed to open sqlite database '%s': %s",
                 g_db_path, db ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
        if (db) sqlite3_close(db);
        uv_mutex_unlock(&g_init_mu);
        return false;
    }

    if (!configure_writer_pragmas(db, g_is_memory_db, err_out, err_cap) ||
        !ensure_internal_schema(db, err_out, err_cap)) {
        checkpoint_close();
        sqlite3_close(db);
        uv_mutex_unlock(&g_init_mu);
        return false;
    }

    uv_mutex_lock(&g_writer_mu);
    g_writer = db;
    g_writer_busy = false;
    g_writer_waiters = 0;
    memset(&g_writer_stmt_cache, 0, sizeof(g_writer_stmt_cache));
    memset(&g_write_lease, 0, sizeof(g_write_lease));
    memset(g_expired_write_tokens, 0, sizeof(g_expired_write_tokens));
    g_expired_write_head = 0;
    uv_mutex_unlock(&g_writer_mu);

    uv_mutex_lock(&g_cache_stats_mu);
    g_schema_epoch = 1;
    g_stmt_cache_hits = 0;
    g_stmt_cache_misses = 0;
    g_stmt_cache_evictions = 0;
    g_stmt_cache_invalidations = 0;
    g_stmt_cache_entries = 0;
    uv_mutex_unlock(&g_cache_stats_mu);

    uv_mutex_lock(&g_readers_mu);
    memset(g_readers, 0, sizeof(g_readers));
    memset(g_read_leases, 0, sizeof(g_read_leases));
    memset(g_expired_read_tokens, 0, sizeof(g_expired_read_tokens));
    g_expired_read_head = 0;
    g_active_read_leases = 0;
    g_open_readers = 0;
    g_active_readers = 0;
    g_reader_waiters = 0;
    g_draining = false;
    g_initialized = true;
    uv_mutex_unlock(&g_readers_mu);

    uv_mutex_unlock(&g_init_mu);
    return true;
}

/* ============================================================================
 * Bounded Writer & Reader Lease Acquisition with Deadlines & Expiry Reaping
 * ============================================================================ */

static bool check_scope_no_active_lease(const char *action, char *err_out, size_t err_cap) {
    uint64_t cur_scope = 0;
    uint64_t cur_gen = 0;
    current_owner_identity(&cur_scope, &cur_gen);
    (void)cur_gen;

    uv_mutex_lock(&g_writer_mu);
    if (g_write_lease.active && g_write_lease.owner_scope == cur_scope) {
        if (!g_write_lease.in_op && uv_hrtime() >= g_write_lease.deadline_ns) {
            sqlite3 *wdb = g_write_lease.db;
            record_expired_write_token_locked(g_write_lease.token);
            g_write_lease.in_op = true;
            g_write_lease.active = false;
            uv_mutex_unlock(&g_writer_mu);

            if (wdb) sqlite3_exec(wdb, "ROLLBACK;", NULL, NULL, NULL);

            uv_mutex_lock(&g_writer_mu);
            memset(&g_write_lease, 0, sizeof(g_write_lease));
            g_writer_busy = false;
            uv_cond_broadcast(&g_writer_cond);
        } else {
            const char *mode_s = g_write_lease.is_write ? "write" : "read";
            uv_mutex_unlock(&g_writer_mu);
            snprintf(err_out, err_cap,
                     "lease_conflict: cannot %s while request already holds an active %s transaction lease; use db.tx_*",
                     action, mode_s);
            return false;
        }
    }
    uv_mutex_unlock(&g_writer_mu);

    uv_mutex_lock(&g_readers_mu);
    if (g_active_read_leases > 0) {
        for (int i = 0; i < RF_MAX_READERS_CAP; i++) {
            if (g_read_leases[i].active && g_read_leases[i].owner_scope == cur_scope) {
                if (!g_read_leases[i].in_op && uv_hrtime() >= g_read_leases[i].deadline_ns) {
                    sqlite3 *rdb = g_read_leases[i].db;
                    record_expired_read_token_locked(g_read_leases[i].token);
                    g_read_leases[i].in_op = true;
                    g_read_leases[i].active = false;
                    g_active_read_leases--;
                    uv_mutex_unlock(&g_readers_mu);

                    if (rdb) sqlite3_exec(rdb, "ROLLBACK;", NULL, NULL, NULL);

                    uv_mutex_lock(&g_readers_mu);
                    memset(&g_read_leases[i], 0, sizeof(g_read_leases[i]));
                    g_readers[i].in_use = false;
                    g_active_readers--;
                    uv_cond_broadcast(&g_readers_cond);
                } else {
                    uv_mutex_unlock(&g_readers_mu);
                    snprintf(err_out, err_cap,
                             "lease_conflict: cannot %s while request already holds an active read transaction lease (lock-inversion prevented)",
                             action);
                    return false;
                }
            }
        }
    }
    uv_mutex_unlock(&g_readers_mu);
    return true;
}

static bool acquire_writer(uint64_t wait_ms, char *err_out, size_t err_cap) {
    if (!check_scope_no_active_lease("acquire writer", err_out, err_cap)) {
        return false;
    }

    uint64_t eff_ms = (wait_ms > 0 && wait_ms < g_write_wait_ms) ? wait_ms : g_write_wait_ms;
    uint64_t deadline_ns = uv_hrtime() + eff_ms * 1000000ULL;
    bool counted_waiter = false;

    uv_mutex_lock(&g_writer_mu);
    for (;;) {
        if (!g_initialized || !g_writer) {
            if (counted_waiter) g_writer_waiters--;
            uv_mutex_unlock(&g_writer_mu);
            snprintf(err_out, err_cap, "storage is not initialized");
            return false;
        }
        if (!g_writer_busy) {
            if (counted_waiter) g_writer_waiters--;
            g_writer_busy = true;
            uv_mutex_unlock(&g_writer_mu);
            return true;
        }

        /* Reap an expired idle interactive write lease before queuing/failing. */
        uint64_t now = uv_hrtime();
        if (g_write_lease.active && now >= g_write_lease.deadline_ns) {
            if (!g_write_lease.in_op) {
                sqlite3 *wdb = g_write_lease.db;
                record_expired_write_token_locked(g_write_lease.token);
                g_write_lease.in_op = true;
                g_write_lease.active = false;
                uv_mutex_unlock(&g_writer_mu);

                if (wdb) sqlite3_exec(wdb, "ROLLBACK;", NULL, NULL, NULL);

                uv_mutex_lock(&g_writer_mu);
                memset(&g_write_lease, 0, sizeof(g_write_lease));
                g_writer_busy = false;
                uv_cond_broadcast(&g_writer_cond);
                continue;
            } else {
                g_write_lease.abort_requested = true;
                g_write_lease.timed_out = true;
                if (g_write_lease.db) sqlite3_interrupt(g_write_lease.db);
            }
        }

        if (!counted_waiter) {
            if (g_writer_waiters >= g_max_write_waiters) {
                int cur = g_writer_waiters;
                int lim = g_max_write_waiters;
                uv_mutex_unlock(&g_writer_mu);
                snprintf(err_out, err_cap, "write_queue_full: writer wait queue full (%d/%d)", cur, lim);
                return false;
            }
            g_writer_waiters++;
            counted_waiter = true;
        }

        now = uv_hrtime();
        if (now >= deadline_ns) {
            g_writer_waiters--;
            uv_mutex_unlock(&g_writer_mu);
            snprintf(err_out, err_cap, "write_queue_timeout: timed out after %" PRIu64 " ms waiting for writer", eff_ms);
            return false;
        }

        uint64_t wait_until = deadline_ns;
        if (g_write_lease.active) {
            if (now >= g_write_lease.deadline_ns) {
                uint64_t short_wake = now + 5000000ULL;
                if (short_wake < wait_until) wait_until = short_wake;
            } else if (g_write_lease.deadline_ns < wait_until) {
                wait_until = g_write_lease.deadline_ns;
            }
        }
        uint64_t wait_ns = wait_until > now ? (wait_until - now) : 1000000ULL;
        uv_cond_timedwait(&g_writer_cond, &g_writer_mu, wait_ns);
    }
}

static void release_writer(void) {
    uv_mutex_lock(&g_writer_mu);
    g_writer_busy = false;
    uv_cond_broadcast(&g_writer_cond);
    uv_mutex_unlock(&g_writer_mu);
}

typedef struct {
    sqlite3 *db;
    rf_stmt_cache *stmt_cache;
    int slot;          /* >= 0 for pooled reader, -1 when borrowing writer (:memory:) */
    bool holds_writer; /* true when holding writer lease (:memory:) */
} rf_read_lease;

static bool acquire_reader(rf_read_lease *lease, uint64_t wait_ms, char *err_out, size_t err_cap) {
    memset(lease, 0, sizeof(*lease));
    lease->slot = -1;

    uint64_t eff_ms = (wait_ms > 0 && wait_ms < g_read_wait_ms) ? wait_ms : g_read_wait_ms;

    if (g_is_memory_db) {
        if (!acquire_writer(eff_ms, err_out, err_cap)) return false;
        lease->db = g_writer;
        lease->stmt_cache = &g_writer_stmt_cache;
        lease->holds_writer = true;
        return true;
    }

    if (!check_scope_no_active_lease("acquire reader", err_out, err_cap)) {
        return false;
    }

    uint64_t deadline_ns = uv_hrtime() + eff_ms * 1000000ULL;
    bool counted_waiter = false;

    uv_mutex_lock(&g_readers_mu);
    for (;;) {
        if (!g_initialized) {
            if (counted_waiter) g_reader_waiters--;
            uv_mutex_unlock(&g_readers_mu);
            snprintf(err_out, err_cap, "storage was shut down");
            return false;
        }

        if (!g_draining) {
            int found = -1;
            int empty_slot = -1;
            for (int i = 0; i < g_max_readers; i++) {
                if (g_readers[i].db && !g_readers[i].in_use) {
                    found = i;
                    break;
                }
                if (!g_readers[i].db && !g_readers[i].in_use && empty_slot < 0) {
                    empty_slot = i;
                }
            }
            if (found >= 0) {
                if (counted_waiter) g_reader_waiters--;
                g_readers[found].in_use = true;
                g_active_readers++;
                lease->db = g_readers[found].db;
                lease->stmt_cache = &g_readers[found].stmt_cache;
                lease->slot = found;
                uv_mutex_unlock(&g_readers_mu);
                return true;
            }
            if (empty_slot >= 0 && g_open_readers < g_max_readers) {
                if (counted_waiter) g_reader_waiters--;
                g_readers[empty_slot].in_use = true;
                g_open_readers++;
                g_active_readers++;
                char path_copy[RF_PATH_MAX];
                snprintf(path_copy, sizeof(path_copy), "%s", g_db_path);
                uv_mutex_unlock(&g_readers_mu);

                sqlite3 *rdb = NULL;
                int flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI;
                int rc = sqlite3_open_v2(path_copy, &rdb, flags, NULL);
                if (rc != SQLITE_OK || !configure_reader_pragmas(rdb, err_out, err_cap)) {
                    if (rc != SQLITE_OK) {
                        snprintf(err_out, err_cap, "failed to open read connection: %s",
                                 rdb ? sqlite3_errmsg(rdb) : sqlite3_errstr(rc));
                    }
                    if (rdb) sqlite3_close(rdb);
                    uv_mutex_lock(&g_readers_mu);
                    g_readers[empty_slot].db = NULL;
                    g_readers[empty_slot].in_use = false;
                    g_open_readers--;
                    g_active_readers--;
                    uv_cond_broadcast(&g_readers_cond);
                    uv_mutex_unlock(&g_readers_mu);
                    return false;
                }

                uv_mutex_lock(&g_readers_mu);
                g_readers[empty_slot].db = rdb;
                memset(&g_readers[empty_slot].stmt_cache, 0, sizeof(g_readers[empty_slot].stmt_cache));
                uv_mutex_unlock(&g_readers_mu);

                lease->db = rdb;
                lease->stmt_cache = &g_readers[empty_slot].stmt_cache;
                lease->slot = empty_slot;
                return true;
            }

            /* All reader slots busy: reap any expired interactive read lease before queuing. */
            if (g_active_read_leases > 0) {
                uint64_t now_r = uv_hrtime();
                int exp_idx = -1;
                for (int i = 0; i < g_max_readers; i++) {
                    if (g_read_leases[i].active && now_r >= g_read_leases[i].deadline_ns) {
                        if (!g_read_leases[i].in_op) {
                            exp_idx = i;
                            break;
                        } else {
                            g_read_leases[i].abort_requested = true;
                            g_read_leases[i].timed_out = true;
                            if (g_read_leases[i].db) sqlite3_interrupt(g_read_leases[i].db);
                        }
                    }
                }
                if (exp_idx >= 0) {
                    sqlite3 *rdb = g_read_leases[exp_idx].db;
                    record_expired_read_token_locked(g_read_leases[exp_idx].token);
                    g_read_leases[exp_idx].in_op = true;
                    g_read_leases[exp_idx].active = false;
                    g_active_read_leases--;
                    uv_mutex_unlock(&g_readers_mu);

                    if (rdb) sqlite3_exec(rdb, "ROLLBACK;", NULL, NULL, NULL);

                    uv_mutex_lock(&g_readers_mu);
                    memset(&g_read_leases[exp_idx], 0, sizeof(g_read_leases[exp_idx]));
                    g_readers[exp_idx].in_use = false;
                    g_active_readers--;
                    uv_cond_broadcast(&g_readers_cond);
                    continue;
                }
            }
        }

        if (!counted_waiter) {
            if (g_reader_waiters >= g_max_read_waiters) {
                int cur = g_reader_waiters;
                int lim = g_max_read_waiters;
                uv_mutex_unlock(&g_readers_mu);
                snprintf(err_out, err_cap, "read_queue_full: reader wait queue full (%d/%d)", cur, lim);
                return false;
            }
            g_reader_waiters++;
            counted_waiter = true;
        }

        uint64_t now = uv_hrtime();
        if (now >= deadline_ns) {
            g_reader_waiters--;
            uv_mutex_unlock(&g_readers_mu);
            snprintf(err_out, err_cap, "read_queue_timeout: timed out after %" PRIu64 " ms waiting for reader", eff_ms);
            return false;
        }

        uint64_t wait_until = deadline_ns;
        if (g_active_read_leases > 0) {
            for (int i = 0; i < g_max_readers; i++) {
                if (g_read_leases[i].active) {
                    if (now >= g_read_leases[i].deadline_ns) {
                        uint64_t short_wake = now + 5000000ULL;
                        if (short_wake < wait_until) wait_until = short_wake;
                    } else if (g_read_leases[i].deadline_ns < wait_until) {
                        wait_until = g_read_leases[i].deadline_ns;
                    }
                }
            }
        }
        uint64_t wait_ns = wait_until > now ? (wait_until - now) : 1000000ULL;
        uv_cond_timedwait(&g_readers_cond, &g_readers_mu, wait_ns);
    }
}

static void release_reader(rf_read_lease *lease) {
    if (!lease || !lease->db) return;
    if (lease->holds_writer) {
        release_writer();
    } else if (lease->slot >= 0) {
        uv_mutex_lock(&g_readers_mu);
        g_readers[lease->slot].in_use = false;
        g_active_readers--;
        uv_cond_broadcast(&g_readers_cond);
        uv_mutex_unlock(&g_readers_mu);
    }
    lease->db = NULL;
    lease->stmt_cache = NULL;
    lease->slot = -1;
    lease->holds_writer = false;
}

/* Caller holds writer lease. Drains and closes all pooled readers, leaving g_draining = true. */
static void drain_and_close_readers_locked(bool force_abort_leases) {
    uv_mutex_lock(&g_readers_mu);
    g_draining = true;
    while (g_active_readers > 0) {
        uint64_t now = uv_hrtime();
        int reap_idx = -1;
        bool has_earliest = false;
        uint64_t earliest_ns = 0;
        bool interrupted_any = false;

        if (g_active_read_leases > 0) {
            for (int i = 0; i < RF_MAX_READERS_CAP; i++) {
                if (!g_read_leases[i].active) continue;
                bool expired = (now >= g_read_leases[i].deadline_ns);
                if (force_abort_leases || expired) {
                    if (!g_read_leases[i].in_op) {
                        reap_idx = i;
                        break;
                    } else {
                        g_read_leases[i].abort_requested = true;
                        if (expired) g_read_leases[i].timed_out = true;
                        if (g_read_leases[i].db) sqlite3_interrupt(g_read_leases[i].db);
                        interrupted_any = true;
                    }
                } else {
                    if (!has_earliest || g_read_leases[i].deadline_ns < earliest_ns) {
                        earliest_ns = g_read_leases[i].deadline_ns;
                        has_earliest = true;
                    }
                }
            }
        }

        if (reap_idx >= 0) {
            sqlite3 *rdb = g_read_leases[reap_idx].db;
            if (now >= g_read_leases[reap_idx].deadline_ns) {
                record_expired_read_token_locked(g_read_leases[reap_idx].token);
            }
            g_read_leases[reap_idx].in_op = true;
            g_read_leases[reap_idx].active = false;
            g_active_read_leases--;
            uv_mutex_unlock(&g_readers_mu);

            if (rdb) sqlite3_exec(rdb, "ROLLBACK;", NULL, NULL, NULL);

            uv_mutex_lock(&g_readers_mu);
            memset(&g_read_leases[reap_idx], 0, sizeof(g_read_leases[reap_idx]));
            g_readers[reap_idx].in_use = false;
            g_active_readers--;
            uv_cond_broadcast(&g_readers_cond);
            continue;
        }

        if (interrupted_any) {
            uv_cond_timedwait(&g_readers_cond, &g_readers_mu, 5000000ULL);
        } else if (has_earliest) {
            uint64_t wait_ns = earliest_ns > now ? (earliest_ns - now) : 1000000ULL;
            uv_cond_timedwait(&g_readers_cond, &g_readers_mu, wait_ns);
        } else {
            uv_cond_wait(&g_readers_cond, &g_readers_mu);
        }
    }
    for (int i = 0; i < RF_MAX_READERS_CAP; i++) {
        stmt_cache_destroy(&g_readers[i].stmt_cache, !force_abort_leases);
        if (g_readers[i].db) {
            sqlite3_close(g_readers[i].db);
            g_readers[i].db = NULL;
        }
        g_readers[i].in_use = false;
        memset(&g_read_leases[i], 0, sizeof(g_read_leases[i]));
    }
    g_active_read_leases = 0;
    g_open_readers = 0;
    uv_mutex_unlock(&g_readers_mu);
}

static void resume_readers_after_drain(void) {
    uv_mutex_lock(&g_readers_mu);
    g_draining = false;
    uv_cond_broadcast(&g_readers_cond);
    uv_mutex_unlock(&g_readers_mu);
}

void rf_storage_shutdown(void) {
    ensure_locks_ready();
    uv_mutex_lock(&g_init_mu);
    if (!g_initialized) {
        uv_mutex_unlock(&g_init_mu);
        return;
    }

    /* Abort any abandoned interactive write lease and wait for active writer to finish. */
    uv_mutex_lock(&g_writer_mu);
    while (g_writer_busy) {
        if (g_write_lease.active) {
            if (!g_write_lease.in_op) {
                sqlite3 *wdb = g_write_lease.db;
                g_write_lease.in_op = true;
                g_write_lease.active = false;
                uv_mutex_unlock(&g_writer_mu);

                if (wdb) sqlite3_exec(wdb, "ROLLBACK;", NULL, NULL, NULL);

                uv_mutex_lock(&g_writer_mu);
                memset(&g_write_lease, 0, sizeof(g_write_lease));
                g_writer_busy = false;
                uv_cond_broadcast(&g_writer_cond);
                continue;
            } else {
                g_write_lease.abort_requested = true;
                if (g_write_lease.db) sqlite3_interrupt(g_write_lease.db);
                uv_cond_timedwait(&g_writer_cond, &g_writer_mu, 5000000ULL);
                continue;
            }
        }
        uv_cond_wait(&g_writer_cond, &g_writer_mu);
    }
    g_writer_busy = true;
    checkpoint_close();
    uv_mutex_unlock(&g_writer_mu);

    drain_and_close_readers_locked(true);

    stmt_cache_destroy(&g_writer_stmt_cache, false);
    if (g_writer) {
        sqlite3_close(g_writer);
        g_writer = NULL;
    }

    uv_mutex_lock(&g_cache_stats_mu);
    g_schema_epoch = 1;
    g_stmt_cache_hits = 0;
    g_stmt_cache_misses = 0;
    g_stmt_cache_evictions = 0;
    g_stmt_cache_invalidations = 0;
    g_stmt_cache_entries = 0;
    uv_mutex_unlock(&g_cache_stats_mu);

    uv_mutex_lock(&g_writer_mu);
    uv_mutex_lock(&g_readers_mu);
    g_initialized = false;
    g_is_memory_db = false;
    g_db_path[0] = '\0';
    g_epoch[0] = '\0';
    g_draining = false;
    memset(&g_write_lease, 0, sizeof(g_write_lease));
    memset(g_expired_write_tokens, 0, sizeof(g_expired_write_tokens));
    g_expired_write_head = 0;
    memset(g_read_leases, 0, sizeof(g_read_leases));
    memset(g_expired_read_tokens, 0, sizeof(g_expired_read_tokens));
    g_expired_read_head = 0;
    g_active_read_leases = 0;
    uv_cond_broadcast(&g_readers_cond);
    uv_mutex_unlock(&g_readers_mu);

    g_writer_busy = false;
    uv_cond_broadcast(&g_writer_cond);
    uv_mutex_unlock(&g_writer_mu);

    uv_mutex_unlock(&g_init_mu);
}

void rf_storage_free(char *ptr) {
    free(ptr);
}

/* ============================================================================
 * Per-Request Clamped Resource Limits + Statement Duration Guard
 * ============================================================================ */

typedef struct {
    uint64_t timeout_ms;
    int64_t max_rows;
    size_t max_bytes;
} rf_req_limits;

static bool parse_request_limits(const rf_json *req, rf_req_limits *out, char *err_out, size_t err_cap) {
    out->timeout_ms = g_max_stmt_ms;
    out->max_rows = g_max_rows;
    out->max_bytes = g_max_result_bytes;

    const rf_json *tn = json_obj_get(req, "timeout_ms");
    if (tn && tn->type != RF_JSON_NULL) {
        int64_t v = 0;
        if (!json_as_i64(tn, &v) || v <= 0) {
            snprintf(err_out, err_cap, "'timeout_ms' must be a positive integer");
            return false;
        }
        if ((uint64_t)v < out->timeout_ms) out->timeout_ms = (uint64_t)v;
    }

    const rf_json *rn = json_obj_get(req, "max_rows");
    if (rn && rn->type != RF_JSON_NULL) {
        int64_t v = 0;
        if (!json_as_i64(rn, &v) || v <= 0) {
            snprintf(err_out, err_cap, "'max_rows' must be a positive integer");
            return false;
        }
        if (v < out->max_rows) out->max_rows = v;
    }

    const rf_json *bn = json_obj_get(req, "max_bytes");
    if (bn && bn->type != RF_JSON_NULL) {
        int64_t v = 0;
        if (!json_as_i64(bn, &v) || v < (int64_t)RF_MIN_RESULT_BYTES) {
            snprintf(err_out, err_cap, "'max_bytes' must be an integer >= %u", RF_MIN_RESULT_BYTES);
            return false;
        }
        if ((size_t)v < out->max_bytes) out->max_bytes = (size_t)v;
    }
    return true;
}

typedef struct {
    uint64_t deadline_ns;
    bool timed_out;
} rf_progress_guard;

static int rf_progress_cb(void *userdata) {
    rf_progress_guard *g = (rf_progress_guard *)userdata;
    if (uv_hrtime() >= g->deadline_ns) {
        g->timed_out = true;
        return 1; /* Interrupt SQLite statement */
    }
    return 0;
}

static void stmt_guard_start(sqlite3 *db, rf_progress_guard *g, uint64_t deadline_ns) {
    g->deadline_ns = deadline_ns;
    g->timed_out = false;
    sqlite3_progress_handler(db, 1000, rf_progress_cb, g);
}

static void stmt_guard_stop(sqlite3 *db) {
    sqlite3_progress_handler(db, 0, NULL, NULL);
}

/* ============================================================================
 * SQLite Authorizer (Prevents Out-of-Band COMMIT/ROLLBACK/ATTACH/PRAGMA)
 * ============================================================================ */

typedef enum {
    RF_AUTH_READONLY = 0,
    RF_AUTH_DML_COMMAND = 1,
    RF_AUTH_MIGRATION = 2
} rf_auth_mode;

typedef struct {
    rf_auth_mode mode;
    bool denied;
    char reason[256];
} rf_auth_ctx;

static bool is_rf_internal_table(const char *name) {
    return name && strncmp(name, "_rf_", 4) == 0;
}

static bool is_sqlite_schema_table(const char *name) {
    if (!name) return false;
    return strcmp(name, "sqlite_master") == 0 ||
           strcmp(name, "sqlite_schema") == 0 ||
           strcmp(name, "sqlite_temp_master") == 0 ||
           strcmp(name, "sqlite_temp_schema") == 0;
}

static bool is_sqlite_sequence_table(const char *name) {
    return name && strcmp(name, "sqlite_sequence") == 0;
}

static bool ascii_ieq(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int rf_auth_deny(rf_auth_ctx *ctx, const char *fmt, ...) {
    if (!ctx->denied) {
        ctx->denied = true;
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(ctx->reason, sizeof(ctx->reason), fmt, ap);
        va_end(ap);
    }
    return SQLITE_DENY;
}

static int rf_sql_authorizer(void *userdata, int action,
                             const char *arg1, const char *arg2,
                             const char *db_name, const char *trigger_name) {
    (void)db_name;
    (void)trigger_name;
    rf_auth_ctx *ctx = (rf_auth_ctx *)userdata;

    /* Always deny out-of-band transaction control, savepoints, attach/detach, and pragmas */
    switch (action) {
        case SQLITE_TRANSACTION:
            return rf_auth_deny(ctx, "out-of-band TRANSACTION (%s) is not permitted",
                                arg1 ? arg1 : "unknown");
        case SQLITE_SAVEPOINT:
            return rf_auth_deny(ctx, "out-of-band SAVEPOINT (%s) is not permitted",
                                arg1 ? arg1 : "unknown");
        case SQLITE_ATTACH:
            return rf_auth_deny(ctx, "ATTACH DATABASE is not permitted");
        case SQLITE_DETACH:
            return rf_auth_deny(ctx, "DETACH DATABASE is not permitted");
        case SQLITE_PRAGMA:
            return rf_auth_deny(ctx, "PRAGMA (%s) is not permitted in application SQL",
                                arg1 ? arg1 : "unknown");
        case SQLITE_FUNCTION:
            if (arg2 && ascii_ieq(arg2, "load_extension")) {
                return rf_auth_deny(ctx, "load_extension() is not permitted");
            }
            return SQLITE_OK;
        case SQLITE_SELECT:
        case SQLITE_READ:
#ifdef SQLITE_RECURSIVE
        case SQLITE_RECURSIVE:
#endif
            return SQLITE_OK;
        default:
            break;
    }

    if (ctx->mode == RF_AUTH_READONLY) {
        return rf_auth_deny(ctx, "mutating or DDL SQL action %d is not permitted on read-only operation", action);
    }

    /* DML allowed in RF_AUTH_DML_COMMAND and RF_AUTH_MIGRATION, protecting _rf_* tables.
     * SQLite internally touches sqlite_sequence for AUTOINCREMENT inserts and sqlite_master
     * during DDL statements in migrations. */
    if (action == SQLITE_INSERT || action == SQLITE_UPDATE || action == SQLITE_DELETE) {
        if (is_rf_internal_table(arg1)) {
            return rf_auth_deny(ctx, "direct modification of internal table '%s' is not permitted", arg1);
        }
        if (arg1 && strncmp(arg1, "sqlite_", 7) == 0) {
            if (is_sqlite_sequence_table(arg1)) {
                return SQLITE_OK;
            }
            if (ctx->mode == RF_AUTH_MIGRATION && is_sqlite_schema_table(arg1)) {
                return SQLITE_OK;
            }
            return rf_auth_deny(ctx, "direct modification of internal table '%s' is not permitted", arg1);
        }
        return SQLITE_OK;
    }

    if (ctx->mode == RF_AUTH_MIGRATION) {
        switch (action) {
            case SQLITE_CREATE_TABLE:
            case SQLITE_CREATE_INDEX:
            case SQLITE_CREATE_TRIGGER:
            case SQLITE_CREATE_VIEW:
            case SQLITE_CREATE_TEMP_TABLE:
            case SQLITE_CREATE_TEMP_INDEX:
            case SQLITE_CREATE_TEMP_TRIGGER:
            case SQLITE_CREATE_TEMP_VIEW:
            case SQLITE_DROP_TABLE:
            case SQLITE_DROP_INDEX:
            case SQLITE_DROP_TRIGGER:
            case SQLITE_DROP_VIEW:
            case SQLITE_DROP_TEMP_TABLE:
            case SQLITE_DROP_TEMP_INDEX:
            case SQLITE_DROP_TEMP_TRIGGER:
            case SQLITE_DROP_TEMP_VIEW:
            case SQLITE_ALTER_TABLE:
            case SQLITE_REINDEX:
            case SQLITE_ANALYZE:
                if (is_rf_internal_table(arg1) || is_rf_internal_table(arg2)) {
                    return rf_auth_deny(ctx, "DDL targeting internal table is not permitted");
                }
                return SQLITE_OK;
            default:
                break;
        }
    }

    return rf_auth_deny(ctx, "SQL action %d is not permitted in this operation", action);
}

/* ============================================================================
 * SQL Single-Statement Guard, Real Parameter Binding & Row Serialization
 * ============================================================================ */

static bool sql_tail_is_empty(const char *tail) {
    if (!tail) return true;
    const char *p = tail;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0') return true;
        if (*p == ';') {
            p++;
            continue;
        }
        if (p[0] == '-' && p[1] == '-') {
            p += 2;
            while (*p && *p != '\n') p++;
            continue;
        }
        if (p[0] == '/' && p[1] == '*') {
            p += 2;
            while (*p && !(p[0] == '*' && p[1] == '/')) p++;
            if (*p == '*') p += 2;
            continue;
        }
        return false;
    }
    return true;
}

static bool prepare_single_stmt(sqlite3 *db, const char *sql, sqlite3_stmt **out_stmt,
                                rf_auth_mode auth_mode, bool persistent_hint,
                                char *err_out, size_t err_cap) {
    if (!sql || sql[0] == '\0') {
        snprintf(err_out, err_cap, "sql must be a non-empty string");
        return false;
    }

    rf_auth_ctx auth;
    memset(&auth, 0, sizeof(auth));
    auth.mode = auth_mode;
    sqlite3_set_authorizer(db, rf_sql_authorizer, &auth);

    const char *tail = NULL;
    sqlite3_stmt *stmt = NULL;
    int rc;
#ifdef SQLITE_PREPARE_PERSISTENT
    if (persistent_hint) {
        rc = sqlite3_prepare_v3(db, sql, -1, SQLITE_PREPARE_PERSISTENT, &stmt, &tail);
    } else {
        rc = sqlite3_prepare_v2(db, sql, -1, &stmt, &tail);
    }
#else
    (void)persistent_hint;
    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, &tail);
#endif

    sqlite3_set_authorizer(db, NULL, NULL);

    if (rc != SQLITE_OK) {
        if (auth.denied) {
            snprintf(err_out, err_cap, "authorizer_denied: %s", auth.reason);
        } else {
            snprintf(err_out, err_cap, "sql prepare failed: %s", sqlite3_errmsg(db));
        }
        return false;
    }
    if (!stmt) {
        snprintf(err_out, err_cap, "sql contains no executable statement");
        return false;
    }
    if (!sql_tail_is_empty(tail)) {
        sqlite3_finalize(stmt);
        snprintf(err_out, err_cap, "multi-statement sql is not allowed in this operation; use db.command or db.migrate");
        return false;
    }
    if (auth_mode == RF_AUTH_READONLY && !sqlite3_stmt_readonly(stmt)) {
        sqlite3_finalize(stmt);
        snprintf(err_out, err_cap, "authorizer_denied: write statement rejected on read-only operation");
        return false;
    }
    *out_stmt = stmt;
    return true;
}

static bool acquire_prepared_stmt(sqlite3 *db, rf_stmt_cache *cache, const char *sql,
                                  rf_auth_mode auth_mode, rf_prepared_stmt *out,
                                  char *err_out, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    out->slot = -1;

    if (!sql || sql[0] == '\0') {
        snprintf(err_out, err_cap, "sql must be a non-empty string");
        return false;
    }

    size_t sql_len = strlen(sql);
    bool cacheable = (cache != NULL && g_stmt_cache_cap > 0 &&
                      auth_mode != RF_AUTH_MIGRATION &&
                      sql_len <= RF_STMT_CACHE_MAX_SQL_BYTES);
    uint64_t h = 0;
    bool key_already_in_use = false;

    if (cacheable) {
        if (!cache->entries) {
            cache->entries = (rf_stmt_cache_entry *)calloc((size_t)g_stmt_cache_cap, sizeof(rf_stmt_cache_entry));
            if (cache->entries) {
                cache->cap = g_stmt_cache_cap;
                cache->count = 0;
            }
        }
        if (cache->entries && cache->cap > 0) {
            stmt_cache_sync_schema(db, cache);
            h = hash_sql_fnv1a(sql, sql_len);
            for (int i = 0; i < cache->cap; i++) {
                rf_stmt_cache_entry *e = &cache->entries[i];
                if (e->stmt && e->auth_mode == (int)auth_mode &&
                    e->sql_hash == h && e->sql_len == sql_len &&
                    memcmp(e->sql, sql, sql_len) == 0) {
                    if (!e->in_use) {
                        sqlite3_reset(e->stmt);
                        sqlite3_clear_bindings(e->stmt);
                        e->in_use = true;
                        e->last_used_seq = ++cache->lru_clock;
                        uv_mutex_lock(&g_cache_stats_mu);
                        g_stmt_cache_hits++;
                        uv_mutex_unlock(&g_cache_stats_mu);
                        out->stmt = e->stmt;
                        out->cache = cache;
                        out->slot = i;
                        return true;
                    }
                    key_already_in_use = true;
                    break;
                }
            }
        }
    }

    sqlite3_stmt *stmt = NULL;
    if (!prepare_single_stmt(db, sql, &stmt, auth_mode, cacheable && !key_already_in_use, err_out, err_cap)) {
        return false;
    }

    if (cacheable && !key_already_in_use && cache->entries && cache->cap > 0) {
        int target = -1;
        bool evicted = false;
        for (int i = 0; i < cache->cap; i++) {
            if (!cache->entries[i].stmt) {
                target = i;
                break;
            }
        }
        if (target < 0) {
            uint64_t oldest_seq = UINT64_MAX;
            for (int i = 0; i < cache->cap; i++) {
                if (cache->entries[i].stmt && !cache->entries[i].in_use &&
                    cache->entries[i].last_used_seq <= oldest_seq) {
                    oldest_seq = cache->entries[i].last_used_seq;
                    target = i;
                }
            }
            if (target >= 0) {
                sqlite3_finalize(cache->entries[target].stmt);
                free(cache->entries[target].sql);
                memset(&cache->entries[target], 0, sizeof(cache->entries[target]));
                cache->count--;
                evicted = true;
            }
        }
        if (target >= 0) {
            char *sql_copy = (char *)malloc(sql_len + 1);
            if (sql_copy) {
                memcpy(sql_copy, sql, sql_len + 1);
                rf_stmt_cache_entry *e = &cache->entries[target];
                e->stmt = stmt;
                e->sql = sql_copy;
                e->sql_len = sql_len;
                e->sql_hash = h;
                e->auth_mode = (int)auth_mode;
                e->last_used_seq = ++cache->lru_clock;
                e->in_use = true;
                cache->count++;

                uv_mutex_lock(&g_cache_stats_mu);
                g_stmt_cache_misses++;
                if (evicted) g_stmt_cache_evictions++;
                else g_stmt_cache_entries++;
                uv_mutex_unlock(&g_cache_stats_mu);

                out->stmt = stmt;
                out->cache = cache;
                out->slot = target;
                return true;
            }
            if (evicted) {
                uv_mutex_lock(&g_cache_stats_mu);
                g_stmt_cache_evictions++;
                if (g_stmt_cache_entries > 0) g_stmt_cache_entries--;
                uv_mutex_unlock(&g_cache_stats_mu);
            }
        }
    }

    uv_mutex_lock(&g_cache_stats_mu);
    g_stmt_cache_misses++;
    uv_mutex_unlock(&g_cache_stats_mu);

    out->stmt = stmt;
    out->cache = NULL;
    out->slot = -1;
    return true;
}

static void release_prepared_stmt(rf_prepared_stmt *ps, bool discard) {
    if (!ps || !ps->stmt) return;
    if (!ps->cache || ps->slot < 0) {
        sqlite3_finalize(ps->stmt);
        ps->stmt = NULL;
        ps->cache = NULL;
        ps->slot = -1;
        return;
    }

    rf_stmt_cache *cache = ps->cache;
    int slot = ps->slot;
    rf_stmt_cache_entry *e = &cache->entries[slot];

    int rrc = sqlite3_reset(ps->stmt);
    sqlite3_clear_bindings(ps->stmt);

    if (discard || rrc == SQLITE_SCHEMA || rrc == SQLITE_IOERR ||
        rrc == SQLITE_CORRUPT || rrc == SQLITE_NOTADB) {
        sqlite3_finalize(e->stmt);
        free(e->sql);
        memset(e, 0, sizeof(*e));
        if (cache->count > 0) cache->count--;
        uv_mutex_lock(&g_cache_stats_mu);
        if (g_stmt_cache_entries > 0) g_stmt_cache_entries--;
        uv_mutex_unlock(&g_cache_stats_mu);
    } else {
        e->in_use = false;
    }

    ps->stmt = NULL;
    ps->cache = NULL;
    ps->slot = -1;
}

static bool bind_json_value(sqlite3_stmt *stmt, int idx, const rf_json *v, char *err_out, size_t err_cap) {
    int rc = SQLITE_OK;
    if (!v || v->type == RF_JSON_NULL) {
        rc = sqlite3_bind_null(stmt, idx);
    } else if (v->type == RF_JSON_BOOL) {
        rc = sqlite3_bind_int64(stmt, idx, v->u.bool_val ? 1 : 0);
    } else if (v->type == RF_JSON_INT) {
        rc = sqlite3_bind_int64(stmt, idx, v->u.int_val);
    } else if (v->type == RF_JSON_DOUBLE) {
        rc = sqlite3_bind_double(stmt, idx, v->u.double_val);
    } else if (v->type == RF_JSON_STRING) {
        rc = sqlite3_bind_text(stmt, idx, v->u.s.str, (int)v->u.s.len, SQLITE_TRANSIENT);
    } else if (v->type == RF_JSON_OBJECT) {
        const rf_json *tag = json_obj_get(v, "$type");
        const rf_json *roc_blob_hex = json_obj_get(v, "blob_hex");
        if (tag && tag->type == RF_JSON_STRING) {
            const char *t = tag->u.s.str;
            if (strcmp(t, "null") == 0) {
                rc = sqlite3_bind_null(stmt, idx);
            } else if (strcmp(t, "int") == 0) {
                const rf_json *iv = json_obj_get(v, "value");
                if (!iv || iv->type != RF_JSON_INT) {
                    snprintf(err_out, err_cap, "param %d: $type=int requires integer 'value'", idx);
                    return false;
                }
                rc = sqlite3_bind_int64(stmt, idx, iv->u.int_val);
            } else if (strcmp(t, "real") == 0) {
                const rf_json *dv = json_obj_get(v, "value");
                if (!dv || (dv->type != RF_JSON_DOUBLE && dv->type != RF_JSON_INT)) {
                    snprintf(err_out, err_cap, "param %d: $type=real requires numeric 'value'", idx);
                    return false;
                }
                double d = (dv->type == RF_JSON_INT) ? (double)dv->u.int_val : dv->u.double_val;
                rc = sqlite3_bind_double(stmt, idx, d);
            } else if (strcmp(t, "text") == 0) {
                const rf_json *sv = json_obj_get(v, "value");
                if (!sv || sv->type != RF_JSON_STRING) {
                    snprintf(err_out, err_cap, "param %d: $type=text requires string 'value'", idx);
                    return false;
                }
                rc = sqlite3_bind_text(stmt, idx, sv->u.s.str, (int)sv->u.s.len, SQLITE_TRANSIENT);
            } else if (strcmp(t, "blob") == 0) {
                const rf_json *hx = json_obj_get(v, "hex");
                const rf_json *b64 = json_obj_get(v, "base64");
                uint8_t *raw = NULL;
                size_t raw_len = 0;
                if (hx && hx->type == RF_JSON_STRING) {
                    if (!hex_decode(hx->u.s.str, hx->u.s.len, &raw, &raw_len)) {
                        snprintf(err_out, err_cap, "param %d: invalid hex in blob parameter", idx);
                        return false;
                    }
                } else if (b64 && b64->type == RF_JSON_STRING) {
                    if (!base64_decode(b64->u.s.str, b64->u.s.len, &raw, &raw_len)) {
                        snprintf(err_out, err_cap, "param %d: invalid base64 in blob parameter", idx);
                        return false;
                    }
                } else {
                    snprintf(err_out, err_cap, "param %d: $type=blob requires 'hex' or 'base64' string", idx);
                    return false;
                }
                rc = sqlite3_bind_blob(stmt, idx, raw, (int)raw_len, SQLITE_TRANSIENT);
                free(raw);
            } else if (strcmp(t, "json") == 0) {
                const rf_json *jv = json_obj_get(v, "value");
                if (!jv) {
                    snprintf(err_out, err_cap, "param %d: $type=json requires 'value'", idx);
                    return false;
                }
                if (jv->type == RF_JSON_STRING) {
                    char perr[128];
                    rf_json *chk = json_parse(jv->u.s.str, perr, sizeof(perr));
                    if (!chk) {
                        snprintf(err_out, err_cap, "param %d: invalid json string: %s", idx, perr);
                        return false;
                    }
                    json_free(chk);
                    rc = sqlite3_bind_text(stmt, idx, jv->u.s.str, (int)jv->u.s.len, SQLITE_TRANSIENT);
                } else {
                    rf_buf jb;
                    buf_init(&jb);
                    json_serialize(jv, &jb);
                    if (jb.oom) {
                        buf_free(&jb);
                        snprintf(err_out, err_cap, "out of memory binding json parameter");
                        return false;
                    }
                    rc = sqlite3_bind_text(stmt, idx, jb.data, (int)jb.len, SQLITE_TRANSIENT);
                    buf_free(&jb);
                }
            } else {
                snprintf(err_out, err_cap, "param %d: unknown $type '%s'", idx, t);
                return false;
            }
        } else if (roc_blob_hex && roc_blob_hex->type == RF_JSON_STRING && v->u.obj.count == 1) {
            uint8_t *raw = NULL;
            size_t raw_len = 0;
            if (!hex_decode(roc_blob_hex->u.s.str, roc_blob_hex->u.s.len, &raw, &raw_len)) {
                snprintf(err_out, err_cap, "param %d: invalid hex in blob_hex parameter", idx);
                return false;
            }
            rc = sqlite3_bind_blob(stmt, idx, raw, (int)raw_len, SQLITE_TRANSIENT);
            free(raw);
        } else {
            rf_buf jb;
            buf_init(&jb);
            json_serialize(v, &jb);
            if (jb.oom) {
                buf_free(&jb);
                snprintf(err_out, err_cap, "out of memory binding json object");
                return false;
            }
            rc = sqlite3_bind_text(stmt, idx, jb.data, (int)jb.len, SQLITE_TRANSIENT);
            buf_free(&jb);
        }
    } else if (v->type == RF_JSON_ARRAY) {
        rf_buf jb;
        buf_init(&jb);
        json_serialize(v, &jb);
        if (jb.oom) {
            buf_free(&jb);
            snprintf(err_out, err_cap, "out of memory binding json array");
            return false;
        }
        rc = sqlite3_bind_text(stmt, idx, jb.data, (int)jb.len, SQLITE_TRANSIENT);
        buf_free(&jb);
    }

    if (rc != SQLITE_OK) {
        snprintf(err_out, err_cap, "failed to bind parameter %d: %s", idx, sqlite3_errstr(rc));
        return false;
    }
    return true;
}

static int find_named_param_index(sqlite3_stmt *stmt, const char *key, size_t key_len) {
    if (key_len == 0 || key_len > 250) return 0;
    int idx = sqlite3_bind_parameter_index(stmt, key);
    if (idx > 0) return idx;
    char prefixed[256];
    const char prefixes[3] = { ':', '@', '$' };
    for (int i = 0; i < 3; i++) {
        prefixed[0] = prefixes[i];
        memcpy(prefixed + 1, key, key_len);
        prefixed[1 + key_len] = '\0';
        idx = sqlite3_bind_parameter_index(stmt, prefixed);
        if (idx > 0) return idx;
    }
    return 0;
}

static bool bind_params(sqlite3_stmt *stmt, const rf_json *params, char *err_out, size_t err_cap) {
    int expected = sqlite3_bind_parameter_count(stmt);
    if (!params || params->type == RF_JSON_NULL) {
        if (expected > 0) {
            snprintf(err_out, err_cap, "statement requires %d parameter(s), but none were provided", expected);
            return false;
        }
        return true;
    }

    if (params->type == RF_JSON_ARRAY) {
        if ((int)params->u.arr.count != expected) {
            snprintf(err_out, err_cap, "positional parameter count mismatch: expected %d, got %zu",
                     expected, params->u.arr.count);
            return false;
        }
        for (int i = 0; i < expected; i++) {
            if (!bind_json_value(stmt, i + 1, params->u.arr.items[i], err_out, err_cap)) {
                return false;
            }
        }
        return true;
    }

    if (params->type == RF_JSON_OBJECT) {
        bool *bound = NULL;
        if (expected > 0) {
            bound = (bool *)calloc((size_t)expected + 1, sizeof(bool));
            if (!bound) {
                snprintf(err_out, err_cap, "out of memory");
                return false;
            }
        }
        for (size_t i = 0; i < params->u.obj.count; i++) {
            const rf_json_kv *kv = &params->u.obj.entries[i];
            int idx = find_named_param_index(stmt, kv->key, kv->key_len);
            if (idx <= 0) {
                free(bound);
                snprintf(err_out, err_cap, "unknown named parameter '%s'", kv->key);
                return false;
            }
            if (!bind_json_value(stmt, idx, kv->val, err_out, err_cap)) {
                free(bound);
                return false;
            }
            if (bound && idx <= expected) bound[idx] = true;
        }
        for (int i = 1; i <= expected; i++) {
            const char *pname = sqlite3_bind_parameter_name(stmt, i);
            if (!bound || !bound[i]) {
                free(bound);
                snprintf(err_out, err_cap, "missing required parameter %d (%s)",
                         i, pname ? pname : "positional");
                return false;
            }
        }
        free(bound);
        return true;
    }

    snprintf(err_out, err_cap, "params must be a JSON array, object, or null");
    return false;
}

static void append_column_value(rf_buf *b, sqlite3_stmt *stmt, int col) {
    int type = sqlite3_column_type(stmt, col);
    switch (type) {
        case SQLITE_NULL:
            buf_append_cstr(b, "null");
            break;
        case SQLITE_INTEGER:
            buf_append_i64(b, sqlite3_column_int64(stmt, col));
            break;
        case SQLITE_FLOAT:
            buf_append_double(b, sqlite3_column_double(stmt, col));
            break;
        case SQLITE_TEXT: {
            const char *txt = (const char *)sqlite3_column_text(stmt, col);
            int nbytes = sqlite3_column_bytes(stmt, col);
            buf_append_json_str(b, txt ? txt : "", nbytes > 0 ? (size_t)nbytes : 0);
            break;
        }
        case SQLITE_BLOB: {
            const uint8_t *raw = (const uint8_t *)sqlite3_column_blob(stmt, col);
            int nbytes = sqlite3_column_bytes(stmt, col);
            size_t len = nbytes > 0 ? (size_t)nbytes : 0;
            if (b->max_bytes > 0 && (len * 4 + 48) > b->max_bytes - (b->len < b->max_bytes ? b->len : b->max_bytes)) {
                b->limit_exceeded = true;
                return;
            }
            char *hex = (char *)malloc(len * 2 + 1);
            if (!hex) {
                b->oom = true;
                return;
            }
            if (len > 0 && raw) bytes_to_hex(raw, len, hex);
            else hex[0] = '\0';
            buf_append_cstr(b, "{\"$type\":\"blob\",\"hex\":");
            buf_append_json_str(b, hex, len * 2);
            buf_append_cstr(b, ",\"blob_hex\":");
            buf_append_json_str(b, hex, len * 2);
            buf_append_char(b, '}');
            free(hex);
            break;
        }
        default:
            buf_append_cstr(b, "null");
            break;
    }
}

static void append_columns_array(rf_buf *b, sqlite3_stmt *stmt) {
    int ncols = sqlite3_column_count(stmt);
    buf_append_char(b, '[');
    for (int i = 0; i < ncols; i++) {
        if (i > 0) buf_append_char(b, ',');
        const char *name = sqlite3_column_name(stmt, i);
        buf_append_json_cstr(b, name ? name : "");
    }
    buf_append_char(b, ']');
}

static void append_row(rf_buf *b, sqlite3_stmt *stmt, bool array_format) {
    int ncols = sqlite3_column_count(stmt);
    if (array_format) {
        buf_append_char(b, '[');
        for (int i = 0; i < ncols; i++) {
            if (i > 0) buf_append_char(b, ',');
            append_column_value(b, stmt, i);
            if (b->oom || b->limit_exceeded) return;
        }
        buf_append_char(b, ']');
    } else {
        buf_append_char(b, '{');
        for (int i = 0; i < ncols; i++) {
            if (i > 0) buf_append_char(b, ',');
            const char *name = sqlite3_column_name(stmt, i);
            buf_append_json_cstr(b, name ? name : "");
            buf_append_char(b, ':');
            append_column_value(b, stmt, i);
            if (b->oom || b->limit_exceeded) return;
        }
        buf_append_char(b, '}');
    }
}

/* ============================================================================
 * Event Helper: Insert into _rf_events & Format Event JSON
 * ============================================================================ */

static void append_stored_event_json(rf_buf *b, int64_t revision, const char *epoch,
                                     const char *stream, const char *event_type,
                                     const char *entity_id, const char *payload_json,
                                     const char *created_at) {
    buf_append_cstr(b, "{\"revision\":");
    buf_append_i64(b, revision);
    buf_append_cstr(b, ",\"epoch\":");
    buf_append_json_cstr(b, epoch);
    buf_append_cstr(b, ",\"stream\":");
    buf_append_json_cstr(b, stream);
    buf_append_cstr(b, ",\"type\":");
    buf_append_json_cstr(b, event_type);
    buf_append_cstr(b, ",\"entity_id\":");
    if (entity_id) buf_append_json_cstr(b, entity_id);
    else buf_append_cstr(b, "null");
    buf_append_cstr(b, ",\"payload\":");
    buf_append_cstr(b, (payload_json && payload_json[0]) ? payload_json : "null");
    buf_append_cstr(b, ",\"payload_json\":");
    buf_append_json_cstr(b, (payload_json && payload_json[0]) ? payload_json : "null");
    buf_append_cstr(b, ",\"created_at\":");
    buf_append_json_cstr(b, created_at);
    buf_append_char(b, '}');
}

static bool insert_event_in_tx(sqlite3 *db, const rf_json *ev,
                               const char *idem_scope, const char *idem_key,
                               rf_buf *events_json_out, bool *first_event,
                               int64_t *out_rev, char *err_out, size_t err_cap) {
    if (!ev || ev->type != RF_JSON_OBJECT) {
        snprintf(err_out, err_cap, "each event must be a JSON object");
        return false;
    }
    const char *stream = json_as_cstr(json_obj_get(ev, "stream"));
    const char *etype = json_as_cstr(json_obj_get(ev, "type"));
    if (!stream || stream[0] == '\0') {
        snprintf(err_out, err_cap, "event requires non-empty string 'stream'");
        return false;
    }
    if (!etype || etype[0] == '\0') {
        snprintf(err_out, err_cap, "event requires non-empty string 'type'");
        return false;
    }

    const rf_json *eid_node = json_obj_get(ev, "entity_id");
    const char *entity_id = NULL;
    if (eid_node && eid_node->type != RF_JSON_NULL) {
        if (eid_node->type != RF_JSON_STRING) {
            snprintf(err_out, err_cap, "event 'entity_id' must be a string or null");
            return false;
        }
        entity_id = eid_node->u.s.str;
    }

    rf_buf payload_buf;
    buf_init_capped(&payload_buf, g_max_result_bytes);
    const rf_json *payload_node = json_obj_get(ev, "payload");
    const rf_json *payload_str_node = json_obj_get(ev, "payload_json");
    if (payload_node) {
        json_serialize(payload_node, &payload_buf);
    } else if (payload_str_node) {
        if (payload_str_node->type != RF_JSON_STRING) {
            buf_free(&payload_buf);
            snprintf(err_out, err_cap, "event 'payload_json' must be a JSON-encoded string");
            return false;
        }
        char perr[128];
        rf_json *parsed = json_parse(payload_str_node->u.s.str, perr, sizeof(perr));
        if (!parsed) {
            buf_free(&payload_buf);
            snprintf(err_out, err_cap, "event 'payload_json' is not valid JSON: %s", perr);
            return false;
        }
        json_serialize(parsed, &payload_buf);
        json_free(parsed);
    } else {
        buf_append_cstr(&payload_buf, "{}");
    }

    if (payload_buf.limit_exceeded) {
        buf_free(&payload_buf);
        snprintf(err_out, err_cap, "result_bytes_limit: event payload exceeded maximum size of %zu bytes",
                 g_max_result_bytes);
        return false;
    }
    if (payload_buf.oom) {
        buf_free(&payload_buf);
        snprintf(err_out, err_cap, "out of memory serializing event payload");
        return false;
    }

    char now[32];
    format_utc_now(now);

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "INSERT INTO _rf_events "
        "(epoch, stream, event_type, entity_id, payload_json, idempotency_scope, idempotency_key, created_at) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        buf_free(&payload_buf);
        snprintf(err_out, err_cap, "failed to prepare event insert: %s", sqlite3_errmsg(db));
        return false;
    }

    sqlite3_bind_text(stmt, 1, g_epoch, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, stream, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, etype, -1, SQLITE_TRANSIENT);
    if (entity_id) sqlite3_bind_text(stmt, 4, entity_id, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 4);
    sqlite3_bind_text(stmt, 5, payload_buf.data, (int)payload_buf.len, SQLITE_TRANSIENT);
    if (idem_scope) sqlite3_bind_text(stmt, 6, idem_scope, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 6);
    if (idem_key) sqlite3_bind_text(stmt, 7, idem_key, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 7);
    sqlite3_bind_text(stmt, 8, now, -1, SQLITE_TRANSIENT);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        buf_free(&payload_buf);
        snprintf(err_out, err_cap, "failed to insert event: %s", sqlite3_errmsg(db));
        return false;
    }

    int64_t rev = sqlite3_last_insert_rowid(db);
    if (out_rev) *out_rev = rev;

    if (events_json_out) {
        if (!*first_event) buf_append_char(events_json_out, ',');
        *first_event = false;
        append_stored_event_json(events_json_out, rev, g_epoch, stream, etype,
                                 entity_id, payload_buf.data, now);
    }

    buf_free(&payload_buf);
    return true;
}

/* ============================================================================
 * Interactive Transaction Lease Checkout / Checkin Helpers
 * ============================================================================ */

typedef struct {
    sqlite3 *db;
    rf_stmt_cache *stmt_cache;
    bool holds_writer;
    bool is_write;
    int slot; /* -1 when holds_writer, >= 0 for pooled reader */
    uint64_t deadline_ns;
    uint64_t lease_ms;
} rf_tx_handle;

static bool checkout_tx_lease(const char *token, bool require_write,
                              rf_tx_handle *out, char *err_out, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    out->slot = -1;

    if (!token || token[0] == '\0') {
        snprintf(err_out, err_cap, "lease_invalid: missing transaction lease token");
        return false;
    }

    uint64_t cur_scope = 0;
    uint64_t cur_gen = 0;
    current_owner_identity(&cur_scope, &cur_gen);

    /* 1. Check writer / :memory: lease slot */
    uv_mutex_lock(&g_writer_mu);
    if (g_write_lease.active && ct_str_eq(g_write_lease.token, token)) {
        if (g_write_lease.owner_scope != cur_scope || g_write_lease.owner_generation != cur_gen) {
            uv_mutex_unlock(&g_writer_mu);
            snprintf(err_out, err_cap, "lease_ownership: transaction lease belongs to a different request or generation");
            return false;
        }
        if (g_write_lease.in_op) {
            uv_mutex_unlock(&g_writer_mu);
            snprintf(err_out, err_cap, "lease_conflict: transaction lease already has an operation in flight");
            return false;
        }
        uint64_t now = uv_hrtime();
        if (now >= g_write_lease.deadline_ns || g_write_lease.abort_requested) {
            bool was_to = g_write_lease.timed_out || (now >= g_write_lease.deadline_ns);
            sqlite3 *wdb = g_write_lease.db;
            if (was_to) record_expired_write_token_locked(g_write_lease.token);
            g_write_lease.in_op = true;
            g_write_lease.active = false;
            uv_mutex_unlock(&g_writer_mu);

            if (wdb) sqlite3_exec(wdb, "ROLLBACK;", NULL, NULL, NULL);

            uv_mutex_lock(&g_writer_mu);
            memset(&g_write_lease, 0, sizeof(g_write_lease));
            g_writer_busy = false;
            uv_cond_broadcast(&g_writer_cond);
            uv_mutex_unlock(&g_writer_mu);

            if (was_to) {
                snprintf(err_out, err_cap, "lease_timeout: transaction lease expired and was rolled back");
            } else {
                snprintf(err_out, err_cap, "lease_invalid: transaction lease was aborted and rolled back");
            }
            return false;
        }
        if (require_write && !g_write_lease.is_write) {
            uv_mutex_unlock(&g_writer_mu);
            snprintf(err_out, err_cap, "lease_readonly: write operation is not permitted on a read-only transaction lease");
            return false;
        }
        g_write_lease.in_op = true;
        out->db = g_write_lease.db;
        out->stmt_cache = &g_writer_stmt_cache;
        out->holds_writer = true;
        out->is_write = g_write_lease.is_write;
        out->slot = -1;
        out->deadline_ns = g_write_lease.deadline_ns;
        out->lease_ms = g_write_lease.lease_ms;
        uv_mutex_unlock(&g_writer_mu);
        return true;
    }
    if (is_expired_write_token_locked(token)) {
        uv_mutex_unlock(&g_writer_mu);
        snprintf(err_out, err_cap, "lease_timeout: transaction lease expired and was rolled back");
        return false;
    }
    uv_mutex_unlock(&g_writer_mu);

    /* 2. Check pooled read lease slots */
    uv_mutex_lock(&g_readers_mu);
    if (g_active_read_leases > 0) {
        for (int i = 0; i < RF_MAX_READERS_CAP; i++) {
            if (g_read_leases[i].active && ct_str_eq(g_read_leases[i].token, token)) {
                if (g_read_leases[i].owner_scope != cur_scope || g_read_leases[i].owner_generation != cur_gen) {
                    uv_mutex_unlock(&g_readers_mu);
                    snprintf(err_out, err_cap, "lease_ownership: transaction lease belongs to a different request or generation");
                    return false;
                }
                if (g_read_leases[i].in_op) {
                    uv_mutex_unlock(&g_readers_mu);
                    snprintf(err_out, err_cap, "lease_conflict: transaction lease already has an operation in flight");
                    return false;
                }
                uint64_t now = uv_hrtime();
                if (now >= g_read_leases[i].deadline_ns || g_read_leases[i].abort_requested) {
                    bool was_to = g_read_leases[i].timed_out || (now >= g_read_leases[i].deadline_ns);
                    sqlite3 *rdb = g_read_leases[i].db;
                    if (was_to) record_expired_read_token_locked(g_read_leases[i].token);
                    g_read_leases[i].in_op = true;
                    g_read_leases[i].active = false;
                    g_active_read_leases--;
                    uv_mutex_unlock(&g_readers_mu);

                    if (rdb) sqlite3_exec(rdb, "ROLLBACK;", NULL, NULL, NULL);

                    uv_mutex_lock(&g_readers_mu);
                    memset(&g_read_leases[i], 0, sizeof(g_read_leases[i]));
                    g_readers[i].in_use = false;
                    g_active_readers--;
                    uv_cond_broadcast(&g_readers_cond);
                    uv_mutex_unlock(&g_readers_mu);

                    if (was_to) {
                        snprintf(err_out, err_cap, "lease_timeout: transaction lease expired and was rolled back");
                    } else {
                        snprintf(err_out, err_cap, "lease_invalid: transaction lease was aborted and rolled back");
                    }
                    return false;
                }
                if (require_write) {
                    uv_mutex_unlock(&g_readers_mu);
                    snprintf(err_out, err_cap, "lease_readonly: write operation is not permitted on a read-only transaction lease");
                    return false;
                }
                g_read_leases[i].in_op = true;
                out->db = g_read_leases[i].db;
                out->stmt_cache = &g_readers[i].stmt_cache;
                out->holds_writer = false;
                out->is_write = false;
                out->slot = i;
                out->deadline_ns = g_read_leases[i].deadline_ns;
                out->lease_ms = g_read_leases[i].lease_ms;
                uv_mutex_unlock(&g_readers_mu);
                return true;
            }
        }
    }
    if (is_expired_read_token_locked(token)) {
        uv_mutex_unlock(&g_readers_mu);
        snprintf(err_out, err_cap, "lease_timeout: transaction lease expired and was rolled back");
        return false;
    }
    uv_mutex_unlock(&g_readers_mu);

    snprintf(err_out, err_cap, "lease_invalid: unknown or already closed transaction lease");
    return false;
}

/* Briefly borrow the current scope's own active lease for read-only db.info metadata. */
static bool checkout_scope_any_lease_for_info(rf_tx_handle *out) {
    memset(out, 0, sizeof(*out));
    out->slot = -1;

    uint64_t cur_scope = 0;
    uint64_t cur_gen = 0;
    current_owner_identity(&cur_scope, &cur_gen);

    uv_mutex_lock(&g_writer_mu);
    if (g_write_lease.active && !g_write_lease.in_op &&
        g_write_lease.owner_scope == cur_scope && g_write_lease.owner_generation == cur_gen &&
        uv_hrtime() < g_write_lease.deadline_ns && !g_write_lease.abort_requested) {
        g_write_lease.in_op = true;
        out->db = g_write_lease.db;
        out->stmt_cache = &g_writer_stmt_cache;
        out->holds_writer = true;
        out->is_write = g_write_lease.is_write;
        out->slot = -1;
        out->deadline_ns = g_write_lease.deadline_ns;
        out->lease_ms = g_write_lease.lease_ms;
        uv_mutex_unlock(&g_writer_mu);
        return true;
    }
    uv_mutex_unlock(&g_writer_mu);

    uv_mutex_lock(&g_readers_mu);
    if (g_active_read_leases > 0) {
        for (int i = 0; i < RF_MAX_READERS_CAP; i++) {
            if (g_read_leases[i].active && !g_read_leases[i].in_op &&
                g_read_leases[i].owner_scope == cur_scope && g_read_leases[i].owner_generation == cur_gen &&
                uv_hrtime() < g_read_leases[i].deadline_ns && !g_read_leases[i].abort_requested) {
                g_read_leases[i].in_op = true;
                out->db = g_read_leases[i].db;
                out->stmt_cache = &g_readers[i].stmt_cache;
                out->holds_writer = false;
                out->is_write = false;
                out->slot = i;
                out->deadline_ns = g_read_leases[i].deadline_ns;
                out->lease_ms = g_read_leases[i].lease_ms;
                uv_mutex_unlock(&g_readers_mu);
                return true;
            }
        }
    }
    uv_mutex_unlock(&g_readers_mu);
    return false;
}

/*
 * Check a lease back in after an in-transaction operation.
 * Returns true if the lease remains open and valid; returns false if the lease
 * was rolled back and released (due to force_rollback, timeout, or abort).
 */
static bool checkin_tx_lease(rf_tx_handle *h, bool mark_has_writes,
                             bool force_rollback, bool is_timeout,
                             bool *out_was_timeout) {
    if (out_was_timeout) *out_was_timeout = is_timeout;
    if (!h || !h->db) return false;

    if (h->holds_writer) {
        if (force_rollback) {
            sqlite3_exec(h->db, "ROLLBACK;", NULL, NULL, NULL);
            uv_mutex_lock(&g_writer_mu);
            bool was_to = is_timeout || g_write_lease.timed_out || (uv_hrtime() >= g_write_lease.deadline_ns);
            if (was_to) record_expired_write_token_locked(g_write_lease.token);
            memset(&g_write_lease, 0, sizeof(g_write_lease));
            g_writer_busy = false;
            uv_cond_broadcast(&g_writer_cond);
            uv_mutex_unlock(&g_writer_mu);
            if (out_was_timeout) *out_was_timeout = was_to;
            h->db = NULL;
            return false;
        }
        uv_mutex_lock(&g_writer_mu);
        uint64_t now = uv_hrtime();
        if (g_write_lease.abort_requested || now >= g_write_lease.deadline_ns) {
            bool was_to = g_write_lease.timed_out || (now >= g_write_lease.deadline_ns);
            sqlite3 *wdb = h->db;
            if (was_to) record_expired_write_token_locked(g_write_lease.token);
            g_write_lease.active = false;
            uv_mutex_unlock(&g_writer_mu);

            sqlite3_exec(wdb, "ROLLBACK;", NULL, NULL, NULL);

            uv_mutex_lock(&g_writer_mu);
            memset(&g_write_lease, 0, sizeof(g_write_lease));
            g_writer_busy = false;
            uv_cond_broadcast(&g_writer_cond);
            uv_mutex_unlock(&g_writer_mu);
            if (out_was_timeout) *out_was_timeout = was_to;
            h->db = NULL;
            return false;
        }
        if (mark_has_writes) g_write_lease.has_writes = true;
        g_write_lease.in_op = false;
        uv_cond_broadcast(&g_writer_cond);
        uv_mutex_unlock(&g_writer_mu);
        h->db = NULL;
        return true;
    }

    int slot = h->slot;
    if (force_rollback) {
        sqlite3_exec(h->db, "ROLLBACK;", NULL, NULL, NULL);
        uv_mutex_lock(&g_readers_mu);
        bool was_to = is_timeout || g_read_leases[slot].timed_out || (uv_hrtime() >= g_read_leases[slot].deadline_ns);
        if (was_to) record_expired_read_token_locked(g_read_leases[slot].token);
        if (g_read_leases[slot].active) {
            g_read_leases[slot].active = false;
            g_active_read_leases--;
        }
        memset(&g_read_leases[slot], 0, sizeof(g_read_leases[slot]));
        g_readers[slot].in_use = false;
        g_active_readers--;
        uv_cond_broadcast(&g_readers_cond);
        uv_mutex_unlock(&g_readers_mu);
        if (out_was_timeout) *out_was_timeout = was_to;
        h->db = NULL;
        return false;
    }
    uv_mutex_lock(&g_readers_mu);
    uint64_t now = uv_hrtime();
    if (g_read_leases[slot].abort_requested || now >= g_read_leases[slot].deadline_ns) {
        bool was_to = g_read_leases[slot].timed_out || (now >= g_read_leases[slot].deadline_ns);
        sqlite3 *rdb = h->db;
        if (was_to) record_expired_read_token_locked(g_read_leases[slot].token);
        if (g_read_leases[slot].active) {
            g_read_leases[slot].active = false;
            g_active_read_leases--;
        }
        uv_mutex_unlock(&g_readers_mu);

        sqlite3_exec(rdb, "ROLLBACK;", NULL, NULL, NULL);

        uv_mutex_lock(&g_readers_mu);
        memset(&g_read_leases[slot], 0, sizeof(g_read_leases[slot]));
        g_readers[slot].in_use = false;
        g_active_readers--;
        uv_cond_broadcast(&g_readers_cond);
        uv_mutex_unlock(&g_readers_mu);
        if (out_was_timeout) *out_was_timeout = was_to;
        h->db = NULL;
        return false;
    }
    g_read_leases[slot].in_op = false;
    uv_cond_broadcast(&g_readers_cond);
    uv_mutex_unlock(&g_readers_mu);
    h->db = NULL;
    return true;
}

static void release_tx_lease_after_finish(rf_tx_handle *h) {
    if (!h || !h->db) return;
    if (h->holds_writer) {
        uv_mutex_lock(&g_writer_mu);
        memset(&g_write_lease, 0, sizeof(g_write_lease));
        g_writer_busy = false;
        uv_cond_broadcast(&g_writer_cond);
        uv_mutex_unlock(&g_writer_mu);
    } else if (h->slot >= 0) {
        int slot = h->slot;
        uv_mutex_lock(&g_readers_mu);
        if (g_read_leases[slot].active) {
            g_read_leases[slot].active = false;
            g_active_read_leases--;
        }
        memset(&g_read_leases[slot], 0, sizeof(g_read_leases[slot]));
        g_readers[slot].in_use = false;
        g_active_readers--;
        uv_cond_broadcast(&g_readers_cond);
        uv_mutex_unlock(&g_readers_mu);
    }
    h->db = NULL;
    h->slot = -1;
}

/* ============================================================================
 * Operation Handlers
 * ============================================================================ */

static char *op_info(void) {
    reap_all_expired_idle_leases();

    char err[512];
    char epoch[64] = "";
    char jmode[32] = "unknown";
    int64_t head_rev = 0;
    int64_t min_rev = 1;
    int64_t schema_ver = 0;

    rf_tx_handle own_tx;
    if (checkout_scope_any_lease_for_info(&own_tx)) {
        if (!meta_get_str(own_tx.db, "db_epoch", epoch, sizeof(epoch))) {
            snprintf(epoch, sizeof(epoch), "%s", g_epoch);
        }
        head_rev = meta_get_i64(own_tx.db, "head_revision", 0);
        min_rev = meta_get_i64(own_tx.db, "min_retained_revision", 1);
        schema_ver = meta_get_i64(own_tx.db, "schema_version", 0);
        sqlite3_stmt *s = NULL;
        if (sqlite3_prepare_v2(own_tx.db, "PRAGMA journal_mode;", -1, &s, NULL) == SQLITE_OK) {
            if (sqlite3_step(s) == SQLITE_ROW) {
                const unsigned char *jm = sqlite3_column_text(s, 0);
                if (jm) snprintf(jmode, sizeof(jmode), "%s", (const char *)jm);
            }
            sqlite3_finalize(s);
        }
        checkin_tx_lease(&own_tx, false, false, false, NULL);
    } else {
        rf_read_lease lease;
        if (!acquire_reader(&lease, 0, err, sizeof(err))) {
            return make_error_json("%s", err);
        }

        if (exec_simple_sql(lease.db, "BEGIN;", err, sizeof(err))) {
            if (!meta_get_str(lease.db, "db_epoch", epoch, sizeof(epoch))) {
                snprintf(epoch, sizeof(epoch), "%s", g_epoch);
            }
            head_rev = meta_get_i64(lease.db, "head_revision", 0);
            min_rev = meta_get_i64(lease.db, "min_retained_revision", 1);
            schema_ver = meta_get_i64(lease.db, "schema_version", 0);
            sqlite3_stmt *s = NULL;
            if (sqlite3_prepare_v2(lease.db, "PRAGMA journal_mode;", -1, &s, NULL) == SQLITE_OK) {
                if (sqlite3_step(s) == SQLITE_ROW) {
                    const unsigned char *jm = sqlite3_column_text(s, 0);
                    if (jm) snprintf(jmode, sizeof(jmode), "%s", (const char *)jm);
                }
                sqlite3_finalize(s);
            }
            sqlite3_exec(lease.db, "COMMIT;", NULL, NULL, NULL);
        }

        release_reader(&lease);
    }

    char path_copy[RF_PATH_MAX];
    snprintf(path_copy, sizeof(path_copy), "%s", g_db_path);

    uv_mutex_lock(&g_writer_mu);
    bool w_busy = g_writer_busy;
    int w_waiters = g_writer_waiters;
    int max_ww = g_max_write_waiters;
    uint64_t w_wait_ms = g_write_wait_ms;
    bool active_w_lease = g_write_lease.active && g_write_lease.is_write;
    int mem_r_lease = (g_write_lease.active && !g_write_lease.is_write) ? 1 : 0;
    uv_mutex_unlock(&g_writer_mu);

    uv_mutex_lock(&g_readers_mu);
    int max_r = g_max_readers;
    int open_r = g_open_readers;
    int active_r = g_active_readers;
    int r_waiters = g_reader_waiters;
    int max_rw = g_max_read_waiters;
    uint64_t r_wait_ms = g_read_wait_ms;
    int active_r_leases = g_active_read_leases + mem_r_lease;
    uv_mutex_unlock(&g_readers_mu);

    uv_mutex_lock(&g_cache_stats_mu);
    int sc_cap = g_stmt_cache_cap;
    int64_t sc_entries = g_stmt_cache_entries;
    uint64_t sc_hits = g_stmt_cache_hits;
    uint64_t sc_misses = g_stmt_cache_misses;
    uint64_t sc_evictions = g_stmt_cache_evictions;
    uint64_t sc_invalidations = g_stmt_cache_invalidations;
    uv_mutex_unlock(&g_cache_stats_mu);

    rf_buf b;
    buf_init(&b);
    buf_append_cstr(&b, "{\"path\":");
    buf_append_json_cstr(&b, path_copy);
    buf_append_cstr(&b, ",\"sqlite_version\":");
    buf_append_json_cstr(&b, sqlite3_libversion());
    buf_append_cstr(&b, ",\"journal_mode\":");
    buf_append_json_cstr(&b, jmode);
    buf_append_cstr(&b, ",\"epoch\":");
    buf_append_json_cstr(&b, epoch);
    buf_append_cstr(&b, ",\"head_revision\":");
    buf_append_i64(&b, head_rev);
    buf_append_cstr(&b, ",\"min_available_revision\":");
    buf_append_i64(&b, min_rev);
    buf_append_cstr(&b, ",\"schema_version\":");
    buf_append_i64(&b, schema_ver);
    buf_append_cstr(&b, ",\"max_readers\":");
    buf_append_i64(&b, max_r);
    buf_append_cstr(&b, ",\"open_readers\":");
    buf_append_i64(&b, open_r);
    buf_append_cstr(&b, ",\"active_readers\":");
    buf_append_i64(&b, active_r);
    buf_append_cstr(&b, ",\"reader_waiters\":");
    buf_append_i64(&b, r_waiters);
    buf_append_cstr(&b, ",\"max_read_waiters\":");
    buf_append_i64(&b, max_rw);
    buf_append_cstr(&b, ",\"read_wait_ms\":");
    buf_append_u64(&b, r_wait_ms);
    buf_append_cstr(&b, ",\"writer_busy\":");
    buf_append_cstr(&b, w_busy ? "true" : "false");
    buf_append_cstr(&b, ",\"writer_waiters\":");
    buf_append_i64(&b, w_waiters);
    buf_append_cstr(&b, ",\"max_write_waiters\":");
    buf_append_i64(&b, max_ww);
    buf_append_cstr(&b, ",\"write_wait_ms\":");
    buf_append_u64(&b, w_wait_ms);
    buf_append_cstr(&b, ",\"max_lease_ms\":");
    buf_append_u64(&b, g_max_lease_ms);
    buf_append_cstr(&b, ",\"active_write_lease\":");
    buf_append_cstr(&b, active_w_lease ? "true" : "false");
    buf_append_cstr(&b, ",\"active_read_leases\":");
    buf_append_i64(&b, active_r_leases);
    buf_append_cstr(&b, ",\"stmt_cache_capacity\":");
    buf_append_i64(&b, sc_cap);
    buf_append_cstr(&b, ",\"stmt_cache_entries\":");
    buf_append_i64(&b, sc_entries);
    buf_append_cstr(&b, ",\"stmt_cache_hits\":");
    buf_append_u64(&b, sc_hits);
    buf_append_cstr(&b, ",\"stmt_cache_misses\":");
    buf_append_u64(&b, sc_misses);
    buf_append_cstr(&b, ",\"stmt_cache_evictions\":");
    buf_append_u64(&b, sc_evictions);
    buf_append_cstr(&b, ",\"stmt_cache_invalidations\":");
    buf_append_u64(&b, sc_invalidations);
    buf_append_cstr(&b, ",\"max_stmt_ms\":");
    buf_append_u64(&b, g_max_stmt_ms);
    buf_append_cstr(&b, ",\"max_rows\":");
    buf_append_i64(&b, g_max_rows);
    buf_append_cstr(&b, ",\"max_result_bytes\":");
    buf_append_u64(&b, (uint64_t)g_max_result_bytes);
    buf_append_char(&b, '}');

    char *res = make_ok_wrap(&b);
    buf_free(&b);
    return res;
}

static char *op_cursor(void) {
    char err[512];
    rf_read_lease lease;
    if (!acquire_reader(&lease, 0, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    if (!exec_simple_sql(lease.db, "BEGIN;", err, sizeof(err))) {
        release_reader(&lease);
        return make_error_json("failed to start read snapshot: %s", err);
    }

    char epoch[64] = "";
    if (!meta_get_str(lease.db, "db_epoch", epoch, sizeof(epoch))) {
        snprintf(epoch, sizeof(epoch), "%s", g_epoch);
    }
    int64_t head_rev = meta_get_i64(lease.db, "head_revision", 0);
    int64_t min_rev = meta_get_i64(lease.db, "min_retained_revision", 1);

    sqlite3_exec(lease.db, "COMMIT;", NULL, NULL, NULL);
    release_reader(&lease);

    rf_buf b;
    buf_init(&b);
    buf_append_cstr(&b, "{\"epoch\":");
    buf_append_json_cstr(&b, epoch);
    buf_append_cstr(&b, ",\"revision\":");
    buf_append_i64(&b, head_rev);
    buf_append_cstr(&b, ",\"min_available_revision\":");
    buf_append_i64(&b, min_rev);
    buf_append_char(&b, '}');

    char *res = make_ok_wrap(&b);
    buf_free(&b);
    return res;
}

static char *op_query(const rf_json *req, bool single_row) {
    const char *sql = json_as_cstr(json_obj_get(req, "sql"));
    if (!sql) {
        return make_error_json("query requires string field 'sql'");
    }
    const rf_json *params = json_obj_get(req, "params");
    bool array_format = false;
    const char *rfmt = json_as_cstr(json_obj_get(req, "row_format"));
    if (rfmt) {
        if (strcmp(rfmt, "array") == 0) array_format = true;
        else if (strcmp(rfmt, "object") != 0) {
            return make_error_json("invalid row_format '%s': expected 'object' or 'array'", rfmt);
        }
    }

    char err[512];
    rf_req_limits lim;
    if (!parse_request_limits(req, &lim, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    rf_read_lease lease;
    if (!acquire_reader(&lease, lim.timeout_ms, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    if (!exec_simple_sql(lease.db, "BEGIN;", err, sizeof(err))) {
        release_reader(&lease);
        return make_error_json("failed to begin read snapshot: %s", err);
    }

    rf_prepared_stmt ps;
    if (!acquire_prepared_stmt(lease.db, lease.stmt_cache, sql, RF_AUTH_READONLY, &ps, err, sizeof(err))) {
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        return make_error_json("%s", err);
    }
    sqlite3_stmt *stmt = ps.stmt;
    if (!bind_params(stmt, params, err, sizeof(err))) {
        release_prepared_stmt(&ps, false);
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        return make_error_json("%s", err);
    }

    rf_buf cols_buf, rows_buf;
    buf_init_capped(&cols_buf, lim.max_bytes);
    buf_init_capped(&rows_buf, lim.max_bytes);
    append_columns_array(&cols_buf, stmt);

    rf_progress_guard guard;
    stmt_guard_start(lease.db, &guard, uv_hrtime() + lim.timeout_ms * 1000000ULL);

    int64_t row_count = 0;
    bool rows_exceeded = false;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (single_row) {
            if (row_count == 1) {
                stmt_guard_stop(lease.db);
                release_prepared_stmt(&ps, false);
                sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
                release_reader(&lease);
                buf_free(&cols_buf);
                buf_free(&rows_buf);
                return make_error_json("query_one returned more than one row");
            }
            append_row(&rows_buf, stmt, array_format);
            row_count++;
        } else {
            if (row_count >= lim.max_rows) {
                rows_exceeded = true;
                break;
            }
            if (row_count > 0) buf_append_char(&rows_buf, ',');
            append_row(&rows_buf, stmt, array_format);
            row_count++;
        }
        if (rows_buf.oom || rows_buf.limit_exceeded) break;
    }

    stmt_guard_stop(lease.db);

    if (guard.timed_out) {
        release_prepared_stmt(&ps, true);
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("statement_timeout: statement exceeded duration limit of %" PRIu64 " ms",
                               lim.timeout_ms);
    }
    if (rows_exceeded) {
        release_prepared_stmt(&ps, false);
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("result_rows_limit: query exceeded maximum of %" PRId64 " row(s)",
                               lim.max_rows);
    }
    if (cols_buf.limit_exceeded || rows_buf.limit_exceeded) {
        release_prepared_stmt(&ps, false);
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("result_bytes_limit: query result exceeded maximum size of %zu bytes",
                               lim.max_bytes);
    }
    if (rc != SQLITE_DONE && !rows_buf.oom) {
        snprintf(err, sizeof(err), "query execution failed: %s", sqlite3_errmsg(lease.db));
        release_prepared_stmt(&ps, rc == SQLITE_SCHEMA || rc == SQLITE_IOERR || rc == SQLITE_CORRUPT || rc == SQLITE_INTERRUPT);
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("%s", err);
    }
    release_prepared_stmt(&ps, false);

    char epoch[64] = "";
    if (!meta_get_str(lease.db, "db_epoch", epoch, sizeof(epoch))) {
        snprintf(epoch, sizeof(epoch), "%s", g_epoch);
    }
    int64_t head_rev = meta_get_i64(lease.db, "head_revision", 0);

    sqlite3_exec(lease.db, "COMMIT;", NULL, NULL, NULL);
    release_reader(&lease);

    rf_buf out;
    buf_init_capped(&out, lim.max_bytes);
    if (single_row) {
        buf_append_cstr(&out, "{\"columns\":");
        if (cols_buf.data) buf_append_mem(&out, cols_buf.data, cols_buf.len);
        buf_append_cstr(&out, ",\"found\":");
        buf_append_cstr(&out, row_count == 1 ? "true" : "false");
        buf_append_cstr(&out, ",\"row\":");
        if (row_count == 1 && rows_buf.data) buf_append_mem(&out, rows_buf.data, rows_buf.len);
        else buf_append_cstr(&out, "null");
        buf_append_cstr(&out, ",\"cursor\":{\"epoch\":");
        buf_append_json_cstr(&out, epoch);
        buf_append_cstr(&out, ",\"revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, "}}");
    } else {
        buf_append_cstr(&out, "{\"columns\":");
        if (cols_buf.data) buf_append_mem(&out, cols_buf.data, cols_buf.len);
        buf_append_cstr(&out, ",\"rows\":[");
        if (rows_buf.data && rows_buf.len > 0) buf_append_mem(&out, rows_buf.data, rows_buf.len);
        buf_append_cstr(&out, "],\"row_count\":");
        buf_append_i64(&out, row_count);
        buf_append_cstr(&out, ",\"cursor\":{\"epoch\":");
        buf_append_json_cstr(&out, epoch);
        buf_append_cstr(&out, ",\"revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, "}}");
    }

    if (cols_buf.oom || rows_buf.oom) out.oom = true;
    buf_free(&cols_buf);
    buf_free(&rows_buf);

    char *res = make_ok_wrap_capped(&out, lim.max_bytes);
    buf_free(&out);
    return res;
}

static char *op_exec(const rf_json *req) {
    const char *sql = json_as_cstr(json_obj_get(req, "sql"));
    if (!sql) {
        return make_error_json("exec requires string field 'sql'");
    }
    const rf_json *params = json_obj_get(req, "params");
    const rf_json *ev = json_obj_get(req, "event");

    char err[512];
    rf_req_limits lim;
    if (!parse_request_limits(req, &lim, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    if (!acquire_writer(lim.timeout_ms, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    if (!exec_simple_sql(g_writer, "BEGIN IMMEDIATE;", err, sizeof(err))) {
        release_writer();
        return make_error_json("failed to begin transaction: %s", err);
    }

    rf_prepared_stmt ps;
    if (!acquire_prepared_stmt(g_writer, &g_writer_stmt_cache, sql, RF_AUTH_DML_COMMAND, &ps, err, sizeof(err))) {
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        return make_error_json("%s", err);
    }
    sqlite3_stmt *stmt = ps.stmt;
    if (!bind_params(stmt, params, err, sizeof(err))) {
        release_prepared_stmt(&ps, false);
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        return make_error_json("%s", err);
    }

    rf_buf cols_buf, rows_buf;
    buf_init_capped(&cols_buf, lim.max_bytes);
    buf_init_capped(&rows_buf, lim.max_bytes);
    append_columns_array(&cols_buf, stmt);

    rf_progress_guard guard;
    stmt_guard_start(g_writer, &guard, uv_hrtime() + lim.timeout_ms * 1000000ULL);

    int64_t row_count = 0;
    bool rows_exceeded = false;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (row_count >= lim.max_rows) {
            rows_exceeded = true;
            break;
        }
        if (row_count > 0) buf_append_char(&rows_buf, ',');
        append_row(&rows_buf, stmt, false);
        row_count++;
        if (rows_buf.oom || rows_buf.limit_exceeded) break;
    }

    stmt_guard_stop(g_writer);

    if (guard.timed_out) {
        release_prepared_stmt(&ps, true);
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("statement_timeout: statement exceeded duration limit of %" PRIu64 " ms",
                               lim.timeout_ms);
    }
    if (rows_exceeded) {
        release_prepared_stmt(&ps, false);
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("result_rows_limit: exec RETURNING exceeded maximum of %" PRId64 " row(s)",
                               lim.max_rows);
    }
    if (cols_buf.limit_exceeded || rows_buf.limit_exceeded) {
        release_prepared_stmt(&ps, false);
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("result_bytes_limit: exec result exceeded maximum size of %zu bytes",
                               lim.max_bytes);
    }
    if (rc != SQLITE_DONE && !rows_buf.oom) {
        snprintf(err, sizeof(err), "exec failed: %s", sqlite3_errmsg(g_writer));
        release_prepared_stmt(&ps, rc == SQLITE_SCHEMA || rc == SQLITE_IOERR || rc == SQLITE_CORRUPT || rc == SQLITE_INTERRUPT);
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("%s", err);
    }
    release_prepared_stmt(&ps, false);

    int64_t changes = (int64_t)sqlite3_changes(g_writer);
    int64_t last_rowid = sqlite3_last_insert_rowid(g_writer);
    int64_t head_rev = meta_get_i64(g_writer, "head_revision", 0);

    rf_buf ev_buf;
    buf_init_capped(&ev_buf, lim.max_bytes);
    bool first_ev = true;
    if (ev && ev->type != RF_JSON_NULL) {
        int64_t ev_rev = 0;
        if (!insert_event_in_tx(g_writer, ev, NULL, NULL, &ev_buf, &first_ev, &ev_rev, err, sizeof(err))) {
            sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
            release_writer();
            buf_free(&cols_buf);
            buf_free(&rows_buf);
            buf_free(&ev_buf);
            return make_error_json("%s", err);
        }
        if (ev_rev > head_rev) {
            head_rev = ev_rev;
            if (!meta_set_i64(g_writer, "head_revision", head_rev, err, sizeof(err))) {
                sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
                release_writer();
                buf_free(&cols_buf);
                buf_free(&rows_buf);
                buf_free(&ev_buf);
                return make_error_json("%s", err);
            }
        }
    }

    if (sqlite3_get_autocommit(g_writer) != 0) {
        release_writer();
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        buf_free(&ev_buf);
        return make_error_json("authorizer_denied: transaction ended unexpectedly before commit");
    }

    if (!exec_simple_sql(g_writer, "COMMIT;", err, sizeof(err))) {
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        buf_free(&ev_buf);
        return make_error_json("commit failed: %s", err);
    }

    char epoch_copy[RF_EPOCH_HEX_LEN + 1];
    snprintf(epoch_copy, sizeof(epoch_copy), "%s", g_epoch);
    release_writer();

    rf_buf out;
    buf_init_capped(&out, lim.max_bytes);
    buf_append_cstr(&out, "{\"changes\":");
    buf_append_i64(&out, changes);
    buf_append_cstr(&out, ",\"last_insert_rowid\":");
    buf_append_i64(&out, last_rowid);
    buf_append_cstr(&out, ",\"columns\":");
    if (cols_buf.data) buf_append_mem(&out, cols_buf.data, cols_buf.len);
    buf_append_cstr(&out, ",\"rows\":[");
    if (rows_buf.data && rows_buf.len > 0) buf_append_mem(&out, rows_buf.data, rows_buf.len);
    buf_append_cstr(&out, "],\"revision\":");
    buf_append_i64(&out, head_rev);
    buf_append_cstr(&out, ",\"epoch\":");
    buf_append_json_cstr(&out, epoch_copy);
    buf_append_cstr(&out, ",\"events\":[");
    if (ev_buf.data && ev_buf.len > 0) buf_append_mem(&out, ev_buf.data, ev_buf.len);
    buf_append_cstr(&out, "]}");

    if (cols_buf.oom || rows_buf.oom || ev_buf.oom) out.oom = true;
    if (cols_buf.limit_exceeded || rows_buf.limit_exceeded || ev_buf.limit_exceeded) out.limit_exceeded = true;
    buf_free(&cols_buf);
    buf_free(&rows_buf);
    buf_free(&ev_buf);

    char *res = make_ok_wrap_capped(&out, lim.max_bytes);
    buf_free(&out);
    return res;
}

/*
 * Collision-resistant domain-separated SHA-256 over the semantic command request.
 * Uses typed, length-prefixed canonical hashing over sorted/deduplicated JSON ASTs.
 */
static bool compute_command_digest(const char *scope,
                                   const rf_json *statements, const rf_json *events,
                                   bool has_exp_rev, int64_t exp_rev,
                                   char out_hex[65]) {
    static const char DOMAIN_TAG[] = "rf-storage-idempotency-v1";
    rf_sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)DOMAIN_TAG, sizeof(DOMAIN_TAG)); /* includes NUL separator */

    size_t slen = scope ? strlen(scope) : 0;
    sha256_update_u8(&ctx, (uint8_t)'P');
    sha256_update_le64(&ctx, (uint64_t)slen);
    if (slen > 0) sha256_update(&ctx, (const uint8_t *)scope, slen);

    sha256_update_u8(&ctx, (uint8_t)'R');
    if (has_exp_rev) {
        sha256_update_u8(&ctx, 1u);
        sha256_update_le64(&ctx, (uint64_t)exp_rev);
    } else {
        sha256_update_u8(&ctx, 0u);
    }

    sha256_update_u8(&ctx, (uint8_t)'Q');
    if (!sha256_hash_canonical_json(&ctx, statements)) return false;

    sha256_update_u8(&ctx, (uint8_t)'E');
    if (events && events->type == RF_JSON_ARRAY) {
        if (!sha256_hash_canonical_json(&ctx, events)) return false;
    } else {
        /* Empty array tag matches omitted/null events deterministically */
        sha256_update_u8(&ctx, (uint8_t)'A');
        sha256_update_le64(&ctx, 0);
    }

    uint8_t digest[32];
    sha256_final(&ctx, digest);
    bytes_to_hex(digest, 32, out_hex);
    return true;
}

static void abort_command(bool *group_lost) {
    if (group_lost) {
        if (sqlite3_get_autocommit(g_writer) ||
            sqlite3_exec(g_writer, "ROLLBACK TO rf_member; RELEASE rf_member", NULL, NULL, NULL) != SQLITE_OK)
            *group_lost = true;
    } else {
        sqlite3_exec(g_writer, "ROLLBACK", NULL, NULL, NULL);
        release_writer();
    }
}

static char *command_in_transaction(const rf_json *req, bool *group_lost) {
    const rf_json *statements = json_obj_get(req, "statements");
    if (!statements || statements->type != RF_JSON_ARRAY || statements->u.arr.count == 0) {
        return make_error_json("command requires non-empty array 'statements'");
    }

    const rf_json *events = json_obj_get(req, "events");
    if (events && events->type != RF_JSON_NULL && events->type != RF_JSON_ARRAY) {
        return make_error_json("command 'events' must be an array or null");
    }

    bool has_exp_rev = false;
    int64_t exp_rev = 0;
    const rf_json *exp_rev_node = json_obj_get(req, "expected_revision");
    if (exp_rev_node && exp_rev_node->type != RF_JSON_NULL) {
        if (!json_as_i64(exp_rev_node, &exp_rev)) {
            return make_error_json("command 'expected_revision' must be an integer or null");
        }
        has_exp_rev = true;
    }

    char err[512];
    rf_req_limits lim;
    if (!parse_request_limits(req, &lim, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    bool use_idem = false;
    const char *idem_scope = NULL;
    const char *idem_key = NULL;
    const char *explicit_digest = NULL;
    bool has_ttl = false;
    int64_t ttl_seconds = 0;

    const rf_json *idem = json_obj_get(req, "idempotency");
    if (idem && idem->type != RF_JSON_NULL) {
        if (idem->type != RF_JSON_OBJECT) {
            return make_error_json("command 'idempotency' must be an object or null");
        }
        idem_scope = json_as_cstr(json_obj_get(idem, "scope"));
        idem_key = json_as_cstr(json_obj_get(idem, "key"));
        const rf_json *dg = json_obj_get(idem, "digest");
        if (dg && dg->type != RF_JSON_NULL) {
            explicit_digest = json_as_cstr(dg);
            if (!explicit_digest || explicit_digest[0] == '\0') {
                return make_error_json("idempotency 'digest' must be a non-empty string or null");
            }
        }
        const rf_json *ttl = json_obj_get(idem, "ttl_seconds");
        if (ttl && ttl->type != RF_JSON_NULL) {
            if (!json_as_i64(ttl, &ttl_seconds) || ttl_seconds <= 0) {
                return make_error_json("idempotency 'ttl_seconds' must be a positive integer or null");
            }
            has_ttl = true;
        }
        if (!idem_scope || idem_scope[0] == '\0' || !idem_key || idem_key[0] == '\0') {
            return make_error_json("idempotency requires non-empty 'scope' and 'key'");
        }
        use_idem = true;
    } else {
        const char *flat_scope = json_as_cstr(json_obj_get(req, "idempotency_scope"));
        const char *flat_key = json_as_cstr(json_obj_get(req, "idempotency_key"));
        if (flat_scope || flat_key) {
            if (!flat_scope || !flat_scope[0] || !flat_key || !flat_key[0]) {
                return make_error_json("both 'idempotency_scope' and 'idempotency_key' must be non-empty");
            }
            idem_scope = flat_scope;
            idem_key = flat_key;
            const rf_json *dg = json_obj_get(req, "request_digest");
            if (dg && dg->type == RF_JSON_STRING && dg->u.s.len > 0) {
                explicit_digest = dg->u.s.str;
            }
            use_idem = true;
        }
    }

    char computed_digest[65];
    const char *final_digest = explicit_digest;
    if (!final_digest) {
        if (!compute_command_digest(idem_scope, statements, events, has_exp_rev, exp_rev, computed_digest)) {
            return make_error_json("out of memory computing request digest");
        }
        final_digest = computed_digest;
    }

    if (!group_lost && !acquire_writer(lim.timeout_ms, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    if (!exec_simple_sql(g_writer, group_lost ? "SAVEPOINT rf_member" : "BEGIN IMMEDIATE;", err, sizeof(err))) {
        if (!group_lost) release_writer();
        return make_error_json("failed to begin command transaction: %s", err);
    }

    /* 1. Scoped idempotency lookup & constant-time digest check */
    if (use_idem) {
        sqlite3_stmt *chk = NULL;
        int rc = sqlite3_prepare_v2(
            g_writer,
            "SELECT request_digest, response_json, expires_at "
            "FROM _rf_idempotency WHERE scope = ?1 AND idem_key = ?2;",
            -1, &chk, NULL);
        if (rc != SQLITE_OK) {
            snprintf(err, sizeof(err), "idempotency lookup failed: %s", sqlite3_errmsg(g_writer));
            abort_command(group_lost);
            return make_error_json("%s", err);
        }
        sqlite3_bind_text(chk, 1, idem_scope, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(chk, 2, idem_key, -1, SQLITE_TRANSIENT);

        if (sqlite3_step(chk) == SQLITE_ROW) {
            bool expired = false;
            if (sqlite3_column_type(chk, 2) != SQLITE_NULL) {
                int64_t exp_at = sqlite3_column_int64(chk, 2);
                if (exp_at <= unix_now_seconds()) expired = true;
            }
            if (!expired) {
                const char *stored_digest = (const char *)sqlite3_column_text(chk, 0);
                const char *stored_resp = (const char *)sqlite3_column_text(chk, 1);
                int stored_resp_len = sqlite3_column_bytes(chk, 1);
                bool match = ct_str_eq(stored_digest, final_digest);
                if (!match) {
                    sqlite3_finalize(chk);
                    abort_command(group_lost);
                    return make_error_json(
                        "idempotency_conflict: scope '%s' key '%s' already committed with different request digest",
                        idem_scope, idem_key);
                }

                rf_buf replay;
                buf_init(&replay);
                const char *prefix = "{\"replayed\":false,";
                size_t plen = strlen(prefix);
                if (stored_resp && (size_t)stored_resp_len >= plen &&
                    memcmp(stored_resp, prefix, plen) == 0) {
                    buf_append_cstr(&replay, "{\"replayed\":true,");
                    buf_append_mem(&replay, stored_resp + plen, (size_t)stored_resp_len - plen);
                } else if (stored_resp) {
                    buf_append_mem(&replay, stored_resp, (size_t)stored_resp_len);
                } else {
                    buf_append_cstr(&replay, "{\"replayed\":true}");
                }
                sqlite3_finalize(chk);
                abort_command(group_lost);

                char *res = make_ok_wrap(&replay);
                buf_free(&replay);
                return res;
            }
            sqlite3_finalize(chk);

            sqlite3_stmt *del = NULL;
            if (sqlite3_prepare_v2(g_writer, "DELETE FROM _rf_idempotency WHERE scope = ?1 AND idem_key = ?2;", -1, &del, NULL) == SQLITE_OK) {
                sqlite3_bind_text(del, 1, idem_scope, -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(del, 2, idem_key, -1, SQLITE_TRANSIENT);
                sqlite3_step(del);
                sqlite3_finalize(del);
            }
        } else {
            sqlite3_finalize(chk);
        }
    }

    /* 2. Optimistic concurrency check on expected_revision */
    int64_t head_rev = meta_get_i64(g_writer, "head_revision", 0);
    if (has_exp_rev && head_rev != exp_rev) {
        abort_command(group_lost);
        return make_error_json("revision_conflict: expected revision %" PRId64 ", actual %" PRId64,
                               exp_rev, head_rev);
    }

    /* 3. Execute all statements atomically under authorizer + shared duration/row/byte caps */
    uint64_t cmd_deadline_ns = uv_hrtime() + lim.timeout_ms * 1000000ULL;
    int64_t total_rows = 0;

    rf_buf results_buf;
    buf_init_capped(&results_buf, lim.max_bytes);

    for (size_t i = 0; i < statements->u.arr.count; i++) {
        const rf_json *item = statements->u.arr.items[i];
        if (!item || item->type != RF_JSON_OBJECT) {
            abort_command(group_lost);
            buf_free(&results_buf);
            return make_error_json("statement %zu must be a JSON object", i);
        }
        const char *sql = json_as_cstr(json_obj_get(item, "sql"));
        if (!sql) {
            abort_command(group_lost);
            buf_free(&results_buf);
            return make_error_json("statement %zu requires string field 'sql'", i);
        }
        const rf_json *params = json_obj_get(item, "params");

        rf_prepared_stmt ps;
        if (!acquire_prepared_stmt(g_writer, &g_writer_stmt_cache, sql, RF_AUTH_DML_COMMAND, &ps, err, sizeof(err))) {
            abort_command(group_lost);
            buf_free(&results_buf);
            if (strncmp(err, "authorizer_denied:", 18) == 0) {
                return make_error_json("authorizer_denied: statement %zu:%s", i, err + 18);
            }
            return make_error_json("statement %zu: %s", i, err);
        }
        sqlite3_stmt *stmt = ps.stmt;
        if (!bind_params(stmt, params, err, sizeof(err))) {
            release_prepared_stmt(&ps, false);
            abort_command(group_lost);
            buf_free(&results_buf);
            return make_error_json("statement %zu: %s", i, err);
        }

        rf_buf cols_buf, rows_buf;
        buf_init_capped(&cols_buf, lim.max_bytes);
        buf_init_capped(&rows_buf, lim.max_bytes);
        append_columns_array(&cols_buf, stmt);

        rf_progress_guard guard;
        stmt_guard_start(g_writer, &guard, cmd_deadline_ns);

        int64_t rcount = 0;
        bool rows_exceeded = false;
        int rc;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            if (total_rows >= lim.max_rows) {
                rows_exceeded = true;
                break;
            }
            if (rcount > 0) buf_append_char(&rows_buf, ',');
            append_row(&rows_buf, stmt, false);
            rcount++;
            total_rows++;
            if (rows_buf.oom || rows_buf.limit_exceeded) break;
        }
        stmt_guard_stop(g_writer);

        if (guard.timed_out) {
            release_prepared_stmt(&ps, true);
            abort_command(group_lost);
            buf_free(&cols_buf);
            buf_free(&rows_buf);
            buf_free(&results_buf);
            return make_error_json("statement_timeout: command statement %zu exceeded duration limit of %" PRIu64 " ms",
                                   i, lim.timeout_ms);
        }
        if (rows_exceeded) {
            release_prepared_stmt(&ps, false);
            abort_command(group_lost);
            buf_free(&cols_buf);
            buf_free(&rows_buf);
            buf_free(&results_buf);
            return make_error_json("result_rows_limit: command exceeded maximum of %" PRId64 " row(s)",
                                   lim.max_rows);
        }
        if (cols_buf.limit_exceeded || rows_buf.limit_exceeded) {
            release_prepared_stmt(&ps, false);
            abort_command(group_lost);
            buf_free(&cols_buf);
            buf_free(&rows_buf);
            buf_free(&results_buf);
            return make_error_json("result_bytes_limit: command result exceeded maximum size of %zu bytes",
                                   lim.max_bytes);
        }
        if (rc != SQLITE_DONE && !rows_buf.oom) {
            snprintf(err, sizeof(err), "statement %zu execution failed: %s", i, sqlite3_errmsg(g_writer));
            release_prepared_stmt(&ps, rc == SQLITE_SCHEMA || rc == SQLITE_IOERR || rc == SQLITE_CORRUPT || rc == SQLITE_INTERRUPT);
            abort_command(group_lost);
            buf_free(&cols_buf);
            buf_free(&rows_buf);
            buf_free(&results_buf);
            return make_error_json("%s", err);
        }
        release_prepared_stmt(&ps, false);

        int64_t changes = (int64_t)sqlite3_changes(g_writer);
        int64_t last_rowid = sqlite3_last_insert_rowid(g_writer);

        if (i > 0) buf_append_char(&results_buf, ',');
        buf_append_cstr(&results_buf, "{\"changes\":");
        buf_append_i64(&results_buf, changes);
        buf_append_cstr(&results_buf, ",\"last_insert_rowid\":");
        buf_append_i64(&results_buf, last_rowid);
        buf_append_cstr(&results_buf, ",\"columns\":");
        if (cols_buf.data) buf_append_mem(&results_buf, cols_buf.data, cols_buf.len);
        buf_append_cstr(&results_buf, ",\"rows\":[");
        if (rows_buf.data && rows_buf.len > 0) buf_append_mem(&results_buf, rows_buf.data, rows_buf.len);
        buf_append_cstr(&results_buf, "]}");

        if (cols_buf.oom || rows_buf.oom) results_buf.oom = true;
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        if (results_buf.oom || results_buf.limit_exceeded) break;
    }

    if (results_buf.limit_exceeded) {
        abort_command(group_lost);
        buf_free(&results_buf);
        return make_error_json("result_bytes_limit: command result exceeded maximum size of %zu bytes",
                               lim.max_bytes);
    }
    if (results_buf.oom) {
        abort_command(group_lost);
        buf_free(&results_buf);
        return make_error_json("out of memory building command results");
    }

    /* 4. Insert same-transaction events & advance monotonic revision */
    rf_buf ev_buf;
    buf_init_capped(&ev_buf, lim.max_bytes);
    bool first_ev = true;
    int64_t new_rev = head_rev;

    if (events && events->type == RF_JSON_ARRAY) {
        for (size_t i = 0; i < events->u.arr.count; i++) {
            int64_t ev_rev = 0;
            if (!insert_event_in_tx(g_writer, events->u.arr.items[i],
                                    idem_scope, idem_key, &ev_buf, &first_ev,
                                    &ev_rev, err, sizeof(err))) {
                abort_command(group_lost);
                buf_free(&results_buf);
                buf_free(&ev_buf);
                return make_error_json("event %zu: %s", i, err);
            }
            if (ev_buf.limit_exceeded) {
                abort_command(group_lost);
                buf_free(&results_buf);
                buf_free(&ev_buf);
                return make_error_json("result_bytes_limit: command events exceeded maximum size of %zu bytes",
                                       lim.max_bytes);
            }
            if (ev_rev > new_rev) new_rev = ev_rev;
        }
        if (new_rev > head_rev) {
            if (!meta_set_i64(g_writer, "head_revision", new_rev, err, sizeof(err))) {
                abort_command(group_lost);
                buf_free(&results_buf);
                buf_free(&ev_buf);
                return make_error_json("failed to update head_revision: %s", err);
            }
        }
    }

    /* 5. Build canonical response payload (always starts with {"replayed":false,) */
    rf_buf resp_inner;
    buf_init_capped(&resp_inner, lim.max_bytes);
    buf_append_cstr(&resp_inner, "{\"replayed\":false,\"epoch\":");
    buf_append_json_cstr(&resp_inner, g_epoch);
    buf_append_cstr(&resp_inner, ",\"revision\":");
    buf_append_i64(&resp_inner, new_rev);
    buf_append_cstr(&resp_inner, ",\"digest\":");
    buf_append_json_cstr(&resp_inner, final_digest);
    buf_append_cstr(&resp_inner, ",\"results\":[");
    if (results_buf.data && results_buf.len > 0) buf_append_mem(&resp_inner, results_buf.data, results_buf.len);
    buf_append_cstr(&resp_inner, "],\"events\":[");
    if (ev_buf.data && ev_buf.len > 0) buf_append_mem(&resp_inner, ev_buf.data, ev_buf.len);
    buf_append_cstr(&resp_inner, "]}");

    buf_free(&results_buf);
    buf_free(&ev_buf);

    if (resp_inner.limit_exceeded) {
        abort_command(group_lost);
        buf_free(&resp_inner);
        return make_error_json("result_bytes_limit: command response exceeded maximum size of %zu bytes",
                               lim.max_bytes);
    }
    if (resp_inner.oom) {
        abort_command(group_lost);
        buf_free(&resp_inner);
        return make_error_json("out of memory building command response");
    }

    /* 6. Record scoped idempotency entry in the EXACT SAME transaction */
    if (use_idem) {
        char now[32];
        format_utc_now(now);
        sqlite3_stmt *ins = NULL;
        int rc = sqlite3_prepare_v2(
            g_writer,
            "INSERT INTO _rf_idempotency "
            "(scope, idem_key, request_digest, response_json, revision, created_at, expires_at) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
            -1, &ins, NULL);
        if (rc != SQLITE_OK) {
            snprintf(err, sizeof(err), "failed to prepare idempotency insert: %s", sqlite3_errmsg(g_writer));
            abort_command(group_lost);
            buf_free(&resp_inner);
            return make_error_json("%s", err);
        }
        sqlite3_bind_text(ins, 1, idem_scope, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 2, idem_key, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 3, final_digest, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 4, resp_inner.data, (int)resp_inner.len, SQLITE_TRANSIENT);
        sqlite3_bind_int64(ins, 5, new_rev);
        sqlite3_bind_text(ins, 6, now, -1, SQLITE_TRANSIENT);
        if (has_ttl) sqlite3_bind_int64(ins, 7, unix_now_seconds() + ttl_seconds);
        else sqlite3_bind_null(ins, 7);

        rc = sqlite3_step(ins);
        sqlite3_finalize(ins);
        if (rc != SQLITE_DONE) {
            snprintf(err, sizeof(err), "failed to persist idempotency record: %s", sqlite3_errmsg(g_writer));
            abort_command(group_lost);
            buf_free(&resp_inner);
            return make_error_json("%s", err);
        }
    }

    if (sqlite3_get_autocommit(g_writer) != 0) {
        if (!group_lost) release_writer();
        buf_free(&resp_inner);
        return make_error_json("authorizer_denied: command transaction ended unexpectedly before commit");
    }

    if (!exec_simple_sql(g_writer, group_lost ? "RELEASE rf_member" : "COMMIT;", err, sizeof(err))) {
        abort_command(group_lost);
        buf_free(&resp_inner);
        return make_error_json("command commit failed: %s", err);
    }

    if (!group_lost) release_writer();

    char *res = make_ok_wrap_capped(&resp_inner, lim.max_bytes);
    buf_free(&resp_inner);
    return res;
}

static char *op_command(const rf_json *req) { return command_in_transaction(req, NULL); }

static char *op_events(const rf_json *req) {
    const char *req_epoch = NULL;
    int64_t after_rev = 0;

    const rf_json *cursor = json_obj_get(req, "cursor");
    if (cursor && cursor->type != RF_JSON_NULL) {
        if (cursor->type != RF_JSON_OBJECT) {
            return make_error_json("events 'cursor' must be an object or null");
        }
        const rf_json *ep = json_obj_get(cursor, "epoch");
        if (ep && ep->type != RF_JSON_NULL) {
            req_epoch = json_as_cstr(ep);
            if (!req_epoch) return make_error_json("cursor 'epoch' must be a string");
        }
        const rf_json *rv = json_obj_get(cursor, "revision");
        if (rv && rv->type != RF_JSON_NULL) {
            if (!json_as_i64(rv, &after_rev) || after_rev < 0) {
                return make_error_json("cursor 'revision' must be a non-negative integer");
            }
        }
    } else {
        const rf_json *ep = json_obj_get(req, "epoch");
        if (ep && ep->type == RF_JSON_STRING && ep->u.s.len > 0) req_epoch = ep->u.s.str;
        const rf_json *rv = json_obj_get(req, "after_revision");
        if (rv && rv->type != RF_JSON_NULL) {
            if (!json_as_i64(rv, &after_rev) || after_rev < 0) {
                return make_error_json("'after_revision' must be a non-negative integer");
            }
        }
    }

    const char *stream_filter = NULL;
    const rf_json *sf = json_obj_get(req, "stream");
    if (sf && sf->type != RF_JSON_NULL) {
        stream_filter = json_as_cstr(sf);
        if (!stream_filter) return make_error_json("'stream' must be a string or null");
        if (stream_filter[0] == '\0') stream_filter = NULL;
    }

    const char *type_filter = NULL;
    const rf_json *tf = json_obj_get(req, "event_type");
    if (tf && tf->type != RF_JSON_NULL) {
        type_filter = json_as_cstr(tf);
        if (!type_filter) return make_error_json("'event_type' must be a string or null");
        if (type_filter[0] == '\0') type_filter = NULL;
    }

    char err[512];
    rf_req_limits lim;
    if (!parse_request_limits(req, &lim, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    int64_t limit = RF_DEFAULT_EVENT_LIMIT;
    const rf_json *lim_node = json_obj_get(req, "limit");
    if (lim_node && lim_node->type != RF_JSON_NULL) {
        if (!json_as_i64(lim_node, &limit) || limit < 1) {
            return make_error_json("'limit' must be a positive integer");
        }
        if (limit > RF_MAX_EVENT_LIMIT) limit = RF_MAX_EVENT_LIMIT;
    }
    if (limit > lim.max_rows) limit = lim.max_rows;

    rf_read_lease lease;
    if (!acquire_reader(&lease, lim.timeout_ms, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    if (!exec_simple_sql(lease.db, "BEGIN;", err, sizeof(err))) {
        release_reader(&lease);
        return make_error_json("failed to start read snapshot: %s", err);
    }

    char cur_epoch[64] = "";
    if (!meta_get_str(lease.db, "db_epoch", cur_epoch, sizeof(cur_epoch))) {
        snprintf(cur_epoch, sizeof(cur_epoch), "%s", g_epoch);
    }
    int64_t head_rev = meta_get_i64(lease.db, "head_revision", 0);
    int64_t min_rev = meta_get_i64(lease.db, "min_retained_revision", 1);

    if (req_epoch && req_epoch[0] != '\0' && strcmp(req_epoch, cur_epoch) != 0) {
        sqlite3_exec(lease.db, "COMMIT;", NULL, NULL, NULL);
        release_reader(&lease);

        rf_buf out;
        buf_init(&out);
        buf_append_cstr(&out, "{\"status\":\"reset\",\"reason\":\"epoch_mismatch\",\"epoch\":");
        buf_append_json_cstr(&out, cur_epoch);
        buf_append_cstr(&out, ",\"head_revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, ",\"min_available_revision\":");
        buf_append_i64(&out, min_rev);
        buf_append_cstr(&out, ",\"has_more\":false,\"next_cursor\":{\"epoch\":");
        buf_append_json_cstr(&out, cur_epoch);
        buf_append_cstr(&out, ",\"revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, "},\"events\":[]}");
        char *res = make_ok_wrap(&out);
        buf_free(&out);
        return res;
    }

    if (after_rev > head_rev) {
        sqlite3_exec(lease.db, "COMMIT;", NULL, NULL, NULL);
        release_reader(&lease);

        rf_buf out;
        buf_init(&out);
        buf_append_cstr(&out, "{\"status\":\"reset\",\"reason\":\"cursor_ahead_of_head\",\"epoch\":");
        buf_append_json_cstr(&out, cur_epoch);
        buf_append_cstr(&out, ",\"head_revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, ",\"min_available_revision\":");
        buf_append_i64(&out, min_rev);
        buf_append_cstr(&out, ",\"has_more\":false,\"next_cursor\":{\"epoch\":");
        buf_append_json_cstr(&out, cur_epoch);
        buf_append_cstr(&out, ",\"revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, "},\"events\":[]}");
        char *res = make_ok_wrap(&out);
        buf_free(&out);
        return res;
    }

    if (after_rev + 1 < min_rev) {
        sqlite3_exec(lease.db, "COMMIT;", NULL, NULL, NULL);
        release_reader(&lease);

        int64_t gap_from = after_rev + 1;
        int64_t gap_to = min_rev - 1;

        rf_buf out;
        buf_init(&out);
        buf_append_cstr(&out, "{\"status\":\"gap\",\"reason\":\"history_pruned\",\"epoch\":");
        buf_append_json_cstr(&out, cur_epoch);
        buf_append_cstr(&out, ",\"head_revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, ",\"min_available_revision\":");
        buf_append_i64(&out, min_rev);
        buf_append_cstr(&out, ",\"gap_from\":");
        buf_append_i64(&out, gap_from);
        buf_append_cstr(&out, ",\"gap_to\":");
        buf_append_i64(&out, gap_to);
        buf_append_cstr(&out, ",\"has_more\":false,\"next_cursor\":{\"epoch\":");
        buf_append_json_cstr(&out, cur_epoch);
        buf_append_cstr(&out, ",\"revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, "},\"events\":[]}");
        char *res = make_ok_wrap(&out);
        buf_free(&out);
        return res;
    }

    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT revision, epoch, stream, event_type, entity_id, payload_json, created_at "
        "FROM _rf_events "
        "WHERE revision > ?1 "
        "  AND (?2 IS NULL OR stream = ?2) "
        "  AND (?3 IS NULL OR event_type = ?3) "
        "ORDER BY revision ASC "
        "LIMIT ?4;";
    int rc = sqlite3_prepare_v2(lease.db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        snprintf(err, sizeof(err), "events query failed: %s", sqlite3_errmsg(lease.db));
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        return make_error_json("%s", err);
    }

    sqlite3_bind_int64(stmt, 1, after_rev);
    if (stream_filter) sqlite3_bind_text(stmt, 2, stream_filter, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 2);
    if (type_filter) sqlite3_bind_text(stmt, 3, type_filter, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 3);
    sqlite3_bind_int64(stmt, 4, limit + 1);

    rf_buf ev_buf;
    buf_init_capped(&ev_buf, lim.max_bytes);
    int64_t count = 0;
    int64_t last_rev = after_rev;
    bool has_more = false;

    rf_progress_guard guard;
    stmt_guard_start(lease.db, &guard, uv_hrtime() + lim.timeout_ms * 1000000ULL);

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (count == limit) {
            has_more = true;
            break;
        }
        int64_t rev = sqlite3_column_int64(stmt, 0);
        const char *ep = (const char *)sqlite3_column_text(stmt, 1);
        const char *st = (const char *)sqlite3_column_text(stmt, 2);
        const char *et = (const char *)sqlite3_column_text(stmt, 3);
        const char *eid = sqlite3_column_type(stmt, 4) == SQLITE_NULL
                              ? NULL
                              : (const char *)sqlite3_column_text(stmt, 4);
        const char *pj = (const char *)sqlite3_column_text(stmt, 5);
        const char *ca = (const char *)sqlite3_column_text(stmt, 6);

        if (count > 0) buf_append_char(&ev_buf, ',');
        append_stored_event_json(&ev_buf, rev, ep ? ep : cur_epoch, st ? st : "",
                                 et ? et : "", eid, pj ? pj : "{}", ca ? ca : "");
        if (ev_buf.oom || ev_buf.limit_exceeded) break;
        last_rev = rev;
        count++;
    }

    stmt_guard_stop(lease.db);
    sqlite3_finalize(stmt);

    if (guard.timed_out) {
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        buf_free(&ev_buf);
        return make_error_json("statement_timeout: events query exceeded %" PRIu64 " ms", lim.timeout_ms);
    }
    if (ev_buf.limit_exceeded) {
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        buf_free(&ev_buf);
        return make_error_json("result_bytes_limit: events response exceeded maximum size of %zu bytes",
                               lim.max_bytes);
    }
    if (rc != SQLITE_DONE && rc != SQLITE_ROW && !ev_buf.oom) {
        snprintf(err, sizeof(err), "events step failed: %s", sqlite3_errmsg(lease.db));
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        buf_free(&ev_buf);
        return make_error_json("%s", err);
    }
    sqlite3_exec(lease.db, "COMMIT;", NULL, NULL, NULL);
    release_reader(&lease);

    int64_t next_rev = has_more ? last_rev : head_rev;

    rf_buf out;
    buf_init_capped(&out, lim.max_bytes);
    buf_append_cstr(&out, "{\"status\":\"ok\",\"epoch\":");
    buf_append_json_cstr(&out, cur_epoch);
    buf_append_cstr(&out, ",\"head_revision\":");
    buf_append_i64(&out, head_rev);
    buf_append_cstr(&out, ",\"min_available_revision\":");
    buf_append_i64(&out, min_rev);
    buf_append_cstr(&out, ",\"has_more\":");
    buf_append_cstr(&out, has_more ? "true" : "false");
    buf_append_cstr(&out, ",\"next_cursor\":{\"epoch\":");
    buf_append_json_cstr(&out, cur_epoch);
    buf_append_cstr(&out, ",\"revision\":");
    buf_append_i64(&out, next_rev);
    buf_append_cstr(&out, "},\"events\":[");
    if (ev_buf.data && ev_buf.len > 0) buf_append_mem(&out, ev_buf.data, ev_buf.len);
    buf_append_cstr(&out, "]}");

    if (ev_buf.oom) out.oom = true;
    buf_free(&ev_buf);

    char *res = make_ok_wrap_capped(&out, lim.max_bytes);
    buf_free(&out);
    return res;
}

static char *op_prune_events(const rf_json *req) {
    bool has_before = false;
    bool has_keep = false;
    int64_t before_rev = 0;
    int64_t keep_last = 0;

    const rf_json *bn = json_obj_get(req, "before_revision");
    const rf_json *kn = json_obj_get(req, "keep_last");
    if (bn && bn->type != RF_JSON_NULL) {
        if (!json_as_i64(bn, &before_rev) || before_rev < 1) {
            return make_error_json("prune_events 'before_revision' must be >= 1");
        }
        has_before = true;
    }
    if (kn && kn->type != RF_JSON_NULL) {
        if (!json_as_i64(kn, &keep_last) || keep_last < 0) {
            return make_error_json("prune_events 'keep_last' must be >= 0");
        }
        has_keep = true;
    }
    if (has_before == has_keep) {
        return make_error_json("prune_events requires exactly one of 'before_revision' or 'keep_last'");
    }

    char err[512];
    if (!acquire_writer(0, err, sizeof(err))) {
        return make_error_json("%s", err);
    }
    if (!exec_simple_sql(g_writer, "BEGIN IMMEDIATE;", err, sizeof(err))) {
        release_writer();
        return make_error_json("failed to begin prune transaction: %s", err);
    }

    int64_t head_rev = meta_get_i64(g_writer, "head_revision", 0);
    int64_t cur_min = meta_get_i64(g_writer, "min_retained_revision", 1);

    int64_t target_min = has_before ? before_rev : (head_rev - keep_last + 1);
    if (target_min < 1) target_min = 1;
    if (target_min > head_rev + 1) target_min = head_rev + 1;
    if (target_min < cur_min) target_min = cur_min;

    sqlite3_stmt *del = NULL;
    int rc = sqlite3_prepare_v2(g_writer, "DELETE FROM _rf_events WHERE revision < ?1;", -1, &del, NULL);
    if (rc != SQLITE_OK) {
        snprintf(err, sizeof(err), "prune prepare failed: %s", sqlite3_errmsg(g_writer));
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        return make_error_json("%s", err);
    }
    sqlite3_bind_int64(del, 1, target_min);
    rc = sqlite3_step(del);
    sqlite3_finalize(del);
    if (rc != SQLITE_DONE) {
        snprintf(err, sizeof(err), "prune delete failed: %s", sqlite3_errmsg(g_writer));
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        return make_error_json("%s", err);
    }
    int64_t deleted = (int64_t)sqlite3_changes(g_writer);

    if (!meta_set_i64(g_writer, "min_retained_revision", target_min, err, sizeof(err)) ||
        !exec_simple_sql(g_writer, "COMMIT;", err, sizeof(err))) {
        sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
        release_writer();
        return make_error_json("prune commit failed: %s", err);
    }

    char epoch_copy[RF_EPOCH_HEX_LEN + 1];
    snprintf(epoch_copy, sizeof(epoch_copy), "%s", g_epoch);
    release_writer();

    rf_buf out;
    buf_init(&out);
    buf_append_cstr(&out, "{\"deleted\":");
    buf_append_i64(&out, deleted);
    buf_append_cstr(&out, ",\"min_available_revision\":");
    buf_append_i64(&out, target_min);
    buf_append_cstr(&out, ",\"head_revision\":");
    buf_append_i64(&out, head_rev);
    buf_append_cstr(&out, ",\"epoch\":");
    buf_append_json_cstr(&out, epoch_copy);
    buf_append_char(&out, '}');

    char *res = make_ok_wrap(&out);
    buf_free(&out);
    return res;
}

static bool exec_migration_sql_script(sqlite3 *db, const char *sql, char *err_out, size_t err_cap) {
    const char *p = sql;
    while (p && *p) {
        rf_auth_ctx auth;
        memset(&auth, 0, sizeof(auth));
        auth.mode = RF_AUTH_MIGRATION;
        sqlite3_set_authorizer(db, rf_sql_authorizer, &auth);

        sqlite3_stmt *stmt = NULL;
        const char *tail = NULL;
        int rc = sqlite3_prepare_v2(db, p, -1, &stmt, &tail);
        sqlite3_set_authorizer(db, NULL, NULL);

        if (rc != SQLITE_OK) {
            if (auth.denied) {
                snprintf(err_out, err_cap, "authorizer_denied: %s", auth.reason);
            } else {
                snprintf(err_out, err_cap, "migration sql error: %s", sqlite3_errmsg(db));
            }
            return false;
        }
        if (stmt) {
            do {
                rc = sqlite3_step(stmt);
            } while (rc == SQLITE_ROW);
            sqlite3_finalize(stmt);
            if (rc != SQLITE_DONE) {
                snprintf(err_out, err_cap, "migration execution error: %s", sqlite3_errmsg(db));
                return false;
            }
        }
        if (!tail || tail == p) break;
        p = tail;
    }
    return true;
}

static char *op_migrate(const rf_json *req) {
    const rf_json *migs = json_obj_get(req, "migrations");
    if (!migs || migs->type != RF_JSON_ARRAY) {
        return make_error_json("migrate requires array field 'migrations'");
    }

    int64_t prev_ver = 0;
    for (size_t i = 0; i < migs->u.arr.count; i++) {
        const rf_json *m = migs->u.arr.items[i];
        if (!m || m->type != RF_JSON_OBJECT) {
            return make_error_json("migration entry %zu must be an object", i);
        }
        int64_t ver = 0;
        if (!json_as_i64(json_obj_get(m, "version"), &ver) || ver <= 0) {
            return make_error_json("migration entry %zu requires positive integer 'version'", i);
        }
        if (ver <= prev_ver) {
            return make_error_json("migrations must have strictly increasing versions (got %" PRId64 " after %" PRId64 ")",
                                   ver, prev_ver);
        }
        prev_ver = ver;
        const char *name = json_as_cstr(json_obj_get(m, "name"));
        if (!name || name[0] == '\0') {
            return make_error_json("migration %" PRId64 " requires non-empty string 'name'", ver);
        }
        const rf_json *stmts = json_obj_get(m, "statements");
        const rf_json *sql = json_obj_get(m, "sql");
        bool has_stmts = (stmts && stmts->type == RF_JSON_ARRAY);
        bool has_sql = (sql && sql->type == RF_JSON_STRING);
        if (!has_stmts && !has_sql) {
            return make_error_json("migration %" PRId64 " requires 'statements' array or 'sql' string", ver);
        }
    }

    char err[512];
    if (!acquire_writer(0, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    rf_buf applied_buf, already_buf;
    buf_init(&applied_buf);
    buf_init(&already_buf);
    bool first_applied = true;
    bool first_already = true;

    for (size_t i = 0; i < migs->u.arr.count; i++) {
        const rf_json *m = migs->u.arr.items[i];
        int64_t ver = 0;
        json_as_i64(json_obj_get(m, "version"), &ver);
        const char *name = json_as_cstr(json_obj_get(m, "name"));
        const rf_json *stmts = json_obj_get(m, "statements");
        const rf_json *sql_node = json_obj_get(m, "sql");
        const char *explicit_chk = json_as_cstr(json_obj_get(m, "checksum"));

        char computed_chk[65];
        const char *checksum = explicit_chk;
        if (!checksum || checksum[0] == '\0') {
            rf_buf joined;
            buf_init(&joined);
            if (sql_node && sql_node->type == RF_JSON_STRING) {
                buf_append_mem(&joined, sql_node->u.s.str, sql_node->u.s.len);
            } else if (stmts && stmts->type == RF_JSON_ARRAY) {
                for (size_t j = 0; j < stmts->u.arr.count; j++) {
                    const char *s = json_as_cstr(stmts->u.arr.items[j]);
                    if (s) {
                        if (j > 0) buf_append_char(&joined, '\n');
                        buf_append_cstr(&joined, s);
                    }
                }
            }
            sha256_hex((const uint8_t *)(joined.data ? joined.data : ""), joined.len, computed_chk);
            buf_free(&joined);
            checksum = computed_chk;
        }

        if (!exec_simple_sql(g_writer, "BEGIN IMMEDIATE;", err, sizeof(err))) {
            release_writer();
            buf_free(&applied_buf);
            buf_free(&already_buf);
            return make_error_json("migration %" PRId64 " begin failed: %s", ver, err);
        }

        sqlite3_stmt *chk = NULL;
        int rc = sqlite3_prepare_v2(
            g_writer,
            "SELECT name, checksum FROM _rf_migrations WHERE version = ?1;",
            -1, &chk, NULL);
        if (rc != SQLITE_OK) {
            snprintf(err, sizeof(err), "%s", sqlite3_errmsg(g_writer));
            sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
            release_writer();
            buf_free(&applied_buf);
            buf_free(&already_buf);
            return make_error_json("migration lookup failed: %s", err);
        }
        sqlite3_bind_int64(chk, 1, ver);
        if (sqlite3_step(chk) == SQLITE_ROW) {
            const char *old_name = (const char *)sqlite3_column_text(chk, 0);
            const char *old_chk = (const char *)sqlite3_column_text(chk, 1);
            bool same = ct_str_eq(old_chk, checksum);
            if (!same) {
                char old_name_copy[128];
                char old_chk_copy[128];
                snprintf(old_name_copy, sizeof(old_name_copy), "%s", old_name ? old_name : "");
                snprintf(old_chk_copy, sizeof(old_chk_copy), "%s", old_chk ? old_chk : "");
                sqlite3_finalize(chk);
                sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
                release_writer();
                buf_free(&applied_buf);
                buf_free(&already_buf);
                return make_error_json(
                    "migration_checksum_mismatch: version %" PRId64 " (%s) recorded checksum %s != provided %s",
                    ver, old_name_copy, old_chk_copy, checksum);
            }
            sqlite3_finalize(chk);
            sqlite3_exec(g_writer, "COMMIT;", NULL, NULL, NULL);
            if (!first_already) buf_append_char(&already_buf, ',');
            first_already = false;
            buf_append_i64(&already_buf, ver);
            continue;
        }
        sqlite3_finalize(chk);

        bool ok = true;
        if (stmts && stmts->type == RF_JSON_ARRAY) {
            for (size_t j = 0; j < stmts->u.arr.count; j++) {
                const char *s = json_as_cstr(stmts->u.arr.items[j]);
                if (!s) {
                    snprintf(err, sizeof(err), "migration %" PRId64 " statement %zu must be string", ver, j);
                    ok = false;
                    break;
                }
                if (!exec_migration_sql_script(g_writer, s, err, sizeof(err))) {
                    ok = false;
                    break;
                }
            }
        } else if (sql_node && sql_node->type == RF_JSON_STRING) {
            ok = exec_migration_sql_script(g_writer, sql_node->u.s.str, err, sizeof(err));
        }

        if (!ok) {
            sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
            release_writer();
            buf_free(&applied_buf);
            buf_free(&already_buf);
            return make_error_json("migration %" PRId64 " (%s) failed: %s", ver, name, err);
        }

        sqlite3_stmt *fkchk = NULL;
        if (sqlite3_prepare_v2(g_writer, "PRAGMA foreign_key_check;", -1, &fkchk, NULL) == SQLITE_OK) {
            if (sqlite3_step(fkchk) == SQLITE_ROW) {
                const char *tbl = (const char *)sqlite3_column_text(fkchk, 0);
                int64_t rowid = sqlite3_column_int64(fkchk, 1);
                const char *parent = (const char *)sqlite3_column_text(fkchk, 2);
                snprintf(err, sizeof(err), "foreign key violation in %s(rowid=%" PRId64 ") -> %s",
                         tbl ? tbl : "?", rowid, parent ? parent : "?");
                sqlite3_finalize(fkchk);
                sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
                release_writer();
                buf_free(&applied_buf);
                buf_free(&already_buf);
                return make_error_json("migration %" PRId64 " (%s) failed: %s", ver, name, err);
            }
            sqlite3_finalize(fkchk);
        }

        char now[32];
        format_utc_now(now);
        sqlite3_stmt *ins = NULL;
        rc = sqlite3_prepare_v2(
            g_writer,
            "INSERT INTO _rf_migrations (version, name, checksum, applied_at) VALUES (?1, ?2, ?3, ?4);",
            -1, &ins, NULL);
        if (rc != SQLITE_OK) {
            snprintf(err, sizeof(err), "%s", sqlite3_errmsg(g_writer));
            sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
            release_writer();
            buf_free(&applied_buf);
            buf_free(&already_buf);
            return make_error_json("failed to record migration %" PRId64 ": %s", ver, err);
        }
        sqlite3_bind_int64(ins, 1, ver);
        sqlite3_bind_text(ins, 2, name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 3, checksum, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 4, now, -1, SQLITE_TRANSIENT);
        rc = sqlite3_step(ins);
        sqlite3_finalize(ins);

        if (rc != SQLITE_DONE ||
            !meta_set_i64(g_writer, "schema_version", ver, err, sizeof(err)) ||
            sqlite3_get_autocommit(g_writer) != 0 ||
            !exec_simple_sql(g_writer, "COMMIT;", err, sizeof(err))) {
            sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
            stmt_cache_flush_entries(&g_writer_stmt_cache, true);
            release_writer();
            buf_free(&applied_buf);
            buf_free(&already_buf);
            return make_error_json("failed to commit migration %" PRId64 ": %s", ver, err);
        }

        /* Invalidate writer cache and bump global schema epoch so readers invalidate on next use. */
        stmt_cache_flush_entries(&g_writer_stmt_cache, true);
        stmt_cache_bump_schema_epoch();

        if (!first_applied) buf_append_char(&applied_buf, ',');
        first_applied = false;
        buf_append_i64(&applied_buf, ver);
    }

    int64_t final_ver = meta_get_i64(g_writer, "schema_version", 0);
    char epoch_copy[RF_EPOCH_HEX_LEN + 1];
    snprintf(epoch_copy, sizeof(epoch_copy), "%s", g_epoch);
    release_writer();

    rf_buf out;
    buf_init(&out);
    buf_append_cstr(&out, "{\"applied\":[");
    if (applied_buf.data && applied_buf.len > 0) buf_append_mem(&out, applied_buf.data, applied_buf.len);
    buf_append_cstr(&out, "],\"already_applied\":[");
    if (already_buf.data && already_buf.len > 0) buf_append_mem(&out, already_buf.data, already_buf.len);
    buf_append_cstr(&out, "],\"schema_version\":");
    buf_append_i64(&out, final_ver);
    buf_append_cstr(&out, ",\"epoch\":");
    buf_append_json_cstr(&out, epoch_copy);
    buf_append_char(&out, '}');

    buf_free(&applied_buf);
    buf_free(&already_buf);

    char *res = make_ok_wrap(&out);
    buf_free(&out);
    return res;
}

static char *op_migrations(void) {
    char err[512];
    rf_read_lease lease;
    if (!acquire_reader(&lease, 0, err, sizeof(err))) {
        return make_error_json("%s", err);
    }
    if (!exec_simple_sql(lease.db, "BEGIN;", err, sizeof(err))) {
        release_reader(&lease);
        return make_error_json("failed to start read snapshot: %s", err);
    }

    int64_t schema_ver = meta_get_i64(lease.db, "schema_version", 0);
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        lease.db,
        "SELECT version, name, checksum, applied_at FROM _rf_migrations ORDER BY version ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        snprintf(err, sizeof(err), "%s", sqlite3_errmsg(lease.db));
        sqlite3_exec(lease.db, "ROLLBACK;", NULL, NULL, NULL);
        release_reader(&lease);
        return make_error_json("failed to query migrations: %s", err);
    }

    rf_buf list;
    buf_init_capped(&list, g_max_result_bytes);
    bool first = true;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (!first) buf_append_char(&list, ',');
        first = false;
        buf_append_cstr(&list, "{\"version\":");
        buf_append_i64(&list, sqlite3_column_int64(stmt, 0));
        buf_append_cstr(&list, ",\"name\":");
        buf_append_json_cstr(&list, (const char *)sqlite3_column_text(stmt, 1));
        buf_append_cstr(&list, ",\"checksum\":");
        buf_append_json_cstr(&list, (const char *)sqlite3_column_text(stmt, 2));
        buf_append_cstr(&list, ",\"applied_at\":");
        buf_append_json_cstr(&list, (const char *)sqlite3_column_text(stmt, 3));
        buf_append_char(&list, '}');
        if (list.oom || list.limit_exceeded) break;
    }
    sqlite3_finalize(stmt);
    sqlite3_exec(lease.db, "COMMIT;", NULL, NULL, NULL);
    release_reader(&lease);

    rf_buf out;
    buf_init_capped(&out, g_max_result_bytes);
    buf_append_cstr(&out, "{\"schema_version\":");
    buf_append_i64(&out, schema_ver);
    buf_append_cstr(&out, ",\"migrations\":[");
    if (list.data && list.len > 0) buf_append_mem(&out, list.data, list.len);
    buf_append_cstr(&out, "]}");
    if (list.oom) out.oom = true;
    if (list.limit_exceeded) out.limit_exceeded = true;
    buf_free(&list);

    char *res = make_ok_wrap_capped(&out, g_max_result_bytes);
    buf_free(&out);
    return res;
}

static bool run_sqlite_backup(sqlite3 *dst, sqlite3 *src, char *err_out, size_t err_cap) {
    sqlite3_backup *bk = sqlite3_backup_init(dst, "main", src, "main");
    if (!bk) {
        snprintf(err_out, err_cap, "sqlite3_backup_init failed: %s", sqlite3_errmsg(dst));
        return false;
    }
    int rc;
    do {
        rc = sqlite3_backup_step(bk, 128);
        if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
            sqlite3_sleep(5);
        }
    } while (rc == SQLITE_OK || rc == SQLITE_BUSY || rc == SQLITE_LOCKED);

    int finish_rc = sqlite3_backup_finish(bk);
    if (rc != SQLITE_DONE || finish_rc != SQLITE_OK) {
        snprintf(err_out, err_cap, "sqlite3_backup failed: %s", sqlite3_errmsg(dst));
        return false;
    }
    return true;
}

static bool verify_sqlite_file_integrity(const char *path, char *err_out, size_t err_cap) {
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI, NULL);
    if (rc != SQLITE_OK) {
        snprintf(err_out, err_cap, "cannot open sqlite file '%s': %s",
                 path, db ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        snprintf(err_out, err_cap, "integrity_check failed on '%s': %s", path, sqlite3_errmsg(db));
        sqlite3_close(db);
        return false;
    }
    bool ok = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *txt = (const char *)sqlite3_column_text(stmt, 0);
        if (txt && strcmp(txt, "ok") == 0) {
            ok = (sqlite3_step(stmt) == SQLITE_DONE);
        } else {
            snprintf(err_out, err_cap, "integrity_check failed: %s", txt ? txt : "corrupt");
        }
    } else {
        snprintf(err_out, err_cap, "integrity_check returned no rows");
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return ok;
}

static char *op_backup(const rf_json *req) {
    const char *dest_path = json_as_cstr(json_obj_get(req, "path"));
    if (!dest_path || dest_path[0] == '\0') {
        return make_error_json("backup requires non-empty string field 'path'");
    }
    bool verify = true;
    const rf_json *vnode = json_obj_get(req, "verify");
    if (vnode && vnode->type != RF_JSON_NULL) {
        if (!json_as_bool(vnode, &verify)) {
            return make_error_json("backup 'verify' must be a boolean");
        }
    }
    if (strlen(dest_path) + 32 >= RF_PATH_MAX) {
        return make_error_json("backup path too long");
    }

    char err[512];
    if (!acquire_writer(0, err, sizeof(err))) {
        return make_error_json("%s", err);
    }
    if (!g_is_memory_db && strcmp(dest_path, g_db_path) == 0) {
        release_writer();
        return make_error_json("backup path must differ from live database path");
    }

    char tmp_path[RF_PATH_MAX];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%lld", dest_path, (long long)uv_os_getpid());
    rf_fs_unlink_quiet(tmp_path);

    sqlite3 *dst = NULL;
    int rc = sqlite3_open_v2(
        tmp_path, &dst,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI,
        NULL);
    if (rc != SQLITE_OK) {
        snprintf(err, sizeof(err), "failed to open backup destination '%s': %s",
                 dest_path, dst ? sqlite3_errmsg(dst) : sqlite3_errstr(rc));
        if (dst) sqlite3_close(dst);
        release_writer();
        return make_error_json("%s", err);
    }

    bool ok = run_sqlite_backup(dst, g_writer, err, sizeof(err));
    int64_t head_rev = meta_get_i64(g_writer, "head_revision", 0);
    int64_t schema_ver = meta_get_i64(g_writer, "schema_version", 0);
    char epoch_copy[RF_EPOCH_HEX_LEN + 1];
    snprintf(epoch_copy, sizeof(epoch_copy), "%s", g_epoch);

    if (ok) {
        sqlite3_exec(dst, "PRAGMA journal_mode = DELETE;", NULL, NULL, NULL);
    }
    sqlite3_close(dst);
    release_writer();

    if (!ok) {
        rf_fs_unlink_quiet(tmp_path);
        return make_error_json("%s", err);
    }

    if (verify && !verify_sqlite_file_integrity(tmp_path, err, sizeof(err))) {
        rf_fs_unlink_quiet(tmp_path);
        return make_error_json("backup verification failed: %s", err);
    }

    int ren = rf_fs_replace_file(tmp_path, dest_path);
    if (ren != 0) {
        rf_fs_unlink_quiet(tmp_path);
        return make_error_json("failed to finalize backup '%s': %s", dest_path, uv_strerror(ren));
    }

    char sha[65];
    int64_t nbytes = 0;
    if (!sha256_file_hex(dest_path, sha, &nbytes)) {
        return make_error_json("failed to hash backup file '%s'", dest_path);
    }

    rf_buf out;
    buf_init(&out);
    buf_append_cstr(&out, "{\"path\":");
    buf_append_json_cstr(&out, dest_path);
    buf_append_cstr(&out, ",\"bytes\":");
    buf_append_i64(&out, nbytes);
    buf_append_cstr(&out, ",\"sha256\":");
    buf_append_json_cstr(&out, sha);
    buf_append_cstr(&out, ",\"epoch\":");
    buf_append_json_cstr(&out, epoch_copy);
    buf_append_cstr(&out, ",\"head_revision\":");
    buf_append_i64(&out, head_rev);
    buf_append_cstr(&out, ",\"schema_version\":");
    buf_append_i64(&out, schema_ver);
    buf_append_cstr(&out, ",\"verified\":");
    buf_append_cstr(&out, verify ? "true" : "false");
    buf_append_char(&out, '}');

    char *res = make_ok_wrap(&out);
    buf_free(&out);
    return res;
}

static char *op_restore(const rf_json *req) {
    const char *src_path = json_as_cstr(json_obj_get(req, "path"));
    if (!src_path || src_path[0] == '\0') {
        return make_error_json("restore requires non-empty string field 'path'");
    }
    bool verify = true;
    const rf_json *vnode = json_obj_get(req, "verify");
    if (vnode && vnode->type != RF_JSON_NULL) {
        if (!json_as_bool(vnode, &verify)) {
            return make_error_json("restore 'verify' must be a boolean");
        }
    }
    bool rotate_epoch = true;
    const rf_json *rnode = json_obj_get(req, "rotate_epoch");
    if (rnode && rnode->type != RF_JSON_NULL) {
        if (!json_as_bool(rnode, &rotate_epoch)) {
            return make_error_json("restore 'rotate_epoch' must be a boolean");
        }
    }

    const char *expected_sha = NULL;
    const rf_json *snode = json_obj_get(req, "expected_sha256");
    if (snode && snode->type != RF_JSON_NULL) {
        expected_sha = json_as_cstr(snode);
        if (!expected_sha || expected_sha[0] == '\0') {
            return make_error_json("restore 'expected_sha256' must be a non-empty string or null");
        }
    }

    if (!rf_fs_stat_regular(src_path)) {
        return make_error_json("restore source '%s' does not exist or is not a regular file", src_path);
    }

    if (expected_sha) {
        char actual_sha[65];
        if (!sha256_file_hex(src_path, actual_sha, NULL)) {
            return make_error_json("failed to hash restore source '%s'", src_path);
        }
        if (!ct_str_eq(actual_sha, expected_sha)) {
            return make_error_json("restore_checksum_mismatch: expected %s, got %s",
                                   expected_sha, actual_sha);
        }
    }

    char err[512];
    if (verify && !verify_sqlite_file_integrity(src_path, err, sizeof(err))) {
        return make_error_json("restore source integrity check failed: %s", err);
    }

    sqlite3 *src = NULL;
    int rc = sqlite3_open_v2(src_path, &src, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI, NULL);
    if (rc != SQLITE_OK) {
        snprintf(err, sizeof(err), "failed to open restore source '%s': %s",
                 src_path, src ? sqlite3_errmsg(src) : sqlite3_errstr(rc));
        if (src) sqlite3_close(src);
        return make_error_json("%s", err);
    }

    if (!acquire_writer(0, err, sizeof(err))) {
        sqlite3_close(src);
        return make_error_json("%s", err);
    }
    if (!g_is_memory_db && strcmp(src_path, g_db_path) == 0) {
        release_writer();
        sqlite3_close(src);
        return make_error_json("restore path must differ from live database path");
    }

    char prev_epoch[RF_EPOCH_HEX_LEN + 1];
    snprintf(prev_epoch, sizeof(prev_epoch), "%s", g_epoch);

    drain_and_close_readers_locked(false);

    /* Finalize all writer cached statements and bump schema epoch before overwriting live DB. */
    stmt_cache_destroy(&g_writer_stmt_cache, true);
    stmt_cache_bump_schema_epoch();

    bool ok = run_sqlite_backup(g_writer, src, err, sizeof(err));
    sqlite3_close(src);

    if (!ok) {
        resume_readers_after_drain();
        release_writer();
        return make_error_json("restore failed: %s", err);
    }

    if (!g_is_memory_db) {
        sqlite3_wal_checkpoint_v2(g_writer, "main", SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
    }

    if (!configure_writer_pragmas(g_writer, g_is_memory_db, err, sizeof(err)) ||
        !ensure_internal_schema(g_writer, err, sizeof(err))) {
        resume_readers_after_drain();
        release_writer();
        return make_error_json("post-restore initialization failed: %s", err);
    }

    if (rotate_epoch) {
        char fresh[RF_EPOCH_HEX_LEN + 1];
        generate_epoch_hex(fresh);
        if (!exec_simple_sql(g_writer, "BEGIN IMMEDIATE;", err, sizeof(err)) ||
            !meta_set_str(g_writer, "db_epoch", fresh, err, sizeof(err)) ||
            !exec_simple_sql(g_writer, "COMMIT;", err, sizeof(err))) {
            sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
            resume_readers_after_drain();
            release_writer();
            return make_error_json("failed to rotate epoch on restore: %s", err);
        }
        snprintf(g_epoch, sizeof(g_epoch), "%s", fresh);
    }

    int64_t head_rev = meta_get_i64(g_writer, "head_revision", 0);
    int64_t schema_ver = meta_get_i64(g_writer, "schema_version", 0);
    char cur_epoch[RF_EPOCH_HEX_LEN + 1];
    snprintf(cur_epoch, sizeof(cur_epoch), "%s", g_epoch);

    resume_readers_after_drain();
    release_writer();

    rf_buf out;
    buf_init(&out);
    buf_append_cstr(&out, "{\"restored_from\":");
    buf_append_json_cstr(&out, src_path);
    buf_append_cstr(&out, ",\"previous_epoch\":");
    buf_append_json_cstr(&out, prev_epoch);
    buf_append_cstr(&out, ",\"epoch\":");
    buf_append_json_cstr(&out, cur_epoch);
    buf_append_cstr(&out, ",\"head_revision\":");
    buf_append_i64(&out, head_rev);
    buf_append_cstr(&out, ",\"schema_version\":");
    buf_append_i64(&out, schema_ver);
    buf_append_cstr(&out, ",\"verified\":");
    buf_append_cstr(&out, verify ? "true" : "false");
    buf_append_char(&out, '}');

    char *res = make_ok_wrap(&out);
    buf_free(&out);
    return res;
}

static char *op_verify(void) {
    char err[512];
    rf_read_lease lease;
    if (!acquire_reader(&lease, 0, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    char integrity[256] = "unknown";
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(lease.db, "PRAGMA integrity_check;", -1, &s, NULL) == SQLITE_OK) {
        if (sqlite3_step(s) == SQLITE_ROW) {
            const char *txt = (const char *)sqlite3_column_text(s, 0);
            if (txt) snprintf(integrity, sizeof(integrity), "%s", txt);
        }
        sqlite3_finalize(s);
    }

    rf_buf fk_buf;
    buf_init_capped(&fk_buf, g_max_result_bytes);
    bool first = true;
    if (sqlite3_prepare_v2(lease.db, "PRAGMA foreign_key_check;", -1, &s, NULL) == SQLITE_OK) {
        while (sqlite3_step(s) == SQLITE_ROW) {
            const char *tbl = (const char *)sqlite3_column_text(s, 0);
            int64_t rowid = sqlite3_column_int64(s, 1);
            const char *parent = (const char *)sqlite3_column_text(s, 2);
            char desc[256];
            snprintf(desc, sizeof(desc), "%s(rowid=%" PRId64 ") -> %s",
                     tbl ? tbl : "?", rowid, parent ? parent : "?");
            if (!first) buf_append_char(&fk_buf, ',');
            first = false;
            buf_append_json_cstr(&fk_buf, desc);
            if (fk_buf.oom || fk_buf.limit_exceeded) break;
        }
        sqlite3_finalize(s);
    }

    release_reader(&lease);

    rf_buf out;
    buf_init(&out);
    buf_append_cstr(&out, "{\"integrity\":");
    buf_append_json_cstr(&out, integrity);
    buf_append_cstr(&out, ",\"foreign_key_violations\":[");
    if (fk_buf.data && fk_buf.len > 0) buf_append_mem(&out, fk_buf.data, fk_buf.len);
    buf_append_cstr(&out, "]}");
    if (fk_buf.oom) out.oom = true;
    buf_free(&fk_buf);

    char *res = make_ok_wrap(&out);
    buf_free(&out);
    return res;
}

/* ============================================================================
 * Interactive Request-Scoped Transaction Lease Operations (db.tx_*)
 * ============================================================================ */

static char *op_tx_begin(const rf_json *req) {
    bool is_write = true;
    const rf_json *mode_node = json_obj_get(req, "mode");
    if (mode_node && mode_node->type != RF_JSON_NULL) {
        const char *mode_s = json_as_cstr(mode_node);
        if (!mode_s) {
            return make_error_json("tx_begin 'mode' must be 'write' or 'read'");
        }
        if (strcmp(mode_s, "write") == 0) {
            is_write = true;
        } else if (strcmp(mode_s, "read") == 0) {
            is_write = false;
        } else {
            return make_error_json("tx_begin invalid mode '%s': expected 'write' or 'read'", mode_s);
        }
    }

    uint64_t lease_ms = g_max_lease_ms;
    const rf_json *t_node = json_obj_get(req, "timeout_ms");
    if (!t_node || t_node->type == RF_JSON_NULL) {
        t_node = json_obj_get(req, "lease_ms");
    }
    if (t_node && t_node->type != RF_JSON_NULL) {
        int64_t v = 0;
        if (!json_as_i64(t_node, &v) || v <= 0) {
            return make_error_json("tx_begin 'timeout_ms' must be a positive integer");
        }
        if ((uint64_t)v < lease_ms) lease_ms = (uint64_t)v;
    }

    uint64_t wait_ms = 0;
    const rf_json *w_node = json_obj_get(req, "wait_ms");
    if (w_node && w_node->type != RF_JSON_NULL) {
        int64_t v = 0;
        if (!json_as_i64(w_node, &v) || v <= 0) {
            return make_error_json("tx_begin 'wait_ms' must be a positive integer");
        }
        wait_ms = (uint64_t)v;
    }

    bool has_exp_rev = false;
    int64_t exp_rev = 0;
    const rf_json *exp_node = json_obj_get(req, "expected_revision");
    if (exp_node && exp_node->type != RF_JSON_NULL) {
        if (!is_write) {
            return make_error_json("lease_readonly: 'expected_revision' is only supported for write transaction leases");
        }
        if (!json_as_i64(exp_node, &exp_rev)) {
            return make_error_json("tx_begin 'expected_revision' must be an integer or null");
        }
        has_exp_rev = true;
    }

    uint64_t cur_scope = 0;
    uint64_t cur_gen = 0;
    current_owner_identity(&cur_scope, &cur_gen);

    char err[512];
    char token[RF_LEASE_TOKEN_HEX_LEN + 1];
    char epoch[64] = "";
    int64_t head_rev = 0;

    if (is_write) {
        if (!acquire_writer(wait_ms, err, sizeof(err))) {
            return make_error_json("%s", err);
        }
        if (!exec_simple_sql(g_writer, "BEGIN IMMEDIATE;", err, sizeof(err))) {
            release_writer();
            return make_error_json("failed to begin write transaction lease: %s", err);
        }
        head_rev = meta_get_i64(g_writer, "head_revision", 0);
        if (has_exp_rev && head_rev != exp_rev) {
            sqlite3_exec(g_writer, "ROLLBACK;", NULL, NULL, NULL);
            release_writer();
            return make_error_json("revision_conflict: expected revision %" PRId64 ", actual %" PRId64,
                                   exp_rev, head_rev);
        }
        if (!meta_get_str(g_writer, "db_epoch", epoch, sizeof(epoch))) {
            snprintf(epoch, sizeof(epoch), "%s", g_epoch);
        }
        generate_lease_token_hex(token);
        uint64_t now = uv_hrtime();

        uv_mutex_lock(&g_writer_mu);
        memset(&g_write_lease, 0, sizeof(g_write_lease));
        g_write_lease.active = true;
        g_write_lease.in_op = false;
        g_write_lease.is_write = true;
        g_write_lease.holds_writer = true;
        g_write_lease.reader_slot = -1;
        g_write_lease.db = g_writer;
        snprintf(g_write_lease.token, sizeof(g_write_lease.token), "%s", token);
        g_write_lease.owner_scope = cur_scope;
        g_write_lease.owner_generation = cur_gen;
        g_write_lease.started_ns = now;
        g_write_lease.deadline_ns = now + lease_ms * 1000000ULL;
        g_write_lease.lease_ms = lease_ms;
        uv_mutex_unlock(&g_writer_mu);
    } else {
        rf_read_lease rlease;
        if (!acquire_reader(&rlease, wait_ms, err, sizeof(err))) {
            return make_error_json("%s", err);
        }
        if (!exec_simple_sql(rlease.db, "BEGIN DEFERRED;", err, sizeof(err))) {
            release_reader(&rlease);
            return make_error_json("failed to begin read transaction lease: %s", err);
        }
        /* Pin WAL read snapshot immediately by reading internal metadata inside the transaction. */
        if (!meta_get_str(rlease.db, "db_epoch", epoch, sizeof(epoch))) {
            snprintf(epoch, sizeof(epoch), "%s", g_epoch);
        }
        head_rev = meta_get_i64(rlease.db, "head_revision", 0);
        if (sqlite3_get_autocommit(rlease.db) != 0) {
            release_reader(&rlease);
            return make_error_json("failed to establish read transaction snapshot");
        }
        generate_lease_token_hex(token);
        uint64_t now = uv_hrtime();

        if (rlease.holds_writer) {
            uv_mutex_lock(&g_writer_mu);
            memset(&g_write_lease, 0, sizeof(g_write_lease));
            g_write_lease.active = true;
            g_write_lease.in_op = false;
            g_write_lease.is_write = false;
            g_write_lease.holds_writer = true;
            g_write_lease.reader_slot = -1;
            g_write_lease.db = rlease.db;
            snprintf(g_write_lease.token, sizeof(g_write_lease.token), "%s", token);
            g_write_lease.owner_scope = cur_scope;
            g_write_lease.owner_generation = cur_gen;
            g_write_lease.started_ns = now;
            g_write_lease.deadline_ns = now + lease_ms * 1000000ULL;
            g_write_lease.lease_ms = lease_ms;
            uv_mutex_unlock(&g_writer_mu);
        } else {
            int slot = rlease.slot;
            uv_mutex_lock(&g_readers_mu);
            memset(&g_read_leases[slot], 0, sizeof(g_read_leases[slot]));
            g_read_leases[slot].active = true;
            g_read_leases[slot].in_op = false;
            g_read_leases[slot].is_write = false;
            g_read_leases[slot].holds_writer = false;
            g_read_leases[slot].reader_slot = slot;
            g_read_leases[slot].db = rlease.db;
            snprintf(g_read_leases[slot].token, sizeof(g_read_leases[slot].token), "%s", token);
            g_read_leases[slot].owner_scope = cur_scope;
            g_read_leases[slot].owner_generation = cur_gen;
            g_read_leases[slot].started_ns = now;
            g_read_leases[slot].deadline_ns = now + lease_ms * 1000000ULL;
            g_read_leases[slot].lease_ms = lease_ms;
            g_active_read_leases++;
            uv_mutex_unlock(&g_readers_mu);
        }
    }

    rf_buf out;
    buf_init(&out);
    buf_append_cstr(&out, "{\"lease\":");
    buf_append_json_cstr(&out, token);
    buf_append_cstr(&out, ",\"mode\":");
    buf_append_json_cstr(&out, is_write ? "write" : "read");
    buf_append_cstr(&out, ",\"epoch\":");
    buf_append_json_cstr(&out, epoch);
    buf_append_cstr(&out, ",\"revision\":");
    buf_append_i64(&out, head_rev);
    buf_append_cstr(&out, ",\"expires_in_ms\":");
    buf_append_u64(&out, lease_ms);
    buf_append_char(&out, '}');

    char *res = make_ok_wrap(&out);
    buf_free(&out);
    return res;
}

static char *op_tx_query(const rf_json *req, bool single_row) {
    const char *token = json_as_cstr(json_obj_get(req, "lease"));
    if (!token || token[0] == '\0') {
        return make_error_json("lease_invalid: tx_query requires string field 'lease'");
    }
    const char *sql = json_as_cstr(json_obj_get(req, "sql"));
    if (!sql) {
        return make_error_json("tx_query requires string field 'sql'");
    }
    const rf_json *params = json_obj_get(req, "params");
    bool array_format = false;
    const char *rfmt = json_as_cstr(json_obj_get(req, "row_format"));
    if (rfmt) {
        if (strcmp(rfmt, "array") == 0) array_format = true;
        else if (strcmp(rfmt, "object") != 0) {
            return make_error_json("invalid row_format '%s': expected 'object' or 'array'", rfmt);
        }
    }

    char err[512];
    rf_req_limits lim;
    if (!parse_request_limits(req, &lim, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    rf_tx_handle txh;
    if (!checkout_tx_lease(token, false, &txh, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    rf_prepared_stmt ps;
    if (!acquire_prepared_stmt(txh.db, txh.stmt_cache, sql, RF_AUTH_READONLY, &ps, err, sizeof(err))) {
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        return make_error_json("%s", err);
    }
    sqlite3_stmt *stmt = ps.stmt;
    if (!bind_params(stmt, params, err, sizeof(err))) {
        release_prepared_stmt(&ps, false);
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        return make_error_json("%s", err);
    }

    rf_buf cols_buf, rows_buf;
    buf_init_capped(&cols_buf, lim.max_bytes);
    buf_init_capped(&rows_buf, lim.max_bytes);
    append_columns_array(&cols_buf, stmt);

    uint64_t now = uv_hrtime();
    uint64_t stmt_dl = now + lim.timeout_ms * 1000000ULL;
    uint64_t eff_dl = (txh.deadline_ns < stmt_dl) ? txh.deadline_ns : stmt_dl;

    rf_progress_guard guard;
    stmt_guard_start(txh.db, &guard, eff_dl);

    int64_t row_count = 0;
    bool rows_exceeded = false;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (single_row) {
            if (row_count == 1) {
                stmt_guard_stop(txh.db);
                release_prepared_stmt(&ps, false);
                bool lost = (sqlite3_get_autocommit(txh.db) != 0);
                checkin_tx_lease(&txh, false, lost, false, NULL);
                buf_free(&cols_buf);
                buf_free(&rows_buf);
                return make_error_json("query_one returned more than one row");
            }
            append_row(&rows_buf, stmt, array_format);
            row_count++;
        } else {
            if (row_count >= lim.max_rows) {
                rows_exceeded = true;
                break;
            }
            if (row_count > 0) buf_append_char(&rows_buf, ',');
            append_row(&rows_buf, stmt, array_format);
            row_count++;
        }
        if (rows_buf.oom || rows_buf.limit_exceeded) break;
    }

    stmt_guard_stop(txh.db);

    if (guard.timed_out || uv_hrtime() >= txh.deadline_ns) {
        bool lease_expired = (uv_hrtime() >= txh.deadline_ns);
        release_prepared_stmt(&ps, true);
        if (lease_expired) {
            checkin_tx_lease(&txh, false, true, true, NULL);
            buf_free(&cols_buf);
            buf_free(&rows_buf);
            return make_error_json("lease_timeout: transaction lease expired during query and was rolled back");
        }
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("statement_timeout: statement exceeded duration limit of %" PRIu64 " ms",
                               lim.timeout_ms);
    }
    if (rows_exceeded) {
        release_prepared_stmt(&ps, false);
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("result_rows_limit: query exceeded maximum of %" PRId64 " row(s)",
                               lim.max_rows);
    }
    if (cols_buf.limit_exceeded || rows_buf.limit_exceeded) {
        release_prepared_stmt(&ps, false);
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("result_bytes_limit: query result exceeded maximum size of %zu bytes",
                               lim.max_bytes);
    }
    if (rc != SQLITE_DONE && !rows_buf.oom) {
        snprintf(err, sizeof(err), "query execution failed: %s", sqlite3_errmsg(txh.db));
        release_prepared_stmt(&ps, rc == SQLITE_SCHEMA || rc == SQLITE_IOERR || rc == SQLITE_CORRUPT || rc == SQLITE_INTERRUPT);
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        bool was_to = false;
        bool still_open = checkin_tx_lease(&txh, false, lost, false, &was_to);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        if (!still_open && was_to) {
            return make_error_json("lease_timeout: transaction lease expired during query and was rolled back");
        }
        return make_error_json("%s", err);
    }
    release_prepared_stmt(&ps, false);

    char epoch[64] = "";
    if (!meta_get_str(txh.db, "db_epoch", epoch, sizeof(epoch))) {
        snprintf(epoch, sizeof(epoch), "%s", g_epoch);
    }
    int64_t head_rev = meta_get_i64(txh.db, "head_revision", 0);

    if (sqlite3_get_autocommit(txh.db) != 0) {
        checkin_tx_lease(&txh, false, true, false, NULL);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("authorizer_denied: transaction ended unexpectedly during query");
    }

    bool was_to = false;
    if (!checkin_tx_lease(&txh, false, false, false, &was_to)) {
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        if (was_to) {
            return make_error_json("lease_timeout: transaction lease expired and was rolled back");
        }
        return make_error_json("lease_invalid: transaction lease was aborted and rolled back");
    }

    rf_buf out;
    buf_init_capped(&out, lim.max_bytes);
    if (single_row) {
        buf_append_cstr(&out, "{\"columns\":");
        if (cols_buf.data) buf_append_mem(&out, cols_buf.data, cols_buf.len);
        buf_append_cstr(&out, ",\"found\":");
        buf_append_cstr(&out, row_count == 1 ? "true" : "false");
        buf_append_cstr(&out, ",\"row\":");
        if (row_count == 1 && rows_buf.data) buf_append_mem(&out, rows_buf.data, rows_buf.len);
        else buf_append_cstr(&out, "null");
        buf_append_cstr(&out, ",\"cursor\":{\"epoch\":");
        buf_append_json_cstr(&out, epoch);
        buf_append_cstr(&out, ",\"revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, "}}");
    } else {
        buf_append_cstr(&out, "{\"columns\":");
        if (cols_buf.data) buf_append_mem(&out, cols_buf.data, cols_buf.len);
        buf_append_cstr(&out, ",\"rows\":[");
        if (rows_buf.data && rows_buf.len > 0) buf_append_mem(&out, rows_buf.data, rows_buf.len);
        buf_append_cstr(&out, "],\"row_count\":");
        buf_append_i64(&out, row_count);
        buf_append_cstr(&out, ",\"cursor\":{\"epoch\":");
        buf_append_json_cstr(&out, epoch);
        buf_append_cstr(&out, ",\"revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, "}}");
    }

    if (cols_buf.oom || rows_buf.oom) out.oom = true;
    buf_free(&cols_buf);
    buf_free(&rows_buf);

    char *res = make_ok_wrap_capped(&out, lim.max_bytes);
    buf_free(&out);
    return res;
}

static char *op_tx_exec(const rf_json *req) {
    const char *token = json_as_cstr(json_obj_get(req, "lease"));
    if (!token || token[0] == '\0') {
        return make_error_json("lease_invalid: tx_exec requires string field 'lease'");
    }
    const char *sql = json_as_cstr(json_obj_get(req, "sql"));
    if (!sql) {
        return make_error_json("tx_exec requires string field 'sql'");
    }
    const rf_json *params = json_obj_get(req, "params");
    const rf_json *ev = json_obj_get(req, "event");

    char err[512];
    rf_req_limits lim;
    if (!parse_request_limits(req, &lim, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    rf_tx_handle txh;
    if (!checkout_tx_lease(token, true, &txh, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    rf_prepared_stmt ps;
    if (!acquire_prepared_stmt(txh.db, txh.stmt_cache, sql, RF_AUTH_DML_COMMAND, &ps, err, sizeof(err))) {
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        return make_error_json("%s", err);
    }
    sqlite3_stmt *stmt = ps.stmt;
    if (!bind_params(stmt, params, err, sizeof(err))) {
        release_prepared_stmt(&ps, false);
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        return make_error_json("%s", err);
    }

    rf_buf cols_buf, rows_buf;
    buf_init_capped(&cols_buf, lim.max_bytes);
    buf_init_capped(&rows_buf, lim.max_bytes);
    append_columns_array(&cols_buf, stmt);

    uint64_t now = uv_hrtime();
    uint64_t stmt_dl = now + lim.timeout_ms * 1000000ULL;
    uint64_t eff_dl = (txh.deadline_ns < stmt_dl) ? txh.deadline_ns : stmt_dl;

    rf_progress_guard guard;
    stmt_guard_start(txh.db, &guard, eff_dl);

    int64_t row_count = 0;
    bool rows_exceeded = false;
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (row_count >= lim.max_rows) {
            rows_exceeded = true;
            break;
        }
        if (row_count > 0) buf_append_char(&rows_buf, ',');
        append_row(&rows_buf, stmt, false);
        row_count++;
        if (rows_buf.oom || rows_buf.limit_exceeded) break;
    }

    stmt_guard_stop(txh.db);

    if (guard.timed_out || uv_hrtime() >= txh.deadline_ns) {
        bool lease_expired = (uv_hrtime() >= txh.deadline_ns);
        release_prepared_stmt(&ps, true);
        if (lease_expired) {
            checkin_tx_lease(&txh, false, true, true, NULL);
            buf_free(&cols_buf);
            buf_free(&rows_buf);
            return make_error_json("lease_timeout: transaction lease expired during exec and was rolled back");
        }
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("statement_timeout: statement exceeded duration limit of %" PRIu64 " ms",
                               lim.timeout_ms);
    }
    if (rows_exceeded) {
        release_prepared_stmt(&ps, false);
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("result_rows_limit: exec RETURNING exceeded maximum of %" PRId64 " row(s)",
                               lim.max_rows);
    }
    if (cols_buf.limit_exceeded || rows_buf.limit_exceeded) {
        release_prepared_stmt(&ps, false);
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        checkin_tx_lease(&txh, false, lost, false, NULL);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        return make_error_json("result_bytes_limit: exec result exceeded maximum size of %zu bytes",
                               lim.max_bytes);
    }
    if (rc != SQLITE_DONE && !rows_buf.oom) {
        snprintf(err, sizeof(err), "exec failed: %s", sqlite3_errmsg(txh.db));
        release_prepared_stmt(&ps, rc == SQLITE_SCHEMA || rc == SQLITE_IOERR || rc == SQLITE_CORRUPT || rc == SQLITE_INTERRUPT);
        bool lost = (sqlite3_get_autocommit(txh.db) != 0);
        bool was_to = false;
        bool still_open = checkin_tx_lease(&txh, false, lost, false, &was_to);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        if (!still_open && was_to) {
            return make_error_json("lease_timeout: transaction lease expired during exec and was rolled back");
        }
        return make_error_json("%s", err);
    }
    release_prepared_stmt(&ps, false);

    int64_t changes = (int64_t)sqlite3_changes(txh.db);
    int64_t last_rowid = sqlite3_last_insert_rowid(txh.db);
    int64_t head_rev = meta_get_i64(txh.db, "head_revision", 0);

    rf_buf ev_buf;
    buf_init_capped(&ev_buf, lim.max_bytes);
    bool first_ev = true;
    if (ev && ev->type != RF_JSON_NULL) {
        int64_t ev_rev = 0;
        if (!insert_event_in_tx(txh.db, ev, NULL, NULL, &ev_buf, &first_ev, &ev_rev, err, sizeof(err))) {
            bool lost = (sqlite3_get_autocommit(txh.db) != 0);
            checkin_tx_lease(&txh, false, lost, false, NULL);
            buf_free(&cols_buf);
            buf_free(&rows_buf);
            buf_free(&ev_buf);
            return make_error_json("%s", err);
        }
        if (ev_rev > head_rev) {
            head_rev = ev_rev;
            if (!meta_set_i64(txh.db, "head_revision", head_rev, err, sizeof(err))) {
                bool lost = (sqlite3_get_autocommit(txh.db) != 0);
                checkin_tx_lease(&txh, false, lost, false, NULL);
                buf_free(&cols_buf);
                buf_free(&rows_buf);
                buf_free(&ev_buf);
                return make_error_json("%s", err);
            }
        }
    }

    if (sqlite3_get_autocommit(txh.db) != 0) {
        checkin_tx_lease(&txh, false, true, false, NULL);
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        buf_free(&ev_buf);
        return make_error_json("authorizer_denied: transaction ended unexpectedly during exec");
    }

    char epoch_copy[RF_EPOCH_HEX_LEN + 1];
    snprintf(epoch_copy, sizeof(epoch_copy), "%s", g_epoch);

    bool was_to = false;
    if (!checkin_tx_lease(&txh, true, false, false, &was_to)) {
        buf_free(&cols_buf);
        buf_free(&rows_buf);
        buf_free(&ev_buf);
        if (was_to) {
            return make_error_json("lease_timeout: transaction lease expired and was rolled back");
        }
        return make_error_json("lease_invalid: transaction lease was aborted and rolled back");
    }

    rf_buf out;
    buf_init_capped(&out, lim.max_bytes);
    buf_append_cstr(&out, "{\"changes\":");
    buf_append_i64(&out, changes);
    buf_append_cstr(&out, ",\"last_insert_rowid\":");
    buf_append_i64(&out, last_rowid);
    buf_append_cstr(&out, ",\"columns\":");
    if (cols_buf.data) buf_append_mem(&out, cols_buf.data, cols_buf.len);
    buf_append_cstr(&out, ",\"rows\":[");
    if (rows_buf.data && rows_buf.len > 0) buf_append_mem(&out, rows_buf.data, rows_buf.len);
    buf_append_cstr(&out, "],\"revision\":");
    buf_append_i64(&out, head_rev);
    buf_append_cstr(&out, ",\"epoch\":");
    buf_append_json_cstr(&out, epoch_copy);
    buf_append_cstr(&out, ",\"events\":[");
    if (ev_buf.data && ev_buf.len > 0) buf_append_mem(&out, ev_buf.data, ev_buf.len);
    buf_append_cstr(&out, "]}");

    if (cols_buf.oom || rows_buf.oom || ev_buf.oom) out.oom = true;
    if (cols_buf.limit_exceeded || rows_buf.limit_exceeded || ev_buf.limit_exceeded) out.limit_exceeded = true;
    buf_free(&cols_buf);
    buf_free(&rows_buf);
    buf_free(&ev_buf);

    char *res = make_ok_wrap_capped(&out, lim.max_bytes);
    buf_free(&out);
    return res;
}

static char *op_tx_commit(const rf_json *req) {
    const char *token = json_as_cstr(json_obj_get(req, "lease"));
    if (!token || token[0] == '\0') {
        return make_error_json("lease_invalid: tx_commit requires string field 'lease'");
    }

    const rf_json *events = json_obj_get(req, "events");
    if (events && events->type != RF_JSON_NULL && events->type != RF_JSON_ARRAY) {
        return make_error_json("tx_commit 'events' must be an array or null");
    }

    bool has_exp_rev = false;
    int64_t exp_rev = 0;
    const rf_json *exp_node = json_obj_get(req, "expected_revision");
    if (exp_node && exp_node->type != RF_JSON_NULL) {
        if (!json_as_i64(exp_node, &exp_rev)) {
            return make_error_json("tx_commit 'expected_revision' must be an integer or null");
        }
        has_exp_rev = true;
    }

    char err[512];
    rf_req_limits lim;
    if (!parse_request_limits(req, &lim, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    rf_tx_handle txh;
    if (!checkout_tx_lease(token, false, &txh, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    if (!txh.is_write) {
        if ((events && events->type == RF_JSON_ARRAY && events->u.arr.count > 0) || has_exp_rev) {
            checkin_tx_lease(&txh, false, false, false, NULL);
            return make_error_json("lease_readonly: read-only transaction commit cannot specify events or expected_revision");
        }
        if (uv_hrtime() >= txh.deadline_ns) {
            checkin_tx_lease(&txh, false, true, true, NULL);
            return make_error_json("lease_timeout: transaction lease expired before commit and was rolled back");
        }
        char epoch[64] = "";
        if (!meta_get_str(txh.db, "db_epoch", epoch, sizeof(epoch))) {
            snprintf(epoch, sizeof(epoch), "%s", g_epoch);
        }
        int64_t head_rev = meta_get_i64(txh.db, "head_revision", 0);
        sqlite3_exec(txh.db, "COMMIT;", NULL, NULL, NULL);
        release_tx_lease_after_finish(&txh);

        rf_buf out;
        buf_init(&out);
        buf_append_cstr(&out, "{\"committed\":true,\"mode\":\"read\",\"epoch\":");
        buf_append_json_cstr(&out, epoch);
        buf_append_cstr(&out, ",\"revision\":");
        buf_append_i64(&out, head_rev);
        buf_append_cstr(&out, ",\"events\":[]}");
        char *res = make_ok_wrap(&out);
        buf_free(&out);
        return res;
    }

    /* Write lease commit */
    if (sqlite3_get_autocommit(txh.db) != 0) {
        release_tx_lease_after_finish(&txh);
        return make_error_json("authorizer_denied: transaction ended unexpectedly before commit");
    }

    int64_t head_rev = meta_get_i64(txh.db, "head_revision", 0);
    if (has_exp_rev && head_rev != exp_rev) {
        sqlite3_exec(txh.db, "ROLLBACK;", NULL, NULL, NULL);
        release_tx_lease_after_finish(&txh);
        return make_error_json("revision_conflict: expected revision %" PRId64 ", actual %" PRId64,
                               exp_rev, head_rev);
    }

    rf_buf ev_buf;
    buf_init_capped(&ev_buf, lim.max_bytes);
    bool first_ev = true;
    int64_t new_rev = head_rev;

    if (events && events->type == RF_JSON_ARRAY) {
        for (size_t i = 0; i < events->u.arr.count; i++) {
            int64_t ev_rev = 0;
            if (!insert_event_in_tx(txh.db, events->u.arr.items[i], NULL, NULL,
                                    &ev_buf, &first_ev, &ev_rev, err, sizeof(err))) {
                sqlite3_exec(txh.db, "ROLLBACK;", NULL, NULL, NULL);
                release_tx_lease_after_finish(&txh);
                buf_free(&ev_buf);
                return make_error_json("event %zu: %s", i, err);
            }
            if (ev_buf.limit_exceeded) {
                sqlite3_exec(txh.db, "ROLLBACK;", NULL, NULL, NULL);
                release_tx_lease_after_finish(&txh);
                buf_free(&ev_buf);
                return make_error_json("result_bytes_limit: commit events exceeded maximum size of %zu bytes",
                                       lim.max_bytes);
            }
            if (ev_rev > new_rev) new_rev = ev_rev;
        }
        if (new_rev > head_rev) {
            if (!meta_set_i64(txh.db, "head_revision", new_rev, err, sizeof(err))) {
                sqlite3_exec(txh.db, "ROLLBACK;", NULL, NULL, NULL);
                release_tx_lease_after_finish(&txh);
                buf_free(&ev_buf);
                return make_error_json("failed to update head_revision: %s", err);
            }
        }
    }

    /* Final expiry / abort check immediately prior to durable COMMIT. */
    uv_mutex_lock(&g_writer_mu);
    uint64_t now = uv_hrtime();
    bool aborted = g_write_lease.abort_requested || (now >= g_write_lease.deadline_ns);
    bool was_to = g_write_lease.timed_out || (now >= g_write_lease.deadline_ns);
    uv_mutex_unlock(&g_writer_mu);

    if (aborted) {
        checkin_tx_lease(&txh, false, true, was_to, NULL);
        buf_free(&ev_buf);
        if (was_to) {
            return make_error_json("lease_timeout: transaction lease expired before commit and was rolled back");
        }
        return make_error_json("lease_invalid: transaction lease was aborted before commit and was rolled back");
    }

    if (!exec_simple_sql(txh.db, "COMMIT;", err, sizeof(err))) {
        sqlite3_exec(txh.db, "ROLLBACK;", NULL, NULL, NULL);
        release_tx_lease_after_finish(&txh);
        buf_free(&ev_buf);
        return make_error_json("commit failed: %s", err);
    }

    char epoch_copy[RF_EPOCH_HEX_LEN + 1];
    snprintf(epoch_copy, sizeof(epoch_copy), "%s", g_epoch);
    release_tx_lease_after_finish(&txh);

    rf_buf out;
    buf_init_capped(&out, lim.max_bytes);
    buf_append_cstr(&out, "{\"committed\":true,\"mode\":\"write\",\"epoch\":");
    buf_append_json_cstr(&out, epoch_copy);
    buf_append_cstr(&out, ",\"revision\":");
    buf_append_i64(&out, new_rev);
    buf_append_cstr(&out, ",\"events\":[");
    if (ev_buf.data && ev_buf.len > 0) buf_append_mem(&out, ev_buf.data, ev_buf.len);
    buf_append_cstr(&out, "]}");

    if (ev_buf.oom) out.oom = true;
    if (ev_buf.limit_exceeded) out.limit_exceeded = true;
    buf_free(&ev_buf);

    char *res = make_ok_wrap_capped(&out, lim.max_bytes);
    buf_free(&out);
    return res;
}

static char *op_tx_rollback(const rf_json *req) {
    const char *token = json_as_cstr(json_obj_get(req, "lease"));
    if (!token || token[0] == '\0') {
        return make_error_json("lease_invalid: tx_rollback requires string field 'lease'");
    }

    char err[512];
    rf_tx_handle txh;
    if (!checkout_tx_lease(token, false, &txh, err, sizeof(err))) {
        return make_error_json("%s", err);
    }

    const char *mode_s = txh.is_write ? "write" : "read";
    sqlite3_exec(txh.db, "ROLLBACK;", NULL, NULL, NULL);
    release_tx_lease_after_finish(&txh);

    rf_buf out;
    buf_init(&out);
    buf_append_cstr(&out, "{\"rolled_back\":true,\"mode\":");
    buf_append_json_cstr(&out, mode_s);
    buf_append_char(&out, '}');

    char *res = make_ok_wrap(&out);
    buf_free(&out);
    return res;
}

/* ============================================================================
 * Public Entrypoint: rf_storage
 * ============================================================================ */

char *rf_storage(const char *operation, const char *json) {
    ensure_locks_ready();

    if (!operation || strncmp(operation, "db.", 3) != 0) {
        return make_error_json("invalid operation: expected prefix \"db.\"");
    }

    const char *payload = json;
    if (!payload) payload = "{}";
    while (*payload && isspace((unsigned char)*payload)) payload++;
    if (*payload == '\0') payload = "{}";

    char perr[256];
    rf_json *req = json_parse(payload, perr, sizeof(perr));
    if (!req) {
        return make_error_json("invalid json payload: %s", perr);
    }
    if (req->type != RF_JSON_OBJECT) {
        json_free(req);
        return make_error_json("invalid json payload: root value must be an object");
    }

    char init_err[512];
    if (!ensure_initialized(init_err, sizeof(init_err))) {
        json_free(req);
        return make_error_json("%s", init_err);
    }

    const char *op = operation + 3;
    char *result = NULL;

    if (strcmp(op, "ping") == 0 || strcmp(op, "info") == 0) {
        result = op_info();
    } else if (strcmp(op, "cursor") == 0) {
        result = op_cursor();
    } else if (strcmp(op, "query") == 0) {
        result = op_query(req, false);
    } else if (strcmp(op, "query_one") == 0) {
        result = op_query(req, true);
    } else if (strcmp(op, "exec") == 0) {
        result = op_exec(req);
    } else if (strcmp(op, "command") == 0) {
        result = op_command(req);
    } else if (strcmp(op, "tx_begin") == 0) {
        result = op_tx_begin(req);
    } else if (strcmp(op, "tx_query") == 0) {
        result = op_tx_query(req, false);
    } else if (strcmp(op, "tx_query_one") == 0) {
        result = op_tx_query(req, true);
    } else if (strcmp(op, "tx_exec") == 0) {
        result = op_tx_exec(req);
    } else if (strcmp(op, "tx_commit") == 0) {
        result = op_tx_commit(req);
    } else if (strcmp(op, "tx_rollback") == 0) {
        result = op_tx_rollback(req);
    } else if (strcmp(op, "events") == 0) {
        result = op_events(req);
    } else if (strcmp(op, "prune_events") == 0) {
        result = op_prune_events(req);
    } else if (strcmp(op, "migrate") == 0) {
        result = op_migrate(req);
    } else if (strcmp(op, "migrations") == 0) {
        result = op_migrations();
    } else if (strcmp(op, "backup") == 0) {
        result = op_backup(req);
    } else if (strcmp(op, "restore") == 0) {
        result = op_restore(req);
    } else if (strcmp(op, "verify") == 0) {
        result = op_verify();
    } else {
        result = make_error_json("unknown storage operation: %s", operation);
    }

    json_free(req);
    return result;
}
/* Only group independent, keyed DML requests that are already waiting. All
 * result buffers are private to the writer until the outer COMMIT returns. */
static bool group_sql(const char *sql) {
    if (!sql)
        return false;
    while (isspace((unsigned char)*sql))
        ++sql;
    /* False positives in quoted strings simply select ordinary execution. */
    if (sqlite3_strlike("%rollback%", sql, 0) == 0) return false;
    const char *const verbs[] = {"insert", "update", "delete", "replace"};
    for (size_t i = 0; i < sizeof(verbs) / sizeof(verbs[0]); ++i) {
        size_t n = strlen(verbs[i]);
        if (sqlite3_strnicmp(sql, verbs[i], (int)n) == 0 && isspace((unsigned char)sql[n])) return true;
    }
    return false;
}

static bool groupable(const rf_json *r) {
    if (!r || r->type != RF_JSON_OBJECT)
        return false;
    const rf_json *expected = json_obj_get(r, "expected_revision");
    const rf_json *idem = json_obj_get(r, "idempotency");
    const rf_json *stmts = json_obj_get(r, "statements");
    if ((expected && expected->type != RF_JSON_NULL) || !stmts || stmts->type != RF_JSON_ARRAY ||
        !stmts->u.arr.count)
        return false;
    const char *scope = json_as_cstr(json_obj_get(idem, "scope"));
    const char *key = json_as_cstr(json_obj_get(idem, "key"));
    if (!scope || !*scope || !key || !*key)
        return false;
    for (size_t i = 0; i < stmts->u.arr.count; ++i)
        if (!group_sql(json_as_cstr(json_obj_get(stmts->u.arr.items[i], "sql"))))
            return false;
    return true;
}

/* A savepoint release cannot stand in for a deferred FK check. A trigger or a
 * table-level ROLLBACK conflict action can roll back a containing transaction.
 * Check the current schema after BEGIN IMMEDIATE, including temporary objects. */
static bool group_schema_safe(void) {
    const char *sql =
        "SELECT EXISTS(SELECT 1 FROM (SELECT type,sql FROM main.sqlite_schema "
        "UNION ALL SELECT type,sql FROM temp.sqlite_schema) WHERE type='trigger' OR "
        "(type='table' AND (instr(upper(sql),'DEFERRABLE') OR instr(upper(sql),'ROLLBACK') "
        "OR instr(upper(sql),'VIRTUAL')))) OR (SELECT defer_foreign_keys FROM pragma_defer_foreign_keys)";
    sqlite3_stmt *s = NULL;
    bool safe = sqlite3_prepare_v2(g_writer, sql, -1, &s, NULL) == SQLITE_OK &&
                sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0) == 0;
    sqlite3_finalize(s);
    return safe;
}

int rf_storage_command_group(const char *const *payloads, char **results, unsigned count) {
    if (!payloads || !results || count < 2 || count > RF_STORAGE_COMMAND_GROUP_MAX)
        return RF_GROUP_UNAVAILABLE;
    rf_json *requests[RF_STORAGE_COMMAND_GROUP_MAX] = {0};
    char err[512] = "";
    int outcome = RF_GROUP_UNAVAILABLE;
    for (unsigned i = 0; i < count; ++i) {
        results[i] = NULL;
        if (!payloads[i])
            goto done;
        requests[i] = json_parse(payloads[i], err, sizeof(err));
        if (!groupable(requests[i]))
            goto done;
    }
    if (!ensure_initialized(err, sizeof(err)))
        goto done;
    /* Never create an extra waiter or bypass a pending lease to form a batch. */
    if (!check_scope_no_active_lease("group commit", err, sizeof(err)))
        goto done;
    uv_mutex_lock(&g_writer_mu);
    bool available = g_initialized && g_writer && !g_writer_busy && !g_writer_waiters;
    if (available)
        g_writer_busy = true;
    uv_mutex_unlock(&g_writer_mu);
    if (!available)
        goto done;
    uv_mutex_lock(&g_readers_mu);
    bool leased = g_active_read_leases != 0;
    uv_mutex_unlock(&g_readers_mu);
    if (leased) goto unlock;
    if (!exec_simple_sql(g_writer, "BEGIN IMMEDIATE", err, sizeof(err))) goto failed;
    if (!group_schema_safe()) {
        if (sqlite3_exec(g_writer, "ROLLBACK", NULL, NULL, NULL) != SQLITE_OK)
            goto failed;
        goto unlock;
    }
    bool lost = false;
    for (unsigned i = 0; i < count; ++i) {
        results[i] = command_in_transaction(requests[i], &lost);
        if (lost || sqlite3_get_autocommit(g_writer) || !results[i]) {
            /* An interrupted DML statement can roll back the whole transaction.
             * No COMMIT has been attempted. Use serial execution only after a
             * confirmed rollback, so an innocent neighbour can still commit. */
            if (sqlite3_get_autocommit(g_writer) ||
                sqlite3_exec(g_writer, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK) {
                for (unsigned j = 0; j <= i; ++j) {
                    free(results[j]);
                    results[j] = NULL;
                }
                goto unlock;
            }
            goto failed;
        }
    }
    if (!exec_simple_sql(g_writer, "COMMIT", err, sizeof(err)))
        goto failed;
    outcome = RF_GROUP_COMMITTED;
    goto unlock;
failed:
    if (!*err)
        snprintf(err, sizeof(err), "transaction interrupted: %s", sqlite3_errmsg(g_writer));
    if (!sqlite3_get_autocommit(g_writer))
        sqlite3_exec(g_writer, "ROLLBACK", NULL, NULL, NULL);
    for (unsigned i = 0; i < count; ++i) {
        /* Even a provisional conflict can depend on a member that rolled back. */
        free(results[i]);
        results[i] = make_error_json("group commit failed: %s", err);
    }
    outcome = RF_GROUP_FAILED;
unlock:
    release_writer();
done:
    for (unsigned i = 0; i < count; ++i)
        if (requests[i])
            json_free(requests[i]);
    return outcome;
}
