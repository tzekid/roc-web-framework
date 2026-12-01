/*
 * Incremental inbound request body staging (raw + multipart/form-data).
 *
 * Cross-platform ISO C11 implementation (POSIX: macOS / Linux glibc & musl,
 * and native Windows x64 via Win32 / BCrypt with zero POSIX-only headers).
 */

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wchar.h>
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#endif

#include "upload.h"

#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Constants & Defaults
 * ========================================================================= */

#define RFU_DEFAULT_MAX_BODY_BYTES        (64ULL * 1024ULL * 1024ULL)
#define RFU_DEFAULT_MAX_PART_BYTES        (32ULL * 1024ULL * 1024ULL)
#define RFU_DEFAULT_MAX_DISK_BYTES        (256ULL * 1024ULL * 1024ULL)
#define RFU_DEFAULT_MAX_PARTS             16u
#define RFU_DEFAULT_MAX_FIELDS            64u
#define RFU_DEFAULT_MAX_FIELD_BYTES       (64u * 1024u)
#define RFU_DEFAULT_MAX_TOTAL_FIELD_BYTES (1024u * 1024u)
#define RFU_DEFAULT_MAX_HEADER_BYTES      (16u * 1024u)
#define RFU_DEFAULT_MAX_SESSIONS          32u

#define RFU_MAX_BOUNDARY_LEN              70u
#define RFU_MAX_DELIM_LEN                 (4u + RFU_MAX_BOUNDARY_LEN)
#define RFU_MAX_LWSP_BYTES                128u
#define RFU_MAX_PART_HEADERS              64u
#define RFU_MAX_FILENAME_LEN              128u
#define RFU_MAX_NAME_LEN                  256u
#define RFU_MAX_CTYPE_LEN                 256u
#define RFU_MAX_PATH_SEGMENTS             64u
#define RFU_MAX_REL_PATH_LEN              4096u
#define RFU_COPY_BUF_SIZE                 (64u * 1024u)

#define RFU_TEMP_PREFIX                   ".rf_stg_"
#define RFU_TEMP_SUFFIX                   ".part"
#define RFU_TEMP_NAME_LEN                 (8u + 32u + 5u) /* 45 */

#define RFU_PUB_PREFIX                    ".rf_pub_"
#define RFU_PUB_SUFFIX                    ".tmp"
#define RFU_PUB_NAME_LEN                  (8u + 32u + 4u) /* 44 */

#if defined(__GNUC__) || defined(__clang__)
#define RFU_PRINTF(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define RFU_PRINTF(fmt_idx, arg_idx)
#endif

/* =========================================================================
 * Portable Synchronization & Primitives
 * ========================================================================= */

#ifdef _WIN32
typedef SRWLOCK rfu_mutex_t;
static void rfu_mutex_init(rfu_mutex_t *m) { InitializeSRWLock(m); }
static void rfu_mutex_destroy(rfu_mutex_t *m) { (void)m; }
static void rfu_mutex_lock(rfu_mutex_t *m) { AcquireSRWLockExclusive(m); }
static void rfu_mutex_unlock(rfu_mutex_t *m) { ReleaseSRWLockExclusive(m); }
typedef HANDLE rfu_fd_t;
#define RFU_INVALID_FD INVALID_HANDLE_VALUE
#else
typedef pthread_mutex_t rfu_mutex_t;
static void rfu_mutex_init(rfu_mutex_t *m) { (void)pthread_mutex_init(m, NULL); }
static void rfu_mutex_destroy(rfu_mutex_t *m) { (void)pthread_mutex_destroy(m); }
static void rfu_mutex_lock(rfu_mutex_t *m) { (void)pthread_mutex_lock(m); }
static void rfu_mutex_unlock(rfu_mutex_t *m) { (void)pthread_mutex_unlock(m); }
typedef int rfu_fd_t;
#define RFU_INVALID_FD (-1)
#endif

static void rfu_set_err(char *err, size_t err_cap, const char *msg) {
    if (!err || err_cap == 0) {
        return;
    }
    if (!msg) {
        err[0] = '\0';
        return;
    }
    size_t n = strlen(msg);
    if (n >= err_cap) {
        n = err_cap - 1;
    }
    memcpy(err, msg, n);
    err[n] = '\0';
}

static void RFU_PRINTF(3, 4) rfu_set_errf(char *err, size_t err_cap, const char *fmt, ...) {
    if (!err || err_cap == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(err, err_cap, fmt, ap);
    va_end(ap);
    if (n < 0) {
        err[0] = '\0';
    }
}

static int rfu_ascii_lower(int c) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A' + 'a';
    }
    return c;
}

static int rfu_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = rfu_ascii_lower((unsigned char)*a);
        int cb = rfu_ascii_lower((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        a++;
        b++;
    }
    return rfu_ascii_lower((unsigned char)*a) - rfu_ascii_lower((unsigned char)*b);
}

static bool rfu_slice_eq_ci_cstr(rf_slice s, const char *lit) {
    size_t n = strlen(lit);
    if (s.len != n) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (rfu_ascii_lower((unsigned char)s.ptr[i]) !=
            rfu_ascii_lower((unsigned char)lit[i])) {
            return false;
        }
    }
    return true;
}

static bool rfu_mem_eq_ci(const uint8_t *a, size_t alen, const char *lit) {
    rf_slice s;
    s.ptr = a;
    s.len = alen;
    return rfu_slice_eq_ci_cstr(s, lit);
}

static bool rfu_ct_eq_bytes(const void *a, const void *b, size_t len) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(pa[i] ^ pb[i]);
    }
    return diff == 0;
}

static bool rfu_ct_eq_hex_ci(const char *a, const char *b, size_t len) {
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ca = (unsigned char)rfu_ascii_lower((unsigned char)a[i]);
        unsigned char cb = (unsigned char)rfu_ascii_lower((unsigned char)b[i]);
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

static char *rfu_strndup(const char *s, size_t n) {
    char *out = (char *)malloc(n + 1);
    if (!out) {
        return NULL;
    }
    if (n > 0) {
        memcpy(out, s, n);
    }
    out[n] = '\0';
    return out;
}

static char *rfu_strdup(const char *s) {
    return rfu_strndup(s ? s : "", s ? strlen(s) : 0);
}

static bool rfu_is_hex_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int rfu_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool rfu_is_valid_hex(const char *s, size_t expected_len) {
    if (!s) return false;
    for (size_t i = 0; i < expected_len; i++) {
        if (!rfu_is_hex_char(s[i])) {
            return false;
        }
    }
    return s[expected_len] == '\0';
}

static bool rfu_random_bytes(uint8_t *out, size_t len) {
    if (len == 0) {
        return true;
    }
#ifdef _WIN32
    NTSTATUS st = BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return st >= 0;
#elif defined(__APPLE__)
    arc4random_buf(out, len);
    return true;
#else
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, out + got, len - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return false;
        }
        if (r == 0) {
            close(fd);
            return false;
        }
        got += (size_t)r;
    }
    close(fd);
    return true;
#endif
}

static bool rfu_random_hex(char *out, size_t nbytes) {
    static const char hex[] = "0123456789abcdef";
    uint8_t raw[64];
    if (nbytes > sizeof(raw)) {
        return false;
    }
    if (!rfu_random_bytes(raw, nbytes)) {
        return false;
    }
    for (size_t i = 0; i < nbytes; i++) {
        out[i * 2] = hex[(raw[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = hex[raw[i] & 0x0Fu];
    }
    out[nbytes * 2] = '\0';
    return true;
}

/* Portable substring search on raw byte buffers. */
static const uint8_t *rfu_memmem(const uint8_t *hay, size_t hay_len,
                                 const uint8_t *needle, size_t needle_len) {
    if (needle_len == 0) {
        return hay;
    }
    if (hay_len < needle_len) {
        return NULL;
    }
    const uint8_t *cur = hay;
    const uint8_t *end = hay + (hay_len - needle_len);
    uint8_t first = needle[0];
    while (cur <= end) {
        const uint8_t *hit = (const uint8_t *)memchr(cur, first, (size_t)(end - cur) + 1u);
        if (!hit) {
            return NULL;
        }
        if (needle_len == 1 || memcmp(hit + 1, needle + 1, needle_len - 1) == 0) {
            return hit;
        }
        cur = hit + 1;
    }
    return NULL;
}

static bool rfu_is_valid_utf8(const uint8_t *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = s[i];
        if (b0 < 0x80u) {
            i++;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            if (i + 1 >= len) return false;
            uint8_t b1 = s[i + 1];
            if ((b1 & 0xC0u) != 0x80u) return false;
            uint32_t cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(b1 & 0x3Fu);
            if (cp < 0x80u) return false;
            i += 2;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            if (i + 2 >= len) return false;
            uint8_t b1 = s[i + 1], b2 = s[i + 2];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
            uint32_t cp = ((uint32_t)(b0 & 0x0Fu) << 12) |
                          ((uint32_t)(b1 & 0x3Fu) << 6) |
                          (uint32_t)(b2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) return false;
            i += 3;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            if (i + 3 >= len) return false;
            uint8_t b1 = s[i + 1], b2 = s[i + 2], b3 = s[i + 3];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
                return false;
            }
            uint32_t cp = ((uint32_t)(b0 & 0x07u) << 18) |
                          ((uint32_t)(b1 & 0x3Fu) << 12) |
                          ((uint32_t)(b2 & 0x3Fu) << 6) |
                          (uint32_t)(b3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

/* =========================================================================
 * Self-Contained FIPS 180-4 SHA-256
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t buf[64];
    size_t buf_len;
} rfu_sha256_ctx;

static const uint32_t RFU_SHA256_K[64] = {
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

static uint32_t rfu_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void rfu_sha256_block(rfu_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rfu_rotr32(w[i - 15], 7) ^ rfu_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rfu_rotr32(w[i - 2], 17) ^ rfu_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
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
        uint32_t S1 = rfu_rotr32(e, 6) ^ rfu_rotr32(e, 11) ^ rfu_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + RFU_SHA256_K[i] + w[i];
        uint32_t S0 = rfu_rotr32(a, 2) ^ rfu_rotr32(a, 13) ^ rfu_rotr32(a, 22);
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

static void rfu_sha256_init(rfu_sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

static void rfu_sha256_update(rfu_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    if (len == 0) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    if (ctx->buf_len > 0) {
        size_t need = 64u - ctx->buf_len;
        size_t take = len < need ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 64u) {
            rfu_sha256_block(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len >= 64u) {
        rfu_sha256_block(ctx, data);
        data += 64u;
        len -= 64u;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static void rfu_sha256_final_hex(rfu_sha256_ctx *ctx, char out[RF_UPLOAD_SHA256_LEN + 1]) {
    static const char hex[] = "0123456789abcdef";
    uint64_t total_bits = ctx->total_len * 8ULL;

    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        rfu_sha256_block(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(total_bits >> (56 - i * 8));
    }
    rfu_sha256_block(ctx, ctx->buf);

    for (int i = 0; i < 8; i++) {
        uint32_t v = ctx->state[i];
        out[i * 8 + 0] = hex[(v >> 28) & 0x0Fu];
        out[i * 8 + 1] = hex[(v >> 24) & 0x0Fu];
        out[i * 8 + 2] = hex[(v >> 20) & 0x0Fu];
        out[i * 8 + 3] = hex[(v >> 16) & 0x0Fu];
        out[i * 8 + 4] = hex[(v >> 12) & 0x0Fu];
        out[i * 8 + 5] = hex[(v >> 8) & 0x0Fu];
        out[i * 8 + 6] = hex[(v >> 4) & 0x0Fu];
        out[i * 8 + 7] = hex[v & 0x0Fu];
    }
    out[RF_UPLOAD_SHA256_LEN] = '\0';
}

/* =========================================================================
 * Growable Byte Buffer (with Explicit Optional Limit)
 * ========================================================================= */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} rfu_buf;

static void rfu_buf_init(rfu_buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void rfu_buf_free(rfu_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool rfu_buf_reserve(rfu_buf *b, size_t extra) {
    if (extra > SIZE_MAX - b->len - 1u) {
        return false;
    }
    size_t need = b->len + extra + 1u;
    if (need <= b->cap) {
        return true;
    }
    size_t ncap = b->cap ? b->cap : 256u;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = need;
            break;
        }
        ncap *= 2u;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, ncap);
    if (!p) {
        return false;
    }
    b->data = p;
    b->cap = ncap;
    return true;
}

static bool rfu_buf_append(rfu_buf *b, const void *src, size_t len) {
    if (len == 0) {
        return true;
    }
    if (!rfu_buf_reserve(b, len)) {
        return false;
    }
    memcpy(b->data + b->len, src, len);
    b->len += len;
    b->data[b->len] = '\0';
    return true;
}

static bool rfu_buf_append_cstr(rfu_buf *b, const char *s) {
    return rfu_buf_append(b, s, strlen(s));
}

static bool rfu_buf_append_byte(rfu_buf *b, uint8_t c) {
    return rfu_buf_append(b, &c, 1);
}

static bool rfu_buf_append_u64(rfu_buf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return false;
    }
    return rfu_buf_append(b, tmp, (size_t)n);
}

static bool rfu_buf_append_json_str(rfu_buf *b, const uint8_t *s, size_t len) {
    static const char hex[] = "0123456789abcdef";
    if (!rfu_buf_append_byte(b, '"')) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t c = s[i];
        switch (c) {
            case '"':  if (!rfu_buf_append(b, "\\\"", 2)) return false; break;
            case '\\': if (!rfu_buf_append(b, "\\\\", 2)) return false; break;
            case '\b': if (!rfu_buf_append(b, "\\b", 2)) return false; break;
            case '\f': if (!rfu_buf_append(b, "\\f", 2)) return false; break;
            case '\n': if (!rfu_buf_append(b, "\\n", 2)) return false; break;
            case '\r': if (!rfu_buf_append(b, "\\r", 2)) return false; break;
            case '\t': if (!rfu_buf_append(b, "\\t", 2)) return false; break;
            default:
                if (c < 0x20u) {
                    char esc[6];
                    esc[0] = '\\';
                    esc[1] = 'u';
                    esc[2] = '0';
                    esc[3] = '0';
                    esc[4] = hex[(c >> 4) & 0x0Fu];
                    esc[5] = hex[c & 0x0Fu];
                    if (!rfu_buf_append(b, esc, 6)) return false;
                } else {
                    if (!rfu_buf_append_byte(b, c)) return false;
                }
                break;
        }
    }
    return rfu_buf_append_byte(b, '"');
}

static bool rfu_buf_append_json_cstr(rfu_buf *b, const char *s) {
    const char *p = s ? s : "";
    return rfu_buf_append_json_str(b, (const uint8_t *)p, strlen(p));
}

static bool rfu_buf_append_base64(rfu_buf *b, const uint8_t *data, size_t len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0;
    while (i < len) {
        uint32_t o0 = data[i++];
        bool has1 = i < len;
        uint32_t o1 = has1 ? data[i++] : 0;
        bool has2 = i < len;
        uint32_t o2 = has2 ? data[i++] : 0;
        uint32_t triple = (o0 << 16) | (o1 << 8) | o2;
        char out[4];
        out[0] = tbl[(triple >> 18) & 0x3Fu];
        out[1] = tbl[(triple >> 12) & 0x3Fu];
        out[2] = has1 ? tbl[(triple >> 6) & 0x3Fu] : '=';
        out[3] = has2 ? tbl[triple & 0x3Fu] : '=';
        if (!rfu_buf_append(b, out, 4)) {
            return false;
        }
    }
    return true;
}

/* =========================================================================
 * Platform Filesystem Helpers (POSIX + Native Windows x64)
 * ========================================================================= */

#ifdef _WIN32

static wchar_t *rfu_utf8_to_wide(const char *utf8) {
    if (!utf8) {
        return NULL;
    }
    size_t slen = strlen(utf8);
    if (slen == 0) {
        wchar_t *empty = (wchar_t *)calloc(1, sizeof(wchar_t));
        return empty;
    }
    if (slen > (size_t)INT_MAX) {
        return NULL;
    }
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, (int)slen, NULL, 0);
    if (needed <= 0) {
        return NULL;
    }
    wchar_t *w = (wchar_t *)malloc(((size_t)needed + 1u) * sizeof(wchar_t));
    if (!w) {
        return NULL;
    }
    int wrote = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, (int)slen, w, needed);
    if (wrote <= 0) {
        free(w);
        return NULL;
    }
    w[wrote] = L'\0';
    return w;
}

static wchar_t *rfu_join_wide(const wchar_t *dir, const wchar_t *child) {
    size_t dl = wcslen(dir);
    size_t cl = wcslen(child);
    bool need_sep = (dl > 0 && dir[dl - 1] != L'\\' && dir[dl - 1] != L'/');
    size_t total = dl + (need_sep ? 1u : 0u) + cl;
    wchar_t *out = (wchar_t *)malloc((total + 1u) * sizeof(wchar_t));
    if (!out) {
        return NULL;
    }
    memcpy(out, dir, dl * sizeof(wchar_t));
    size_t pos = dl;
    if (need_sep) {
        out[pos++] = L'\\';
    }
    memcpy(out + pos, child, cl * sizeof(wchar_t));
    out[pos + cl] = L'\0';
    return out;
}

static bool rfu_win_is_reserved_segment(const char *seg, size_t len) {
    if (len == 0) {
        return true;
    }
    if (seg[len - 1] == ' ' || seg[len - 1] == '.') {
        return true;
    }
    /* Base name before first '.' */
    size_t base_len = 0;
    while (base_len < len && seg[base_len] != '.') {
        base_len++;
    }
    if (base_len == 3) {
        if (rfu_mem_eq_ci((const uint8_t *)seg, 3, "CON") ||
            rfu_mem_eq_ci((const uint8_t *)seg, 3, "PRN") ||
            rfu_mem_eq_ci((const uint8_t *)seg, 3, "AUX") ||
            rfu_mem_eq_ci((const uint8_t *)seg, 3, "NUL")) {
            return true;
        }
    } else if (base_len == 4) {
        if ((rfu_mem_eq_ci((const uint8_t *)seg, 3, "COM") ||
             rfu_mem_eq_ci((const uint8_t *)seg, 3, "LPT")) &&
            seg[3] >= '1' && seg[3] <= '9') {
            return true;
        }
    }
    return false;
}

static uint64_t rfu_now_ms(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui;
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    /* 100ns ticks since 1601 -> ms since 1970 */
    const uint64_t EPOCH_DIFF_100NS = 116444736000000000ULL;
    if (ui.QuadPart < EPOCH_DIFF_100NS) {
        return 0;
    }
    return (ui.QuadPart - EPOCH_DIFF_100NS) / 10000ULL;
}

static void rfu_fd_close(rfu_fd_t *fd) {
    if (*fd != RFU_INVALID_FD) {
        CloseHandle(*fd);
        *fd = RFU_INVALID_FD;
    }
}

static rf_upload_status rfu_fd_write_all(rfu_fd_t fd, const uint8_t *data, size_t len,
                                         size_t *out_written, char *err, size_t err_cap) {
    size_t done = 0;
    while (done < len) {
        size_t rem = len - done;
        DWORD chunk = rem > (16u * 1024u * 1024u) ? (DWORD)(16u * 1024u * 1024u) : (DWORD)rem;
        DWORD wrote = 0;
        if (!WriteFile(fd, data + done, chunk, &wrote, NULL)) {
            DWORD gle = GetLastError();
            if (out_written) *out_written = done;
            if (gle == ERROR_DISK_FULL || gle == ERROR_HANDLE_DISK_FULL) {
                rfu_set_err(err, err_cap, "staging filesystem full");
                return RF_UPLOAD_ERR_DISK_QUOTA;
            }
            rfu_set_errf(err, err_cap, "write failed (win32 error %lu)", (unsigned long)gle);
            return RF_UPLOAD_ERR_IO;
        }
        if (wrote == 0) {
            if (out_written) *out_written = done;
            rfu_set_err(err, err_cap, "short write (0 bytes)");
            return RF_UPLOAD_ERR_IO;
        }
        done += (size_t)wrote;
    }
    if (out_written) *out_written = done;
    return RF_UPLOAD_OK;
}

static bool rfu_fd_sync(rfu_fd_t fd) {
    return FlushFileBuffers(fd) != 0;
}

#else /* POSIX */

static uint64_t rfu_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void rfu_fd_close(rfu_fd_t *fd) {
    if (*fd != RFU_INVALID_FD) {
        while (close(*fd) < 0 && errno == EINTR) {
            /* retry */
        }
        *fd = RFU_INVALID_FD;
    }
}

static rf_upload_status rfu_fd_write_all(rfu_fd_t fd, const uint8_t *data, size_t len,
                                         size_t *out_written, char *err, size_t err_cap) {
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, data + done, len - done);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            int e = errno;
            if (out_written) *out_written = done;
            if (e == ENOSPC
#ifdef EDQUOT
                || e == EDQUOT
#endif
            ) {
                rfu_set_err(err, err_cap, "staging filesystem full");
                return RF_UPLOAD_ERR_DISK_QUOTA;
            }
            rfu_set_errf(err, err_cap, "write failed (errno %d)", e);
            return RF_UPLOAD_ERR_IO;
        }
        if (w == 0) {
            if (out_written) *out_written = done;
            rfu_set_err(err, err_cap, "short write (0 bytes)");
            return RF_UPLOAD_ERR_IO;
        }
        done += (size_t)w;
    }
    if (out_written) *out_written = done;
    return RF_UPLOAD_OK;
}

static bool rfu_fd_sync(rfu_fd_t fd) {
    while (fsync(fd) < 0) {
        if (errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

#endif

/* =========================================================================
 * Core Data Structures
 * ========================================================================= */

typedef struct {
    size_t index;
    rf_upload_part_kind kind;
    bool consumed;
    bool busy;

    /* One-shot sequential reader state for request-scoped chunked reads. */
    bool reader_opened;
    uint64_t read_offset;
    uint64_t read_total_limit;
    rfu_fd_t read_fd;

    char *name;
    char *safe_filename;
    char *content_type;
    uint64_t bytes;
    uint64_t disk_bytes; /* Currently accounted in store->staged_disk_bytes */
    char sha256[RF_UPLOAD_SHA256_LEN + 1];

    /* Only for RF_UPLOAD_PART_FILE / RF_UPLOAD_PART_RAW: filename inside staging_root. */
    char temp_name[RFU_TEMP_NAME_LEN + 1];

    /* Only for RF_UPLOAD_PART_FIELD: bounded in-memory value. */
    uint8_t *field_data;
    size_t field_len;
    bool field_is_utf8;
} rfu_part;

struct rf_upload_handle {
    rf_upload_store *store;
    char token[RF_UPLOAD_TOKEN_LEN + 1];
    rf_upload_mode mode;
    uint64_t total_body_bytes;
    uint64_t staged_disk_bytes;

    rfu_part *parts;
    size_t part_count;

    uint32_t in_flight_ops;
    bool token_revoked;
    bool released;

    struct rf_upload_handle *prev;
    struct rf_upload_handle *next;
};

typedef enum {
    MP_PREAMBLE = 0,
    MP_AFTER_BOUNDARY,
    MP_AFTER_DASH,
    MP_AFTER_LWSP_CR,
    MP_HEADERS,
    MP_PART_BODY,
    MP_CLOSING_LWSP,
    MP_CLOSING_CR,
    MP_EPILOGUE
} rfu_mp_state;

struct rf_upload_writer {
    rf_upload_store *store;
    rf_upload_mode mode;
    int64_t declared_length;
    uint64_t total_body_bytes;
    uint64_t staged_disk_bytes;
    size_t staged_files;

    bool failed;
    rf_upload_status fail_status;
    char fail_err[256];

    /* Parts accumulated so far. */
    rfu_part *parts;
    size_t part_count;
    size_t part_cap;
    size_t file_part_count;
    size_t field_part_count;
    size_t total_field_bytes;

    /* Active part streaming state. */
    bool part_open;
    rfu_fd_t cur_fd;
    rfu_sha256_ctx cur_sha;
    rfu_buf cur_field_buf;

    /* Raw mode metadata. */
    char raw_content_type[RFU_MAX_CTYPE_LEN + 1];

    /* Multipart streaming parser state. */
    char boundary[RFU_MAX_BOUNDARY_LEN + 1];
    size_t boundary_len;
    uint8_t delim[RFU_MAX_DELIM_LEN + 1]; /* "\r\n--" + boundary */
    size_t delim_len;

    rfu_mp_state mp_state;
    rfu_buf hdr_buf;
    uint8_t tail[RFU_MAX_DELIM_LEN];
    size_t tail_len;
    size_t lwsp_count;
    size_t epilogue_bytes;
    bool seen_closing_boundary;
};

struct rf_upload_store {
    rf_upload_config cfg;
    rfu_mutex_t mu;

#ifdef _WIN32
    wchar_t *staging_root_w;
#else
    int staging_dir_fd;
#endif

    size_t active_writers;
    size_t active_handles;
    size_t active_sessions;
    size_t staged_files;
    uint64_t staged_disk_bytes;

    uint64_t total_completed;
    uint64_t total_aborted;
    uint64_t total_published;
    uint64_t total_discarded;

    rf_upload_handle *handles_head;
};

/* =========================================================================
 * Staging Directory File Operations (Same-Directory Private Temp Files)
 * ========================================================================= */

static bool rfu_is_staging_temp_name(const char *name) {
    if (!name) return false;
    size_t n = strlen(name);
    if (n != RFU_TEMP_NAME_LEN) return false;
    if (memcmp(name, RFU_TEMP_PREFIX, 8) != 0) return false;
    if (memcmp(name + 8 + 32, RFU_TEMP_SUFFIX, 5) != 0) return false;
    for (size_t i = 0; i < 32; i++) {
        char c = name[8 + i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

static rf_upload_status rfu_create_staged_file(rf_upload_store *store,
                                               char out_name[RFU_TEMP_NAME_LEN + 1],
                                               rfu_fd_t *out_fd,
                                               char *err,
                                               size_t err_cap) {
    *out_fd = RFU_INVALID_FD;
    out_name[0] = '\0';

    for (int attempt = 0; attempt < 8; attempt++) {
        char rnd[33];
        if (!rfu_random_hex(rnd, 16)) {
            rfu_set_err(err, err_cap, "failed to generate random temp filename");
            return RF_UPLOAD_ERR_IO;
        }
        snprintf(out_name, RFU_TEMP_NAME_LEN + 1, "%s%s%s",
                 RFU_TEMP_PREFIX, rnd, RFU_TEMP_SUFFIX);

#ifdef _WIN32
        wchar_t *name_w = rfu_utf8_to_wide(out_name);
        if (!name_w) {
            return RF_UPLOAD_ERR_OOM;
        }
        wchar_t *full_w = rfu_join_wide(store->staging_root_w, name_w);
        free(name_w);
        if (!full_w) {
            return RF_UPLOAD_ERR_OOM;
        }
        HANDLE h = CreateFileW(
            full_w,
            GENERIC_READ | GENERIC_WRITE,
            0, /* Exclusive access: private to this handle while writing */
            NULL,
            CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT,
            NULL);
        DWORD gle = GetLastError();
        free(full_w);
        if (h != INVALID_HANDLE_VALUE) {
            *out_fd = h;
            return RF_UPLOAD_OK;
        }
        if (gle == ERROR_FILE_EXISTS || gle == ERROR_ALREADY_EXISTS) {
            continue;
        }
        if (gle == ERROR_DISK_FULL || gle == ERROR_HANDLE_DISK_FULL) {
            out_name[0] = '\0';
            rfu_set_err(err, err_cap, "staging filesystem full");
            return RF_UPLOAD_ERR_DISK_QUOTA;
        }
        out_name[0] = '\0';
        rfu_set_errf(err, err_cap, "failed to create staging temp file (win32 error %lu)",
                     (unsigned long)gle);
        return RF_UPLOAD_ERR_IO;
#else
        int fd = openat(store->staging_dir_fd, out_name,
                        O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC,
                        (mode_t)0600);
        if (fd >= 0) {
            *out_fd = fd;
            return RF_UPLOAD_OK;
        }
        int e = errno;
        if (e == EEXIST) {
            continue;
        }
        if (e == ENOSPC
#ifdef EDQUOT
            || e == EDQUOT
#endif
        ) {
            out_name[0] = '\0';
            rfu_set_err(err, err_cap, "staging filesystem full");
            return RF_UPLOAD_ERR_DISK_QUOTA;
        }
        out_name[0] = '\0';
        rfu_set_errf(err, err_cap, "failed to create staging temp file (errno %d)", e);
        return RF_UPLOAD_ERR_IO;
#endif
    }

    out_name[0] = '\0';
    rfu_set_err(err, err_cap, "failed to allocate unique staging temp filename");
    return RF_UPLOAD_ERR_IO;
}

static void rfu_unlink_staged_file(rf_upload_store *store, const char *temp_name) {
    if (!store || !temp_name || !temp_name[0]) {
        return;
    }
    if (!rfu_is_staging_temp_name(temp_name)) {
        return;
    }
#ifdef _WIN32
    wchar_t *name_w = rfu_utf8_to_wide(temp_name);
    if (!name_w) return;
    wchar_t *full_w = rfu_join_wide(store->staging_root_w, name_w);
    free(name_w);
    if (!full_w) return;
    (void)DeleteFileW(full_w);
    free(full_w);
#else
    (void)unlinkat(store->staging_dir_fd, temp_name, 0);
#endif
}

/* =========================================================================
 * Part & Handle Helpers
 * ========================================================================= */

static void rfu_part_free_fields(rfu_part *p) {
    rfu_fd_close(&p->read_fd);
    free(p->name);
    free(p->safe_filename);
    free(p->content_type);
    free(p->field_data);
    p->name = NULL;
    p->safe_filename = NULL;
    p->content_type = NULL;
    p->field_data = NULL;
    p->field_len = 0;
}

static void rfu_handle_destroy_unlocked_files(rf_upload_store *store, rfu_part *parts, size_t count) {
    if (!parts) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        if (parts[i].temp_name[0] != '\0') {
            rfu_unlink_staged_file(store, parts[i].temp_name);
            parts[i].temp_name[0] = '\0';
        }
        rfu_part_free_fields(&parts[i]);
    }
    free(parts);
}

static void rfu_sanitize_filename(const uint8_t *raw, size_t raw_len,
                                  char out[RFU_MAX_FILENAME_LEN + 1]) {
    if (!raw || raw_len == 0) {
        out[0] = '\0';
        return;
    }
    /* Strip directory components (both '/' and '\\'). */
    size_t start = 0;
    for (size_t i = 0; i < raw_len; i++) {
        if (raw[i] == '/' || raw[i] == '\\') {
            start = i + 1;
        }
    }
    const uint8_t *base = raw + start;
    size_t blen = raw_len - start;

    /* Skip leading dots and whitespace. */
    while (blen > 0 && (base[0] == '.' || base[0] == ' ' || base[0] == '\t')) {
        base++;
        blen--;
    }

    size_t pos = 0;
    for (size_t i = 0; i < blen && pos < RFU_MAX_FILENAME_LEN; i++) {
        unsigned char c = base[i];
        if ((c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') ||
            c == '.' || c == '-' || c == '_') {
            /* Collapse consecutive dots to prevent ".." inside sanitized names. */
            if (c == '.' && pos > 0 && out[pos - 1] == '.') {
                out[pos++] = '_';
            } else {
                out[pos++] = (char)c;
            }
        } else {
            out[pos++] = '_';
        }
    }

    /* Strip trailing dots/spaces/underscores? Keep underscores, strip trailing dots. */
    while (pos > 0 && (out[pos - 1] == '.' || out[pos - 1] == ' ')) {
        pos--;
    }
    out[pos] = '\0';

    if (pos == 0 || strcmp(out, ".") == 0 || strcmp(out, "..") == 0) {
        memcpy(out, "upload", 7);
    }
}

static bool rfu_sanitize_token_str(const uint8_t *raw, size_t len,
                                   char *out, size_t out_cap) {
    if (out_cap == 0) return false;
    size_t n = 0;
    for (size_t i = 0; i < len && n + 1 < out_cap; i++) {
        unsigned char c = raw[i];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
        out[n++] = (char)c;
    }
    out[n] = '\0';
    return true;
}

/* =========================================================================
 * Status Helpers
 * ========================================================================= */

unsigned rf_upload_http_status(rf_upload_status status) {
    switch (status) {
        case RF_UPLOAD_OK:                 return 200u;
        case RF_UPLOAD_ERR_INVALID:        return 400u;
        case RF_UPLOAD_ERR_BAD_REQUEST:    return 400u;
        case RF_UPLOAD_ERR_TOO_LARGE:      return 413u;
        case RF_UPLOAD_ERR_DISK_QUOTA:     return 507u;
        case RF_UPLOAD_ERR_LIMIT:          return 503u;
        case RF_UPLOAD_ERR_NOT_FOUND:      return 404u;
        case RF_UPLOAD_ERR_ALREADY_CONSUMED: return 409u;
        case RF_UPLOAD_ERR_ALREADY_EXISTS: return 409u;
        case RF_UPLOAD_ERR_PATH_ESCAPE:    return 403u;
        case RF_UPLOAD_ERR_SHA_MISMATCH:   return 409u;
        case RF_UPLOAD_ERR_IO:             return 500u;
        case RF_UPLOAD_ERR_OOM:            return 500u;
        default:                           return 500u;
    }
}

const char *rf_upload_status_code(rf_upload_status status) {
    switch (status) {
        case RF_UPLOAD_OK:                 return "ok";
        case RF_UPLOAD_ERR_INVALID:        return "invalid_argument";
        case RF_UPLOAD_ERR_BAD_REQUEST:    return "bad_request";
        case RF_UPLOAD_ERR_TOO_LARGE:      return "payload_too_large";
        case RF_UPLOAD_ERR_DISK_QUOTA:     return "disk_quota_exceeded";
        case RF_UPLOAD_ERR_LIMIT:          return "session_limit_exceeded";
        case RF_UPLOAD_ERR_NOT_FOUND:      return "not_found";
        case RF_UPLOAD_ERR_ALREADY_CONSUMED: return "already_consumed";
        case RF_UPLOAD_ERR_ALREADY_EXISTS: return "already_exists";
        case RF_UPLOAD_ERR_PATH_ESCAPE:    return "path_escape";
        case RF_UPLOAD_ERR_SHA_MISMATCH:   return "sha256_mismatch";
        case RF_UPLOAD_ERR_IO:             return "io_error";
        case RF_UPLOAD_ERR_OOM:            return "out_of_memory";
        default:                           return "internal_error";
    }
}

/* =========================================================================
 * Configuration & Route Selection
 * ========================================================================= */

void rf_upload_config_init(rf_upload_config *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->max_body_bytes = RFU_DEFAULT_MAX_BODY_BYTES;
    cfg->max_part_bytes = RFU_DEFAULT_MAX_PART_BYTES;
    cfg->max_aggregate_disk_bytes = RFU_DEFAULT_MAX_DISK_BYTES;
    cfg->max_parts = RFU_DEFAULT_MAX_PARTS;
    cfg->max_fields = RFU_DEFAULT_MAX_FIELDS;
    cfg->max_field_bytes = RFU_DEFAULT_MAX_FIELD_BYTES;
    cfg->max_total_field_bytes = RFU_DEFAULT_MAX_TOTAL_FIELD_BYTES;
    cfg->max_header_bytes = RFU_DEFAULT_MAX_HEADER_BYTES;
    cfg->max_active_sessions = RFU_DEFAULT_MAX_SESSIONS;
    cfg->fsync_on_stage = false;
    cfg->fsync_on_publish = true;
}

static bool rfu_validate_stage_path(const char *path, char *err, size_t err_cap) {
    if (!path || !path[0]) {
        return true; /* Empty = disabled */
    }
    size_t len = strlen(path);
    if (len >= sizeof(((rf_upload_config *)0)->stage_path)) {
        rfu_set_err(err, err_cap, "ROC_WEB_STAGE_PATH exceeds max length");
        return false;
    }
    if (path[0] != '/') {
        rfu_set_err(err, err_cap, "ROC_WEB_STAGE_PATH must start with '/'");
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c <= 0x20u || c == 0x7Fu || c == '?' || c == '#' || c == '\\') {
            rfu_set_err(err, err_cap, "ROC_WEB_STAGE_PATH contains invalid characters");
            return false;
        }
    }
    /* Disallow dot-segments in exact route path. */
    const char *p = path + 1;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t slen = slash ? (size_t)(slash - p) : strlen(p);
        if ((slen == 1 && p[0] == '.') || (slen == 2 && p[0] == '.' && p[1] == '.')) {
            rfu_set_err(err, err_cap, "ROC_WEB_STAGE_PATH must not contain dot segments");
            return false;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return true;
}

static bool rfu_parse_u64_env(const char *name, uint64_t *out, char *err, size_t err_cap) {
    const char *val = getenv(name);
    if (!val || !val[0]) {
        return true;
    }
    uint64_t acc = 0;
    for (const char *p = val; *p; p++) {
        if (*p < '0' || *p > '9') {
            rfu_set_errf(err, err_cap, "%s must be a non-negative integer", name);
            return false;
        }
        uint64_t d = (uint64_t)(*p - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) {
            rfu_set_errf(err, err_cap, "%s overflows uint64", name);
            return false;
        }
        acc = acc * 10ULL + d;
    }
    *out = acc;
    return true;
}

static bool rfu_parse_size_env(const char *name, size_t *out, char *err, size_t err_cap) {
    uint64_t tmp = (uint64_t)*out;
    if (!rfu_parse_u64_env(name, &tmp, err, err_cap)) {
        return false;
    }
    if (tmp > (uint64_t)SIZE_MAX) {
        rfu_set_errf(err, err_cap, "%s overflows size_t", name);
        return false;
    }
    *out = (size_t)tmp;
    return true;
}

static bool rfu_parse_bool_env(const char *name, bool *out, char *err, size_t err_cap) {
    const char *val = getenv(name);
    if (!val || !val[0]) {
        return true;
    }
    if (strcmp(val, "1") == 0 || rfu_strcasecmp(val, "true") == 0 || rfu_strcasecmp(val, "yes") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(val, "0") == 0 || rfu_strcasecmp(val, "false") == 0 || rfu_strcasecmp(val, "no") == 0) {
        *out = false;
        return true;
    }
    rfu_set_errf(err, err_cap, "%s must be true/false or 1/0", name);
    return false;
}

bool rf_upload_config_from_env(rf_upload_config *cfg, char *err, size_t err_cap) {
    if (!cfg) {
        rfu_set_err(err, err_cap, "config pointer is NULL");
        return false;
    }
    rf_upload_config_init(cfg);

    const char *stage_path = getenv("ROC_WEB_STAGE_PATH");
    if (stage_path && stage_path[0]) {
        if (!rfu_validate_stage_path(stage_path, err, err_cap)) {
            return false;
        }
        snprintf(cfg->stage_path, sizeof(cfg->stage_path), "%s", stage_path);
    }

    const char *stage_root = getenv("ROC_WEB_STAGE_ROOT");
    if (stage_root && stage_root[0]) {
        if (strlen(stage_root) >= sizeof(cfg->staging_root)) {
            rfu_set_err(err, err_cap, "ROC_WEB_STAGE_ROOT exceeds max length");
            return false;
        }
        snprintf(cfg->staging_root, sizeof(cfg->staging_root), "%s", stage_root);
    }

    if (cfg->stage_path[0] && !cfg->staging_root[0]) {
        rfu_set_err(err, err_cap,
                    "ROC_WEB_STAGE_ROOT must be set when ROC_WEB_STAGE_PATH is configured");
        return false;
    }

    if (!rfu_parse_u64_env("ROC_WEB_STAGE_MAX_BODY_BYTES", &cfg->max_body_bytes, err, err_cap) ||
        !rfu_parse_u64_env("ROC_WEB_STAGE_MAX_PART_BYTES", &cfg->max_part_bytes, err, err_cap) ||
        !rfu_parse_u64_env("ROC_WEB_STAGE_MAX_DISK_BYTES", &cfg->max_aggregate_disk_bytes, err, err_cap) ||
        !rfu_parse_size_env("ROC_WEB_STAGE_MAX_PARTS", &cfg->max_parts, err, err_cap) ||
        !rfu_parse_size_env("ROC_WEB_STAGE_MAX_FIELDS", &cfg->max_fields, err, err_cap) ||
        !rfu_parse_size_env("ROC_WEB_STAGE_MAX_FIELD_BYTES", &cfg->max_field_bytes, err, err_cap) ||
        !rfu_parse_size_env("ROC_WEB_STAGE_MAX_TOTAL_FIELD_BYTES", &cfg->max_total_field_bytes, err, err_cap) ||
        !rfu_parse_size_env("ROC_WEB_STAGE_MAX_HEADER_BYTES", &cfg->max_header_bytes, err, err_cap) ||
        !rfu_parse_size_env("ROC_WEB_STAGE_MAX_SESSIONS", &cfg->max_active_sessions, err, err_cap) ||
        !rfu_parse_bool_env("ROC_WEB_STAGE_FSYNC_STAGE", &cfg->fsync_on_stage, err, err_cap) ||
        !rfu_parse_bool_env("ROC_WEB_STAGE_FSYNC_PUBLISH", &cfg->fsync_on_publish, err, err_cap)) {
        return false;
    }

    return true;
}

bool rf_upload_is_reserved_header(rf_slice name) {
    return rfu_slice_eq_ci_cstr(name, RF_UPLOAD_HANDLE_HEADER);
}

bool rf_upload_should_stage(const rf_upload_store *store, rf_slice method, rf_slice target) {
    if (!store || !store->cfg.stage_path[0]) {
        return false;
    }
    /* Stage body-carrying upload methods only. */
    bool method_ok = (method.len == 4 && memcmp(method.ptr, "POST", 4) == 0) ||
                     (method.len == 3 && memcmp(method.ptr, "PUT", 3) == 0) ||
                     (method.len == 5 && memcmp(method.ptr, "PATCH", 5) == 0);
    if (!method_ok) {
        return false;
    }
    if (!target.ptr || target.len == 0) {
        return false;
    }
    /* Compare exact path portion before optional '?query'. */
    size_t path_len = target.len;
    for (size_t i = 0; i < target.len; i++) {
        uint8_t c = target.ptr[i];
        if (c == '\0' || c == '#') {
            return false;
        }
        if (c == '?') {
            path_len = i;
            break;
        }
    }
    size_t want_len = strlen(store->cfg.stage_path);
    return path_len == want_len && memcmp(target.ptr, store->cfg.stage_path, want_len) == 0;
}

uint64_t rf_upload_max_body_bytes(const rf_upload_store *store) {
    return store ? store->cfg.max_body_bytes : 0;
}

/* =========================================================================
 * Store Lifecycle
 * ========================================================================= */

rf_upload_store *rf_upload_store_create(const rf_upload_config *cfg, char *err, size_t err_cap) {
    if (!cfg) {
        rfu_set_err(err, err_cap, "config is NULL");
        return NULL;
    }
    if (!rfu_validate_stage_path(cfg->stage_path, err, err_cap)) {
        return NULL;
    }
    if (!cfg->staging_root[0]) {
        rfu_set_err(err, err_cap, "staging_root is required");
        return NULL;
    }
    if (cfg->max_body_bytes == 0 || cfg->max_active_sessions == 0 || cfg->max_header_bytes < 256u) {
        rfu_set_err(err, err_cap, "invalid upload bounds (body/sessions/header bytes)");
        return NULL;
    }

    rf_upload_store *store = (rf_upload_store *)calloc(1, sizeof(*store));
    if (!store) {
        rfu_set_err(err, err_cap, "out of memory");
        return NULL;
    }
    store->cfg = *cfg;
    rfu_mutex_init(&store->mu);

#ifdef _WIN32
    store->staging_root_w = rfu_utf8_to_wide(cfg->staging_root);
    if (!store->staging_root_w) {
        rfu_set_err(err, err_cap, "invalid UTF-8 in staging_root");
        rfu_mutex_destroy(&store->mu);
        free(store);
        return NULL;
    }
    DWORD attr = GetFileAttributesW(store->staging_root_w);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        if (!CreateDirectoryW(store->staging_root_w, NULL)) {
            DWORD gle = GetLastError();
            if (gle != ERROR_ALREADY_EXISTS) {
                rfu_set_errf(err, err_cap, "cannot create staging_root (win32 error %lu)",
                             (unsigned long)gle);
                free(store->staging_root_w);
                rfu_mutex_destroy(&store->mu);
                free(store);
                return NULL;
            }
        }
        attr = GetFileAttributesW(store->staging_root_w);
    }
    if (attr == INVALID_FILE_ATTRIBUTES ||
        (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        rfu_set_err(err, err_cap, "staging_root must be a real non-reparse directory");
        free(store->staging_root_w);
        rfu_mutex_destroy(&store->mu);
        free(store);
        return NULL;
    }
#else
    store->staging_dir_fd = -1;
    if (mkdir(cfg->staging_root, (mode_t)0700) < 0 && errno != EEXIST) {
        rfu_set_errf(err, err_cap, "cannot create staging_root (errno %d)", errno);
        rfu_mutex_destroy(&store->mu);
        free(store);
        return NULL;
    }
    int dir_fd = open(cfg->staging_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        rfu_set_errf(err, err_cap, "staging_root must be a real non-symlink directory (errno %d)",
                     errno);
        rfu_mutex_destroy(&store->mu);
        free(store);
        return NULL;
    }
    struct stat st;
    if (fstat(dir_fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(dir_fd);
        rfu_set_err(err, err_cap, "staging_root is not a directory");
        rfu_mutex_destroy(&store->mu);
        free(store);
        return NULL;
    }
    store->staging_dir_fd = dir_fd;
#endif

    return store;
}

void rf_upload_store_destroy(rf_upload_store *store) {
    if (!store) {
        return;
    }
    rfu_mutex_lock(&store->mu);
    rf_upload_handle *h = store->handles_head;
    store->handles_head = NULL;
    rfu_mutex_unlock(&store->mu);

    while (h) {
        rf_upload_handle *next = h->next;
        rfu_handle_destroy_unlocked_files(store, h->parts, h->part_count);
        free(h);
        h = next;
    }

#ifdef _WIN32
    free(store->staging_root_w);
    store->staging_root_w = NULL;
#else
    rfu_fd_close(&store->staging_dir_fd);
#endif
    rfu_mutex_destroy(&store->mu);
    free(store);
}

/* Lazy process-wide default store configured from environment. */
static rf_upload_store *g_default_store = NULL;

static void rfu_init_default_store_impl(void) {
    rf_upload_config cfg;
    char err[256];
    err[0] = '\0';
    if (!rf_upload_config_from_env(&cfg, err, sizeof(err))) {
        return;
    }
    if (!cfg.stage_path[0]) {
        return; /* Staging disabled by operator. */
    }
    g_default_store = rf_upload_store_create(&cfg, err, sizeof(err));
}

#ifdef _WIN32
static INIT_ONCE g_default_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK rfu_win_init_default(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    rfu_init_default_store_impl();
    return TRUE;
}
#else
static pthread_once_t g_default_once = PTHREAD_ONCE_INIT;
#endif

rf_upload_store *rf_upload_default_store(void) {
#ifdef _WIN32
    (void)InitOnceExecuteOnce(&g_default_once, rfu_win_init_default, NULL, NULL);
#else
    (void)pthread_once(&g_default_once, rfu_init_default_store_impl);
#endif
    return g_default_store;
}

bool rf_upload_store_stats(rf_upload_store *store, rf_upload_stats *out) {
    if (!store || !out) {
        return false;
    }
    rfu_mutex_lock(&store->mu);
    out->active_writers = store->active_writers;
    out->active_handles = store->active_handles;
    out->active_sessions = store->active_sessions;
    out->staged_files = store->staged_files;
    out->staged_disk_bytes = store->staged_disk_bytes;
    out->total_completed = store->total_completed;
    out->total_aborted = store->total_aborted;
    out->total_published = store->total_published;
    out->total_discarded = store->total_discarded;
    rfu_mutex_unlock(&store->mu);
    return true;
}

static bool rfu_store_has_temp_locked(rf_upload_store *store, const char *name) {
    for (rf_upload_handle *h = store->handles_head; h; h = h->next) {
        for (size_t i = 0; i < h->part_count; i++) {
            if (h->parts[i].temp_name[0] && strcmp(h->parts[i].temp_name, name) == 0) {
                return true;
            }
        }
    }
    return false;
}

size_t rf_upload_sweep_stale(rf_upload_store *store, uint64_t max_age_ms, size_t max_delete) {
    if (!store) {
        return 0;
    }
    if (max_delete == 0) {
        max_delete = 1024u;
    }
    uint64_t now_ms = rfu_now_ms();
    size_t deleted = 0;

    /* Skip sweep if writers are active and max_age_ms == 0 (avoid deleting active writer temp). */
    rfu_mutex_lock(&store->mu);
    size_t writers_now = store->active_writers;
    rfu_mutex_unlock(&store->mu);
    if (writers_now > 0 && max_age_ms == 0) {
        return 0;
    }

#ifdef _WIN32
    wchar_t *pattern = rfu_join_wide(store->staging_root_w, L".rf_stg_*.part");
    if (!pattern) {
        return 0;
    }
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pattern, &fd);
    free(pattern);
    if (hf == INVALID_HANDLE_VALUE) {
        return 0;
    }
    do {
        if (deleted >= max_delete) {
            break;
        }
        if ((fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            continue;
        }
        char name_utf8[128];
        int n = WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1,
                                    name_utf8, (int)sizeof(name_utf8), NULL, NULL);
        if (n <= 0 || !rfu_is_staging_temp_name(name_utf8)) {
            continue;
        }
        ULARGE_INTEGER ui;
        ui.LowPart = fd.ftLastWriteTime.dwLowDateTime;
        ui.HighPart = fd.ftLastWriteTime.dwHighDateTime;
        const uint64_t EPOCH_DIFF_100NS = 116444736000000000ULL;
        uint64_t mtime_ms = (ui.QuadPart >= EPOCH_DIFF_100NS)
                                ? (ui.QuadPart - EPOCH_DIFF_100NS) / 10000ULL
                                : 0;
        if (max_age_ms > 0 && now_ms > mtime_ms && (now_ms - mtime_ms) < max_age_ms) {
            continue;
        }
        rfu_mutex_lock(&store->mu);
        bool in_use = rfu_store_has_temp_locked(store, name_utf8) ||
                      (store->active_writers > 0 && max_age_ms == 0);
        rfu_mutex_unlock(&store->mu);
        if (in_use) {
            continue;
        }
        wchar_t *full_w = rfu_join_wide(store->staging_root_w, fd.cFileName);
        if (full_w) {
            if (DeleteFileW(full_w)) {
                deleted++;
            }
            free(full_w);
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
#else
    int dup_fd = dup(store->staging_dir_fd);
    if (dup_fd < 0) {
        return 0;
    }
    DIR *dir = fdopendir(dup_fd);
    if (!dir) {
        close(dup_fd);
        return 0;
    }
    struct dirent *ent;
    while (deleted < max_delete && (ent = readdir(dir)) != NULL) {
        if (!rfu_is_staging_temp_name(ent->d_name)) {
            continue;
        }
        struct stat st;
        if (fstatat(store->staging_dir_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (!S_ISREG(st.st_mode)) {
            continue;
        }
        uint64_t mtime_ms = (uint64_t)st.st_mtime * 1000ULL;
        if (max_age_ms > 0 && now_ms >= mtime_ms && (now_ms - mtime_ms) < max_age_ms) {
            continue;
        }
        rfu_mutex_lock(&store->mu);
        bool in_use = rfu_store_has_temp_locked(store, ent->d_name) ||
                      (store->active_writers > 0 && max_age_ms == 0);
        rfu_mutex_unlock(&store->mu);
        if (in_use) {
            continue;
        }
        if (unlinkat(store->staging_dir_fd, ent->d_name, 0) == 0) {
            deleted++;
        }
    }
    closedir(dir);
#endif
    return deleted;
}

/* =========================================================================
 * Header & Content-Type / Content-Disposition Parsing
 * ========================================================================= */

static void rfu_trim_lws(const uint8_t **ptr, size_t *len) {
    while (*len > 0 && ((*ptr)[0] == ' ' || (*ptr)[0] == '\t')) {
        (*ptr)++;
        (*len)--;
    }
    while (*len > 0 && ((*ptr)[*len - 1] == ' ' || (*ptr)[*len - 1] == '\t')) {
        (*len)--;
    }
}

/* Parse next "; key=value" parameter from header value starting at *pos. */
static bool rfu_next_header_param(const uint8_t *s, size_t len, size_t *pos,
                                  const uint8_t **kptr, size_t *klen,
                                  uint8_t *vout, size_t vcap, size_t *vlen,
                                  bool *syntax_error) {
    *syntax_error = false;
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == ';')) {
        (*pos)++;
    }
    if (*pos >= len) {
        return false;
    }
    size_t ks = *pos;
    while (*pos < len && s[*pos] != '=' && s[*pos] != ';') {
        (*pos)++;
    }
    if (*pos >= len || s[*pos] != '=') {
        *syntax_error = true;
        return false;
    }
    size_t ke = *pos;
    (*pos)++; /* skip '=' */

    const uint8_t *kp = s + ks;
    size_t kl = ke - ks;
    rfu_trim_lws(&kp, &kl);
    if (kl == 0) {
        *syntax_error = true;
        return false;
    }
    *kptr = kp;
    *klen = kl;

    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t')) {
        (*pos)++;
    }
    size_t out_n = 0;
    if (*pos < len && s[*pos] == '"') {
        (*pos)++; /* skip opening '"' */
        bool closed = false;
        while (*pos < len) {
            uint8_t c = s[(*pos)++];
            if (c == '"') {
                closed = true;
                break;
            }
            if (c == '\\') {
                if (*pos >= len) {
                    *syntax_error = true;
                    return false;
                }
                c = s[(*pos)++];
            }
            if (c == '\r' || c == '\n' || c == '\0') {
                *syntax_error = true;
                return false;
            }
            if (out_n + 1 >= vcap) {
                *syntax_error = true;
                return false;
            }
            vout[out_n++] = c;
        }
        if (!closed) {
            *syntax_error = true;
            return false;
        }
        while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t')) {
            (*pos)++;
        }
        if (*pos < len && s[*pos] != ';') {
            *syntax_error = true;
            return false;
        }
    } else {
        size_t vs = *pos;
        while (*pos < len && s[*pos] != ';') {
            if (s[*pos] == '\r' || s[*pos] == '\n' || s[*pos] == '\0') {
                *syntax_error = true;
                return false;
            }
            (*pos)++;
        }
        const uint8_t *vp = s + vs;
        size_t vl = *pos - vs;
        rfu_trim_lws(&vp, &vl);
        if (vl + 1 >= vcap) {
            *syntax_error = true;
            return false;
        }
        if (vl > 0) {
            memcpy(vout, vp, vl);
        }
        out_n = vl;
    }

    vout[out_n] = '\0';
    *vlen = out_n;
    return true;
}

static bool rfu_validate_boundary(const uint8_t *b, size_t len) {
    if (len == 0 || len > RFU_MAX_BOUNDARY_LEN) {
        return false;
    }
    if (b[len - 1] == ' ') {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t c = b[i];
        if (c < 0x20u || c > 0x7Eu) {
            return false;
        }
    }
    return true;
}

static bool rfu_parse_request_content_type(rf_slice ct,
                                           rf_upload_mode *out_mode,
                                           char out_boundary[RFU_MAX_BOUNDARY_LEN + 1],
                                           size_t *out_boundary_len,
                                           char out_raw_ct[RFU_MAX_CTYPE_LEN + 1],
                                           char *err,
                                           size_t err_cap) {
    out_boundary[0] = '\0';
    *out_boundary_len = 0;
    snprintf(out_raw_ct, RFU_MAX_CTYPE_LEN + 1, "application/octet-stream");

    if (!ct.ptr || ct.len == 0) {
        *out_mode = RF_UPLOAD_MODE_RAW;
        return true;
    }
    /* Reject control characters in Content-Type. */
    for (size_t i = 0; i < ct.len; i++) {
        if (ct.ptr[i] == '\r' || ct.ptr[i] == '\n' || ct.ptr[i] == '\0') {
            rfu_set_err(err, err_cap, "invalid control character in Content-Type");
            return false;
        }
    }

    /* Extract media type before ';'. */
    size_t semi = 0;
    while (semi < ct.len && ct.ptr[semi] != ';') {
        semi++;
    }
    const uint8_t *mt = ct.ptr;
    size_t mt_len = semi;
    rfu_trim_lws(&mt, &mt_len);

    if (rfu_mem_eq_ci(mt, mt_len, "multipart/form-data")) {
        *out_mode = RF_UPLOAD_MODE_MULTIPART;
        bool found_boundary = false;
        size_t pos = semi;
        while (pos < ct.len) {
            const uint8_t *kp = NULL;
            size_t kl = 0;
            uint8_t vbuf[256];
            size_t vl = 0;
            bool syn_err = false;
            if (!rfu_next_header_param(ct.ptr, ct.len, &pos, &kp, &kl,
                                       vbuf, sizeof(vbuf), &vl, &syn_err)) {
                if (syn_err) {
                    rfu_set_err(err, err_cap, "malformed multipart Content-Type parameters");
                    return false;
                }
                break;
            }
            if (rfu_mem_eq_ci(kp, kl, "boundary")) {
                if (found_boundary) {
                    rfu_set_err(err, err_cap, "duplicate multipart boundary parameter");
                    return false;
                }
                if (!rfu_validate_boundary(vbuf, vl)) {
                    rfu_set_err(err, err_cap, "invalid multipart boundary");
                    return false;
                }
                memcpy(out_boundary, vbuf, vl);
                out_boundary[vl] = '\0';
                *out_boundary_len = vl;
                found_boundary = true;
            }
        }
        if (!found_boundary) {
            rfu_set_err(err, err_cap, "multipart/form-data requires boundary parameter");
            return false;
        }
        return true;
    }

    /* Ordinary raw body staging. */
    *out_mode = RF_UPLOAD_MODE_RAW;
    const uint8_t *full = ct.ptr;
    size_t flen = ct.len;
    rfu_trim_lws(&full, &flen);
    if (flen > 0) {
        size_t copy_len = flen > RFU_MAX_CTYPE_LEN ? RFU_MAX_CTYPE_LEN : flen;
        if (!rfu_sanitize_token_str(full, copy_len, out_raw_ct, RFU_MAX_CTYPE_LEN + 1)) {
            rfu_set_err(err, err_cap, "invalid Content-Type header");
            return false;
        }
    }
    return true;
}

/* Decode RFC 5987 ext-value: charset'lang'percent-encoded-value */
static bool rfu_decode_rfc5987(const uint8_t *val, size_t len,
                               uint8_t *out, size_t out_cap, size_t *out_len) {
    const uint8_t *q1 = (const uint8_t *)memchr(val, '\'', len);
    if (!q1) return false;
    size_t rem1 = len - (size_t)(q1 - val) - 1u;
    const uint8_t *q2 = (const uint8_t *)memchr(q1 + 1, '\'', rem1);
    if (!q2) return false;
    const uint8_t *p = q2 + 1;
    size_t plen = len - (size_t)(p - val);
    size_t n = 0;
    for (size_t i = 0; i < plen; i++) {
        if (n + 1 >= out_cap) return false;
        if (p[i] == '%') {
            if (i + 2 >= plen) return false;
            int hi = rfu_hex_val((char)p[i + 1]);
            int lo = rfu_hex_val((char)p[i + 2]);
            if (hi < 0 || lo < 0) return false;
            out[n++] = (uint8_t)((hi << 4) | lo);
            i += 2;
        } else {
            out[n++] = p[i];
        }
    }
    out[n] = '\0';
    *out_len = n;
    return true;
}

/* =========================================================================
 * Writer Helpers: Quota Accounting, Part Open/Write/Close, Fail Cleanup
 * ========================================================================= */

static void rfu_writer_cleanup_files(rf_upload_writer *w) {
    rfu_fd_close(&w->cur_fd);
    rfu_buf_free(&w->cur_field_buf);
    w->part_open = false;

    uint64_t disk_reclaim = 0;
    size_t files_reclaim = 0;

    if (w->parts) {
        for (size_t i = 0; i < w->part_count; i++) {
            if (w->parts[i].temp_name[0] != '\0') {
                rfu_unlink_staged_file(w->store, w->parts[i].temp_name);
                w->parts[i].temp_name[0] = '\0';
                disk_reclaim += w->parts[i].disk_bytes;
                w->parts[i].disk_bytes = 0;
                files_reclaim++;
            }
            rfu_part_free_fields(&w->parts[i]);
        }
        free(w->parts);
        w->parts = NULL;
    }
    w->part_count = 0;
    w->part_cap = 0;

    if (disk_reclaim > 0 || files_reclaim > 0) {
        rfu_mutex_lock(&w->store->mu);
        if (w->store->staged_disk_bytes >= disk_reclaim) {
            w->store->staged_disk_bytes -= disk_reclaim;
        } else {
            w->store->staged_disk_bytes = 0;
        }
        if (w->store->staged_files >= files_reclaim) {
            w->store->staged_files -= files_reclaim;
        } else {
            w->store->staged_files = 0;
        }
        rfu_mutex_unlock(&w->store->mu);
    }
    w->staged_disk_bytes = 0;
    w->staged_files = 0;
}

static rf_upload_status rfu_writer_fail(rf_upload_writer *w, rf_upload_status st,
                                        const char *msg, char *err, size_t err_cap) {
    w->failed = true;
    w->fail_status = st;
    rfu_set_err(w->fail_err, sizeof(w->fail_err), msg);
    rfu_set_err(err, err_cap, msg);
    rfu_writer_cleanup_files(w);
    return st;
}

static rf_upload_status rfu_writer_reserve_disk(rf_upload_writer *w, uint64_t add_bytes,
                                                char *err, size_t err_cap) {
    if (add_bytes == 0) {
        return RF_UPLOAD_OK;
    }
    rfu_mutex_lock(&w->store->mu);
    bool overflow = add_bytes > UINT64_MAX - w->store->staged_disk_bytes;
    bool exceeded = overflow ||
                    (w->store->staged_disk_bytes + add_bytes > w->store->cfg.max_aggregate_disk_bytes);
    if (!exceeded) {
        w->store->staged_disk_bytes += add_bytes;
    }
    rfu_mutex_unlock(&w->store->mu);

    if (exceeded) {
        return rfu_writer_fail(w, RF_UPLOAD_ERR_DISK_QUOTA,
                               "aggregate staging disk quota exceeded", err, err_cap);
    }
    return RF_UPLOAD_OK;
}

static void rfu_writer_refund_disk(rf_upload_writer *w, uint64_t refund_bytes) {
    if (refund_bytes == 0) {
        return;
    }
    rfu_mutex_lock(&w->store->mu);
    if (w->store->staged_disk_bytes >= refund_bytes) {
        w->store->staged_disk_bytes -= refund_bytes;
    } else {
        w->store->staged_disk_bytes = 0;
    }
    rfu_mutex_unlock(&w->store->mu);
}

static rf_upload_status rfu_writer_grow_parts(rf_upload_writer *w, char *err, size_t err_cap) {
    if (w->part_count < w->part_cap) {
        return RF_UPLOAD_OK;
    }
    size_t ncap = w->part_cap ? w->part_cap * 2u : 8u;
    rfu_part *np = (rfu_part *)realloc(w->parts, ncap * sizeof(*np));
    if (!np) {
        return rfu_writer_fail(w, RF_UPLOAD_ERR_OOM, "out of memory growing parts", err, err_cap);
    }
    w->parts = np;
    w->part_cap = ncap;
    return RF_UPLOAD_OK;
}

static rf_upload_status rfu_writer_open_part(rf_upload_writer *w,
                                             rf_upload_part_kind kind,
                                             const char *name,
                                             const char *safe_filename,
                                             const char *content_type,
                                             char *err,
                                             size_t err_cap) {
    if (kind == RF_UPLOAD_PART_FIELD) {
        if (w->field_part_count >= w->store->cfg.max_fields) {
            return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                                   "multipart field count limit exceeded", err, err_cap);
        }
    } else {
        if (w->file_part_count >= w->store->cfg.max_parts) {
            return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                                   "staged part count limit exceeded", err, err_cap);
        }
    }

    rf_upload_status st = rfu_writer_grow_parts(w, err, err_cap);
    if (st != RF_UPLOAD_OK) {
        return st;
    }

    rfu_part *p = &w->parts[w->part_count];
    memset(p, 0, sizeof(*p));
    p->index = w->part_count;
    p->kind = kind;
    p->read_fd = RFU_INVALID_FD;
    p->read_total_limit = UINT64_MAX;
    p->name = rfu_strdup(name ? name : "");
    p->safe_filename = rfu_strdup(safe_filename ? safe_filename : "");
    p->content_type = rfu_strdup(content_type ? content_type : "application/octet-stream");
    if (!p->name || !p->safe_filename || !p->content_type) {
        rfu_part_free_fields(p);
        return rfu_writer_fail(w, RF_UPLOAD_ERR_OOM, "out of memory allocating part metadata",
                               err, err_cap);
    }

    rfu_sha256_init(&w->cur_sha);

    if (kind == RF_UPLOAD_PART_FIELD) {
        rfu_buf_init(&w->cur_field_buf);
        w->field_part_count++;
    } else {
        st = rfu_create_staged_file(w->store, p->temp_name, &w->cur_fd, err, err_cap);
        if (st != RF_UPLOAD_OK) {
            rfu_part_free_fields(p);
            return rfu_writer_fail(w, st, err && err[0] ? err : "failed to create temp file",
                                   err, err_cap);
        }
        w->file_part_count++;
        w->staged_files++;
        rfu_mutex_lock(&w->store->mu);
        w->store->staged_files++;
        rfu_mutex_unlock(&w->store->mu);
    }

    w->part_count++;
    w->part_open = true;
    return RF_UPLOAD_OK;
}

static rf_upload_status rfu_writer_part_write(rf_upload_writer *w,
                                              const uint8_t *data,
                                              size_t len,
                                              char *err,
                                              size_t err_cap) {
    if (len == 0) {
        return RF_UPLOAD_OK;
    }
    if (!w->part_open || w->part_count == 0) {
        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST, "unexpected part body state",
                               err, err_cap);
    }
    rfu_part *p = &w->parts[w->part_count - 1];

    if (p->kind == RF_UPLOAD_PART_FIELD) {
        if (len > w->store->cfg.max_field_bytes ||
            p->bytes + (uint64_t)len > (uint64_t)w->store->cfg.max_field_bytes) {
            return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                                   "multipart field byte limit exceeded", err, err_cap);
        }
        if (len > w->store->cfg.max_total_field_bytes - w->total_field_bytes) {
            return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                                   "multipart aggregate field byte limit exceeded", err, err_cap);
        }
        if (!rfu_buf_append(&w->cur_field_buf, data, len)) {
            return rfu_writer_fail(w, RF_UPLOAD_ERR_OOM, "out of memory buffering field",
                                   err, err_cap);
        }
        rfu_sha256_update(&w->cur_sha, data, len);
        p->bytes += (uint64_t)len;
        w->total_field_bytes += len;
        return RF_UPLOAD_OK;
    }

    /* File or raw body part: check per-part cap, reserve aggregate disk quota, write to disk. */
    if ((uint64_t)len > w->store->cfg.max_part_bytes ||
        p->bytes > w->store->cfg.max_part_bytes - (uint64_t)len) {
        return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                               "part byte limit exceeded", err, err_cap);
    }

    rf_upload_status st = rfu_writer_reserve_disk(w, (uint64_t)len, err, err_cap);
    if (st != RF_UPLOAD_OK) {
        return st;
    }

    size_t wrote = 0;
    st = rfu_fd_write_all(w->cur_fd, data, len, &wrote, err, err_cap);
    if (st != RF_UPLOAD_OK) {
        /* Account only what actually landed on disk; refund the unwritten remainder. */
        if (wrote < len) {
            rfu_writer_refund_disk(w, (uint64_t)(len - wrote));
        }
        p->disk_bytes += (uint64_t)wrote;
        w->staged_disk_bytes += (uint64_t)wrote;
        return rfu_writer_fail(w, st, err && err[0] ? err : "staging disk write failed",
                               err, err_cap);
    }

    rfu_sha256_update(&w->cur_sha, data, len);
    p->bytes += (uint64_t)len;
    p->disk_bytes += (uint64_t)len;
    w->staged_disk_bytes += (uint64_t)len;
    return RF_UPLOAD_OK;
}

static rf_upload_status rfu_writer_close_part(rf_upload_writer *w, char *err, size_t err_cap) {
    if (!w->part_open || w->part_count == 0) {
        return RF_UPLOAD_OK;
    }
    rfu_part *p = &w->parts[w->part_count - 1];
    rfu_sha256_final_hex(&w->cur_sha, p->sha256);

    if (p->kind == RF_UPLOAD_PART_FIELD) {
        p->field_len = w->cur_field_buf.len;
        if (w->cur_field_buf.data) {
            p->field_data = w->cur_field_buf.data;
            w->cur_field_buf.data = NULL;
            w->cur_field_buf.len = 0;
            w->cur_field_buf.cap = 0;
        } else {
            p->field_data = (uint8_t *)calloc(1, 1);
            if (!p->field_data) {
                return rfu_writer_fail(w, RF_UPLOAD_ERR_OOM, "out of memory", err, err_cap);
            }
        }
        p->field_is_utf8 = rfu_is_valid_utf8(p->field_data, p->field_len);
    } else {
        if (w->store->cfg.fsync_on_stage) {
            if (!rfu_fd_sync(w->cur_fd)) {
                return rfu_writer_fail(w, RF_UPLOAD_ERR_IO, "fsync failed on staged file",
                                       err, err_cap);
            }
        }
        rfu_fd_close(&w->cur_fd);
    }

    w->part_open = false;
    return RF_UPLOAD_OK;
}

/* =========================================================================
 * Streaming Multipart State Machine
 * ========================================================================= */

static rf_upload_status rfu_mp_parse_part_headers(rf_upload_writer *w,
                                                  const uint8_t *hdrs,
                                                  size_t hdrs_len,
                                                  char *err,
                                                  size_t err_cap) {
    bool seen_cd = false;
    bool has_name = false;
    bool has_filename = false;
    bool has_filename_star = false;

    char part_name[RFU_MAX_NAME_LEN + 1];
    uint8_t raw_filename[512];
    size_t raw_filename_len = 0;
    uint8_t raw_filename_star[512];
    size_t raw_filename_star_len = 0;
    char part_ct[RFU_MAX_CTYPE_LEN + 1];
    bool has_ct = false;

    part_name[0] = '\0';
    part_ct[0] = '\0';

    size_t pos = 0;
    size_t hdr_count = 0;
    while (pos < hdrs_len) {
        const uint8_t *crlf = rfu_memmem(hdrs + pos, hdrs_len - pos,
                                         (const uint8_t *)"\r\n", 2);
        size_t line_end = crlf ? (size_t)(crlf - hdrs) : hdrs_len;
        const uint8_t *line = hdrs + pos;
        size_t line_len = line_end - pos;
        pos = crlf ? (line_end + 2u) : hdrs_len;

        if (line_len == 0) {
            continue;
        }
        if (++hdr_count > RFU_MAX_PART_HEADERS) {
            return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                                   "too many headers in multipart part", err, err_cap);
        }
        /* Reject bare CR/LF/NUL inside header line. */
        for (size_t i = 0; i < line_len; i++) {
            if (line[i] == '\r' || line[i] == '\n' || line[i] == '\0') {
                return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                       "malformed control character in part header", err, err_cap);
            }
        }
        const uint8_t *colon = (const uint8_t *)memchr(line, ':', line_len);
        if (!colon || colon == line) {
            return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                   "malformed multipart part header", err, err_cap);
        }
        const uint8_t *hname = line;
        size_t hname_len = (size_t)(colon - line);
        const uint8_t *hval = colon + 1;
        size_t hval_len = line_len - hname_len - 1u;
        rfu_trim_lws(&hval, &hval_len);

        if (rfu_mem_eq_ci(hname, hname_len, "Content-Disposition")) {
            if (seen_cd) {
                return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                       "duplicate Content-Disposition header", err, err_cap);
            }
            seen_cd = true;

            size_t semi = 0;
            while (semi < hval_len && hval[semi] != ';') {
                semi++;
            }
            const uint8_t *disp = hval;
            size_t disp_len = semi;
            rfu_trim_lws(&disp, &disp_len);
            if (!rfu_mem_eq_ci(disp, disp_len, "form-data")) {
                return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                       "Content-Disposition must be form-data", err, err_cap);
            }

            size_t ppos = semi;
            while (ppos < hval_len) {
                const uint8_t *kp = NULL;
                size_t kl = 0;
                uint8_t vbuf[512];
                size_t vl = 0;
                bool syn_err = false;
                if (!rfu_next_header_param(hval, hval_len, &ppos, &kp, &kl,
                                           vbuf, sizeof(vbuf), &vl, &syn_err)) {
                    if (syn_err) {
                        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                               "malformed Content-Disposition parameter",
                                               err, err_cap);
                    }
                    break;
                }
                if (rfu_mem_eq_ci(kp, kl, "name")) {
                    if (vl == 0 || vl > RFU_MAX_NAME_LEN) {
                        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                               "invalid multipart field name", err, err_cap);
                    }
                    if (!rfu_sanitize_token_str(vbuf, vl, part_name, sizeof(part_name))) {
                        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                               "invalid characters in multipart field name",
                                               err, err_cap);
                    }
                    has_name = true;
                } else if (rfu_mem_eq_ci(kp, kl, "filename")) {
                    has_filename = true;
                    raw_filename_len = vl;
                    if (vl > 0) {
                        memcpy(raw_filename, vbuf, vl);
                    }
                } else if (rfu_mem_eq_ci(kp, kl, "filename*")) {
                    uint8_t dec[512];
                    size_t dec_len = 0;
                    if (!rfu_decode_rfc5987(vbuf, vl, dec, sizeof(dec), &dec_len)) {
                        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                               "malformed filename* parameter", err, err_cap);
                    }
                    has_filename = true;
                    has_filename_star = true;
                    raw_filename_star_len = dec_len;
                    if (dec_len > 0) {
                        memcpy(raw_filename_star, dec, dec_len);
                    }
                }
            }
        } else if (rfu_mem_eq_ci(hname, hname_len, "Content-Type")) {
            size_t copy_len = hval_len > RFU_MAX_CTYPE_LEN ? RFU_MAX_CTYPE_LEN : hval_len;
            if (!rfu_sanitize_token_str(hval, copy_len, part_ct, sizeof(part_ct))) {
                return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                       "invalid part Content-Type", err, err_cap);
            }
            has_ct = true;
        } else if (rfu_mem_eq_ci(hname, hname_len, "Content-Transfer-Encoding")) {
            if (!rfu_mem_eq_ci(hval, hval_len, "binary") &&
                !rfu_mem_eq_ci(hval, hval_len, "8bit") &&
                !rfu_mem_eq_ci(hval, hval_len, "7bit")) {
                return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                       "unsupported Content-Transfer-Encoding in multipart part",
                                       err, err_cap);
            }
        }
    }

    if (!seen_cd || !has_name) {
        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                               "multipart part missing Content-Disposition name", err, err_cap);
    }

    if (has_filename) {
        char safe_fn[RFU_MAX_FILENAME_LEN + 1];
        const uint8_t *fn_src = has_filename_star ? raw_filename_star : raw_filename;
        size_t fn_len = has_filename_star ? raw_filename_star_len : raw_filename_len;
        rfu_sanitize_filename(fn_src, fn_len, safe_fn);
        return rfu_writer_open_part(w, RF_UPLOAD_PART_FILE, part_name, safe_fn,
                                    has_ct && part_ct[0] ? part_ct : "application/octet-stream",
                                    err, err_cap);
    }

    return rfu_writer_open_part(w, RF_UPLOAD_PART_FIELD, part_name, "",
                                has_ct && part_ct[0] ? part_ct : "text/plain",
                                err, err_cap);
}

static rf_upload_status rfu_mp_feed(rf_upload_writer *w,
                                    const uint8_t *data,
                                    size_t len,
                                    char *err,
                                    size_t err_cap) {
    size_t max_hdr = w->store->cfg.max_header_bytes;
    const uint8_t *start_delim = w->delim + 2;     /* "--" + boundary */
    size_t start_delim_len = w->delim_len - 2u;    /* 2 + boundary_len */

    while (len > 0) {
        switch (w->mp_state) {
            case MP_PREAMBLE: {
                /* Accumulate bounded preamble until leading "--boundary" or "\r\n--boundary". */
                if (w->hdr_buf.len >= max_hdr) {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                           "multipart preamble exceeds header limit without boundary",
                                           err, err_cap);
                }
                size_t room = max_hdr - w->hdr_buf.len;
                size_t take = len < room ? len : room;
                size_t old_len = w->hdr_buf.len;
                if (!rfu_buf_append(&w->hdr_buf, data, take)) {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_OOM, "out of memory", err, err_cap);
                }

                size_t match_end = 0;
                bool matched = false;
                if (w->hdr_buf.len >= start_delim_len &&
                    memcmp(w->hdr_buf.data, start_delim, start_delim_len) == 0) {
                    match_end = start_delim_len;
                    matched = true;
                } else if (w->hdr_buf.len >= w->delim_len) {
                    const uint8_t *hit = rfu_memmem(w->hdr_buf.data, w->hdr_buf.len,
                                                    w->delim, w->delim_len);
                    if (hit) {
                        match_end = (size_t)(hit - w->hdr_buf.data) + w->delim_len;
                        matched = true;
                    }
                }

                if (matched) {
                    size_t consumed_now = match_end - old_len;
                    data += consumed_now;
                    len -= consumed_now;
                    w->hdr_buf.len = 0;
                    w->lwsp_count = 0;
                    w->mp_state = MP_AFTER_BOUNDARY;
                } else {
                    data += take;
                    len -= take;
                    if (w->hdr_buf.len >= max_hdr) {
                        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                               "multipart preamble exceeds header limit",
                                               err, err_cap);
                    }
                }
                break;
            }

            case MP_AFTER_BOUNDARY: {
                uint8_t c = *data++;
                len--;
                if (c == '-' && w->lwsp_count == 0) {
                    w->mp_state = MP_AFTER_DASH;
                } else if (c == ' ' || c == '\t') {
                    if (++w->lwsp_count > RFU_MAX_LWSP_BYTES) {
                        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                               "excessive whitespace after multipart boundary",
                                               err, err_cap);
                    }
                } else if (c == '\r') {
                    w->mp_state = MP_AFTER_LWSP_CR;
                } else {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                           "invalid character after multipart boundary",
                                           err, err_cap);
                }
                break;
            }

            case MP_AFTER_DASH: {
                uint8_t c = *data++;
                len--;
                if (c != '-') {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                           "malformed closing multipart boundary", err, err_cap);
                }
                w->seen_closing_boundary = true;
                w->lwsp_count = 0;
                w->mp_state = MP_CLOSING_LWSP;
                break;
            }

            case MP_AFTER_LWSP_CR: {
                uint8_t c = *data++;
                len--;
                if (c != '\n') {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                           "expected LF after CR following multipart boundary",
                                           err, err_cap);
                }
                w->hdr_buf.len = 0;
                w->mp_state = MP_HEADERS;
                break;
            }

            case MP_HEADERS: {
                if (w->hdr_buf.len >= max_hdr) {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                                           "multipart part headers exceed limit", err, err_cap);
                }
                size_t room = max_hdr - w->hdr_buf.len;
                size_t take = len < room ? len : room;
                size_t old_len = w->hdr_buf.len;
                if (!rfu_buf_append(&w->hdr_buf, data, take)) {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_OOM, "out of memory", err, err_cap);
                }

                /* Empty header block "\r\n" right away is invalid (no Content-Disposition). */
                if (w->hdr_buf.len >= 2 && w->hdr_buf.data[0] == '\r' && w->hdr_buf.data[1] == '\n') {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                           "multipart part has empty headers", err, err_cap);
                }

                /* Scan from max(0, old_len - 3) for "\r\n\r\n". */
                size_t scan_from = old_len >= 3u ? old_len - 3u : 0u;
                const uint8_t *end_hdr = rfu_memmem(w->hdr_buf.data + scan_from,
                                                    w->hdr_buf.len - scan_from,
                                                    (const uint8_t *)"\r\n\r\n", 4);
                if (end_hdr) {
                    size_t hdr_block_len = (size_t)(end_hdr - w->hdr_buf.data);
                    size_t total_hdr_consumed = hdr_block_len + 4u;
                    size_t consumed_now = total_hdr_consumed - old_len;
                    data += consumed_now;
                    len -= consumed_now;

                    rf_upload_status st = rfu_mp_parse_part_headers(w, w->hdr_buf.data,
                                                                    hdr_block_len, err, err_cap);
                    w->hdr_buf.len = 0;
                    if (st != RF_UPLOAD_OK) {
                        return st;
                    }
                    w->tail_len = 0;
                    w->mp_state = MP_PART_BODY;
                } else {
                    data += take;
                    len -= take;
                    if (w->hdr_buf.len >= max_hdr) {
                        return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                                               "multipart part headers exceed limit", err, err_cap);
                    }
                }
                break;
            }

            case MP_PART_BODY: {
                size_t D = w->delim_len; /* 5 .. 74 */
                size_t need = D - 1u;

                /* Step 1: resolve any pending tail window from prior chunks. */
                if (w->tail_len > 0) {
                    uint8_t overlap[RFU_MAX_DELIM_LEN * 2u];
                    size_t add = len < need ? len : need;
                    memcpy(overlap, w->tail, w->tail_len);
                    memcpy(overlap + w->tail_len, data, add);
                    size_t ov_len = w->tail_len + add;

                    if (ov_len < D) {
                        memcpy(w->tail + w->tail_len, data, len);
                        w->tail_len += len;
                        data += len;
                        len = 0;
                        break;
                    }

                    const uint8_t *hit = rfu_memmem(overlap, ov_len, w->delim, D);
                    if (hit) {
                        size_t pos = (size_t)(hit - overlap);
                        /* pos < tail_len because add <= D - 1. */
                        if (pos > 0) {
                            rf_upload_status st = rfu_writer_part_write(w, w->tail, pos,
                                                                        err, err_cap);
                            if (st != RF_UPLOAD_OK) return st;
                        }
                        size_t consumed = (pos + D) - w->tail_len;
                        data += consumed;
                        len -= consumed;
                        w->tail_len = 0;

                        rf_upload_status st = rfu_writer_close_part(w, err, err_cap);
                        if (st != RF_UPLOAD_OK) return st;
                        w->lwsp_count = 0;
                        w->mp_state = MP_AFTER_BOUNDARY;
                        break;
                    }

                    /* No delimiter starts within [0 .. ov_len - D]. */
                    if (len < need) {
                        size_t proven = ov_len - need;
                        rf_upload_status st = rfu_writer_part_write(w, overlap, proven,
                                                                    err, err_cap);
                        if (st != RF_UPLOAD_OK) return st;
                        memcpy(w->tail, overlap + proven, need);
                        w->tail_len = need;
                        data += len;
                        len = 0;
                        break;
                    }

                    /* len >= need: every byte of tail is proven safe; flush tail and fall into Step 2. */
                    rf_upload_status st = rfu_writer_part_write(w, w->tail, w->tail_len,
                                                                err, err_cap);
                    if (st != RF_UPLOAD_OK) return st;
                    w->tail_len = 0;
                }

                /* Step 2: tail_len == 0, process incoming chunk zero-copy in bulk. */
                if (len < D) {
                    memcpy(w->tail, data, len);
                    w->tail_len = len;
                    data += len;
                    len = 0;
                    break;
                }

                const uint8_t *hit = rfu_memmem(data, len, w->delim, D);
                if (hit) {
                    size_t pos = (size_t)(hit - data);
                    if (pos > 0) {
                        rf_upload_status st = rfu_writer_part_write(w, data, pos, err, err_cap);
                        if (st != RF_UPLOAD_OK) return st;
                    }
                    data += pos + D;
                    len -= pos + D;

                    rf_upload_status st = rfu_writer_close_part(w, err, err_cap);
                    if (st != RF_UPLOAD_OK) return st;
                    w->lwsp_count = 0;
                    w->mp_state = MP_AFTER_BOUNDARY;
                } else {
                    size_t safe = len - need;
                    rf_upload_status st = rfu_writer_part_write(w, data, safe, err, err_cap);
                    if (st != RF_UPLOAD_OK) return st;
                    memcpy(w->tail, data + safe, need);
                    w->tail_len = need;
                    data += len;
                    len = 0;
                }
                break;
            }

            case MP_CLOSING_LWSP: {
                uint8_t c = *data++;
                len--;
                if (c == ' ' || c == '\t') {
                    if (++w->lwsp_count > RFU_MAX_LWSP_BYTES) {
                        return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                               "excessive whitespace after closing boundary",
                                               err, err_cap);
                    }
                } else if (c == '\r') {
                    w->mp_state = MP_CLOSING_CR;
                } else {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                           "unexpected bytes after closing boundary",
                                           err, err_cap);
                }
                break;
            }

            case MP_CLOSING_CR: {
                uint8_t c = *data++;
                len--;
                if (c != '\n') {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_BAD_REQUEST,
                                           "expected LF after CR at closing boundary",
                                           err, err_cap);
                }
                w->mp_state = MP_EPILOGUE;
                break;
            }

            case MP_EPILOGUE: {
                if (len > max_hdr - w->epilogue_bytes) {
                    return rfu_writer_fail(w, RF_UPLOAD_ERR_TOO_LARGE,
                                           "multipart epilogue exceeds limit", err, err_cap);
                }
                w->epilogue_bytes += len;
                data += len;
                len = 0;
                break;
            }
        }
    }

    return RF_UPLOAD_OK;
}

/* =========================================================================
 * Public Transport Writer Lifecycle
 * ========================================================================= */

rf_upload_status rf_upload_writer_begin(rf_upload_store *store,
                                        rf_slice content_type,
                                        int64_t declared_length,
                                        rf_upload_writer **out_writer,
                                        char *err,
                                        size_t err_cap) {
    if (out_writer) {
        *out_writer = NULL;
    }
    if (!store || !out_writer) {
        rfu_set_err(err, err_cap, "invalid store or output writer pointer");
        return RF_UPLOAD_ERR_INVALID;
    }
    if (declared_length >= 0 && (uint64_t)declared_length > store->cfg.max_body_bytes) {
        rfu_set_errf(err, err_cap, "declared Content-Length (%lld) exceeds max_body_bytes (%llu)",
                     (long long)declared_length,
                     (unsigned long long)store->cfg.max_body_bytes);
        return RF_UPLOAD_ERR_TOO_LARGE;
    }

    rf_upload_mode mode = RF_UPLOAD_MODE_RAW;
    char boundary[RFU_MAX_BOUNDARY_LEN + 1];
    size_t boundary_len = 0;
    char raw_ct[RFU_MAX_CTYPE_LEN + 1];
    if (!rfu_parse_request_content_type(content_type, &mode, boundary, &boundary_len,
                                        raw_ct, err, err_cap)) {
        return RF_UPLOAD_ERR_BAD_REQUEST;
    }

    if (mode == RF_UPLOAD_MODE_RAW) {
        if (store->cfg.max_parts == 0) {
            rfu_set_err(err, err_cap, "staged part count limit is 0");
            return RF_UPLOAD_ERR_TOO_LARGE;
        }
        if (declared_length >= 0 && (uint64_t)declared_length > store->cfg.max_part_bytes) {
            rfu_set_errf(err, err_cap, "declared Content-Length (%lld) exceeds max_part_bytes (%llu)",
                         (long long)declared_length,
                         (unsigned long long)store->cfg.max_part_bytes);
            return RF_UPLOAD_ERR_TOO_LARGE;
        }
    }

    /* Reserve active session slot. */
    rfu_mutex_lock(&store->mu);
    if (store->active_sessions >= store->cfg.max_active_sessions) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "maximum concurrent upload staging sessions reached");
        return RF_UPLOAD_ERR_LIMIT;
    }
    store->active_sessions++;
    store->active_writers++;
    rfu_mutex_unlock(&store->mu);

    rf_upload_writer *w = (rf_upload_writer *)calloc(1, sizeof(*w));
    if (!w) {
        rfu_mutex_lock(&store->mu);
        store->active_writers--;
        store->active_sessions--;
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "out of memory allocating writer");
        return RF_UPLOAD_ERR_OOM;
    }

    w->store = store;
    w->mode = mode;
    w->declared_length = declared_length;
    w->cur_fd = RFU_INVALID_FD;
    snprintf(w->raw_content_type, sizeof(w->raw_content_type), "%s", raw_ct);

    if (mode == RF_UPLOAD_MODE_MULTIPART) {
        memcpy(w->boundary, boundary, boundary_len + 1u);
        w->boundary_len = boundary_len;
        w->delim[0] = '\r';
        w->delim[1] = '\n';
        w->delim[2] = '-';
        w->delim[3] = '-';
        memcpy(w->delim + 4, boundary, boundary_len);
        w->delim_len = 4u + boundary_len;
        w->delim[w->delim_len] = '\0';
        w->mp_state = MP_PREAMBLE;
    }

    *out_writer = w;
    return RF_UPLOAD_OK;
}

rf_upload_status rf_upload_writer_feed(rf_upload_writer *writer,
                                       const uint8_t *data,
                                       size_t len,
                                       char *err,
                                       size_t err_cap) {
    if (!writer) {
        rfu_set_err(err, err_cap, "writer is NULL");
        return RF_UPLOAD_ERR_INVALID;
    }
    if (writer->failed) {
        rfu_set_err(err, err_cap, writer->fail_err);
        return writer->fail_status;
    }
    if (len == 0) {
        return RF_UPLOAD_OK;
    }
    if (!data) {
        return rfu_writer_fail(writer, RF_UPLOAD_ERR_INVALID, "NULL data with non-zero len",
                               err, err_cap);
    }

    if ((uint64_t)len > writer->store->cfg.max_body_bytes ||
        writer->total_body_bytes > writer->store->cfg.max_body_bytes - (uint64_t)len) {
        return rfu_writer_fail(writer, RF_UPLOAD_ERR_TOO_LARGE,
                               "request body exceeds max_body_bytes", err, err_cap);
    }
    if (writer->declared_length >= 0 &&
        writer->total_body_bytes + (uint64_t)len > (uint64_t)writer->declared_length) {
        return rfu_writer_fail(writer, RF_UPLOAD_ERR_BAD_REQUEST,
                               "request body exceeds declared Content-Length", err, err_cap);
    }
    writer->total_body_bytes += (uint64_t)len;

    if (writer->mode == RF_UPLOAD_MODE_RAW) {
        if (!writer->part_open) {
            rf_upload_status st = rfu_writer_open_part(writer, RF_UPLOAD_PART_RAW,
                                                       "body", "", writer->raw_content_type,
                                                       err, err_cap);
            if (st != RF_UPLOAD_OK) {
                return st;
            }
        }
        return rfu_writer_part_write(writer, data, len, err, err_cap);
    }

    return rfu_mp_feed(writer, data, len, err, err_cap);
}

void rf_upload_writer_abort(rf_upload_writer *writer) {
    if (!writer) {
        return;
    }
    rf_upload_store *store = writer->store;
    rfu_writer_cleanup_files(writer);
    rfu_buf_free(&writer->hdr_buf);

    rfu_mutex_lock(&store->mu);
    if (store->active_writers > 0) store->active_writers--;
    if (store->active_sessions > 0) store->active_sessions--;
    store->total_aborted++;
    rfu_mutex_unlock(&store->mu);

    free(writer);
}

rf_upload_status rf_upload_writer_finish(rf_upload_writer *writer,
                                         rf_upload_handle **out_handle,
                                         char *err,
                                         size_t err_cap) {
    if (out_handle) {
        *out_handle = NULL;
    }
    if (!writer || !out_handle) {
        rfu_set_err(err, err_cap, "invalid writer or out_handle");
        if (writer) {
            rf_upload_writer_abort(writer);
        }
        return RF_UPLOAD_ERR_INVALID;
    }

    rf_upload_store *store = writer->store;

    if (writer->failed) {
        rf_upload_status st = writer->fail_status;
        rfu_set_err(err, err_cap, writer->fail_err);
        rf_upload_writer_abort(writer);
        return st;
    }

    if (writer->declared_length >= 0 &&
        writer->total_body_bytes != (uint64_t)writer->declared_length) {
        rfu_set_err(err, err_cap, "request body truncated before declared Content-Length");
        rf_upload_writer_abort(writer);
        return RF_UPLOAD_ERR_BAD_REQUEST;
    }

    if (writer->mode == RF_UPLOAD_MODE_RAW) {
        /* Even a 0-byte raw upload creates a valid private staged part. */
        if (!writer->part_open) {
            rf_upload_status st = rfu_writer_open_part(writer, RF_UPLOAD_PART_RAW,
                                                       "body", "", writer->raw_content_type,
                                                       err, err_cap);
            if (st != RF_UPLOAD_OK) {
                rf_upload_writer_abort(writer);
                return st;
            }
        }
        rf_upload_status st = rfu_writer_close_part(writer, err, err_cap);
        if (st != RF_UPLOAD_OK) {
            rf_upload_writer_abort(writer);
            return st;
        }
    } else {
        if (!writer->seen_closing_boundary ||
            (writer->mp_state != MP_CLOSING_LWSP &&
             writer->mp_state != MP_EPILOGUE)) {
            rfu_set_err(err, err_cap, "incomplete multipart/form-data body (missing closing boundary)");
            rf_upload_writer_abort(writer);
            return RF_UPLOAD_ERR_BAD_REQUEST;
        }
    }

    rf_upload_handle *h = (rf_upload_handle *)calloc(1, sizeof(*h));
    if (!h) {
        rfu_set_err(err, err_cap, "out of memory allocating upload handle");
        rf_upload_writer_abort(writer);
        return RF_UPLOAD_ERR_OOM;
    }

    if (!rfu_random_hex(h->token, RF_UPLOAD_TOKEN_LEN / 2u)) {
        free(h);
        rfu_set_err(err, err_cap, "failed to generate random upload handle token");
        rf_upload_writer_abort(writer);
        return RF_UPLOAD_ERR_IO;
    }

    h->store = store;
    h->mode = writer->mode;
    h->total_body_bytes = writer->total_body_bytes;
    h->staged_disk_bytes = writer->staged_disk_bytes;
    h->parts = writer->parts;
    h->part_count = writer->part_count;

    /* Detach parts ownership from writer. */
    writer->parts = NULL;
    writer->part_count = 0;
    writer->part_cap = 0;
    rfu_buf_free(&writer->hdr_buf);
    rfu_buf_free(&writer->cur_field_buf);
    rfu_fd_close(&writer->cur_fd);

    /* Transfer active session from writer to handle atomically. */
    rfu_mutex_lock(&store->mu);
    if (store->active_writers > 0) store->active_writers--;
    store->active_handles++;
    store->total_completed++;
    h->next = store->handles_head;
    if (store->handles_head) {
        store->handles_head->prev = h;
    }
    store->handles_head = h;
    rfu_mutex_unlock(&store->mu);

    free(writer);
    *out_handle = h;
    return RF_UPLOAD_OK;
}

/* =========================================================================
 * Request-Scoped Private Handle Inspection & Release
 * ========================================================================= */

const char *rf_upload_handle_token(const rf_upload_handle *handle) {
    return handle ? handle->token : NULL;
}

rf_upload_mode rf_upload_handle_mode(const rf_upload_handle *handle) {
    return handle ? handle->mode : RF_UPLOAD_MODE_RAW;
}

uint64_t rf_upload_handle_total_bytes(const rf_upload_handle *handle) {
    return handle ? handle->total_body_bytes : 0;
}

size_t rf_upload_handle_part_count(const rf_upload_handle *handle) {
    return handle ? handle->part_count : 0;
}

bool rf_upload_handle_part_info(const rf_upload_handle *handle,
                                size_t index,
                                rf_upload_part_info *out) {
    if (!handle || !out || index >= handle->part_count) {
        return false;
    }
    rfu_mutex_lock(&handle->store->mu);
    const rfu_part *p = &handle->parts[index];
    memset(out, 0, sizeof(*out));
    out->index = p->index;
    out->kind = p->kind;
    out->consumed = p->consumed;
    out->name = p->name ? p->name : "";
    out->safe_filename = p->safe_filename ? p->safe_filename : "";
    out->content_type = p->content_type ? p->content_type : "";
    out->bytes = p->bytes;
    memcpy(out->sha256, p->sha256, sizeof(out->sha256));
    if (p->kind == RF_UPLOAD_PART_FIELD) {
        out->field_value.ptr = p->field_data;
        out->field_value.len = p->field_len;
        out->field_is_utf8 = p->field_is_utf8;
    }
    rfu_mutex_unlock(&handle->store->mu);
    return true;
}

static char *rfu_serialize_handle_metadata_locked(const rf_upload_handle *h) {
    rfu_buf b;
    rfu_buf_init(&b);

    bool ok = rfu_buf_append_cstr(&b, "{\"handle\":") &&
              rfu_buf_append_json_cstr(&b, h->token) &&
              rfu_buf_append_cstr(&b, ",\"mode\":") &&
              rfu_buf_append_json_cstr(&b, h->mode == RF_UPLOAD_MODE_MULTIPART ? "multipart" : "raw") &&
              rfu_buf_append_cstr(&b, ",\"total_bytes\":") &&
              rfu_buf_append_u64(&b, h->total_body_bytes) &&
              rfu_buf_append_cstr(&b, ",\"staged_disk_bytes\":") &&
              rfu_buf_append_u64(&b, h->staged_disk_bytes) &&
              rfu_buf_append_cstr(&b, ",\"parts\":[");

    for (size_t i = 0; ok && i < h->part_count; i++) {
        const rfu_part *p = &h->parts[i];
        const char *kstr = (p->kind == RF_UPLOAD_PART_FIELD) ? "field"
                         : (p->kind == RF_UPLOAD_PART_FILE)  ? "file"
                                                             : "raw";
        if (i > 0) {
            ok = rfu_buf_append_byte(&b, ',');
        }
        ok = ok &&
             rfu_buf_append_cstr(&b, "{\"index\":") &&
             rfu_buf_append_u64(&b, (uint64_t)p->index) &&
             rfu_buf_append_cstr(&b, ",\"kind\":") &&
             rfu_buf_append_json_cstr(&b, kstr) &&
             rfu_buf_append_cstr(&b, ",\"name\":") &&
             rfu_buf_append_json_cstr(&b, p->name) &&
             rfu_buf_append_cstr(&b, ",\"filename\":") &&
             rfu_buf_append_json_cstr(&b, p->safe_filename) &&
             rfu_buf_append_cstr(&b, ",\"content_type\":") &&
             rfu_buf_append_json_cstr(&b, p->content_type) &&
             rfu_buf_append_cstr(&b, ",\"bytes\":") &&
             rfu_buf_append_u64(&b, p->bytes) &&
             rfu_buf_append_cstr(&b, ",\"sha256\":") &&
             rfu_buf_append_json_cstr(&b, p->sha256) &&
             rfu_buf_append_cstr(&b, ",\"consumed\":") &&
             rfu_buf_append_cstr(&b, p->consumed ? "true" : "false");

        if (ok && p->kind == RF_UPLOAD_PART_FIELD) {
            if (p->field_is_utf8) {
                ok = rfu_buf_append_cstr(&b, ",\"value\":") &&
                     rfu_buf_append_json_str(&b, p->field_data, p->field_len);
            } else {
                ok = rfu_buf_append_cstr(&b, ",\"utf8\":false,\"value_base64\":\"") &&
                     rfu_buf_append_base64(&b, p->field_data, p->field_len) &&
                     rfu_buf_append_byte(&b, '"');
            }
        }
        ok = ok && rfu_buf_append_byte(&b, '}');
    }

    ok = ok && rfu_buf_append_cstr(&b, "]}");
    if (!ok) {
        rfu_buf_free(&b);
        return NULL;
    }
    return (char *)b.data;
}

char *rf_upload_handle_metadata_json(const rf_upload_handle *handle) {
    if (!handle) {
        return NULL;
    }
    rfu_mutex_lock(&handle->store->mu);
    char *json = rfu_serialize_handle_metadata_locked(handle);
    rfu_mutex_unlock(&handle->store->mu);
    return json;
}

static rf_upload_handle *rfu_find_handle_locked(rf_upload_store *store, const char *token) {
    if (!store || !rfu_is_valid_hex(token, RF_UPLOAD_TOKEN_LEN)) {
        return NULL;
    }
    rf_upload_handle *found = NULL;
    for (rf_upload_handle *h = store->handles_head; h; h = h->next) {
        if (!h->released && !h->token_revoked &&
            rfu_ct_eq_bytes(h->token, token, RF_UPLOAD_TOKEN_LEN)) {
            found = h;
        }
    }
    return found;
}

static void rfu_unlink_list_node_locked(rf_upload_store *store, rf_upload_handle *h) {
    if (h->prev) {
        h->prev->next = h->next;
    } else if (store->handles_head == h) {
        store->handles_head = h->next;
    }
    if (h->next) {
        h->next->prev = h->prev;
    }
    h->prev = NULL;
    h->next = NULL;
}

/* Detach non-busy unpublished temp filenames for unlocking before unlink syscalls. */
typedef struct {
    char name[RFU_TEMP_NAME_LEN + 1];
} rfu_temp_item;

static size_t rfu_detach_unbusy_temps_locked(rf_upload_store *store,
                                             rf_upload_handle *h,
                                             rfu_temp_item **out_items) {
    *out_items = NULL;
    size_t count = 0;
    for (size_t i = 0; i < h->part_count; i++) {
        if (!h->parts[i].busy && h->parts[i].temp_name[0] != '\0') {
            count++;
        }
    }
    if (count == 0) {
        return 0;
    }
    rfu_temp_item *items = (rfu_temp_item *)malloc(count * sizeof(*items));
    size_t idx = 0;
    uint64_t reclaim_bytes = 0;
    size_t reclaim_files = 0;

    for (size_t i = 0; i < h->part_count; i++) {
        rfu_part *p = &h->parts[i];
        if (!p->busy) {
            rfu_fd_close(&p->read_fd);
        }
        if (!p->busy && p->temp_name[0] != '\0') {
            if (items) {
                memcpy(items[idx].name, p->temp_name, sizeof(p->temp_name));
                idx++;
            } else {
                /* Low-memory fallback: unlink inline. */
                rfu_unlink_staged_file(store, p->temp_name);
            }
            p->temp_name[0] = '\0';
            p->consumed = true;
            reclaim_bytes += p->disk_bytes;
            p->disk_bytes = 0;
            reclaim_files++;
        }
    }

    if (store->staged_disk_bytes >= reclaim_bytes) {
        store->staged_disk_bytes -= reclaim_bytes;
    } else {
        store->staged_disk_bytes = 0;
    }
    if (h->staged_disk_bytes >= reclaim_bytes) {
        h->staged_disk_bytes -= reclaim_bytes;
    } else {
        h->staged_disk_bytes = 0;
    }
    if (store->staged_files >= reclaim_files) {
        store->staged_files -= reclaim_files;
    } else {
        store->staged_files = 0;
    }

    *out_items = items;
    return idx;
}

static void rfu_unlink_detached_temps(rf_upload_store *store, rfu_temp_item *items, size_t n) {
    if (!items) return;
    for (size_t i = 0; i < n; i++) {
        rfu_unlink_staged_file(store, items[i].name);
    }
    free(items);
}

void rf_upload_release(rf_upload_handle *handle) {
    if (!handle) {
        return;
    }
    rf_upload_store *store = handle->store;
    rfu_temp_item *to_unlink = NULL;
    size_t unlink_n = 0;
    bool free_now = false;

    rfu_mutex_lock(&store->mu);
    if (!handle->released) {
        handle->released = true;
        handle->token_revoked = true;
        rfu_unlink_list_node_locked(store, handle);
        unlink_n = rfu_detach_unbusy_temps_locked(store, handle, &to_unlink);
        if (handle->in_flight_ops == 0) {
            if (store->active_handles > 0) store->active_handles--;
            if (store->active_sessions > 0) store->active_sessions--;
            free_now = true;
        }
    }
    rfu_mutex_unlock(&store->mu);

    rfu_unlink_detached_temps(store, to_unlink, unlink_n);

    if (free_now) {
        rfu_handle_destroy_unlocked_files(store, handle->parts, handle->part_count);
        free(handle);
    }
}

/* =========================================================================
 * Rooted, Symlink-Safe Atomic Publish (POSIX + Native Windows x64)
 * ========================================================================= */

typedef struct {
    char segs[RFU_MAX_PATH_SEGMENTS][256];
    size_t count;
} rfu_rel_path;

static rf_upload_status rfu_parse_relative_dest_path(const char *rel,
                                                     rfu_rel_path *out,
                                                     char *err,
                                                     size_t err_cap) {
    out->count = 0;
    if (!rel || !rel[0]) {
        rfu_set_err(err, err_cap, "dest_path must be non-empty");
        return RF_UPLOAD_ERR_PATH_ESCAPE;
    }
    size_t len = strlen(rel);
    if (len > RFU_MAX_REL_PATH_LEN) {
        rfu_set_err(err, err_cap, "dest_path exceeds max length");
        return RF_UPLOAD_ERR_PATH_ESCAPE;
    }
    if (rel[0] == '/' || rel[0] == '\\' || rel[len - 1] == '/' || rel[len - 1] == '\\') {
        rfu_set_err(err, err_cap, "dest_path must be a clean relative path");
        return RF_UPLOAD_ERR_PATH_ESCAPE;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)rel[i];
        if (c < 0x20u || c == 0x7Fu || c == '\\' || c == ':') {
            rfu_set_err(err, err_cap, "dest_path contains forbidden character");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
    }

    const char *p = rel;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t slen = slash ? (size_t)(slash - p) : strlen(p);
        if (slen == 0 || slen >= 256u) {
            rfu_set_err(err, err_cap, "dest_path contains empty or overlong segment");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
        if ((slen == 1 && p[0] == '.') || (slen == 2 && p[0] == '.' && p[1] == '.')) {
            rfu_set_err(err, err_cap, "dest_path traversal segment rejected");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
#ifdef _WIN32
        if (rfu_win_is_reserved_segment(p, slen)) {
            rfu_set_err(err, err_cap, "dest_path contains Windows reserved segment");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
#endif
        if (out->count >= RFU_MAX_PATH_SEGMENTS) {
            rfu_set_err(err, err_cap, "dest_path exceeds maximum depth");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
        memcpy(out->segs[out->count], p, slen);
        out->segs[out->count][slen] = '\0';
        out->count++;

        if (!slash) {
            break;
        }
        p = slash + 1;
    }

    if (out->count == 0) {
        rfu_set_err(err, err_cap, "dest_path is empty");
        return RF_UPLOAD_ERR_PATH_ESCAPE;
    }
    return RF_UPLOAD_OK;
}

#ifdef _WIN32

static rf_upload_status rfu_publish_file_os(rf_upload_store *store,
                                            const char *temp_name,
                                            const char *expected_part_sha256,
                                            const rf_upload_publish_opts *opts,
                                            char *err,
                                            size_t err_cap) {
    rfu_rel_path rp;
    rf_upload_status st = rfu_parse_relative_dest_path(opts->dest_path, &rp, err, err_cap);
    if (st != RF_UPLOAD_OK) {
        return st;
    }
    if (!opts->dest_root || !opts->dest_root[0]) {
        rfu_set_err(err, err_cap, "dest_root is required");
        return RF_UPLOAD_ERR_INVALID;
    }

    wchar_t *root_w = rfu_utf8_to_wide(opts->dest_root);
    if (!root_w) {
        rfu_set_err(err, err_cap, "invalid UTF-8 in dest_root");
        return RF_UPLOAD_ERR_INVALID;
    }
    DWORD rattr = GetFileAttributesW(root_w);
    if (rattr == INVALID_FILE_ATTRIBUTES) {
        free(root_w);
        rfu_set_err(err, err_cap, "dest_root does not exist");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    if ((rattr & FILE_ATTRIBUTE_DIRECTORY) == 0 || (rattr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        free(root_w);
        rfu_set_err(err, err_cap, "dest_root must be a real non-reparse directory");
        return RF_UPLOAD_ERR_PATH_ESCAPE;
    }

    /* Walk parent directories without traversing any reparse points. */
    wchar_t *cur_w = root_w;
    for (size_t i = 0; i + 1 < rp.count; i++) {
        wchar_t *seg_w = rfu_utf8_to_wide(rp.segs[i]);
        if (!seg_w) {
            free(cur_w);
            return RF_UPLOAD_ERR_OOM;
        }
        wchar_t *next_w = rfu_join_wide(cur_w, seg_w);
        free(seg_w);
        free(cur_w);
        if (!next_w) {
            return RF_UPLOAD_ERR_OOM;
        }
        cur_w = next_w;

        DWORD attr = GetFileAttributesW(cur_w);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            if (!opts->create_dirs) {
                free(cur_w);
                rfu_set_err(err, err_cap, "destination parent directory does not exist");
                return RF_UPLOAD_ERR_NOT_FOUND;
            }
            if (!CreateDirectoryW(cur_w, NULL)) {
                DWORD gle = GetLastError();
                if (gle != ERROR_ALREADY_EXISTS) {
                    free(cur_w);
                    rfu_set_errf(err, err_cap, "cannot create destination dir (win32 error %lu)",
                                 (unsigned long)gle);
                    return RF_UPLOAD_ERR_IO;
                }
            }
            attr = GetFileAttributesW(cur_w);
        }
        if (attr == INVALID_FILE_ATTRIBUTES ||
            (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            free(cur_w);
            rfu_set_err(err, err_cap, "destination parent is not a safe directory");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
    }

    wchar_t *leaf_w = rfu_utf8_to_wide(rp.segs[rp.count - 1]);
    wchar_t *src_name_w = rfu_utf8_to_wide(temp_name);
    if (!leaf_w || !src_name_w) {
        free(leaf_w);
        free(src_name_w);
        free(cur_w);
        return RF_UPLOAD_ERR_OOM;
    }
    wchar_t *dst_w = rfu_join_wide(cur_w, leaf_w);
    wchar_t *src_w = rfu_join_wide(store->staging_root_w, src_name_w);
    free(leaf_w);
    free(src_name_w);
    if (!dst_w || !src_w) {
        free(dst_w);
        free(src_w);
        free(cur_w);
        return RF_UPLOAD_ERR_OOM;
    }

    DWORD lattr = GetFileAttributesW(dst_w);
    if (lattr != INVALID_FILE_ATTRIBUTES) {
        if ((lattr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            free(dst_w);
            free(src_w);
            free(cur_w);
            rfu_set_err(err, err_cap, "destination leaf is a reparse point");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
        if ((lattr & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            free(dst_w);
            free(src_w);
            free(cur_w);
            rfu_set_err(err, err_cap, "destination leaf is a directory");
            return RF_UPLOAD_ERR_INVALID;
        }
        if (!opts->overwrite) {
            free(dst_w);
            free(src_w);
            free(cur_w);
            rfu_set_err(err, err_cap, "destination file already exists");
            return RF_UPLOAD_ERR_ALREADY_EXISTS;
        }
    }

    /* Flush staged file before move if requested. */
    if (store->cfg.fsync_on_publish && !store->cfg.fsync_on_stage) {
        HANDLE hs = CreateFileW(src_w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            (void)FlushFileBuffers(hs);
            CloseHandle(hs);
        }
    }

    DWORD move_flags = (opts->overwrite ? MOVEFILE_REPLACE_EXISTING : 0u) |
                       (store->cfg.fsync_on_publish ? MOVEFILE_WRITE_THROUGH : 0u);
    if (MoveFileExW(src_w, dst_w, move_flags)) {
        free(dst_w);
        free(src_w);
        free(cur_w);
        return RF_UPLOAD_OK;
    }

    DWORD gle = GetLastError();
    if (gle == ERROR_ALREADY_EXISTS || gle == ERROR_FILE_EXISTS) {
        free(dst_w);
        free(src_w);
        free(cur_w);
        rfu_set_err(err, err_cap, "destination file already exists");
        return RF_UPLOAD_ERR_ALREADY_EXISTS;
    }

    if (gle != ERROR_NOT_SAME_DEVICE) {
        free(dst_w);
        free(src_w);
        free(cur_w);
        rfu_set_errf(err, err_cap, "atomic move failed (win32 error %lu)", (unsigned long)gle);
        return RF_UPLOAD_ERR_IO;
    }

    /* Cross-device fallback: stage a private temp file in destination parent dir, copy, rename. */
    char rnd[33];
    if (!rfu_random_hex(rnd, 16)) {
        free(dst_w);
        free(src_w);
        free(cur_w);
        rfu_set_err(err, err_cap, "random generator failed");
        return RF_UPLOAD_ERR_IO;
    }
    char pub_name[RFU_PUB_NAME_LEN + 1];
    snprintf(pub_name, sizeof(pub_name), "%s%s%s", RFU_PUB_PREFIX, rnd, RFU_PUB_SUFFIX);
    wchar_t *pub_name_w = rfu_utf8_to_wide(pub_name);
    wchar_t *pub_w = pub_name_w ? rfu_join_wide(cur_w, pub_name_w) : NULL;
    free(pub_name_w);
    if (!pub_w) {
        free(dst_w);
        free(src_w);
        free(cur_w);
        return RF_UPLOAD_ERR_OOM;
    }

    HANDLE h_in = CreateFileW(src_w, GENERIC_READ, 0, NULL, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h_in == INVALID_HANDLE_VALUE) {
        free(pub_w);
        free(dst_w);
        free(src_w);
        free(cur_w);
        rfu_set_err(err, err_cap, "cannot open staged file for cross-device publish");
        return RF_UPLOAD_ERR_IO;
    }
    HANDLE h_out = CreateFileW(pub_w, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                               FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h_out == INVALID_HANDLE_VALUE) {
        CloseHandle(h_in);
        free(pub_w);
        free(dst_w);
        free(src_w);
        free(cur_w);
        rfu_set_err(err, err_cap, "cannot create destination temp file");
        return RF_UPLOAD_ERR_IO;
    }

    uint8_t *buf = (uint8_t *)malloc(RFU_COPY_BUF_SIZE);
    if (!buf) {
        CloseHandle(h_out);
        CloseHandle(h_in);
        (void)DeleteFileW(pub_w);
        free(pub_w);
        free(dst_w);
        free(src_w);
        free(cur_w);
        return RF_UPLOAD_ERR_OOM;
    }

    rfu_sha256_ctx sha;
    rfu_sha256_init(&sha);
    rf_upload_status copy_st = RF_UPLOAD_OK;
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h_in, buf, (DWORD)RFU_COPY_BUF_SIZE, &got, NULL)) {
            rfu_set_err(err, err_cap, "read failed during cross-device publish");
            copy_st = RF_UPLOAD_ERR_IO;
            break;
        }
        if (got == 0) {
            break;
        }
        rfu_sha256_update(&sha, buf, (size_t)got);
        copy_st = rfu_fd_write_all(h_out, buf, (size_t)got, NULL, err, err_cap);
        if (copy_st != RF_UPLOAD_OK) {
            break;
        }
    }
    free(buf);
    if (copy_st == RF_UPLOAD_OK && store->cfg.fsync_on_publish) {
        if (!FlushFileBuffers(h_out)) {
            rfu_set_err(err, err_cap, "FlushFileBuffers failed on publish");
            copy_st = RF_UPLOAD_ERR_IO;
        }
    }
    CloseHandle(h_out);
    CloseHandle(h_in);

    if (copy_st == RF_UPLOAD_OK) {
        char got_sha[RF_UPLOAD_SHA256_LEN + 1];
        rfu_sha256_final_hex(&sha, got_sha);
        if (!rfu_ct_eq_hex_ci(got_sha, expected_part_sha256, RF_UPLOAD_SHA256_LEN)) {
            rfu_set_err(err, err_cap, "staged file digest mismatch during publish copy");
            copy_st = RF_UPLOAD_ERR_IO;
        }
    }

    if (copy_st == RF_UPLOAD_OK) {
        if (!MoveFileExW(pub_w, dst_w, move_flags)) {
            DWORD mgle = GetLastError();
            if (mgle == ERROR_ALREADY_EXISTS || mgle == ERROR_FILE_EXISTS) {
                rfu_set_err(err, err_cap, "destination file already exists");
                copy_st = RF_UPLOAD_ERR_ALREADY_EXISTS;
            } else {
                rfu_set_errf(err, err_cap, "publish rename failed (win32 error %lu)",
                             (unsigned long)mgle);
                copy_st = RF_UPLOAD_ERR_IO;
            }
        }
    }

    if (copy_st != RF_UPLOAD_OK) {
        (void)DeleteFileW(pub_w);
    } else {
        (void)DeleteFileW(src_w);
    }

    free(pub_w);
    free(dst_w);
    free(src_w);
    free(cur_w);
    return copy_st;
}

#else /* POSIX */

static rf_upload_status rfu_publish_file_os(rf_upload_store *store,
                                            const char *temp_name,
                                            const char *expected_part_sha256,
                                            const rf_upload_publish_opts *opts,
                                            char *err,
                                            size_t err_cap) {
    rfu_rel_path rp;
    rf_upload_status st = rfu_parse_relative_dest_path(opts->dest_path, &rp, err, err_cap);
    if (st != RF_UPLOAD_OK) {
        return st;
    }
    if (!opts->dest_root || !opts->dest_root[0]) {
        rfu_set_err(err, err_cap, "dest_root is required");
        return RF_UPLOAD_ERR_INVALID;
    }

    int cur_fd = open(opts->dest_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur_fd < 0) {
        int e = errno;
        if (e == ENOENT) {
            rfu_set_err(err, err_cap, "dest_root does not exist");
            return RF_UPLOAD_ERR_NOT_FOUND;
        }
        if (e == ELOOP || e == ENOTDIR) {
            rfu_set_err(err, err_cap, "dest_root must be a real non-symlink directory");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
        rfu_set_errf(err, err_cap, "cannot open dest_root (errno %d)", e);
        return RF_UPLOAD_ERR_IO;
    }

    /* Walk parent directories strictly without symlink traversal. */
    for (size_t i = 0; i + 1 < rp.count; i++) {
        int next_fd = openat(cur_fd, rp.segs[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next_fd < 0 && errno == ENOENT && opts->create_dirs) {
            if (mkdirat(cur_fd, rp.segs[i], (mode_t)0750) < 0 && errno != EEXIST) {
                int e = errno;
                rfu_fd_close(&cur_fd);
                rfu_set_errf(err, err_cap, "mkdirat failed (errno %d)", e);
                return RF_UPLOAD_ERR_IO;
            }
            next_fd = openat(cur_fd, rp.segs[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (next_fd < 0) {
            int e = errno;
            rfu_fd_close(&cur_fd);
            if (e == ELOOP || e == ENOTDIR) {
                rfu_set_err(err, err_cap, "symlink or non-directory in destination path");
                return RF_UPLOAD_ERR_PATH_ESCAPE;
            }
            if (e == ENOENT) {
                rfu_set_err(err, err_cap, "destination parent directory does not exist");
                return RF_UPLOAD_ERR_NOT_FOUND;
            }
            rfu_set_errf(err, err_cap, "cannot open destination parent (errno %d)", e);
            return RF_UPLOAD_ERR_IO;
        }
        rfu_fd_close(&cur_fd);
        cur_fd = next_fd;
    }

    const char *leaf = rp.segs[rp.count - 1];
    struct stat lst;
    if (fstatat(cur_fd, leaf, &lst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(lst.st_mode)) {
            rfu_fd_close(&cur_fd);
            rfu_set_err(err, err_cap, "destination leaf is a symlink");
            return RF_UPLOAD_ERR_PATH_ESCAPE;
        }
        if (S_ISDIR(lst.st_mode)) {
            rfu_fd_close(&cur_fd);
            rfu_set_err(err, err_cap, "destination leaf is a directory");
            return RF_UPLOAD_ERR_INVALID;
        }
        if (!opts->overwrite) {
            rfu_fd_close(&cur_fd);
            rfu_set_err(err, err_cap, "destination file already exists");
            return RF_UPLOAD_ERR_ALREADY_EXISTS;
        }
    } else if (errno != ENOENT) {
        int e = errno;
        rfu_fd_close(&cur_fd);
        rfu_set_errf(err, err_cap, "fstatat on destination failed (errno %d)", e);
        return RF_UPLOAD_ERR_IO;
    }

    /* Flush staged file before moving if publish durability requested. */
    if (store->cfg.fsync_on_publish && !store->cfg.fsync_on_stage) {
        int sfd = openat(store->staging_dir_fd, temp_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (sfd >= 0) {
            (void)rfu_fd_sync(sfd);
            rfu_fd_close(&sfd);
        }
    }

    bool need_copy_fallback = false;
    if (!opts->overwrite) {
        /* Atomic no-clobber link + unlink when same filesystem supports hard links. */
        if (linkat(store->staging_dir_fd, temp_name, cur_fd, leaf, 0) == 0) {
            (void)unlinkat(store->staging_dir_fd, temp_name, 0);
            if (store->cfg.fsync_on_publish) {
                (void)rfu_fd_sync(cur_fd);
            }
            rfu_fd_close(&cur_fd);
            return RF_UPLOAD_OK;
        }
        int e = errno;
        if (e == EEXIST) {
            rfu_fd_close(&cur_fd);
            rfu_set_err(err, err_cap, "destination file already exists");
            return RF_UPLOAD_ERR_ALREADY_EXISTS;
        }
        if (e == EXDEV || e == EPERM || e == ENOTSUP || e == EMLINK) {
            need_copy_fallback = true;
        } else {
            rfu_fd_close(&cur_fd);
            rfu_set_errf(err, err_cap, "atomic publish linkat failed (errno %d)", e);
            return RF_UPLOAD_ERR_IO;
        }
    } else {
        if (renameat(store->staging_dir_fd, temp_name, cur_fd, leaf) == 0) {
            if (store->cfg.fsync_on_publish) {
                (void)rfu_fd_sync(cur_fd);
            }
            rfu_fd_close(&cur_fd);
            return RF_UPLOAD_OK;
        }
        int e = errno;
        if (e == EXDEV) {
            need_copy_fallback = true;
        } else {
            rfu_fd_close(&cur_fd);
            rfu_set_errf(err, err_cap, "atomic publish renameat failed (errno %d)", e);
            return RF_UPLOAD_ERR_IO;
        }
    }

    if (!need_copy_fallback) {
        rfu_fd_close(&cur_fd);
        return RF_UPLOAD_OK;
    }

    /* Same-directory cross-device fallback: private temp in cur_fd -> copy -> rename/link. */
    char rnd[33];
    if (!rfu_random_hex(rnd, 16)) {
        rfu_fd_close(&cur_fd);
        rfu_set_err(err, err_cap, "random generator failed");
        return RF_UPLOAD_ERR_IO;
    }
    char pub_tmp[RFU_PUB_NAME_LEN + 1];
    snprintf(pub_tmp, sizeof(pub_tmp), "%s%s%s", RFU_PUB_PREFIX, rnd, RFU_PUB_SUFFIX);

    int in_fd = openat(store->staging_dir_fd, temp_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in_fd < 0) {
        rfu_fd_close(&cur_fd);
        rfu_set_errf(err, err_cap, "cannot open staged file for copy (errno %d)", errno);
        return RF_UPLOAD_ERR_IO;
    }
    int out_fd = openat(cur_fd, pub_tmp,
                        O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
                        (mode_t)0600);
    if (out_fd < 0) {
        int e = errno;
        rfu_fd_close(&in_fd);
        rfu_fd_close(&cur_fd);
        rfu_set_errf(err, err_cap, "cannot create destination temp file (errno %d)", e);
        return RF_UPLOAD_ERR_IO;
    }

    uint8_t *buf = (uint8_t *)malloc(RFU_COPY_BUF_SIZE);
    if (!buf) {
        rfu_fd_close(&out_fd);
        rfu_fd_close(&in_fd);
        (void)unlinkat(cur_fd, pub_tmp, 0);
        rfu_fd_close(&cur_fd);
        rfu_set_err(err, err_cap, "out of memory");
        return RF_UPLOAD_ERR_OOM;
    }

    rfu_sha256_ctx sha;
    rfu_sha256_init(&sha);
    rf_upload_status copy_st = RF_UPLOAD_OK;
    for (;;) {
        ssize_t r = read(in_fd, buf, RFU_COPY_BUF_SIZE);
        if (r < 0) {
            if (errno == EINTR) continue;
            rfu_set_errf(err, err_cap, "read failed during cross-device publish (errno %d)", errno);
            copy_st = RF_UPLOAD_ERR_IO;
            break;
        }
        if (r == 0) {
            break;
        }
        rfu_sha256_update(&sha, buf, (size_t)r);
        copy_st = rfu_fd_write_all(out_fd, buf, (size_t)r, NULL, err, err_cap);
        if (copy_st != RF_UPLOAD_OK) {
            break;
        }
    }
    free(buf);

    if (copy_st == RF_UPLOAD_OK && store->cfg.fsync_on_publish) {
        if (!rfu_fd_sync(out_fd)) {
            rfu_set_errf(err, err_cap, "fsync failed during publish (errno %d)", errno);
            copy_st = RF_UPLOAD_ERR_IO;
        }
    }
    rfu_fd_close(&out_fd);
    rfu_fd_close(&in_fd);

    if (copy_st == RF_UPLOAD_OK) {
        char got_sha[RF_UPLOAD_SHA256_LEN + 1];
        rfu_sha256_final_hex(&sha, got_sha);
        if (!rfu_ct_eq_hex_ci(got_sha, expected_part_sha256, RF_UPLOAD_SHA256_LEN)) {
            rfu_set_err(err, err_cap, "staged file digest mismatch during publish copy");
            copy_st = RF_UPLOAD_ERR_IO;
        }
    }

    if (copy_st == RF_UPLOAD_OK) {
        if (!opts->overwrite) {
            if (linkat(cur_fd, pub_tmp, cur_fd, leaf, 0) == 0) {
                (void)unlinkat(cur_fd, pub_tmp, 0);
            } else if (errno == EEXIST) {
                (void)unlinkat(cur_fd, pub_tmp, 0);
                rfu_set_err(err, err_cap, "destination file already exists");
                copy_st = RF_UPLOAD_ERR_ALREADY_EXISTS;
            } else if (errno == EPERM || errno == ENOTSUP) {
                /* Filesystem without hard links: re-verify absence then rename in same dir. */
                struct stat chk;
                if (fstatat(cur_fd, leaf, &chk, AT_SYMLINK_NOFOLLOW) == 0) {
                    (void)unlinkat(cur_fd, pub_tmp, 0);
                    rfu_set_err(err, err_cap, "destination file already exists");
                    copy_st = RF_UPLOAD_ERR_ALREADY_EXISTS;
                } else if (renameat(cur_fd, pub_tmp, cur_fd, leaf) != 0) {
                    int e = errno;
                    (void)unlinkat(cur_fd, pub_tmp, 0);
                    rfu_set_errf(err, err_cap, "publish renameat failed (errno %d)", e);
                    copy_st = RF_UPLOAD_ERR_IO;
                }
            } else {
                int e = errno;
                (void)unlinkat(cur_fd, pub_tmp, 0);
                rfu_set_errf(err, err_cap, "publish linkat failed (errno %d)", e);
                copy_st = RF_UPLOAD_ERR_IO;
            }
        } else {
            if (renameat(cur_fd, pub_tmp, cur_fd, leaf) != 0) {
                int e = errno;
                (void)unlinkat(cur_fd, pub_tmp, 0);
                rfu_set_errf(err, err_cap, "publish renameat failed (errno %d)", e);
                copy_st = RF_UPLOAD_ERR_IO;
            }
        }
    } else {
        (void)unlinkat(cur_fd, pub_tmp, 0);
    }

    if (copy_st == RF_UPLOAD_OK) {
        (void)unlinkat(store->staging_dir_fd, temp_name, 0);
        if (store->cfg.fsync_on_publish) {
            (void)rfu_fd_sync(cur_fd);
        }
    }
    rfu_fd_close(&cur_fd);
    return copy_st;
}

#endif

/* =========================================================================
 * Authorized Token Operations (Inspect / Publish / Discard / Revoke)
 * ========================================================================= */

char *rf_upload_lookup_metadata_json(rf_upload_store *store, const char *token) {
    if (!store || !token) {
        return NULL;
    }
    rfu_mutex_lock(&store->mu);
    rf_upload_handle *h = rfu_find_handle_locked(store, token);
    char *json = h ? rfu_serialize_handle_metadata_locked(h) : NULL;
    rfu_mutex_unlock(&store->mu);
    return json;
}

rf_upload_status rf_upload_publish(rf_upload_store *store,
                                   const char *token,
                                   size_t part_index,
                                   const rf_upload_publish_opts *opts,
                                   rf_upload_publish_result *out,
                                   char *err,
                                   size_t err_cap) {
    if (!store || !token || !opts) {
        rfu_set_err(err, err_cap, "invalid arguments to rf_upload_publish");
        return RF_UPLOAD_ERR_INVALID;
    }
    if (opts->expected_sha256 && opts->expected_sha256[0] &&
        !rfu_is_valid_hex(opts->expected_sha256, RF_UPLOAD_SHA256_LEN)) {
        rfu_set_err(err, err_cap, "expected_sha256 must be 64 hex characters");
        return RF_UPLOAD_ERR_INVALID;
    }

    /* Validate handle & part under lock, then mark part busy and release lock before I/O. */
    rf_upload_handle *h = NULL;
    char temp_name[RFU_TEMP_NAME_LEN + 1];
    char part_sha[RF_UPLOAD_SHA256_LEN + 1];
    uint64_t part_bytes = 0;

    rfu_mutex_lock(&store->mu);
    h = rfu_find_handle_locked(store, token);
    if (!h) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload handle not found or expired");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    if (part_index >= h->part_count) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "part index out of range");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    rfu_part *p = &h->parts[part_index];
    if (p->kind == RF_UPLOAD_PART_FIELD) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "cannot publish a form field part as a file");
        return RF_UPLOAD_ERR_INVALID;
    }
    if (p->consumed || p->busy || p->reader_opened || p->temp_name[0] == '\0') {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload part already consumed or in use");
        return RF_UPLOAD_ERR_ALREADY_CONSUMED;
    }
    if (opts->expected_sha256 && opts->expected_sha256[0] &&
        !rfu_ct_eq_hex_ci(p->sha256, opts->expected_sha256, RF_UPLOAD_SHA256_LEN)) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "staged part SHA-256 does not match expected_sha256");
        return RF_UPLOAD_ERR_SHA_MISMATCH;
    }

    p->busy = true;
    h->in_flight_ops++;
    memcpy(temp_name, p->temp_name, sizeof(temp_name));
    memcpy(part_sha, p->sha256, sizeof(part_sha));
    part_bytes = p->bytes;
    rfu_mutex_unlock(&store->mu);

    /* Perform rooted filesystem publish outside the store mutex. */
    rf_upload_status st = rfu_publish_file_os(store, temp_name, part_sha, opts, err, err_cap);

    /* Re-acquire lock to commit state & handle deferred release if release raced with publish. */
    rfu_temp_item *to_unlink = NULL;
    size_t unlink_n = 0;
    bool free_now = false;

    rfu_mutex_lock(&store->mu);
    p->busy = false;
    if (st == RF_UPLOAD_OK) {
        p->consumed = true;
        p->temp_name[0] = '\0';
        uint64_t db = p->disk_bytes;
        p->disk_bytes = 0;
        if (store->staged_disk_bytes >= db) store->staged_disk_bytes -= db;
        else store->staged_disk_bytes = 0;
        if (h->staged_disk_bytes >= db) h->staged_disk_bytes -= db;
        else h->staged_disk_bytes = 0;
        if (store->staged_files > 0) store->staged_files--;
        store->total_published++;
    } else if (h->token_revoked || h->released) {
        /* Handle was revoked/released while publish failed: unlink temp now. */
        unlink_n = rfu_detach_unbusy_temps_locked(store, h, &to_unlink);
    }

    h->in_flight_ops--;
    if (h->released && h->in_flight_ops == 0) {
        if (store->active_handles > 0) store->active_handles--;
        if (store->active_sessions > 0) store->active_sessions--;
        free_now = true;
    }
    rfu_mutex_unlock(&store->mu);

    rfu_unlink_detached_temps(store, to_unlink, unlink_n);
    if (free_now) {
        rfu_handle_destroy_unlocked_files(store, h->parts, h->part_count);
        free(h);
    }

    if (st == RF_UPLOAD_OK && out) {
        out->bytes = part_bytes;
        memcpy(out->sha256, part_sha, sizeof(out->sha256));
    }
    return st;
}

rf_upload_status rf_upload_discard_part(rf_upload_store *store,
                                        const char *token,
                                        size_t part_index,
                                        char *err,
                                        size_t err_cap) {
    if (!store || !token) {
        rfu_set_err(err, err_cap, "invalid arguments to rf_upload_discard_part");
        return RF_UPLOAD_ERR_INVALID;
    }

    char temp_name[RFU_TEMP_NAME_LEN + 1];
    temp_name[0] = '\0';

    rfu_mutex_lock(&store->mu);
    rf_upload_handle *h = rfu_find_handle_locked(store, token);
    if (!h) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload handle not found or expired");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    if (part_index >= h->part_count) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "part index out of range");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    rfu_part *p = &h->parts[part_index];
    if (p->consumed || p->busy || p->reader_opened) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload part already consumed or in use");
        return RF_UPLOAD_ERR_ALREADY_CONSUMED;
    }
    p->consumed = true;
    if (p->temp_name[0] != '\0') {
        memcpy(temp_name, p->temp_name, sizeof(temp_name));
        p->temp_name[0] = '\0';
        uint64_t db = p->disk_bytes;
        p->disk_bytes = 0;
        if (store->staged_disk_bytes >= db) store->staged_disk_bytes -= db;
        else store->staged_disk_bytes = 0;
        if (h->staged_disk_bytes >= db) h->staged_disk_bytes -= db;
        else h->staged_disk_bytes = 0;
        if (store->staged_files > 0) store->staged_files--;
    }
    store->total_discarded++;
    rfu_mutex_unlock(&store->mu);

    if (temp_name[0] != '\0') {
        rfu_unlink_staged_file(store, temp_name);
    }
    return RF_UPLOAD_OK;
}

rf_upload_status rf_upload_revoke_token(rf_upload_store *store,
                                        const char *token,
                                        char *err,
                                        size_t err_cap) {
    if (!store || !token) {
        rfu_set_err(err, err_cap, "invalid arguments to rf_upload_revoke_token");
        return RF_UPLOAD_ERR_INVALID;
    }

    rfu_temp_item *to_unlink = NULL;
    size_t unlink_n = 0;

    rfu_mutex_lock(&store->mu);
    rf_upload_handle *h = rfu_find_handle_locked(store, token);
    if (!h) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload handle not found or expired");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    h->token_revoked = true;
    unlink_n = rfu_detach_unbusy_temps_locked(store, h, &to_unlink);
    rfu_mutex_unlock(&store->mu);

    rfu_unlink_detached_temps(store, to_unlink, unlink_n);
    return RF_UPLOAD_OK;
}

/* =========================================================================
 * Request-Scoped One-Shot Sequential Chunk Reader
 * ========================================================================= */

static rf_upload_status rfu_open_staged_ro(rf_upload_store *store,
                                           const char *temp_name,
                                           uint64_t seek_offset,
                                           rfu_fd_t *out_fd,
                                           char *err,
                                           size_t err_cap) {
    *out_fd = RFU_INVALID_FD;
#ifdef _WIN32
    wchar_t *name_w = rfu_utf8_to_wide(temp_name);
    if (!name_w) return RF_UPLOAD_ERR_OOM;
    wchar_t *full_w = rfu_join_wide(store->staging_root_w, name_w);
    free(name_w);
    if (!full_w) return RF_UPLOAD_ERR_OOM;
    HANDLE h = CreateFileW(
        full_w,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);
    DWORD gle = GetLastError();
    free(full_w);
    if (h == INVALID_HANDLE_VALUE) {
        rfu_set_errf(err, err_cap, "cannot open staged part for reading (win32 error %lu)",
                     (unsigned long)gle);
        return RF_UPLOAD_ERR_IO;
    }
    if (seek_offset > 0) {
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)seek_offset;
        if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
            DWORD sgle = GetLastError();
            CloseHandle(h);
            rfu_set_errf(err, err_cap, "seek failed on staged part (win32 error %lu)",
                         (unsigned long)sgle);
            return RF_UPLOAD_ERR_IO;
        }
    }
    *out_fd = h;
    return RF_UPLOAD_OK;
#else
    int fd = openat(store->staging_dir_fd, temp_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        rfu_set_errf(err, err_cap, "cannot open staged part for reading (errno %d)", errno);
        return RF_UPLOAD_ERR_IO;
    }
    if (seek_offset > 0) {
        if (lseek(fd, (off_t)seek_offset, SEEK_SET) < 0) {
            int e = errno;
            rfu_fd_close(&fd);
            rfu_set_errf(err, err_cap, "lseek failed on staged part (errno %d)", e);
            return RF_UPLOAD_ERR_IO;
        }
    }
    *out_fd = fd;
    return RF_UPLOAD_OK;
#endif
}

static rf_upload_status rfu_fd_read_exact(rfu_fd_t fd,
                                          uint8_t *buf,
                                          size_t want,
                                          size_t *out_got,
                                          char *err,
                                          size_t err_cap) {
    size_t done = 0;
    while (done < want) {
#ifdef _WIN32
        DWORD chunk = (want - done) > (16u * 1024u * 1024u)
                          ? (DWORD)(16u * 1024u * 1024u)
                          : (DWORD)(want - done);
        DWORD got = 0;
        if (!ReadFile(fd, buf + done, chunk, &got, NULL)) {
            DWORD gle = GetLastError();
            rfu_set_errf(err, err_cap, "ReadFile failed on staged part (win32 error %lu)",
                         (unsigned long)gle);
            return RF_UPLOAD_ERR_IO;
        }
        if (got == 0) {
            break;
        }
        done += (size_t)got;
#else
        ssize_t r = read(fd, buf + done, want - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            rfu_set_errf(err, err_cap, "read failed on staged part (errno %d)", errno);
            return RF_UPLOAD_ERR_IO;
        }
        if (r == 0) {
            break;
        }
        done += (size_t)r;
#endif
    }
    *out_got = done;
    return RF_UPLOAD_OK;
}

rf_upload_status rf_upload_reader_open(rf_upload_store *store,
                                       const char *token,
                                       size_t part_index,
                                       uint64_t *out_part_bytes,
                                       char *err,
                                       size_t err_cap) {
    if (!store || !token) {
        rfu_set_err(err, err_cap, "invalid arguments to rf_upload_reader_open");
        return RF_UPLOAD_ERR_INVALID;
    }

    rfu_mutex_lock(&store->mu);
    rf_upload_handle *h = rfu_find_handle_locked(store, token);
    if (!h) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload handle not found or expired");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    if (part_index >= h->part_count) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "part index out of range");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    rfu_part *p = &h->parts[part_index];
    if (p->consumed || p->busy || p->reader_opened) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload part already consumed or reader already opened");
        return RF_UPLOAD_ERR_ALREADY_CONSUMED;
    }
    if (p->kind != RF_UPLOAD_PART_FIELD && p->temp_name[0] == '\0') {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload part already consumed");
        return RF_UPLOAD_ERR_ALREADY_CONSUMED;
    }

    p->reader_opened = true;
    p->read_offset = 0;
    p->read_total_limit = UINT64_MAX;
    p->read_fd = RFU_INVALID_FD;
    uint64_t total = p->bytes;
    rfu_mutex_unlock(&store->mu);

    if (out_part_bytes) {
        *out_part_bytes = total;
    }
    return RF_UPLOAD_OK;
}

rf_upload_status rf_upload_reader_read(rf_upload_store *store,
                                       const char *token,
                                       size_t part_index,
                                       size_t max_chunk_bytes,
                                       uint64_t max_total_bytes,
                                       uint8_t *out_buf,
                                       size_t out_cap,
                                       size_t *out_bytes,
                                       bool *out_eof,
                                       uint64_t *out_offset,
                                       char *err,
                                       size_t err_cap) {
    if (out_bytes) *out_bytes = 0;
    if (out_eof) *out_eof = false;
    if (out_offset) *out_offset = 0;

    if (!store || !token || !out_buf) {
        rfu_set_err(err, err_cap, "invalid arguments to rf_upload_reader_read");
        return RF_UPLOAD_ERR_INVALID;
    }
    if (max_chunk_bytes == 0 || max_chunk_bytes > RF_UPLOAD_MAX_READ_CHUNK_BYTES ||
        out_cap < max_chunk_bytes) {
        rfu_set_errf(err, err_cap, "max_chunk_bytes must be between 1 and %u",
                     (unsigned)RF_UPLOAD_MAX_READ_CHUNK_BYTES);
        return RF_UPLOAD_ERR_INVALID;
    }

    rfu_mutex_lock(&store->mu);
    rf_upload_handle *h = rfu_find_handle_locked(store, token);
    if (!h) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload handle not found or expired");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    if (part_index >= h->part_count) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "part index out of range");
        return RF_UPLOAD_ERR_NOT_FOUND;
    }
    rfu_part *p = &h->parts[part_index];
    if (!p->reader_opened) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "reader not opened for this part");
        return RF_UPLOAD_ERR_INVALID;
    }
    if (p->consumed || p->busy) {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload part already consumed or read in progress");
        return RF_UPLOAD_ERR_ALREADY_CONSUMED;
    }

    /* Strictly narrow total limit; never widen beyond any prior limit. */
    if (max_total_bytes < p->read_total_limit) {
        p->read_total_limit = max_total_bytes;
    }
    uint64_t eff_limit = p->read_total_limit;

    if (p->read_offset > eff_limit) {
        uint64_t off = p->read_offset;
        rfu_mutex_unlock(&store->mu);
        rfu_set_errf(err, err_cap, "limit_bytes=%llu received_at_least=%llu",
                     (unsigned long long)eff_limit, (unsigned long long)off);
        return RF_UPLOAD_ERR_TOO_LARGE;
    }

    /* Repeated EOF is stable and closes any remaining read FD. */
    if (p->read_offset >= p->bytes) {
        rfu_fd_close(&p->read_fd);
        uint64_t off = p->read_offset;
        rfu_mutex_unlock(&store->mu);
        if (out_bytes) *out_bytes = 0;
        if (out_eof) *out_eof = true;
        if (out_offset) *out_offset = off;
        return RF_UPLOAD_OK;
    }

    if (p->read_offset == eff_limit) {
        uint64_t at_least = p->read_offset + 1ULL;
        rfu_mutex_unlock(&store->mu);
        rfu_set_errf(err, err_cap, "limit_bytes=%llu received_at_least=%llu",
                     (unsigned long long)eff_limit, (unsigned long long)at_least);
        return RF_UPLOAD_ERR_TOO_LARGE;
    }

    uint64_t rem_part = p->bytes - p->read_offset;
    uint64_t rem_budget = eff_limit - p->read_offset;
    size_t want = rem_part < (uint64_t)max_chunk_bytes ? (size_t)rem_part : max_chunk_bytes;
    if ((uint64_t)want > rem_budget) {
        uint64_t at_least = eff_limit + 1ULL;
        rfu_mutex_unlock(&store->mu);
        rfu_set_errf(err, err_cap, "limit_bytes=%llu received_at_least=%llu",
                     (unsigned long long)eff_limit, (unsigned long long)at_least);
        return RF_UPLOAD_ERR_TOO_LARGE;
    }

    if (p->kind == RF_UPLOAD_PART_FIELD) {
        memcpy(out_buf, p->field_data + p->read_offset, want);
        p->read_offset += (uint64_t)want;
        uint64_t new_off = p->read_offset;
        rfu_mutex_unlock(&store->mu);
        if (out_bytes) *out_bytes = want;
        if (out_eof) *out_eof = false;
        if (out_offset) *out_offset = new_off;
        return RF_UPLOAD_OK;
    }

    if (p->temp_name[0] == '\0') {
        rfu_mutex_unlock(&store->mu);
        rfu_set_err(err, err_cap, "upload part already consumed");
        return RF_UPLOAD_ERR_ALREADY_CONSUMED;
    }

    /* Detach read_fd and mark busy so blocking disk read runs outside store->mu. */
    p->busy = true;
    h->in_flight_ops++;
    rfu_fd_t fd = p->read_fd;
    p->read_fd = RFU_INVALID_FD;
    char temp_name[RFU_TEMP_NAME_LEN + 1];
    memcpy(temp_name, p->temp_name, sizeof(temp_name));
    uint64_t cur_offset = p->read_offset;
    uint64_t part_total = p->bytes;
    rfu_mutex_unlock(&store->mu);

    rf_upload_status st = RF_UPLOAD_OK;
    size_t got = 0;
    if (fd == RFU_INVALID_FD) {
        st = rfu_open_staged_ro(store, temp_name, cur_offset, &fd, err, err_cap);
    }
    if (st == RF_UPLOAD_OK) {
        st = rfu_fd_read_exact(fd, out_buf, want, &got, err, err_cap);
        if (st == RF_UPLOAD_OK && got < want) {
            rfu_set_err(err, err_cap, "unexpected short read on staged part file");
            st = RF_UPLOAD_ERR_IO;
        }
    }
    if (st != RF_UPLOAD_OK || (cur_offset + (uint64_t)got) >= part_total) {
        rfu_fd_close(&fd);
    }

    rfu_temp_item *to_unlink = NULL;
    size_t unlink_n = 0;
    bool free_now = false;
    uint64_t new_off = cur_offset;

    rfu_mutex_lock(&store->mu);
    p->busy = false;
    if (st == RF_UPLOAD_OK) {
        p->read_offset += (uint64_t)got;
        new_off = p->read_offset;
    }
    if (h->token_revoked || h->released) {
        rfu_fd_close(&fd);
        unlink_n = rfu_detach_unbusy_temps_locked(store, h, &to_unlink);
    } else {
        p->read_fd = fd;
    }

    h->in_flight_ops--;
    if (h->released && h->in_flight_ops == 0) {
        if (store->active_handles > 0) store->active_handles--;
        if (store->active_sessions > 0) store->active_sessions--;
        free_now = true;
    }
    rfu_mutex_unlock(&store->mu);

    rfu_unlink_detached_temps(store, to_unlink, unlink_n);
    if (free_now) {
        rfu_handle_destroy_unlocked_files(store, h->parts, h->part_count);
        free(h);
    }

    if (st == RF_UPLOAD_OK) {
        if (out_bytes) *out_bytes = got;
        if (out_eof) *out_eof = false;
        if (out_offset) *out_offset = new_off;
    }
    return st;
}

/* =========================================================================
 * Minimal Strict JSON Object Parser for rf_upload_effect()
 * ========================================================================= */

typedef struct {
    const char *p;
    const char *end;
} rfu_jp;

static void rfu_jp_skip_ws(rfu_jp *jp) {
    while (jp->p < jp->end &&
           (*jp->p == ' ' || *jp->p == '\t' || *jp->p == '\r' || *jp->p == '\n')) {
        jp->p++;
    }
}

static bool rfu_jp_parse_string(rfu_jp *jp, rfu_buf *out) {
    rfu_jp_skip_ws(jp);
    if (jp->p >= jp->end || *jp->p != '"') {
        return false;
    }
    jp->p++;
    out->len = 0;
    while (jp->p < jp->end) {
        unsigned char c = (unsigned char)*jp->p++;
        if (c == '"') {
            if (!out->data) {
                if (!rfu_buf_reserve(out, 1)) return false;
                out->data[0] = '\0';
            }
            return true;
        }
        if (c < 0x20u) {
            return false;
        }
        if (c == '\\') {
            if (jp->p >= jp->end) return false;
            char esc = *jp->p++;
            switch (esc) {
                case '"':  if (!rfu_buf_append_byte(out, '"')) return false; break;
                case '\\': if (!rfu_buf_append_byte(out, '\\')) return false; break;
                case '/':  if (!rfu_buf_append_byte(out, '/')) return false; break;
                case 'b':  if (!rfu_buf_append_byte(out, '\b')) return false; break;
                case 'f':  if (!rfu_buf_append_byte(out, '\f')) return false; break;
                case 'n':  if (!rfu_buf_append_byte(out, '\n')) return false; break;
                case 'r':  if (!rfu_buf_append_byte(out, '\r')) return false; break;
                case 't':  if (!rfu_buf_append_byte(out, '\t')) return false; break;
                case 'u': {
                    if (jp->end - jp->p < 4) return false;
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; i++) {
                        int v = rfu_hex_val(jp->p[i]);
                        if (v < 0) return false;
                        cp = (cp << 4) | (uint32_t)v;
                    }
                    jp->p += 4;
                    if (cp == 0 || (cp >= 0xD800u && cp <= 0xDFFFu)) {
                        return false;
                    }
                    if (cp < 0x80u) {
                        if (!rfu_buf_append_byte(out, (uint8_t)cp)) return false;
                    } else if (cp < 0x800u) {
                        uint8_t u[2] = {
                            (uint8_t)(0xC0u | (cp >> 6)),
                            (uint8_t)(0x80u | (cp & 0x3Fu))
                        };
                        if (!rfu_buf_append(out, u, 2)) return false;
                    } else {
                        uint8_t u[3] = {
                            (uint8_t)(0xE0u | (cp >> 12)),
                            (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)),
                            (uint8_t)(0x80u | (cp & 0x3Fu))
                        };
                        if (!rfu_buf_append(out, u, 3)) return false;
                    }
                    break;
                }
                default:
                    return false;
            }
        } else {
            if (!rfu_buf_append_byte(out, c)) return false;
        }
    }
    return false;
}

static bool rfu_jp_parse_u64(rfu_jp *jp, uint64_t *out) {
    rfu_jp_skip_ws(jp);
    if (jp->p >= jp->end || *jp->p < '0' || *jp->p > '9') {
        return false;
    }
    uint64_t acc = 0;
    if (*jp->p == '0') {
        jp->p++;
        if (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') {
            return false;
        }
        *out = 0;
        return true;
    }
    while (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') {
        uint64_t d = (uint64_t)(*jp->p - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) {
            return false;
        }
        acc = acc * 10ULL + d;
        jp->p++;
    }
    *out = acc;
    return true;
}

static bool rfu_jp_parse_bool(rfu_jp *jp, bool *out) {
    rfu_jp_skip_ws(jp);
    if (jp->end - jp->p >= 4 && memcmp(jp->p, "true", 4) == 0) {
        jp->p += 4;
        *out = true;
        return true;
    }
    if (jp->end - jp->p >= 5 && memcmp(jp->p, "false", 5) == 0) {
        jp->p += 5;
        *out = false;
        return true;
    }
    return false;
}

static bool rfu_jp_skip_value(rfu_jp *jp, int depth) {
    if (depth > 16) return false;
    rfu_jp_skip_ws(jp);
    if (jp->p >= jp->end) return false;
    char c = *jp->p;
    if (c == '"') {
        rfu_buf tmp;
        rfu_buf_init(&tmp);
        bool ok = rfu_jp_parse_string(jp, &tmp);
        rfu_buf_free(&tmp);
        return ok;
    }
    if (c == '{') {
        jp->p++;
        rfu_jp_skip_ws(jp);
        if (jp->p < jp->end && *jp->p == '}') {
            jp->p++;
            return true;
        }
        for (;;) {
            rfu_buf key;
            rfu_buf_init(&key);
            bool ok = rfu_jp_parse_string(jp, &key);
            rfu_buf_free(&key);
            if (!ok) return false;
            rfu_jp_skip_ws(jp);
            if (jp->p >= jp->end || *jp->p != ':') return false;
            jp->p++;
            if (!rfu_jp_skip_value(jp, depth + 1)) return false;
            rfu_jp_skip_ws(jp);
            if (jp->p < jp->end && *jp->p == ',') {
                jp->p++;
                continue;
            }
            if (jp->p < jp->end && *jp->p == '}') {
                jp->p++;
                return true;
            }
            return false;
        }
    }
    if (c == '[') {
        jp->p++;
        rfu_jp_skip_ws(jp);
        if (jp->p < jp->end && *jp->p == ']') {
            jp->p++;
            return true;
        }
        for (;;) {
            if (!rfu_jp_skip_value(jp, depth + 1)) return false;
            rfu_jp_skip_ws(jp);
            if (jp->p < jp->end && *jp->p == ',') {
                jp->p++;
                continue;
            }
            if (jp->p < jp->end && *jp->p == ']') {
                jp->p++;
                return true;
            }
            return false;
        }
    }
    if (jp->end - jp->p >= 4 && memcmp(jp->p, "true", 4) == 0) { jp->p += 4; return true; }
    if (jp->end - jp->p >= 5 && memcmp(jp->p, "false", 5) == 0) { jp->p += 5; return true; }
    if (jp->end - jp->p >= 4 && memcmp(jp->p, "null", 4) == 0) { jp->p += 4; return true; }
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (*jp->p == '-') jp->p++;
        if (jp->p >= jp->end || *jp->p < '0' || *jp->p > '9') return false;
        while (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') jp->p++;
        if (jp->p < jp->end && *jp->p == '.') {
            jp->p++;
            if (jp->p >= jp->end || *jp->p < '0' || *jp->p > '9') return false;
            while (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') jp->p++;
        }
        if (jp->p < jp->end && (*jp->p == 'e' || *jp->p == 'E')) {
            jp->p++;
            if (jp->p < jp->end && (*jp->p == '+' || *jp->p == '-')) jp->p++;
            if (jp->p >= jp->end || *jp->p < '0' || *jp->p > '9') return false;
            while (jp->p < jp->end && *jp->p >= '0' && *jp->p <= '9') jp->p++;
        }
        return true;
    }
    return false;
}

static char *rfu_json_error(rf_upload_status st, const char *detail) {
    rfu_buf b;
    rfu_buf_init(&b);
    const char *code = rf_upload_status_code(st);
    rfu_buf msg;
    rfu_buf_init(&msg);
    bool ok = rfu_buf_append_cstr(&msg, code);
    if (ok && detail && detail[0]) {
        ok = rfu_buf_append_cstr(&msg, ": ") && rfu_buf_append_cstr(&msg, detail);
    }
    ok = ok &&
         rfu_buf_append_cstr(&b, "{\"error\":") &&
         rfu_buf_append_json_str(&b, msg.data, msg.len) &&
         rfu_buf_append_byte(&b, '}');
    rfu_buf_free(&msg);
    if (!ok) {
        rfu_buf_free(&b);
        return NULL;
    }
    return (char *)b.data;
}

static char *rfu_json_ok_raw(const char *raw_json_value) {
    rfu_buf b;
    rfu_buf_init(&b);
    if (!rfu_buf_append_cstr(&b, "{\"ok\":") ||
        !rfu_buf_append_cstr(&b, raw_json_value) ||
        !rfu_buf_append_byte(&b, '}')) {
        rfu_buf_free(&b);
        return NULL;
    }
    return (char *)b.data;
}

typedef struct {
    char *handle;
    bool has_part;
    size_t part;
    char *root;
    char *path;
    char *expected_sha256;
    bool overwrite;
    bool create_dirs;
    bool has_max_chunk_bytes;
    size_t max_chunk_bytes;
    bool has_max_total_bytes;
    uint64_t max_total_bytes;
} rfu_effect_args;

static void rfu_effect_args_free(rfu_effect_args *a) {
    free(a->handle);
    free(a->root);
    free(a->path);
    free(a->expected_sha256);
    memset(a, 0, sizeof(*a));
}

static bool rfu_parse_effect_args(const char *json, rfu_effect_args *a, char *err, size_t err_cap) {
    memset(a, 0, sizeof(*a));
    if (!json || !json[0]) {
        return true;
    }
    rfu_jp jp;
    jp.p = json;
    jp.end = json + strlen(json);
    rfu_jp_skip_ws(&jp);
    if (jp.p >= jp.end || *jp.p != '{') {
        rfu_set_err(err, err_cap, "JSON payload must be an object");
        return false;
    }
    jp.p++;
    rfu_jp_skip_ws(&jp);
    if (jp.p < jp.end && *jp.p == '}') {
        jp.p++;
        rfu_jp_skip_ws(&jp);
        if (jp.p != jp.end) {
            rfu_set_err(err, err_cap, "trailing characters after JSON object");
            return false;
        }
        return true;
    }

    rfu_buf key;
    rfu_buf val;
    rfu_buf_init(&key);
    rfu_buf_init(&val);
    bool ok = true;

    for (;;) {
        if (!rfu_jp_parse_string(&jp, &key)) {
            rfu_set_err(err, err_cap, "expected JSON object key");
            ok = false;
            break;
        }
        rfu_jp_skip_ws(&jp);
        if (jp.p >= jp.end || *jp.p != ':') {
            rfu_set_err(err, err_cap, "expected ':' after JSON key");
            ok = false;
            break;
        }
        jp.p++;
        const char *k = (const char *)key.data;
        if (strcmp(k, "handle") == 0) {
            if (!rfu_jp_parse_string(&jp, &val)) { ok = false; rfu_set_err(err, err_cap, "handle must be string"); break; }
            free(a->handle);
            a->handle = rfu_strndup((const char *)val.data, val.len);
        } else if (strcmp(k, "root") == 0 || strcmp(k, "dest_root") == 0) {
            if (!rfu_jp_parse_string(&jp, &val)) { ok = false; rfu_set_err(err, err_cap, "root must be string"); break; }
            free(a->root);
            a->root = rfu_strndup((const char *)val.data, val.len);
        } else if (strcmp(k, "path") == 0 || strcmp(k, "dest_path") == 0) {
            if (!rfu_jp_parse_string(&jp, &val)) { ok = false; rfu_set_err(err, err_cap, "path must be string"); break; }
            free(a->path);
            a->path = rfu_strndup((const char *)val.data, val.len);
        } else if (strcmp(k, "expected_sha256") == 0) {
            rfu_jp_skip_ws(&jp);
            if (jp.end - jp.p >= 4 && memcmp(jp.p, "null", 4) == 0) {
                jp.p += 4;
                free(a->expected_sha256);
                a->expected_sha256 = NULL;
            } else {
                if (!rfu_jp_parse_string(&jp, &val)) { ok = false; rfu_set_err(err, err_cap, "expected_sha256 must be string or null"); break; }
                free(a->expected_sha256);
                a->expected_sha256 = rfu_strndup((const char *)val.data, val.len);
            }
        } else if (strcmp(k, "part") == 0 || strcmp(k, "part_index") == 0) {
            uint64_t u = 0;
            if (!rfu_jp_parse_u64(&jp, &u) || u > (uint64_t)SIZE_MAX) {
                ok = false;
                rfu_set_err(err, err_cap, "part must be a non-negative integer");
                break;
            }
            a->part = (size_t)u;
            a->has_part = true;
        } else if (strcmp(k, "overwrite") == 0) {
            if (!rfu_jp_parse_bool(&jp, &a->overwrite)) { ok = false; rfu_set_err(err, err_cap, "overwrite must be boolean"); break; }
        } else if (strcmp(k, "create_dirs") == 0) {
            if (!rfu_jp_parse_bool(&jp, &a->create_dirs)) { ok = false; rfu_set_err(err, err_cap, "create_dirs must be boolean"); break; }
        } else if (strcmp(k, "max_chunk_bytes") == 0) {
            uint64_t u = 0;
            if (!rfu_jp_parse_u64(&jp, &u) || u > (uint64_t)SIZE_MAX) {
                ok = false;
                rfu_set_err(err, err_cap, "max_chunk_bytes must be a non-negative integer");
                break;
            }
            a->max_chunk_bytes = (size_t)u;
            a->has_max_chunk_bytes = true;
        } else if (strcmp(k, "max_total_bytes") == 0) {
            uint64_t u = 0;
            if (!rfu_jp_parse_u64(&jp, &u)) {
                ok = false;
                rfu_set_err(err, err_cap, "max_total_bytes must be a non-negative integer");
                break;
            }
            a->max_total_bytes = u;
            a->has_max_total_bytes = true;
        } else {
            if (!rfu_jp_skip_value(&jp, 0)) {
                ok = false;
                rfu_set_err(err, err_cap, "malformed JSON value");
                break;
            }
        }

        rfu_jp_skip_ws(&jp);
        if (jp.p < jp.end && *jp.p == ',') {
            jp.p++;
            continue;
        }
        if (jp.p < jp.end && *jp.p == '}') {
            jp.p++;
            rfu_jp_skip_ws(&jp);
            if (jp.p != jp.end) {
                ok = false;
                rfu_set_err(err, err_cap, "trailing characters after JSON object");
            }
            break;
        }
        ok = false;
        rfu_set_err(err, err_cap, "expected ',' or '}' in JSON object");
        break;
    }

    rfu_buf_free(&key);
    rfu_buf_free(&val);
    if (!ok) {
        rfu_effect_args_free(a);
    }
    return ok;
}

char *rf_upload_effect(rf_upload_store *store, const char *operation, const char *json) {
    if (!operation || !operation[0]) {
        return rfu_json_error(RF_UPLOAD_ERR_INVALID, "operation is required");
    }
    if (!store) {
        store = rf_upload_default_store();
    }
    if (!store) {
        return rfu_json_error(RF_UPLOAD_ERR_INVALID, "upload staging is not enabled");
    }

    rfu_effect_args args;
    char err[256];
    err[0] = '\0';
    if (!rfu_parse_effect_args(json, &args, err, sizeof(err))) {
        return rfu_json_error(RF_UPLOAD_ERR_INVALID, err);
    }

    char *resp = NULL;

    if (strcmp(operation, "upload.inspect") == 0) {
        if (!args.handle || !args.handle[0]) {
            resp = rfu_json_error(RF_UPLOAD_ERR_INVALID, "handle is required");
        } else {
            char *meta = rf_upload_lookup_metadata_json(store, args.handle);
            if (!meta) {
                resp = rfu_json_error(RF_UPLOAD_ERR_NOT_FOUND, "upload handle not found or expired");
            } else {
                resp = rfu_json_ok_raw(meta);
                free(meta);
            }
        }
    } else if (strcmp(operation, "upload.publish") == 0) {
        if (!args.handle || !args.has_part || !args.root || !args.path) {
            resp = rfu_json_error(RF_UPLOAD_ERR_INVALID,
                                  "handle, part, root, and path are required");
        } else {
            rf_upload_publish_opts opts;
            memset(&opts, 0, sizeof(opts));
            opts.dest_root = args.root;
            opts.dest_path = args.path;
            opts.expected_sha256 = args.expected_sha256;
            opts.overwrite = args.overwrite;
            opts.create_dirs = args.create_dirs;
            rf_upload_publish_result res;
            memset(&res, 0, sizeof(res));
            rf_upload_status st = rf_upload_publish(store, args.handle, args.part,
                                                    &opts, &res, err, sizeof(err));
            if (st != RF_UPLOAD_OK) {
                resp = rfu_json_error(st, err);
            } else {
                rfu_buf b;
                rfu_buf_init(&b);
                bool ok = rfu_buf_append_cstr(&b, "{\"ok\":{\"part\":") &&
                          rfu_buf_append_u64(&b, (uint64_t)args.part) &&
                          rfu_buf_append_cstr(&b, ",\"bytes\":") &&
                          rfu_buf_append_u64(&b, res.bytes) &&
                          rfu_buf_append_cstr(&b, ",\"sha256\":") &&
                          rfu_buf_append_json_cstr(&b, res.sha256) &&
                          rfu_buf_append_cstr(&b, ",\"path\":") &&
                          rfu_buf_append_json_cstr(&b, args.path) &&
                          rfu_buf_append_cstr(&b, "}}");
                if (ok) {
                    resp = (char *)b.data;
                } else {
                    rfu_buf_free(&b);
                }
            }
        }
    } else if (strcmp(operation, "upload.discard") == 0) {
        if (!args.handle || !args.has_part) {
            resp = rfu_json_error(RF_UPLOAD_ERR_INVALID, "handle and part are required");
        } else {
            rf_upload_status st = rf_upload_discard_part(store, args.handle, args.part,
                                                         err, sizeof(err));
            if (st != RF_UPLOAD_OK) {
                resp = rfu_json_error(st, err);
            } else {
                rfu_buf b;
                rfu_buf_init(&b);
                bool ok = rfu_buf_append_cstr(&b, "{\"ok\":{\"discarded\":true,\"part\":") &&
                          rfu_buf_append_u64(&b, (uint64_t)args.part) &&
                          rfu_buf_append_cstr(&b, "}}");
                if (ok) resp = (char *)b.data;
                else rfu_buf_free(&b);
            }
        }
    } else if (strcmp(operation, "upload.open_reader") == 0) {
        if (!args.handle || !args.has_part) {
            resp = rfu_json_error(RF_UPLOAD_ERR_INVALID, "handle and part are required");
        } else {
            uint64_t part_bytes = 0;
            rf_upload_status st = rf_upload_reader_open(store, args.handle, args.part,
                                                        &part_bytes, err, sizeof(err));
            if (st != RF_UPLOAD_OK) {
                resp = rfu_json_error(st, err);
            } else {
                rfu_buf b;
                rfu_buf_init(&b);
                bool ok = rfu_buf_append_cstr(&b, "{\"ok\":{\"part\":") &&
                          rfu_buf_append_u64(&b, (uint64_t)args.part) &&
                          rfu_buf_append_cstr(&b, ",\"bytes\":") &&
                          rfu_buf_append_u64(&b, part_bytes) &&
                          rfu_buf_append_cstr(&b, "}}");
                if (ok) resp = (char *)b.data;
                else rfu_buf_free(&b);
            }
        }
    } else if (strcmp(operation, "upload.read_chunk") == 0) {
        if (!args.handle || !args.has_part) {
            resp = rfu_json_error(RF_UPLOAD_ERR_INVALID, "handle and part are required");
        } else {
            size_t chunk_cap = args.has_max_chunk_bytes
                                   ? args.max_chunk_bytes
                                   : RF_UPLOAD_DEFAULT_READ_CHUNK_BYTES;
            uint64_t total_lim = args.has_max_total_bytes ? args.max_total_bytes : UINT64_MAX;
            if (chunk_cap == 0 || chunk_cap > RF_UPLOAD_MAX_READ_CHUNK_BYTES) {
                resp = rfu_json_error(RF_UPLOAD_ERR_INVALID,
                                      "max_chunk_bytes must be between 1 and 1048576");
            } else {
                uint8_t *buf = (uint8_t *)malloc(chunk_cap);
                if (!buf) {
                    resp = NULL;
                } else {
                    size_t got = 0;
                    bool eof = false;
                    uint64_t off = 0;
                    rf_upload_status st = rf_upload_reader_read(
                        store, args.handle, args.part, chunk_cap, total_lim,
                        buf, chunk_cap, &got, &eof, &off, err, sizeof(err));
                    if (st != RF_UPLOAD_OK) {
                        resp = rfu_json_error(st, err);
                    } else {
                        rfu_buf b;
                        rfu_buf_init(&b);
                        bool ok = rfu_buf_append_cstr(&b, "{\"ok\":{\"part\":") &&
                                  rfu_buf_append_u64(&b, (uint64_t)args.part) &&
                                  rfu_buf_append_cstr(&b, ",\"bytes\":") &&
                                  rfu_buf_append_u64(&b, (uint64_t)got) &&
                                  rfu_buf_append_cstr(&b, ",\"offset\":") &&
                                  rfu_buf_append_u64(&b, off) &&
                                  rfu_buf_append_cstr(&b, ",\"eof\":") &&
                                  rfu_buf_append_cstr(&b, eof ? "true" : "false") &&
                                  rfu_buf_append_cstr(&b, ",\"chunk_base64\":\"") &&
                                  rfu_buf_append_base64(&b, buf, got) &&
                                  rfu_buf_append_cstr(&b, "\"}}");
                        if (ok) resp = (char *)b.data;
                        else rfu_buf_free(&b);
                    }
                    free(buf);
                }
            }
        }
    } else if (strcmp(operation, "upload.release") == 0) {
        if (!args.handle || !args.handle[0]) {
            resp = rfu_json_error(RF_UPLOAD_ERR_INVALID, "handle is required");
        } else {
            rf_upload_status st = rf_upload_revoke_token(store, args.handle, err, sizeof(err));
            if (st != RF_UPLOAD_OK) {
                resp = rfu_json_error(st, err);
            } else {
                resp = rfu_json_ok_raw("{\"released\":true}");
            }
        }
    } else if (strcmp(operation, "upload.stats") == 0) {
        rf_upload_stats st;
        memset(&st, 0, sizeof(st));
        rf_upload_store_stats(store, &st);
        rfu_buf b;
        rfu_buf_init(&b);
        bool ok = rfu_buf_append_cstr(&b, "{\"ok\":{\"active_writers\":") &&
                  rfu_buf_append_u64(&b, (uint64_t)st.active_writers) &&
                  rfu_buf_append_cstr(&b, ",\"active_handles\":") &&
                  rfu_buf_append_u64(&b, (uint64_t)st.active_handles) &&
                  rfu_buf_append_cstr(&b, ",\"active_sessions\":") &&
                  rfu_buf_append_u64(&b, (uint64_t)st.active_sessions) &&
                  rfu_buf_append_cstr(&b, ",\"staged_files\":") &&
                  rfu_buf_append_u64(&b, (uint64_t)st.staged_files) &&
                  rfu_buf_append_cstr(&b, ",\"staged_disk_bytes\":") &&
                  rfu_buf_append_u64(&b, st.staged_disk_bytes) &&
                  rfu_buf_append_cstr(&b, ",\"total_completed\":") &&
                  rfu_buf_append_u64(&b, st.total_completed) &&
                  rfu_buf_append_cstr(&b, ",\"total_aborted\":") &&
                  rfu_buf_append_u64(&b, st.total_aborted) &&
                  rfu_buf_append_cstr(&b, ",\"total_published\":") &&
                  rfu_buf_append_u64(&b, st.total_published) &&
                  rfu_buf_append_cstr(&b, ",\"total_discarded\":") &&
                  rfu_buf_append_u64(&b, st.total_discarded) &&
                  rfu_buf_append_cstr(&b, "}}");
        if (ok) resp = (char *)b.data;
        else rfu_buf_free(&b);
    } else {
        resp = rfu_json_error(RF_UPLOAD_ERR_INVALID, "unknown upload operation");
    }

    rfu_effect_args_free(&args);
    return resp;
}
