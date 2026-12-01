#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "views.h"

#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

/* =========================================================================
 * Constants & Limits
 * ========================================================================= */

#define RF_VIEW_MAGIC_0 'R'
#define RF_VIEW_MAGIC_1 'F'
#define RF_VIEW_MAGIC_2 'V'
#define RF_VIEW_MAGIC_3 'W'
#define RF_VIEW_BUNDLE_MAGIC_3 'B'
#define RF_VIEW_VERSION 1u
#define RF_VIEW_HEADER_SIZE 136u
#define RF_VIEW_ENTRY_SIZE 48u
#define RF_VIEW_LITERAL_SIZE 8u
#define RF_VIEW_OP_SIZE 8u

#define RF_VIEW_FLAG_SIDECAR 0x0001u

#define RF_VIEW_MAX_VIEWS 256u
#define RF_VIEW_MAX_NAME_LEN 128u
#define RF_VIEW_MAX_ENTRIES 256u
#define RF_VIEW_MAX_LITERALS 65536u
#define RF_VIEW_MAX_OPCODES 131072u
#define RF_VIEW_MAX_DEPTH 64u
#define RF_VIEW_MAX_JSON_DEPTH 64u

#define RF_VIEW_DEFAULT_MAX_OUTPUT_BYTES (8u * 1024u * 1024u)
#define RF_VIEW_DEFAULT_MAX_SIDECAR_BYTES (4u * 1024u * 1024u)
#define RF_VIEW_DEFAULT_MAX_STEPS 1000000u

enum {
    RF_OP_LITERAL = 0x01,
    RF_OP_SLOT_TEXT = 0x02,
    RF_OP_SLOT_HTML = 0x03,
    RF_OP_BRANCH_BEGIN = 0x04,
    RF_OP_BRANCH_END = 0x05,
    RF_OP_EACH_BEGIN = 0x06,
    RF_OP_EACH_END = 0x07,
    RF_OP_SCOPE_BEGIN = 0x08,
    RF_OP_SCOPE_END = 0x09,
    RF_OP_FRAGMENT_CALL = 0x0A
};

/* =========================================================================
 * Self-Contained RFC 6234 SHA-256
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx;

static const uint32_t SHA256_K[64] = {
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

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t m[64];
    for (unsigned i = 0; i < 16u; ++i) {
        m[i] = ((uint32_t)block[i * 4u] << 24) |
               ((uint32_t)block[i * 4u + 1u] << 16) |
               ((uint32_t)block[i * 4u + 2u] << 8) |
               ((uint32_t)block[i * 4u + 3u]);
    }
    for (unsigned i = 16u; i < 64u; ++i) {
        uint32_t s0 = rotr32(m[i - 15u], 7u) ^ rotr32(m[i - 15u], 18u) ^ (m[i - 15u] >> 3);
        uint32_t s1 = rotr32(m[i - 2u], 17u) ^ rotr32(m[i - 2u], 19u) ^ (m[i - 2u] >> 10);
        m[i] = m[i - 16u] + s0 + m[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (unsigned i = 0; i < 64u; ++i) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + m[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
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

static void sha256_init(sha256_ctx *ctx) {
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

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64u) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512u;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, uint8_t out[32]) {
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[i++] = 0x80u;
    if (i > 56u) {
        while (i < 64u) {
            ctx->data[i++] = 0;
        }
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56u) {
        ctx->data[i++] = 0;
    }
    for (int shift = 56, idx = 56; shift >= 0; shift -= 8, ++idx) {
        ctx->data[idx] = (uint8_t)((ctx->bitlen >> (unsigned)shift) & 0xffu);
    }
    sha256_transform(ctx, ctx->data);
    for (unsigned j = 0; j < 8u; ++j) {
        out[j * 4u] = (uint8_t)((ctx->state[j] >> 24) & 0xffu);
        out[j * 4u + 1u] = (uint8_t)((ctx->state[j] >> 16) & 0xffu);
        out[j * 4u + 2u] = (uint8_t)((ctx->state[j] >> 8) & 0xffu);
        out[j * 4u + 3u] = (uint8_t)(ctx->state[j] & 0xffu);
    }
}

static void sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    sha256_ctx ctx;
    sha256_init(&ctx);
    if (len > 0) {
        sha256_update(&ctx, data, len);
    }
    sha256_final(&ctx, out);
}

static void hex_encode_32(const uint8_t in[32], char out[65]) {
    static const char HEX[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32u; ++i) {
        out[i * 2u] = HEX[(in[i] >> 4) & 0x0fu];
        out[i * 2u + 1u] = HEX[in[i] & 0x0fu];
    }
    out[64] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex_decode_32(const char *hex, size_t len, uint8_t out[32]) {
    if (len != 64u) return false;
    for (unsigned i = 0; i < 32u; ++i) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool ct_equal_32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (unsigned i = 0; i < 32u; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

/* =========================================================================
 * Dynamic Byte Buffer
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t max_bytes;
    bool overflow;
    bool oom;
} strbuf;

static void sb_init(strbuf *sb, size_t max_bytes) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->max_bytes = max_bytes;
    sb->overflow = false;
    sb->oom = false;
}

static void sb_free(strbuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static bool sb_reserve(strbuf *sb, size_t extra) {
    if (sb->overflow || sb->oom) return false;
    if (extra > SIZE_MAX - sb->len - 1u) {
        sb->overflow = true;
        return false;
    }
    size_t needed = sb->len + extra;
    if (sb->max_bytes > 0 && needed > sb->max_bytes) {
        sb->overflow = true;
        return false;
    }
    size_t req = needed + 1u;
    if (req <= sb->cap) return true;
    size_t new_cap = sb->cap ? sb->cap : 256u;
    while (new_cap < req) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = req;
            break;
        }
        new_cap *= 2u;
    }
    if (sb->max_bytes > 0 && new_cap > sb->max_bytes + 1u) {
        new_cap = sb->max_bytes + 1u;
    }
    char *next = (char *)realloc(sb->data, new_cap);
    if (!next) {
        sb->oom = true;
        return false;
    }
    sb->data = next;
    sb->cap = new_cap;
    return true;
}

static bool sb_append(strbuf *sb, const char *bytes, size_t n) {
    if (n == 0) {
        if (!sb->data && !sb_reserve(sb, 0)) return false;
        sb->data[sb->len] = '\0';
        return true;
    }
    if (!sb_reserve(sb, n)) return false;
    memcpy(sb->data + sb->len, bytes, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return true;
}

static bool sb_append_cstr(strbuf *sb, const char *s) {
    return sb_append(sb, s, strlen(s));
}

static bool sb_append_ch(strbuf *sb, char c) {
    return sb_append(sb, &c, 1u);
}

static bool sb_append_u64(strbuf *sb, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n < 0) return false;
    return sb_append(sb, tmp, (size_t)n);
}

static bool sb_append_json_str(strbuf *sb, const char *s, size_t len) {
    static const char HEX[] = "0123456789abcdef";
    if (!sb_append_ch(sb, '"')) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  if (!sb_append(sb, "\\\"", 2u)) return false; break;
            case '\\': if (!sb_append(sb, "\\\\", 2u)) return false; break;
            case '\b': if (!sb_append(sb, "\\b", 2u)) return false; break;
            case '\f': if (!sb_append(sb, "\\f", 2u)) return false; break;
            case '\n': if (!sb_append(sb, "\\n", 2u)) return false; break;
            case '\r': if (!sb_append(sb, "\\r", 2u)) return false; break;
            case '\t': if (!sb_append(sb, "\\t", 2u)) return false; break;
            default:
                if (c < 0x20u) {
                    char esc[6] = { '\\', 'u', '0', '0', HEX[(c >> 4) & 0x0fu], HEX[c & 0x0fu] };
                    if (!sb_append(sb, esc, 6u)) return false;
                } else {
                    if (!sb_append_ch(sb, (char)c)) return false;
                }
                break;
        }
    }
    return sb_append_ch(sb, '"');
}

static bool sb_append_json_cstr(strbuf *sb, const char *s) {
    return sb_append_json_str(sb, s ? s : "", s ? strlen(s) : 0u);
}

/* Exact HTML escaping matching platform/Html.roc (&, <, >, ", '). */
static bool sb_append_html_escaped(strbuf *sb, const char *s, size_t len) {
    size_t run_start = 0;
    for (size_t i = 0; i < len; ++i) {
        const char *rep = NULL;
        size_t rep_len = 0;
        switch (s[i]) {
            case '&':  rep = "&amp;";  rep_len = 5u; break;
            case '<':  rep = "&lt;";   rep_len = 4u; break;
            case '>':  rep = "&gt;";   rep_len = 4u; break;
            case '"':  rep = "&quot;"; rep_len = 6u; break;
            case '\'': rep = "&#39;";  rep_len = 5u; break;
            default: break;
        }
        if (rep) {
            if (i > run_start) {
                if (!sb_append(sb, s + run_start, i - run_start)) return false;
            }
            if (!sb_append(sb, rep, rep_len)) return false;
            run_start = i + 1u;
        }
    }
    if (len > run_start) {
        if (!sb_append(sb, s + run_start, len - run_start)) return false;
    } else if (len == 0 && !sb->data) {
        if (!sb_reserve(sb, 0)) return false;
        sb->data[sb->len] = '\0';
    }
    return true;
}

static char *make_error_json(const char *code, const char *detail) {
    strbuf sb;
    sb_init(&sb, 0);
    if (!sb_append_cstr(&sb, "{\"error\":")) { sb_free(&sb); return NULL; }
    strbuf msg;
    sb_init(&msg, 0);
    if (!sb_append_cstr(&msg, code) ||
        (detail && *detail && (!sb_append_cstr(&msg, ": ") || !sb_append_cstr(&msg, detail)))) {
        sb_free(&msg);
        sb_free(&sb);
        return NULL;
    }
    if (!sb_append_json_str(&sb, msg.data ? msg.data : "", msg.len) || !sb_append_ch(&sb, '}')) {
        sb_free(&msg);
        sb_free(&sb);
        return NULL;
    }
    sb_free(&msg);
    return sb.data;
}

static void set_err(char *buf, size_t cap, const char *fmt, ...) {
    if (!buf || cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
}

/* =========================================================================
 * Base64 Decoder (strict RFC 4648, ignores ASCII whitespace)
 * ========================================================================= */

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static bool base64_decode(const char *in, size_t in_len, size_t max_out,
                          uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;

    size_t est = (in_len / 4u + 1u) * 3u;
    if (est > max_out + 4u) {
        /* Exact capacity check during decode */
        est = max_out + 4u;
    }
    uint8_t *buf = (uint8_t *)malloc(est > 0 ? est : 1u);
    if (!buf) return false;

    uint32_t acc = 0;
    unsigned quad = 0;
    unsigned pad = 0;
    size_t written = 0;

    for (size_t i = 0; i < in_len; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') {
            if (quad < 2u) { free(buf); return false; }
            pad++;
            acc <<= 6;
            quad++;
            if (quad == 4u) {
                if (pad > 2u) { free(buf); return false; }
                if (written + (3u - pad) > max_out) { free(buf); return false; }
                buf[written++] = (uint8_t)((acc >> 16) & 0xffu);
                if (pad < 2u) buf[written++] = (uint8_t)((acc >> 8) & 0xffu);
                acc = 0;
                quad = 0;
                /* Nothing non-whitespace may follow padding */
                for (size_t j = i + 1u; j < in_len; ++j) {
                    unsigned char t = (unsigned char)in[j];
                    if (t != ' ' && t != '\t' && t != '\r' && t != '\n') {
                        free(buf);
                        return false;
                    }
                }
                break;
            }
            continue;
        }
        if (pad > 0) { free(buf); return false; }
        int v = b64_val(c);
        if (v < 0) { free(buf); return false; }
        acc = (acc << 6) | (uint32_t)v;
        quad++;
        if (quad == 4u) {
            if (written + 3u > max_out) { free(buf); return false; }
            buf[written++] = (uint8_t)((acc >> 16) & 0xffu);
            buf[written++] = (uint8_t)((acc >> 8) & 0xffu);
            buf[written++] = (uint8_t)(acc & 0xffu);
            acc = 0;
            quad = 0;
        }
    }

    if (quad != 0) {
        free(buf);
        return false;
    }

    *out_buf = buf;
    *out_len = written;
    return true;
}

/* =========================================================================
 * Minimal Strict JSON Parser (bounded depth, full UTF-8/surrogate escapes)
 * ========================================================================= */

typedef enum {
    J_NULL = 0,
    J_BOOL,
    J_UINT,
    J_STRING,
    J_ARRAY,
    J_OBJECT
} jtype;

typedef struct jval jval;
typedef struct {
    char *key;
    size_t key_len;
    jval *val;
} jpair;

struct jval {
    jtype type;
    union {
        bool b;
        uint64_t u;
        struct { char *ptr; size_t len; } s;
        struct { jval **items; size_t count; } arr;
        struct { jpair *pairs; size_t count; } obj;
    } v;
};

static void jval_free(jval *val) {
    if (!val) return;
    switch (val->type) {
        case J_STRING:
            free(val->v.s.ptr);
            break;
        case J_ARRAY:
            for (size_t i = 0; i < val->v.arr.count; ++i) {
                jval_free(val->v.arr.items[i]);
            }
            free(val->v.arr.items);
            break;
        case J_OBJECT:
            for (size_t i = 0; i < val->v.obj.count; ++i) {
                free(val->v.obj.pairs[i].key);
                jval_free(val->v.obj.pairs[i].val);
            }
            free(val->v.obj.pairs);
            break;
        default:
            break;
    }
    free(val);
}

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    char err[192];
} jparser;

static void jp_skip_ws(jparser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static bool jp_parse_hex4(jparser *p, uint32_t *out) {
    if (p->pos + 4u > p->len) return false;
    uint32_t v = 0;
    for (unsigned i = 0; i < 4u; ++i) {
        int d = hex_nibble(p->src[p->pos + i]);
        if (d < 0) return false;
        v = (v << 4) | (uint32_t)d;
    }
    p->pos += 4u;
    *out = v;
    return true;
}

static bool sb_append_utf8(strbuf *sb, uint32_t cp) {
    char tmp[4];
    if (cp <= 0x7fu) {
        tmp[0] = (char)cp;
        return sb_append(sb, tmp, 1u);
    }
    if (cp <= 0x7ffu) {
        tmp[0] = (char)(0xc0u | (cp >> 6));
        tmp[1] = (char)(0x80u | (cp & 0x3fu));
        return sb_append(sb, tmp, 2u);
    }
    if (cp <= 0xffffu) {
        tmp[0] = (char)(0xe0u | (cp >> 12));
        tmp[1] = (char)(0x80u | ((cp >> 6) & 0x3fu));
        tmp[2] = (char)(0x80u | (cp & 0x3fu));
        return sb_append(sb, tmp, 3u);
    }
    if (cp <= 0x10ffffu) {
        tmp[0] = (char)(0xf0u | (cp >> 18));
        tmp[1] = (char)(0x80u | ((cp >> 12) & 0x3fu));
        tmp[2] = (char)(0x80u | ((cp >> 6) & 0x3fu));
        tmp[3] = (char)(0x80u | (cp & 0x3fu));
        return sb_append(sb, tmp, 4u);
    }
    return false;
}

static bool jp_parse_string_raw(jparser *p, char **out_str, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        set_err(p->err, sizeof(p->err), "expected string");
        return false;
    }
    p->pos++;
    strbuf sb;
    sb_init(&sb, 16u * 1024u * 1024u);
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            if (!sb.data && !sb_reserve(&sb, 0)) {
                sb_free(&sb);
                set_err(p->err, sizeof(p->err), "out of memory");
                return false;
            }
            sb.data[sb.len] = '\0';
            *out_str = sb.data;
            *out_len = sb.len;
            return true;
        }
        if (c < 0x20u) {
            sb_free(&sb);
            set_err(p->err, sizeof(p->err), "unescaped control character in JSON string");
            return false;
        }
        if (c == '\\') {
            if (p->pos >= p->len) {
                sb_free(&sb);
                set_err(p->err, sizeof(p->err), "unterminated escape in JSON string");
                return false;
            }
            char esc = p->src[p->pos++];
            switch (esc) {
                case '"':  if (!sb_append_ch(&sb, '"')) goto fail; break;
                case '\\': if (!sb_append_ch(&sb, '\\')) goto fail; break;
                case '/':  if (!sb_append_ch(&sb, '/')) goto fail; break;
                case 'b':  if (!sb_append_ch(&sb, '\b')) goto fail; break;
                case 'f':  if (!sb_append_ch(&sb, '\f')) goto fail; break;
                case 'n':  if (!sb_append_ch(&sb, '\n')) goto fail; break;
                case 'r':  if (!sb_append_ch(&sb, '\r')) goto fail; break;
                case 't':  if (!sb_append_ch(&sb, '\t')) goto fail; break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!jp_parse_hex4(p, &cp)) {
                        sb_free(&sb);
                        set_err(p->err, sizeof(p->err), "invalid \\uXXXX escape");
                        return false;
                    }
                    if (cp >= 0xd800u && cp <= 0xdbffu) {
                        if (p->pos + 2u > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1u] != 'u') {
                            sb_free(&sb);
                            set_err(p->err, sizeof(p->err), "unpaired high UTF-16 surrogate");
                            return false;
                        }
                        p->pos += 2u;
                        uint32_t lo = 0;
                        if (!jp_parse_hex4(p, &lo) || lo < 0xdc00u || lo > 0xdfffu) {
                            sb_free(&sb);
                            set_err(p->err, sizeof(p->err), "invalid low UTF-16 surrogate");
                            return false;
                        }
                        cp = 0x10000u + (((cp - 0xd800u) << 10) | (lo - 0xdc00u));
                    } else if (cp >= 0xdc00u && cp <= 0xdfffu) {
                        sb_free(&sb);
                        set_err(p->err, sizeof(p->err), "unexpected low UTF-16 surrogate");
                        return false;
                    }
                    if (!sb_append_utf8(&sb, cp)) goto fail;
                    break;
                }
                default:
                    sb_free(&sb);
                    set_err(p->err, sizeof(p->err), "unknown escape sequence");
                    return false;
            }
        } else {
            if (!sb_append_ch(&sb, (char)c)) goto fail;
        }
    }
    sb_free(&sb);
    set_err(p->err, sizeof(p->err), "unterminated JSON string");
    return false;
fail:
    sb_free(&sb);
    set_err(p->err, sizeof(p->err), "string too large or out of memory");
    return false;
}

static jval *jp_parse_value(jparser *p, unsigned depth);

static jval *jp_parse_array(jparser *p, unsigned depth) {
    p->pos++; /* '[' */
    jval *arr = (jval *)calloc(1u, sizeof(jval));
    if (!arr) { set_err(p->err, sizeof(p->err), "out of memory"); return NULL; }
    arr->type = J_ARRAY;

    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return arr;
    }

    size_t cap = 0;
    for (;;) {
        jval *item = jp_parse_value(p, depth + 1u);
        if (!item) { jval_free(arr); return NULL; }
        if (arr->v.arr.count == cap) {
            size_t next_cap = cap ? cap * 2u : 8u;
            jval **next = (jval **)realloc(arr->v.arr.items, next_cap * sizeof(jval *));
            if (!next) {
                jval_free(item);
                jval_free(arr);
                set_err(p->err, sizeof(p->err), "out of memory");
                return NULL;
            }
            arr->v.arr.items = next;
            cap = next_cap;
        }
        arr->v.arr.items[arr->v.arr.count++] = item;
        jp_skip_ws(p);
        if (p->pos >= p->len) {
            jval_free(arr);
            set_err(p->err, sizeof(p->err), "unterminated JSON array");
            return NULL;
        }
        if (p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->src[p->pos] == ']') {
            p->pos++;
            return arr;
        }
        jval_free(arr);
        set_err(p->err, sizeof(p->err), "expected ',' or ']' in JSON array");
        return NULL;
    }
}

static jval *jp_parse_object(jparser *p, unsigned depth) {
    p->pos++; /* '{' */
    jval *obj = (jval *)calloc(1u, sizeof(jval));
    if (!obj) { set_err(p->err, sizeof(p->err), "out of memory"); return NULL; }
    obj->type = J_OBJECT;

    jp_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return obj;
    }

    size_t cap = 0;
    for (;;) {
        jp_skip_ws(p);
        char *key = NULL;
        size_t key_len = 0;
        if (!jp_parse_string_raw(p, &key, &key_len)) {
            jval_free(obj);
            return NULL;
        }
        jp_skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            jval_free(obj);
            set_err(p->err, sizeof(p->err), "expected ':' after object key");
            return NULL;
        }
        p->pos++;
        jval *val = jp_parse_value(p, depth + 1u);
        if (!val) {
            free(key);
            jval_free(obj);
            return NULL;
        }
        if (obj->v.obj.count == cap) {
            size_t next_cap = cap ? cap * 2u : 8u;
            jpair *next = (jpair *)realloc(obj->v.obj.pairs, next_cap * sizeof(jpair));
            if (!next) {
                free(key);
                jval_free(val);
                jval_free(obj);
                set_err(p->err, sizeof(p->err), "out of memory");
                return NULL;
            }
            obj->v.obj.pairs = next;
            cap = next_cap;
        }
        obj->v.obj.pairs[obj->v.obj.count].key = key;
        obj->v.obj.pairs[obj->v.obj.count].key_len = key_len;
        obj->v.obj.pairs[obj->v.obj.count].val = val;
        obj->v.obj.count++;

        jp_skip_ws(p);
        if (p->pos >= p->len) {
            jval_free(obj);
            set_err(p->err, sizeof(p->err), "unterminated JSON object");
            return NULL;
        }
        if (p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->src[p->pos] == '}') {
            p->pos++;
            return obj;
        }
        jval_free(obj);
        set_err(p->err, sizeof(p->err), "expected ',' or '}' in JSON object");
        return NULL;
    }
}

static jval *jp_parse_value(jparser *p, unsigned depth) {
    if (depth > RF_VIEW_MAX_JSON_DEPTH) {
        set_err(p->err, sizeof(p->err), "JSON nesting exceeds maximum depth");
        return NULL;
    }
    jp_skip_ws(p);
    if (p->pos >= p->len) {
        set_err(p->err, sizeof(p->err), "unexpected end of JSON");
        return NULL;
    }
    char c = p->src[p->pos];
    if (c == '{') return jp_parse_object(p, depth);
    if (c == '[') return jp_parse_array(p, depth);
    if (c == '"') {
        char *s = NULL;
        size_t slen = 0;
        if (!jp_parse_string_raw(p, &s, &slen)) return NULL;
        jval *v = (jval *)calloc(1u, sizeof(jval));
        if (!v) { free(s); set_err(p->err, sizeof(p->err), "out of memory"); return NULL; }
        v->type = J_STRING;
        v->v.s.ptr = s;
        v->v.s.len = slen;
        return v;
    }
    if (c == 't' && p->pos + 4u <= p->len && memcmp(p->src + p->pos, "true", 4u) == 0) {
        p->pos += 4u;
        jval *v = (jval *)calloc(1u, sizeof(jval));
        if (!v) { set_err(p->err, sizeof(p->err), "out of memory"); return NULL; }
        v->type = J_BOOL;
        v->v.b = true;
        return v;
    }
    if (c == 'f' && p->pos + 5u <= p->len && memcmp(p->src + p->pos, "false", 5u) == 0) {
        p->pos += 5u;
        jval *v = (jval *)calloc(1u, sizeof(jval));
        if (!v) { set_err(p->err, sizeof(p->err), "out of memory"); return NULL; }
        v->type = J_BOOL;
        v->v.b = false;
        return v;
    }
    if (c == 'n' && p->pos + 4u <= p->len && memcmp(p->src + p->pos, "null", 4u) == 0) {
        p->pos += 4u;
        jval *v = (jval *)calloc(1u, sizeof(jval));
        if (!v) { set_err(p->err, sizeof(p->err), "out of memory"); return NULL; }
        v->type = J_NULL;
        return v;
    }
    if (c >= '0' && c <= '9') {
        uint64_t val = 0;
        size_t start = p->pos;
        if (c == '0') {
            p->pos++;
            if (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
                set_err(p->err, sizeof(p->err), "leading zero in JSON number");
                return NULL;
            }
        } else {
            while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
                uint64_t d = (uint64_t)(p->src[p->pos] - '0');
                if (val > (UINT64_MAX - d) / 10u) {
                    set_err(p->err, sizeof(p->err), "JSON integer overflow");
                    return NULL;
                }
                val = val * 10u + d;
                p->pos++;
            }
        }
        if (p->pos == start) {
            set_err(p->err, sizeof(p->err), "invalid JSON number");
            return NULL;
        }
        jval *v = (jval *)calloc(1u, sizeof(jval));
        if (!v) { set_err(p->err, sizeof(p->err), "out of memory"); return NULL; }
        v->type = J_UINT;
        v->v.u = val;
        return v;
    }
    set_err(p->err, sizeof(p->err), "unexpected token in JSON");
    return NULL;
}

static jval *json_parse_object(const char *text, char *err_buf, size_t err_cap) {
    if (!text || !*text) {
        text = "{}";
    }
    jparser p;
    memset(&p, 0, sizeof(p));
    p.src = text;
    p.len = strlen(text);
    jval *root = jp_parse_value(&p, 0);
    if (!root) {
        set_err(err_buf, err_cap, "%s", p.err[0] ? p.err : "invalid JSON");
        return NULL;
    }
    jp_skip_ws(&p);
    if (p.pos != p.len) {
        jval_free(root);
        set_err(err_buf, err_cap, "trailing data after JSON value");
        return NULL;
    }
    if (root->type != J_OBJECT) {
        jval_free(root);
        set_err(err_buf, err_cap, "JSON payload must be an object");
        return NULL;
    }
    return root;
}

static const jval *jobj_get(const jval *obj, const char *key) {
    if (!obj || obj->type != J_OBJECT) return NULL;
    size_t klen = strlen(key);
    for (size_t i = 0; i < obj->v.obj.count; ++i) {
        if (obj->v.obj.pairs[i].key_len == klen &&
            memcmp(obj->v.obj.pairs[i].key, key, klen) == 0) {
            return obj->v.obj.pairs[i].val;
        }
    }
    return NULL;
}

/* =========================================================================
 * Little-Endian Readers & Bytecode Data Structures
 * ========================================================================= */

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)read_u32_le(p) | ((uint64_t)read_u32_le(p + 4) << 32);
}

typedef struct {
    char *name;
    size_t name_len;
    uint32_t start_pc;
    uint32_t end_pc;
    uint8_t entry_digest[32];
} rf_view_entry;

typedef struct {
    uint32_t off;
    uint32_t len;
} rf_view_lit;

typedef struct {
    uint8_t op;
    uint8_t flags;
    uint16_t aux;
    uint32_t arg;
} rf_view_op;

typedef struct {
    size_t refs;
    uint16_t flags;
    uint64_t generation;
    uint64_t revision;
    uint8_t structural_digest[32];
    uint8_t base_default_sha256[32];
    uint8_t blob_sha256[32];
    char view_name[RF_VIEW_MAX_NAME_LEN + 1u];
    size_t view_name_len;

    rf_view_entry *entries;
    uint16_t entry_count;

    rf_view_lit *literals;
    uint32_t literal_count;

    rf_view_op *ops;
    uint32_t opcode_count;

    char *string_pool;
    uint32_t string_pool_len;
} rf_view_program;

static void program_free(rf_view_program *prog) {
    if (!prog) return;
    if (prog->entries) {
        for (uint16_t i = 0; i < prog->entry_count; ++i) {
            free(prog->entries[i].name);
        }
        free(prog->entries);
    }
    free(prog->literals);
    free(prog->ops);
    free(prog->string_pool);
    free(prog);
}

static bool valid_view_name(const char *name, size_t len) {
    if (len == 0 || len > RF_VIEW_MAX_NAME_LEN) return false;
    if (name[0] == '/' || name[len - 1u] == '/') return false;
    for (size_t i = 0; i < len; ++i) {
        char c = name[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '/';
        if (!ok) return false;
        if (c == '/' && i + 1u < len && name[i + 1u] == '/') return false;
    }
    return true;
}

static bool verify_entry_opcodes(const rf_view_program *prog,
                                 uint16_t entry_idx,
                                 uint8_t *lit_used,
                                 char *err_buf,
                                 size_t err_cap) {
    const rf_view_entry *ent = &prog->entries[entry_idx];
    uint8_t end_stack[RF_VIEW_MAX_DEPTH];
    uint32_t end_pc_stack[RF_VIEW_MAX_DEPTH];
    unsigned depth = 0;

    for (uint32_t pc = ent->start_pc; pc < ent->end_pc; ++pc) {
        const rf_view_op *ins = &prog->ops[pc];
        if (ins->flags != 0) {
            set_err(err_buf, err_cap, "non-zero opcode flags at pc %u", (unsigned)pc);
            return false;
        }
        switch (ins->op) {
            case RF_OP_LITERAL:
                if (ins->aux != 0 || ins->arg >= prog->literal_count) {
                    set_err(err_buf, err_cap, "literal index %u out of range at pc %u",
                            (unsigned)ins->arg, (unsigned)pc);
                    return false;
                }
                if (lit_used[ins->arg]) {
                    set_err(err_buf, err_cap, "duplicate literal index %u at pc %u",
                            (unsigned)ins->arg, (unsigned)pc);
                    return false;
                }
                lit_used[ins->arg] = 1u;
                break;

            case RF_OP_SLOT_TEXT:
            case RF_OP_SLOT_HTML:
                if (ins->aux != 0) {
                    set_err(err_buf, err_cap, "invalid aux on slot opcode at pc %u", (unsigned)pc);
                    return false;
                }
                break;

            case RF_OP_BRANCH_BEGIN:
            case RF_OP_EACH_BEGIN:
            case RF_OP_SCOPE_BEGIN: {
                if (depth >= RF_VIEW_MAX_DEPTH) {
                    set_err(err_buf, err_cap, "bytecode nesting exceeds max depth %u", RF_VIEW_MAX_DEPTH);
                    return false;
                }
                uint32_t span = (uint32_t)ins->aux;
                if (span >= ent->end_pc - pc || pc + 1u + span >= ent->end_pc) {
                    set_err(err_buf, err_cap, "block length out of bounds at pc %u", (unsigned)pc);
                    return false;
                }
                uint8_t expected_end = (ins->op == RF_OP_BRANCH_BEGIN) ? RF_OP_BRANCH_END
                                     : (ins->op == RF_OP_EACH_BEGIN) ? RF_OP_EACH_END
                                     : RF_OP_SCOPE_END;
                uint32_t match_pc = pc + 1u + span;
                if (prog->ops[match_pc].op != expected_end) {
                    set_err(err_buf, err_cap, "mismatched block end opcode at pc %u", (unsigned)match_pc);
                    return false;
                }
                end_stack[depth] = expected_end;
                end_pc_stack[depth] = match_pc;
                depth++;
                break;
            }

            case RF_OP_BRANCH_END:
            case RF_OP_EACH_END:
            case RF_OP_SCOPE_END:
                if (ins->aux != 0 || ins->arg != 0) {
                    set_err(err_buf, err_cap, "non-zero operand on block end at pc %u", (unsigned)pc);
                    return false;
                }
                if (depth == 0 || end_stack[depth - 1u] != ins->op || end_pc_stack[depth - 1u] != pc) {
                    set_err(err_buf, err_cap, "unbalanced block end at pc %u", (unsigned)pc);
                    return false;
                }
                depth--;
                break;

            case RF_OP_FRAGMENT_CALL:
                if (entry_idx != 0u) {
                    set_err(err_buf, err_cap, "nested fragment call disallowed in entry %u", (unsigned)entry_idx);
                    return false;
                }
                if (ins->aux == 0u || ins->aux >= prog->entry_count) {
                    set_err(err_buf, err_cap, "invalid fragment entry index %u at pc %u",
                            (unsigned)ins->aux, (unsigned)pc);
                    return false;
                }
                break;

            default:
                set_err(err_buf, err_cap, "unknown opcode 0x%02x at pc %u", (unsigned)ins->op, (unsigned)pc);
                return false;
        }
    }

    if (depth != 0) {
        set_err(err_buf, err_cap, "unclosed block in entry %u", (unsigned)entry_idx);
        return false;
    }
    return true;
}

static rf_view_program *decode_and_verify_program(const uint8_t *data,
                                                  size_t len,
                                                  char *err_buf,
                                                  size_t err_cap) {
    if (!data || len < RF_VIEW_HEADER_SIZE) {
        set_err(err_buf, err_cap, "bytecode truncated (smaller than header)");
        return NULL;
    }
    if (data[0] != RF_VIEW_MAGIC_0 || data[1] != RF_VIEW_MAGIC_1 ||
        data[2] != RF_VIEW_MAGIC_2 || data[3] != RF_VIEW_MAGIC_3) {
        set_err(err_buf, err_cap, "invalid RFVW magic");
        return NULL;
    }
    uint16_t version = read_u16_le(data + 4);
    if (version != RF_VIEW_VERSION) {
        set_err(err_buf, err_cap, "unsupported RFVW version %u", (unsigned)version);
        return NULL;
    }
    uint16_t flags = read_u16_le(data + 6);
    if ((flags & (uint16_t)(~RF_VIEW_FLAG_SIDECAR)) != 0u) {
        set_err(err_buf, err_cap, "unsupported RFVW flags 0x%04x", (unsigned)flags);
        return NULL;
    }

    uint64_t generation = read_u64_le(data + 8);
    uint64_t revision = read_u64_le(data + 16);
    const uint8_t *structural_digest = data + 24;
    const uint8_t *base_default_sha256 = data + 56;
    const uint8_t *body_sha256 = data + 88;
    uint16_t view_name_len = read_u16_le(data + 120);
    uint16_t entry_count = read_u16_le(data + 122);
    uint32_t literal_count = read_u32_le(data + 124);
    uint32_t opcode_count = read_u32_le(data + 128);
    uint32_t string_pool_len = read_u32_le(data + 132);

    if (view_name_len == 0u || view_name_len > RF_VIEW_MAX_NAME_LEN) {
        set_err(err_buf, err_cap, "invalid view name length %u", (unsigned)view_name_len);
        return NULL;
    }
    if (entry_count == 0u || entry_count > RF_VIEW_MAX_ENTRIES) {
        set_err(err_buf, err_cap, "invalid entry count %u", (unsigned)entry_count);
        return NULL;
    }
    if (literal_count > RF_VIEW_MAX_LITERALS || opcode_count > RF_VIEW_MAX_OPCODES) {
        set_err(err_buf, err_cap, "literal or opcode count exceeds limits");
        return NULL;
    }

    uint64_t expected_len = (uint64_t)RF_VIEW_HEADER_SIZE +
                            (uint64_t)view_name_len +
                            (uint64_t)entry_count * RF_VIEW_ENTRY_SIZE +
                            (uint64_t)literal_count * RF_VIEW_LITERAL_SIZE +
                            (uint64_t)opcode_count * RF_VIEW_OP_SIZE +
                            (uint64_t)string_pool_len;
    if (expected_len != (uint64_t)len) {
        set_err(err_buf, err_cap, "bytecode length mismatch (expected %llu, got %zu)",
                (unsigned long long)expected_len, len);
        return NULL;
    }

    uint8_t computed_body_sha[32];
    sha256_bytes(data + RF_VIEW_HEADER_SIZE, len - RF_VIEW_HEADER_SIZE, computed_body_sha);
    if (!ct_equal_32(computed_body_sha, body_sha256)) {
        set_err(err_buf, err_cap, "bytecode body SHA-256 mismatch (corrupt or truncated)");
        return NULL;
    }

    const uint8_t *cur = data + RF_VIEW_HEADER_SIZE;
    if (!valid_view_name((const char *)cur, view_name_len)) {
        set_err(err_buf, err_cap, "invalid view name in bytecode");
        return NULL;
    }

    rf_view_program *prog = (rf_view_program *)calloc(1u, sizeof(rf_view_program));
    if (!prog) {
        set_err(err_buf, err_cap, "out of memory");
        return NULL;
    }
    prog->refs = 1u;
    prog->flags = flags;
    prog->generation = generation;
    prog->revision = revision;
    memcpy(prog->structural_digest, structural_digest, 32u);
    memcpy(prog->base_default_sha256, base_default_sha256, 32u);
    sha256_bytes(data, len, prog->blob_sha256);
    memcpy(prog->view_name, cur, view_name_len);
    prog->view_name[view_name_len] = '\0';
    prog->view_name_len = view_name_len;
    cur += view_name_len;

    const uint8_t *entries_raw = cur;
    cur += (size_t)entry_count * RF_VIEW_ENTRY_SIZE;
    const uint8_t *lits_raw = cur;
    cur += (size_t)literal_count * RF_VIEW_LITERAL_SIZE;
    const uint8_t *ops_raw = cur;
    cur += (size_t)opcode_count * RF_VIEW_OP_SIZE;
    const uint8_t *pool_raw = cur;

    prog->string_pool_len = string_pool_len;
    if (string_pool_len > 0) {
        prog->string_pool = (char *)malloc((size_t)string_pool_len + 1u);
        if (!prog->string_pool) {
            program_free(prog);
            set_err(err_buf, err_cap, "out of memory");
            return NULL;
        }
        memcpy(prog->string_pool, pool_raw, string_pool_len);
        prog->string_pool[string_pool_len] = '\0';
    }

    prog->entries = (rf_view_entry *)calloc(entry_count, sizeof(rf_view_entry));
    if (!prog->entries) {
        program_free(prog);
        set_err(err_buf, err_cap, "out of memory");
        return NULL;
    }
    prog->entry_count = entry_count;

    uint32_t prev_end_pc = 0;
    for (uint16_t i = 0; i < entry_count; ++i) {
        const uint8_t *e = entries_raw + (size_t)i * RF_VIEW_ENTRY_SIZE;
        uint32_t name_off = read_u32_le(e + 0);
        uint32_t name_len = read_u32_le(e + 4);
        uint32_t start_pc = read_u32_le(e + 8);
        uint32_t end_pc = read_u32_le(e + 12);

        if (name_len == 0u || name_len > RF_VIEW_MAX_NAME_LEN ||
            name_off > string_pool_len || name_len > string_pool_len - name_off) {
            program_free(prog);
            set_err(err_buf, err_cap, "invalid entry name span in entry %u", (unsigned)i);
            return NULL;
        }
        if (start_pc > end_pc || end_pc > opcode_count || start_pc < prev_end_pc) {
            program_free(prog);
            set_err(err_buf, err_cap, "invalid or overlapping entry PC range in entry %u", (unsigned)i);
            return NULL;
        }
        prev_end_pc = end_pc;

        prog->entries[i].name = (char *)malloc((size_t)name_len + 1u);
        if (!prog->entries[i].name) {
            program_free(prog);
            set_err(err_buf, err_cap, "out of memory");
            return NULL;
        }
        memcpy(prog->entries[i].name, prog->string_pool + name_off, name_len);
        prog->entries[i].name[name_len] = '\0';
        prog->entries[i].name_len = name_len;
        prog->entries[i].start_pc = start_pc;
        prog->entries[i].end_pc = end_pc;
        memcpy(prog->entries[i].entry_digest, e + 16, 32u);

        if (i == 0u && strcmp(prog->entries[i].name, "__main__") != 0) {
            program_free(prog);
            set_err(err_buf, err_cap, "entry 0 must be named __main__");
            return NULL;
        }
        for (uint16_t j = 0; j < i; ++j) {
            if (prog->entries[j].name_len == name_len &&
                memcmp(prog->entries[j].name, prog->entries[i].name, name_len) == 0) {
                program_free(prog);
                set_err(err_buf, err_cap, "duplicate entry name %s", prog->entries[i].name);
                return NULL;
            }
        }
    }

    if (literal_count > 0) {
        prog->literals = (rf_view_lit *)malloc((size_t)literal_count * sizeof(rf_view_lit));
        if (!prog->literals) {
            program_free(prog);
            set_err(err_buf, err_cap, "out of memory");
            return NULL;
        }
        prog->literal_count = literal_count;
        for (uint32_t i = 0; i < literal_count; ++i) {
            const uint8_t *l = lits_raw + (size_t)i * RF_VIEW_LITERAL_SIZE;
            uint32_t off = read_u32_le(l + 0);
            uint32_t llen = read_u32_le(l + 4);
            if (off > string_pool_len || llen > string_pool_len - off) {
                program_free(prog);
                set_err(err_buf, err_cap, "literal %u span out of bounds", (unsigned)i);
                return NULL;
            }
            prog->literals[i].off = off;
            prog->literals[i].len = llen;
        }
    }

    if (opcode_count > 0) {
        prog->ops = (rf_view_op *)malloc((size_t)opcode_count * sizeof(rf_view_op));
        if (!prog->ops) {
            program_free(prog);
            set_err(err_buf, err_cap, "out of memory");
            return NULL;
        }
        prog->opcode_count = opcode_count;
        for (uint32_t i = 0; i < opcode_count; ++i) {
            const uint8_t *o = ops_raw + (size_t)i * RF_VIEW_OP_SIZE;
            prog->ops[i].op = o[0];
            prog->ops[i].flags = o[1];
            prog->ops[i].aux = read_u16_le(o + 2);
            prog->ops[i].arg = read_u32_le(o + 4);
        }
    }

    uint8_t *lit_used = (uint8_t *)calloc(literal_count > 0 ? literal_count : 1u, 1u);
    if (!lit_used) {
        program_free(prog);
        set_err(err_buf, err_cap, "out of memory");
        return NULL;
    }
    for (uint16_t i = 0; i < entry_count; ++i) {
        if (!verify_entry_opcodes(prog, i, lit_used, err_buf, err_cap)) {
            free(lit_used);
            program_free(prog);
            return NULL;
        }
    }
    free(lit_used);
    return prog;
}

/* =========================================================================
 * Native Bytecode VM Executor
 * ========================================================================= */

static bool vm_exec_range(const rf_view_program *prog,
                          uint32_t start_pc,
                          uint32_t end_pc,
                          const jval *slots_arr,
                          strbuf *out,
                          unsigned depth,
                          uint64_t *steps_left,
                          char *err_buf,
                          size_t err_cap) {
    if (depth > RF_VIEW_MAX_DEPTH) {
        set_err(err_buf, err_cap, "render nesting depth exceeds limit %u", RF_VIEW_MAX_DEPTH);
        return false;
    }
    if (!slots_arr || slots_arr->type != J_ARRAY) {
        set_err(err_buf, err_cap, "scope slots must be a JSON array");
        return false;
    }

    uint32_t pc = start_pc;
    while (pc < end_pc) {
        if (*steps_left == 0u) {
            set_err(err_buf, err_cap, "render step limit exceeded");
            return false;
        }
        (*steps_left)--;

        const rf_view_op *ins = &prog->ops[pc];
        switch (ins->op) {
            case RF_OP_LITERAL: {
                const rf_view_lit *lit = &prog->literals[ins->arg];
                if (lit->len > 0) {
                    if (!sb_append(out, prog->string_pool + lit->off, lit->len)) {
                        set_err(err_buf, err_cap, out->overflow ? "rendered HTML exceeds output byte limit" : "out of memory");
                        return false;
                    }
                }
                pc++;
                break;
            }

            case RF_OP_SLOT_TEXT:
            case RF_OP_SLOT_HTML: {
                if (ins->arg >= slots_arr->v.arr.count) {
                    set_err(err_buf, err_cap, "slot index %u out of range (have %zu)",
                            (unsigned)ins->arg, slots_arr->v.arr.count);
                    return false;
                }
                const jval *slot = slots_arr->v.arr.items[ins->arg];
                const jval *t = jobj_get(slot, "t");
                const jval *v = jobj_get(slot, "v");
                const char *expected_t = (ins->op == RF_OP_SLOT_TEXT) ? "text" : "html";
                if (!t || t->type != J_STRING || strcmp(t->v.s.ptr, expected_t) != 0 ||
                    !v || v->type != J_STRING) {
                    set_err(err_buf, err_cap, "slot %u type mismatch (expected %s)",
                            (unsigned)ins->arg, expected_t);
                    return false;
                }
                bool ok = (ins->op == RF_OP_SLOT_TEXT)
                        ? sb_append_html_escaped(out, v->v.s.ptr, v->v.s.len)
                        : sb_append(out, v->v.s.ptr, v->v.s.len);
                if (!ok) {
                    set_err(err_buf, err_cap, out->overflow ? "rendered HTML exceeds output byte limit" : "out of memory");
                    return false;
                }
                pc++;
                break;
            }

            case RF_OP_BRANCH_BEGIN: {
                if (ins->arg >= slots_arr->v.arr.count) {
                    set_err(err_buf, err_cap, "branch slot %u out of range", (unsigned)ins->arg);
                    return false;
                }
                const jval *slot = slots_arr->v.arr.items[ins->arg];
                const jval *t = jobj_get(slot, "t");
                const jval *c = jobj_get(slot, "c");
                const jval *s = jobj_get(slot, "s");
                if (!t || t->type != J_STRING || strcmp(t->v.s.ptr, "branch") != 0 ||
                    !c || c->type != J_BOOL || !s || s->type != J_ARRAY) {
                    set_err(err_buf, err_cap, "slot %u type mismatch (expected branch)", (unsigned)ins->arg);
                    return false;
                }
                uint32_t body_start = pc + 1u;
                uint32_t body_end = body_start + (uint32_t)ins->aux;
                if (c->v.b) {
                    if (!vm_exec_range(prog, body_start, body_end, s, out, depth + 1u, steps_left, err_buf, err_cap)) {
                        return false;
                    }
                }
                pc = body_end + 1u; /* skip OP_BRANCH_END */
                break;
            }

            case RF_OP_EACH_BEGIN: {
                if (ins->arg >= slots_arr->v.arr.count) {
                    set_err(err_buf, err_cap, "each slot %u out of range", (unsigned)ins->arg);
                    return false;
                }
                const jval *slot = slots_arr->v.arr.items[ins->arg];
                const jval *t = jobj_get(slot, "t");
                const jval *items = jobj_get(slot, "i");
                if (!t || t->type != J_STRING || strcmp(t->v.s.ptr, "each") != 0 ||
                    !items || items->type != J_ARRAY) {
                    set_err(err_buf, err_cap, "slot %u type mismatch (expected each)", (unsigned)ins->arg);
                    return false;
                }
                uint32_t body_start = pc + 1u;
                uint32_t body_end = body_start + (uint32_t)ins->aux;
                for (size_t idx = 0; idx < items->v.arr.count; ++idx) {
                    if (*steps_left == 0u) {
                        set_err(err_buf, err_cap, "render step limit exceeded");
                        return false;
                    }
                    (*steps_left)--;
                    const jval *item_scope = items->v.arr.items[idx];
                    if (!vm_exec_range(prog, body_start, body_end, item_scope, out, depth + 1u, steps_left, err_buf, err_cap)) {
                        return false;
                    }
                }
                pc = body_end + 1u; /* skip OP_EACH_END */
                break;
            }

            case RF_OP_SCOPE_BEGIN: {
                if (ins->arg >= slots_arr->v.arr.count) {
                    set_err(err_buf, err_cap, "scope slot %u out of range", (unsigned)ins->arg);
                    return false;
                }
                const jval *slot = slots_arr->v.arr.items[ins->arg];
                const jval *t = jobj_get(slot, "t");
                const jval *s = jobj_get(slot, "s");
                if (!t || t->type != J_STRING || strcmp(t->v.s.ptr, "scope") != 0 ||
                    !s || s->type != J_ARRAY) {
                    set_err(err_buf, err_cap, "slot %u type mismatch (expected scope)", (unsigned)ins->arg);
                    return false;
                }
                uint32_t body_start = pc + 1u;
                uint32_t body_end = body_start + (uint32_t)ins->aux;
                if (!vm_exec_range(prog, body_start, body_end, s, out, depth + 1u, steps_left, err_buf, err_cap)) {
                    return false;
                }
                pc = body_end + 1u; /* skip OP_SCOPE_END */
                break;
            }

            case RF_OP_FRAGMENT_CALL: {
                if (ins->arg >= slots_arr->v.arr.count) {
                    set_err(err_buf, err_cap, "fragment slot %u out of range", (unsigned)ins->arg);
                    return false;
                }
                const jval *slot = slots_arr->v.arr.items[ins->arg];
                const jval *t = jobj_get(slot, "t");
                const jval *s = jobj_get(slot, "s");
                if (!t || t->type != J_STRING || strcmp(t->v.s.ptr, "scope") != 0 ||
                    !s || s->type != J_ARRAY) {
                    set_err(err_buf, err_cap, "slot %u type mismatch (expected scope for fragment)", (unsigned)ins->arg);
                    return false;
                }
                const rf_view_entry *frag = &prog->entries[ins->aux];
                if (!vm_exec_range(prog, frag->start_pc, frag->end_pc, s, out, depth + 1u, steps_left, err_buf, err_cap)) {
                    return false;
                }
                pc++;
                break;
            }

            default:
                set_err(err_buf, err_cap, "unexpected opcode 0x%02x during execution", (unsigned)ins->op);
                return false;
        }
    }
    return true;
}

/* =========================================================================
 * Registry, Thread Synchronization, and Dev-Only Atomic Sidecar Loader
 * ========================================================================= */

typedef struct {
    char view_name[RF_VIEW_MAX_NAME_LEN + 1u];
    uint8_t structural_digest[32];
    rf_view_program *default_prog;
    rf_view_program *sidecar_prog;

    uint64_t renders;
    uint64_t hot_swaps;
    uint64_t rejected_sidecars;
    uint64_t registered_generation;
    char last_error[256];

    /* Cached sidecar stat signature to avoid redundant reads */
    bool has_stat;
    uint64_t last_ino;
    uint64_t last_size;
    long last_mtime_sec;
    long last_mtime_nsec;
    long last_ctime_sec;
    long last_ctime_nsec;
    uint64_t last_checked_generation;
} rf_view_record;

static uv_once_t g_locks_once = UV_ONCE_INIT;
static uv_mutex_t g_reg_lock;
static uv_mutex_t g_io_lock;

static rf_view_record *g_views[RF_VIEW_MAX_VIEWS];
static size_t g_view_count = 0;
static uint64_t g_active_generation = 0;
static bool g_gen_env_loaded = false;

static void init_locks(void) {
    if (uv_mutex_init(&g_reg_lock) != 0 || uv_mutex_init(&g_io_lock) != 0) {
        abort();
    }
}

static void ensure_initialized_locked(void) {
    if (!g_gen_env_loaded) {
        g_gen_env_loaded = true;
        const char *env_gen = getenv("ROC_WEB_VIEW_GENERATION");
        if (env_gen && *env_gen) {
            char *endp = NULL;
            unsigned long long parsed = strtoull(env_gen, &endp, 10);
            if (endp && *endp == '\0') {
                g_active_generation = (uint64_t)parsed;
            }
        }
    }
}

static size_t env_size_capped(const char *name, size_t def, size_t min_v, size_t max_v) {
    const char *raw = getenv(name);
    if (!raw || !*raw) return def;
    char *endp = NULL;
    unsigned long long val = strtoull(raw, &endp, 10);
    if (!endp || *endp != '\0') return def;
    if (val < min_v) return min_v;
    if (val > max_v) return max_v;
    return (size_t)val;
}

static void prog_unref_locked(rf_view_program *prog) {
    if (!prog) return;
    if (--prog->refs == 0u) {
        program_free(prog);
    }
}

static rf_view_record *find_view_locked(const char *name,
                                        const uint8_t digest[32],
                                        const uint8_t *default_sha) {
    /* Iterate newest-first so callers omitting default_sha get the latest generation's record. */
    for (size_t i = g_view_count; i > 0u; --i) {
        rf_view_record *rec = g_views[i - 1u];
        if (strcmp(rec->view_name, name) == 0 &&
            ct_equal_32(rec->structural_digest, digest) &&
            (!default_sha || ct_equal_32(rec->default_prog->blob_sha256, default_sha))) {
            return rec;
        }
    }
    return NULL;
}

static void record_free_locked(rf_view_record *rec) {
    if (!rec) return;
    prog_unref_locked(rec->default_prog);
    prog_unref_locked(rec->sidecar_prog);
    free(rec);
}

#ifdef RF_DEV_HOST
static const char *dev_sidecar_dir(void) {
    const char *dir = getenv("ROC_WEB_VIEW_DEV_DIR");
    return (dir && *dir) ? dir : NULL;
}

static bool build_sidecar_path(const char *dir, const char *view_name, char *out, size_t out_cap) {
    size_t dlen = strlen(dir);
    size_t vlen = strlen(view_name);
    if (dlen == 0 || vlen == 0 || dlen + vlen + 8u >= out_cap) return false;
    memcpy(out, dir, dlen);
    size_t pos = dlen;
    if (out[pos - 1u] != '/' && out[pos - 1u] != '\\') {
        out[pos++] = '/';
    }
    for (size_t i = 0; i < vlen; ++i) {
        /* View names only allow [A-Za-z0-9_/]; mapping '/' -> '.' is injective and traversal-proof. */
        out[pos++] = (view_name[i] == '/') ? '.' : view_name[i];
    }
    memcpy(out + pos, ".vbc", 5u);
    return true;
}

static bool uv_read_entire_file(const char *path, size_t max_bytes,
                                uint8_t **out_data, size_t *out_len,
                                char *err_buf, size_t err_cap) {
    *out_data = NULL;
    *out_len = 0;

    uv_fs_t open_req;
    int fd = uv_fs_open(NULL, &open_req, path, UV_FS_O_RDONLY, 0, NULL);
    uv_fs_req_cleanup(&open_req);
    if (fd < 0) {
        set_err(err_buf, err_cap, "failed to open sidecar: %s", uv_strerror(fd));
        return false;
    }

    uv_fs_t stat_req;
    int sr = uv_fs_fstat(NULL, &stat_req, (uv_file)fd, NULL);
    uint64_t fsize = (sr == 0) ? stat_req.statbuf.st_size : 0u;
    uv_fs_req_cleanup(&stat_req);
    if (sr < 0) {
        uv_fs_t close_req;
        uv_fs_close(NULL, &close_req, (uv_file)fd, NULL);
        uv_fs_req_cleanup(&close_req);
        set_err(err_buf, err_cap, "failed to stat sidecar: %s", uv_strerror(sr));
        return false;
    }
    if (fsize == 0u || fsize > (uint64_t)max_bytes) {
        uv_fs_t close_req;
        uv_fs_close(NULL, &close_req, (uv_file)fd, NULL);
        uv_fs_req_cleanup(&close_req);
        set_err(err_buf, err_cap, "sidecar size %llu out of bounds (max %zu)",
                (unsigned long long)fsize, max_bytes);
        return false;
    }

    size_t cap = (size_t)fsize + 1u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        uv_fs_t close_req;
        uv_fs_close(NULL, &close_req, (uv_file)fd, NULL);
        uv_fs_req_cleanup(&close_req);
        set_err(err_buf, err_cap, "out of memory reading sidecar");
        return false;
    }

    size_t total = 0;
    bool ok = true;
    for (;;) {
        size_t room = cap - total;
        if (room == 0u) {
            if (total >= max_bytes) {
                set_err(err_buf, err_cap, "sidecar grew past max size %zu", max_bytes);
                ok = false;
                break;
            }
            size_t next_cap = cap * 2u;
            if (next_cap > max_bytes + 1u) next_cap = max_bytes + 1u;
            uint8_t *next = (uint8_t *)realloc(buf, next_cap);
            if (!next) {
                set_err(err_buf, err_cap, "out of memory reading sidecar");
                ok = false;
                break;
            }
            buf = next;
            cap = next_cap;
            room = cap - total;
        }
        unsigned int chunk = (room > 65536u) ? 65536u : (unsigned int)room;
        uv_buf_t uvbuf = uv_buf_init((char *)(buf + total), chunk);
        uv_fs_t read_req;
        int n = uv_fs_read(NULL, &read_req, (uv_file)fd, &uvbuf, 1u, (int64_t)total, NULL);
        uv_fs_req_cleanup(&read_req);
        if (n < 0) {
            set_err(err_buf, err_cap, "failed to read sidecar: %s", uv_strerror(n));
            ok = false;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }

    uv_fs_t close_req;
    uv_fs_close(NULL, &close_req, (uv_file)fd, NULL);
    uv_fs_req_cleanup(&close_req);

    if (!ok) {
        free(buf);
        return false;
    }
    *out_data = buf;
    *out_len = total;
    return true;
}

/*
 * Check and atomically swap a view's dev sidecar if present & valid.
 * Runs file I/O under g_io_lock (never holding g_reg_lock during I/O!).
 * Returns: 1 = swapped in new sidecar, 0 = unchanged/absent, -1 = rejected (last good preserved).
 */
static int maybe_refresh_sidecar(const char *view_name,
                                 const uint8_t digest[32],
                                 const uint8_t *default_sha,
                                 bool force_read) {
    const char *dir = dev_sidecar_dir();
    if (!dir) return 0;

    char path[2048];
    if (!build_sidecar_path(dir, view_name, path, sizeof(path))) return 0;

    uv_mutex_lock(&g_io_lock);

    uv_fs_t stat_req;
    int sr = uv_fs_stat(NULL, &stat_req, path, NULL);
    if (sr < 0) {
        uv_fs_req_cleanup(&stat_req);
        uv_mutex_unlock(&g_io_lock);
        return 0; /* No sidecar file yet; keep default or existing last-good */
    }
    uint64_t st_ino = stat_req.statbuf.st_ino;
    uint64_t st_size = stat_req.statbuf.st_size;
    long mt_s = stat_req.statbuf.st_mtim.tv_sec;
    long mt_ns = stat_req.statbuf.st_mtim.tv_nsec;
    long ct_s = stat_req.statbuf.st_ctim.tv_sec;
    long ct_ns = stat_req.statbuf.st_ctim.tv_nsec;
    uv_fs_req_cleanup(&stat_req);

    uv_mutex_lock(&g_reg_lock);
    ensure_initialized_locked();
    uint64_t active_gen = g_active_generation;
    rf_view_record *rec = find_view_locked(view_name, digest, default_sha);
    if (!rec) {
        uv_mutex_unlock(&g_reg_lock);
        uv_mutex_unlock(&g_io_lock);
        return 0;
    }
    bool same_stat = !force_read &&
                     rec->has_stat &&
                     rec->last_checked_generation == active_gen &&
                     rec->last_ino == st_ino &&
                     rec->last_size == st_size &&
                     rec->last_mtime_sec == mt_s &&
                     rec->last_mtime_nsec == mt_ns &&
                     rec->last_ctime_sec == ct_s &&
                     rec->last_ctime_nsec == ct_ns;
#ifdef _WIN32
    /* On Windows st_ino may be 0 or reused across rapid atomic renames; avoid skipping if st_ino == 0. */
    if (st_ino == 0u) same_stat = false;
#endif
    uint8_t expected_base_sha[32];
    memcpy(expected_base_sha, rec->default_prog->blob_sha256, 32u);
    uint64_t cur_rev = rec->sidecar_prog ? rec->sidecar_prog->revision : 0u;
    uint64_t cur_sidecar_gen = rec->sidecar_prog ? rec->sidecar_prog->generation : 0u;
    bool has_sidecar = (rec->sidecar_prog != NULL);
    uint8_t cur_sidecar_blob_sha[32];
    if (has_sidecar) {
        memcpy(cur_sidecar_blob_sha, rec->sidecar_prog->blob_sha256, 32u);
    } else {
        memset(cur_sidecar_blob_sha, 0, 32u);
    }
    uv_mutex_unlock(&g_reg_lock);

    if (same_stat) {
        uv_mutex_unlock(&g_io_lock);
        return 0;
    }

    size_t max_sidecar = env_size_capped("ROC_WEB_VIEW_MAX_SIDECAR_BYTES",
                                         RF_VIEW_DEFAULT_MAX_SIDECAR_BYTES,
                                         1024u, 32u * 1024u * 1024u);
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    char err[256];
    err[0] = '\0';

    rf_view_program *cand = NULL;
    bool accepted = false;
    bool unchanged_blob = false;

    if (uv_read_entire_file(path, max_sidecar, &raw, &raw_len, err, sizeof(err))) {
        cand = decode_and_verify_program(raw, raw_len, err, sizeof(err));
        free(raw);
    }

    if (cand) {
        if ((cand->flags & RF_VIEW_FLAG_SIDECAR) == 0u) {
            set_err(err, sizeof(err), "sidecar missing dev sidecar flag");
        } else if (strcmp(cand->view_name, view_name) != 0) {
            set_err(err, sizeof(err), "sidecar view name mismatch (%s != %s)", cand->view_name, view_name);
        } else if (!ct_equal_32(cand->structural_digest, digest)) {
            set_err(err, sizeof(err), "sidecar structural digest mismatch (rebuild required)");
        } else if (!ct_equal_32(cand->base_default_sha256, expected_base_sha)) {
            set_err(err, sizeof(err), "sidecar base default hash mismatch (stale build)");
        } else if (cand->generation != active_gen) {
            set_err(err, sizeof(err), "stale sidecar generation (%llu != active %llu)",
                    (unsigned long long)cand->generation, (unsigned long long)active_gen);
        } else if (cand->revision == 0u) {
            set_err(err, sizeof(err), "sidecar revision must be >= 1");
        } else if (has_sidecar && cur_sidecar_gen == active_gen && cand->revision < cur_rev) {
            set_err(err, sizeof(err), "stale sidecar revision (%llu < active %llu)",
                    (unsigned long long)cand->revision, (unsigned long long)cur_rev);
        } else if (has_sidecar && cur_sidecar_gen == active_gen &&
                   cand->revision == cur_rev && ct_equal_32(cand->blob_sha256, cur_sidecar_blob_sha)) {
            unchanged_blob = true;
        } else {
            accepted = true;
        }
    }

    uv_mutex_lock(&g_reg_lock);
    rec = find_view_locked(view_name, digest, expected_base_sha);
    int result = 0;
    if (rec) {
        rec->has_stat = true;
        rec->last_ino = st_ino;
        rec->last_size = st_size;
        rec->last_mtime_sec = mt_s;
        rec->last_mtime_nsec = mt_ns;
        rec->last_ctime_sec = ct_s;
        rec->last_ctime_nsec = ct_ns;
        rec->last_checked_generation = active_gen;

        /* Re-verify generation & default hash didn't change concurrently while reading. */
        if (accepted &&
            g_active_generation == active_gen &&
            ct_equal_32(cand->base_default_sha256, rec->default_prog->blob_sha256) &&
            (!rec->sidecar_prog || rec->sidecar_prog->generation != active_gen ||
             cand->revision >= rec->sidecar_prog->revision)) {
            prog_unref_locked(rec->sidecar_prog);
            rec->sidecar_prog = cand;
            cand = NULL;
            rec->hot_swaps++;
            rec->last_error[0] = '\0';
            result = 1;
        } else if (unchanged_blob) {
            rec->last_error[0] = '\0';
            result = 0;
        } else {
            rec->rejected_sidecars++;
            if (err[0]) {
                snprintf(rec->last_error, sizeof(rec->last_error), "%s", err);
            } else {
                snprintf(rec->last_error, sizeof(rec->last_error), "sidecar rejected during concurrent generation update");
            }
            result = -1;
        }
    }
    uv_mutex_unlock(&g_reg_lock);

    if (cand) {
        program_free(cand);
    }
    uv_mutex_unlock(&g_io_lock);
    return result;
}
#endif /* RF_DEV_HOST */

static int register_program_internal(rf_view_program *prog, char *err_buf, size_t err_cap) {
    if ((prog->flags & RF_VIEW_FLAG_SIDECAR) != 0u) {
        set_err(err_buf, err_cap, "cannot register a dev sidecar as compiled default");
        program_free(prog);
        return -1;
    }

    uv_once(&g_locks_once, init_locks);
    uv_mutex_lock(&g_reg_lock);
    ensure_initialized_locked();

    rf_view_record *rec = find_view_locked(prog->view_name, prog->structural_digest, prog->blob_sha256);
    if (rec) {
        rec->registered_generation = g_active_generation;
        program_free(prog);
        uv_mutex_unlock(&g_reg_lock);
        return 0;
    }

    if (g_view_count >= RF_VIEW_MAX_VIEWS) {
        /* Evict oldest stale-generation record so long dev sessions never exhaust the table. */
        size_t evict_idx = RF_VIEW_MAX_VIEWS;
        for (size_t i = 0; i < g_view_count; ++i) {
            if (g_views[i]->registered_generation < g_active_generation) {
                if (evict_idx == RF_VIEW_MAX_VIEWS ||
                    g_views[i]->registered_generation < g_views[evict_idx]->registered_generation) {
                    evict_idx = i;
                }
            }
        }
        if (evict_idx < g_view_count) {
            record_free_locked(g_views[evict_idx]);
            for (size_t j = evict_idx + 1u; j < g_view_count; ++j) {
                g_views[j - 1u] = g_views[j];
            }
            g_views[--g_view_count] = NULL;
        } else {
            uv_mutex_unlock(&g_reg_lock);
            program_free(prog);
            set_err(err_buf, err_cap, "view registry full (max %u)", RF_VIEW_MAX_VIEWS);
            return -1;
        }
    }

    rec = (rf_view_record *)calloc(1u, sizeof(rf_view_record));
    if (!rec) {
        uv_mutex_unlock(&g_reg_lock);
        program_free(prog);
        set_err(err_buf, err_cap, "out of memory");
        return -1;
    }
    memcpy(rec->view_name, prog->view_name, prog->view_name_len + 1u);
    memcpy(rec->structural_digest, prog->structural_digest, 32u);
    rec->default_prog = prog;
    rec->registered_generation = g_active_generation;
    g_views[g_view_count++] = rec;

    uv_mutex_unlock(&g_reg_lock);
    return 0;
}

/* =========================================================================
 * Public C API: Resource Registration & Generation Hooks
 * ========================================================================= */

int rf_view_register_resource(const uint8_t *bytecode,
                              size_t len,
                              char *err_buf,
                              size_t err_cap) {
    char local_err[256];
    local_err[0] = '\0';
    rf_view_program *prog = decode_and_verify_program(bytecode, len, local_err, sizeof(local_err));
    if (!prog) {
        set_err(err_buf, err_cap, "%s", local_err);
        return -1;
    }
    return register_program_internal(prog, err_buf, err_cap);
}

int rf_view_register_bundle(const uint8_t *bundle,
                            size_t len,
                            char *err_buf,
                            size_t err_cap) {
    if (!bundle || len < 12u) {
        set_err(err_buf, err_cap, "bundle truncated");
        return -1;
    }
    if (bundle[0] != RF_VIEW_MAGIC_0 || bundle[1] != RF_VIEW_MAGIC_1 ||
        bundle[2] != RF_VIEW_MAGIC_2 || bundle[3] != RF_VIEW_BUNDLE_MAGIC_3) {
        set_err(err_buf, err_cap, "invalid RFVB bundle magic");
        return -1;
    }
    uint16_t version = read_u16_le(bundle + 4);
    uint16_t reserved = read_u16_le(bundle + 6);
    uint32_t count = read_u32_le(bundle + 8);
    if (version != RF_VIEW_VERSION || reserved != 0u || count > RF_VIEW_MAX_VIEWS) {
        set_err(err_buf, err_cap, "invalid RFVB bundle header");
        return -1;
    }

    size_t pos = 12u;
    for (uint32_t i = 0; i < count; ++i) {
        if (pos + 4u > len) {
            set_err(err_buf, err_cap, "bundle truncated at item %u header", (unsigned)i);
            return -1;
        }
        uint32_t blob_len = read_u32_le(bundle + pos);
        pos += 4u;
        if (blob_len == 0u || blob_len > len - pos) {
            set_err(err_buf, err_cap, "bundle truncated at item %u payload", (unsigned)i);
            return -1;
        }
        if (rf_view_register_resource(bundle + pos, blob_len, err_buf, err_cap) != 0) {
            return -1;
        }
        pos += blob_len;
    }
    if (pos != len) {
        set_err(err_buf, err_cap, "trailing bytes in RFVB bundle");
        return -1;
    }
    return 0;
}

uint64_t rf_view_current_generation(void) {
    uv_once(&g_locks_once, init_locks);
    uv_mutex_lock(&g_reg_lock);
    ensure_initialized_locked();
    uint64_t gen = g_active_generation;
    uv_mutex_unlock(&g_reg_lock);
    return gen;
}

static void drop_stale_sidecars_locked(uint64_t active_gen) {
    for (size_t i = 0; i < g_view_count; ++i) {
        rf_view_record *rec = g_views[i];
        if (rec->sidecar_prog && rec->sidecar_prog->generation != active_gen) {
            prog_unref_locked(rec->sidecar_prog);
            rec->sidecar_prog = NULL;
        }
        rec->has_stat = false;
    }
}

uint64_t rf_view_advance_generation(void) {
    uv_once(&g_locks_once, init_locks);
    uv_mutex_lock(&g_reg_lock);
    ensure_initialized_locked();
    g_active_generation++;
    uint64_t gen = g_active_generation;
    drop_stale_sidecars_locked(gen);
    uv_mutex_unlock(&g_reg_lock);
    return gen;
}

int rf_view_set_generation(uint64_t generation) {
    uv_once(&g_locks_once, init_locks);
    uv_mutex_lock(&g_reg_lock);
    ensure_initialized_locked();
    if (generation < g_active_generation) {
        uv_mutex_unlock(&g_reg_lock);
        return -1;
    }
    if (generation > g_active_generation) {
        g_active_generation = generation;
        drop_stale_sidecars_locked(generation);
    }
    uv_mutex_unlock(&g_reg_lock);
    return 0;
}

void rf_view_free(char *ptr) {
    free(ptr);
}

void rf_view_shutdown(void) {
    uv_once(&g_locks_once, init_locks);
    uv_mutex_lock(&g_io_lock);
    uv_mutex_lock(&g_reg_lock);
    for (size_t i = 0; i < g_view_count; ++i) {
        record_free_locked(g_views[i]);
        g_views[i] = NULL;
    }
    g_view_count = 0;
    g_active_generation = 0;
    g_gen_env_loaded = false;
    uv_mutex_unlock(&g_reg_lock);
    uv_mutex_unlock(&g_io_lock);
}

/* =========================================================================
 * Host Effect Operations ("view.*")
 * ========================================================================= */

static char *op_register(const jval *req) {
    const jval *jv_view = jobj_get(req, "view");
    const jval *jv_digest = jobj_get(req, "digest");
    const jval *jv_bc = jobj_get(req, "bytecode");

    if (!jv_view || jv_view->type != J_STRING ||
        !jv_digest || jv_digest->type != J_STRING ||
        !jv_bc || jv_bc->type != J_STRING) {
        return make_error_json("invalid_argument", "view.register requires string fields: view, digest, bytecode");
    }

    uint8_t expected_digest[32];
    if (!hex_decode_32(jv_digest->v.s.ptr, jv_digest->v.s.len, expected_digest)) {
        return make_error_json("invalid_argument", "digest must be 64 hex characters");
    }

    size_t max_bytes = env_size_capped("ROC_WEB_VIEW_MAX_SIDECAR_BYTES",
                                       RF_VIEW_DEFAULT_MAX_SIDECAR_BYTES,
                                       1024u, 32u * 1024u * 1024u);
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (!base64_decode(jv_bc->v.s.ptr, jv_bc->v.s.len, max_bytes, &raw, &raw_len)) {
        return make_error_json("invalid_bytecode", "failed to base64-decode default bytecode");
    }

    char err[256];
    err[0] = '\0';
    rf_view_program *prog = decode_and_verify_program(raw, raw_len, err, sizeof(err));
    free(raw);
    if (!prog) {
        return make_error_json("invalid_bytecode", err);
    }

    if (strcmp(prog->view_name, jv_view->v.s.ptr) != 0) {
        program_free(prog);
        return make_error_json("contract_mismatch", "view name does not match bytecode header");
    }
    if (!ct_equal_32(prog->structural_digest, expected_digest)) {
        program_free(prog);
        return make_error_json("contract_mismatch", "structural digest does not match bytecode header");
    }

    uint8_t prog_blob_sha[32];
    memcpy(prog_blob_sha, prog->blob_sha256, 32u);

    if (register_program_internal(prog, err, sizeof(err)) != 0) {
        return make_error_json("register_failed", err);
    }

#ifdef RF_DEV_HOST
    (void)maybe_refresh_sidecar(jv_view->v.s.ptr, expected_digest, prog_blob_sha, false);
#endif

    uv_mutex_lock(&g_reg_lock);
    uint64_t gen = g_active_generation;
    uint64_t rev = 0;
    const char *src = "default";
    rf_view_record *rec = find_view_locked(jv_view->v.s.ptr, expected_digest, prog_blob_sha);
    if (rec && rec->sidecar_prog) {
        src = "sidecar";
        rev = rec->sidecar_prog->revision;
    }
    uv_mutex_unlock(&g_reg_lock);

    strbuf out;
    sb_init(&out, 0);
    if (!sb_append_cstr(&out, "{\"ok\":{\"registered\":true,\"view\":") ||
        !sb_append_json_cstr(&out, jv_view->v.s.ptr) ||
        !sb_append_cstr(&out, ",\"source\":") ||
        !sb_append_json_cstr(&out, src) ||
        !sb_append_cstr(&out, ",\"generation\":") ||
        !sb_append_u64(&out, gen) ||
        !sb_append_cstr(&out, ",\"revision\":") ||
        !sb_append_u64(&out, rev) ||
        !sb_append_cstr(&out, "}}")) {
        sb_free(&out);
        return NULL;
    }
    return out.data;
}

static char *op_render(const jval *req) {
    const jval *jv_view = jobj_get(req, "view");
    const jval *jv_entry = jobj_get(req, "entry");
    const jval *jv_digest = jobj_get(req, "digest");
    const jval *jv_default_hash = jobj_get(req, "default_hash");
    const jval *jv_slots = jobj_get(req, "slots");
    const jval *jv_bc = jobj_get(req, "bytecode");

    if (!jv_view || jv_view->type != J_STRING ||
        !jv_digest || jv_digest->type != J_STRING ||
        !jv_slots || jv_slots->type != J_ARRAY) {
        return make_error_json("invalid_argument", "view.render requires view, digest, and slots");
    }
    const char *entry_name = "__main__";
    if (jv_entry) {
        if (jv_entry->type != J_STRING || jv_entry->v.s.len == 0u) {
            return make_error_json("invalid_argument", "entry must be a non-empty string");
        }
        entry_name = jv_entry->v.s.ptr;
    }

    uint8_t digest[32];
    if (!hex_decode_32(jv_digest->v.s.ptr, jv_digest->v.s.len, digest)) {
        return make_error_json("invalid_argument", "digest must be 64 hex characters");
    }

    uint8_t default_sha_buf[32];
    const uint8_t *default_sha = NULL;
    if (jv_default_hash && jv_default_hash->type == J_STRING && jv_default_hash->v.s.len > 0u) {
        if (!hex_decode_32(jv_default_hash->v.s.ptr, jv_default_hash->v.s.len, default_sha_buf)) {
            return make_error_json("invalid_argument", "default_hash must be 64 hex characters");
        }
        default_sha = default_sha_buf;
    }

    uv_once(&g_locks_once, init_locks);
    uv_mutex_lock(&g_reg_lock);
    ensure_initialized_locked();
    bool exists = (find_view_locked(jv_view->v.s.ptr, digest, default_sha) != NULL);
    uv_mutex_unlock(&g_reg_lock);

    if (!exists) {
        if (jv_bc && jv_bc->type == J_STRING && jv_bc->v.s.len > 0u) {
            char *reg_res = op_register(req);
            if (!reg_res) return NULL;
            if (strncmp(reg_res, "{\"ok\":", 6u) != 0) {
                return reg_res;
            }
            free(reg_res);
        } else {
            return make_error_json("view_not_registered", "register default bytecode before rendering");
        }
    }

#ifdef RF_DEV_HOST
    (void)maybe_refresh_sidecar(jv_view->v.s.ptr, digest, default_sha, false);
#endif

    /* Acquire immutable refcounted snapshot of active program under brief lock. */
    uv_mutex_lock(&g_reg_lock);
    rf_view_record *rec = find_view_locked(jv_view->v.s.ptr, digest, default_sha);
    if (!rec) {
        uv_mutex_unlock(&g_reg_lock);
        return make_error_json("view_not_registered", "view disappeared concurrently");
    }
    rf_view_program *prog = rec->sidecar_prog ? rec->sidecar_prog : rec->default_prog;
    bool is_sidecar = (rec->sidecar_prog != NULL);
    prog->refs++;
    rec->renders++;
    uint64_t active_gen = g_active_generation;
    uv_mutex_unlock(&g_reg_lock);

    /* Find target entry point. */
    const rf_view_entry *target = NULL;
    for (uint16_t i = 0; i < prog->entry_count; ++i) {
        if (strcmp(prog->entries[i].name, entry_name) == 0) {
            target = &prog->entries[i];
            break;
        }
    }
    if (!target) {
        uv_mutex_lock(&g_reg_lock);
        prog_unref_locked(prog);
        uv_mutex_unlock(&g_reg_lock);
        return make_error_json("entry_not_found", entry_name);
    }

    size_t max_out = env_size_capped("ROC_WEB_VIEW_MAX_OUTPUT_BYTES",
                                     RF_VIEW_DEFAULT_MAX_OUTPUT_BYTES,
                                     1024u, 64u * 1024u * 1024u);
    uint64_t steps_left = (uint64_t)env_size_capped("ROC_WEB_VIEW_MAX_STEPS",
                                                    RF_VIEW_DEFAULT_MAX_STEPS,
                                                    1000u, 50000000u);

    strbuf html;
    sb_init(&html, max_out);
    char err[256];
    err[0] = '\0';
    bool exec_ok = vm_exec_range(prog, target->start_pc, target->end_pc, jv_slots,
                                 &html, 0u, &steps_left, err, sizeof(err));

    uint64_t prog_rev = prog->revision;
    uint64_t prog_gen = is_sidecar ? prog->generation : active_gen;
    char digest_hex[65];
    hex_encode_32(prog->structural_digest, digest_hex);

    uv_mutex_lock(&g_reg_lock);
    prog_unref_locked(prog);
    uv_mutex_unlock(&g_reg_lock);

    if (!exec_ok) {
        sb_free(&html);
        return make_error_json("render_failed", err[0] ? err : "bytecode execution error");
    }

    strbuf out;
    sb_init(&out, 0);
    if (!sb_append_cstr(&out, "{\"ok\":{\"html\":") ||
        !sb_append_json_str(&out, html.data ? html.data : "", html.len) ||
        !sb_append_cstr(&out, ",\"source\":") ||
        !sb_append_json_cstr(&out, is_sidecar ? "sidecar" : "default") ||
        !sb_append_cstr(&out, ",\"generation\":") ||
        !sb_append_u64(&out, prog_gen) ||
        !sb_append_cstr(&out, ",\"revision\":") ||
        !sb_append_u64(&out, prog_rev) ||
        !sb_append_cstr(&out, ",\"digest\":") ||
        !sb_append_json_cstr(&out, digest_hex) ||
        !sb_append_cstr(&out, "}}")) {
        sb_free(&html);
        sb_free(&out);
        return NULL;
    }
    sb_free(&html);
    return out.data;
}

static char *op_reload(const jval *req) {
#ifndef RF_DEV_HOST
    (void)req;
    strbuf out;
    sb_init(&out, 0);
    if (!sb_append_cstr(&out, "{\"ok\":{\"dev_mode\":false,\"sidecar_enabled\":false,\"reloaded\":0,\"rejected\":0}}")) {
        sb_free(&out);
        return NULL;
    }
    return out.data;
#else
    const jval *jv_view = jobj_get(req, "view");
    const char *filter_view = (jv_view && jv_view->type == J_STRING && jv_view->v.s.len > 0u)
                            ? jv_view->v.s.ptr : NULL;

    typedef struct {
        char name[RF_VIEW_MAX_NAME_LEN + 1u];
        uint8_t digest[32];
        uint8_t default_sha[32];
    } key_copy;

    key_copy keys[RF_VIEW_MAX_VIEWS];
    size_t key_count = 0;

    uv_once(&g_locks_once, init_locks);
    uv_mutex_lock(&g_reg_lock);
    ensure_initialized_locked();
    for (size_t i = 0; i < g_view_count; ++i) {
        if (!filter_view || strcmp(g_views[i]->view_name, filter_view) == 0) {
            snprintf(keys[key_count].name, sizeof(keys[key_count].name), "%s", g_views[i]->view_name);
            memcpy(keys[key_count].digest, g_views[i]->structural_digest, 32u);
            memcpy(keys[key_count].default_sha, g_views[i]->default_prog->blob_sha256, 32u);
            key_count++;
        }
    }
    uv_mutex_unlock(&g_reg_lock);

    uint64_t reloaded = 0;
    uint64_t rejected = 0;
    for (size_t i = 0; i < key_count; ++i) {
        int r = maybe_refresh_sidecar(keys[i].name, keys[i].digest, keys[i].default_sha, true);
        if (r > 0) reloaded++;
        else if (r < 0) rejected++;
    }

    bool enabled = (dev_sidecar_dir() != NULL);
    strbuf out;
    sb_init(&out, 0);
    if (!sb_append_cstr(&out, "{\"ok\":{\"dev_mode\":true,\"sidecar_enabled\":") ||
        !sb_append_cstr(&out, enabled ? "true" : "false") ||
        !sb_append_cstr(&out, ",\"reloaded\":") ||
        !sb_append_u64(&out, reloaded) ||
        !sb_append_cstr(&out, ",\"rejected\":") ||
        !sb_append_u64(&out, rejected) ||
        !sb_append_cstr(&out, ",\"generation\":") ||
        !sb_append_u64(&out, rf_view_current_generation()) ||
        !sb_append_cstr(&out, "}}")) {
        sb_free(&out);
        return NULL;
    }
    return out.data;
#endif
}

static char *op_status(const jval *req) {
    const jval *jv_view = jobj_get(req, "view");
    const char *filter_view = (jv_view && jv_view->type == J_STRING && jv_view->v.s.len > 0u)
                            ? jv_view->v.s.ptr : NULL;

    uv_once(&g_locks_once, init_locks);
    uv_mutex_lock(&g_reg_lock);
    ensure_initialized_locked();

#ifdef RF_DEV_HOST
    bool dev_mode = true;
    bool sidecar_enabled = (dev_sidecar_dir() != NULL);
#else
    bool dev_mode = false;
    bool sidecar_enabled = false;
#endif

    strbuf out;
    sb_init(&out, 0);
    bool ok = sb_append_cstr(&out, "{\"ok\":{\"dev_mode\":") &&
              sb_append_cstr(&out, dev_mode ? "true" : "false") &&
              sb_append_cstr(&out, ",\"sidecar_enabled\":") &&
              sb_append_cstr(&out, sidecar_enabled ? "true" : "false") &&
              sb_append_cstr(&out, ",\"active_generation\":") &&
              sb_append_u64(&out, g_active_generation) &&
              sb_append_cstr(&out, ",\"views\":[");

    bool first = true;
    for (size_t i = g_view_count; ok && i > 0u; --i) {
        const rf_view_record *rec = g_views[i - 1u];
        if (filter_view && strcmp(rec->view_name, filter_view) != 0) continue;
        char dhex[65];
        hex_encode_32(rec->structural_digest, dhex);
        const char *src = rec->sidecar_prog ? "sidecar" : "default";
        uint64_t rev = rec->sidecar_prog ? rec->sidecar_prog->revision : 0u;
        uint64_t gen = rec->sidecar_prog ? rec->sidecar_prog->generation : g_active_generation;

        if (!first) ok = sb_append_ch(&out, ',');
        first = false;
        ok = ok &&
             sb_append_cstr(&out, "{\"view\":") &&
             sb_append_json_cstr(&out, rec->view_name) &&
             sb_append_cstr(&out, ",\"digest\":") &&
             sb_append_json_cstr(&out, dhex) &&
             sb_append_cstr(&out, ",\"source\":") &&
             sb_append_json_cstr(&out, src) &&
             sb_append_cstr(&out, ",\"generation\":") &&
             sb_append_u64(&out, gen) &&
             sb_append_cstr(&out, ",\"revision\":") &&
             sb_append_u64(&out, rev) &&
             sb_append_cstr(&out, ",\"renders\":") &&
             sb_append_u64(&out, rec->renders) &&
             sb_append_cstr(&out, ",\"hot_swaps\":") &&
             sb_append_u64(&out, rec->hot_swaps) &&
             sb_append_cstr(&out, ",\"rejected_sidecars\":") &&
             sb_append_u64(&out, rec->rejected_sidecars) &&
             sb_append_cstr(&out, ",\"last_error\":") &&
             sb_append_json_cstr(&out, rec->last_error) &&
             sb_append_ch(&out, '}');
    }
    ok = ok && sb_append_cstr(&out, "]}}");

    uv_mutex_unlock(&g_reg_lock);
    if (!ok) {
        sb_free(&out);
        return NULL;
    }
    return out.data;
}

static char *op_set_generation(const jval *req) {
#ifndef RF_DEV_HOST
    (void)req;
    return make_error_json("forbidden_in_production", "view.set_generation is only available in development builds");
#else
    const jval *jv_gen = jobj_get(req, "generation");
    if (!jv_gen || jv_gen->type != J_UINT) {
        return make_error_json("invalid_argument", "view.set_generation requires unsigned integer field: generation");
    }
    if (rf_view_set_generation(jv_gen->v.u) != 0) {
        return make_error_json("stale_generation", "cannot roll back active generation");
    }
    strbuf out;
    sb_init(&out, 0);
    if (!sb_append_cstr(&out, "{\"ok\":{\"active_generation\":") ||
        !sb_append_u64(&out, rf_view_current_generation()) ||
        !sb_append_cstr(&out, "}}")) {
        sb_free(&out);
        return NULL;
    }
    return out.data;
#endif
}

char *rf_view(const char *operation, const char *json) {
    if (!operation || !*operation) {
        return make_error_json("invalid_operation", "operation must be non-empty");
    }

    char parse_err[192];
    parse_err[0] = '\0';
    jval *req = json_parse_object(json, parse_err, sizeof(parse_err));
    if (!req) {
        return make_error_json("invalid_json", parse_err);
    }

    char *res = NULL;
    if (strcmp(operation, "view.render") == 0) {
        res = op_render(req);
    } else if (strcmp(operation, "view.register") == 0) {
        res = op_register(req);
    } else if (strcmp(operation, "view.reload") == 0) {
        res = op_reload(req);
    } else if (strcmp(operation, "view.status") == 0) {
        res = op_status(req);
    } else if (strcmp(operation, "view.set_generation") == 0) {
        res = op_set_generation(req);
    } else {
        res = make_error_json("unknown_operation", operation);
    }

    jval_free(req);
    return res;
}
