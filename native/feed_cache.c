#include "feed_cache.h"

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(size_t) != 8 || offsetof(rf_feed_hit_view, next_revision) == 64, "rf_feed_hit_view layout mismatch");
_Static_assert(sizeof(size_t) != 8 || offsetof(rf_feed_hit_view, has_events) == 72, "rf_feed_hit_view layout mismatch");
_Static_assert(sizeof(size_t) != 8 || offsetof(rf_feed_hit_view, has_more) == 73, "rf_feed_hit_view layout mismatch");
_Static_assert(sizeof(size_t) != 8 || sizeof(rf_feed_hit_view) == 80, "rf_feed_hit_view size mismatch");
#endif

#define FC_DEFAULT_MAX_ENTRIES 512u
#define FC_MIN_MAX_ENTRIES 16u
#define FC_MAX_MAX_ENTRIES 16384u

#define FC_DEFAULT_MAX_BYTES (4u * 1024u * 1024u)
#define FC_MIN_MAX_BYTES (64u * 1024u)
#define FC_MAX_MAX_BYTES (64u * 1024u * 1024u)

#define FC_DEFAULT_MAX_ENTRY_BYTES (256u * 1024u)
#define FC_MIN_MAX_ENTRY_BYTES 1024u
#define FC_MAX_MAX_ENTRY_BYTES (4u * 1024u * 1024u)

#define FC_DEFAULT_MAX_INFLIGHT 64u
#define FC_MIN_MAX_INFLIGHT 1u
#define FC_MAX_MAX_INFLIGHT 1024u

#define FC_DEFAULT_WAIT_MS 250u
#define FC_MIN_WAIT_MS 1u
#define FC_MAX_WAIT_MS 5000u

#define FC_BUCKETS 1024u
#define FC_BUCKET_MASK (FC_BUCKETS - 1u)

/* ============================================================================
 * Dynamic Byte Buffer & JSON Helpers
 * ============================================================================ */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    bool oom;
} fc_buf;

static void fc_buf_init(fc_buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = false;
}

static void fc_buf_free(fc_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = false;
}

static bool fc_buf_reserve(fc_buf *b, size_t extra) {
    if (b->oom) return false;
    if (extra > SIZE_MAX - b->len - 1u) {
        b->oom = true;
        return false;
    }
    size_t needed = b->len + extra + 1u;
    if (needed <= b->cap) return true;
    size_t ncap = b->cap ? b->cap : 256u;
    while (ncap < needed) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = needed;
            break;
        }
        ncap *= 2u;
    }
    char *p = (char *)realloc(b->data, ncap);
    if (!p) {
        b->oom = true;
        return false;
    }
    b->data = p;
    b->cap = ncap;
    return true;
}

static void fc_buf_append_mem(fc_buf *b, const char *s, size_t n) {
    if (!n || b->oom) return;
    if (!fc_buf_reserve(b, n)) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void fc_buf_append_cstr(fc_buf *b, const char *s) {
    if (!s) return;
    fc_buf_append_mem(b, s, strlen(s));
}

static void fc_buf_append_char(fc_buf *b, char c) {
    if (!fc_buf_reserve(b, 1u)) return;
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
}

static void fc_buf_append_i64(fc_buf *b, int64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRId64, v);
    if (n > 0) fc_buf_append_mem(b, tmp, (size_t)n);
}

static void fc_buf_append_u64(fc_buf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%" PRIu64, v);
    if (n > 0) fc_buf_append_mem(b, tmp, (size_t)n);
}

static void fc_buf_append_json_str(fc_buf *b, const char *s, size_t len) {
    fc_buf_append_char(b, '"');
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"': fc_buf_append_mem(b, "\\\"", 2u); break;
            case '\\': fc_buf_append_mem(b, "\\\\", 2u); break;
            case '\b': fc_buf_append_mem(b, "\\b", 2u); break;
            case '\f': fc_buf_append_mem(b, "\\f", 2u); break;
            case '\n': fc_buf_append_mem(b, "\\n", 2u); break;
            case '\r': fc_buf_append_mem(b, "\\r", 2u); break;
            case '\t': fc_buf_append_mem(b, "\\t", 2u); break;
            default:
                if (c < 0x20u) {
                    char esc[8];
                    snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                    fc_buf_append_mem(b, esc, 6u);
                } else {
                    fc_buf_append_char(b, (char)c);
                }
                break;
        }
    }
    fc_buf_append_char(b, '"');
}

static char *fc_strdup_n(const char *s, size_t len) {
    char *p = (char *)malloc(len + 1u);
    if (!p) return NULL;
    if (len > 0) memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

static char *fc_make_error(const char *msg) {
    fc_buf b;
    fc_buf_init(&b);
    fc_buf_append_cstr(&b, "{\"error\":");
    fc_buf_append_json_str(&b, msg ? msg : "feed cache error", msg ? strlen(msg) : 16u);
    fc_buf_append_char(&b, '}');
    if (b.oom || !b.data) {
        fc_buf_free(&b);
        return NULL;
    }
    return b.data;
}

/* ============================================================================
 * Minimal Strict Flat-Object JSON Parser (RFC 8259)
 * ============================================================================ */

typedef enum {
    FC_JT_NULL = 0,
    FC_JT_BOOL,
    FC_JT_INT,
    FC_JT_STR
} fc_jtype;

typedef struct {
    char *key;
    fc_jtype type;
    bool bval;
    int64_t ival;
    char *sval;
    size_t slen;
} fc_jfield;

typedef struct {
    fc_jfield *items;
    size_t count;
    size_t cap;
} fc_jobj;

static void fc_jobj_free(fc_jobj *obj) {
    if (!obj) return;
    for (size_t i = 0; i < obj->count; i++) {
        free(obj->items[i].key);
        free(obj->items[i].sval);
    }
    free(obj->items);
    obj->items = NULL;
    obj->count = 0;
    obj->cap = 0;
}

static void fc_skip_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') (*p)++;
}

static int fc_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool fc_parse_hex4(const char **p, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int d = fc_hex_val((*p)[i]);
        if (d < 0) return false;
        v = (v << 4) | (uint32_t)d;
    }
    *p += 4;
    *out = v;
    return true;
}

static void fc_append_utf8(fc_buf *b, uint32_t cp) {
    if (cp <= 0x7Fu) {
        fc_buf_append_char(b, (char)cp);
    } else if (cp <= 0x7FFu) {
        fc_buf_append_char(b, (char)(0xC0u | (cp >> 6)));
        fc_buf_append_char(b, (char)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        fc_buf_append_char(b, (char)(0xE0u | (cp >> 12)));
        fc_buf_append_char(b, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        fc_buf_append_char(b, (char)(0x80u | (cp & 0x3Fu)));
    } else {
        fc_buf_append_char(b, (char)(0xF0u | (cp >> 18)));
        fc_buf_append_char(b, (char)(0x80u | ((cp >> 12) & 0x3Fu)));
        fc_buf_append_char(b, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        fc_buf_append_char(b, (char)(0x80u | (cp & 0x3Fu)));
    }
}

static bool fc_parse_string(const char **p, char **out, size_t *out_len) {
    if (**p != '"') return false;
    (*p)++;
    fc_buf b;
    fc_buf_init(&b);
    while (**p) {
        unsigned char c = (unsigned char)**p;
        (*p)++;
        if (c == '"') {
            if (b.oom) {
                fc_buf_free(&b);
                return false;
            }
            if (!b.data) {
                b.data = fc_strdup_n("", 0);
                if (!b.data) return false;
            }
            *out = b.data;
            if (out_len) *out_len = b.len;
            return true;
        }
        if (c < 0x20u) {
            fc_buf_free(&b);
            return false;
        }
        if (c != '\\') {
            fc_buf_append_char(&b, (char)c);
            continue;
        }
        char esc = **p;
        if (!esc) {
            fc_buf_free(&b);
            return false;
        }
        (*p)++;
        switch (esc) {
            case '"': fc_buf_append_char(&b, '"'); break;
            case '\\': fc_buf_append_char(&b, '\\'); break;
            case '/': fc_buf_append_char(&b, '/'); break;
            case 'b': fc_buf_append_char(&b, '\b'); break;
            case 'f': fc_buf_append_char(&b, '\f'); break;
            case 'n': fc_buf_append_char(&b, '\n'); break;
            case 'r': fc_buf_append_char(&b, '\r'); break;
            case 't': fc_buf_append_char(&b, '\t'); break;
            case 'u': {
                uint32_t u1 = 0;
                if (!fc_parse_hex4(p, &u1)) {
                    fc_buf_free(&b);
                    return false;
                }
                if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                    if ((*p)[0] != '\\' || (*p)[1] != 'u') {
                        fc_buf_free(&b);
                        return false;
                    }
                    *p += 2;
                    uint32_t u2 = 0;
                    if (!fc_parse_hex4(p, &u2) || u2 < 0xDC00u || u2 > 0xDFFFu) {
                        fc_buf_free(&b);
                        return false;
                    }
                    uint32_t cp = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                    fc_append_utf8(&b, cp);
                } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                    fc_buf_free(&b);
                    return false;
                } else {
                    fc_append_utf8(&b, u1);
                }
                break;
            }
            default:
                fc_buf_free(&b);
                return false;
        }
    }
    fc_buf_free(&b);
    return false;
}

static bool fc_parse_i64(const char **p, int64_t *out) {
    const char *start = *p;
    bool neg = false;
    if (**p == '-') {
        neg = true;
        (*p)++;
    }
    if (!isdigit((unsigned char)**p)) {
        *p = start;
        return false;
    }
    uint64_t acc = 0;
    while (isdigit((unsigned char)**p)) {
        uint64_t d = (uint64_t)(**p - '0');
        if (acc > (UINT64_MAX - d) / 10u) {
            *p = start;
            return false;
        }
        acc = acc * 10u + d;
        (*p)++;
    }
    if (**p == '.' || **p == 'e' || **p == 'E') {
        *p = start;
        return false;
    }
    if (neg) {
        if (acc > (uint64_t)INT64_MAX + 1u) {
            *p = start;
            return false;
        }
        *out = (acc == (uint64_t)INT64_MAX + 1u) ? INT64_MIN : -(int64_t)acc;
    } else {
        if (acc > (uint64_t)INT64_MAX) {
            *p = start;
            return false;
        }
        *out = (int64_t)acc;
    }
    return true;
}

static bool fc_jobj_push(fc_jobj *obj, fc_jfield field) {
    if (obj->count == obj->cap) {
        size_t ncap = obj->cap ? obj->cap * 2u : 16u;
        fc_jfield *p = (fc_jfield *)realloc(obj->items, ncap * sizeof(fc_jfield));
        if (!p) return false;
        obj->items = p;
        obj->cap = ncap;
    }
    obj->items[obj->count++] = field;
    return true;
}

static bool fc_parse_flat_object(const char *json, fc_jobj *obj) {
    memset(obj, 0, sizeof(*obj));
    if (!json) return false;
    const char *p = json;
    fc_skip_ws(&p);
    if (*p != '{') return false;
    p++;
    fc_skip_ws(&p);
    if (*p == '}') {
        p++;
        fc_skip_ws(&p);
        return *p == '\0';
    }
    for (;;) {
        fc_skip_ws(&p);
        char *key = NULL;
        size_t klen = 0;
        if (!fc_parse_string(&p, &key, &klen)) {
            fc_jobj_free(obj);
            return false;
        }
        fc_skip_ws(&p);
        if (*p != ':') {
            free(key);
            fc_jobj_free(obj);
            return false;
        }
        p++;
        fc_skip_ws(&p);
        fc_jfield f;
        memset(&f, 0, sizeof(f));
        f.key = key;
        if (*p == '"') {
            f.type = FC_JT_STR;
            if (!fc_parse_string(&p, &f.sval, &f.slen)) {
                free(key);
                fc_jobj_free(obj);
                return false;
            }
        } else if (strncmp(p, "true", 4) == 0) {
            f.type = FC_JT_BOOL;
            f.bval = true;
            p += 4;
        } else if (strncmp(p, "false", 5) == 0) {
            f.type = FC_JT_BOOL;
            f.bval = false;
            p += 5;
        } else if (strncmp(p, "null", 4) == 0) {
            f.type = FC_JT_NULL;
            p += 4;
        } else if (*p == '-' || isdigit((unsigned char)*p)) {
            f.type = FC_JT_INT;
            if (!fc_parse_i64(&p, &f.ival)) {
                free(key);
                fc_jobj_free(obj);
                return false;
            }
        } else {
            free(key);
            fc_jobj_free(obj);
            return false;
        }
        if (!fc_jobj_push(obj, f)) {
            free(f.key);
            free(f.sval);
            fc_jobj_free(obj);
            return false;
        }
        fc_skip_ws(&p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            p++;
            fc_skip_ws(&p);
            if (*p != '\0') {
                fc_jobj_free(obj);
                return false;
            }
            return true;
        }
        fc_jobj_free(obj);
        return false;
    }
}

static const fc_jfield *fc_jobj_get(const fc_jobj *obj, const char *key) {
    const fc_jfield *found = NULL;
    for (size_t i = 0; i < obj->count; i++) {
        if (strcmp(obj->items[i].key, key) == 0) found = &obj->items[i];
    }
    return found;
}

static bool fc_get_str(const fc_jobj *obj, const char *key, const char **out, size_t *out_len) {
    const fc_jfield *f = fc_jobj_get(obj, key);
    if (!f || f->type != FC_JT_STR || !f->sval) return false;
    *out = f->sval;
    if (out_len) *out_len = f->slen;
    return true;
}

static bool fc_get_i64(const fc_jobj *obj, const char *key, int64_t *out) {
    const fc_jfield *f = fc_jobj_get(obj, key);
    if (!f || f->type != FC_JT_INT) return false;
    *out = f->ival;
    return true;
}

static bool fc_get_bool(const fc_jobj *obj, const char *key, bool *out) {
    const fc_jfield *f = fc_jobj_get(obj, key);
    if (!f || f->type != FC_JT_BOOL) return false;
    *out = f->bval;
    return true;
}

/* ============================================================================
 * Key Hashing & Cache Data Structures
 * ============================================================================ */

typedef struct {
    const char *topic;
    size_t topic_len;
    const char *projection;
    size_t projection_len;
    const char *epoch;
    size_t epoch_len;
    int64_t after_revision;
    int64_t limit;
    uint64_t hash, generation;
} fc_key_view;

static uint64_t fc_hash_key(const fc_key_view *k) {
    uint64_t h = 14695981039346656037ULL ^ k->generation;
    const unsigned char *p = NULL;
    p = (const unsigned char *)k->topic;
    for (size_t i = 0; i < k->topic_len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    h ^= 0xFFu;
    h *= 1099511628211ULL;
    p = (const unsigned char *)k->projection;
    for (size_t i = 0; i < k->projection_len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    h ^= 0xFEu;
    h *= 1099511628211ULL;
    p = (const unsigned char *)k->epoch;
    for (size_t i = 0; i < k->epoch_len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    uint64_t urev = (uint64_t)k->after_revision;
    uint64_t ulim = (uint64_t)k->limit;
    for (int i = 0; i < 8; i++) {
        h ^= (urev >> (i * 8)) & 0xFFu;
        h *= 1099511628211ULL;
    }
    for (int i = 0; i < 8; i++) {
        h ^= (ulim >> (i * 8)) & 0xFFu;
        h *= 1099511628211ULL;
    }
    return h;
}

typedef struct fc_entry {
    struct fc_entry *hash_next;
    struct fc_entry *lru_prev;
    struct fc_entry *lru_next;

    uint64_t hash, generation;
    char *topic;
    size_t topic_len;
    char *projection;
    size_t projection_len;
    char *epoch;
    size_t epoch_len;
    int64_t after_revision;
    int64_t limit;

    uint64_t commit_gen;
    uint64_t invalidation_gen;
    int64_t next_revision;
    bool has_events;
    bool is_ok_status;
    bool has_more;

    /* Canonical raw payload fields packed in `blob` (JSON formatted on demand). */
    char *status;
    size_t status_len;
    char *event;
    size_t event_len;
    char *next_epoch;
    size_t next_epoch_len;
    char *data;
    size_t data_len;

    char *blob;
    size_t total_bytes;
} fc_entry;

typedef struct fc_inflight {
    struct fc_inflight *next;
    uint64_t hash, generation;
    char *topic;
    size_t topic_len;
    char *projection;
    size_t projection_len;
    char *epoch;
    size_t epoch_len;
    int64_t after_revision;
    int64_t limit;

    uint64_t ticket;
    uint64_t commit_gen;
    uint64_t invalidation_gen;
    bool done;
    uint32_t refs;
    uv_cond_t cond;
} fc_inflight;

static uv_once_t g_once = UV_ONCE_INIT;
static uv_mutex_t g_mu;
static bool g_ready = false;

static size_t g_max_entries = FC_DEFAULT_MAX_ENTRIES;
static size_t g_max_bytes = FC_DEFAULT_MAX_BYTES;
static size_t g_max_entry_bytes = FC_DEFAULT_MAX_ENTRY_BYTES;
static size_t g_max_inflight = FC_DEFAULT_MAX_INFLIGHT;
static uint64_t g_wait_ms = FC_DEFAULT_WAIT_MS;

static fc_entry *g_buckets[FC_BUCKETS];
static fc_entry *g_lru_head = NULL;
static fc_entry *g_lru_tail = NULL;
static size_t g_entry_count = 0;
static size_t g_total_bytes = 0;

static fc_inflight *g_inflight_head = NULL;
static size_t g_inflight_count = 0;
static uint64_t g_next_ticket = 1u;

static uint64_t g_commit_gen = 1u;
static uint64_t g_invalidation_gen = 1u;

/* Counters */
static uint64_t g_hits = 0;
static uint64_t g_fast_hits = 0;
static uint64_t g_misses = 0;
static uint64_t g_singleflight_waits = 0;
static uint64_t g_singleflight_hits = 0;
static uint64_t g_stores = 0;
static uint64_t g_stale_discards = 0;
static uint64_t g_evictions = 0;
static uint64_t g_invalidations = 0;
static uint64_t g_bypasses = 0;

static uint64_t fc_getenv_u64(const char *name, uint64_t defv, uint64_t minv, uint64_t maxv) {
    char buf[64];
    size_t sz = sizeof(buf);
    if (uv_os_getenv(name, buf, &sz) != 0 || buf[0] == '\0') return defv;
    char *end = NULL;
    unsigned long long v = strtoull(buf, &end, 10);
    if (!end || *end != '\0') return defv;
    if (v < minv) return minv;
    if (v > maxv) return maxv;
    return (uint64_t)v;
}

static void fc_init_once(void) {
    if (uv_mutex_init(&g_mu) != 0) abort();
    g_max_entries = (size_t)fc_getenv_u64(
        "ROC_WEB_FEED_CACHE_MAX_ENTRIES", FC_DEFAULT_MAX_ENTRIES, FC_MIN_MAX_ENTRIES, FC_MAX_MAX_ENTRIES);
    g_max_bytes = (size_t)fc_getenv_u64(
        "ROC_WEB_FEED_CACHE_MAX_BYTES", FC_DEFAULT_MAX_BYTES, FC_MIN_MAX_BYTES, FC_MAX_MAX_BYTES);
    g_max_entry_bytes = (size_t)fc_getenv_u64(
        "ROC_WEB_FEED_CACHE_MAX_ENTRY_BYTES", FC_DEFAULT_MAX_ENTRY_BYTES, FC_MIN_MAX_ENTRY_BYTES, FC_MAX_MAX_ENTRY_BYTES);
    g_max_inflight = (size_t)fc_getenv_u64(
        "ROC_WEB_FEED_CACHE_MAX_INFLIGHT", FC_DEFAULT_MAX_INFLIGHT, FC_MIN_MAX_INFLIGHT, FC_MAX_MAX_INFLIGHT);
    g_wait_ms = fc_getenv_u64(
        "ROC_WEB_FEED_CACHE_WAIT_MS", FC_DEFAULT_WAIT_MS, FC_MIN_WAIT_MS, FC_MAX_WAIT_MS);
    g_ready = true;
}

static void fc_ensure_ready(void) {
    uv_once(&g_once, fc_init_once);
}

static bool fc_validate_key(const fc_key_view *k) {
    if (!k) return false;
    if (!k->topic || k->topic_len == 0 || k->topic_len > RF_FEED_MAX_TOPIC_LEN) return false;
    if (!k->projection || k->projection_len == 0 || k->projection_len > RF_FEED_MAX_PROJECTION_LEN) return false;
    if (k->epoch_len > RF_FEED_MAX_EPOCH_LEN || (k->epoch_len > 0 && !k->epoch)) return false;
    if (k->after_revision < 0) return false;
    if (k->limit < 1 || k->limit > RF_FEED_MAX_LIMIT) return false;
    if (memchr(k->topic, '\0', k->topic_len) != NULL) return false;
    if (memchr(k->projection, '\0', k->projection_len) != NULL) return false;
    if (k->epoch_len > 0 && memchr(k->epoch, '\0', k->epoch_len) != NULL) return false;
    return true;
}

static bool fc_entry_matches(const fc_entry *e, const fc_key_view *k) {
    return e->generation == k->generation && e->hash == k->hash &&
           e->after_revision == k->after_revision &&
           e->limit == k->limit &&
           e->topic_len == k->topic_len &&
           e->projection_len == k->projection_len &&
           e->epoch_len == k->epoch_len &&
           memcmp(e->topic, k->topic, k->topic_len) == 0 &&
           memcmp(e->projection, k->projection, k->projection_len) == 0 &&
           (k->epoch_len == 0 || memcmp(e->epoch, k->epoch, k->epoch_len) == 0);
}

static bool fc_inflight_matches(const fc_inflight *s, const fc_key_view *k) {
    return s->generation == k->generation && s->hash == k->hash &&
           s->after_revision == k->after_revision &&
           s->limit == k->limit &&
           s->topic_len == k->topic_len &&
           s->projection_len == k->projection_len &&
           s->epoch_len == k->epoch_len &&
           memcmp(s->topic, k->topic, k->topic_len) == 0 &&
           memcmp(s->projection, k->projection, k->projection_len) == 0 &&
           (k->epoch_len == 0 || memcmp(s->epoch, k->epoch, k->epoch_len) == 0);
}

static bool fc_add_size(size_t *acc, size_t add) {
    if (add > SIZE_MAX - *acc) return false;
    *acc += add;
    return true;
}

static fc_entry *fc_entry_alloc(const fc_key_view *k,
                                uint64_t commit_gen, uint64_t invalidation_gen,
                                const char *status, size_t status_len,
                                const char *event_name, size_t event_len,
                                const char *next_epoch, size_t next_epoch_len,
                                int64_t next_revision,
                                bool has_events, bool is_ok_status, bool has_more,
                                const char *data, size_t data_len,
                                size_t str_bytes, size_t entry_bytes) {
    fc_entry *e = (fc_entry *)calloc(1, sizeof(fc_entry));
    if (!e) return NULL;
    char *blob = (char *)malloc(str_bytes);
    if (!blob) {
        free(e);
        return NULL;
    }
    e->blob = blob;
    char *p = blob;

    e->topic = p;
    if (k->topic_len > 0) memcpy(p, k->topic, k->topic_len);
    p[k->topic_len] = '\0';
    p += k->topic_len + 1u;

    e->projection = p;
    if (k->projection_len > 0) memcpy(p, k->projection, k->projection_len);
    p[k->projection_len] = '\0';
    p += k->projection_len + 1u;

    e->epoch = p;
    if (k->epoch_len > 0) memcpy(p, k->epoch, k->epoch_len);
    p[k->epoch_len] = '\0';
    p += k->epoch_len + 1u;

    e->status = p;
    if (status_len > 0) memcpy(p, status, status_len);
    p[status_len] = '\0';
    p += status_len + 1u;

    e->event = p;
    if (event_len > 0) memcpy(p, event_name, event_len);
    p[event_len] = '\0';
    p += event_len + 1u;

    e->next_epoch = p;
    if (next_epoch_len > 0) memcpy(p, next_epoch, next_epoch_len);
    p[next_epoch_len] = '\0';
    p += next_epoch_len + 1u;

    e->data = p;
    if (data_len > 0) memcpy(p, data, data_len);
    p[data_len] = '\0';

    e->generation = k->generation;
    e->hash = k->hash;
    e->topic_len = k->topic_len;
    e->projection_len = k->projection_len;
    e->epoch_len = k->epoch_len;
    e->after_revision = k->after_revision;
    e->limit = k->limit;

    e->commit_gen = commit_gen;
    e->invalidation_gen = invalidation_gen;
    e->next_revision = next_revision;
    e->has_events = has_events;
    e->is_ok_status = is_ok_status;
    e->has_more = has_more;

    e->status_len = status_len;
    e->event_len = event_len;
    e->next_epoch_len = next_epoch_len;
    e->data_len = data_len;
    e->total_bytes = entry_bytes;
    return e;
}

static void fc_entry_free(fc_entry *e) {
    if (!e) return;
    free(e->blob);
    free(e);
}

static void fc_lru_remove_locked(fc_entry *e) {
    if (e->lru_prev) e->lru_prev->lru_next = e->lru_next;
    else g_lru_head = e->lru_next;
    if (e->lru_next) e->lru_next->lru_prev = e->lru_prev;
    else g_lru_tail = e->lru_prev;
    e->lru_prev = NULL;
    e->lru_next = NULL;
}

static void fc_lru_push_front_locked(fc_entry *e) {
    e->lru_prev = NULL;
    e->lru_next = g_lru_head;
    if (g_lru_head) g_lru_head->lru_prev = e;
    else g_lru_tail = e;
    g_lru_head = e;
}

static void fc_hash_remove_locked(fc_entry *e) {
    size_t idx = (size_t)(e->hash & FC_BUCKET_MASK);
    fc_entry **pp = &g_buckets[idx];
    while (*pp) {
        if (*pp == e) {
            *pp = e->hash_next;
            e->hash_next = NULL;
            return;
        }
        pp = &(*pp)->hash_next;
    }
}

static void fc_delete_entry_locked(fc_entry *e, bool count_eviction) {
    fc_hash_remove_locked(e);
    fc_lru_remove_locked(e);
    if (g_entry_count > 0) g_entry_count--;
    if (g_total_bytes >= e->total_bytes) g_total_bytes -= e->total_bytes;
    else g_total_bytes = 0;
    if (count_eviction) g_evictions++;
    fc_entry_free(e);
}

static fc_entry *fc_find_entry_locked(const fc_key_view *k) {
    size_t idx = (size_t)(k->hash & FC_BUCKET_MASK);
    for (fc_entry *e = g_buckets[idx]; e != NULL; e = e->hash_next) {
        if (fc_entry_matches(e, k)) return e;
    }
    return NULL;
}

static bool fc_entry_valid_locked(const fc_entry *e) {
    if (e->invalidation_gen != g_invalidation_gen) return false;
    if (e->is_ok_status && e->has_events) {
        /* Immutable append-only durable event range remains valid across
         * subsequent commits; effective has_more becomes true if commit_gen advanced. */
        return true;
    }
    /* Empty waits, gaps, and resets are only valid for the exact commit_gen. */
    return e->commit_gen == g_commit_gen;
}

static char *fc_format_hit_locked(const fc_entry *e) {
    bool eff_has_more = e->has_more || (e->commit_gen < g_commit_gen);
    fc_buf b;
    fc_buf_init(&b);
    size_t hint = 160u;
    if (fc_add_size(&hint, e->status_len) &&
        fc_add_size(&hint, e->event_len) &&
        fc_add_size(&hint, e->next_epoch_len) &&
        fc_add_size(&hint, e->data_len)) {
        (void)fc_buf_reserve(&b, hint);
    }
    fc_buf_append_cstr(&b, eff_has_more
                               ? "{\"ok\":{\"hit\":true,\"has_more\":true"
                               : "{\"ok\":{\"hit\":true,\"has_more\":false");
    fc_buf_append_cstr(&b, ",\"status\":");
    fc_buf_append_json_str(&b, e->status, e->status_len);
    fc_buf_append_cstr(&b, ",\"event\":");
    fc_buf_append_json_str(&b, e->event, e->event_len);
    fc_buf_append_cstr(&b, ",\"next_epoch\":");
    fc_buf_append_json_str(&b, e->next_epoch, e->next_epoch_len);
    fc_buf_append_cstr(&b, ",\"next_revision\":");
    fc_buf_append_i64(&b, e->next_revision);
    fc_buf_append_cstr(&b, ",\"has_events\":");
    fc_buf_append_cstr(&b, e->has_events ? "true" : "false");
    fc_buf_append_cstr(&b, ",\"data\":");
    fc_buf_append_json_str(&b, e->data, e->data_len);
    fc_buf_append_cstr(&b, "}}");
    if (b.oom || !b.data) {
        fc_buf_free(&b);
        return NULL;
    }
    return b.data;
}

static void fc_inflight_unref_locked(fc_inflight *s) {
    if (!s) return;
    if (s->refs > 0) s->refs--;
    if (s->refs == 0) {
        uv_cond_destroy(&s->cond);
        free(s->topic);
        free(s->projection);
        free(s->epoch);
        free(s);
    }
}

static fc_inflight *fc_find_inflight_locked(const fc_key_view *k) {
    for (fc_inflight *s = g_inflight_head; s != NULL; s = s->next) {
        if (fc_inflight_matches(s, k)) return s;
    }
    return NULL;
}

static fc_inflight *fc_unlink_inflight_by_ticket_locked(uint64_t ticket, uint64_t generation) {
    fc_inflight **pp = &g_inflight_head;
    while (*pp) {
        if ((*pp)->ticket == ticket && (*pp)->generation == generation) {
            fc_inflight *s = *pp;
            *pp = s->next;
            s->next = NULL;
            if (g_inflight_count > 0) g_inflight_count--;
            return s;
        }
        pp = &(*pp)->next;
    }
    return NULL;
}

static void fc_evict_all_locked(void) {
    while (g_lru_head) {
        fc_delete_entry_locked(g_lru_head, false);
    }
    /* Wake all in-flight followers so nobody waits on a pre-invalidation leader. */
    while (g_inflight_head) {
        fc_inflight *s = g_inflight_head;
        g_inflight_head = s->next;
        s->next = NULL;
        if (g_inflight_count > 0) g_inflight_count--;
        s->done = true;
        uv_cond_broadcast(&s->cond);
        fc_inflight_unref_locked(s);
    }
}

static char *fc_format_miss(uint64_t ticket, uint64_t commit_gen, uint64_t inv_gen) {
    fc_buf b;
    fc_buf_init(&b);
    fc_buf_append_cstr(&b, "{\"ok\":{\"hit\":false,\"ticket\":");
    fc_buf_append_u64(&b, ticket);
    fc_buf_append_cstr(&b, ",\"commit_gen\":");
    fc_buf_append_u64(&b, commit_gen);
    fc_buf_append_cstr(&b, ",\"invalidation_gen\":");
    fc_buf_append_u64(&b, inv_gen);
    fc_buf_append_cstr(&b, "}}");
    if (b.oom || !b.data) {
        fc_buf_free(&b);
        return NULL;
    }
    return b.data;
}

/* ============================================================================
 * Operation Handlers
 * ============================================================================ */

static bool fc_extract_key(const fc_jobj *obj, fc_key_view *k, uint64_t generation) {
    memset(k, 0, sizeof(*k));
    if (!fc_get_str(obj, "topic", &k->topic, &k->topic_len)) return false;
    if (!fc_get_str(obj, "projection", &k->projection, &k->projection_len)) return false;
    if (!fc_get_str(obj, "epoch", &k->epoch, &k->epoch_len)) return false;
    if (!fc_get_i64(obj, "after_revision", &k->after_revision)) return false;
    if (!fc_get_i64(obj, "limit", &k->limit)) return false;
    k->generation = generation;
    if (!fc_validate_key(k)) return false;
    k->hash = fc_hash_key(k);
    return true;
}

static char *fc_op_lookup(const fc_jobj *obj, uint64_t generation) {
    fc_key_view k;
    if (!fc_extract_key(obj, &k, generation)) {
        return fc_make_error("invalid_argument: feed.lookup requires topic, projection, epoch, after_revision>=0, limit>=1");
    }

    uv_mutex_lock(&g_mu);

    fc_entry *e = fc_find_entry_locked(&k);
    if (e) {
        if (fc_entry_valid_locked(e)) {
            if (e != g_lru_head) {
                fc_lru_remove_locked(e);
                fc_lru_push_front_locked(e);
            }
            g_hits++;
            char *reply = fc_format_hit_locked(e);
            uv_mutex_unlock(&g_mu);
            return reply;
        }
        fc_delete_entry_locked(e, false);
    }

    /* Check for an existing single-flight leader for this exact key. */
    fc_inflight *slot = fc_find_inflight_locked(&k);
    if (slot) {
        slot->refs++;
        g_singleflight_waits++;
        uint64_t deadline = uv_hrtime() + g_wait_ms * 1000000ULL;
        while (!slot->done) {
            uint64_t now = uv_hrtime();
            if (now >= deadline) break;
            uv_cond_timedwait(&slot->cond, &g_mu, deadline - now);
        }
        fc_inflight_unref_locked(slot);

        /* Re-check cache after leader finished. */
        e = fc_find_entry_locked(&k);
        if (e && fc_entry_valid_locked(e)) {
            if (e != g_lru_head) {
                fc_lru_remove_locked(e);
                fc_lru_push_front_locked(e);
            }
            g_hits++;
            g_singleflight_hits++;
            char *reply = fc_format_hit_locked(e);
            uv_mutex_unlock(&g_mu);
            return reply;
        }
        if (e) {
            fc_delete_entry_locked(e, false);
        }
        /* Leader failed, bypassed, or timed out: let this caller fall back directly. */
        g_misses++;
        uint64_t cg = g_commit_gen;
        uint64_t ig = g_invalidation_gen;
        uv_mutex_unlock(&g_mu);
        return fc_format_miss(0u, cg, ig);
    }

    g_misses++;
    uint64_t cg = g_commit_gen;
    uint64_t ig = g_invalidation_gen;
    uint64_t ticket = 0u;

    if (g_inflight_count < g_max_inflight) {
        fc_inflight *ns = (fc_inflight *)calloc(1, sizeof(fc_inflight));
        if (ns && uv_cond_init(&ns->cond) == 0) {
            ns->topic = fc_strdup_n(k.topic, k.topic_len);
            ns->projection = fc_strdup_n(k.projection, k.projection_len);
            ns->epoch = fc_strdup_n(k.epoch, k.epoch_len);
            if (ns->topic && ns->projection && ns->epoch) {
                ns->generation = k.generation; ns->hash = k.hash;
                ns->topic_len = k.topic_len;
                ns->projection_len = k.projection_len;
                ns->epoch_len = k.epoch_len;
                ns->after_revision = k.after_revision;
                ns->limit = k.limit;
                ns->ticket = g_next_ticket++;
                if (g_next_ticket == 0u) g_next_ticket = 1u;
                ns->commit_gen = cg;
                ns->invalidation_gen = ig;
                ns->done = false;
                ns->refs = 1u;
                ns->next = g_inflight_head;
                g_inflight_head = ns;
                g_inflight_count++;
                ticket = ns->ticket;
            } else {
                uv_cond_destroy(&ns->cond);
                free(ns->topic);
                free(ns->projection);
                free(ns->epoch);
                free(ns);
            }
        } else {
            free(ns);
        }
    } else {
        g_bypasses++;
    }

    uv_mutex_unlock(&g_mu);
    return fc_format_miss(ticket, cg, ig);
}

static char *fc_op_store(const fc_jobj *obj, uint64_t generation) {
    fc_key_view k;
    if (!fc_extract_key(obj, &k, generation)) {
        return fc_make_error("invalid_argument: feed.store requires key fields");
    }
    int64_t ticket_i64 = 0, cg_i64 = 0, ig_i64 = 0, next_rev = 0;
    const char *status = NULL, *event_name = NULL, *next_epoch = NULL, *data = NULL;
    size_t status_len = 0, event_len = 0, next_epoch_len = 0, data_len = 0;
    bool has_events = false, has_more = false;

    if (!fc_get_i64(obj, "ticket", &ticket_i64) || ticket_i64 < 0 ||
        !fc_get_i64(obj, "commit_gen", &cg_i64) || cg_i64 < 0 ||
        !fc_get_i64(obj, "invalidation_gen", &ig_i64) || ig_i64 < 0 ||
        !fc_get_str(obj, "status", &status, &status_len) || status_len == 0 ||
        !fc_get_str(obj, "event", &event_name, &event_len) ||
        !fc_get_str(obj, "next_epoch", &next_epoch, &next_epoch_len) ||
        !fc_get_i64(obj, "next_revision", &next_rev) || next_rev < 0 ||
        !fc_get_bool(obj, "has_events", &has_events) ||
        !fc_get_bool(obj, "has_more", &has_more) ||
        !fc_get_str(obj, "data", &data, &data_len)) {
        return fc_make_error("invalid_argument: feed.store missing required fields");
    }

    uint64_t ticket = (uint64_t)ticket_i64;
    uint64_t store_cg = (uint64_t)cg_i64;
    uint64_t store_ig = (uint64_t)ig_i64;
    bool is_ok = (status_len == 2u && memcmp(status, "ok", 2u) == 0);

    /* Compute exact canonical entry size and pack outside the cache mutex. */
    size_t str_bytes = 7u; /* NUL terminators for the 7 stored strings */
    size_t entry_bytes = sizeof(fc_entry);
    bool size_ok = fc_add_size(&str_bytes, k.topic_len) &&
                   fc_add_size(&str_bytes, k.projection_len) &&
                   fc_add_size(&str_bytes, k.epoch_len) &&
                   fc_add_size(&str_bytes, status_len) &&
                   fc_add_size(&str_bytes, event_len) &&
                   fc_add_size(&str_bytes, next_epoch_len) &&
                   fc_add_size(&str_bytes, data_len) &&
                   fc_add_size(&entry_bytes, str_bytes);

    bool oversized = !size_ok || entry_bytes > g_max_entry_bytes || entry_bytes > g_max_bytes;
    fc_entry *ne = NULL;
    if (!oversized) {
        ne = fc_entry_alloc(&k, store_cg, store_ig,
                            status, status_len,
                            event_name, event_len,
                            next_epoch, next_epoch_len,
                            next_rev,
                            has_events, is_ok, has_more,
                            data, data_len,
                            str_bytes, entry_bytes);
        if (!ne) {
            if (ticket != 0u) {
                uv_mutex_lock(&g_mu);
                fc_inflight *s = fc_unlink_inflight_by_ticket_locked(ticket, generation);
                if (s) {
                    s->done = true;
                    uv_cond_broadcast(&s->cond);
                    fc_inflight_unref_locked(s);
                }
                uv_mutex_unlock(&g_mu);
            }
            return fc_make_error("out of memory storing cache entry");
        }
    }

    uv_mutex_lock(&g_mu);

    bool stored = false;
    bool stale = (store_ig != g_invalidation_gen) ||
                 ((!is_ok || !has_events) && store_cg != g_commit_gen);

    if (stale) {
        g_stale_discards++;
        fc_entry_free(ne);
    } else if (oversized) {
        g_bypasses++;
    } else {
        fc_entry *existing = fc_find_entry_locked(&k);
        if (existing) {
            fc_delete_entry_locked(existing, false);
        }
        while (g_lru_tail &&
               (g_entry_count >= g_max_entries || g_total_bytes + entry_bytes > g_max_bytes)) {
            fc_delete_entry_locked(g_lru_tail, true);
        }
        if (g_entry_count < g_max_entries && g_total_bytes + entry_bytes <= g_max_bytes) {
            size_t idx = (size_t)(ne->hash & FC_BUCKET_MASK);
            ne->hash_next = g_buckets[idx];
            g_buckets[idx] = ne;
            fc_lru_push_front_locked(ne);
            g_entry_count++;
            g_total_bytes += entry_bytes;
            g_stores++;
            stored = true;
            ne = NULL;
        }
        fc_entry_free(ne);
    }

    if (ticket != 0u) {
        fc_inflight *s = fc_unlink_inflight_by_ticket_locked(ticket, generation);
        if (s) {
            s->done = true;
            uv_cond_broadcast(&s->cond);
            fc_inflight_unref_locked(s);
        }
    }

    uv_mutex_unlock(&g_mu);

    const char *resp = stored ? "{\"ok\":{\"stored\":true}}" : "{\"ok\":{\"stored\":false}}";
    return fc_strdup_n(resp, strlen(resp));
}

static char *fc_op_cancel(const fc_jobj *obj, uint64_t generation) {
    int64_t ticket_i64 = 0;
    if (!fc_get_i64(obj, "ticket", &ticket_i64) || ticket_i64 < 0) {
        return fc_make_error("invalid_argument: feed.cancel requires non-negative integer ticket");
    }
    uint64_t ticket = (uint64_t)ticket_i64;
    if (ticket != 0u) {
        uv_mutex_lock(&g_mu);
        fc_inflight *s = fc_unlink_inflight_by_ticket_locked(ticket, generation);
        if (s) {
            s->done = true;
            uv_cond_broadcast(&s->cond);
            fc_inflight_unref_locked(s);
        }
        uv_mutex_unlock(&g_mu);
    }
    const char *resp = "{\"ok\":{\"canceled\":true}}";
    return fc_strdup_n(resp, strlen(resp));
}

static char *fc_op_stats(void) {
    uv_mutex_lock(&g_mu);
    uint64_t hits = g_hits;
    uint64_t fast_hits = g_fast_hits;
    uint64_t misses = g_misses;
    uint64_t sf_waits = g_singleflight_waits;
    uint64_t sf_hits = g_singleflight_hits;
    uint64_t stores = g_stores;
    uint64_t stale_discards = g_stale_discards;
    uint64_t evictions = g_evictions;
    uint64_t invalidations = g_invalidations;
    uint64_t bypasses = g_bypasses;
    size_t entries = g_entry_count;
    size_t bytes = g_total_bytes;
    size_t max_entries = g_max_entries;
    size_t max_bytes = g_max_bytes;
    size_t inflight = g_inflight_count;
    uint64_t cg = g_commit_gen;
    uint64_t ig = g_invalidation_gen;
    uv_mutex_unlock(&g_mu);

    fc_buf b;
    fc_buf_init(&b);
    fc_buf_append_cstr(&b, "{\"ok\":{\"hits\":");
    fc_buf_append_u64(&b, hits);
    fc_buf_append_cstr(&b, ",\"fast_hits\":");
    fc_buf_append_u64(&b, fast_hits);
    fc_buf_append_cstr(&b, ",\"misses\":");
    fc_buf_append_u64(&b, misses);
    fc_buf_append_cstr(&b, ",\"singleflight_waits\":");
    fc_buf_append_u64(&b, sf_waits);
    fc_buf_append_cstr(&b, ",\"singleflight_hits\":");
    fc_buf_append_u64(&b, sf_hits);
    fc_buf_append_cstr(&b, ",\"stores\":");
    fc_buf_append_u64(&b, stores);
    fc_buf_append_cstr(&b, ",\"stale_discards\":");
    fc_buf_append_u64(&b, stale_discards);
    fc_buf_append_cstr(&b, ",\"evictions\":");
    fc_buf_append_u64(&b, evictions);
    fc_buf_append_cstr(&b, ",\"invalidations\":");
    fc_buf_append_u64(&b, invalidations);
    fc_buf_append_cstr(&b, ",\"bypasses\":");
    fc_buf_append_u64(&b, bypasses);
    fc_buf_append_cstr(&b, ",\"entries\":");
    fc_buf_append_u64(&b, (uint64_t)entries);
    fc_buf_append_cstr(&b, ",\"bytes\":");
    fc_buf_append_u64(&b, (uint64_t)bytes);
    fc_buf_append_cstr(&b, ",\"max_entries\":");
    fc_buf_append_u64(&b, (uint64_t)max_entries);
    fc_buf_append_cstr(&b, ",\"max_bytes\":");
    fc_buf_append_u64(&b, (uint64_t)max_bytes);
    fc_buf_append_cstr(&b, ",\"inflight\":");
    fc_buf_append_u64(&b, (uint64_t)inflight);
    fc_buf_append_cstr(&b, ",\"commit_gen\":");
    fc_buf_append_u64(&b, cg);
    fc_buf_append_cstr(&b, ",\"invalidation_gen\":");
    fc_buf_append_u64(&b, ig);
    fc_buf_append_cstr(&b, "}}");
    if (b.oom || !b.data) {
        fc_buf_free(&b);
        return NULL;
    }
    return b.data;
}

/* ============================================================================
 * Public C API
 * ============================================================================ */

int rf_feed_hit_scoped(uint64_t generation,
                       const char *topic, size_t topic_len,
                       const char *projection, size_t projection_len,
                       const char *epoch, size_t epoch_len,
                       int64_t after_revision,
                       int64_t limit,
                       rf_feed_hit_copy_fn copy_fn,
                       void *copy_ctx) {
    if (!copy_fn) return 0;

    fc_key_view k;
    k.topic = topic;
    k.topic_len = topic_len;
    k.projection = projection;
    k.projection_len = projection_len;
    k.epoch = epoch;
    k.epoch_len = epoch_len;
    k.after_revision = after_revision;
    k.limit = limit;
    k.generation = generation;
    if (!fc_validate_key(&k)) return 0;
    k.hash = fc_hash_key(&k);

    fc_ensure_ready();
    uv_mutex_lock(&g_mu);

    fc_entry *e = fc_find_entry_locked(&k);
    if (!e) {
        uv_mutex_unlock(&g_mu);
        return 0;
    }
    if (!fc_entry_valid_locked(e)) {
        fc_delete_entry_locked(e, false);
        uv_mutex_unlock(&g_mu);
        return 0;
    }

    rf_feed_hit_view view;
    view.status = e->status;
    view.status_len = e->status_len;
    view.event = e->event;
    view.event_len = e->event_len;
    view.next_epoch = e->next_epoch;
    view.next_epoch_len = e->next_epoch_len;
    view.data = e->data;
    view.data_len = e->data_len;
    view.next_revision = e->next_revision;
    view.has_events = e->has_events ? 1u : 0u;
    view.has_more = (e->has_more || (e->commit_gen < g_commit_gen)) ? 1u : 0u;

    int copied = copy_fn(&view, copy_ctx);
    if (copied != 0) {
        if (e != g_lru_head) {
            fc_lru_remove_locked(e);
            fc_lru_push_front_locked(e);
        }
        g_hits++;
        g_fast_hits++;
    }

    uv_mutex_unlock(&g_mu);
    return copied != 0 ? 1 : 0;
}

char *rf_feed_call(const char *operation, const char *json) {
    return rf_feed_call_scoped(0, operation, json);
}

char *rf_feed_call_scoped(uint64_t generation, const char *operation, const char *json) {
    fc_ensure_ready();
    if (!operation || strncmp(operation, "feed.", 5) != 0) {
        return fc_make_error("unsupported_operation: unknown feed operation");
    }
    if (strcmp(operation, "feed.stats") == 0) {
        return fc_op_stats();
    }
    if (strcmp(operation, "feed.invalidate") == 0) {
        rf_feed_invalidate();
        const char *resp = "{\"ok\":{\"invalidated\":true}}";
        return fc_strdup_n(resp, strlen(resp));
    }

    fc_jobj obj;
    if (!fc_parse_flat_object(json ? json : "{}", &obj)) {
        return fc_make_error("invalid_argument: feed payload must be a flat JSON object");
    }

    char *res = NULL;
    if (strcmp(operation, "feed.lookup") == 0) {
        res = fc_op_lookup(&obj, generation);
    } else if (strcmp(operation, "feed.store") == 0) {
        res = fc_op_store(&obj, generation);
    } else if (strcmp(operation, "feed.cancel") == 0) {
        res = fc_op_cancel(&obj, generation);
    } else {
        res = fc_make_error("unsupported_operation: unknown feed operation");
    }

    fc_jobj_free(&obj);
    return res;
}

void rf_feed_free(char *ptr) {
    free(ptr);
}

void rf_feed_on_commit(void) {
    fc_ensure_ready();
    uv_mutex_lock(&g_mu);
    g_commit_gen++;
    uv_mutex_unlock(&g_mu);
}

void rf_feed_invalidate(void) {
    fc_ensure_ready();
    uv_mutex_lock(&g_mu);
    g_invalidation_gen++;
    g_commit_gen++;
    g_invalidations++;
    fc_evict_all_locked();
    uv_mutex_unlock(&g_mu);
}

void rf_feed_shutdown(void) {
    if (!g_ready) return;
    uv_mutex_lock(&g_mu);
    fc_evict_all_locked();
    g_hits = 0;
    g_fast_hits = 0;
    g_misses = 0;
    g_singleflight_waits = 0;
    g_singleflight_hits = 0;
    g_stores = 0;
    g_stale_discards = 0;
    g_evictions = 0;
    g_invalidations = 0;
    g_bypasses = 0;
    uv_mutex_unlock(&g_mu);
}
