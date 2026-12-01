/*
 * Bounded direct incremental inbound request body streaming (ROC_WEB_STREAM_PATH).
 *
 * Cross-platform ISO C11 implementation using libuv synchronization and CSPRNG
 * (works identically on macOS, Linux glibc/musl, and Windows MSVC).
 *
 * Lock ordering invariant (strict, zero inversions):
 *   mgr->mu may be acquired before st->mu, NEVER st->mu before mgr->mu.
 */

#include "inbound.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#define RFI_MAX_PATH_LEN 1024u

struct rf_inbound_stream {
    struct rf_inbound_stream *prev;
    struct rf_inbound_stream *next;
    rf_inbound_manager *mgr;

    char token[RF_INBOUND_TOKEN_LEN + 1u];

    /* Protected by mgr->mu: refcount, linked state, token visibility. */
    uint32_t refs;
    bool linked;
    bool revoked;

    /* Protected by st->mu: circular byte ring, reader/writer state, wake callback. */
    uv_mutex_t mu;
    uv_cond_t cond;

    uint8_t *ring;
    size_t ring_cap;
    size_t head;
    size_t tail;
    size_t count;

    uint64_t max_body_bytes;
    uint64_t default_timeout_ms;
    uint64_t total_in;
    uint64_t total_read;
    uint64_t received_at_least;
    size_t credit_pending;

    bool eof;
    bool transport_detached;
    bool handler_done;
    bool reader_closed;
    bool counted_terminal;

    rf_inbound_status error_status;
    char error_detail[192];

    rf_inbound_credit_cb wake_cb;
    void *wake_ctx;
};

struct rf_inbound_manager {
    char stream_path[RFI_MAX_PATH_LEN];
    uint64_t max_body_bytes;
    size_t max_streams;
    uint64_t default_timeout_ms;

    uv_mutex_t mu;
    rf_inbound_stream *streams_head;
    size_t active_streams;

    uint64_t total_admitted;
    uint64_t total_completed;
    uint64_t total_canceled;
    uint64_t total_timed_out;
    uint64_t total_early_closed;
    uint64_t total_rejected;
    uint64_t total_bytes_in;
    uint64_t total_bytes_read;
};

/* ---- Helpers ---- */

static void rfi_set_err(char *err, size_t cap, const char *msg) {
    if (!err || cap == 0) {
        return;
    }
    if (!msg) {
        err[0] = '\0';
        return;
    }
    size_t n = strlen(msg);
    if (n >= cap) {
        n = cap - 1u;
    }
    memcpy(err, msg, n);
    err[n] = '\0';
}

static bool rfi_slice_eq_ci_cstr(rf_slice s, const char *lit) {
    size_t n = strlen(lit);
    if (s.len != n || (!s.ptr && n > 0)) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)s.ptr[i]) != tolower((unsigned char)lit[i])) {
            return false;
        }
    }
    return true;
}

static bool rfi_ct_eq(const char *a, const char *b, size_t len) {
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static bool rfi_is_valid_token(const char *tok) {
    if (!tok) {
        return false;
    }
    for (size_t i = 0; i < RF_INBOUND_TOKEN_LEN; i++) {
        char c = tok[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return tok[RF_INBOUND_TOKEN_LEN] == '\0';
}

static bool rfi_random_token(char out[RF_INBOUND_TOKEN_LEN + 1u]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t raw[RF_INBOUND_TOKEN_LEN / 2u];
    if (uv_random(NULL, NULL, raw, sizeof(raw), 0, NULL) != 0) {
        return false;
    }
    for (size_t i = 0; i < sizeof(raw); i++) {
        out[i * 2u] = hex[(raw[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = hex[raw[i] & 0x0Fu];
    }
    out[RF_INBOUND_TOKEN_LEN] = '\0';
    return true;
}

static bool rfi_validate_stream_path(const char *path) {
    if (!path || !path[0]) {
        return false;
    }
    size_t len = strlen(path);
    if (len >= RFI_MAX_PATH_LEN || path[0] != '/') {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c <= 0x20u || c == 0x7Fu || c == '?' || c == '#' || c == '\\') {
            return false;
        }
    }
    const char *p = path + 1;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t slen = slash ? (size_t)(slash - p) : strlen(p);
        if ((slen == 1u && p[0] == '.') || (slen == 2u && p[0] == '.' && p[1] == '.')) {
            return false;
        }
        if (!slash) {
            break;
        }
        p = slash + 1;
    }
    return true;
}

static uint64_t rfi_env_u64(const char *name, uint64_t def_val) {
    const char *raw = getenv(name);
    if (!raw || !raw[0]) {
        return def_val;
    }
    uint64_t v = 0;
    for (const char *p = raw; *p; p++) {
        if (*p < '0' || *p > '9') {
            return def_val;
        }
        uint64_t d = (uint64_t)(*p - '0');
        if (v > (UINT64_MAX - d) / 10u) {
            return def_val;
        }
        v = v * 10u + d;
    }
    return v > 0 ? v : def_val;
}

/* ---- Status Helpers ---- */

bool rf_inbound_is_reserved_header(rf_slice name) {
    return rfi_slice_eq_ci_cstr(name, RF_INBOUND_HANDLE_HEADER);
}

unsigned rf_inbound_http_status(rf_inbound_status status) {
    switch (status) {
        case RF_INBOUND_OK: return 200u;
        case RF_INBOUND_ERR_INVALID: return 400u;
        case RF_INBOUND_ERR_TOO_LARGE: return 413u;
        case RF_INBOUND_ERR_LIMIT: return 503u;
        case RF_INBOUND_ERR_NOT_FOUND: return 404u;
        case RF_INBOUND_ERR_CANCELED: return 499u;
        case RF_INBOUND_ERR_TIMEOUT: return 408u;
        case RF_INBOUND_ERR_CLOSED: return 409u;
        case RF_INBOUND_ERR_OOM:
        default: return 500u;
    }
}

const char *rf_inbound_status_code(rf_inbound_status status) {
    switch (status) {
        case RF_INBOUND_OK: return "ok";
        case RF_INBOUND_ERR_INVALID: return "invalid";
        case RF_INBOUND_ERR_TOO_LARGE: return "payload_too_large";
        case RF_INBOUND_ERR_LIMIT: return "limit_exceeded";
        case RF_INBOUND_ERR_NOT_FOUND: return "not_found";
        case RF_INBOUND_ERR_CANCELED: return "canceled";
        case RF_INBOUND_ERR_TIMEOUT: return "timeout";
        case RF_INBOUND_ERR_CLOSED: return "closed";
        case RF_INBOUND_ERR_OOM:
        default: return "out_of_memory";
    }
}

/* ---- Process-Wide Default Manager ---- */

static uv_once_t g_inbound_once = UV_ONCE_INIT;
static rf_inbound_manager g_default_mgr;
static bool g_default_mgr_enabled = false;

static void rfi_init_default_manager(void) {
    memset(&g_default_mgr, 0, sizeof(g_default_mgr));
    if (uv_mutex_init(&g_default_mgr.mu) != 0) {
        abort();
    }
    const char *path = getenv("ROC_WEB_STREAM_PATH");
    if (!rfi_validate_stream_path(path)) {
        g_default_mgr_enabled = false;
        return;
    }
    snprintf(g_default_mgr.stream_path, sizeof(g_default_mgr.stream_path), "%s", path);
    g_default_mgr.max_body_bytes =
        rfi_env_u64("ROC_WEB_STREAM_MAX_BODY_BYTES", RF_INBOUND_DEFAULT_MAX_BODY_BYTES);
    uint64_t ms = rfi_env_u64("ROC_WEB_STREAM_MAX_STREAMS", RF_INBOUND_DEFAULT_MAX_STREAMS);
    if (ms > 1024u) {
        ms = 1024u;
    }
    g_default_mgr.max_streams = (size_t)ms;
    uint64_t to = rfi_env_u64("ROC_WEB_STREAM_TIMEOUT_MS", RF_INBOUND_DEFAULT_TIMEOUT_MS);
    if (to > 3600000u) {
        to = 3600000u;
    }
    g_default_mgr.default_timeout_ms = to;
    g_default_mgr_enabled = true;
}

rf_inbound_manager *rf_inbound_default_manager(void) {
    uv_once(&g_inbound_once, rfi_init_default_manager);
    return g_default_mgr_enabled ? &g_default_mgr : NULL;
}

bool rf_inbound_should_stream(const rf_inbound_manager *mgr, rf_slice method, rf_slice target) {
    if (!mgr || !mgr->stream_path[0]) {
        return false;
    }
    bool method_ok = (method.len == 4u && memcmp(method.ptr, "POST", 4) == 0) ||
                     (method.len == 3u && memcmp(method.ptr, "PUT", 3) == 0) ||
                     (method.len == 5u && memcmp(method.ptr, "PATCH", 5) == 0);
    if (!method_ok || !target.ptr || target.len == 0) {
        return false;
    }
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
    size_t want_len = strlen(mgr->stream_path);
    return path_len == want_len && memcmp(target.ptr, mgr->stream_path, want_len) == 0;
}

uint64_t rf_inbound_max_body_bytes(const rf_inbound_manager *mgr) {
    return mgr ? mgr->max_body_bytes : 0;
}

size_t rf_inbound_max_streams(const rf_inbound_manager *mgr) {
    return mgr ? mgr->max_streams : 0;
}

uint64_t rf_inbound_default_timeout_ms(const rf_inbound_manager *mgr) {
    return mgr ? mgr->default_timeout_ms : RF_INBOUND_DEFAULT_TIMEOUT_MS;
}

bool rf_inbound_manager_stats(rf_inbound_manager *mgr, rf_inbound_stats *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (!mgr) {
        return true;
    }
    uv_mutex_lock(&mgr->mu);
    out->active_streams = mgr->active_streams;
    out->total_admitted = mgr->total_admitted;
    out->total_completed = mgr->total_completed;
    out->total_canceled = mgr->total_canceled;
    out->total_timed_out = mgr->total_timed_out;
    out->total_early_closed = mgr->total_early_closed;
    out->total_rejected = mgr->total_rejected;
    out->total_bytes_in = mgr->total_bytes_in;
    out->total_bytes_read = mgr->total_bytes_read;

    /* Strict lock order: mgr->mu -> st->mu. */
    for (rf_inbound_stream *st = mgr->streams_head; st != NULL; st = st->next) {
        uv_mutex_lock(&st->mu);
        if (st->ring != NULL) {
            out->active_rings++;
        }
        out->buffered_bytes += (uint64_t)st->count;
        uv_mutex_unlock(&st->mu);
    }
    uv_mutex_unlock(&mgr->mu);
    return true;
}

/* ---- Internal Stream Refcounting & Cleanup ---- */

static void rfi_stream_destroy(rf_inbound_stream *st) {
    if (!st) {
        return;
    }
    free(st->ring);
    st->ring = NULL;
    st->ring_cap = 0;
    uv_cond_destroy(&st->cond);
    uv_mutex_destroy(&st->mu);
    free(st);
}

static void rfi_stream_unlink_locked(rf_inbound_manager *mgr, rf_inbound_stream *st) {
    if (!st->linked) {
        return;
    }
    if (st->prev) {
        st->prev->next = st->next;
    } else {
        mgr->streams_head = st->next;
    }
    if (st->next) {
        st->next->prev = st->prev;
    }
    st->prev = NULL;
    st->next = NULL;
    st->linked = false;
    if (mgr->active_streams > 0) {
        mgr->active_streams--;
    }
}

static void rfi_stream_unref(rf_inbound_stream *st) {
    if (!st) {
        return;
    }
    rf_inbound_manager *mgr = st->mgr;
    bool destroy_now = false;

    uv_mutex_lock(&mgr->mu);
    if (st->refs > 0) {
        st->refs--;
    }
    if (st->refs == 0) {
        rfi_stream_unlink_locked(mgr, st);
        destroy_now = true;
    }
    uv_mutex_unlock(&mgr->mu);

    if (destroy_now) {
        rfi_stream_destroy(st);
    }
}

static rf_inbound_stream *rfi_lookup_and_ref(rf_inbound_manager *mgr, const char *token) {
    if (!mgr || !rfi_is_valid_token(token)) {
        return NULL;
    }
    rf_inbound_stream *found = NULL;
    uv_mutex_lock(&mgr->mu);
    for (rf_inbound_stream *st = mgr->streams_head; st != NULL; st = st->next) {
        if (!st->revoked && rfi_ct_eq(st->token, token, RF_INBOUND_TOKEN_LEN)) {
            st->refs++;
            found = st;
            break;
        }
    }
    uv_mutex_unlock(&mgr->mu);
    return found;
}

/* ---- Transport Lifecycle ---- */

rf_inbound_status rf_inbound_stream_begin(rf_inbound_manager *mgr,
                                          int64_t declared_length,
                                          size_t transport_max_streams,
                                          uint64_t timeout_ms,
                                          rf_inbound_credit_cb wake_cb,
                                          void *wake_ctx,
                                          rf_inbound_stream **out_stream,
                                          char *err,
                                          size_t err_cap) {
    if (out_stream) {
        *out_stream = NULL;
    }
    if (!mgr || !out_stream) {
        rfi_set_err(err, err_cap, "inbound streaming disabled");
        return RF_INBOUND_ERR_INVALID;
    }
    if (declared_length >= 0 && (uint64_t)declared_length > mgr->max_body_bytes) {
        uv_mutex_lock(&mgr->mu);
        mgr->total_rejected++;
        uv_mutex_unlock(&mgr->mu);
        rfi_set_err(err, err_cap, "declared content-length exceeds ROC_WEB_STREAM_MAX_BODY_BYTES");
        return RF_INBOUND_ERR_TOO_LARGE;
    }

    size_t eff_limit = mgr->max_streams;
    if (transport_max_streams > 0 && transport_max_streams < eff_limit) {
        eff_limit = transport_max_streams;
    }
    if (eff_limit == 0) {
        eff_limit = 1u;
    }

    rf_inbound_stream *st = (rf_inbound_stream *)calloc(1, sizeof(*st));
    if (!st) {
        rfi_set_err(err, err_cap, "out of memory allocating inbound stream");
        return RF_INBOUND_ERR_OOM;
    }
    st->ring = (uint8_t *)malloc(RF_INBOUND_RING_CAPACITY);
    if (!st->ring) {
        free(st);
        rfi_set_err(err, err_cap, "out of memory allocating inbound ring");
        return RF_INBOUND_ERR_OOM;
    }
    if (!rfi_random_token(st->token)) {
        free(st->ring);
        free(st);
        rfi_set_err(err, err_cap, "CSPRNG unavailable");
        return RF_INBOUND_ERR_OOM;
    }
    if (uv_mutex_init(&st->mu) != 0) {
        free(st->ring);
        free(st);
        rfi_set_err(err, err_cap, "mutex init failed");
        return RF_INBOUND_ERR_OOM;
    }
    if (uv_cond_init(&st->cond) != 0) {
        uv_mutex_destroy(&st->mu);
        free(st->ring);
        free(st);
        rfi_set_err(err, err_cap, "cond init failed");
        return RF_INBOUND_ERR_OOM;
    }

    st->mgr = mgr;
    st->ring_cap = RF_INBOUND_RING_CAPACITY;
    st->max_body_bytes = mgr->max_body_bytes;
    st->default_timeout_ms = timeout_ms > 0 ? timeout_ms : mgr->default_timeout_ms;
    st->wake_cb = wake_cb;
    st->wake_ctx = wake_ctx;
    /* Two initial references: transport (event loop) + handler worker job. */
    st->refs = 2u;

    uv_mutex_lock(&mgr->mu);
    if (mgr->active_streams >= eff_limit) {
        mgr->total_rejected++;
        uv_mutex_unlock(&mgr->mu);
        rfi_stream_destroy(st);
        rfi_set_err(err, err_cap, "max active inbound streaming handlers reached");
        return RF_INBOUND_ERR_LIMIT;
    }
    st->next = mgr->streams_head;
    if (mgr->streams_head) {
        mgr->streams_head->prev = st;
    }
    mgr->streams_head = st;
    st->linked = true;
    mgr->active_streams++;
    mgr->total_admitted++;
    uv_mutex_unlock(&mgr->mu);

    *out_stream = st;
    return RF_INBOUND_OK;
}

const char *rf_inbound_stream_token(const rf_inbound_stream *st) {
    return st ? st->token : NULL;
}

rf_inbound_status rf_inbound_push(rf_inbound_stream *st,
                                  const uint8_t *data,
                                  size_t len,
                                  bool *out_high_water) {
    if (out_high_water) {
        *out_high_water = false;
    }
    if (!st) {
        return RF_INBOUND_ERR_CLOSED;
    }
    if (len == 0) {
        return RF_INBOUND_OK;
    }

    rf_inbound_manager *mgr = st->mgr;
    rf_inbound_status res = RF_INBOUND_OK;
    bool hw = false;

    uv_mutex_lock(&st->mu);
    if (st->handler_done || st->reader_closed || !st->ring) {
        res = RF_INBOUND_ERR_CLOSED;
    } else if (st->error_status != RF_INBOUND_OK) {
        res = st->error_status;
    } else if (len > st->max_body_bytes || st->total_in > st->max_body_bytes - (uint64_t)len) {
        st->error_status = RF_INBOUND_ERR_TOO_LARGE;
        st->received_at_least = st->total_in + (uint64_t)len;
        rfi_set_err(st->error_detail, sizeof(st->error_detail),
                    "request body exceeded ROC_WEB_STREAM_MAX_BODY_BYTES");
        uv_cond_broadcast(&st->cond);
        res = RF_INBOUND_ERR_TOO_LARGE;
    } else if (len > st->ring_cap - st->count) {
        st->error_status = RF_INBOUND_ERR_LIMIT;
        rfi_set_err(st->error_detail, sizeof(st->error_detail), "inbound ring buffer full");
        uv_cond_broadcast(&st->cond);
        res = RF_INBOUND_ERR_LIMIT;
    } else {
        size_t first = st->ring_cap - st->tail;
        if (first > len) {
            first = len;
        }
        memcpy(st->ring + st->tail, data, first);
        if (len > first) {
            memcpy(st->ring, data + first, len - first);
        }
        st->tail = (st->tail + len) % st->ring_cap;
        st->count += len;
        st->total_in += (uint64_t)len;
        hw = (st->count >= RF_INBOUND_HIGH_WATER_BYTES);
        uv_cond_signal(&st->cond);
    }
    uv_mutex_unlock(&st->mu);

    if (res == RF_INBOUND_OK) {
        uv_mutex_lock(&mgr->mu);
        mgr->total_bytes_in += (uint64_t)len;
        uv_mutex_unlock(&mgr->mu);
        if (out_high_water) {
            *out_high_water = hw;
        }
    }
    return res;
}

void rf_inbound_finish_eof(rf_inbound_stream *st) {
    if (!st) {
        return;
    }
    uv_mutex_lock(&st->mu);
    st->eof = true;
    uv_cond_broadcast(&st->cond);
    uv_mutex_unlock(&st->mu);
}

void rf_inbound_cancel(rf_inbound_stream *st, rf_inbound_status reason, const char *detail) {
    if (!st) {
        return;
    }
    rf_inbound_manager *mgr = st->mgr;
    rf_inbound_status err_code = (reason == RF_INBOUND_ERR_TIMEOUT)
                                     ? RF_INBOUND_ERR_TIMEOUT
                                     : RF_INBOUND_ERR_CANCELED;
    bool count_cancel = false;
    bool count_timeout = false;

    uv_mutex_lock(&st->mu);
    st->wake_cb = NULL;
    st->wake_ctx = NULL;
    if (!st->eof && st->error_status == RF_INBOUND_OK && !st->handler_done && !st->reader_closed) {
        st->error_status = err_code;
        rfi_set_err(st->error_detail, sizeof(st->error_detail),
                    detail ? detail : "inbound stream canceled");
        if (!st->counted_terminal) {
            st->counted_terminal = true;
            if (err_code == RF_INBOUND_ERR_TIMEOUT) {
                count_timeout = true;
            } else {
                count_cancel = true;
            }
        }
    }
    uv_cond_broadcast(&st->cond);
    uv_mutex_unlock(&st->mu);

    if (count_cancel || count_timeout) {
        uv_mutex_lock(&mgr->mu);
        if (count_timeout) {
            mgr->total_timed_out++;
        } else {
            mgr->total_canceled++;
        }
        uv_mutex_unlock(&mgr->mu);
    }
}

void rf_inbound_transport_detach(rf_inbound_stream **slot) {
    if (!slot || !*slot) {
        return;
    }
    rf_inbound_stream *st = *slot;
    *slot = NULL;

    uv_mutex_lock(&st->mu);
    st->transport_detached = true;
    st->wake_cb = NULL;
    st->wake_ctx = NULL;
    uv_cond_broadcast(&st->cond);
    uv_mutex_unlock(&st->mu);

    rfi_stream_unref(st);
}

void rf_inbound_abort_unstarted(rf_inbound_stream **slot) {
    if (!slot || !*slot) {
        return;
    }
    rf_inbound_stream *st = *slot;
    *slot = NULL;
    rf_inbound_manager *mgr = st->mgr;

    uv_mutex_lock(&mgr->mu);
    st->revoked = true;
    rfi_stream_unlink_locked(mgr, st);
    mgr->total_rejected++;
    uv_mutex_unlock(&mgr->mu);

    uint8_t *ring_to_free = NULL;
    uv_mutex_lock(&st->mu);
    st->transport_detached = true;
    st->handler_done = true;
    st->reader_closed = true;
    st->counted_terminal = true;
    st->wake_cb = NULL;
    st->wake_ctx = NULL;
    ring_to_free = st->ring;
    st->ring = NULL;
    st->ring_cap = 0;
    st->count = 0;
    uv_mutex_unlock(&st->mu);

    free(ring_to_free);
    /* Drop both initial references (transport + unstarted handler). */
    rfi_stream_unref(st);
    rfi_stream_unref(st);
}

void rf_inbound_handler_release(rf_inbound_stream *st) {
    if (!st) {
        return;
    }
    rf_inbound_manager *mgr = st->mgr;
    uint8_t *ring_to_free = NULL;
    bool count_completed = false;
    bool count_early = false;

    /* Immediately revoke token & unlink from active streams so stats recover at once. */
    uv_mutex_lock(&mgr->mu);
    st->revoked = true;
    rfi_stream_unlink_locked(mgr, st);
    uv_mutex_unlock(&mgr->mu);

    uv_mutex_lock(&st->mu);
    st->handler_done = true;
    st->reader_closed = true;
    ring_to_free = st->ring;
    st->ring = NULL;
    st->ring_cap = 0;
    st->head = 0;
    st->tail = 0;
    st->count = 0;
    if (!st->counted_terminal) {
        st->counted_terminal = true;
        if (st->eof && st->error_status == RF_INBOUND_OK) {
            count_completed = true;
        } else if (st->error_status == RF_INBOUND_OK) {
            count_early = true;
        }
    }
    uv_cond_broadcast(&st->cond);
    uv_mutex_unlock(&st->mu);

    free(ring_to_free);

    if (count_completed || count_early) {
        uv_mutex_lock(&mgr->mu);
        if (count_completed) {
            mgr->total_completed++;
        } else {
            mgr->total_early_closed++;
        }
        uv_mutex_unlock(&mgr->mu);
    }

    rfi_stream_unref(st);
}

bool rf_inbound_can_resume_read(rf_inbound_stream *st) {
    if (!st) {
        return false;
    }
    uv_mutex_lock(&st->mu);
    bool resume = !st->handler_done && !st->reader_closed && st->ring != NULL &&
                  st->error_status == RF_INBOUND_OK &&
                  st->count <= RF_INBOUND_LOW_WATER_BYTES;
    uv_mutex_unlock(&st->mu);
    return resume;
}

bool rf_inbound_is_high_water(rf_inbound_stream *st) {
    if (!st) {
        return false;
    }
    uv_mutex_lock(&st->mu);
    bool hw = !st->handler_done && !st->reader_closed && st->ring != NULL &&
              st->count >= RF_INBOUND_HIGH_WATER_BYTES;
    uv_mutex_unlock(&st->mu);
    return hw;
}

size_t rf_inbound_take_credit(rf_inbound_stream *st) {
    if (!st) {
        return 0;
    }
    uv_mutex_lock(&st->mu);
    size_t c = st->credit_pending;
    st->credit_pending = 0;
    uv_mutex_unlock(&st->mu);
    return c;
}

bool rf_inbound_is_reader_closed(rf_inbound_stream *st) {
    if (!st) {
        return true;
    }
    uv_mutex_lock(&st->mu);
    bool closed = st->handler_done || st->reader_closed;
    uv_mutex_unlock(&st->mu);
    return closed;
}

/* ---- Blocking Incremental Reader (Handler Worker Thread) ---- */

static rf_inbound_status rfi_read_chunk(rf_inbound_manager *mgr,
                                        const char *token,
                                        size_t max_chunk_bytes,
                                        uint64_t max_total_bytes,
                                        uint64_t timeout_ms,
                                        uint8_t *out_buf,
                                        size_t *out_bytes,
                                        bool *out_eof,
                                        uint64_t *out_offset,
                                        uint64_t *out_limit_bytes,
                                        uint64_t *out_received_at_least,
                                        char *err,
                                        size_t err_cap) {
    *out_bytes = 0;
    *out_eof = false;
    *out_offset = 0;
    *out_limit_bytes = max_total_bytes;
    *out_received_at_least = 0;

    if (max_chunk_bytes == 0 || max_chunk_bytes > RF_INBOUND_CHUNK_BYTES) {
        rfi_set_err(err, err_cap, "max_chunk_bytes must be between 1 and 65536");
        return RF_INBOUND_ERR_INVALID;
    }

    rf_inbound_stream *st = rfi_lookup_and_ref(mgr, token);
    if (!st) {
        rfi_set_err(err, err_cap, "invalid or expired inbound stream handle");
        return RF_INBOUND_ERR_NOT_FOUND;
    }

    rf_inbound_status res = RF_INBOUND_OK;
    rf_inbound_credit_cb wake_cb = NULL;
    void *wake_ctx = NULL;
    size_t got = 0;
    bool record_timeout = false;

    uv_mutex_lock(&st->mu);
    uint64_t eff_timeout_ms = st->default_timeout_ms;
    if (timeout_ms > 0 && timeout_ms < eff_timeout_ms) {
        eff_timeout_ms = timeout_ms;
    }
    if (eff_timeout_ms == 0) {
        eff_timeout_ms = 1u;
    }
    uint64_t deadline_ns = uv_hrtime() + eff_timeout_ms * 1000000ULL;

    for (;;) {
        if (st->handler_done) {
            rfi_set_err(err, err_cap, "inbound stream expired");
            res = RF_INBOUND_ERR_NOT_FOUND;
            break;
        }
        if (st->reader_closed) {
            rfi_set_err(err, err_cap, "inbound stream already closed");
            res = RF_INBOUND_ERR_CLOSED;
            break;
        }
        if (st->total_read > max_total_bytes) {
            *out_limit_bytes = max_total_bytes;
            *out_received_at_least = st->total_read;
            rfi_set_err(err, err_cap, "stream exceeded caller max_total_bytes");
            res = RF_INBOUND_ERR_TOO_LARGE;
            break;
        }
        /* Return buffered data immediately (even a single chunk before next chunk arrives!). */
        if (st->count > 0) {
            if (st->error_status == RF_INBOUND_ERR_CANCELED ||
                st->error_status == RF_INBOUND_ERR_TIMEOUT) {
                res = st->error_status;
                rfi_set_err(err, err_cap, st->error_detail);
                break;
            }
            if (st->total_read >= max_total_bytes) {
                *out_limit_bytes = max_total_bytes;
                *out_received_at_least = max_total_bytes + 1u;
                rfi_set_err(err, err_cap, "stream exceeded caller max_total_bytes");
                res = RF_INBOUND_ERR_TOO_LARGE;
                break;
            }
            uint64_t rem_budget64 = max_total_bytes - st->total_read;
            size_t rem_budget = rem_budget64 < (uint64_t)SIZE_MAX ? (size_t)rem_budget64 : SIZE_MAX;
            size_t want = st->count;
            if (want > max_chunk_bytes) {
                want = max_chunk_bytes;
            }
            if (want > rem_budget) {
                want = rem_budget;
            }
            size_t first = st->ring_cap - st->head;
            if (first > want) {
                first = want;
            }
            memcpy(out_buf, st->ring + st->head, first);
            if (want > first) {
                memcpy(out_buf + first, st->ring, want - first);
            }
            st->head = (st->head + want) % st->ring_cap;
            st->count -= want;
            st->total_read += (uint64_t)want;
            st->credit_pending += want;

            got = want;
            *out_bytes = want;
            *out_eof = false;
            *out_offset = st->total_read;
            wake_cb = st->wake_cb;
            wake_ctx = st->wake_ctx;
            res = RF_INBOUND_OK;
            break;
        }
        /* Ring empty: check terminal states. */
        if (st->error_status != RF_INBOUND_OK) {
            res = st->error_status;
            if (res == RF_INBOUND_ERR_TOO_LARGE) {
                *out_limit_bytes = st->max_body_bytes;
                *out_received_at_least = st->received_at_least > st->max_body_bytes
                                             ? st->received_at_least
                                             : st->max_body_bytes + 1u;
            }
            rfi_set_err(err, err_cap, st->error_detail);
            break;
        }
        if (st->eof) {
            *out_bytes = 0;
            *out_eof = true;
            *out_offset = st->total_read;
            res = RF_INBOUND_OK;
            break;
        }
        if (st->transport_detached) {
            rfi_set_err(err, err_cap, "client disconnected before end of body");
            res = RF_INBOUND_ERR_CANCELED;
            break;
        }

        uint64_t now = uv_hrtime();
        if (now >= deadline_ns) {
            st->error_status = RF_INBOUND_ERR_TIMEOUT;
            rfi_set_err(st->error_detail, sizeof(st->error_detail), "inbound chunk read timed out");
            if (!st->counted_terminal) {
                st->counted_terminal = true;
                record_timeout = true;
            }
            rfi_set_err(err, err_cap, st->error_detail);
            res = RF_INBOUND_ERR_TIMEOUT;
            break;
        }
        (void)uv_cond_timedwait(&st->cond, &st->mu, deadline_ns - now);
    }
    uv_mutex_unlock(&st->mu);

    if (got > 0 || record_timeout) {
        uv_mutex_lock(&mgr->mu);
        mgr->total_bytes_read += (uint64_t)got;
        if (record_timeout) {
            mgr->total_timed_out++;
        }
        uv_mutex_unlock(&mgr->mu);
    }
    if (wake_cb && got > 0) {
        wake_cb(wake_ctx);
    }

    rfi_stream_unref(st);
    return res;
}

static rf_inbound_status rfi_close_by_token(rf_inbound_manager *mgr,
                                            const char *token,
                                            char *err,
                                            size_t err_cap) {
    rf_inbound_stream *st = rfi_lookup_and_ref(mgr, token);
    if (!st) {
        rfi_set_err(err, err_cap, "invalid or expired inbound stream handle");
        return RF_INBOUND_ERR_NOT_FOUND;
    }

    uint8_t *ring_to_free = NULL;
    rf_inbound_credit_cb wake_cb = NULL;
    void *wake_ctx = NULL;
    bool count_early = false;

    uv_mutex_lock(&st->mu);
    st->reader_closed = true;
    ring_to_free = st->ring;
    st->ring = NULL;
    st->ring_cap = 0;
    st->head = 0;
    st->tail = 0;
    st->count = 0;
    wake_cb = st->wake_cb;
    wake_ctx = st->wake_ctx;
    if (!st->counted_terminal && !st->eof && st->error_status == RF_INBOUND_OK) {
        st->counted_terminal = true;
        count_early = true;
    }
    uv_cond_broadcast(&st->cond);
    uv_mutex_unlock(&st->mu);

    free(ring_to_free);

    if (count_early) {
        uv_mutex_lock(&mgr->mu);
        mgr->total_early_closed++;
        uv_mutex_unlock(&mgr->mu);
    }
    if (wake_cb) {
        wake_cb(wake_ctx);
    }

    rfi_stream_unref(st);
    return RF_INBOUND_OK;
}

/* ---- Minimal Safe JSON Parser/Builder + Base64 for rf_inbound_effect ---- */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} rfi_strbuf;

static void rfi_sb_init(rfi_strbuf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void rfi_sb_free(rfi_strbuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool rfi_sb_reserve(rfi_strbuf *b, size_t add) {
    if (add > SIZE_MAX - b->len - 1u) {
        return false;
    }
    size_t need = b->len + add + 1u;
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
    char *p = (char *)realloc(b->data, ncap);
    if (!p) {
        return false;
    }
    b->data = p;
    b->cap = ncap;
    return true;
}

static bool rfi_sb_append_n(rfi_strbuf *b, const char *s, size_t n) {
    if (!rfi_sb_reserve(b, n)) {
        return false;
    }
    if (n > 0) {
        memcpy(b->data + b->len, s, n);
        b->len += n;
    }
    b->data[b->len] = '\0';
    return true;
}

static bool rfi_sb_append(rfi_strbuf *b, const char *s) {
    return rfi_sb_append_n(b, s, strlen(s));
}

static bool rfi_sb_append_u64(rfi_strbuf *b, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n <= 0) {
        return false;
    }
    return rfi_sb_append_n(b, tmp, (size_t)n);
}

static bool rfi_sb_append_json_escaped(rfi_strbuf *b, const char *s) {
    if (!s) {
        return true;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            char esc[2] = {'\\', (char)c};
            if (!rfi_sb_append_n(b, esc, 2)) return false;
        } else if (c == '\n') {
            if (!rfi_sb_append_n(b, "\\n", 2)) return false;
        } else if (c == '\r') {
            if (!rfi_sb_append_n(b, "\\r", 2)) return false;
        } else if (c == '\t') {
            if (!rfi_sb_append_n(b, "\\t", 2)) return false;
        } else if (c < 0x20u) {
            char esc[7];
            snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
            if (!rfi_sb_append_n(b, esc, 6)) return false;
        } else {
            char ch = (char)c;
            if (!rfi_sb_append_n(b, &ch, 1)) return false;
        }
    }
    return true;
}

static bool rfi_sb_append_base64(rfi_strbuf *b, const uint8_t *src, size_t len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (len == 0) {
        return true;
    }
    size_t out_len = ((len + 2u) / 3u) * 4u;
    if (!rfi_sb_reserve(b, out_len)) {
        return false;
    }
    char *dst = b->data + b->len;
    size_t i = 0;
    size_t o = 0;
    while (i + 3u <= len) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1u] << 8) | (uint32_t)src[i + 2u];
        dst[o++] = tbl[(v >> 18) & 0x3Fu];
        dst[o++] = tbl[(v >> 12) & 0x3Fu];
        dst[o++] = tbl[(v >> 6) & 0x3Fu];
        dst[o++] = tbl[v & 0x3Fu];
        i += 3u;
    }
    if (i < len) {
        size_t rem = len - i;
        uint32_t v = (uint32_t)src[i] << 16;
        if (rem == 2u) {
            v |= (uint32_t)src[i + 1u] << 8;
        }
        dst[o++] = tbl[(v >> 18) & 0x3Fu];
        dst[o++] = tbl[(v >> 12) & 0x3Fu];
        dst[o++] = (rem == 2u) ? tbl[(v >> 6) & 0x3Fu] : '=';
        dst[o++] = '=';
    }
    b->len += o;
    b->data[b->len] = '\0';
    return true;
}

static char *rfi_json_error(rf_inbound_status st, const char *detail) {
    rfi_strbuf b;
    rfi_sb_init(&b);
    bool ok = rfi_sb_append(&b, "{\"error\":\"") &&
              rfi_sb_append(&b, rf_inbound_status_code(st)) &&
              rfi_sb_append(&b, ": ") &&
              rfi_sb_append_json_escaped(&b, (detail && detail[0]) ? detail : "inbound error") &&
              rfi_sb_append(&b, "\"}");
    if (!ok) {
        rfi_sb_free(&b);
        return NULL;
    }
    return b.data;
}

/* Simple flat JSON object parser for inbound.* effect inputs. */
typedef struct {
    char handle[RF_INBOUND_TOKEN_LEN + 2u];
    bool has_handle;
    uint64_t max_chunk_bytes;
    bool has_max_chunk_bytes;
    uint64_t max_total_bytes;
    bool has_max_total_bytes;
    uint64_t timeout_ms;
    bool has_timeout_ms;
} rfi_args;

static void rfi_skip_ws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n') {
        (*p)++;
    }
}

static bool rfi_parse_json_string(const char **p, char *out, size_t cap) {
    if (**p != '"') {
        return false;
    }
    (*p)++;
    size_t n = 0;
    while (**p && **p != '"') {
        char c = *(*p)++;
        if (c == '\\') {
            char esc = *(*p)++;
            if (!esc) return false;
            if (esc == '"' || esc == '\\' || esc == '/') c = esc;
            else if (esc == 'n') c = '\n';
            else if (esc == 'r') c = '\r';
            else if (esc == 't') c = '\t';
            else return false;
        }
        if (out && cap > 0 && n + 1u < cap) {
            out[n++] = c;
        }
    }
    if (**p != '"') {
        return false;
    }
    (*p)++;
    if (out && cap > 0) {
        out[n] = '\0';
    }
    return true;
}

static bool rfi_parse_json_u64(const char **p, uint64_t *out) {
    if (**p < '0' || **p > '9') {
        return false;
    }
    uint64_t v = 0;
    while (**p >= '0' && **p <= '9') {
        uint64_t d = (uint64_t)(*(*p)++ - '0');
        if (v > (UINT64_MAX - d) / 10u) {
            return false;
        }
        v = v * 10u + d;
    }
    /* Accept exact zero fractional part (e.g. 16.0) if produced by untyped numeric JSON. */
    if (**p == '.') {
        (*p)++;
        if (**p < '0' || **p > '9') {
            return false;
        }
        while (**p == '0') {
            (*p)++;
        }
        if (**p >= '1' && **p <= '9') {
            return false;
        }
    }
    *out = v;
    return true;
}

static bool rfi_skip_json_value(const char **p) {
    rfi_skip_ws(p);
    if (**p == '"') {
        return rfi_parse_json_string(p, NULL, 0);
    }
    if (**p == '{' || **p == '[') {
        char open = *(*p)++;
        char close = (open == '{') ? '}' : ']';
        int depth = 1;
        while (**p && depth > 0) {
            if (**p == '"') {
                if (!rfi_parse_json_string(p, NULL, 0)) return false;
                continue;
            }
            if (**p == open) depth++;
            else if (**p == close) depth--;
            (*p)++;
        }
        return depth == 0;
    }
    while (**p && **p != ',' && **p != '}' && **p != ']' &&
           **p != ' ' && **p != '\t' && **p != '\r' && **p != '\n') {
        (*p)++;
    }
    return true;
}

static bool rfi_parse_args(const char *json, rfi_args *out) {
    memset(out, 0, sizeof(*out));
    if (!json || !json[0]) {
        return true;
    }
    const char *p = json;
    rfi_skip_ws(&p);
    if (*p != '{') {
        return false;
    }
    p++;
    rfi_skip_ws(&p);
    if (*p == '}') {
        return true;
    }
    for (;;) {
        rfi_skip_ws(&p);
        char key[64];
        if (!rfi_parse_json_string(&p, key, sizeof(key))) {
            return false;
        }
        rfi_skip_ws(&p);
        if (*p != ':') {
            return false;
        }
        p++;
        rfi_skip_ws(&p);
        if (strcmp(key, "handle") == 0) {
            if (!rfi_parse_json_string(&p, out->handle, sizeof(out->handle))) {
                return false;
            }
            out->has_handle = true;
        } else if (strcmp(key, "max_chunk_bytes") == 0) {
            if (!rfi_parse_json_u64(&p, &out->max_chunk_bytes)) {
                return false;
            }
            out->has_max_chunk_bytes = true;
        } else if (strcmp(key, "max_total_bytes") == 0) {
            if (!rfi_parse_json_u64(&p, &out->max_total_bytes)) {
                return false;
            }
            out->has_max_total_bytes = true;
        } else if (strcmp(key, "timeout_ms") == 0) {
            if (!rfi_parse_json_u64(&p, &out->timeout_ms)) {
                return false;
            }
            out->has_timeout_ms = true;
        } else {
            if (!rfi_skip_json_value(&p)) {
                return false;
            }
        }
        rfi_skip_ws(&p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            p++;
            rfi_skip_ws(&p);
            return *p == '\0';
        }
        return false;
    }
}

/* ---- Effect Entrypoint ---- */

char *rf_inbound_effect(const char *operation, const char *json) {
    if (!operation) {
        return rfi_json_error(RF_INBOUND_ERR_INVALID, "operation is NULL");
    }

    rf_inbound_manager *mgr = rf_inbound_default_manager();

    if (strcmp(operation, "inbound.stats") == 0) {
        rf_inbound_stats st;
        (void)rf_inbound_manager_stats(mgr, &st);
        rfi_strbuf b;
        rfi_sb_init(&b);
        bool ok = rfi_sb_append(&b, "{\"ok\":{\"active_streams\":") &&
                  rfi_sb_append_u64(&b, (uint64_t)st.active_streams) &&
                  rfi_sb_append(&b, ",\"active_rings\":") &&
                  rfi_sb_append_u64(&b, (uint64_t)st.active_rings) &&
                  rfi_sb_append(&b, ",\"buffered_bytes\":") &&
                  rfi_sb_append_u64(&b, st.buffered_bytes) &&
                  rfi_sb_append(&b, ",\"total_admitted\":") &&
                  rfi_sb_append_u64(&b, st.total_admitted) &&
                  rfi_sb_append(&b, ",\"total_completed\":") &&
                  rfi_sb_append_u64(&b, st.total_completed) &&
                  rfi_sb_append(&b, ",\"total_canceled\":") &&
                  rfi_sb_append_u64(&b, st.total_canceled) &&
                  rfi_sb_append(&b, ",\"total_timed_out\":") &&
                  rfi_sb_append_u64(&b, st.total_timed_out) &&
                  rfi_sb_append(&b, ",\"total_early_closed\":") &&
                  rfi_sb_append_u64(&b, st.total_early_closed) &&
                  rfi_sb_append(&b, ",\"total_rejected\":") &&
                  rfi_sb_append_u64(&b, st.total_rejected) &&
                  rfi_sb_append(&b, ",\"total_bytes_in\":") &&
                  rfi_sb_append_u64(&b, st.total_bytes_in) &&
                  rfi_sb_append(&b, ",\"total_bytes_read\":") &&
                  rfi_sb_append_u64(&b, st.total_bytes_read) &&
                  rfi_sb_append(&b, "}}");
        if (!ok) {
            rfi_sb_free(&b);
            return NULL;
        }
        return b.data;
    }

    rfi_args args;
    if (!rfi_parse_args(json, &args)) {
        return rfi_json_error(RF_INBOUND_ERR_INVALID, "invalid JSON arguments");
    }

    if (!mgr) {
        return rfi_json_error(RF_INBOUND_ERR_NOT_FOUND, "inbound streaming is not enabled");
    }

    if (strcmp(operation, "inbound.read_chunk") == 0) {
        if (!args.has_handle || !args.handle[0]) {
            return rfi_json_error(RF_INBOUND_ERR_INVALID, "handle is required");
        }
        size_t chunk_cap = args.has_max_chunk_bytes
                               ? (size_t)(args.max_chunk_bytes > RF_INBOUND_CHUNK_BYTES
                                              ? RF_INBOUND_CHUNK_BYTES
                                              : args.max_chunk_bytes)
                               : RF_INBOUND_CHUNK_BYTES;
        if (chunk_cap == 0) {
            return rfi_json_error(RF_INBOUND_ERR_INVALID, "max_chunk_bytes must be >= 1");
        }
        uint64_t total_lim = args.has_max_total_bytes ? args.max_total_bytes : UINT64_MAX;
        uint64_t timeout_ms = args.has_timeout_ms ? args.timeout_ms : 0;

        uint8_t *buf = (uint8_t *)malloc(chunk_cap);
        if (!buf) {
            return NULL;
        }
        size_t got = 0;
        bool eof = false;
        uint64_t off = 0;
        uint64_t lim_out = total_lim;
        uint64_t recv_at_least = 0;
        char err[192];
        err[0] = '\0';

        rf_inbound_status st = rfi_read_chunk(
            mgr, args.handle, chunk_cap, total_lim, timeout_ms,
            buf, &got, &eof, &off, &lim_out, &recv_at_least, err, sizeof(err));

        char *resp = NULL;
        if (st == RF_INBOUND_ERR_TOO_LARGE) {
            char detail[128];
            snprintf(detail, sizeof(detail), "limit_bytes=%llu received_at_least=%llu",
                     (unsigned long long)lim_out, (unsigned long long)recv_at_least);
            resp = rfi_json_error(st, detail);
        } else if (st != RF_INBOUND_OK) {
            resp = rfi_json_error(st, err);
        } else {
            rfi_strbuf b;
            rfi_sb_init(&b);
            bool ok = rfi_sb_append(&b, "{\"ok\":{\"bytes\":") &&
                      rfi_sb_append_u64(&b, (uint64_t)got) &&
                      rfi_sb_append(&b, ",\"offset\":") &&
                      rfi_sb_append_u64(&b, off) &&
                      rfi_sb_append(&b, ",\"eof\":") &&
                      rfi_sb_append(&b, eof ? "true" : "false") &&
                      rfi_sb_append(&b, ",\"chunk_base64\":\"") &&
                      rfi_sb_append_base64(&b, buf, got) &&
                      rfi_sb_append(&b, "\"}}");
            if (ok) {
                resp = b.data;
            } else {
                rfi_sb_free(&b);
            }
        }
        free(buf);
        return resp;
    }

    if (strcmp(operation, "inbound.close") == 0) {
        if (!args.has_handle || !args.handle[0]) {
            return rfi_json_error(RF_INBOUND_ERR_INVALID, "handle is required");
        }
        char err[192];
        err[0] = '\0';
        rf_inbound_status st = rfi_close_by_token(mgr, args.handle, err, sizeof(err));
        if (st != RF_INBOUND_OK) {
            return rfi_json_error(st, err);
        }
        rfi_strbuf b;
        rfi_sb_init(&b);
        if (!rfi_sb_append(&b, "{\"ok\":{\"closed\":true}}")) {
            rfi_sb_free(&b);
            return NULL;
        }
        return b.data;
    }

    return rfi_json_error(RF_INBOUND_ERR_INVALID, "unknown inbound operation");
}
