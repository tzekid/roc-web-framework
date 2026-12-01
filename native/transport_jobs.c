#include "transport_internal.h"

#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

const uint8_t rf_empty_bytes[1] = {0};
const rf_header rf_empty_header = {{rf_empty_bytes, 0}, {rf_empty_bytes, 0}};

/* Compile-time ABI verification against native/scheduler.zig. */
_Static_assert(sizeof(rf_sched_config) == 24, "rf_sched_config ABI mismatch");
_Static_assert(sizeof(rf_sched_pull_action) == 8, "rf_sched_pull_action ABI mismatch");
_Static_assert(sizeof(rf_sched_close_result) == 4, "rf_sched_close_result ABI mismatch");
_Static_assert(sizeof(rf_transport_metrics) ==
                   (20u + RF_SCHED_DROP_REASON_COUNT + RF_SCHED_QUEUE_AGE_BUCKETS + 3u +
                    RF_SCHED_REQ_DURATION_BUCKETS + 2u) * 8u,
               "rf_transport_metrics ABI mismatch");
_Static_assert(RF_DATA == 0 && RF_WAIT == 1 && RF_END == 2 && RF_ERROR == 3 && RF_WAIT_REVISION == 4,
               "rf_pull_result enum value mismatch with native/scheduler.zig");

void rf_producer_free(rf_producer *p) {
    if (!p) {
        return;
    }
    if (p->close) {
        p->close(p->context);
    }
    free(p);
}

void rf_response_release_headers(rf_response *res, bool release_body) {
    if (!res) {
        return;
    }
    if (res->headers) {
        for (size_t i = 0; i < res->header_count; i++) {
            free((void *)res->headers[i].name.ptr);
            free((void *)res->headers[i].value.ptr);
        }
        free(res->headers);
        res->headers = NULL;
        res->header_count = 0;
    }
    if (release_body && res->body.ptr) {
        free((void *)res->body.ptr);
        res->body.ptr = NULL;
        res->body.len = 0;
    }
}

void rf_response_free(rf_response *res) {
    if (!res) {
        return;
    }
    free((void *)res->body.ptr);
    if (res->headers) {
        for (size_t i = 0; i < res->header_count; i++) {
            free((void *)res->headers[i].name.ptr);
            free((void *)res->headers[i].value.ptr);
        }
        free(res->headers);
    }
    if (res->producer) {
        rf_producer_free(res->producer);
    }
    res->status = 0;
    res->body.ptr = NULL;
    res->body.len = 0;
    res->headers = NULL;
    res->header_count = 0;
    res->producer = NULL;
}

void rf_buf_init(rf_buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void rf_buf_free(rf_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void rf_buf_clear(rf_buf *b) {
    b->len = 0;
}

bool rf_buf_reserve(rf_buf *b, size_t add_len) {
    if (add_len == 0) {
        return true;
    }
    if (add_len > SIZE_MAX - b->len) {
        return false;
    }
    size_t needed = b->len + add_len;
    if (needed <= b->cap) {
        return true;
    }
    size_t new_cap = b->cap ? b->cap : 64u;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = needed;
            break;
        }
        new_cap *= 2u;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, new_cap);
    if (!p) {
        return false;
    }
    b->data = p;
    b->cap = new_cap;
    return true;
}

bool rf_buf_append(rf_buf *b, const void *src, size_t len) {
    if (len == 0) {
        return true;
    }
    if (!rf_buf_reserve(b, len)) {
        return false;
    }
    memcpy(b->data + b->len, src, len);
    b->len += len;
    return true;
}

bool rf_buf_append_str(rf_buf *b, const char *s) {
    return rf_buf_append(b, s, strlen(s));
}

void rf_buf_move(rf_buf *dst, rf_buf *src) {
    *dst = *src;
    src->data = NULL;
    src->len = 0;
    src->cap = 0;
}

void rf_header_list_init(rf_header_list *list) {
    list->items = NULL;
    list->len = 0;
    list->cap = 0;
    list->total_bytes = 0;
}

void rf_header_list_free(rf_header_list *list) {
    if (list->items) {
        for (size_t i = 0; i < list->len; i++) {
            rf_buf_free(&list->items[i].name);
            rf_buf_free(&list->items[i].value);
        }
        free(list->items);
    }
    list->items = NULL;
    list->len = 0;
    list->cap = 0;
    list->total_bytes = 0;
}

static bool rf_header_list_push_impl(rf_header_list *list,
                                     const uint8_t *name, size_t name_len,
                                     const uint8_t *value, size_t value_len,
                                     size_t max_count, bool enforce_bytes) {
    if (list->len >= max_count) {
        return false;
    }
    if (enforce_bytes) {
        if (name_len > RF_MAX_HEADER_BYTES || value_len > RF_MAX_HEADER_BYTES) {
            return false;
        }
        if (list->total_bytes + name_len + value_len > RF_MAX_HEADER_BYTES) {
            return false;
        }
    }
    if (list->len == list->cap) {
        size_t new_cap = list->cap ? list->cap * 2u : 16u;
        if (new_cap < list->len + 1u) {
            new_cap = list->len + 1u;
        }
        if (new_cap > max_count) {
            new_cap = max_count;
        }
        rf_header_owned *p = (rf_header_owned *)realloc(
            list->items, new_cap * sizeof(rf_header_owned));
        if (!p) {
            return false;
        }
        list->items = p;
        list->cap = new_cap;
    }
    rf_header_owned *slot = &list->items[list->len];
    rf_buf_init(&slot->name);
    rf_buf_init(&slot->value);
    if (!rf_buf_append(&slot->name, name, name_len) ||
        !rf_buf_append(&slot->value, value, value_len)) {
        rf_buf_free(&slot->name);
        rf_buf_free(&slot->value);
        return false;
    }
    list->len++;
    list->total_bytes += name_len + value_len;
    return true;
}

bool rf_header_list_push(rf_header_list *list,
                         const uint8_t *name, size_t name_len,
                         const uint8_t *value, size_t value_len) {
    return rf_header_list_push_impl(list, name, name_len, value, value_len,
                                    RF_MAX_HEADERS, true);
}

bool rf_header_list_push_reserved(rf_header_list *list,
                                  const uint8_t *name, size_t name_len,
                                  const uint8_t *value, size_t value_len) {
    return rf_header_list_push_impl(list, name, name_len, value, value_len,
                                    RF_MAX_HEADERS + 1u, false);
}

bool rf_slice_eq_ci(const uint8_t *a, size_t a_len, const char *lit) {
    size_t b_len = strlen(lit);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0; i < a_len; i++) {
        unsigned char ca = a[i];
        unsigned char cb = (unsigned char)lit[i];
        if (tolower(ca) != tolower(cb)) {
            return false;
        }
    }
    return true;
}

bool rf_header_name_valid(const uint8_t *p, size_t len) {
    if (!p || len == 0) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t c = p[i];
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
                  c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' ||
                  c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool rf_header_value_valid(const uint8_t *p, size_t len) {
    if (len == 0) {
        return true;
    }
    if (!p) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t c = p[i];
        if (c == '\r' || c == '\n' || c == '\0' || c == 0x7fu) {
            return false;
        }
        if (c < 0x20u && c != '\t') {
            return false;
        }
    }
    return true;
}

bool rf_parse_uint64_strict(const uint8_t *p, size_t len, uint64_t *out) {
    if (!p || len == 0) {
        return false;
    }
    while (len > 0 && (*p == ' ' || *p == '\t')) {
        p++;
        len--;
    }
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) {
        len--;
    }
    if (len == 0) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = p[i];
        if (c < '0' || c > '9') {
            return false;
        }
        uint64_t digit = (uint64_t)(c - '0');
        if (v > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        v = v * 10u + digit;
    }
    *out = v;
    return true;
}

const char *rf_status_reason(unsigned status) {
    switch (status) {
        case 100: return "Continue";
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";
        case 202: return "Accepted";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 303: return "See Other";
        case 304: return "Not Modified";
        case 307: return "Temporary Redirect";
        case 308: return "Permanent Redirect";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 406: return "Not Acceptable";
        case 408: return "Request Timeout";
        case 409: return "Conflict";
        case 413: return "Payload Too Large";
        case 415: return "Unsupported Media Type";
        case 416: return "Range Not Satisfiable";
        case 422: return "Unprocessable Content";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:  return "";
    }
}

uint8_t rf_classify_method(const uint8_t *p, size_t len) {
    if (!p || len == 0) {
        return RF_METHOD_OTHER;
    }
    if (len == 3 && memcmp(p, "GET", 3) == 0) return RF_METHOD_GET;
    if (len == 4 && memcmp(p, "HEAD", 4) == 0) return RF_METHOD_HEAD;
    if (len == 4 && memcmp(p, "POST", 4) == 0) return RF_METHOD_POST;
    if (len == 3 && memcmp(p, "PUT", 3) == 0) return RF_METHOD_PUT;
    if (len == 6 && memcmp(p, "DELETE", 6) == 0) return RF_METHOD_DELETE;
    if (len == 5 && memcmp(p, "PATCH", 5) == 0) return RF_METHOD_PATCH;
    if (len == 7 && memcmp(p, "OPTIONS", 7) == 0) return RF_METHOD_OPTIONS;
    return RF_METHOD_OTHER;
}

uint8_t rf_classify_response_route(const rf_response *res) {
    if (!res) {
        return RF_ROUTE_APP;
    }
    if (res->route_class) return res->route_class;
    bool has_content_encoding = false;
    bool is_event_stream = false;
    for (size_t i = 0; i < res->header_count; i++) {
        rf_slice name = res->headers[i].name;
        rf_slice val = res->headers[i].value;
        if (rf_slice_eq_ci(name.ptr, name.len, "content-encoding")) {
            has_content_encoding = true;
        } else if (rf_slice_eq_ci(name.ptr, name.len, "content-type")) {
            if (val.len >= 17 && val.ptr && rf_slice_eq_ci(val.ptr, 17, "text/event-stream")) {
                is_event_stream = true;
            }
        }
    }
    if (res->producer != NULL && (is_event_stream || !has_content_encoding)) {
        return RF_ROUTE_STREAM;
    }
    return RF_ROUTE_APP;
}

size_t rf_obs_sanitize_path(const uint8_t *src, size_t len, char *dst, size_t cap) {
    if (!dst || cap == 0) {
        return 0;
    }
    dst[0] = '\0';
    if (!src || len == 0 || cap == 1) {
        return 0;
    }
    size_t cut = 0;
    while (cut < len && src[cut] != '?' && src[cut] != '#') {
        cut++;
    }
    const uint8_t *p = src;
    size_t n = cut;
    if (n == 0) {
        return 0;
    }
    if (p[0] != '/' && !(n == 1 && p[0] == '*')) {
        size_t scheme = 0;
        bool found = false;
        while (scheme + 2u < n) {
            if (p[scheme] == ':' && p[scheme + 1u] == '/' && p[scheme + 2u] == '/') {
                found = true;
                break;
            }
            scheme++;
        }
        if (!found) {
            return 0;
        }
        size_t after = scheme + 3u;
        const uint8_t *slash = after < n ? (const uint8_t *)memchr(p + after, '/', n - after) : NULL;
        if (!slash) {
            dst[0] = '/';
            dst[1] = '\0';
            return 1;
        }
        n -= (size_t)(slash - p);
        p = slash;
    }
    size_t limit = cap - 1u;
    if (n > limit) {
        n = limit;
    }
    for (size_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        dst[i] = (c >= 0x20u && c < 0x7fu) ? (char)c : '_';
    }
    dst[n] = '\0';
    return n;
}

char *rf_obs_dup_sanitized_path(const uint8_t *src, size_t len) {
    char tmp[RF_OBS_PATH_MAX + 1u];
    size_t n = rf_obs_sanitize_path(src, len, tmp, sizeof(tmp));
    if (n == 0) {
        return NULL;
    }
    char *copy = (char *)malloc(n + 1u);
    if (!copy) {
        return NULL;
    }
    memcpy(copy, tmp, n + 1u);
    return copy;
}

/* Only an HTTP worker can borrow capacity while it waits on a disk writer.
 * Background jobs and application startup have no pool on this thread. */
static uv_key_t worker_pool_key;
static uv_once_t worker_key_once = UV_ONCE_INIT;
static void init_worker_key(void) {
    if (uv_key_create(&worker_pool_key) != 0) abort();
}

static void rf_worker_main(void *arg) {
    rf_job_pool *pool = (rf_job_pool *)arg;
    uv_key_set(&worker_pool_key, pool);
    for (;;) {
        uv_mutex_lock(&pool->lock);
        while (!pool->stopping &&
               (!pool->pending_head || pool->executing >= pool->base_threads + pool->waiting_writers)) {
            uv_cond_wait(&pool->cond, &pool->lock);
        }
        if (!pool->pending_head && pool->stopping) {
            uv_mutex_unlock(&pool->lock);
            return;
        }
        ++pool->executing;
        rf_job *job = pool->pending_head;
        pool->pending_head = job->next;
        if (!pool->pending_head) {
            pool->pending_tail = NULL;
        }
        job->next = NULL;
        uv_mutex_unlock(&pool->lock);

        /* Execute handler, producer pull, or inbound body staging completely off the event loop. */
        if (job->kind == RF_JOB_HANDLER) {
            if (!rf_cancel_is_canceled(job->cancel)) {
                rf_cancel_token *prev_cancel = rf_cancel_set_current(job->cancel);
                pool->server->handler(&job->request, &job->response);
                (void)rf_cancel_set_current(prev_cancel);
            }
            if (job->upload_handle) {
                /* Immediately revoke token and unlink unpublished temp files off-loop. */
                rf_upload_release(job->upload_handle);
                job->upload_handle = NULL;
            }
            if (job->inbound_stream) {
                /* Immediately revoke token and free ring buffer when handler finishes. */
                rf_inbound_handler_release(job->inbound_stream);
                job->inbound_stream = NULL;
            }
        } else if (job->kind == RF_JOB_PULL) {
            size_t written = 0;
            unsigned wait_ms = 0;
            if (rf_cancel_is_canceled(job->cancel)) {
                job->pull_result = RF_END;
                job->pull_written = 0;
                job->pull_wait_ms = 0;
            } else if (job->producer && job->producer->pull && job->pull_buf && job->pull_cap > 0) {
                rf_cancel_token *prev_cancel = rf_cancel_set_current(job->cancel);
                job->pull_result = job->producer->pull(
                    job->producer->context, job->pull_buf, job->pull_cap, &written, &wait_ms);
                (void)rf_cancel_set_current(prev_cancel);
                job->pull_written = written;
                job->pull_wait_ms = wait_ms;
            } else {
                job->pull_result = RF_ERROR;
                job->pull_written = 0;
                job->pull_wait_ms = 0;
            }
        } else if (job->kind == RF_JOB_STAGE) {
            job->stage_err[0] = '\0';
            if (job->stage_do_abort) {
                if (job->stage_writer) {
                    rf_upload_writer_abort(job->stage_writer);
                    job->stage_writer = NULL;
                }
                if (job->stage_handle) {
                    rf_upload_release(job->stage_handle);
                    job->stage_handle = NULL;
                }
                job->stage_status = RF_UPLOAD_OK;
            } else {
                rf_upload_status st = RF_UPLOAD_OK;
                if (job->stage_buf.len > 0) {
                    st = rf_upload_writer_feed(job->stage_writer,
                                               job->stage_buf.data, job->stage_buf.len,
                                               job->stage_err, sizeof(job->stage_err));
                }
                if (st == RF_UPLOAD_OK && job->stage_do_finish) {
                    st = rf_upload_writer_finish(job->stage_writer, &job->stage_handle,
                                                 job->stage_err, sizeof(job->stage_err));
                    /* finish always consumes and frees writer, even on failure. */
                    job->stage_writer = NULL;
                } else if (st != RF_UPLOAD_OK && job->stage_writer) {
                    /* Feed failed: close and unlink partial temp files immediately off-loop. */
                    rf_upload_writer_abort(job->stage_writer);
                    job->stage_writer = NULL;
                }
                job->stage_status = st;
            }
        }

        /* A previously borrowed thread returns to the ordinary runnable budget
         * once the durable writer resumes. */
        uv_mutex_lock(&pool->lock);
        --pool->executing;
        if (pool->done_tail) {
            pool->done_tail->next = job;
        } else {
            pool->done_head = job;
        }
        pool->done_tail = job;
        uv_mutex_unlock(&pool->lock);

        uv_async_send(&pool->server->job_done_async);
    }
}

int rf_http_writer_wait_begin(void) {
    uv_once(&worker_key_once, init_worker_key);
    rf_job_pool *pool = uv_key_get(&worker_pool_key);
    if (!pool) return 0;
    int added = 0;
    uv_mutex_lock(&pool->lock);
    ++pool->waiting_writers;
    if (pool->pending_head) uv_cond_signal(&pool->cond);
    if (!pool->stopping && pool->thread_count < pool->thread_limit &&
        pool->thread_count - pool->waiting_writers < 2) {
        if (uv_thread_create(&pool->threads[pool->thread_count], rf_worker_main, pool) == 0) {
            ++pool->thread_count;
            added = 1;
        }
    }
    uv_mutex_unlock(&pool->lock);
    return added;
}

void rf_http_writer_wait_end(void) {
    rf_job_pool *pool = uv_key_get(&worker_pool_key);
    if (!pool) return;
    uv_mutex_lock(&pool->lock);
    --pool->waiting_writers;
    uv_mutex_unlock(&pool->lock);
}

bool rf_job_pool_start(rf_server *server, unsigned worker_count, unsigned thread_limit) {
    uv_once(&worker_key_once, init_worker_key);
    rf_job_pool *pool = &server->pool;
    memset(pool, 0, sizeof(*pool));
    pool->server = server;

    if (uv_mutex_init(&pool->lock) != 0) {
        return false;
    }
    if (uv_cond_init(&pool->cond) != 0) {
        uv_mutex_destroy(&pool->lock);
        return false;
    }
    pool->initialized = true;
    rf_cancel_runtime_acquire();

    if (worker_count == 0) {
        worker_count = 1;
    }
    pool->base_threads = worker_count;
    pool->thread_limit = thread_limit < worker_count ? worker_count : thread_limit;
    pool->threads = (uv_thread_t *)calloc(pool->thread_limit, sizeof(uv_thread_t));
    if (!pool->threads) {
        rf_job_pool_destroy(server);
        return false;
    }

    for (unsigned i = 0; i < worker_count; i++) {
        if (uv_thread_create(&pool->threads[i], rf_worker_main, pool) != 0) {
            rf_job_pool_stop(server);
            rf_job_pool_destroy(server);
            return false;
        }
        pool->thread_count++;
    }
    return true;
}

void rf_job_pool_stop(rf_server *server) {
    rf_job_pool *pool = &server->pool;
    if (!pool->initialized || server->sched.pool_stopped) {
        return;
    }
    uv_mutex_lock(&pool->lock);
    pool->stopping = true;
    uv_cond_broadcast(&pool->cond);
    uv_mutex_unlock(&pool->lock);

    for (unsigned i = 0; i < pool->thread_count; i++) {
        uv_thread_join(&pool->threads[i]);
    }
    free(pool->threads);
    pool->threads = NULL;
    pool->thread_count = 0;
    rf_cancel_runtime_release();
    rf_sched_set_pool_stopped(&server->sched);
}

void rf_job_pool_destroy(rf_server *server) {
    rf_job_pool *pool = &server->pool;
    if (!pool->initialized) {
        return;
    }
    if (!server->sched.pool_stopped) {
        rf_job_pool_stop(server);
    }
    rf_job *j = pool->pending_head;
    while (j) {
        rf_job *next = j->next;
        rf_job_destroy(j);
        j = next;
    }
    j = pool->done_head;
    while (j) {
        rf_job *next = j->next;
        if (j->kind == RF_JOB_HANDLER) {
            rf_response_free(&j->response);
        }
        rf_job_destroy(j);
        j = next;
    }
    pool->pending_head = pool->pending_tail = NULL;
    pool->done_head = pool->done_tail = NULL;
    uv_cond_destroy(&pool->cond);
    uv_mutex_destroy(&pool->lock);
    pool->initialized = false;
}

rf_job *rf_job_create(rf_server *server, rf_conn *conn, int32_t stream_id,
                      rf_buf *method_buf, rf_buf *target_buf, rf_buf *body_buf,
                      rf_header_list *headers) {
    rf_job *job = (rf_job *)calloc(1, sizeof(rf_job));
    if (!job) {
        return NULL;
    }
    job->kind = RF_JOB_HANDLER;
    job->server = server;
    job->conn = conn;
    job->stream_id = stream_id;

    job->obs_method = rf_classify_method(method_buf->data, method_buf->len);
    job->obs_protocol = stream_id > 0 ? (conn->use_tls ? RF_PROTOCOL_H2 : RF_PROTOCOL_H2C) :
        (llhttp_get_http_minor(&conn->h1.parser) == 0 ? RF_PROTOCOL_HTTP10 : RF_PROTOCOL_HTTP11);
    rf_buf_move(&job->method_buf, method_buf);
    rf_buf_move(&job->target_buf, target_buf);
    rf_buf_move(&job->body_buf, body_buf);

    job->headers_owned = *headers;
    rf_header_list_init(headers);

    if (job->headers_owned.len > 0) {
        job->headers_view = (rf_header *)calloc(job->headers_owned.len, sizeof(rf_header));
        if (!job->headers_view) {
            rf_job_destroy(job);
            return NULL;
        }
        for (size_t i = 0; i < job->headers_owned.len; i++) {
            rf_header_owned *ho = &job->headers_owned.items[i];
            job->headers_view[i].name.ptr = ho->name.len ? ho->name.data : rf_empty_bytes;
            job->headers_view[i].name.len = ho->name.len;
            job->headers_view[i].value.ptr = ho->value.len ? ho->value.data : rf_empty_bytes;
            job->headers_view[i].value.len = ho->value.len;
        }
    }

    job->request.method.ptr = job->method_buf.len ? job->method_buf.data : rf_empty_bytes;
    job->request.method.len = job->method_buf.len;
    job->request.target.ptr = job->target_buf.len ? job->target_buf.data : rf_empty_bytes;
    job->request.target.len = job->target_buf.len;
    job->request.body.ptr = job->body_buf.len ? job->body_buf.data : rf_empty_bytes;
    job->request.body.len = job->body_buf.len;
    job->request.headers = job->headers_view ? job->headers_view : &rf_empty_header;
    job->request.header_count = job->headers_owned.len;

    return job;
}

rf_job *rf_job_create_pull(rf_server *server, rf_conn *conn, int32_t stream_id,
                           rf_producer *producer, size_t cap) {
    rf_job *job = (rf_job *)calloc(1, sizeof(rf_job));
    if (!job) {
        return NULL;
    }
    uint8_t *buf = (uint8_t *)malloc(cap ? cap : 1u);
    if (!buf) {
        free(job);
        return NULL;
    }
    job->kind = RF_JOB_PULL;
    job->server = server;
    job->conn = conn;
    job->stream_id = stream_id;
    job->producer = producer;
    job->pull_buf = buf;
    job->pull_cap = cap;
    return job;
}

rf_job *rf_job_create_stage(rf_server *server, rf_conn *conn, int32_t stream_id,
                            rf_upload_stage *stage) {
    rf_job *job = (rf_job *)calloc(1, sizeof(rf_job));
    if (!job) {
        return NULL;
    }
    job->kind = RF_JOB_STAGE;
    job->server = server;
    job->conn = conn;
    job->stream_id = stream_id;
    job->stage = stage;
    return job;
}

void rf_job_free_request_data(rf_job *job) {
    if (!job) {
        return;
    }
    rf_buf_free(&job->method_buf);
    rf_buf_free(&job->target_buf);
    rf_buf_free(&job->body_buf);
    rf_header_list_free(&job->headers_owned);
    free(job->headers_view);
    job->headers_view = NULL;
    free(job->pull_buf);
    job->pull_buf = NULL;
    job->pull_cap = 0;
    rf_buf_free(&job->stage_buf);
    rf_cancel_unref(&job->cancel);
    job->request.cancel = NULL;
}

void rf_job_destroy(rf_job *job) {
    if (!job) {
        return;
    }
    if (job->producer) {
        rf_producer_free(job->producer);
        job->producer = NULL;
    }
    if (job->upload_handle) {
        rf_upload_release(job->upload_handle);
        job->upload_handle = NULL;
    }
    if (job->inbound_stream) {
        rf_inbound_handler_release(job->inbound_stream);
        job->inbound_stream = NULL;
    }
    if (job->stage_writer) {
        rf_upload_writer_abort(job->stage_writer);
        job->stage_writer = NULL;
    }
    if (job->stage_handle) {
        rf_upload_release(job->stage_handle);
        job->stage_handle = NULL;
    }
    rf_job_free_request_data(job);
    free(job);
}

static bool rf_job_pool_enqueue_locked(rf_server *server, rf_job *job) {
    if (job->conn) {
        job->conn->pending_jobs++;
    }

    rf_job_pool *pool = &server->pool;
    uv_mutex_lock(&pool->lock);
    job->next = NULL;
    if (pool->pending_tail) {
        pool->pending_tail->next = job;
    } else {
        pool->pending_head = job;
    }
    pool->pending_tail = job;
    uv_cond_signal(&pool->cond);
    uv_mutex_unlock(&pool->lock);
    return true;
}

bool rf_job_pool_submit(rf_server *server, rf_job *job) {
    if (!rf_sched_admit_handler_job(&server->sched)) {
        return false;
    }
    return rf_job_pool_enqueue_locked(server, job);
}

bool rf_job_pool_submit_pull(rf_server *server, rf_job *job, rf_sched_stream *st) {
    if (!rf_sched_admit_pull_job(&server->sched, st)) {
        return false;
    }
    return rf_job_pool_enqueue_locked(server, job);
}

bool rf_job_pool_submit_stage(rf_server *server, rf_job *job) {
    if (server->sched.pool_stopped) {
        return false;
    }
    server->active_stage_jobs++;
    return rf_job_pool_enqueue_locked(server, job);
}

rf_job *rf_job_pool_drain_done(rf_server *server) {
    rf_job_pool *pool = &server->pool;
    uv_mutex_lock(&pool->lock);
    rf_job *head = pool->done_head;
    pool->done_head = NULL;
    pool->done_tail = NULL;
    uv_mutex_unlock(&pool->lock);
    return head;
}
