#include "transport_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(NGHTTP2_VERSION_NUM) && NGHTTP2_VERSION_NUM >= 0x013b00
typedef nghttp2_ssize rf_h2_ssize;
typedef nghttp2_data_provider2 rf_h2_data_provider;
#define rf_h2_submit_response nghttp2_submit_response2
#define rf_h2_mem_send nghttp2_session_mem_send2
#define rf_h2_mem_recv nghttp2_session_mem_recv2
#else
typedef ssize_t rf_h2_ssize;
typedef nghttp2_data_provider rf_h2_data_provider;
#define rf_h2_submit_response nghttp2_submit_response
#define rf_h2_mem_send nghttp2_session_mem_send
#define rf_h2_mem_recv nghttp2_session_mem_recv
#endif

static rf_h2_stream *rf_h2_stream_create(rf_conn *conn, int32_t stream_id) {
    rf_h2_stream *st = (rf_h2_stream *)calloc(1, sizeof(rf_h2_stream));
    if (!st) {
        return NULL;
    }
    st->stream_id = stream_id;

    st->next = conn->h2.streams_head;
    if (conn->h2.streams_head) {
        conn->h2.streams_head->prev = st;
    }
    conn->h2.streams_head = st;
    conn->h2.active_streams++;

    if (stream_id > conn->h2.last_stream_id) {
        conn->h2.last_stream_id = stream_id;
    }
    return st;
}

static void rf_h2_stream_destroy(rf_conn *conn, rf_h2_stream *st) {
    if (!st) {
        return;
    }
    if (st->prev) {
        st->prev->next = st->next;
    } else {
        conn->h2.streams_head = st->next;
    }
    if (st->next) {
        st->next->prev = st->prev;
    }
    st->prev = NULL;
    st->next = NULL;

    if (conn->h2.active_streams > 0) {
        conn->h2.active_streams--;
    }

    rf_buf_free(&st->method_buf);
    rf_buf_free(&st->target_buf);
    rf_buf_free(&st->authority_buf);
    rf_buf_free(&st->body_buf);
    rf_header_list_free(&st->headers);

    if (st->has_response) {
        rf_response_free(&st->response);
        st->has_response = false;
    }
    free(st);
}

static rf_h2_ssize h2_data_read_cb(nghttp2_session *session,
                                   int32_t stream_id,
                                   uint8_t *buf,
                                   size_t length,
                                   uint32_t *data_flags,
                                   nghttp2_data_source *source,
                                   void *user_data) {
    (void)session;
    (void)stream_id;
    (void)user_data;

    rf_h2_stream *st = (rf_h2_stream *)source->ptr;
    if (!st || !st->has_response || !st->response.body.ptr) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }

    size_t total = st->response.body.len;
    if (st->body_offset >= total) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }

    size_t rem = total - st->body_offset;
    size_t to_copy = rem < length ? rem : length;
    memcpy(buf, st->response.body.ptr + st->body_offset, to_copy);
    st->body_offset += to_copy;

    if (st->body_offset >= total) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    }
    return (rf_h2_ssize)to_copy;
}

static bool rf_h2_header_forbidden(const uint8_t *name, size_t len,
                                   const uint8_t *val, size_t val_len) {
    if (rf_slice_eq_ci(name, len, "connection") ||
        rf_slice_eq_ci(name, len, "keep-alive") ||
        rf_slice_eq_ci(name, len, "proxy-connection") ||
        rf_slice_eq_ci(name, len, "transfer-encoding") ||
        rf_slice_eq_ci(name, len, "upgrade")) {
        return true;
    }
    if (rf_slice_eq_ci(name, len, "te") && !rf_slice_eq_ci(val, val_len, "trailers")) {
        return true;
    }
    return false;
}

static void rf_h2_trim_ows(const uint8_t **ptr, size_t *len) {
    const uint8_t *p = *ptr;
    size_t l = *len;
    while (l > 0 && (p[0] == ' ' || p[0] == '\t')) {
        p++;
        l--;
    }
    while (l > 0 && (p[l - 1] == ' ' || p[l - 1] == '\t')) {
        l--;
    }
    *ptr = p;
    *len = l;
}

static bool rf_h2_submit_stream_response(rf_conn *conn, rf_h2_stream *st) {
    rf_response *r = &st->response;
    unsigned status = (r->status >= 100u && r->status <= 999u) ? r->status : 500u;
    bool no_body_status = (status < 200u || status == 204u || status == 304u);
    size_t hdr_count = r->headers ? r->header_count : 0;
    size_t body_len = r->body.ptr ? r->body.len : 0;

    char status_str[16];
    int status_len = snprintf(status_str, sizeof(status_str), "%u", status);
    if (status_len <= 0) {
        return false;
    }

    char cl_str[32];
    int cl_len = snprintf(cl_str, sizeof(cl_str), "%zu", body_len);
    if (cl_len <= 0) {
        return false;
    }

    /* Count total name bytes needed for lowercase header names. */
    size_t lower_bytes = 0;
    for (size_t i = 0; i < hdr_count; i++) {
        lower_bytes += r->headers[i].name.len;
    }

    size_t max_nv = 2u + hdr_count;
    nghttp2_nv *nva = (nghttp2_nv *)calloc(max_nv, sizeof(nghttp2_nv));
    uint8_t *lower_buf = (uint8_t *)malloc(lower_bytes ? lower_bytes : 1u);
    if (!nva || !lower_buf) {
        free(nva);
        free(lower_buf);
        return false;
    }

    size_t nvlen = 0;
    size_t lower_off = 0;
    bool handler_sent_cl = false;

    /* :status MUST be the first header. */
    nva[nvlen].name = (uint8_t *)":status";
    nva[nvlen].namelen = 7;
    nva[nvlen].value = (uint8_t *)status_str;
    nva[nvlen].valuelen = (size_t)status_len;
    nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
    nvlen++;

    for (size_t i = 0; i < hdr_count; i++) {
        rf_slice name = r->headers[i].name;
        rf_slice value = r->headers[i].value;
        if (!rf_header_name_valid(name.ptr, name.len) ||
            !rf_header_value_valid(value.ptr, value.len)) {
            continue;
        }
        if (rf_h2_header_forbidden(name.ptr, name.len, value.ptr, value.len)) {
            continue;
        }

        const uint8_t *vptr = value.ptr ? value.ptr : rf_empty_bytes;
        size_t vlen = value.len;
        rf_h2_trim_ows(&vptr, &vlen);

        if (rf_slice_eq_ci(name.ptr, name.len, "content-length")) {
            if (st->is_head && body_len == 0 && !no_body_status && !handler_sent_cl) {
                uint64_t parsed = 0;
                if (rf_parse_uint64_strict(vptr, vlen, &parsed)) {
                    handler_sent_cl = true;
                } else {
                    continue;
                }
            } else {
                continue;
            }
        }

        uint8_t *lname = lower_buf + lower_off;
        for (size_t j = 0; j < name.len; j++) {
            lname[j] = (uint8_t)tolower(name.ptr[j]);
        }
        lower_off += name.len;

        nva[nvlen].name = lname;
        nva[nvlen].namelen = name.len;
        nva[nvlen].value = (uint8_t *)vptr;
        nva[nvlen].valuelen = vlen;
        nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
        nvlen++;
    }

    if (!no_body_status && !(st->is_head && handler_sent_cl)) {
        nva[nvlen].name = (uint8_t *)"content-length";
        nva[nvlen].namelen = 14;
        nva[nvlen].value = (uint8_t *)cl_str;
        nva[nvlen].valuelen = (size_t)cl_len;
        nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
        nvlen++;
    }

    rf_h2_data_provider prd;
    rf_h2_data_provider *prd_ptr = NULL;
    if (!no_body_status && !st->is_head && body_len > 0) {
        st->body_offset = 0;
        prd.source.ptr = st;
        prd.read_callback = h2_data_read_cb;
        prd_ptr = &prd;
    }

    int rc = rf_h2_submit_response(conn->h2.session, st->stream_id, nva, nvlen, prd_ptr);
    free(nva);
    free(lower_buf);

    if (rc != 0) {
        nghttp2_submit_rst_stream(conn->h2.session, NGHTTP2_FLAG_NONE,
                                  st->stream_id, NGHTTP2_INTERNAL_ERROR);
        return false;
    }
    return true;
}

static void rf_h2_submit_simple_response(rf_conn *conn, rf_h2_stream *st,
                                         unsigned status, const char *body) {
    if (st->responded) {
        return;
    }
    st->responded = true;

    rf_response res;
    memset(&res, 0, sizeof(res));
    res.status = status;

    size_t blen = body ? strlen(body) : 0;
    if (blen > 0) {
        uint8_t *bcopy = (uint8_t *)malloc(blen);
        if (bcopy) {
            memcpy(bcopy, body, blen);
            res.body.ptr = bcopy;
            res.body.len = blen;
        }
    }

    rf_header *hdr = (rf_header *)calloc(1, sizeof(rf_header));
    uint8_t *n = (uint8_t *)malloc(12);
    uint8_t *v = (uint8_t *)malloc(10);
    if (hdr && n && v) {
        memcpy(n, "content-type", 12);
        memcpy(v, "text/plain", 10);
        hdr[0].name.ptr = n;
        hdr[0].name.len = 12;
        hdr[0].value.ptr = v;
        hdr[0].value.len = 10;
        res.headers = hdr;
        res.header_count = 1;
    } else {
        free(hdr);
        free(n);
        free(v);
    }

    if (st->has_response) {
        rf_response_free(&st->response);
    }
    st->response = res;
    st->has_response = true;
    (void)rf_h2_submit_stream_response(conn, st);
}

static int h2_on_begin_headers_cb(nghttp2_session *session,
                                  const nghttp2_frame *frame,
                                  void *user_data) {
    rf_conn *conn = (rf_conn *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
        return 0;
    }
    rf_h2_stream *st = rf_h2_stream_create(conn, frame->hd.stream_id);
    if (!st) {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    if (nghttp2_session_set_stream_user_data(session, frame->hd.stream_id, st) != 0) {
        rf_h2_stream_destroy(conn, st);
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h2_on_header_cb(nghttp2_session *session,
                           const nghttp2_frame *frame,
                           const uint8_t *name, size_t namelen,
                           const uint8_t *value, size_t valuelen,
                           uint8_t flags,
                           void *user_data) {
    (void)flags;
    rf_conn *conn = (rf_conn *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
        return 0;
    }

    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        session, frame->hd.stream_id);
    if (!st) {
        return 0;
    }

    if (namelen > 0 && name[0] == ':') {
        if (namelen == 7 && memcmp(name, ":method", 7) == 0) {
            if (valuelen > 64u || st->method_buf.len > 0) {
                st->hdr_too_large = true;
                return 0;
            }
            if (!rf_buf_append(&st->method_buf, value, valuelen)) {
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        } else if (namelen == 5 && memcmp(name, ":path", 5) == 0) {
            if (valuelen > RF_MAX_HEADER_BYTES || st->target_buf.len > 0) {
                st->hdr_too_large = true;
                return 0;
            }
            if (!rf_buf_append(&st->target_buf, value, valuelen)) {
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        } else if (namelen == 10 && memcmp(name, ":authority", 10) == 0) {
            if (valuelen > RF_MAX_HEADER_BYTES) {
                st->hdr_too_large = true;
                return 0;
            }
            rf_buf_clear(&st->authority_buf);
            if (!rf_buf_append(&st->authority_buf, value, valuelen)) {
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        }
        return 0;
    }

    if (rf_slice_eq_ci(name, namelen, "host")) {
        st->has_host_header = true;
    }
    if (rf_slice_eq_ci(name, namelen, "content-length")) {
        uint64_t cl = 0;
        if (!rf_parse_uint64_strict(value, valuelen, &cl)) {
            st->hdr_too_large = true;
            return 0;
        }
        if (cl > (uint64_t)conn->server->max_body_bytes) {
            st->too_large = true;
        }
    }

    if (!st->hdr_too_large && !st->too_large) {
        if (!rf_header_list_push(&st->headers, name, namelen, value, valuelen)) {
            st->hdr_too_large = true;
        }
    }
    return 0;
}

static int h2_on_data_chunk_recv_cb(nghttp2_session *session,
                                    uint8_t flags,
                                    int32_t stream_id,
                                    const uint8_t *data,
                                    size_t len,
                                    void *user_data) {
    (void)flags;
    rf_conn *conn = (rf_conn *)user_data;
    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(session, stream_id);
    if (!st || st->too_large || st->hdr_too_large || st->responded) {
        return 0;
    }

    size_t max_body = conn->server->max_body_bytes;
    if (len > max_body || st->body_buf.len > max_body - len) {
        rf_buf_free(&st->body_buf);
        st->too_large = true;
        rf_h2_submit_simple_response(conn, st, 413, "Payload Too Large");
        return 0;
    }

    if (!rf_buf_append(&st->body_buf, data, len)) {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h2_on_frame_recv_cb(nghttp2_session *session,
                               const nghttp2_frame *frame,
                               void *user_data) {
    rf_conn *conn = (rf_conn *)user_data;
    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        session, frame->hd.stream_id);
    if (!st) {
        return 0;
    }

    if (frame->hd.type == NGHTTP2_HEADERS &&
        frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        if (st->too_large && !st->responded) {
            rf_h2_submit_simple_response(conn, st, 413, "Payload Too Large");
        } else if (st->hdr_too_large && !st->responded) {
            rf_h2_submit_simple_response(conn, st, 431, "Request Header Fields Too Large");
        }
    }

    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        if (st->responded || st->waiting_job) {
            return 0;
        }
        if (st->too_large) {
            rf_h2_submit_simple_response(conn, st, 413, "Payload Too Large");
            return 0;
        }
        if (st->hdr_too_large) {
            rf_h2_submit_simple_response(conn, st, 431, "Request Header Fields Too Large");
            return 0;
        }
        if (st->method_buf.len == 0 || st->target_buf.len == 0) {
            rf_h2_submit_simple_response(conn, st, 400, "Bad Request");
            return 0;
        }
        if (!st->has_host_header && st->authority_buf.len > 0) {
            (void)rf_header_list_push(&st->headers,
                                      (const uint8_t *)"host", 4,
                                      st->authority_buf.data, st->authority_buf.len);
        }

        if (conn->server->shutting_down || conn->server->active_jobs >= conn->server->max_jobs) {
            rf_h2_submit_simple_response(conn, st, 503, "Service Unavailable");
            return 0;
        }

        st->is_head = rf_slice_eq_ci(st->method_buf.data, st->method_buf.len, "head");
        rf_job *job = rf_job_create(conn->server, conn, st->stream_id,
                                    &st->method_buf, &st->target_buf, &st->body_buf,
                                    &st->headers);
        if (!job) {
            rf_h2_submit_simple_response(conn, st, 500, "Internal Server Error");
            return 0;
        }
        if (!rf_job_pool_submit(conn->server, job)) {
            rf_job_destroy(job);
            rf_h2_submit_simple_response(conn, st, 503, "Service Unavailable");
            return 0;
        }
        st->waiting_job = true;
    }
    return 0;
}

static int h2_on_frame_send_cb(nghttp2_session *session,
                               const nghttp2_frame *frame,
                               void *user_data) {
    (void)user_data;
    /* RFC 9113 §8.1: after sending a complete early 413/431 response, politely abort unread upload. */
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
            session, frame->hd.stream_id);
        if (st && (st->too_large || st->hdr_too_large)) {
            nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                      frame->hd.stream_id, NGHTTP2_NO_ERROR);
        }
    }
    return 0;
}

static int h2_on_stream_close_cb(nghttp2_session *session,
                                 int32_t stream_id,
                                 uint32_t error_code,
                                 void *user_data) {
    (void)error_code;
    rf_conn *conn = (rf_conn *)user_data;
    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(session, stream_id);
    if (st) {
        nghttp2_session_set_stream_user_data(session, stream_id, NULL);
        rf_h2_stream_destroy(conn, st);
    }

    if (conn->h2.goaway_sent && conn->h2.active_streams == 0 && conn->pending_jobs == 0) {
        /* Never call rf_conn_close re-entrantly inside an nghttp2 callback;
         * rf_h2_pump_send will flush remaining frames and then close cleanly. */
        conn->close_after_write = true;
    }
    return 0;
}

bool rf_h2_init(rf_conn *conn) {
    memset(&conn->h2, 0, sizeof(conn->h2));

    nghttp2_session_callbacks *cbs = NULL;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
        return false;
    }
    nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, h2_on_begin_headers_cb);
    nghttp2_session_callbacks_set_on_header_callback(cbs, h2_on_header_cb);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, h2_on_data_chunk_recv_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h2_on_frame_recv_cb);
    nghttp2_session_callbacks_set_on_frame_send_callback(cbs, h2_on_frame_send_cb);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h2_on_stream_close_cb);

    int rc = nghttp2_session_server_new(&conn->h2.session, cbs, conn);
    nghttp2_session_callbacks_del(cbs);
    if (rc != 0) {
        conn->h2.session = NULL;
        return false;
    }

    uint32_t max_streams = conn->server->max_jobs < 128u ? conn->server->max_jobs : 128u;
    if (max_streams == 0) {
        max_streams = 1;
    }
    nghttp2_settings_entry iv[2] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_streams},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 256u * 1024u}
    };
    if (nghttp2_submit_settings(conn->h2.session, NGHTTP2_FLAG_NONE, iv, 2) != 0) {
        rf_h2_cleanup(conn);
        return false;
    }
    /* Increase connection-level receive window for high-throughput binary uploads. */
    (void)nghttp2_submit_window_update(conn->h2.session, NGHTTP2_FLAG_NONE, 0, 1024 * 1024);

    rf_h2_pump_send(conn);
    return !conn->closing;
}

void rf_h2_cleanup(rf_conn *conn) {
    if (conn->h2.session) {
        nghttp2_session_del(conn->h2.session);
        conn->h2.session = NULL;
    }
    while (conn->h2.streams_head) {
        rf_h2_stream_destroy(conn, conn->h2.streams_head);
    }
    conn->h2.active_streams = 0;
    conn->h2.goaway_sent = false;
}

void rf_h2_pump_send(rf_conn *conn) {
    if (conn->closing || !conn->h2.session) {
        return;
    }

    while (!conn->closing && conn->wire_out.len < RF_WRITE_CHUNK_BYTES) {
        const uint8_t *out = NULL;
        rf_h2_ssize n = rf_h2_mem_send(conn->h2.session, &out);
        if (n < 0) {
            rf_conn_close(conn);
            return;
        }
        if (n == 0) {
            break;
        }
        if (!rf_conn_write_app(conn, out, (size_t)n)) {
            rf_conn_close(conn);
            return;
        }
    }

    if (!conn->closing) {
        rf_conn_flush_wire(conn);
        if (!conn->closing &&
            conn->pending_jobs == 0 &&
            conn->h2.active_streams == 0 &&
            nghttp2_session_want_read(conn->h2.session) == 0 &&
            nghttp2_session_want_write(conn->h2.session) == 0) {
            rf_conn_initiate_close_after_write(conn);
        }
    }
}

void rf_h2_on_data(rf_conn *conn, const uint8_t *data, size_t len) {
    if (conn->closing || !conn->h2.session || len == 0) {
        return;
    }
    rf_h2_ssize rv = rf_h2_mem_recv(conn->h2.session, data, len);
    if (rv < 0) {
        rf_conn_close(conn);
        return;
    }
    rf_h2_pump_send(conn);
}

void rf_h2_on_job_done(rf_conn *conn, int32_t stream_id, rf_response *res) {
    if (conn->closing || !conn->h2.session) {
        rf_response_free(res);
        return;
    }

    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        conn->h2.session, stream_id);
    if (!st) {
        /* Stream was reset/closed while handler was running; release allocations cleanly. */
        rf_response_free(res);
        return;
    }

    st->waiting_job = false;
    st->responded = true;
    if (st->has_response) {
        rf_response_free(&st->response);
    }
    st->response = *res;
    memset(res, 0, sizeof(*res));
    st->has_response = true;

    (void)rf_h2_submit_stream_response(conn, st);
    rf_h2_pump_send(conn);
}

void rf_h2_on_write_complete(rf_conn *conn) {
    if (conn->closing || !conn->h2.session) {
        return;
    }
    rf_h2_pump_send(conn);
}

static bool rf_h2_has_inflight_work(const rf_conn *conn) {
    if (conn->pending_jobs > 0) {
        return true;
    }
    for (const rf_h2_stream *st = conn->h2.streams_head; st != NULL; st = st->next) {
        if (st->waiting_job || st->has_response) {
            return true;
        }
    }
    return false;
}

void rf_h2_on_server_shutdown(rf_conn *conn) {
    if (conn->closing || !conn->h2.session) {
        rf_conn_close(conn);
        return;
    }
    if (!conn->h2.goaway_sent) {
        conn->h2.goaway_sent = true;
        (void)nghttp2_submit_goaway(conn->h2.session, NGHTTP2_FLAG_NONE,
                                    conn->h2.last_stream_id, NGHTTP2_NO_ERROR, NULL, 0);
        rf_h2_pump_send(conn);
    }
    if (!conn->closing && !rf_h2_has_inflight_work(conn)) {
        rf_conn_initiate_close_after_write(conn);
    }
}
