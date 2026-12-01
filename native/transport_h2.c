#include "transport_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void rf_h2_observe_once(rf_conn *conn, rf_h2_stream *st, rf_terminal_code terminal) {
    if (!st->response_observed && st->response_status != 0) {
        st->response_observed = true;
        const char *path = st->obs_path;
        rf_report(conn, st->response_status, st->response_bytes_sent, terminal,
                  st->stream_start_ms, st->obs_method, st->obs_protocol, st->obs_route_class,
                  (rf_slice){(const uint8_t *)path, path ? strlen(path) : 0});
    }
}

static rf_h2_stream *rf_h2_stream_create(rf_conn *conn, int32_t stream_id) {
    rf_h2_stream *st = (rf_h2_stream *)calloc(1, sizeof(rf_h2_stream));
    if (!st) {
        return NULL;
    }
    uint64_t now = rf_server_now_ms(conn->server);
    st->stream_id = stream_id;
    st->obs_protocol=conn->use_tls ? RF_PROTOCOL_H2 : RF_PROTOCOL_H2C;
    st->obs_route_class=RF_ROUTE_TRANSPORT;
    st->declared_content_length = -1;
    st->producer_length = -1;
    st->stream_start_ms = now;
    st->last_rx_ms = now;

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
    if (st->cancel) {
        rf_cancel_fire(st->cancel);
        rf_cancel_unref(&st->cancel);
    }
    if (st->stage_unconsumed_bytes > 0 && conn->h2.session && !conn->closing) {
        (void)nghttp2_session_consume_connection(conn->h2.session, st->stage_unconsumed_bytes);
    }
    st->stage_unconsumed_bytes = 0;
    rf_stage_abort_and_detach(&st->stage);
    st->waiting_stage = false;
    if (st->inbound_unconsumed_bytes > 0 && conn->h2.session && !conn->closing) {
        (void)nghttp2_session_consume_connection(conn->h2.session, st->inbound_unconsumed_bytes);
    }
    st->inbound_unconsumed_bytes = 0;
    if (st->inbound) {
        rf_inbound_cancel(st->inbound, RF_INBOUND_ERR_CANCELED,
                          "HTTP/2 stream reset or connection closed");
        rf_inbound_transport_detach(&st->inbound);
    }
    (void)rf_sched_stream_close(&conn->server->sched, &st->sched_stream, 1u);
    rf_wait_timer_cancel(&st->wait_timer);
    if (st->responded && !st->response_observed) {
        rf_h2_observe_once(conn, st, RF_TERMINAL_DISCONNECT);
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

    free(st->obs_path);
    rf_buf_free(&st->method_buf);
    rf_buf_free(&st->target_buf);
    rf_buf_free(&st->authority_buf);
    rf_buf_free(&st->body_buf);
    rf_buf_free(&st->pull_buf);
    rf_header_list_free(&st->headers);

    if (st->has_response) {
        /* If pull_in_flight is true, response.producer is NULL and owned by the pull job. */
        rf_response_free(&st->response);
        st->has_response = false;
    }
    free(st);
}

static nghttp2_ssize h2_data_read_cb(nghttp2_session *session,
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
    if (!st || !st->has_response) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }

    if (st->producer_mode) {
        if (st->pull_offset < st->pull_buf.len) {
            size_t rem = st->pull_buf.len - st->pull_offset;
            size_t to_copy = rem < length ? rem : length;
            memcpy(buf, st->pull_buf.data + st->pull_offset, to_copy);
            st->pull_offset += to_copy;
            st->response_bytes_sent += to_copy;
            st->stall_since_ms = 0;
            if (st->pull_offset >= st->pull_buf.len) {
                rf_buf_free(&st->pull_buf);
                st->pull_offset = 0;
                if (st->sched_stream.state == RF_STREAM_EOF) {
                    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
                }
            }
            return (nghttp2_ssize)to_copy;
        }
        if (st->sched_stream.state == RF_STREAM_EOF) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        st->data_deferred = true;
        st->needs_pull = true;
        return NGHTTP2_ERR_DEFERRED;
    }

    if (!st->response.body.ptr) {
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
    st->response_bytes_sent += to_copy;
    st->stall_since_ms = 0;

    if (st->body_offset >= total) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    }
    return (nghttp2_ssize)to_copy;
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
    bool has_producer = (r->producer != NULL);
    bool send_body = (!no_body_status && !st->is_head);

    st->response_status = status;
    st->response_bytes_sent = 0;
    st->response_observed = false;
    st->producer_mode = false;
    st->producer_length = has_producer ? r->producer->length : -1;
    st->data_deferred = false;
    st->needs_pull = false;
    st->stall_since_ms = 0;
    rf_buf_clear(&st->pull_buf);
    st->pull_offset = 0;

    char status_str[16];
    int status_len = snprintf(status_str, sizeof(status_str), "%u", status);
    if (status_len <= 0) {
        rf_h2_observe_once(conn, st, RF_TERMINAL_ERROR);
        return false;
    }

    char cl_str[32];
    int cl_len = 0;
    bool emit_cl = false;
    if (has_producer) {
        if (!no_body_status && r->producer->length >= 0) {
            cl_len = snprintf(cl_str, sizeof(cl_str), "%lld", (long long)r->producer->length);
            emit_cl = (cl_len > 0);
        }
    } else if (!no_body_status) {
        cl_len = snprintf(cl_str, sizeof(cl_str), "%zu", body_len);
        emit_cl = (cl_len > 0);
    }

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
        rf_h2_observe_once(conn, st, RF_TERMINAL_ERROR);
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
            bool allow_head_cl = st->is_head &&
                                 (!has_producer || r->producer->length < 0) &&
                                 body_len == 0 && !no_body_status && !handler_sent_cl;
            if (allow_head_cl) {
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

    if (emit_cl && !(st->is_head && handler_sent_cl)) {
        nva[nvlen].name = (uint8_t *)"content-length";
        nva[nvlen].namelen = 14;
        nva[nvlen].value = (uint8_t *)cl_str;
        nva[nvlen].valuelen = (size_t)cl_len;
        nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
        nvlen++;
    }

    nghttp2_data_provider2 prd;
    nghttp2_data_provider2 *prd_ptr = NULL;
    if (has_producer && send_body) {
        st->producer_mode = true;
        prd.source.ptr = st;
        prd.read_callback = h2_data_read_cb;
        prd_ptr = &prd;
    } else if (!has_producer && send_body && body_len > 0) {
        st->body_offset = 0;
        prd.source.ptr = st;
        prd.read_callback = h2_data_read_cb;
        prd_ptr = &prd;
    }

    int rc = nghttp2_submit_response2(conn->h2.session, st->stream_id, nva, nvlen, prd_ptr);
    free(nva);
    free(lower_buf);

    if (rc != 0) {
        (void)rf_sched_stream_close(&conn->server->sched, &st->sched_stream, 1u);
        rf_h2_observe_once(conn, st, RF_TERMINAL_ERROR);
        nghttp2_submit_rst_stream(conn->h2.session, NGHTTP2_FLAG_NONE,
                                  st->stream_id, NGHTTP2_INTERNAL_ERROR);
        return false;
    }
    rf_response_release_headers(&st->response, st->producer_mode);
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

static void rf_h2_fail_stream(rf_conn *conn, rf_h2_stream *st, rf_terminal_code terminal,
                              uint32_t rst_code) {
    rf_h2_observe_once(conn, st, terminal);
    if (conn->h2.session) {
        (void)nghttp2_submit_rst_stream(conn->h2.session, NGHTTP2_FLAG_NONE,
                                        st->stream_id, rst_code);
        rf_h2_pump_send(conn);
    }
}

bool rf_h2_try_submit_pull(rf_conn *conn, int32_t stream_id) {
    if (conn->closing || !conn->h2.session) {
        return false;
    }
    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        conn->h2.session, stream_id);
    if (!st || !st->producer_mode || st->sched_stream.state != RF_STREAM_IDLE) {
        return false;
    }
    /* Outbound backpressure: never pull ahead if TCP pipe is full or stream still has unsent data. */
    if (rf_conn_outbound_backpressured(conn)) {
        st->needs_pull = true;
        return false;
    }
    if (st->pull_offset < st->pull_buf.len) {
        return false;
    }
    st->needs_pull = false;

    if (!st->response.producer) {
        rf_sched_record_drop(&conn->server->sched, RF_DROP_PRODUCER_ERROR);
        rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
        return false;
    }

    rf_server *server = conn->server;
    rf_producer *prod = st->response.producer;
    if (st->after_data_revision_ms) {
        rf_sched_pull_action act = rf_sched_park_after_data(&server->sched, &st->sched_stream,
            prod->wake_epoch, st->after_data_revision_ms, rf_wake_epoch(), rf_server_now_ms(server));
        st->after_data_revision_ms = 0;
        if (act.kind == RF_PULL_ACT_START_REV_WAIT) {
            if (!rf_wait_timer_arm(&st->wait_timer, conn, st->stream_id, act.timer_ms)) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
            }
        }
        return true;
    }
    rf_job *job = rf_job_create_pull(server, conn, st->stream_id, prod, RF_PULL_CHUNK_BYTES);
    if (!job) {
        rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
        rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
        return false;
    }

    /* Transfer exclusive producer ownership to pull job until it returns. */
    job->cancel = rf_cancel_ref(st->cancel);
    st->response.producer = NULL;
    if (!rf_job_pool_submit_pull(server, job, &st->sched_stream)) {
        st->response.producer = job->producer;
        job->producer = NULL;
        rf_job_destroy(job);
        (void)rf_sched_stream_request_pull(&server->sched, &st->sched_stream,
                                           rf_server_now_ms(server));
        return false;
    }
    return true;
}

void rf_h2_on_wait_timer(rf_conn *conn, int32_t stream_id) {
    if (conn->closing || !conn->h2.session) {
        return;
    }
    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        conn->h2.session, stream_id);
    if (!st) {
        return;
    }
    st->wait_timer = NULL;
    uint32_t act = rf_sched_stream_on_timer(&conn->server->sched, &st->sched_stream,
                                            rf_server_now_ms(conn->server));
    if (act != RF_TIMER_ACT_ENQUEUED || !st->producer_mode) {
        return;
    }
    st->needs_pull = true;
    if (!rf_conn_outbound_backpressured(conn)) {
        rf_server_drain_pull_ready(conn->server);
    }
}

bool rf_h2_on_revision_wake(rf_conn *conn, int32_t stream_id) {
    if (conn->closing || !conn->h2.session) {
        return false;
    }
    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        conn->h2.session, stream_id);
    if (!st) {
        return false;
    }
    /* This stream will commonly park again on the next frame. */
    if (st->wait_timer) uv_timer_stop(&st->wait_timer->timer);
    if (!st->producer_mode || st->sched_stream.state != RF_STREAM_IDLE) {
        return false;
    }
    st->needs_pull = true;
    return !rf_conn_outbound_backpressured(conn);
}

void rf_h2_on_pull_done(rf_conn *conn, rf_job *job) {
    rf_server *server = conn->server;
    if (conn->closing || !conn->h2.session) {
        rf_sched_pull_complete_orphaned(&server->sched);
        rf_producer_free(job->producer);
        job->producer = NULL;
        return;
    }

    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        conn->h2.session, job->stream_id);
    if (!st) {
        rf_sched_pull_complete_orphaned(&server->sched);
        rf_producer_free(job->producer);
        job->producer = NULL;
        rf_h2_check_drain_complete(conn);
        return;
    }

    uint64_t snap_epoch = job->producer ? job->producer->wake_epoch : 0;
    uint64_t cur_epoch = (job->pull_result == RF_WAIT_REVISION) ? rf_wake_epoch() : 0;
    rf_sched_pull_action act = rf_sched_stream_on_pull_result(
        &server->sched, &st->sched_stream,
        (uint32_t)(job->pull_result == RF_DATA_THEN_REVISION ? RF_DATA : job->pull_result), snap_epoch, job->pull_wait_ms,
        cur_epoch, rf_server_now_ms(server));

    if (act.kind == RF_PULL_ACT_DROP_LATE) {
        rf_producer_free(job->producer);
        job->producer = NULL;
        rf_h2_check_drain_complete(conn);
        return;
    }

    st->response.producer = job->producer;
    job->producer = NULL;

    switch ((rf_sched_pull_action_kind)act.kind) {
        case RF_PULL_ACT_EMIT_DATA: {
            if (job->pull_result == RF_DATA_THEN_REVISION)
                st->after_data_revision_ms = job->pull_wait_ms ? job->pull_wait_ms : 1;
            size_t n = job->pull_written;
            if (n == 0 || n > job->pull_cap) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
                return;
            }
            uint64_t buffered = st->pull_buf.len - st->pull_offset;
            if (st->producer_length >= 0 &&
                (st->response_bytes_sent + buffered > (uint64_t)st->producer_length ||
                 n > (uint64_t)st->producer_length - (st->response_bytes_sent + buffered))) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
                return;
            }
            if (!rf_buf_append(&st->pull_buf, job->pull_buf, n)) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
                return;
            }
            if (st->data_deferred) {
                st->data_deferred = false;
                (void)nghttp2_session_resume_data(conn->h2.session, st->stream_id);
            }
            if (!conn->pump_queued) {
                conn->pump_queued = true;
                conn->next_pump = server->pending_pumps;
                server->pending_pumps = conn;
            }
            break;
        }
        case RF_PULL_ACT_START_TIMER:
        case RF_PULL_ACT_START_REV_WAIT: {
            if (!rf_wait_timer_arm(&st->wait_timer, conn, st->stream_id, act.timer_ms)) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
            }
            break;
        }
        case RF_PULL_ACT_REWAKE_NOW:
            st->needs_pull = true;
            /* Scheduler already pushed stream onto pull_ready; on_jobs_done drains it. */
            break;
        case RF_PULL_ACT_EMIT_EOF: {
            uint64_t buffered = st->pull_buf.len - st->pull_offset;
            if (st->producer_length >= 0 &&
                st->response_bytes_sent + buffered != (uint64_t)st->producer_length) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
                return;
            }
            if (st->data_deferred) {
                st->data_deferred = false;
                (void)nghttp2_session_resume_data(conn->h2.session, st->stream_id);
            }
            rf_h2_pump_send(conn);
            break;
        }
        case RF_PULL_ACT_FAIL_ERROR:
        case RF_PULL_ACT_DROP_LATE:
        default:
            rf_h2_fail_stream(conn, st, RF_TERMINAL_ERROR, NGHTTP2_INTERNAL_ERROR);
            break;
    }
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
    if (frame->hd.type != NGHTTP2_HEADERS) {
        return 0;
    }

    if (frame->headers.cat == NGHTTP2_HCAT_HEADERS) {
        rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
            session, frame->hd.stream_id);
        if (!st) {
            return 0;
        }
        st->last_rx_ms = rf_server_now_ms(conn->server);
        /*
         * Trailing HEADERS block (RFC 9113 §8.1): enforce symmetric bounds with
         * HTTP/1.1 chunked trailers and discard without altering initial headers.
         */
        if (!st->hdr_too_large) {
            size_t field_bytes = namelen + valuelen;
            if (st->trailer_count >= RF_MAX_TRAILERS ||
                field_bytes > RF_MAX_TRAILER_BYTES ||
                st->trailer_bytes > RF_MAX_TRAILER_BYTES - field_bytes) {
                st->hdr_too_large = true;
            } else {
                st->trailer_count++;
                st->trailer_bytes += field_bytes;
            }
        }
        return 0;
    }

    if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) {
        return 0;
    }

    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        session, frame->hd.stream_id);
    if (!st) {
        return 0;
    }
    st->last_rx_ms = rf_server_now_ms(conn->server);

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

    /* Always strip spoofable reserved upload & inbound handle headers on all requests. */
    rf_slice hname_sl = {namelen ? name : rf_empty_bytes, namelen};
    if (rf_upload_is_reserved_header(hname_sl) || rf_inbound_is_reserved_header(hname_sl)) {
        return 0;
    }

    if (rf_slice_eq_ci(name, namelen, "host")) {
        st->has_host_header = true;
    }
    if (rf_slice_eq_ci(name, namelen, "content-length")) {
        uint64_t cl = 0;
        if (!rf_parse_uint64_strict(value, valuelen, &cl) || cl > (uint64_t)INT64_MAX) {
            st->hdr_too_large = true;
            return 0;
        }
        st->has_content_length = true;
        st->declared_content_length = (int64_t)cl;
    }

    if (!st->hdr_too_large && !st->too_large) {
        if (!rf_header_list_push(&st->headers, name, namelen, value, valuelen)) {
            st->hdr_too_large = true;
        }
    }
    return 0;
}

static bool rf_h2_submit_handler_job(rf_conn *conn, rf_h2_stream *st,
                                     rf_upload_handle *upload_handle,
                                     rf_inbound_stream *inbound_stream) {
    if (!st->has_host_header && st->authority_buf.len > 0) {
        (void)rf_header_list_push(&st->headers,
                                  (const uint8_t *)"host", 4,
                                  st->authority_buf.data, st->authority_buf.len);
        st->has_host_header = true;
    }
    rf_buf_free(&st->authority_buf);

    st->obs_method=rf_classify_method(st->method_buf.data,st->method_buf.len);
    if (conn->server->observe_flags & RF_OBSERVE_INCLUDE_PATH)
        st->obs_path=rf_obs_dup_sanitized_path(st->target_buf.data,st->target_buf.len);
    st->is_head = rf_slice_eq_ci(st->method_buf.data, st->method_buf.len, "head");
    rf_job *job = rf_job_create(conn->server, conn, st->stream_id,
                                &st->method_buf, &st->target_buf, &st->body_buf,
                                &st->headers);
    if (!job) {
        rf_stage_release_handle_async(conn->server, upload_handle);
        if (inbound_stream) {
            if (st->inbound == inbound_stream) {
                rf_inbound_abort_unstarted(&st->inbound);
            } else {
                rf_inbound_handler_release(inbound_stream);
            }
            st->stage_failed = true;
        }
        rf_h2_submit_simple_response(conn, st, 500, "Internal Server Error");
        return false;
    }
    rf_cancel_token *cancel = rf_cancel_create();
    if (!cancel) {
        rf_job_destroy(job);
        rf_stage_release_handle_async(conn->server, upload_handle);
        if (inbound_stream) {
            if (st->inbound == inbound_stream) {
                rf_inbound_abort_unstarted(&st->inbound);
            } else {
                rf_inbound_handler_release(inbound_stream);
            }
            st->stage_failed = true;
        }
        rf_h2_submit_simple_response(conn, st, 500, "Internal Server Error");
        return false;
    }
    job->req_start_ms = st->stream_start_ms;
    job->upload_handle = upload_handle;
    job->inbound_stream = inbound_stream;
    job->cancel = rf_cancel_ref(cancel);
    job->request.cancel = job->cancel;
    if (!rf_job_pool_submit(conn->server, job)) {
        job->upload_handle = NULL;
        job->inbound_stream = NULL;
        rf_job_destroy(job);
        rf_cancel_unref(&cancel);
        rf_stage_release_handle_async(conn->server, upload_handle);
        if (inbound_stream) {
            if (st->inbound == inbound_stream) {
                rf_inbound_abort_unstarted(&st->inbound);
            } else {
                rf_inbound_handler_release(inbound_stream);
            }
            st->stage_failed = true;
        }
        rf_h2_submit_simple_response(conn, st, 503, "Service Unavailable");
        return false;
    }
    rf_cancel_unref(&st->cancel);
    st->cancel = cancel;
    st->waiting_job = true;
    return true;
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
    if (!st) {
        if (len > 0) {
            (void)nghttp2_session_consume_connection(session, len);
        }
        return 0;
    }
    if (st->too_large || st->hdr_too_large || st->stage_failed ||
        st->timed_out || st->responded) {
        if (len > 0) {
            (void)nghttp2_session_consume(session, stream_id, len);
        }
        return 0;
    }
    st->last_rx_ms = rf_server_now_ms(conn->server);

    if (st->inbound) {
        if (len > 0) {
            rf_inbound_status ist = rf_inbound_push(st->inbound, data, len, NULL);
            if (ist == RF_INBOUND_OK) {
                /* Withhold H2 receive credit until worker reads bytes from ring. */
                st->inbound_unconsumed_bytes += len;
            } else {
                if (ist == RF_INBOUND_ERR_TOO_LARGE) {
                    rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
                }
                size_t to_consume = len + st->inbound_unconsumed_bytes;
                st->inbound_unconsumed_bytes = 0;
                (void)nghttp2_session_consume(session, stream_id, to_consume);
                rf_inbound_transport_detach(&st->inbound);
            }
        }
        return 0;
    }

    if (st->stage) {
        rf_upload_stage *stage = st->stage;
        if (stage->failed) {
            if (len > 0) {
                (void)nghttp2_session_consume(session, stream_id, len);
            }
            return 0;
        }
        if (len > 0) {
            if (!rf_buf_append(&stage->pending_in, data, len)) {
                (void)nghttp2_session_consume(session, stream_id, len);
                if (st->stage_unconsumed_bytes > 0) {
                    (void)nghttp2_session_consume(session, stream_id, st->stage_unconsumed_bytes);
                    st->stage_unconsumed_bytes = 0;
                }
                st->stage_failed = true;
                rf_stage_abort_and_detach(&st->stage);
                rf_h2_submit_simple_response(conn, st, 500, "Internal Server Error");
                return 0;
            }
            /* Defer H2 receive credit until worker writes these bytes to disk. */
            st->stage_unconsumed_bytes += len;
        }
        rf_stage_try_dispatch(stage);
        if (stage->failed) {
            unsigned status = rf_upload_http_status(stage->fail_status);
            const char *msg = rf_upload_status_code(stage->fail_status);
            if (st->stage_unconsumed_bytes > 0) {
                (void)nghttp2_session_consume(session, stream_id, st->stage_unconsumed_bytes);
                st->stage_unconsumed_bytes = 0;
            }
            st->stage_failed = true;
            rf_stage_abort_and_detach(&st->stage);
            rf_h2_submit_simple_response(conn, st, status, msg);
        }
        return 0;
    }

    /* Regular (non-staged) route: replenish H2 receive window immediately. */
    if (len > 0) {
        (void)nghttp2_session_consume(session, stream_id, len);
    }

    size_t max_body = conn->server->max_body_bytes;
    if (len > max_body || st->body_buf.len > max_body - len) {
        rf_buf_free(&st->body_buf);
        st->too_large = true;
        rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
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
    if (frame->hd.type == NGHTTP2_WINDOW_UPDATE) {
        if (frame->hd.stream_id == 0) {
            for (rf_h2_stream *s = conn->h2.streams_head; s != NULL; s = s->next) {
                s->stall_since_ms = 0;
            }
        } else {
            rf_h2_stream *ws = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
                session, frame->hd.stream_id);
            if (ws) {
                ws->stall_since_ms = 0;
            }
        }
        return 0;
    }

    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        session, frame->hd.stream_id);
    if (frame->hd.type == NGHTTP2_DATA && frame->data.padlen > 0) {
        if (st) {
            (void)nghttp2_session_consume(session, frame->hd.stream_id, frame->data.padlen);
        } else {
            (void)nghttp2_session_consume_connection(session, frame->data.padlen);
        }
    }
    if (!st) {
        return 0;
    }
    st->last_rx_ms = rf_server_now_ms(conn->server);

    if (frame->hd.type == NGHTTP2_HEADERS &&
        frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        st->headers_complete = true;
        if (st->hdr_too_large && !st->responded) {
            rf_sched_record_drop(&conn->server->sched, RF_DROP_HEADER_TOO_LARGE);
            rf_h2_submit_simple_response(conn, st, 431, "Request Header Fields Too Large");
        } else if (!st->responded) {
            rf_slice method_sl = {
                st->method_buf.len ? st->method_buf.data : rf_empty_bytes,
                st->method_buf.len
            };
            rf_slice target_sl = {
                st->target_buf.len ? st->target_buf.data : rf_empty_bytes,
                st->target_buf.len
            };
            if (conn->server->inbound_mgr &&
                rf_inbound_should_stream(conn->server->inbound_mgr, method_sl, target_sl)) {
                int64_t decl = st->has_content_length ? st->declared_content_length : -1;
                rf_inbound_stream *inb = NULL;
                char err[192];
                err[0] = '\0';
                rf_inbound_status ist = rf_inbound_stream_begin(
                    conn->server->inbound_mgr, decl, conn->server->max_inbound_streams,
                    conn->server->body_timeout_ms, rf_server_wake_inbound, conn->server,
                    &inb, err, sizeof(err));
                if (ist != RF_INBOUND_OK) {
                    unsigned http_code = rf_inbound_http_status(ist);
                    if (http_code == 413u) {
                        rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
                    } else if (http_code == 503u) {
                        rf_sched_record_drop(&conn->server->sched, RF_DROP_MAX_STREAMS);
                    }
                    st->stage_failed = true;
                    rf_h2_submit_simple_response(conn, st, http_code, rf_inbound_status_code(ist));
                } else {
                    const char *tok = rf_inbound_stream_token(inb);
                    if (!tok || !rf_header_list_push_reserved(
                                    &st->headers,
                                    (const uint8_t *)RF_INBOUND_HANDLE_HEADER,
                                    strlen(RF_INBOUND_HANDLE_HEADER),
                                    (const uint8_t *)tok, strlen(tok))) {
                        rf_inbound_abort_unstarted(&inb);
                        st->stage_failed = true;
                        rf_h2_submit_simple_response(conn, st, 500, "Internal Server Error");
                    } else {
                        rf_buf_free(&st->body_buf);
                        st->inbound = inb;
                        if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
                            st->request_complete = true;
                            rf_inbound_finish_eof(inb);
                            rf_inbound_transport_detach(&st->inbound);
                        }
                        (void)rf_h2_submit_handler_job(conn, st, NULL, inb);
                    }
                }
            } else if (conn->server->upload_store &&
                       rf_upload_should_stage(conn->server->upload_store, method_sl, target_sl)) {
                rf_slice ct_sl = {rf_empty_bytes, 0};
                for (size_t i = 0; i < st->headers.len; i++) {
                    rf_header_owned *ho = &st->headers.items[i];
                    if (rf_slice_eq_ci(ho->name.data, ho->name.len, "content-type")) {
                        ct_sl.ptr = ho->value.len ? ho->value.data : rf_empty_bytes;
                        ct_sl.len = ho->value.len;
                        break;
                    }
                }
                int64_t decl = st->has_content_length ? st->declared_content_length : -1;
                rf_upload_writer *writer = NULL;
                char err[192];
                err[0] = '\0';
                rf_upload_status ust = rf_upload_writer_begin(
                    conn->server->upload_store, ct_sl, decl, &writer, err, sizeof(err));
                if (ust != RF_UPLOAD_OK) {
                    unsigned http_code = rf_upload_http_status(ust);
                    if (http_code == 413u) {
                        rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
                    }
                    st->stage_failed = true;
                    rf_h2_submit_simple_response(conn, st, http_code, rf_upload_status_code(ust));
                } else {
                    st->stage = rf_stage_create(conn->server, conn, st->stream_id, writer);
                    if (!st->stage) {
                        rf_upload_writer_abort(writer);
                        st->stage_failed = true;
                        rf_h2_submit_simple_response(conn, st, 500, "Internal Server Error");
                    }
                }
            } else if (st->has_content_length &&
                       (uint64_t)st->declared_content_length > (uint64_t)conn->server->max_body_bytes) {
                st->too_large = true;
                rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
                rf_h2_submit_simple_response(conn, st, 413, "Payload Too Large");
            }
        }
    }

    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        st->request_complete = true;
        if (st->inbound) {
            if (st->hdr_too_large) {
                rf_sched_record_drop(&conn->server->sched, RF_DROP_HEADER_TOO_LARGE);
                if (st->inbound_unconsumed_bytes > 0) {
                    (void)nghttp2_session_consume(session, st->stream_id,
                                                  st->inbound_unconsumed_bytes);
                    st->inbound_unconsumed_bytes = 0;
                }
                rf_inbound_cancel(st->inbound, RF_INBOUND_ERR_CANCELED,
                                  "request trailers too large");
                rf_inbound_transport_detach(&st->inbound);
            } else {
                rf_inbound_finish_eof(st->inbound);
                rf_inbound_transport_detach(&st->inbound);
            }
        }
        if (st->responded || st->waiting_job || st->waiting_stage) {
            return 0;
        }
        if (st->too_large) {
            rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
            rf_h2_submit_simple_response(conn, st, 413, "Payload Too Large");
            return 0;
        }
        if (st->hdr_too_large) {
            if (st->stage) {
                if (st->stage_unconsumed_bytes > 0) {
                    (void)nghttp2_session_consume(session, st->stream_id, st->stage_unconsumed_bytes);
                    st->stage_unconsumed_bytes = 0;
                }
                st->stage_failed = true;
                rf_stage_abort_and_detach(&st->stage);
            }
            rf_sched_record_drop(&conn->server->sched, RF_DROP_HEADER_TOO_LARGE);
            rf_h2_submit_simple_response(conn, st, 431, "Request Header Fields Too Large");
            return 0;
        }
        if (st->stage_failed) {
            return 0;
        }
        if (st->method_buf.len == 0 || st->target_buf.len == 0) {
            rf_h2_submit_simple_response(conn, st, 400, "Bad Request");
            return 0;
        }
        if (st->stage) {
            st->waiting_stage = true;
            st->stage->eof_received = true;
            rf_stage_try_dispatch(st->stage);
            if (st->stage->failed) {
                unsigned status = rf_upload_http_status(st->stage->fail_status);
                const char *msg = rf_upload_status_code(st->stage->fail_status);
                if (st->stage_unconsumed_bytes > 0) {
                    (void)nghttp2_session_consume(session, st->stream_id, st->stage_unconsumed_bytes);
                    st->stage_unconsumed_bytes = 0;
                }
                st->waiting_stage = false;
                st->stage_failed = true;
                rf_stage_abort_and_detach(&st->stage);
                rf_h2_submit_simple_response(conn, st, status, msg);
            }
            return 0;
        }
        (void)rf_h2_submit_handler_job(conn, st, NULL, NULL);
    }
    return 0;
}

void rf_h2_on_stage_done(rf_conn *conn, rf_upload_stage *stage, rf_job *job, size_t staged_bytes) {
    rf_server *server = conn->server;
    if (conn->closing || !conn->h2.session) {
        if (job->stage_writer || job->stage_handle) {
            stage->writer = job->stage_writer;
            job->stage_writer = NULL;
            stage->handle = job->stage_handle;
            job->stage_handle = NULL;
            stage->abort_requested = true;
            stage->owner_detached = true;
            stage->conn = NULL;
            rf_stage_try_dispatch(stage);
        } else {
            rf_stage_free(stage);
        }
        return;
    }

    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        conn->h2.session, job->stream_id);
    if (!st || st->stage != stage) {
        if (job->stage_writer || job->stage_handle) {
            stage->writer = job->stage_writer;
            job->stage_writer = NULL;
            stage->handle = job->stage_handle;
            job->stage_handle = NULL;
            stage->abort_requested = true;
            stage->owner_detached = true;
            stage->conn = NULL;
            rf_stage_try_dispatch(stage);
        } else {
            rf_stage_free(stage);
        }
        rf_h2_check_drain_complete(conn);
        return;
    }

    /* Replenish H2 stream + connection receive credit for bytes now written to disk. */
    if (staged_bytes > 0 && st->stage_unconsumed_bytes > 0) {
        size_t credit = staged_bytes <= st->stage_unconsumed_bytes
                            ? staged_bytes
                            : st->stage_unconsumed_bytes;
        st->stage_unconsumed_bytes -= credit;
        (void)nghttp2_session_consume(conn->h2.session, st->stream_id, credit);
    }

    if (job->stage_status != RF_UPLOAD_OK) {
        unsigned status = rf_upload_http_status(job->stage_status);
        const char *msg = rf_upload_status_code(job->stage_status);
        if (job->stage_status == RF_UPLOAD_ERR_TOO_LARGE) {
            rf_sched_record_drop(&server->sched, RF_DROP_BODY_TOO_LARGE);
        }
        if (st->stage_unconsumed_bytes > 0) {
            (void)nghttp2_session_consume(conn->h2.session, st->stream_id, st->stage_unconsumed_bytes);
            st->stage_unconsumed_bytes = 0;
        }
        st->stage = NULL;
        st->waiting_stage = false;
        st->stage_failed = true;
        rf_stage_free(stage);
        rf_h2_submit_simple_response(conn, st, status, msg);
        rf_h2_pump_send(conn);
        return;
    }

    if (job->stage_handle) {
        rf_upload_handle *handle = job->stage_handle;
        job->stage_handle = NULL;
        if (st->stage_unconsumed_bytes > 0) {
            (void)nghttp2_session_consume(conn->h2.session, st->stream_id, st->stage_unconsumed_bytes);
            st->stage_unconsumed_bytes = 0;
        }
        st->stage = NULL;
        st->waiting_stage = false;
        rf_stage_free(stage);

        const char *tok = rf_upload_handle_token(handle);
        if (!tok || !rf_header_list_push_reserved(
                        &st->headers,
                        (const uint8_t *)RF_UPLOAD_HANDLE_HEADER,
                        strlen(RF_UPLOAD_HANDLE_HEADER),
                        (const uint8_t *)tok, strlen(tok))) {
            rf_stage_release_handle_async(server, handle);
            rf_h2_submit_simple_response(conn, st, 500, "Internal Server Error");
            rf_h2_pump_send(conn);
            return;
        }
        /* Leave request body empty; handler inspects/publishes via handle header. */
        rf_buf_free(&st->body_buf);
        (void)rf_h2_submit_handler_job(conn, st, handle, NULL);
        rf_h2_pump_send(conn);
        return;
    }

    /* Intermediate feed succeeded: return writer and flush WINDOW_UPDATE credit to client. */
    stage->writer = job->stage_writer;
    job->stage_writer = NULL;

    if (stage->pending_in.len > 0 || stage->eof_received) {
        rf_stage_try_dispatch(stage);
        if (stage->failed) {
            unsigned status = rf_upload_http_status(stage->fail_status);
            const char *msg = rf_upload_status_code(stage->fail_status);
            if (st->stage_unconsumed_bytes > 0) {
                (void)nghttp2_session_consume(conn->h2.session, st->stream_id, st->stage_unconsumed_bytes);
                st->stage_unconsumed_bytes = 0;
            }
            st->stage = NULL;
            st->waiting_stage = false;
            st->stage_failed = true;
            rf_stage_free(stage);
            rf_h2_submit_simple_response(conn, st, status, msg);
        }
    }

    rf_h2_pump_send(conn);
}

static int h2_on_frame_send_cb(nghttp2_session *session,
                               const nghttp2_frame *frame,
                               void *user_data) {
    (void)user_data;
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
            session, frame->hd.stream_id);
        if (st && (st->too_large || st->hdr_too_large || st->stage_failed || st->timed_out ||
                   st->inbound_early_response)) {
            nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE,
                                      frame->hd.stream_id, NGHTTP2_NO_ERROR);
        }
    }
    return 0;
}

static bool rf_h2_has_inflight_work(const rf_conn *conn) {
    if (conn->pending_jobs > 0) {
        return true;
    }
    for (const rf_h2_stream *st = conn->h2.streams_head; st != NULL; st = st->next) {
        if (st->waiting_job || st->waiting_stage || st->stage != NULL ||
            st->inbound != NULL || st->has_response) {
            return true;
        }
    }
    return false;
}

void rf_h2_check_drain_complete(rf_conn *conn) {
    if (!conn || conn->closing || conn->proto != RF_PROTO_H2) {
        return;
    }
    if (conn->h2.goaway_sent && !rf_h2_has_inflight_work(conn)) {
        rf_h2_pump_send(conn);
        if (!conn->closing) {
            rf_conn_initiate_close_after_write(conn);
        }
    }
}

static int h2_on_stream_close_cb(nghttp2_session *session,
                                 int32_t stream_id,
                                 uint32_t error_code,
                                 void *user_data) {
    rf_conn *conn = (rf_conn *)user_data;
    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(session, stream_id);
    if (st) {
        bool complete = false;
        if (st->responded) {
            bool no_body_status = (st->response_status < 200u ||
                                   st->response_status == 204u ||
                                   st->response_status == 304u);
            size_t body_len = st->response.body.ptr ? st->response.body.len : 0;
            complete = (error_code == NGHTTP2_NO_ERROR) &&
                       (st->producer_mode
                            ? (st->sched_stream.state == RF_STREAM_EOF &&
                               st->pull_offset >= st->pull_buf.len)
                            : (no_body_status || st->is_head || st->body_offset >= body_len));
            if (!st->response_observed) {
                rf_h2_observe_once(conn, st,
                                   complete ? RF_TERMINAL_COMPLETE : RF_TERMINAL_DISCONNECT);
            }
        }
        if (complete) {
            (void)rf_sched_stream_close(&conn->server->sched, &st->sched_stream, 0u);
            rf_cancel_unref(&st->cancel);
        }
        nghttp2_session_set_stream_user_data(session, stream_id, NULL);
        rf_h2_stream_destroy(conn, st);
    }

    conn->last_activity_ms = rf_server_now_ms(conn->server);

    if (conn->h2.goaway_sent && !rf_h2_has_inflight_work(conn)) {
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

    nghttp2_option *opt = NULL;
    if (nghttp2_option_new(&opt) != 0) {
        nghttp2_session_callbacks_del(cbs);
        return false;
    }
    /* Enable explicit manual receive-window credit (nghttp2_session_consume) for off-loop staging. */
    nghttp2_option_set_no_auto_window_update(opt, 1);

    int rc = nghttp2_session_server_new2(&conn->h2.session, cbs, conn, opt);
    nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cbs);
    if (rc != 0) {
        conn->h2.session = NULL;
        return false;
    }

    uint32_t max_streams = rf_sched_h2_max_concurrent_streams(&conn->server->sched);
    nghttp2_settings_entry iv[2] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_streams},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 256u * 1024u}
    };
    if (nghttp2_submit_settings(conn->h2.session, NGHTTP2_FLAG_NONE, iv, 2) != 0) {
        rf_h2_cleanup(conn);
        return false;
    }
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
        nghttp2_ssize n = nghttp2_session_mem_send2(conn->h2.session, &out);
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

        /* Enqueue deferred producer pulls fairly only while outbound TCP pipe is not backpressured. */
        if (!conn->closing && !rf_conn_outbound_backpressured(conn)) {
            uint64_t now = rf_server_now_ms(conn->server);
            bool pushed_any = false;
            for (rf_h2_stream *st = conn->h2.streams_head; st != NULL; st = st->next) {
                if (st->needs_pull && st->sched_stream.state == RF_STREAM_IDLE) {
                    if (rf_sched_stream_request_pull(&conn->server->sched, &st->sched_stream, now)) {
                        pushed_any = true;
                    }
                }
            }
            if (pushed_any) {
                rf_server_drain_pull_ready(conn->server);
            }
        }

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
    nghttp2_ssize rv = nghttp2_session_mem_recv2(conn->h2.session, data, len);
    if (rv < 0) {
        rf_conn_close(conn);
        return;
    }
    rf_h2_pump_send(conn);
}

void rf_h2_on_job_done(rf_conn *conn, int32_t stream_id, rf_response *res, uint64_t req_start_ms, uint8_t obs_method, uint8_t obs_protocol, rf_slice obs_path) {
    unsigned status = (res->status >= 100u && res->status <= 999u) ? res->status : 500u;
    if (conn->closing || !conn->h2.session) {
        rf_sched_finish_handler_job(&conn->server->sched, 1u);
        rf_report(conn,status,0,RF_TERMINAL_DISCONNECT,req_start_ms,obs_method,obs_protocol,rf_classify_response_route(res),obs_path);
        rf_response_free(res);
        return;
    }

    rf_h2_stream *st = (rf_h2_stream *)nghttp2_session_get_stream_user_data(
        conn->h2.session, stream_id);
    if (!st) {
        rf_sched_finish_handler_job(&conn->server->sched, 1u);
        rf_report(conn,status,0,RF_TERMINAL_DISCONNECT,req_start_ms,obs_method,obs_protocol,rf_classify_response_route(res),obs_path);
        rf_response_free(res);
        rf_h2_check_drain_complete(conn);
        return;
    }

    rf_sched_finish_handler_job(&conn->server->sched, 0u);
    st->obs_route_class=rf_classify_response_route(res);
    st->waiting_job = false;

    if (st->inbound != NULL || st->inbound_unconsumed_bytes > 0 || !st->request_complete) {
        if (st->inbound != NULL) {
            rf_inbound_cancel(st->inbound, RF_INBOUND_ERR_CLOSED,
                              "handler returned response early");
            rf_inbound_transport_detach(&st->inbound);
        }
        if (st->inbound_unconsumed_bytes > 0) {
            (void)nghttp2_session_consume(conn->h2.session, st->stream_id,
                                          st->inbound_unconsumed_bytes);
            st->inbound_unconsumed_bytes = 0;
        }
        if (!st->request_complete) {
            st->inbound_early_response = true;
        }
    }

    bool no_body_status = (status < 200u || status == 204u || status == 304u);
    bool want_stream = (res->producer != NULL && !no_body_status && !st->is_head);
    if (!want_stream) {
        rf_cancel_unref(&st->cancel);
    }
    if (want_stream &&
        !rf_sched_stream_admit(&conn->server->sched, &st->sched_stream, conn, st->stream_id)) {
        rf_cancel_unref(&st->cancel);
        rf_response_free(res);
        rf_h2_submit_simple_response(conn, st, 503, "Service Unavailable");
        rf_h2_pump_send(conn);
        return;
    }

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

void rf_h2_on_sweep(rf_conn *conn, uint64_t now_ms) {
    if (conn->closing || conn->close_after_write || !conn->h2.session) {
        return;
    }
    rf_server *server = conn->server;

    if (conn->h2.active_streams == 0 && conn->pending_jobs == 0) {
        if ((now_ms - conn->last_activity_ms) >= server->idle_timeout_ms) {
            rf_sched_record_drop(&server->sched, RF_DROP_IDLE_TIMEOUT);
            rf_h2_on_server_shutdown(conn);
        }
        return;
    }

    int32_t conn_win = nghttp2_session_get_remote_window_size(conn->h2.session);
    bool need_pump = false;
    bool close_for_conn_stall = false;

    rf_h2_stream *st = conn->h2.streams_head;
    while (st && !conn->closing) {
        rf_h2_stream *next = st->next;
        if (!st->headers_complete) {
            if ((now_ms - st->stream_start_ms) >= server->header_timeout_ms) {
                st->timed_out = true;
                rf_sched_record_drop(&server->sched, RF_DROP_HEADER_TIMEOUT);
                (void)nghttp2_submit_rst_stream(conn->h2.session, NGHTTP2_FLAG_NONE,
                                                st->stream_id, NGHTTP2_CANCEL);
                need_pump = true;
            }
        } else if (!st->request_complete && !st->responded && st->inbound != NULL) {
            if (!rf_inbound_is_high_water(st->inbound) &&
                (now_ms - st->last_rx_ms) >= server->body_timeout_ms) {
                st->timed_out = true;
                rf_sched_record_drop(&server->sched, RF_DROP_BODY_TIMEOUT);
                if (st->inbound_unconsumed_bytes > 0) {
                    (void)nghttp2_session_consume(conn->h2.session, st->stream_id,
                                                  st->inbound_unconsumed_bytes);
                    st->inbound_unconsumed_bytes = 0;
                    need_pump = true;
                }
                rf_inbound_cancel(st->inbound, RF_INBOUND_ERR_TIMEOUT,
                                  "request body read timeout");
                rf_inbound_transport_detach(&st->inbound);
            }
        } else if (!st->request_complete && !st->responded && !st->waiting_stage &&
                   !st->waiting_job && !st->timed_out) {
            bool staging_busy = (st->stage != NULL && (st->stage->job_in_flight || st->stage->queued));
            if (!staging_busy && (now_ms - st->last_rx_ms) >= server->body_timeout_ms) {
                st->timed_out = true;
                rf_sched_record_drop(&server->sched, RF_DROP_BODY_TIMEOUT);
                if (st->stage_unconsumed_bytes > 0) {
                    (void)nghttp2_session_consume(conn->h2.session, st->stream_id,
                                                  st->stage_unconsumed_bytes);
                    st->stage_unconsumed_bytes = 0;
                }
                rf_stage_abort_and_detach(&st->stage);
                rf_h2_submit_simple_response(conn, st, 408, "Request Timeout");
                need_pump = true;
            }
        } else if (!st->waiting_job && !st->waiting_stage && st->has_response) {
            bool has_more_to_send =
                (st->producer_mode && st->sched_stream.state == RF_STREAM_IDLE) ||
                (!st->producer_mode && !st->is_head &&
                 st->response_status >= 200u && st->response_status != 204u &&
                 st->response_status != 304u &&
                 st->body_offset < (st->response.body.ptr ? st->response.body.len : 0));
            int32_t stream_win = nghttp2_session_get_stream_remote_window_size(
                conn->h2.session, st->stream_id);
            if (has_more_to_send && (stream_win <= 0 || conn_win <= 0)) {
                if (st->stall_since_ms == 0) {
                    st->stall_since_ms = now_ms;
                } else if ((now_ms - st->stall_since_ms) >= server->write_timeout_ms) {
                    rf_sched_record_drop(&server->sched, RF_DROP_WRITE_TIMEOUT);
                    rf_h2_observe_once(conn, st, RF_TERMINAL_DISCONNECT);
                    (void)nghttp2_submit_rst_stream(conn->h2.session, NGHTTP2_FLAG_NONE,
                                                    st->stream_id, NGHTTP2_CANCEL);
                    need_pump = true;
                    if (conn_win <= 0) {
                        close_for_conn_stall = true;
                    }
                }
            } else {
                st->stall_since_ms = 0;
            }
        }
        st = next;
    }

    if (close_for_conn_stall) {
        if (!conn->h2.goaway_sent) {
            conn->h2.goaway_sent = true;
            (void)nghttp2_submit_goaway(conn->h2.session, NGHTTP2_FLAG_NONE,
                                        conn->h2.last_stream_id, NGHTTP2_FLOW_CONTROL_ERROR,
                                        NULL, 0);
        }
        rf_h2_pump_send(conn);
        if (!conn->closing) {
            rf_conn_initiate_close_after_write(conn);
        }
        return;
    }

    if (need_pump && !conn->closing) {
        rf_h2_pump_send(conn);
    }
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
