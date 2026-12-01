#include "transport_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void rf_h1_finish_response(rf_conn *conn);

static size_t rf_h1_leftover_len(const rf_h1_conn *h1) {
    return h1->leftover.len > h1->leftover_off ? (h1->leftover.len - h1->leftover_off) : 0;
}

static void rf_h1_leftover_clear(rf_h1_conn *h1) {
    rf_buf_free(&h1->leftover);
    h1->leftover_off = 0;
}

static bool rf_h1_leftover_append(rf_h1_conn *h1, const uint8_t *data, size_t len) {
    if (len == 0) {
        return true;
    }
    size_t cur = rf_h1_leftover_len(h1);
    if (len > RF_MAX_H1_LEFTOVER_BYTES || cur > RF_MAX_H1_LEFTOVER_BYTES - len) {
        return false;
    }
    if (h1->leftover_off > 0) {
        if (cur > 0) {
            memmove(h1->leftover.data, h1->leftover.data + h1->leftover_off, cur);
        }
        h1->leftover.len = cur;
        h1->leftover_off = 0;
    }
    return rf_buf_append(&h1->leftover, data, len);
}

static bool rf_h1_is_feeding_inbound(const rf_h1_conn *h1) {
    return h1->inbound_active && !h1->message_complete && !h1->inbound_early_return;
}

static void rf_h1_observe_once(rf_conn *conn, rf_terminal_code terminal) {
    rf_h1_conn *h1 = &conn->h1;
    if (!h1->response_observed && h1->response_status != 0) {
        h1->response_observed = true;
        const char *path = h1->obs_path;
        rf_report(conn, h1->response_status, h1->response_bytes_sent, terminal,
                  h1->req_start_ms, h1->obs_method, h1->obs_protocol, h1->obs_route_class,
                  (rf_slice){(const uint8_t *)path, path ? strlen(path) : 0});
    }
}

static void rf_h1_reset_request(rf_h1_conn *h1) {
    h1->in_message = false;
    h1->headers_complete = false;
    h1->message_complete = false;
    h1->reject_too_large = false;
    h1->reject_hdr_too_large = false;
    h1->reject_bad_request = false;
    h1->reject_upload_status = 0;
    h1->reject_upload_code = NULL;
    h1->reject_inbound_status = 0;
    h1->reject_inbound_code = NULL;
    h1->expect_100_continue = false;
    h1->is_head = false;
    h1->waiting_stage = false;
    rf_stage_abort_and_detach(&h1->stage);
    if (h1->inbound_stream) {
        rf_inbound_cancel(h1->inbound_stream, RF_INBOUND_ERR_CANCELED, "request reset");
        rf_inbound_transport_detach(&h1->inbound_stream);
    }
    h1->inbound_active = false;
    h1->inbound_early_return = false;
    if (h1->cancel) {
        rf_cancel_fire(h1->cancel);
        rf_cancel_unref(&h1->cancel);
    }

    rf_buf_free(&h1->method_buf);
    rf_buf_free(&h1->target_buf);
    rf_buf_free(&h1->body_buf);
    rf_buf_free(&h1->cur_hdr_name);
    rf_buf_free(&h1->cur_hdr_value);
    rf_header_list_free(&h1->headers);
    h1->trailer_count = 0;
    h1->trailer_bytes = 0;
}

static bool rf_slice_contains_token_ci(const uint8_t *p, size_t len, const char *tok) {
    size_t tok_len = strlen(tok);
    size_t i = 0;
    while (i < len) {
        while (i < len && (p[i] == ' ' || p[i] == '\t' || p[i] == ',')) {
            i++;
        }
        size_t start = i;
        while (i < len && p[i] != ',' && p[i] != ' ' && p[i] != '\t') {
            i++;
        }
        size_t seg_len = i - start;
        if (seg_len == tok_len && rf_slice_eq_ci(p + start, seg_len, tok)) {
            return true;
        }
        while (i < len && p[i] != ',') {
            i++;
        }
        if (i < len && p[i] == ',') {
            i++;
        }
    }
    return false;
}

static void rf_h1_send_simple_close(rf_conn *conn, unsigned status, const char *body) {
    rf_h1_conn *h1 = &conn->h1;
    rf_conn_stop_read(conn);

    char hdr[256];
    const char *reason = rf_status_reason(status);
    size_t body_len = body ? strlen(body) : 0;
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %u %s\r\n"
                     "Content-Type: text/plain\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     status, reason, body_len);
    if (n <= 0 || (size_t)n >= sizeof(hdr)) {
        rf_report(conn,status,0,RF_TERMINAL_ERROR,h1->req_start_ms,h1->obs_method,h1->obs_protocol,h1->obs_route_class,(rf_slice){0});
        rf_conn_close(conn);
        return;
    }

    h1->response_status = status;
    h1->response_bytes_sent = body_len;
    h1->response_observed = false;

    if (!rf_conn_write_app(conn, (const uint8_t *)hdr, (size_t)n)) {
        rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
        rf_conn_close(conn);
        return;
    }
    if (body_len > 0 && !rf_conn_write_app(conn, (const uint8_t *)body, body_len)) {
        rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
        rf_conn_close(conn);
        return;
    }
    rf_conn_initiate_close_after_write(conn);
    rf_conn_flush_wire(conn);
}

static int h1_on_message_begin(llhttp_t *parser) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;
    rf_h1_reset_request(h1);
    free(h1->obs_path);
    h1->obs_path = NULL;
    h1->obs_method = RF_METHOD_OTHER;
    h1->obs_protocol = RF_PROTOCOL_HTTP11;
    h1->obs_route_class = RF_ROUTE_TRANSPORT;
    h1->in_message = true;
    uint64_t now = rf_server_now_ms(conn->server);
    conn->header_start_ms = now;
    h1->req_start_ms = now;
    return 0;
}

static int h1_on_method(llhttp_t *parser, const char *at, size_t len) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;
    if (h1->method_buf.len + len > 64u) {
        h1->reject_bad_request = true;
        return HPE_USER;
    }
    if (!rf_buf_append(&h1->method_buf, at, len)) {
        return HPE_USER;
    }
    return 0;
}

static int h1_on_url(llhttp_t *parser, const char *at, size_t len) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;
    if (h1->target_buf.len + len > RF_MAX_HEADER_BYTES) {
        h1->reject_hdr_too_large = true;
        return HPE_USER;
    }
    if (!rf_buf_append(&h1->target_buf, at, len)) {
        return HPE_USER;
    }
    return 0;
}

static int h1_on_header_field(llhttp_t *parser, const char *at, size_t len) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;
    if (h1->headers_complete) {
        /*
         * HTTP/1.1 chunked trailer field (RFC 9112 §7.1.2): enforce symmetric bounds
         * with HTTP/2 trailers and discard without buffering or mutating headers.
         */
        if (len > RF_MAX_TRAILER_BYTES || h1->trailer_bytes > RF_MAX_TRAILER_BYTES - len) {
            h1->reject_hdr_too_large = true;
            return HPE_USER;
        }
        h1->trailer_bytes += len;
        return 0;
    }
    if (h1->headers.total_bytes + h1->cur_hdr_name.len + len > RF_MAX_HEADER_BYTES) {
        h1->reject_hdr_too_large = true;
        return HPE_USER;
    }
    if (!rf_buf_append(&h1->cur_hdr_name, at, len)) {
        return HPE_USER;
    }
    return 0;
}

static int h1_on_header_value(llhttp_t *parser, const char *at, size_t len) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;
    if (h1->headers_complete) {
        /* HTTP/1.1 chunked trailer value: enforce symmetric bounds and discard. */
        if (len > RF_MAX_TRAILER_BYTES || h1->trailer_bytes > RF_MAX_TRAILER_BYTES - len) {
            h1->reject_hdr_too_large = true;
            return HPE_USER;
        }
        h1->trailer_bytes += len;
        return 0;
    }
    if (h1->headers.total_bytes + h1->cur_hdr_name.len + h1->cur_hdr_value.len + len >
        RF_MAX_HEADER_BYTES) {
        h1->reject_hdr_too_large = true;
        return HPE_USER;
    }
    if (!rf_buf_append(&h1->cur_hdr_value, at, len)) {
        return HPE_USER;
    }
    return 0;
}

static int h1_on_header_value_complete(llhttp_t *parser) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;

    if (h1->headers_complete) {
        /* Count each completed trailer field; never merge trailers into initial headers. */
        if (h1->trailer_count >= RF_MAX_TRAILERS) {
            h1->reject_hdr_too_large = true;
            return HPE_USER;
        }
        h1->trailer_count++;
        return 0;
    }

    /* Always strip spoofable reserved upload & inbound handle headers on all requests. */
    rf_slice name_sl = {
        h1->cur_hdr_name.len ? h1->cur_hdr_name.data : rf_empty_bytes,
        h1->cur_hdr_name.len
    };
    if (rf_upload_is_reserved_header(name_sl) || rf_inbound_is_reserved_header(name_sl)) {
        rf_buf_clear(&h1->cur_hdr_name);
        rf_buf_clear(&h1->cur_hdr_value);
        return 0;
    }

    if (rf_slice_eq_ci(h1->cur_hdr_name.data, h1->cur_hdr_name.len, "expect") &&
        rf_slice_eq_ci(h1->cur_hdr_value.data, h1->cur_hdr_value.len, "100-continue")) {
        h1->expect_100_continue = true;
    }

    if (!rf_header_list_push(&h1->headers,
                             h1->cur_hdr_name.data, h1->cur_hdr_name.len,
                             h1->cur_hdr_value.data, h1->cur_hdr_value.len)) {
        h1->reject_hdr_too_large = true;
        return HPE_USER;
    }
    rf_buf_clear(&h1->cur_hdr_name);
    rf_buf_clear(&h1->cur_hdr_value);
    return 0;
}

static int h1_on_headers_complete(llhttp_t *parser) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;
    h1->headers_complete = true;
    conn->header_start_ms = 0;
    rf_buf_free(&h1->cur_hdr_name);
    rf_buf_free(&h1->cur_hdr_value);

    if (h1->method_buf.len == 0) {
        const char *m = llhttp_method_name((llhttp_method_t)llhttp_get_method(parser));
        if (m && !rf_buf_append_str(&h1->method_buf, m)) {
            return HPE_USER;
        }
    }

    h1->obs_method = rf_classify_method(h1->method_buf.data, h1->method_buf.len);
    h1->obs_protocol = llhttp_get_http_minor(parser)==0 ? RF_PROTOCOL_HTTP10 : RF_PROTOCOL_HTTP11;
    if (conn->server->observe_flags & RF_OBSERVE_INCLUDE_PATH)
        h1->obs_path = rf_obs_dup_sanitized_path(h1->target_buf.data,h1->target_buf.len);
    bool has_cl = false;
    uint64_t cl_val = 0;
    rf_slice ct_slice = {rf_empty_bytes, 0};
    bool has_ct = false;

    for (size_t i = 0; i < h1->headers.len; i++) {
        rf_header_owned *ho = &h1->headers.items[i];
        if (rf_slice_eq_ci(ho->name.data, ho->name.len, "content-length")) {
            uint64_t cl = 0;
            if (!rf_parse_uint64_strict(ho->value.data, ho->value.len, &cl) ||
                cl > (uint64_t)INT64_MAX) {
                h1->reject_bad_request = true;
                return HPE_USER;
            }
            has_cl = true;
            cl_val = cl;
        } else if (!has_ct && rf_slice_eq_ci(ho->name.data, ho->name.len, "content-type")) {
            ct_slice.ptr = ho->value.len ? ho->value.data : rf_empty_bytes;
            ct_slice.len = ho->value.len;
            has_ct = true;
        }
    }

    rf_slice method_sl = {
        h1->method_buf.len ? h1->method_buf.data : rf_empty_bytes,
        h1->method_buf.len
    };
    rf_slice target_sl = {
        h1->target_buf.len ? h1->target_buf.data : rf_empty_bytes,
        h1->target_buf.len
    };

    if (conn->server->inbound_mgr &&
        rf_inbound_should_stream(conn->server->inbound_mgr, method_sl, target_sl)) {
        int64_t declared_len = has_cl ? (int64_t)cl_val : -1;
        rf_inbound_stream *inb = NULL;
        char err[192];
        err[0] = '\0';
        rf_inbound_status ist = rf_inbound_stream_begin(
            conn->server->inbound_mgr, declared_len, conn->server->max_inbound_streams,
            conn->server->body_timeout_ms, rf_server_wake_inbound, conn->server,
            &inb, err, sizeof(err));
        if (ist != RF_INBOUND_OK) {
            h1->reject_inbound_status = rf_inbound_http_status(ist);
            h1->reject_inbound_code = rf_inbound_status_code(ist);
            return HPE_USER;
        }
        const char *tok = rf_inbound_stream_token(inb);
        if (!tok || !rf_header_list_push_reserved(
                        &h1->headers,
                        (const uint8_t *)RF_INBOUND_HANDLE_HEADER,
                        strlen(RF_INBOUND_HANDLE_HEADER),
                        (const uint8_t *)tok, strlen(tok))) {
            rf_inbound_abort_unstarted(&inb);
            h1->reject_inbound_status = 500;
            h1->reject_inbound_code = "out_of_memory";
            return HPE_USER;
        }
        h1->keep_alive = (llhttp_should_keep_alive(parser) != 0) &&
                         !conn->server->sched.shutting_down;
        h1->is_head = (llhttp_get_method(parser) == HTTP_HEAD);
        rf_buf_free(&h1->body_buf);

        rf_job *job = rf_job_create(conn->server, conn, 0,
                                    &h1->method_buf, &h1->target_buf, &h1->body_buf,
                                    &h1->headers);
        if (!job) {
            rf_inbound_abort_unstarted(&inb);
            h1->reject_inbound_status = 500;
            h1->reject_inbound_code = "out_of_memory";
            return HPE_USER;
        }
        rf_cancel_token *cancel = rf_cancel_create();
        if (!cancel) {
            rf_job_destroy(job);
            rf_inbound_abort_unstarted(&inb);
            h1->reject_inbound_status = 500;
            h1->reject_inbound_code = "out_of_memory";
            return HPE_USER;
        }
        job->req_start_ms = h1->req_start_ms ? h1->req_start_ms : rf_server_now_ms(conn->server);
        job->inbound_stream = inb;
        job->cancel = rf_cancel_ref(cancel);
        job->request.cancel = job->cancel;

        if (!rf_job_pool_submit(conn->server, job)) {
            job->inbound_stream = NULL;
            rf_job_destroy(job);
            rf_cancel_unref(&cancel);
            rf_inbound_abort_unstarted(&inb);
            h1->reject_inbound_status = 503;
            h1->reject_inbound_code = "Service Unavailable";
            return HPE_USER;
        }
        rf_cancel_unref(&h1->cancel);
        h1->cancel = cancel;
        h1->inbound_stream = inb;
        h1->inbound_active = true;
        h1->waiting_job = true;
    } else if (conn->server->upload_store &&
               rf_upload_should_stage(conn->server->upload_store, method_sl, target_sl)) {
        int64_t declared_len = has_cl ? (int64_t)cl_val : -1;
        rf_upload_writer *writer = NULL;
        char err[192];
        err[0] = '\0';
        rf_upload_status st = rf_upload_writer_begin(conn->server->upload_store, ct_slice,
                                                     declared_len, &writer, err, sizeof(err));
        if (st != RF_UPLOAD_OK) {
            h1->reject_upload_status = rf_upload_http_status(st);
            h1->reject_upload_code = rf_upload_status_code(st);
            return HPE_USER;
        }
        h1->stage = rf_stage_create(conn->server, conn, 0, writer);
        if (!h1->stage) {
            rf_upload_writer_abort(writer);
            h1->reject_upload_status = 500;
            h1->reject_upload_code = "out_of_memory";
            return HPE_USER;
        }
    } else if (has_cl && cl_val > (uint64_t)conn->server->max_body_bytes) {
        h1->reject_too_large = true;
        return HPE_USER;
    }

    if (h1->expect_100_continue &&
        (llhttp_get_http_major(parser) > 1 ||
         (llhttp_get_http_major(parser) == 1 && llhttp_get_http_minor(parser) >= 1))) {
        static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
        if (rf_conn_write_app(conn, (const uint8_t *)cont, sizeof(cont) - 1)) {
            rf_conn_flush_wire(conn);
        }
    }
    return 0;
}

static int h1_on_body(llhttp_t *parser, const char *at, size_t len) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;

    if (h1->inbound_active) {
        if (!h1->inbound_stream || len == 0) {
            return 0;
        }
        bool hw = false;
        rf_inbound_status ist = rf_inbound_push(h1->inbound_stream, (const uint8_t *)at, len, &hw);
        if (ist == RF_INBOUND_OK) {
            if (hw && !conn->read_paused_inbound) {
                conn->read_paused_inbound = true;
                rf_conn_stop_read(conn);
            }
            return 0;
        }
        if (ist == RF_INBOUND_ERR_TOO_LARGE) {
            rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
        }
        /* Reader already woken with TooLarge/Closed/Limit; let running handler return response. */
        h1->keep_alive = false;
        h1->close_after_response = true;
        h1->inbound_early_return = true;
        conn->read_paused_inbound = false;
        rf_conn_stop_read(conn);
        rf_inbound_transport_detach(&h1->inbound_stream);
        return 0;
    }

    if (h1->stage) {
        rf_upload_stage *stage = h1->stage;
        if (stage->failed) {
            h1->reject_upload_status = rf_upload_http_status(stage->fail_status);
            h1->reject_upload_code = rf_upload_status_code(stage->fail_status);
            return HPE_USER;
        }
        if (len > 0 && !rf_buf_append(&stage->pending_in, at, len)) {
            h1->reject_upload_status = 500;
            h1->reject_upload_code = "out_of_memory";
            return HPE_USER;
        }
        rf_stage_try_dispatch(stage);
        if (stage->failed) {
            h1->reject_upload_status = rf_upload_http_status(stage->fail_status);
            h1->reject_upload_code = rf_upload_status_code(stage->fail_status);
            return HPE_USER;
        }
        if ((stage->pending_in.len + stage->inflight_bytes) >= RF_STAGE_MAX_PENDING_BYTES &&
            !conn->read_paused_stage) {
            conn->read_paused_stage = true;
            rf_conn_stop_read(conn);
        }
        return 0;
    }

    size_t max_body = conn->server->max_body_bytes;
    if (len > max_body || h1->body_buf.len > max_body - len) {
        h1->reject_too_large = true;
        return HPE_USER;
    }
    if (!rf_buf_append(&h1->body_buf, at, len)) {
        return HPE_USER;
    }
    return 0;
}

static int h1_on_message_complete(llhttp_t *parser) {
    rf_conn *conn = (rf_conn *)parser->data;
    rf_h1_conn *h1 = &conn->h1;
    h1->message_complete = true;
    h1->keep_alive = !h1->inbound_early_return &&
                     (llhttp_should_keep_alive(parser) != 0) &&
                     !conn->server->sched.shutting_down;
    h1->is_head = (llhttp_get_method(parser) == HTTP_HEAD);
    if (h1->inbound_stream) {
        rf_inbound_finish_eof(h1->inbound_stream);
        rf_inbound_transport_detach(&h1->inbound_stream);
    }
    conn->read_paused_inbound = false;
    return HPE_PAUSED;
}

bool rf_h1_init(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    memset(h1, 0, sizeof(*h1));
    llhttp_settings_init(&h1->settings);
    h1->settings.on_message_begin = h1_on_message_begin;
    h1->settings.on_method = h1_on_method;
    h1->settings.on_url = h1_on_url;
    h1->settings.on_header_field = h1_on_header_field;
    h1->settings.on_header_value = h1_on_header_value;
    h1->settings.on_header_value_complete = h1_on_header_value_complete;
    h1->settings.on_headers_complete = h1_on_headers_complete;
    h1->settings.on_body = h1_on_body;
    h1->settings.on_message_complete = h1_on_message_complete;

    llhttp_init(&h1->parser, HTTP_REQUEST, &h1->settings);
    h1->parser.data = conn;
    h1->initialized = true;
    h1->keep_alive = true;
    return true;
}

void rf_h1_cleanup(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    if (!h1->initialized) {
        return;
    }
    if (h1->cancel) {
        rf_cancel_fire(h1->cancel);
        rf_cancel_unref(&h1->cancel);
    }
    rf_stage_abort_and_detach(&h1->stage);
    conn->read_paused_stage = false;
    h1->waiting_stage = false;
    if (h1->inbound_stream) {
        rf_inbound_cancel(h1->inbound_stream, RF_INBOUND_ERR_CANCELED, "connection closed");
        rf_inbound_transport_detach(&h1->inbound_stream);
    }
    conn->read_paused_inbound = false;
    h1->inbound_active = false;
    h1->inbound_early_return = false;
    (void)rf_sched_stream_close(&conn->server->sched, &h1->sched_stream, 1u);
    rf_wait_timer_cancel(&h1->wait_timer);
    if (h1->has_active_response || h1->response_status != 0) {
        rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
    }
    free(h1->obs_path); h1->obs_path=NULL;
    rf_h1_reset_request(h1);
    rf_h1_leftover_clear(h1);
    if (h1->has_active_response) {
        /* If pull is in flight, active_response.producer is NULL and owned by the pull job. */
        rf_response_free(&h1->active_response);
        h1->has_active_response = false;
    }
    h1->sending_body = false;
    h1->waiting_job = false;
    h1->producer_mode = false;
    h1->after_data_revision_ms = 0;
    h1->chunked_response = false;
    h1->response_status = 0;
    h1->response_bytes_sent = 0;
    h1->response_observed = false;
    h1->initialized = false;
}

static void rf_h1_submit_handler_job(rf_conn *conn, rf_upload_handle *upload_handle) {
    rf_h1_conn *h1 = &conn->h1;
    rf_server *server = conn->server;

    rf_job *job = rf_job_create(server, conn, 0,
                                &h1->method_buf, &h1->target_buf, &h1->body_buf,
                                &h1->headers);
    if (!job) {
        rf_stage_release_handle_async(server, upload_handle);
        rf_h1_reset_request(h1);
        rf_h1_send_simple_close(conn, 500, "Internal Server Error");
        return;
    }
    rf_cancel_token *cancel = rf_cancel_create();
    if (!cancel) {
        rf_job_destroy(job);
        rf_stage_release_handle_async(server, upload_handle);
        rf_h1_reset_request(h1);
        rf_h1_send_simple_close(conn, 500, "Internal Server Error");
        return;
    }
    job->req_start_ms = h1->req_start_ms ? h1->req_start_ms : rf_server_now_ms(server);
    job->upload_handle = upload_handle;
    job->cancel = rf_cancel_ref(cancel);
    job->request.cancel = job->cancel;

    if (!rf_job_pool_submit(server, job)) {
        job->upload_handle = NULL;
        rf_job_destroy(job);
        rf_cancel_unref(&cancel);
        rf_stage_release_handle_async(server, upload_handle);
        rf_h1_send_simple_close(conn, 503, "Service Unavailable");
        return;
    }

    rf_cancel_unref(&h1->cancel);
    h1->cancel = cancel;
    h1->waiting_job = true;
}

static void rf_h1_dispatch_completed_request(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;

    /*
     * Pause socket reads whenever pipelined bytes or pending TLS ciphertext are
     * already buffered (or an inbound handler returned early), keeping user-space
     * leftover strictly bounded across arbitrarily deep pipelines. Keep reading on
     * non-pipelined requests so TCP RST / abrupt TLS EOF cancels promptly.
     */
    if (rf_h1_leftover_len(h1) > 0 || rf_tls_has_pending_input(conn) || h1->inbound_early_return) {
        rf_conn_stop_read(conn);
    } else {
        rf_conn_start_read(conn);
    }

    if (h1->inbound_active) {
        /* Handler was already dispatched on headers_complete; EOF has been signaled. */
        return;
    }

    if (h1->stage) {
        rf_upload_stage *stage = h1->stage;
        if (stage->failed) {
            unsigned status = rf_upload_http_status(stage->fail_status);
            const char *msg = rf_upload_status_code(stage->fail_status);
            if (status == 413u) {
                rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
            }
            conn->read_paused_stage = false;
            rf_h1_reset_request(h1);
            rf_h1_send_simple_close(conn, status, msg);
            return;
        }
        h1->waiting_stage = true;
        stage->eof_received = true;
        rf_stage_try_dispatch(stage);
        if (stage->failed) {
            unsigned status = rf_upload_http_status(stage->fail_status);
            const char *msg = rf_upload_status_code(stage->fail_status);
            conn->read_paused_stage = false;
            rf_h1_reset_request(h1);
            rf_h1_send_simple_close(conn, status, msg);
        }
        return;
    }

    rf_h1_submit_handler_job(conn, NULL);
}

void rf_h1_on_stage_done(rf_conn *conn, rf_upload_stage *stage, rf_job *job, size_t staged_bytes) {
    (void)staged_bytes;
    rf_h1_conn *h1 = &conn->h1;
    rf_server *server = conn->server;

    if (h1->stage != stage) {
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

    if (job->stage_status != RF_UPLOAD_OK) {
        unsigned status = rf_upload_http_status(job->stage_status);
        const char *msg = rf_upload_status_code(job->stage_status);
        if (job->stage_status == RF_UPLOAD_ERR_TOO_LARGE) {
            rf_sched_record_drop(&server->sched, RF_DROP_BODY_TOO_LARGE);
        }
        h1->stage = NULL;
        h1->waiting_stage = false;
        conn->read_paused_stage = false;
        rf_stage_free(stage);
        rf_h1_reset_request(h1);
        rf_h1_send_simple_close(conn, status, msg);
        return;
    }

    if (job->stage_handle) {
        rf_upload_handle *handle = job->stage_handle;
        job->stage_handle = NULL;
        h1->stage = NULL;
        h1->waiting_stage = false;
        conn->read_paused_stage = false;
        rf_stage_free(stage);

        const char *tok = rf_upload_handle_token(handle);
        if (!tok || !rf_header_list_push_reserved(
                        &h1->headers,
                        (const uint8_t *)RF_UPLOAD_HANDLE_HEADER,
                        strlen(RF_UPLOAD_HANDLE_HEADER),
                        (const uint8_t *)tok, strlen(tok))) {
            rf_stage_release_handle_async(server, handle);
            rf_h1_reset_request(h1);
            rf_h1_send_simple_close(conn, 500, "Internal Server Error");
            return;
        }
        /* Keep request body empty; Roc handler inspects/publishes via handle header. */
        rf_buf_free(&h1->body_buf);
        rf_h1_submit_handler_job(conn, handle);
        return;
    }

    /* Intermediate feed succeeded: return writer and resume reads when under low-water credit. */
    stage->writer = job->stage_writer;
    job->stage_writer = NULL;

    if (stage->pending_in.len > 0 || stage->eof_received) {
        rf_stage_try_dispatch(stage);
        if (stage->failed) {
            unsigned status = rf_upload_http_status(stage->fail_status);
            const char *msg = rf_upload_status_code(stage->fail_status);
            h1->stage = NULL;
            h1->waiting_stage = false;
            conn->read_paused_stage = false;
            rf_stage_free(stage);
            rf_h1_reset_request(h1);
            rf_h1_send_simple_close(conn, status, msg);
            return;
        }
    }

    if (conn->read_paused_stage && !h1->waiting_stage && !conn->closing &&
        (stage->pending_in.len + stage->inflight_bytes) < RF_STAGE_LOW_WATER_BYTES) {
        conn->read_paused_stage = false;
        if (conn->use_tls && rf_tls_has_pending_input(conn)) {
            if (!rf_tls_conn_drain_plaintext(conn)) {
                rf_conn_close(conn);
                return;
            }
        }
        if (!conn->closing && !conn->close_after_write &&
            !conn->read_paused_stage && !conn->read_paused_inbound &&
            !h1->waiting_stage && !h1->waiting_job && !h1->has_active_response) {
            rf_conn_start_read(conn);
        }
    }
}

void rf_h1_on_inbound_resume(rf_conn *conn) {
    if (conn->closing) {
        return;
    }
    if (conn->use_tls && rf_tls_has_pending_input(conn)) {
        if (!rf_tls_conn_drain_plaintext(conn)) {
            rf_conn_close(conn);
            return;
        }
    }
    rf_h1_conn *h1 = &conn->h1;
    bool feeding_inbound = rf_h1_is_feeding_inbound(h1);
    if (!conn->closing && !conn->close_after_write &&
        !conn->read_paused_inbound && !conn->read_paused_stage &&
        (feeding_inbound || (!h1->waiting_job && !h1->waiting_stage && !h1->has_active_response))) {
        rf_conn_start_read(conn);
    }
}

static void rf_h1_handle_parse_error(rf_conn *conn, llhttp_errno_t err) {
    rf_h1_conn *h1 = &conn->h1;

    if (h1->inbound_active && h1->waiting_job) {
        /* Malformed body framing or oversized trailers while streaming handler is running. */
        if (h1->reject_hdr_too_large) {
            rf_sched_record_drop(&conn->server->sched, RF_DROP_HEADER_TOO_LARGE);
        }
        if (h1->inbound_stream) {
            rf_inbound_cancel(h1->inbound_stream, RF_INBOUND_ERR_CANCELED,
                              h1->reject_hdr_too_large ? "request trailers too large"
                                                       : "malformed HTTP/1.1 request body");
            rf_inbound_transport_detach(&h1->inbound_stream);
        }
        h1->keep_alive = false;
        h1->close_after_response = true;
        h1->inbound_early_return = true;
        conn->read_paused_inbound = false;
        rf_h1_leftover_clear(h1);
        rf_conn_stop_read(conn);
        return;
    }

    if (h1->reject_inbound_status != 0) {
        unsigned status = h1->reject_inbound_status;
        const char *msg = h1->reject_inbound_code ? h1->reject_inbound_code : rf_status_reason(status);
        if (status == 413u) {
            rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
        } else if (status == 503u) {
            rf_sched_record_drop(&conn->server->sched, RF_DROP_MAX_STREAMS);
        }
        rf_h1_reset_request(h1);
        rf_h1_send_simple_close(conn, status, msg);
        return;
    }

    if (h1->reject_upload_status != 0) {
        unsigned status = h1->reject_upload_status;
        const char *msg = h1->reject_upload_code ? h1->reject_upload_code : rf_status_reason(status);
        if (status == 413u) {
            rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
        }
        conn->read_paused_stage = false;
        rf_h1_reset_request(h1);
        rf_h1_send_simple_close(conn, status, msg);
        return;
    }
    if (h1->reject_too_large) {
        conn->read_paused_stage = false;
        rf_h1_reset_request(h1);
        rf_sched_record_drop(&conn->server->sched, RF_DROP_BODY_TOO_LARGE);
        rf_h1_send_simple_close(conn, 413, "Payload Too Large");
        return;
    }
    if (h1->reject_hdr_too_large) {
        conn->read_paused_stage = false;
        rf_h1_reset_request(h1);
        rf_sched_record_drop(&conn->server->sched, RF_DROP_HEADER_TOO_LARGE);
        rf_h1_send_simple_close(conn, 431, "Request Header Fields Too Large");
        return;
    }
    if (h1->reject_bad_request || err != HPE_OK) {
        conn->read_paused_stage = false;
        rf_h1_reset_request(h1);
        rf_h1_send_simple_close(conn, 400, "Bad Request");
        return;
    }
}

static void rf_h1_drain_buffered(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;

    while (!conn->closing && !conn->close_after_write) {
        size_t avail = rf_h1_leftover_len(h1);
        if (avail > 0) {
            const uint8_t *chunk = h1->leftover.data + h1->leftover_off;
            llhttp_errno_t err = llhttp_execute(&h1->parser, (const char *)chunk, avail);
            if (err == HPE_OK) {
                rf_h1_leftover_clear(h1);
                if (conn->closing || conn->close_after_write ||
                    conn->read_paused_stage || conn->read_paused_inbound) {
                    return;
                }
                if (!rf_h1_is_feeding_inbound(h1) &&
                    (h1->waiting_job || h1->waiting_stage || h1->has_active_response)) {
                    return;
                }
                continue;
            }
            if ((err == HPE_PAUSED || err == HPE_PAUSED_UPGRADE) && h1->message_complete) {
                if (err == HPE_PAUSED_UPGRADE) {
                    h1->keep_alive = false;
                }
                const char *pos = llhttp_get_error_pos(&h1->parser);
                size_t consumed = avail;
                if (pos && pos >= (const char *)chunk && pos <= (const char *)chunk + avail) {
                    consumed = (size_t)(pos - (const char *)chunk);
                }
                if (h1->inbound_early_return || h1->leftover_off + consumed >= h1->leftover.len) {
                    rf_h1_leftover_clear(h1);
                } else {
                    h1->leftover_off += consumed;
                }
                rf_h1_dispatch_completed_request(conn);
                return;
            }
            rf_h1_leftover_clear(h1);
            rf_h1_handle_parse_error(conn, err);
            return;
        }

        if (conn->use_tls && rf_tls_has_pending_input(conn)) {
            if (!rf_tls_conn_drain_plaintext(conn)) {
                rf_conn_close(conn);
                return;
            }
            if (conn->closing || conn->close_after_write ||
                conn->read_paused_stage || conn->read_paused_inbound) {
                return;
            }
            if (!rf_h1_is_feeding_inbound(h1) &&
                (h1->waiting_job || h1->waiting_stage || h1->has_active_response)) {
                return;
            }
            if (rf_h1_leftover_len(h1) > 0) {
                continue;
            }
        }
        break;
    }
}

void rf_h1_on_data(rf_conn *conn, const uint8_t *data, size_t len) {
    if (conn->closing || len == 0) {
        return;
    }
    rf_h1_conn *h1 = &conn->h1;

    /* When streaming inbound body directly to a running handler, feed parser until message_complete. */
    bool feeding_inbound = rf_h1_is_feeding_inbound(h1);
    if (!feeding_inbound && (h1->waiting_job || h1->waiting_stage || h1->has_active_response)) {
        if (h1->inbound_early_return) {
            /* Handler already returned before body finished; discard remaining body bytes. */
            return;
        }
        /* Stop reading immediately on pipelined arrival so buffered leftover stays bounded. */
        rf_conn_stop_read(conn);
        if (!rf_h1_leftover_append(h1, data, len)) {
            rf_sched_record_drop(&conn->server->sched, RF_DROP_HEADER_TOO_LARGE);
            rf_conn_close(conn);
        }
        return;
    }

    llhttp_errno_t err = llhttp_execute(&h1->parser, (const char *)data, len);

    if (err == HPE_OK) {
        return;
    }

    if ((err == HPE_PAUSED || err == HPE_PAUSED_UPGRADE) && h1->message_complete) {
        if (err == HPE_PAUSED_UPGRADE) {
            h1->keep_alive = false;
        }
        const char *pos = llhttp_get_error_pos(&h1->parser);
        if (pos && pos >= (const char *)data && pos <= (const char *)data + len) {
            size_t consumed = (size_t)(pos - (const char *)data);
            if (consumed < len && !h1->inbound_early_return) {
                if (!rf_h1_leftover_append(h1, data + consumed, len - consumed)) {
                    rf_sched_record_drop(&conn->server->sched, RF_DROP_HEADER_TOO_LARGE);
                    rf_conn_close(conn);
                    return;
                }
            }
        }
        rf_h1_dispatch_completed_request(conn);
        return;
    }

    rf_h1_handle_parse_error(conn, err);
}

void rf_h1_on_eof(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    if (conn->closing) {
        return;
    }
    bool has_buffered = (rf_h1_leftover_len(h1) > 0) || rf_tls_has_pending_input(conn);
    if (!has_buffered) {
        h1->keep_alive = false;
    }

    if (h1->inbound_stream && !h1->message_complete) {
        /* Allow HTTP/1.0 close-delimited body to finish cleanly, else wake reader as canceled. */
        (void)llhttp_finish(&h1->parser);
        if (h1->inbound_stream) {
            rf_inbound_cancel(h1->inbound_stream, RF_INBOUND_ERR_CANCELED,
                              "client disconnected before end of body");
            rf_inbound_transport_detach(&h1->inbound_stream);
        }
        conn->read_paused_inbound = false;
        h1->keep_alive = false;
        h1->close_after_response = true;
    }

    if (h1->waiting_job || h1->waiting_stage || h1->has_active_response) {
        if (!has_buffered) {
            h1->close_after_response = true;
        }
        return;
    }

    if (h1->in_message && !h1->message_complete) {
        llhttp_errno_t err = llhttp_finish(&h1->parser);
        if ((err == HPE_OK || err == HPE_PAUSED) && h1->message_complete) {
            rf_h1_dispatch_completed_request(conn);
            return;
        }
    }

    if (conn->write_in_flight || conn->wire_out.len > 0) {
        rf_conn_initiate_close_after_write(conn);
        return;
    }
    rf_conn_close(conn);
}

static bool rf_h1_pump_body_chunk(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    if (!h1->has_active_response || !h1->sending_body) {
        return true;
    }
    size_t total = h1->active_response.body.ptr ? h1->active_response.body.len : 0;
    if (h1->body_offset >= total) {
        h1->sending_body = false;
        return true;
    }
    size_t rem = total - h1->body_offset;
    size_t chunk = rem < RF_WRITE_CHUNK_BYTES ? rem : RF_WRITE_CHUNK_BYTES;
    if (!rf_conn_write_app(conn, h1->active_response.body.ptr + h1->body_offset, chunk)) {
        return false;
    }
    h1->body_offset += chunk;
    h1->response_bytes_sent += chunk;
    if (h1->body_offset >= total) {
        h1->sending_body = false;
    }
    return true;
}

bool rf_h1_try_submit_pull(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    if (conn->closing || !h1->has_active_response || !h1->producer_mode ||
        h1->sched_stream.state != RF_STREAM_IDLE) {
        return false;
    }
    /* Outbound backpressure: never pull ahead while the previous write is still in flight. */
    if (conn->write_in_flight || conn->wire_out.len > 0) {
        return false;
    }
    if (!h1->active_response.producer) {
        rf_sched_record_drop(&conn->server->sched, RF_DROP_PRODUCER_ERROR);
        rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
        rf_conn_close(conn);
        return false;
    }

    rf_server *server = conn->server;
    rf_producer *prod = h1->active_response.producer;
    if (h1->after_data_revision_ms) {
        rf_sched_pull_action act = rf_sched_park_after_data(&server->sched, &h1->sched_stream,
            prod->wake_epoch, h1->after_data_revision_ms, rf_wake_epoch(), rf_server_now_ms(server));
        h1->after_data_revision_ms = 0;
        if (act.kind == RF_PULL_ACT_START_REV_WAIT) {
            if (!rf_wait_timer_arm(&h1->wait_timer, conn, 0, act.timer_ms)) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
            }
        }
        return true;
    }
    rf_job *job = rf_job_create_pull(server, conn, 0, prod, RF_PULL_CHUNK_BYTES);
    if (!job) {
        rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
        rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
        rf_conn_close(conn);
        return false;
    }

    /* Transfer exclusive producer ownership to pull job until it returns. */
    job->cancel = rf_cancel_ref(h1->cancel);
    h1->active_response.producer = NULL;
    if (!rf_job_pool_submit_pull(server, job, &h1->sched_stream)) {
        h1->active_response.producer = job->producer;
        job->producer = NULL;
        rf_job_destroy(job);
        (void)rf_sched_stream_request_pull(&server->sched, &h1->sched_stream,
                                           rf_server_now_ms(server));
        return false;
    }
    return true;
}

void rf_h1_on_wait_timer(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    h1->wait_timer = NULL;
    uint32_t act = rf_sched_stream_on_timer(&conn->server->sched, &h1->sched_stream,
                                            rf_server_now_ms(conn->server));
    if (act != RF_TIMER_ACT_ENQUEUED || conn->closing ||
        !h1->has_active_response || !h1->producer_mode) {
        return;
    }
    rf_server_drain_pull_ready(conn->server);
}

bool rf_h1_on_revision_wake(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    /* This stream will commonly park again on the next frame. */
    if (h1->wait_timer) uv_timer_stop(&h1->wait_timer->timer);
    if (conn->closing || !h1->has_active_response || !h1->producer_mode) {
        return false;
    }
    return !conn->write_in_flight && conn->wire_out.len == 0;
}

void rf_h1_on_pull_done(rf_conn *conn, rf_job *job) {
    rf_h1_conn *h1 = &conn->h1;
    rf_server *server = conn->server;

    uint64_t snap_epoch = job->producer ? job->producer->wake_epoch : 0;
    uint64_t cur_epoch = (job->pull_result == RF_WAIT_REVISION) ? rf_wake_epoch() : 0;
    rf_sched_pull_action act = rf_sched_stream_on_pull_result(
        &server->sched, &h1->sched_stream,
        (uint32_t)(job->pull_result == RF_DATA_THEN_REVISION ? RF_DATA : job->pull_result), snap_epoch, job->pull_wait_ms,
        cur_epoch, rf_server_now_ms(server));

    if (act.kind == RF_PULL_ACT_DROP_LATE || !h1->has_active_response) {
        rf_producer_free(job->producer);
        job->producer = NULL;
        return;
    }

    h1->active_response.producer = job->producer;
    job->producer = NULL;

    if (conn->closing) {
        return;
    }

    switch ((rf_sched_pull_action_kind)act.kind) {
        case RF_PULL_ACT_EMIT_DATA: {
            if (job->pull_result == RF_DATA_THEN_REVISION)
                h1->after_data_revision_ms = job->pull_wait_ms ? job->pull_wait_ms : 1;
            size_t n = job->pull_written;
            if (n == 0 || n > job->pull_cap) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
                return;
            }
            if (h1->producer_length >= 0 &&
                (h1->response_bytes_sent > (uint64_t)h1->producer_length ||
                 n > (uint64_t)h1->producer_length - h1->response_bytes_sent)) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
                return;
            }
            if (h1->chunked_response) {
                char chunk_hdr[32];
                int cn = snprintf(chunk_hdr, sizeof(chunk_hdr), "%zx\r\n", n);
                if (cn <= 0 ||
                    !rf_conn_write_app(conn, (const uint8_t *)chunk_hdr, (size_t)cn) ||
                    !rf_conn_write_app(conn, job->pull_buf, n) ||
                    !rf_conn_write_app(conn, (const uint8_t *)"\r\n", 2)) {
                    rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
                    rf_conn_close(conn);
                    return;
                }
            } else {
                if (!rf_conn_write_app(conn, job->pull_buf, n)) {
                    rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
                    rf_conn_close(conn);
                    return;
                }
            }
            h1->response_bytes_sent += n;
            rf_conn_flush_wire(conn);
            break;
        }
        case RF_PULL_ACT_START_TIMER:
        case RF_PULL_ACT_START_REV_WAIT: {
            if (!rf_wait_timer_arm(&h1->wait_timer, conn, 0, act.timer_ms)) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
            }
            break;
        }
        case RF_PULL_ACT_REWAKE_NOW:
            /* Scheduler already pushed stream onto pull_ready; on_jobs_done drains it. */
            break;
        case RF_PULL_ACT_EMIT_EOF: {
            if (h1->producer_length >= 0 &&
                h1->response_bytes_sent != (uint64_t)h1->producer_length) {
                rf_sched_record_drop(&server->sched, RF_DROP_PRODUCER_ERROR);
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
                return;
            }
            if (h1->chunked_response) {
                if (!rf_conn_write_app(conn, (const uint8_t *)"0\r\n\r\n", 5)) {
                    rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
                    rf_conn_close(conn);
                    return;
                }
                rf_conn_flush_wire(conn);
            } else if (!conn->write_in_flight && conn->wire_out.len == 0) {
                rf_h1_finish_response(conn);
            }
            break;
        }
        case RF_PULL_ACT_FAIL_ERROR:
        case RF_PULL_ACT_DROP_LATE:
        default:
            rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
            rf_conn_close(conn);
            break;
    }
}

void rf_h1_on_job_done(rf_conn *conn, rf_response *res) {
    rf_h1_conn *h1 = &conn->h1;
    h1->obs_route_class=rf_classify_response_route(res);
    h1->waiting_job = false;

    if (h1->inbound_active && !h1->message_complete) {
        /* Handler returned early before full request body arrived: send Connection: close. */
        h1->inbound_early_return = true;
        h1->keep_alive = false;
        h1->close_after_response = true;
        conn->read_paused_inbound = false;
        rf_conn_stop_read(conn);
        rf_h1_leftover_clear(h1);
        if (h1->inbound_stream) {
            rf_inbound_cancel(h1->inbound_stream, RF_INBOUND_ERR_CLOSED,
                              "handler returned response early");
            rf_inbound_transport_detach(&h1->inbound_stream);
        }
    }

    if (conn->closing) {
        unsigned st = (res->status >= 100u && res->status <= 999u) ? res->status : 500u;
        rf_report(conn,st,0,RF_TERMINAL_DISCONNECT,h1->req_start_ms,h1->obs_method,h1->obs_protocol,h1->obs_route_class,(rf_slice){0});
        rf_response_free(res);
        return;
    }

    unsigned raw_status = (res->status >= 100u && res->status <= 999u) ? res->status : 500u;
    bool no_body_status = (raw_status < 200u || raw_status == 204u || raw_status == 304u);
    bool want_stream = (res->producer != NULL && !no_body_status && !h1->is_head);
    if (!want_stream) {
        rf_cancel_unref(&h1->cancel);
    }
    if (want_stream && !rf_sched_stream_admit(&conn->server->sched, &h1->sched_stream, conn, 0)) {
        rf_cancel_unref(&h1->cancel);
        rf_response_free(res);
        rf_h1_send_simple_close(conn, 503, "Service Unavailable");
        return;
    }

    h1->active_response = *res;
    memset(res, 0, sizeof(*res));
    h1->has_active_response = true;
    h1->body_offset = 0;
    h1->sending_body = false;
    h1->producer_mode = false;
    h1->after_data_revision_ms = 0;
    h1->chunked_response = false;
    h1->producer_length = -1;

    rf_response *r = &h1->active_response;
    unsigned status = raw_status;
    bool is_http10 = (llhttp_get_http_major(&h1->parser) == 1 &&
                      llhttp_get_http_minor(&h1->parser) == 0);
    bool has_buffered = (rf_h1_leftover_len(h1) > 0) || rf_tls_has_pending_input(conn);
    bool keep_alive = h1->keep_alive && !conn->server->sched.shutting_down &&
                      (!conn->peer_eof || has_buffered);
    bool handler_sent_cl = false;
    size_t hdr_count = r->headers ? r->header_count : 0;
    size_t body_len = r->body.ptr ? r->body.len : 0;
    bool has_producer = (r->producer != NULL);
    bool send_body = (!no_body_status && !h1->is_head);

    h1->response_status = status;
    h1->response_bytes_sent = 0;
    h1->response_observed = false;

    rf_buf hdr_buf;
    rf_buf_init(&hdr_buf);

    char line[128];
    int n = snprintf(line, sizeof(line), "HTTP/1.1 %u %s\r\n", status, rf_status_reason(status));
    if (n <= 0 || !rf_buf_append(&hdr_buf, line, (size_t)n)) {
        rf_buf_free(&hdr_buf);
        rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
        rf_conn_close(conn);
        return;
    }

    for (size_t i = 0; i < hdr_count; i++) {
        rf_slice name = r->headers[i].name;
        rf_slice value = r->headers[i].value;
        if (!rf_header_name_valid(name.ptr, name.len) ||
            !rf_header_value_valid(value.ptr, value.len)) {
            continue;
        }
        if (rf_slice_eq_ci(name.ptr, name.len, "connection")) {
            if (rf_slice_contains_token_ci(value.ptr, value.len, "close")) {
                keep_alive = false;
            }
            continue;
        }
        if (rf_slice_eq_ci(name.ptr, name.len, "transfer-encoding")) {
            continue;
        }
        if (rf_slice_eq_ci(name.ptr, name.len, "content-length")) {
            bool allow_head_cl = h1->is_head &&
                                 (!has_producer || r->producer->length < 0) &&
                                 body_len == 0 && !no_body_status && !handler_sent_cl;
            if (allow_head_cl) {
                uint64_t parsed = 0;
                if (rf_parse_uint64_strict(value.ptr, value.len, &parsed)) {
                    handler_sent_cl = true;
                } else {
                    continue;
                }
            } else {
                continue;
            }
        }
        if (!rf_buf_append(&hdr_buf, name.ptr, name.len) ||
            !rf_buf_append(&hdr_buf, ": ", 2) ||
            !rf_buf_append(&hdr_buf, value.ptr, value.len) ||
            !rf_buf_append(&hdr_buf, "\r\n", 2)) {
            rf_buf_free(&hdr_buf);
            rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
            rf_conn_close(conn);
            return;
        }
    }

    if (has_producer) {
        h1->producer_length = r->producer->length;
        if (!no_body_status) {
            if (r->producer->length >= 0) {
                int cl_n = snprintf(line, sizeof(line), "Content-Length: %lld\r\n",
                                    (long long)r->producer->length);
                if (cl_n <= 0 || !rf_buf_append(&hdr_buf, line, (size_t)cl_n)) {
                    rf_buf_free(&hdr_buf);
                    rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                    rf_conn_close(conn);
                    return;
                }
            } else if (send_body) {
                if (!is_http10) {
                    if (!rf_buf_append_str(&hdr_buf, "Transfer-Encoding: chunked\r\n")) {
                        rf_buf_free(&hdr_buf);
                        rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                        rf_conn_close(conn);
                        return;
                    }
                    h1->chunked_response = true;
                } else {
                    keep_alive = false;
                }
            }
        }
        if (send_body) {
            h1->producer_mode = true;
        }
    } else if (!no_body_status && !(h1->is_head && handler_sent_cl)) {
        int cl_n = snprintf(line, sizeof(line), "Content-Length: %zu\r\n", body_len);
        if (cl_n <= 0 || !rf_buf_append(&hdr_buf, line, (size_t)cl_n)) {
            rf_buf_free(&hdr_buf);
            rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
            rf_conn_close(conn);
            return;
        }
    }

    const char *conn_hdr = keep_alive ? "Connection: keep-alive\r\n\r\n"
                                      : "Connection: close\r\n\r\n";
    if (!rf_buf_append_str(&hdr_buf, conn_hdr)) {
        rf_buf_free(&hdr_buf);
        rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
        rf_conn_close(conn);
        return;
    }

    h1->close_after_response = !keep_alive;

    if (!rf_conn_write_app(conn, hdr_buf.data, hdr_buf.len)) {
        rf_buf_free(&hdr_buf);
        rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
        rf_conn_close(conn);
        return;
    }
    rf_buf_free(&hdr_buf);
    rf_response_release_headers(&h1->active_response, h1->producer_mode);

    if (h1->producer_mode) {
        if (!h1->inbound_early_return && rf_h1_leftover_len(h1) == 0) {
            if (conn->use_tls && rf_tls_has_pending_input(conn)) {
                if (!rf_tls_conn_drain_plaintext(conn)) {
                    rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
                    rf_conn_close(conn);
                    return;
                }
                if (conn->closing) {
                    return;
                }
            }
            if (rf_h1_leftover_len(h1) == 0 && !rf_tls_has_pending_input(conn)) {
                rf_conn_start_read(conn);
            }
        }
    } else if (send_body && body_len > 0) {
        h1->sending_body = true;
        if (!rf_h1_pump_body_chunk(conn)) {
            rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
            rf_conn_close(conn);
            return;
        }
    }

    rf_conn_flush_wire(conn);
}

static void rf_h1_finish_response(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    rf_cancel_unref(&h1->cancel);
    (void)rf_sched_stream_close(&conn->server->sched, &h1->sched_stream, 0u);
    rf_wait_timer_cancel(&h1->wait_timer);
    rf_h1_observe_once(conn, RF_TERMINAL_COMPLETE);

    rf_response_free(&h1->active_response);
    h1->has_active_response = false;
    h1->sending_body = false;
    h1->body_offset = 0;
    h1->producer_mode = false;
    h1->after_data_revision_ms = 0;
    h1->chunked_response = false;
    h1->response_status = 0;
    h1->response_bytes_sent = 0;
    h1->response_observed = false;
    conn->last_activity_ms = rf_server_now_ms(conn->server);

    bool has_buffered = (rf_h1_leftover_len(h1) > 0) || rf_tls_has_pending_input(conn);
    if (h1->close_after_response || conn->server->sched.shutting_down ||
        (conn->peer_eof && !has_buffered)) {
        rf_h1_leftover_clear(h1);
        rf_conn_initiate_close_after_write(conn);
        return;
    }

    rf_h1_reset_request(h1);
    if (llhttp_get_errno(&h1->parser) == HPE_PAUSED) {
        llhttp_resume(&h1->parser);
    }

    rf_h1_drain_buffered(conn);

    if (conn->closing || conn->close_after_write) {
        return;
    }

    bool busy = !rf_h1_is_feeding_inbound(h1) &&
                (h1->waiting_job || h1->waiting_stage || h1->has_active_response);
    if (busy) {
        return;
    }

    if (conn->peer_eof && rf_h1_leftover_len(h1) == 0 && !rf_tls_has_pending_input(conn)) {
        rf_h1_on_eof(conn);
        return;
    }

    rf_conn_start_read(conn);
}

void rf_h1_on_write_complete(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    if (conn->closing) {
        return;
    }

    if (!h1->has_active_response) {
        if (h1->response_status != 0) {
            rf_h1_observe_once(conn, RF_TERMINAL_COMPLETE);
            h1->response_status = 0;
        }
        return;
    }

    if (h1->producer_mode) {
        if (h1->sched_stream.state == RF_STREAM_EOF) {
            rf_h1_finish_response(conn);
            return;
        }
        if (h1->sched_stream.state == RF_STREAM_IDLE) {
            if (rf_sched_stream_request_pull(&conn->server->sched, &h1->sched_stream,
                                             rf_server_now_ms(conn->server))) {
                rf_server_drain_pull_ready(conn->server);
            }
        }
        return;
    }

    if (h1->sending_body && h1->body_offset < h1->active_response.body.len) {
        if (!rf_h1_pump_body_chunk(conn)) {
            rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
            rf_conn_close(conn);
            return;
        }
        rf_conn_flush_wire(conn);
        return;
    }

    rf_h1_finish_response(conn);
}

void rf_h1_on_sweep(rf_conn *conn, uint64_t now_ms) {
    rf_h1_conn *h1 = &conn->h1;
    rf_server *server = conn->server;

    if (conn->closing || conn->close_after_write) {
        return;
    }

    if (h1->inbound_stream && !h1->message_complete) {
        if (!conn->read_paused_inbound &&
            (now_ms - conn->last_activity_ms) >= server->body_timeout_ms) {
            rf_sched_record_drop(&server->sched, RF_DROP_BODY_TIMEOUT);
            rf_inbound_cancel(h1->inbound_stream, RF_INBOUND_ERR_TIMEOUT,
                              "request body read timeout");
            rf_inbound_transport_detach(&h1->inbound_stream);
            h1->keep_alive = false;
            h1->close_after_response = true;
            h1->inbound_early_return = true;
            rf_conn_stop_read(conn);
        }
        return;
    }

    if (h1->waiting_job || h1->waiting_stage || h1->has_active_response) {
        return;
    }

    if (h1->in_message) {
        if (!h1->headers_complete) {
            uint64_t start = conn->header_start_ms ? conn->header_start_ms : conn->last_activity_ms;
            if ((now_ms - start) >= server->header_timeout_ms) {
                rf_sched_record_drop(&server->sched, RF_DROP_HEADER_TIMEOUT);
                rf_h1_send_simple_close(conn, 408, "Request Timeout");
            }
        } else if (!h1->message_complete && !conn->read_paused_stage) {
            if ((now_ms - conn->last_activity_ms) >= server->body_timeout_ms) {
                rf_sched_record_drop(&server->sched, RF_DROP_BODY_TIMEOUT);
                rf_stage_abort_and_detach(&h1->stage);
                rf_h1_send_simple_close(conn, 408, "Request Timeout");
            }
        }
        return;
    }

    if ((now_ms - conn->last_activity_ms) >= server->idle_timeout_ms) {
        rf_sched_record_drop(&server->sched, RF_DROP_IDLE_TIMEOUT);
        rf_conn_initiate_close_after_write(conn);
    }
}

void rf_h1_on_server_shutdown(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    h1->keep_alive = false;
    h1->close_after_response = true;

    if (!h1->waiting_job && !h1->waiting_stage && h1->stage == NULL &&
        h1->inbound_stream == NULL && !h1->has_active_response) {
        rf_conn_initiate_close_after_write(conn);
    }
}
