#include "transport_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void rf_h1_finish_response(rf_conn *conn);

static void rf_h1_observe_once(rf_conn *conn, rf_terminal_code terminal) {
    rf_h1_conn *h1 = &conn->h1;
    if (!h1->response_observed && h1->response_status != 0) {
        h1->response_observed = true;
        rf_server_observe(conn->server, h1->response_status, h1->response_bytes_sent, terminal);
    }
}

static void rf_h1_release_producer_slot(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    if (h1->counted_producer) {
        h1->counted_producer = false;
        if (conn->server->active_producers > 0) {
            conn->server->active_producers--;
        }
    }
}

static void rf_h1_reset_request(rf_h1_conn *h1) {
    h1->in_message = false;
    h1->headers_complete = false;
    h1->message_complete = false;
    h1->reject_too_large = false;
    h1->reject_hdr_too_large = false;
    h1->reject_bad_request = false;
    h1->expect_100_continue = false;
    h1->is_head = false;

    rf_buf_free(&h1->method_buf);
    rf_buf_free(&h1->target_buf);
    rf_buf_free(&h1->body_buf);
    rf_buf_free(&h1->cur_hdr_name);
    rf_buf_free(&h1->cur_hdr_value);
    rf_header_list_free(&h1->headers);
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
        rf_server_observe(conn->server, status, 0, RF_TERMINAL_ERROR);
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
    h1->in_message = true;
    conn->header_start_ms = rf_server_now_ms(conn->server);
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

    if (h1->method_buf.len == 0) {
        const char *m = llhttp_method_name((llhttp_method_t)llhttp_get_method(parser));
        if (m && !rf_buf_append_str(&h1->method_buf, m)) {
            return HPE_USER;
        }
    }

    for (size_t i = 0; i < h1->headers.len; i++) {
        rf_header_owned *ho = &h1->headers.items[i];
        if (rf_slice_eq_ci(ho->name.data, ho->name.len, "content-length")) {
            uint64_t cl = 0;
            if (!rf_parse_uint64_strict(ho->value.data, ho->value.len, &cl)) {
                h1->reject_bad_request = true;
                return HPE_USER;
            }
            if (cl > (uint64_t)conn->server->max_body_bytes) {
                h1->reject_too_large = true;
                return HPE_USER;
            }
        }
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
    h1->keep_alive = (llhttp_should_keep_alive(parser) != 0) &&
                     !conn->server->shutting_down &&
                     !conn->peer_eof;
    h1->is_head = (llhttp_get_method(parser) == HTTP_HEAD);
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
    rf_wait_timer_cancel(&h1->wait_timer);
    rf_rev_waiter_unlink(conn->server, &h1->rev_waiter);
    rf_pull_queue_remove(conn->server, &h1->pull_node);
    rf_h1_release_producer_slot(conn);
    if (h1->has_active_response || h1->response_status != 0) {
        rf_h1_observe_once(conn, RF_TERMINAL_DISCONNECT);
    }
    rf_h1_reset_request(h1);
    rf_buf_free(&h1->leftover);
    if (h1->has_active_response) {
        /* If pull_in_flight is true, active_response.producer is NULL and owned by the pull job. */
        rf_response_free(&h1->active_response);
        h1->has_active_response = false;
    }
    h1->sending_body = false;
    h1->waiting_job = false;
    h1->producer_mode = false;
    h1->chunked_response = false;
    h1->pull_in_flight = false;
    h1->producer_eof = false;
    h1->response_status = 0;
    h1->response_bytes_sent = 0;
    h1->response_observed = false;
    h1->initialized = false;
}

static void rf_h1_dispatch_completed_request(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    rf_server *server = conn->server;

    rf_conn_stop_read(conn);

    if (server->shutting_down || server->active_jobs >= server->max_jobs) {
        rf_h1_reset_request(h1);
        rf_h1_send_simple_close(conn, 503, "Service Unavailable");
        return;
    }

    rf_job *job = rf_job_create(server, conn, 0,
                                &h1->method_buf, &h1->target_buf, &h1->body_buf,
                                &h1->headers);
    if (!job) {
        rf_h1_reset_request(h1);
        rf_h1_send_simple_close(conn, 500, "Internal Server Error");
        return;
    }

    if (!rf_job_pool_submit(server, job)) {
        rf_job_destroy(job);
        rf_h1_send_simple_close(conn, 503, "Service Unavailable");
        return;
    }

    h1->waiting_job = true;
}

void rf_h1_on_data(rf_conn *conn, const uint8_t *data, size_t len) {
    if (conn->closing || len == 0) {
        return;
    }
    rf_h1_conn *h1 = &conn->h1;

    if (h1->waiting_job || h1->has_active_response) {
        if (h1->leftover.len + len > RF_MAX_HEADER_BYTES) {
            rf_conn_close(conn);
            return;
        }
        if (!rf_buf_append(&h1->leftover, data, len)) {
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
            if (consumed < len) {
                if (!rf_buf_append(&h1->leftover, data + consumed, len - consumed)) {
                    rf_conn_close(conn);
                    return;
                }
            }
        }
        rf_h1_dispatch_completed_request(conn);
        return;
    }

    if (h1->reject_too_large) {
        rf_h1_send_simple_close(conn, 413, "Payload Too Large");
        return;
    }
    if (h1->reject_hdr_too_large) {
        rf_h1_send_simple_close(conn, 431, "Request Header Fields Too Large");
        return;
    }
    if (h1->reject_bad_request || err != HPE_OK) {
        rf_h1_send_simple_close(conn, 400, "Bad Request");
        return;
    }
}

void rf_h1_on_eof(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    if (conn->closing) {
        return;
    }
    h1->keep_alive = false;

    if (h1->waiting_job || h1->has_active_response) {
        h1->close_after_response = true;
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
        h1->pull_in_flight || h1->producer_eof ||
        h1->wait_timer != NULL || h1->rev_waiter.linked) {
        return false;
    }
    /* Outbound backpressure: never pull ahead while the previous write is still in flight. */
    if (conn->write_in_flight || conn->wire_out.len > 0) {
        return false;
    }
    if (!h1->active_response.producer) {
        rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
        rf_conn_close(conn);
        return false;
    }

    rf_server *server = conn->server;
    rf_producer *prod = h1->active_response.producer;
    rf_job *job = rf_job_create_pull(server, conn, 0, prod, RF_PULL_CHUNK_BYTES);
    if (!job) {
        rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
        rf_conn_close(conn);
        return false;
    }

    /* Transfer exclusive producer ownership to pull job until it returns. */
    h1->active_response.producer = NULL;
    if (!rf_job_pool_submit_pull(server, job)) {
        h1->active_response.producer = job->producer;
        job->producer = NULL;
        rf_job_destroy(job);
        rf_pull_queue_push(server, &h1->pull_node, conn, 0);
        return false;
    }
    h1->pull_in_flight = true;
    return true;
}

void rf_h1_on_wait_timer(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    h1->wait_timer = NULL;
    rf_rev_waiter_unlink(conn->server, &h1->rev_waiter);
    if (conn->closing || !h1->has_active_response || !h1->producer_mode || h1->producer_eof) {
        return;
    }
    rf_pull_queue_push(conn->server, &h1->pull_node, conn, 0);
    rf_server_drain_pull_ready(conn->server);
}

void rf_h1_on_revision_wake(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    rf_wait_timer_cancel(&h1->wait_timer);
    if (conn->closing || !h1->has_active_response || !h1->producer_mode ||
        h1->pull_in_flight || h1->producer_eof) {
        return;
    }
    if (!conn->write_in_flight && conn->wire_out.len == 0) {
        rf_pull_queue_push(conn->server, &h1->pull_node, conn, 0);
    }
}

void rf_h1_on_pull_done(rf_conn *conn, rf_job *job) {
    rf_h1_conn *h1 = &conn->h1;
    h1->pull_in_flight = false;

    if (h1->has_active_response) {
        h1->active_response.producer = job->producer;
        job->producer = NULL;
    } else {
        rf_producer_free(job->producer);
        job->producer = NULL;
        return;
    }

    if (conn->closing) {
        return;
    }

    switch (job->pull_result) {
        case RF_DATA: {
            size_t n = job->pull_written;
            if (n == 0 || n > job->pull_cap) {
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
                return;
            }
            if (h1->producer_length >= 0 &&
                (h1->response_bytes_sent > (uint64_t)h1->producer_length ||
                 n > (uint64_t)h1->producer_length - h1->response_bytes_sent)) {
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
        case RF_WAIT: {
            unsigned delay = job->pull_wait_ms > 0 ? job->pull_wait_ms : 1u;
            h1->wait_timer = rf_wait_timer_start(conn, 0, delay);
            if (!h1->wait_timer) {
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
            }
            break;
        }
        case RF_WAIT_REVISION: {
            uint64_t snap_epoch = h1->active_response.producer
                                      ? h1->active_response.producer->wake_epoch
                                      : 0;
            if (rf_wake_epoch() != snap_epoch) {
                /* Commit landed between worker snapshot and registration: wake immediately. */
                rf_pull_queue_push(conn->server, &h1->pull_node, conn, 0);
                break;
            }
            rf_rev_waiter_register(conn->server, &h1->rev_waiter, conn, 0, snap_epoch);
            if (rf_wake_epoch() != snap_epoch) {
                rf_rev_waiter_unlink(conn->server, &h1->rev_waiter);
                rf_pull_queue_push(conn->server, &h1->pull_node, conn, 0);
                break;
            }
            unsigned hb = job->pull_wait_ms > 0 ? job->pull_wait_ms : RF_DEFAULT_REV_HEARTBEAT_MS;
            if (hb > RF_MAX_REV_HEARTBEAT_MS) {
                hb = RF_MAX_REV_HEARTBEAT_MS;
            }
            h1->wait_timer = rf_wait_timer_start(conn, 0, hb);
            if (!h1->wait_timer) {
                rf_rev_waiter_unlink(conn->server, &h1->rev_waiter);
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
            }
            break;
        }
        case RF_END: {
            if (h1->producer_length >= 0 &&
                h1->response_bytes_sent != (uint64_t)h1->producer_length) {
                rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
                rf_conn_close(conn);
                return;
            }
            h1->producer_eof = true;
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
        case RF_ERROR:
        default:
            rf_h1_observe_once(conn, RF_TERMINAL_ERROR);
            rf_conn_close(conn);
            break;
    }
}

void rf_h1_on_job_done(rf_conn *conn, rf_response *res) {
    rf_h1_conn *h1 = &conn->h1;
    h1->waiting_job = false;

    if (conn->closing) {
        unsigned st = (res->status >= 100u && res->status <= 999u) ? res->status : 500u;
        rf_server_observe(conn->server, st, 0, RF_TERMINAL_DISCONNECT);
        rf_response_free(res);
        return;
    }

    unsigned raw_status = (res->status >= 100u && res->status <= 999u) ? res->status : 500u;
    bool no_body_status = (raw_status < 200u || raw_status == 204u || raw_status == 304u);
    bool want_stream = (res->producer != NULL && !no_body_status && !h1->is_head);
    if (want_stream && conn->server->active_producers >= conn->server->max_active_producers) {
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
    h1->counted_producer = false;
    h1->chunked_response = false;
    h1->pull_in_flight = false;
    h1->producer_eof = false;
    h1->producer_length = -1;

    rf_response *r = &h1->active_response;
    unsigned status = raw_status;
    bool is_http10 = (llhttp_get_http_major(&h1->parser) == 1 &&
                      llhttp_get_http_minor(&h1->parser) == 0);
    bool keep_alive = h1->keep_alive && !conn->server->shutting_down && !conn->peer_eof;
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
            h1->counted_producer = true;
            conn->server->active_producers++;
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

    if (h1->producer_mode) {
        rf_conn_start_read(conn);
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
    rf_wait_timer_cancel(&h1->wait_timer);
    rf_rev_waiter_unlink(conn->server, &h1->rev_waiter);
    rf_pull_queue_remove(conn->server, &h1->pull_node);
    rf_h1_release_producer_slot(conn);
    rf_h1_observe_once(conn, RF_TERMINAL_COMPLETE);

    rf_response_free(&h1->active_response);
    h1->has_active_response = false;
    h1->sending_body = false;
    h1->body_offset = 0;
    h1->producer_mode = false;
    h1->chunked_response = false;
    h1->pull_in_flight = false;
    h1->producer_eof = false;
    h1->response_status = 0;
    h1->response_bytes_sent = 0;
    h1->response_observed = false;
    conn->last_activity_ms = rf_server_now_ms(conn->server);

    if (h1->close_after_response || conn->server->shutting_down || conn->peer_eof) {
        rf_conn_initiate_close_after_write(conn);
        return;
    }

    rf_h1_reset_request(h1);
    if (llhttp_get_errno(&h1->parser) == HPE_PAUSED) {
        llhttp_resume(&h1->parser);
    }

    if (h1->leftover.len > 0) {
        rf_buf pending;
        rf_buf_move(&pending, &h1->leftover);
        rf_h1_on_data(conn, pending.data, pending.len);
        rf_buf_free(&pending);
    }

    if (!conn->closing && !h1->waiting_job && !h1->has_active_response && !conn->close_after_write) {
        rf_conn_start_read(conn);
    }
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
        if (h1->producer_eof) {
            rf_h1_finish_response(conn);
            return;
        }
        if (!h1->pull_in_flight && h1->wait_timer == NULL && !h1->rev_waiter.linked) {
            rf_pull_queue_push(conn->server, &h1->pull_node, conn, 0);
            rf_server_drain_pull_ready(conn->server);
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

    if (h1->waiting_job || h1->has_active_response) {
        return;
    }

    if (h1->in_message) {
        if (!h1->headers_complete) {
            uint64_t start = conn->header_start_ms ? conn->header_start_ms : conn->last_activity_ms;
            if ((now_ms - start) >= server->header_timeout_ms) {
                rf_h1_send_simple_close(conn, 408, "Request Timeout");
            }
        } else if (!h1->message_complete) {
            if ((now_ms - conn->last_activity_ms) >= server->body_timeout_ms) {
                rf_h1_send_simple_close(conn, 408, "Request Timeout");
            }
        }
        return;
    }

    if ((now_ms - conn->last_activity_ms) >= server->idle_timeout_ms) {
        rf_conn_initiate_close_after_write(conn);
    }
}

void rf_h1_on_server_shutdown(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    h1->keep_alive = false;
    h1->close_after_response = true;

    if (!h1->waiting_job && !h1->has_active_response &&
        !conn->write_in_flight && conn->wire_out.len == 0) {
        rf_conn_close(conn);
    }
}
