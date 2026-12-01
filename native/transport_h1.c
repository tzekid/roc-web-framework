#include "transport_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void rf_h1_reset_request(rf_h1_conn *h1) {
    h1->in_message = false;
    h1->headers_complete = false;
    h1->message_complete = false;
    h1->reject_too_large = false;
    h1->reject_hdr_too_large = false;
    h1->reject_bad_request = false;
    h1->expect_100_continue = false;
    h1->cur_is_value = false;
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
        rf_conn_close(conn);
        return;
    }
    if (!rf_conn_write_app(conn, (const uint8_t *)hdr, (size_t)n)) {
        rf_conn_close(conn);
        return;
    }
    if (body_len > 0 && !rf_conn_write_app(conn, (const uint8_t *)body, body_len)) {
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

    if (h1->method_buf.len == 0) {
        const char *m = llhttp_method_name((llhttp_method_t)llhttp_get_method(parser));
        if (m && !rf_buf_append_str(&h1->method_buf, m)) {
            return HPE_USER;
        }
    }

    /* Check Content-Length against max_body_bytes early. */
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
    rf_h1_reset_request(h1);
    rf_buf_free(&h1->leftover);
    if (h1->has_active_response) {
        rf_response_free(&h1->active_response);
        h1->has_active_response = false;
    }
    h1->sending_body = false;
    h1->waiting_job = false;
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

    /* If a request is already in-flight (e.g., from TLS decrypted chunk), stash bytes. */
    if (h1->waiting_job || h1->has_active_response) {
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
    size_t total = h1->active_response.body.len;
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
    if (h1->body_offset >= total) {
        h1->sending_body = false;
    }
    return true;
}

void rf_h1_on_job_done(rf_conn *conn, rf_response *res) {
    rf_h1_conn *h1 = &conn->h1;
    h1->waiting_job = false;

    if (conn->closing) {
        rf_response_free(res);
        return;
    }

    h1->active_response = *res;
    memset(res, 0, sizeof(*res));
    h1->has_active_response = true;
    h1->body_offset = 0;
    h1->sending_body = false;

    rf_response *r = &h1->active_response;
    unsigned status = (r->status >= 100u && r->status <= 999u) ? r->status : 500u;
    bool no_body_status = (status < 200u || status == 204u || status == 304u);
    bool keep_alive = h1->keep_alive && !conn->server->shutting_down && !conn->peer_eof;
    bool handler_sent_cl = false;
    size_t hdr_count = r->headers ? r->header_count : 0;
    size_t body_len = r->body.ptr ? r->body.len : 0;

    rf_buf hdr_buf;
    rf_buf_init(&hdr_buf);

    char line[128];
    int n = snprintf(line, sizeof(line), "HTTP/1.1 %u %s\r\n", status, rf_status_reason(status));
    if (n <= 0 || !rf_buf_append(&hdr_buf, line, (size_t)n)) {
        rf_buf_free(&hdr_buf);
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
            if (h1->is_head && body_len == 0 && !no_body_status && !handler_sent_cl) {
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
            rf_conn_close(conn);
            return;
        }
    }

    if (!no_body_status && !(h1->is_head && handler_sent_cl)) {
        int cl_n = snprintf(line, sizeof(line), "Content-Length: %zu\r\n", body_len);
        if (cl_n <= 0 || !rf_buf_append(&hdr_buf, line, (size_t)cl_n)) {
            rf_buf_free(&hdr_buf);
            rf_conn_close(conn);
            return;
        }
    }

    const char *conn_hdr = keep_alive ? "Connection: keep-alive\r\n\r\n"
                                      : "Connection: close\r\n\r\n";
    if (!rf_buf_append_str(&hdr_buf, conn_hdr)) {
        rf_buf_free(&hdr_buf);
        rf_conn_close(conn);
        return;
    }

    h1->close_after_response = !keep_alive;

    if (!rf_conn_write_app(conn, hdr_buf.data, hdr_buf.len)) {
        rf_buf_free(&hdr_buf);
        rf_conn_close(conn);
        return;
    }
    rf_buf_free(&hdr_buf);

    if (!no_body_status && !h1->is_head && body_len > 0) {
        h1->sending_body = true;
        if (!rf_h1_pump_body_chunk(conn)) {
            rf_conn_close(conn);
            return;
        }
    }

    rf_conn_flush_wire(conn);
}

void rf_h1_on_write_complete(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    if (conn->closing || !h1->has_active_response) {
        return;
    }

    if (h1->sending_body && h1->body_offset < h1->active_response.body.len) {
        if (!rf_h1_pump_body_chunk(conn)) {
            rf_conn_close(conn);
            return;
        }
        rf_conn_flush_wire(conn);
        return;
    }

    /* Entire response has been written to the wire; release handler allocations now. */
    rf_response_free(&h1->active_response);
    h1->has_active_response = false;
    h1->sending_body = false;
    h1->body_offset = 0;

    if (h1->close_after_response || conn->server->shutting_down || conn->peer_eof) {
        rf_conn_initiate_close_after_write(conn);
        return;
    }

    /* Keep-alive: reset per-request state, resume llhttp, and process any pipelined bytes. */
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

void rf_h1_on_server_shutdown(rf_conn *conn) {
    rf_h1_conn *h1 = &conn->h1;
    h1->keep_alive = false;
    h1->close_after_response = true;

    if (!h1->waiting_job && !h1->has_active_response &&
        !conn->write_in_flight && conn->wire_out.len == 0) {
        rf_conn_close(conn);
    }
}
