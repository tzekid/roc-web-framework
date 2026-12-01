#include "transport_internal.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void on_wire_write_done(uv_write_t *req, int status);
static void on_conn_tcp_closed(uv_handle_t *handle);
static void on_conn_alloc(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf);
static void on_conn_read(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf);

static void on_drop_tcp_closed(uv_handle_t *handle) {
    free(handle);
}

static void on_unlinked_conn_closed(uv_handle_t *handle) {
    rf_conn *conn = (rf_conn *)handle->data;
    free(conn);
}

void rf_conn_maybe_free(rf_conn *conn) {
    if (conn->tcp_closed && conn->pending_jobs == 0) {
        free(conn);
    }
}

void rf_conn_start_read(rf_conn *conn) {
    if (conn->closing || conn->reading || conn->peer_eof) {
        return;
    }
    int rc = uv_read_start((uv_stream_t *)&conn->tcp, on_conn_alloc, on_conn_read);
    if (rc == 0) {
        conn->reading = true;
    } else {
        rf_conn_close(conn);
    }
}

void rf_conn_stop_read(rf_conn *conn) {
    if (!conn->reading) {
        return;
    }
    uv_read_stop((uv_stream_t *)&conn->tcp);
    conn->reading = false;
}

bool rf_conn_write_app(rf_conn *conn, const uint8_t *data, size_t len) {
    if (conn->closing) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    if (conn->use_tls) {
        return rf_tls_conn_write(conn, data, len);
    }
    return rf_buf_append(&conn->wire_out, data, len);
}

void rf_conn_initiate_close_after_write(rf_conn *conn) {
    if (conn->closing) {
        return;
    }
    conn->close_after_write = true;
    rf_conn_stop_read(conn);
    if (!conn->write_in_flight && conn->wire_out.len == 0) {
        rf_conn_flush_wire(conn);
    }
}

void rf_conn_flush_wire(rf_conn *conn) {
    if (conn->closing || conn->write_in_flight) {
        return;
    }

    if (conn->wire_out.len == 0) {
        bool can_close_now =
            conn->close_after_write &&
            conn->pending_jobs == 0 &&
            !(conn->proto == RF_PROTO_H1 && conn->h1.has_active_response) &&
            !(conn->proto == RF_PROTO_H2 && conn->h2.session &&
              nghttp2_session_want_write(conn->h2.session));
        if (can_close_now) {
            if (conn->use_tls && conn->tls.handshake_done && !conn->tls.shutdown_sent) {
                rf_tls_conn_send_shutdown(conn);
                if (conn->wire_out.len > 0) {
                    /* Fall through to flush close_notify alert. */
                } else {
                    rf_conn_close(conn);
                    return;
                }
            } else {
                rf_conn_close(conn);
                return;
            }
        } else {
            return;
        }
    }

    /* O(1) swap of wire_out and wire_inflight buffers. */
    rf_buf tmp = conn->wire_inflight;
    conn->wire_inflight = conn->wire_out;
    conn->wire_out = tmp;
    conn->wire_out.len = 0;

    uv_buf_t ubuf;
    ubuf.base = (char *)conn->wire_inflight.data;
    ubuf.len = conn->wire_inflight.len;

    conn->write_in_flight = true;
    conn->write_req.data = conn;

    int rc = uv_write(&conn->write_req, (uv_stream_t *)&conn->tcp, &ubuf, 1, on_wire_write_done);
    if (rc != 0) {
        conn->write_in_flight = false;
        rf_conn_close(conn);
    }
}

static void on_wire_write_done(uv_write_t *req, int status) {
    rf_conn *conn = (rf_conn *)req->data;
    conn->write_in_flight = false;
    conn->wire_inflight.len = 0;

    if (conn->closing) {
        return;
    }
    if (status < 0) {
        rf_conn_close(conn);
        return;
    }

    /* Flush any bytes queued while the previous write was in flight first. */
    if (conn->wire_out.len > 0) {
        rf_conn_flush_wire(conn);
        return;
    }

    if (conn->proto == RF_PROTO_H1) {
        rf_h1_on_write_complete(conn);
    } else if (conn->proto == RF_PROTO_H2) {
        rf_h2_on_write_complete(conn);
    }

    if (!conn->closing) {
        rf_conn_flush_wire(conn);
    }
}

void rf_conn_close(rf_conn *conn) {
    if (conn->closing) {
        return;
    }
    conn->closing = true;
    rf_conn_stop_read(conn);

    rf_h1_cleanup(conn);
    rf_h2_cleanup(conn);
    rf_tls_conn_cleanup(conn);

    uv_close((uv_handle_t *)&conn->tcp, on_conn_tcp_closed);
}

static void on_conn_tcp_closed(uv_handle_t *handle) {
    rf_conn *conn = (rf_conn *)handle->data;
    rf_server *server = conn->server;

    conn->tcp_closed = true;

    if (conn->prev) {
        conn->prev->next = conn->next;
    } else {
        server->conns_head = conn->next;
    }
    if (conn->next) {
        conn->next->prev = conn->prev;
    }
    conn->prev = NULL;
    conn->next = NULL;

    if (server->active_connections > 0) {
        server->active_connections--;
    }

    rf_buf_free(&conn->wire_out);
    rf_buf_free(&conn->wire_inflight);

    rf_conn_maybe_free(conn);
    rf_server_check_shutdown(server);
}

static void rf_conn_detect_plaintext_proto(rf_conn *conn, const uint8_t *data, size_t len) {
    static const char magic_str[] = NGHTTP2_CLIENT_MAGIC;
    const uint8_t *magic = (const uint8_t *)magic_str;
    size_t i = 0;

    while (i < len && conn->preface_len < NGHTTP2_CLIENT_MAGIC_LEN) {
        if (data[i] != magic[conn->preface_len]) {
            /* Diverged from HTTP/2 prior-knowledge preface -> HTTP/1.x. */
            conn->proto = RF_PROTO_H1;
            if (!rf_h1_init(conn)) {
                rf_conn_close(conn);
                return;
            }
            if (conn->preface_len > 0) {
                uint8_t saved[NGHTTP2_CLIENT_MAGIC_LEN];
                size_t saved_len = conn->preface_len;
                memcpy(saved, conn->preface_buf, saved_len);
                conn->preface_len = 0;
                rf_h1_on_data(conn, saved, saved_len);
                if (conn->closing) {
                    return;
                }
            }
            rf_h1_on_data(conn, data + i, len - i);
            return;
        }
        conn->preface_buf[conn->preface_len++] = data[i++];
    }

    if (conn->preface_len == NGHTTP2_CLIENT_MAGIC_LEN) {
        /* Exact 24-byte HTTP/2 client connection preface matched (h2c prior knowledge). */
        conn->proto = RF_PROTO_H2;
        if (!rf_h2_init(conn)) {
            rf_conn_close(conn);
            return;
        }
        rf_h2_on_data(conn, magic, NGHTTP2_CLIENT_MAGIC_LEN);
        if (!conn->closing && i < len) {
            rf_h2_on_data(conn, data + i, len - i);
        }
    }
}

void rf_conn_dispatch_app_data(rf_conn *conn, const uint8_t *data, size_t len) {
    if (conn->closing || len == 0) {
        return;
    }
    switch (conn->proto) {
        case RF_PROTO_DETECT:
            rf_conn_detect_plaintext_proto(conn, data, len);
            break;
        case RF_PROTO_H1:
            rf_h1_on_data(conn, data, len);
            break;
        case RF_PROTO_H2:
            rf_h2_on_data(conn, data, len);
            break;
        case RF_PROTO_TLS_HANDSHAKE:
            break;
    }
}

static void on_conn_alloc(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf) {
    (void)handle;
    size_t sz = suggested_size;
    if (sz == 0) {
        sz = 4096u;
    } else if (sz > 65536u) {
        sz = 65536u;
    }
    char *mem = (char *)malloc(sz);
    buf->base = mem;
    buf->len = mem ? sz : 0;
}

static void on_conn_read(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf) {
    rf_conn *conn = (rf_conn *)stream->data;

    if (conn->closing) {
        free(buf->base);
        return;
    }

    if (nread > 0) {
        if (conn->use_tls) {
            if (!rf_tls_conn_on_wire_data(conn, (const uint8_t *)buf->base, (size_t)nread)) {
                free(buf->base);
                rf_conn_close(conn);
                return;
            }
        } else {
            rf_conn_dispatch_app_data(conn, (const uint8_t *)buf->base, (size_t)nread);
        }
        free(buf->base);
        return;
    }

    free(buf->base);

    if (nread == 0) {
        return;
    }

    if (nread == UV_EOF) {
        conn->peer_eof = true;
        rf_conn_stop_read(conn);
        if (conn->proto == RF_PROTO_H1) {
            rf_h1_on_eof(conn);
            return;
        }
        if (conn->pending_jobs > 0 || conn->write_in_flight || conn->wire_out.len > 0) {
            rf_conn_initiate_close_after_write(conn);
            return;
        }
    }

    rf_conn_close(conn);
}

static void on_new_connection(uv_stream_t *listener, int status) {
    rf_server *server = (rf_server *)listener->data;
    if (status < 0) {
        return;
    }

    if (server->shutting_down || server->active_connections >= server->max_connections) {
        uv_tcp_t *drop = (uv_tcp_t *)malloc(sizeof(uv_tcp_t));
        if (!drop) {
            return;
        }
        if (uv_tcp_init(&server->loop, drop) != 0) {
            free(drop);
            return;
        }
        (void)uv_accept(listener, (uv_stream_t *)drop);
        uv_close((uv_handle_t *)drop, on_drop_tcp_closed);
        return;
    }

    rf_conn *conn = (rf_conn *)calloc(1, sizeof(rf_conn));
    if (!conn) {
        return;
    }
    conn->server = server;

    if (uv_tcp_init(&server->loop, &conn->tcp) != 0) {
        free(conn);
        return;
    }
    conn->tcp.data = conn;

    if (uv_accept(listener, (uv_stream_t *)&conn->tcp) != 0) {
        conn->closing = true;
        conn->tcp_closed = false;
        /* Not linked into server->conns_head yet; close directly. */
        uv_close((uv_handle_t *)&conn->tcp, on_unlinked_conn_closed);
        return;
    }

    (void)uv_tcp_nodelay(&conn->tcp, 1);

    /* Link into active connection list. */
    conn->next = server->conns_head;
    if (server->conns_head) {
        server->conns_head->prev = conn;
    }
    server->conns_head = conn;
    server->active_connections++;

    if (server->tls_ctx) {
        conn->use_tls = true;
        conn->proto = RF_PROTO_TLS_HANDSHAKE;
        if (!rf_tls_conn_init(conn)) {
            rf_conn_close(conn);
            return;
        }
    } else {
        conn->use_tls = false;
        conn->proto = RF_PROTO_DETECT;
    }

    rf_conn_start_read(conn);
}

static void on_jobs_done(uv_async_t *handle) {
    rf_server *server = (rf_server *)handle->data;
    rf_job *job = rf_job_pool_drain_done(server);

    while (job) {
        rf_job *next = job->next;
        job->next = NULL;

        if (server->active_jobs > 0) {
            server->active_jobs--;
        }

        rf_conn *conn = job->conn;
        if (conn->pending_jobs > 0) {
            conn->pending_jobs--;
        }

        rf_job_free_request_data(job);

        if (conn->closing) {
            rf_response_free(&job->response);
            free(job);
            rf_conn_maybe_free(conn);
        } else if (conn->proto == RF_PROTO_H1) {
            rf_response res = job->response;
            free(job);
            rf_h1_on_job_done(conn, &res);
        } else if (conn->proto == RF_PROTO_H2) {
            int32_t sid = job->stream_id;
            rf_response res = job->response;
            free(job);
            rf_h2_on_job_done(conn, sid, &res);
        } else {
            rf_response_free(&job->response);
            free(job);
        }

        job = next;
    }

    rf_server_check_shutdown(server);
}

void rf_server_check_shutdown(rf_server *server) {
    if (!server->shutting_down) {
        return;
    }
    if (server->active_connections > 0 || server->active_jobs > 0) {
        return;
    }

    if (server->timer_open) {
        server->timer_open = false;
        uv_timer_stop(&server->shutdown_timer);
        uv_close((uv_handle_t *)&server->shutdown_timer, NULL);
    }

    rf_job_pool_stop(server);

    if (server->async_open) {
        server->async_open = false;
        uv_close((uv_handle_t *)&server->job_done_async, NULL);
    }
}

static void on_shutdown_timeout(uv_timer_t *timer) {
    rf_server *server = (rf_server *)timer->data;
    rf_conn *c = server->conns_head;
    while (c) {
        rf_conn *next = c->next;
        rf_conn_close(c);
        c = next;
    }
    rf_server_check_shutdown(server);
}

static void rf_server_begin_shutdown(rf_server *server) {
    if (server->shutting_down) {
        return;
    }
    server->shutting_down = true;

    if (server->listener_open) {
        server->listener_open = false;
        uv_close((uv_handle_t *)&server->listener, NULL);
    }
    if (server->sigint_open) {
        server->sigint_open = false;
        uv_signal_stop(&server->sigint);
        uv_close((uv_handle_t *)&server->sigint, NULL);
    }
    if (server->sigterm_open) {
        server->sigterm_open = false;
        uv_signal_stop(&server->sigterm);
        uv_close((uv_handle_t *)&server->sigterm, NULL);
    }

    /* Gracefully drain every active connection. */
    rf_conn *c = server->conns_head;
    while (c) {
        rf_conn *next = c->next;
        if (c->proto == RF_PROTO_H1) {
            rf_h1_on_server_shutdown(c);
        } else if (c->proto == RF_PROTO_H2) {
            rf_h2_on_server_shutdown(c);
        } else {
            rf_conn_close(c);
        }
        c = next;
    }

    if (server->active_connections > 0 || server->active_jobs > 0) {
        if (uv_timer_init(&server->loop, &server->shutdown_timer) == 0) {
            server->shutdown_timer.data = server;
            server->timer_open = true;
            uv_timer_start(&server->shutdown_timer, on_shutdown_timeout, RF_SHUTDOWN_GRACE_MS, 0);
        }
    }

    rf_server_check_shutdown(server);
}

static void on_signal(uv_signal_t *handle, int signum) {
    (void)signum;
    rf_server *server = (rf_server *)handle->data;
    rf_server_begin_shutdown(server);
}

static void rf_server_cleanup_partial(rf_server *server) {
    if (server->listener_open) {
        server->listener_open = false;
        uv_close((uv_handle_t *)&server->listener, NULL);
    }
    if (server->sigint_open) {
        server->sigint_open = false;
        uv_signal_stop(&server->sigint);
        uv_close((uv_handle_t *)&server->sigint, NULL);
    }
    if (server->sigterm_open) {
        server->sigterm_open = false;
        uv_signal_stop(&server->sigterm);
        uv_close((uv_handle_t *)&server->sigterm, NULL);
    }
    if (server->timer_open) {
        server->timer_open = false;
        uv_timer_stop(&server->shutdown_timer);
        uv_close((uv_handle_t *)&server->shutdown_timer, NULL);
    }
    rf_job_pool_stop(server);
    if (server->async_open) {
        server->async_open = false;
        uv_close((uv_handle_t *)&server->job_done_async, NULL);
    }
    if (server->loop_initialized) {
        uv_run(&server->loop, UV_RUN_DEFAULT);
        uv_loop_close(&server->loop);
        server->loop_initialized = false;
    }
    rf_job_pool_destroy(server);
    if (server->tls_ctx) {
        rf_tls_ctx_destroy(server->tls_ctx);
        server->tls_ctx = NULL;
    }
}

int rf_serve(const rf_config *cfg, rf_handler handler) {
    if (!cfg || !handler) {
        return -1;
    }
    if (cfg->port > 65535u) {
        return -1;
    }

    bool has_cert = (cfg->certificate && cfg->certificate[0] != '\0');
    bool has_key = (cfg->private_key && cfg->private_key[0] != '\0');
    if (has_cert != has_key) {
        return -1;
    }

    const char *addr_str = (cfg->address && cfg->address[0] != '\0') ? cfg->address : "127.0.0.1";
    struct sockaddr_storage bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    if (uv_ip4_addr(addr_str, (int)cfg->port, (struct sockaddr_in *)&bind_addr) != 0 &&
        uv_ip6_addr(addr_str, (int)cfg->port, (struct sockaddr_in6 *)&bind_addr) != 0) {
        return -1;
    }

    /* Prevent SIGPIPE from killing the process on abrupt peer disconnect. */
    signal(SIGPIPE, SIG_IGN);

    rf_server server;
    memset(&server, 0, sizeof(server));
    server.handler = handler;
    server.max_body_bytes = cfg->max_body_bytes > 0 ? cfg->max_body_bytes : RF_DEFAULT_MAX_BODY_BYTES;
    server.max_connections = cfg->max_connections > 0 ? cfg->max_connections : RF_DEFAULT_MAX_CONNECTIONS;
    server.max_jobs = cfg->max_jobs > 0 ? cfg->max_jobs : RF_DEFAULT_MAX_JOBS;

    if (has_cert) {
        server.tls_ctx = rf_tls_ctx_create(cfg->certificate, cfg->private_key);
        if (!server.tls_ctx) {
            return -1;
        }
    }

    if (uv_loop_init(&server.loop) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }
    server.loop_initialized = true;

    if (uv_async_init(&server.loop, &server.job_done_async, on_jobs_done) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }
    server.job_done_async.data = &server;
    server.async_open = true;

    unsigned hw = uv_available_parallelism();
    if (hw < 2u) {
        hw = 2u;
    }
    if (hw > RF_MAX_WORKER_THREADS) {
        hw = RF_MAX_WORKER_THREADS;
    }
    unsigned workers = server.max_jobs < hw ? server.max_jobs : hw;
    if (!rf_job_pool_start(&server, workers)) {
        rf_server_cleanup_partial(&server);
        return -1;
    }

    if (uv_tcp_init(&server.loop, &server.listener) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }
    server.listener.data = &server;
    server.listener_open = true;

    if (uv_tcp_bind(&server.listener, (const struct sockaddr *)&bind_addr, 0) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }

    int backlog = (int)(server.max_connections < 4096u ? server.max_connections : 4096u);
    if (backlog < 128) {
        backlog = 128;
    }
    if (uv_listen((uv_stream_t *)&server.listener, backlog, on_new_connection) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }

    if (uv_signal_init(&server.loop, &server.sigint) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }
    server.sigint.data = &server;
    server.sigint_open = true;
    if (uv_signal_start(&server.sigint, on_signal, SIGINT) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }

    if (uv_signal_init(&server.loop, &server.sigterm) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }
    server.sigterm.data = &server;
    server.sigterm_open = true;
    if (uv_signal_start(&server.sigterm, on_signal, SIGTERM) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }

    if (cfg->port == 0) {
        struct sockaddr_storage actual;
        int actual_len = (int)sizeof(actual);
        if (uv_tcp_getsockname(&server.listener, (struct sockaddr *)&actual, &actual_len) != 0) {
            rf_server_cleanup_partial(&server);
            return -1;
        }
        unsigned bound_port = 0;
        if (actual.ss_family == AF_INET) {
            bound_port = ntohs(((struct sockaddr_in *)&actual)->sin_port);
        } else if (actual.ss_family == AF_INET6) {
            bound_port = ntohs(((struct sockaddr_in6 *)&actual)->sin6_port);
        }
        printf("LISTEN %u\n", bound_port);
        fflush(stdout);
    }

    uv_run(&server.loop, UV_RUN_DEFAULT);

    rf_job_pool_stop(&server);
    rf_job_pool_destroy(&server);

    int loop_rc = uv_loop_close(&server.loop);
    server.loop_initialized = false;

    if (server.tls_ctx) {
        rf_tls_ctx_destroy(server.tls_ctx);
        server.tls_ctx = NULL;
    }

    return loop_rc == 0 ? 0 : -1;
}
