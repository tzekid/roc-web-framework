#include "transport_internal.h"

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void on_wire_write_done(uv_write_t *req, int status);
static void on_conn_tcp_closed(uv_handle_t *handle);
static void on_conn_alloc(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf);
static void on_conn_read(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf);

/* ---- Process-wide commit wake epoch & coalesced loop notification ---- */

static uv_once_t g_wake_once = UV_ONCE_INIT;
static uv_mutex_t g_wake_lock;
static uint64_t g_wake_epoch = 0;
static rf_server *g_active_servers_head = NULL;

static void rf_wake_global_init(void) {
    if (uv_mutex_init(&g_wake_lock) != 0) {
        abort();
    }
}

uint64_t rf_wake_epoch(void) {
    uv_once(&g_wake_once, rf_wake_global_init);
    uv_mutex_lock(&g_wake_lock);
    uint64_t epoch = g_wake_epoch;
    uv_mutex_unlock(&g_wake_lock);
    return epoch;
}

void rf_notify_commit(void) {
    uv_once(&g_wake_once, rf_wake_global_init);
    uv_mutex_lock(&g_wake_lock);
    g_wake_epoch++;
    for (rf_server *s = g_active_servers_head; s != NULL; s = s->global_next) {
        if (s->wake_async_open && !s->wake_pending) {
            s->wake_pending = true;
            uv_async_send(&s->wake_async);
        }
    }
    uv_mutex_unlock(&g_wake_lock);
}

static void rf_server_register_global(rf_server *server) {
    uv_once(&g_wake_once, rf_wake_global_init);
    uv_mutex_lock(&g_wake_lock);
    server->wake_async_open = true;
    server->wake_pending = false;
    server->global_next = g_active_servers_head;
    g_active_servers_head = server;
    uv_mutex_unlock(&g_wake_lock);
}

static void rf_server_unregister_global(rf_server *server) {
    uv_once(&g_wake_once, rf_wake_global_init);
    uv_mutex_lock(&g_wake_lock);
    server->wake_async_open = false;
    server->wake_pending = false;
    rf_server **pp = &g_active_servers_head;
    while (*pp) {
        if (*pp == server) {
            *pp = server->global_next;
            server->global_next = NULL;
            break;
        }
        pp = &(*pp)->global_next;
    }
    uv_mutex_unlock(&g_wake_lock);
}

/* ---- Revision waiter list & FIFO fair pull-ready queue (loop thread only) ---- */

void rf_rev_waiter_register(rf_server *server, rf_rev_waiter *w, rf_conn *conn,
                            int32_t stream_id, uint64_t epoch) {
    if (w->linked) {
        w->wake_epoch = epoch;
        return;
    }
    w->conn = conn;
    w->stream_id = stream_id;
    w->wake_epoch = epoch;
    w->prev = server->rev_tail;
    w->next = NULL;
    if (server->rev_tail) {
        server->rev_tail->next = w;
    } else {
        server->rev_head = w;
    }
    server->rev_tail = w;
    w->linked = true;
}

void rf_rev_waiter_unlink(rf_server *server, rf_rev_waiter *w) {
    if (!w || !w->linked) {
        return;
    }
    if (w->prev) {
        w->prev->next = w->next;
    } else {
        server->rev_head = w->next;
    }
    if (w->next) {
        w->next->prev = w->prev;
    } else {
        server->rev_tail = w->prev;
    }
    w->prev = NULL;
    w->next = NULL;
    w->conn = NULL;
    w->linked = false;
}

void rf_pull_queue_push(rf_server *server, rf_pull_node *node, rf_conn *conn, int32_t stream_id) {
    if (node->queued) {
        return;
    }
    node->conn = conn;
    node->stream_id = stream_id;
    node->prev = server->pull_ready_tail;
    node->next = NULL;
    if (server->pull_ready_tail) {
        server->pull_ready_tail->next = node;
    } else {
        server->pull_ready_head = node;
    }
    server->pull_ready_tail = node;
    node->queued = true;
}

void rf_pull_queue_remove(rf_server *server, rf_pull_node *node) {
    if (!node || !node->queued) {
        return;
    }
    if (node->prev) {
        node->prev->next = node->next;
    } else {
        server->pull_ready_head = node->next;
    }
    if (node->next) {
        node->next->prev = node->prev;
    } else {
        server->pull_ready_tail = node->prev;
    }
    node->prev = NULL;
    node->next = NULL;
    node->conn = NULL;
    node->queued = false;
}

void rf_server_drain_pull_ready(rf_server *server) {
    while (server->pull_ready_head != NULL &&
           server->active_jobs < server->max_jobs &&
           server->active_pull_jobs < server->max_pull_jobs &&
           !server->pool_stopped) {
        rf_pull_node *node = server->pull_ready_head;
        rf_conn *conn = node->conn;
        int32_t sid = node->stream_id;
        rf_pull_queue_remove(server, node);

        if (!conn || conn->closing) {
            continue;
        }
        if (conn->proto == RF_PROTO_H1) {
            (void)rf_h1_try_submit_pull(conn);
        } else if (conn->proto == RF_PROTO_H2) {
            (void)rf_h2_try_submit_pull(conn, sid);
        }
    }
}

static void on_commit_wake(uv_async_t *handle) {
    rf_server *server = (rf_server *)handle->data;

    uv_mutex_lock(&g_wake_lock);
    server->wake_pending = false;
    uint64_t cur_epoch = g_wake_epoch;
    uv_mutex_unlock(&g_wake_lock);

    /* Wake ONLY revision waiters whose snapshot epoch differs; ignore RF_WAIT timer streams. */
    rf_rev_waiter *w = server->rev_head;
    while (w) {
        rf_rev_waiter *next = w->next;
        if (w->wake_epoch != cur_epoch) {
            rf_conn *conn = w->conn;
            int32_t sid = w->stream_id;
            rf_rev_waiter_unlink(server, w);
            if (conn && !conn->closing) {
                if (conn->proto == RF_PROTO_H1) {
                    rf_h1_on_revision_wake(conn);
                } else if (conn->proto == RF_PROTO_H2) {
                    rf_h2_on_revision_wake(conn, sid);
                }
            }
        }
        w = next;
    }

    rf_server_drain_pull_ready(server);
}

/* ---- Helpers & Connection Reactor ---- */

static void on_drop_tcp_closed(uv_handle_t *handle) {
    free(handle);
}

static void on_unlinked_conn_closed(uv_handle_t *handle) {
    rf_conn *conn = (rf_conn *)handle->data;
    free(conn);
}

uint64_t rf_server_now_ms(rf_server *server) {
    return uv_now(&server->loop);
}

void rf_server_observe(rf_server *server, unsigned status, uint64_t bytes, rf_terminal_code terminal) {
    if (server && server->observe) {
        server->observe(status, bytes, (unsigned)terminal);
    }
}

static uint64_t rf_env_u64(const char *name, uint64_t def_val) {
    const char *raw = getenv(name);
    if (!raw || raw[0] == '\0') {
        return def_val;
    }
    uint64_t parsed = 0;
    if (!rf_parse_uint64_strict((const uint8_t *)raw, strlen(raw), &parsed) || parsed == 0) {
        return def_val;
    }
    return parsed;
}

static void on_wait_timer_closed(uv_handle_t *handle) {
    rf_wait_timer *wt = (rf_wait_timer *)handle->data;
    rf_server *server = wt->server;
    free(wt);
    if (server && server->open_wait_timers > 0) {
        server->open_wait_timers--;
    }
    if (server) {
        rf_server_check_shutdown(server);
    }
}

static void on_wait_timer_fire(uv_timer_t *timer) {
    rf_wait_timer *wt = (rf_wait_timer *)timer->data;
    rf_conn *conn = wt->conn;
    int32_t sid = wt->stream_id;

    wt->conn = NULL;
    uv_timer_stop(timer);
    uv_close((uv_handle_t *)timer, on_wait_timer_closed);

    if (!conn || conn->closing) {
        return;
    }
    if (conn->proto == RF_PROTO_H1) {
        rf_h1_on_wait_timer(conn);
    } else if (conn->proto == RF_PROTO_H2) {
        rf_h2_on_wait_timer(conn, sid);
    }
}

rf_wait_timer *rf_wait_timer_start(rf_conn *conn, int32_t stream_id, unsigned delay_ms) {
    if (!conn || conn->closing) {
        return NULL;
    }
    rf_server *server = conn->server;
    rf_wait_timer *wt = (rf_wait_timer *)calloc(1, sizeof(rf_wait_timer));
    if (!wt) {
        return NULL;
    }
    wt->server = server;
    wt->conn = conn;
    wt->stream_id = stream_id;
    if (uv_timer_init(&server->loop, &wt->timer) != 0) {
        free(wt);
        return NULL;
    }
    wt->timer.data = wt;
    server->open_wait_timers++;

    uint64_t ms = delay_ms > 0 ? (uint64_t)delay_ms : 1u;
    if (uv_timer_start(&wt->timer, on_wait_timer_fire, ms, 0) != 0) {
        wt->conn = NULL;
        uv_close((uv_handle_t *)&wt->timer, on_wait_timer_closed);
        return NULL;
    }
    return wt;
}

void rf_wait_timer_cancel(rf_wait_timer **slot) {
    if (!slot || !*slot) {
        return;
    }
    rf_wait_timer *wt = *slot;
    *slot = NULL;
    wt->conn = NULL;
    uv_timer_stop(&wt->timer);
    uv_close((uv_handle_t *)&wt->timer, on_wait_timer_closed);
}

void rf_conn_maybe_free(rf_conn *conn) {
    if (conn->tcp_closed && conn->pending_jobs == 0) {
        free(conn);
    }
}

bool rf_conn_outbound_backpressured(const rf_conn *conn) {
    return conn->write_in_flight && conn->wire_out.len >= RF_WRITE_CHUNK_BYTES;
}

void rf_conn_start_read(rf_conn *conn) {
    if (conn->closing || conn->reading || conn->peer_eof || conn->read_paused_backpressure) {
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
    if (conn->closing) {
        return;
    }
    if (conn->write_in_flight) {
        /* Apply inbound read backpressure when TCP send buffer + wire_out hit high-water. */
        if (conn->proto == RF_PROTO_H2 &&
            conn->wire_out.len >= RF_WRITE_CHUNK_BYTES &&
            !conn->read_paused_backpressure) {
            conn->read_paused_backpressure = true;
            rf_conn_stop_read(conn);
        }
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

    unsigned int write_len = conn->wire_inflight.len > (size_t)UINT_MAX
                                 ? UINT_MAX
                                 : (unsigned int)conn->wire_inflight.len;
    uv_buf_t ubuf = uv_buf_init((char *)conn->wire_inflight.data, write_len);

    conn->write_in_flight = true;
    conn->write_start_ms = rf_server_now_ms(conn->server);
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

    uint64_t now = rf_server_now_ms(conn->server);
    conn->last_activity_ms = now;
    conn->write_start_ms = now;

    /* Release backpressure read pause once queued outbound bytes drop below low-water. */
    if (conn->read_paused_backpressure && conn->wire_out.len < RF_WRITE_LOW_WATER_BYTES) {
        conn->read_paused_backpressure = false;
        if (!conn->close_after_write) {
            rf_conn_start_read(conn);
        }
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
    conn->read_paused_backpressure = false;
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
    buf->len = mem ? (unsigned int)sz : 0;
}

static void on_conn_read(uv_stream_t *stream, ssize_t nread, const uv_buf_t *buf) {
    rf_conn *conn = (rf_conn *)stream->data;

    if (conn->closing) {
        free(buf->base);
        return;
    }

    if (nread > 0) {
        conn->last_activity_ms = rf_server_now_ms(conn->server);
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
        uv_close((uv_handle_t *)&conn->tcp, on_unlinked_conn_closed);
        return;
    }

    (void)uv_tcp_nodelay(&conn->tcp, 1);

    uint64_t now = rf_server_now_ms(server);
    conn->last_activity_ms = now;
    conn->header_start_ms = now;
    conn->write_start_ms = now;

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

static void on_sweep_timer(uv_timer_t *timer) {
    rf_server *server = (rf_server *)timer->data;
    if (server->shutting_down) {
        return;
    }
    uint64_t now = rf_server_now_ms(server);
    rf_conn *c = server->conns_head;
    while (c) {
        rf_conn *next = c->next;
        if (!c->closing) {
            if (c->write_in_flight && (now - c->write_start_ms) >= server->write_timeout_ms) {
                rf_conn_close(c);
            } else if (c->proto == RF_PROTO_DETECT || c->proto == RF_PROTO_TLS_HANDSHAKE) {
                if ((now - c->header_start_ms) >= server->header_timeout_ms) {
                    rf_conn_close(c);
                }
            } else if (c->proto == RF_PROTO_H1) {
                rf_h1_on_sweep(c, now);
            } else if (c->proto == RF_PROTO_H2) {
                rf_h2_on_sweep(c, now);
            }
        }
        c = next;
    }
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
        if (job->kind == RF_JOB_PULL && server->active_pull_jobs > 0) {
            server->active_pull_jobs--;
        }

        rf_conn *conn = job->conn;
        if (conn->pending_jobs > 0) {
            conn->pending_jobs--;
        }

        if (job->kind == RF_JOB_HANDLER) {
            rf_job_free_request_data(job);

            if (conn->closing) {
                unsigned st = (job->response.status >= 100u && job->response.status <= 999u)
                                  ? job->response.status
                                  : 500u;
                rf_server_observe(server, st, 0, RF_TERMINAL_DISCONNECT);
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
        } else {
            if (conn->closing) {
                rf_job_destroy(job);
                rf_conn_maybe_free(conn);
            } else if (conn->proto == RF_PROTO_H1) {
                rf_h1_on_pull_done(conn, job);
                rf_job_destroy(job);
            } else if (conn->proto == RF_PROTO_H2) {
                rf_h2_on_pull_done(conn, job);
                rf_job_destroy(job);
            } else {
                rf_job_destroy(job);
            }
        }

        job = next;
    }

    rf_server_drain_pull_ready(server);
    rf_server_check_shutdown(server);
}

void rf_server_check_shutdown(rf_server *server) {
    if (!server->shutting_down) {
        return;
    }
    if (server->active_connections > 0 || server->active_jobs > 0 || server->open_wait_timers > 0) {
        return;
    }

    if (server->timer_open) {
        server->timer_open = false;
        uv_timer_stop(&server->shutdown_timer);
        uv_close((uv_handle_t *)&server->shutdown_timer, NULL);
    }

    rf_job_pool_stop(server);

    if (server->wake_async_open) {
        rf_server_unregister_global(server);
        uv_close((uv_handle_t *)&server->wake_async, NULL);
    }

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
    if (server->sweep_open) {
        server->sweep_open = false;
        uv_timer_stop(&server->sweep_timer);
        uv_close((uv_handle_t *)&server->sweep_timer, NULL);
    }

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

    if (server->active_connections > 0 || server->active_jobs > 0 || server->open_wait_timers > 0) {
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
    if (server->sweep_open) {
        server->sweep_open = false;
        uv_timer_stop(&server->sweep_timer);
        uv_close((uv_handle_t *)&server->sweep_timer, NULL);
    }
    if (server->timer_open) {
        server->timer_open = false;
        uv_timer_stop(&server->shutdown_timer);
        uv_close((uv_handle_t *)&server->shutdown_timer, NULL);
    }
    rf_job_pool_stop(server);
    if (server->wake_async_open) {
        rf_server_unregister_global(server);
        uv_close((uv_handle_t *)&server->wake_async, NULL);
    }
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

#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif

    rf_server server;
    memset(&server, 0, sizeof(server));
    server.handler = handler;
    server.observe = cfg->observe;
    server.max_body_bytes = cfg->max_body_bytes > 0 ? cfg->max_body_bytes : RF_DEFAULT_MAX_BODY_BYTES;
    server.max_connections = cfg->max_connections > 0 ? cfg->max_connections : RF_DEFAULT_MAX_CONNECTIONS;
    server.max_jobs = cfg->max_jobs > 0 ? cfg->max_jobs : RF_DEFAULT_MAX_JOBS;

    /* Reserve handler slots so commit-wake broadcast waves never starve fresh HTTP requests. */
    if (server.max_jobs <= 1u) {
        server.max_pull_jobs = 1u;
    } else if (server.max_jobs <= 4u) {
        server.max_pull_jobs = server.max_jobs - 1u;
    } else {
        server.max_pull_jobs = server.max_jobs - (server.max_jobs / 4u);
    }

    uint64_t def_streams = server.max_connections >= 64u
                               ? (uint64_t)server.max_connections
                               : (uint64_t)server.max_connections * 4u;
    uint64_t env_streams = rf_env_u64("RF_MAX_STREAMS", def_streams);
    server.max_active_producers = env_streams > UINT_MAX ? UINT_MAX : (unsigned)env_streams;

    server.header_timeout_ms = rf_env_u64("RF_HEADER_TIMEOUT_MS", RF_DEFAULT_HEADER_TIMEOUT_MS);
    server.body_timeout_ms = rf_env_u64("RF_BODY_TIMEOUT_MS", RF_DEFAULT_BODY_TIMEOUT_MS);
    server.idle_timeout_ms = rf_env_u64("RF_IDLE_TIMEOUT_MS", RF_DEFAULT_IDLE_TIMEOUT_MS);
    server.write_timeout_ms = rf_env_u64("RF_WRITE_TIMEOUT_MS", RF_DEFAULT_WRITE_TIMEOUT_MS);

    if (has_cert) {
        server.tls_ctx = rf_tls_ctx_create(cfg->certificate, cfg->private_key);
        if (!server.tls_ctx) {
            return -1;
        }
        if (cfg->configure_tls) {
            cfg->configure_tls(server.tls_ctx);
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

    if (uv_async_init(&server.loop, &server.wake_async, on_commit_wake) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }
    server.wake_async.data = &server;
    rf_server_register_global(&server);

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
#ifdef _WIN32
    if (uv_signal_start(&server.sigterm, on_signal, SIGBREAK) != 0) {
#else
    if (uv_signal_start(&server.sigterm, on_signal, SIGTERM) != 0) {
#endif
        rf_server_cleanup_partial(&server);
        return -1;
    }

    if (uv_timer_init(&server.loop, &server.sweep_timer) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }
    server.sweep_timer.data = &server;
    server.sweep_open = true;
    uint64_t min_to = server.header_timeout_ms;
    if (server.body_timeout_ms < min_to) min_to = server.body_timeout_ms;
    if (server.idle_timeout_ms < min_to) min_to = server.idle_timeout_ms;
    if (server.write_timeout_ms < min_to) min_to = server.write_timeout_ms;
    uint64_t sweep_ms = min_to / 4u;
    if (sweep_ms < 25u) sweep_ms = 25u;
    if (sweep_ms > 1000u) sweep_ms = 1000u;
    if (uv_timer_start(&server.sweep_timer, on_sweep_timer, sweep_ms, sweep_ms) != 0) {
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
