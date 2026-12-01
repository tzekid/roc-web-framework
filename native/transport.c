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

static void rf_server_begin_shutdown(rf_server *server);
void rf_request_stop(void) {
    uv_once(&g_wake_once, rf_wake_global_init);
    uv_mutex_lock(&g_wake_lock);
    for (rf_server *s = g_active_servers_head; s != NULL; s = s->global_next) {
        if (s->wake_async_open) {
            s->application_stop_pending = true;
            uv_async_send(&s->job_done_async);
        }
    }
    uv_mutex_unlock(&g_wake_lock);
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

/* ---- Fair pull-ready queue drain & commit-wake dispatch (delegated to scheduler.zig) ---- */

void rf_server_drain_pull_ready(rf_server *server) {
    uint64_t now = rf_server_now_ms(server);
    rf_sched_stream *st = NULL;
    while (rf_sched_pop_ready_pull(&server->sched, now, &st)) {
        rf_conn *conn = (rf_conn *)st->ctx;
        int32_t sid = st->stream_id;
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

static uint8_t rf_on_sched_rev_wake(void *user_ctx, void *stream_ctx,
                                    int32_t stream_id, rf_sched_stream *stream) {
    (void)user_ctx;
    (void)stream;
    rf_conn *conn = (rf_conn *)stream_ctx;
    if (!conn || conn->closing) {
        return 0u;
    }
    if (conn->proto == RF_PROTO_H1) {
        return rf_h1_on_revision_wake(conn) ? 1u : 0u;
    }
    if (conn->proto == RF_PROTO_H2) {
        return rf_h2_on_revision_wake(conn, stream_id) ? 1u : 0u;
    }
    return 0u;
}

static void on_commit_wake(uv_async_t *handle) {
    rf_server *server = (rf_server *)handle->data;

    uv_mutex_lock(&g_wake_lock);
    server->wake_pending = false;
    uint64_t cur_epoch = g_wake_epoch;
    uv_mutex_unlock(&g_wake_lock);

    uint64_t now = rf_server_now_ms(server);
    (void)rf_sched_on_commit_wake(&server->sched, cur_epoch, now,
                                  rf_on_sched_rev_wake, server);
    rf_server_drain_pull_ready(server);
}

void rf_server_wake_inbound(void *server_ptr) {
    rf_server *server = (rf_server *)server_ptr;
    if (server && server->inbound_async_open) {
        uv_async_send(&server->inbound_async);
    }
}

static void on_inbound_credit_wake(uv_async_t *handle) {
    rf_server *server = (rf_server *)handle->data;
    rf_conn *c = server->conns_head;
    while (c) {
        rf_conn *next = c->next;
        if (!c->closing) {
            if (c->proto == RF_PROTO_H1 && c->h1.inbound_stream != NULL) {
                if (c->read_paused_inbound &&
                    rf_inbound_can_resume_read(c->h1.inbound_stream)) {
                    c->read_paused_inbound = false;
                    rf_h1_on_inbound_resume(c);
                }
            } else if (c->proto == RF_PROTO_H2 && c->h2.session != NULL) {
                bool need_pump = false;
                for (rf_h2_stream *st = c->h2.streams_head; st != NULL; st = st->next) {
                    if (!st->inbound) {
                        continue;
                    }
                    size_t credit = rf_inbound_take_credit(st->inbound);
                    if (rf_inbound_is_reader_closed(st->inbound) &&
                        st->inbound_unconsumed_bytes > credit) {
                        credit = st->inbound_unconsumed_bytes;
                    }
                    if (credit > 0 && st->inbound_unconsumed_bytes > 0) {
                        size_t give = credit <= st->inbound_unconsumed_bytes
                                          ? credit
                                          : st->inbound_unconsumed_bytes;
                        st->inbound_unconsumed_bytes -= give;
                        (void)nghttp2_session_consume(c->h2.session, st->stream_id, give);
                        need_pump = true;
                    }
                }
                if (need_pump && !c->closing) {
                    rf_h2_pump_send(c);
                }
            }
        }
        c = next;
    }
}

/* ---- Inbound body staging off-loop coordinator (loop thread only) ---- */

static void rf_stage_queue_push(rf_server *server, rf_upload_stage *stage) {
    if (stage->queued) {
        return;
    }
    stage->q_prev = server->stage_ready_tail;
    stage->q_next = NULL;
    if (server->stage_ready_tail) {
        server->stage_ready_tail->q_next = stage;
    } else {
        server->stage_ready_head = stage;
    }
    server->stage_ready_tail = stage;
    stage->queued = true;
}

static void rf_stage_queue_remove(rf_server *server, rf_upload_stage *stage) {
    if (!stage || !stage->queued) {
        return;
    }
    if (stage->q_prev) {
        stage->q_prev->q_next = stage->q_next;
    } else {
        server->stage_ready_head = stage->q_next;
    }
    if (stage->q_next) {
        stage->q_next->q_prev = stage->q_prev;
    } else {
        server->stage_ready_tail = stage->q_prev;
    }
    stage->q_prev = NULL;
    stage->q_next = NULL;
    stage->queued = false;
}

rf_upload_stage *rf_stage_create(rf_server *server, rf_conn *conn, int32_t stream_id,
                                 rf_upload_writer *writer) {
    rf_upload_stage *st = (rf_upload_stage *)calloc(1, sizeof(rf_upload_stage));
    if (!st) {
        return NULL;
    }
    st->server = server;
    st->conn = conn;
    st->stream_id = stream_id;
    st->writer = writer;
    return st;
}

void rf_stage_free(rf_upload_stage *stage) {
    if (!stage) {
        return;
    }
    if (stage->server) {
        rf_stage_queue_remove(stage->server, stage);
    }
    if (stage->writer) {
        rf_upload_writer_abort(stage->writer);
        stage->writer = NULL;
    }
    if (stage->handle) {
        rf_upload_release(stage->handle);
        stage->handle = NULL;
    }
    rf_buf_free(&stage->pending_in);
    free(stage);
}

void rf_stage_try_dispatch(rf_upload_stage *stage) {
    if (!stage || stage->job_in_flight) {
        return;
    }
    rf_server *server = stage->server;
    if (!stage->abort_requested) {
        if (stage->failed || stage->handle != NULL || stage->writer == NULL) {
            return;
        }
        if (stage->pending_in.len == 0 && !stage->eof_received) {
            return;
        }
    } else {
        if (stage->writer == NULL && stage->handle == NULL) {
            if (stage->owner_detached) {
                rf_stage_free(stage);
            }
            return;
        }
    }

    if (server->sched.pool_stopped) {
        rf_stage_queue_remove(server, stage);
        if (stage->owner_detached || stage->abort_requested) {
            rf_stage_free(stage);
        }
        return;
    }

    /* Bound concurrent disk staging workers; allow abort cleanup immediately. */
    if (!stage->abort_requested && server->active_stage_jobs >= server->max_stage_jobs) {
        rf_stage_queue_push(server, stage);
        return;
    }

    rf_stage_queue_remove(server, stage);

    rf_conn *job_conn = stage->owner_detached ? NULL : stage->conn;
    rf_job *job = rf_job_create_stage(server, job_conn, stage->stream_id, stage);
    if (!job) {
        if (stage->abort_requested || stage->owner_detached) {
            rf_stage_free(stage);
        } else {
            stage->failed = true;
            stage->fail_status = RF_UPLOAD_ERR_OOM;
            snprintf(stage->fail_err, sizeof(stage->fail_err), "out of memory allocating stage job");
        }
        return;
    }

    job->stage_writer = stage->writer;
    stage->writer = NULL;
    job->stage_handle = stage->handle;
    stage->handle = NULL;

    if (stage->abort_requested) {
        rf_buf_free(&stage->pending_in);
        stage->inflight_bytes = 0;
        job->stage_do_abort = true;
        job->stage_do_finish = false;
    } else {
        rf_buf_move(&job->stage_buf, &stage->pending_in);
        stage->inflight_bytes = job->stage_buf.len;
        job->stage_do_finish = stage->eof_received;
        job->stage_do_abort = false;
    }

    if (!rf_job_pool_submit_stage(server, job)) {
        rf_job_destroy(job);
        if (stage->abort_requested || stage->owner_detached) {
            rf_stage_free(stage);
        }
        return;
    }
    stage->job_in_flight = true;
}

void rf_stage_abort_and_detach(rf_upload_stage **slot) {
    if (!slot || !*slot) {
        return;
    }
    rf_upload_stage *stage = *slot;
    *slot = NULL;

    rf_stage_queue_remove(stage->server, stage);
    stage->abort_requested = true;
    stage->owner_detached = true;
    stage->conn = NULL;
    rf_buf_free(&stage->pending_in);

    if (stage->job_in_flight) {
        /* on_jobs_done will observe owner_detached and dispatch/finish abort off-loop. */
        return;
    }
    if (stage->writer != NULL || stage->handle != NULL) {
        rf_stage_try_dispatch(stage);
    } else {
        rf_stage_free(stage);
    }
}

void rf_stage_release_handle_async(rf_server *server, rf_upload_handle *handle) {
    if (!handle) {
        return;
    }
    if (!server || server->sched.pool_stopped) {
        rf_upload_release(handle);
        return;
    }
    rf_upload_stage *stage = rf_stage_create(server, NULL, 0, NULL);
    if (!stage) {
        rf_upload_release(handle);
        return;
    }
    stage->handle = handle;
    stage->abort_requested = true;
    stage->owner_detached = true;
    rf_stage_try_dispatch(stage);
}

void rf_server_drain_stage_ready(rf_server *server) {
    while (server->stage_ready_head != NULL &&
           server->active_stage_jobs < server->max_stage_jobs &&
           !server->sched.pool_stopped) {
        rf_upload_stage *st = server->stage_ready_head;
        rf_stage_queue_remove(server, st);
        rf_stage_try_dispatch(st);
    }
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

void rf_server_observe(rf_server *server, const rf_observation *ev) {
    if (!server || !ev) {
        return;
    }
    rf_sched_record_request_duration(&server->sched, ev->duration_ms);
    if (server->observe_detail) {
        server->observe_detail(ev);
    }
    if (server->observe) {
        server->observe(ev->status, ev->representation_bytes, ev->terminal_code);
    }
}

void rf_report(rf_conn *conn,unsigned status,uint64_t bytes,rf_terminal_code outcome,
               uint64_t start,uint8_t method,uint8_t protocol,uint8_t route,rf_slice path) {
    uint64_t now=rf_server_now_ms(conn->server);
    rf_observation ev={.status=status,.terminal_code=outcome,.representation_bytes=bytes,
        .duration_ms=start && now>=start ? now-start : 0,.method=method,.protocol=protocol,
        .route_class=route,.path=path};
    rf_server_observe(conn->server,&ev);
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

bool rf_wait_timer_arm(rf_wait_timer **slot, rf_conn *conn, int32_t stream_id, unsigned delay_ms) {
    if (conn->closing) return false;
    rf_wait_timer *wt = *slot;
    if (!wt) {
        wt = calloc(1, sizeof(*wt));
        if (!wt) return false;
        if (uv_timer_init(&conn->server->loop, &wt->timer) != 0) {
            free(wt);
            return false;
        }
        wt->conn = conn;
        wt->server = conn->server;
        wt->stream_id = stream_id;
        wt->timer.data = wt;
        conn->server->open_wait_timers++;
        *slot = wt;
    }
    if (uv_timer_start(&wt->timer, on_wait_timer_fire, delay_ms ? delay_ms : 1, 0) == 0)
        return true;
    rf_wait_timer_cancel(slot);
    return false;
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
    if (conn->tcp_closed && conn->pending_jobs == 0 && !conn->pump_queued) {
        free(conn);
    }
}

bool rf_conn_outbound_backpressured(const rf_conn *conn) {
    return conn->write_in_flight && conn->wire_out.len >= RF_WRITE_CHUNK_BYTES;
}

void rf_conn_start_read(rf_conn *conn) {
    if (conn->closing || conn->reading || conn->peer_eof ||
        conn->read_paused_backpressure || conn->read_paused_stage ||
        conn->read_paused_inbound) {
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

    /* Release large peak outbound buffers so idle keep-alive connections do not retain them. */
    if (conn->wire_inflight.cap > RF_WIRE_BUF_IDLE_KEEP_BYTES) {
        rf_buf_free(&conn->wire_inflight);
    }
    if (conn->wire_out.len == 0 && conn->wire_out.cap > RF_WIRE_BUF_IDLE_KEEP_BYTES) {
        rf_buf_free(&conn->wire_out);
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

    rf_sched_release_conn(&server->sched);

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
            if (!conn->use_tls) {
                /* Preserve valid plaintext HTTP/1.x TCP half-close (SHUT_WR). */
                rf_h1_on_eof(conn);
                return;
            }
            /* Abrupt TLS TCP EOF without close_notify is a full socket close. */
            rf_conn_close(conn);
            return;
        }
        if (conn->proto == RF_PROTO_H2 &&
            (conn->h2.active_streams > 0 || conn->pending_jobs > 0)) {
            /* HTTP/2 does not use TCP half-close: peer closed the socket with work in flight. */
            rf_conn_close(conn);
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

    if (!rf_sched_admit_conn(&server->sched)) {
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
        rf_sched_release_conn(&server->sched);
        return;
    }
    conn->server = server;

    if (uv_tcp_init(&server->loop, &conn->tcp) != 0) {
        rf_sched_release_conn(&server->sched);
        free(conn);
        return;
    }
    conn->tcp.data = conn;

    if (uv_accept(listener, (uv_stream_t *)&conn->tcp) != 0) {
        rf_sched_release_conn(&server->sched);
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
    if (server->sched.shutting_down) {
        return;
    }
    if (server->heap_pressure) {
        uint64_t cur = server->sched.metrics.connections_active +
                       server->sched.metrics.streams_active;
        uint64_t peak = rf_sched_take_pressure_peak(&server->sched);
        if (peak > cur) {
            server->heap_pressure(peak);
        }
        server->heap_pressure(cur);
    }
    uint64_t now = rf_server_now_ms(server);
    rf_conn *c = server->conns_head;
    while (c) {
        rf_conn *next = c->next;
        if (!c->closing) {
            if (c->write_in_flight && (now - c->write_start_ms) >= server->write_timeout_ms) {
                rf_sched_record_drop(&server->sched, RF_DROP_WRITE_TIMEOUT);
                rf_conn_close(c);
            } else if (c->proto == RF_PROTO_DETECT || c->proto == RF_PROTO_TLS_HANDSHAKE) {
                if ((now - c->header_start_ms) >= server->header_timeout_ms) {
                    rf_sched_record_drop(&server->sched, RF_DROP_HEADER_TIMEOUT);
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
    uv_mutex_lock(&g_wake_lock);
    bool application_stop=server->application_stop_pending;
    server->application_stop_pending=false;
    uv_mutex_unlock(&g_wake_lock);
    if(application_stop)rf_server_begin_shutdown(server);
    rf_job *job = rf_job_pool_drain_done(server);

    while (job) {
        rf_job *next = job->next;
        job->next = NULL;

        rf_conn *conn = job->conn;
        if (conn && conn->pending_jobs > 0) {
            conn->pending_jobs--;
        }

        if (job->kind == RF_JOB_HANDLER) {
            uint64_t req_start_ms = job->req_start_ms;
            uint8_t obs_method = job->obs_method;
            uint8_t obs_protocol = job->obs_protocol;
            char path_buf[RF_OBS_PATH_MAX + 1u];
            rf_slice obs_path = {rf_empty_bytes, 0};
            if (server->observe_flags & RF_OBSERVE_INCLUDE_PATH) {
                size_t plen = rf_obs_sanitize_path(job->target_buf.data, job->target_buf.len,
                                                   path_buf, sizeof(path_buf));
                obs_path.ptr = (const uint8_t *)path_buf;
                obs_path.len = plen;
            }
            rf_job_free_request_data(job);

            if (!conn || conn->closing) {
                rf_sched_finish_handler_job(&server->sched, 1u);
                uint64_t now = rf_server_now_ms(server);
                unsigned st = (job->response.status >= 100u && job->response.status <= 999u)
                                  ? job->response.status
                                  : 500u;
                rf_observation ev;
                memset(&ev, 0, sizeof(ev));
                ev.status = st;
                ev.terminal_code = RF_TERMINAL_DISCONNECT;
                ev.representation_bytes = 0;
                ev.duration_ms = now >= req_start_ms ? now - req_start_ms : 0;
                ev.method = obs_method;
                ev.protocol = obs_protocol;
                ev.route_class = rf_classify_response_route(&job->response);
                ev.path = obs_path;
                rf_server_observe(server, &ev);
                rf_response_free(&job->response);
                free(job);
                if (conn) {
                    rf_conn_maybe_free(conn);
                }
            } else if (conn->proto == RF_PROTO_H1) {
                rf_sched_finish_handler_job(&server->sched, 0u);
                rf_response res = job->response;
                free(job);
                rf_h1_on_job_done(conn, &res);
            } else if (conn->proto == RF_PROTO_H2) {
                int32_t sid = job->stream_id;
                rf_response res = job->response;
                free(job);
                /* rf_h2_on_job_done calls rf_sched_finish_handler_job (marking late if stream closed). */
                rf_h2_on_job_done(conn, sid, &res, req_start_ms, obs_method, obs_protocol, obs_path);
            } else {
                rf_sched_finish_handler_job(&server->sched, 1u);
                rf_response_free(&job->response);
                free(job);
            }
        } else if (job->kind == RF_JOB_PULL) {
            if (!conn || conn->closing) {
                rf_sched_pull_complete_orphaned(&server->sched);
                rf_job_destroy(job);
                if (conn) {
                    rf_conn_maybe_free(conn);
                }
            } else if (conn->proto == RF_PROTO_H1) {
                rf_h1_on_pull_done(conn, job);
                rf_job_destroy(job);
            } else if (conn->proto == RF_PROTO_H2) {
                rf_h2_on_pull_done(conn, job);
                rf_job_destroy(job);
            } else {
                rf_sched_pull_complete_orphaned(&server->sched);
                rf_job_destroy(job);
            }
        } else if (job->kind == RF_JOB_STAGE) {
            if (server->active_stage_jobs > 0) {
                server->active_stage_jobs--;
            }
            size_t staged_bytes = job->stage_buf.len;
            rf_buf_free(&job->stage_buf);
            rf_upload_stage *stage = job->stage;
            job->stage = NULL;

            if (stage) {
                stage->job_in_flight = false;
                stage->inflight_bytes = 0;

                if (stage->owner_detached || stage->abort_requested || !conn || conn->closing) {
                    stage->owner_detached = true;
                    stage->abort_requested = true;
                    stage->conn = NULL;
                    if (job->stage_writer || job->stage_handle) {
                        stage->writer = job->stage_writer;
                        job->stage_writer = NULL;
                        stage->handle = job->stage_handle;
                        job->stage_handle = NULL;
                        rf_job_destroy(job);
                        if (conn) {
                            if (!conn->closing && conn->proto == RF_PROTO_H2) {
                                rf_h2_check_drain_complete(conn);
                            }
                            rf_conn_maybe_free(conn);
                        }
                        rf_stage_try_dispatch(stage);
                    } else {
                        rf_job_destroy(job);
                        rf_stage_free(stage);
                        if (conn) {
                            if (!conn->closing && conn->proto == RF_PROTO_H2) {
                                rf_h2_check_drain_complete(conn);
                            }
                            rf_conn_maybe_free(conn);
                        }
                    }
                } else if (conn->proto == RF_PROTO_H1) {
                    rf_h1_on_stage_done(conn, stage, job, staged_bytes);
                    rf_job_destroy(job);
                } else if (conn->proto == RF_PROTO_H2) {
                    rf_h2_on_stage_done(conn, stage, job, staged_bytes);
                    rf_job_destroy(job);
                } else {
                    rf_job_destroy(job);
                    rf_stage_free(stage);
                }
            } else {
                rf_job_destroy(job);
                if (conn) {
                    rf_conn_maybe_free(conn);
                }
            }
        }

        job = next;
    }

    /* nghttp2 can serialize several newly ready streams into one socket write.
     * Keep queued connections alive until their turn, even if another job closes one. */
    while (server->pending_pumps) {
        rf_conn *conn = server->pending_pumps;
        server->pending_pumps = conn->next_pump;
        conn->next_pump = NULL;
        if (!conn->closing) rf_h2_pump_send(conn);
        conn->pump_queued = false;
        rf_conn_maybe_free(conn);
    }
    rf_server_drain_stage_ready(server);
    rf_server_drain_pull_ready(server);
    rf_server_check_shutdown(server);
}

void rf_server_check_shutdown(rf_server *server) {
    if (!rf_sched_can_complete_shutdown(&server->sched,
                                        server->open_wait_timers + server->active_stage_jobs)) {
        return;
    }

    if (server->timer_open) {
        server->timer_open = false;
        uv_timer_stop(&server->shutdown_timer);
        uv_close((uv_handle_t *)&server->shutdown_timer, NULL);
    }

    rf_job_pool_stop(server);

    if (server->inbound_async_open) {
        server->inbound_async_open = false;
        uv_close((uv_handle_t *)&server->inbound_async, NULL);
    }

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
    if (server->sched.shutting_down) {
        return;
    }
    rf_sched_begin_shutdown(&server->sched);
    if(server->on_drain)server->on_drain();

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

    if (!rf_sched_can_complete_shutdown(&server->sched,
                                        server->open_wait_timers + server->active_stage_jobs)) {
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
    if (server->inbound_async_open) {
        server->inbound_async_open = false;
        uv_close((uv_handle_t *)&server->inbound_async, NULL);
    }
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
    rf_sched_deinit(&server->sched);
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
    server.observe_detail = cfg->observe_detail;
    server.observe_flags = cfg->observe_flags;
    server.on_drain=cfg->on_drain;
    server.heap_pressure=cfg->heap_pressure;
    server.max_body_bytes = cfg->max_body_bytes > 0 ? cfg->max_body_bytes : RF_DEFAULT_MAX_BODY_BYTES;

    uint64_t env_streams = rf_env_u64("RF_MAX_STREAMS", 0);
    rf_sched_config scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.max_connections = cfg->max_connections;
    scfg.max_jobs = cfg->max_jobs;
    scfg.max_streams = env_streams > UINT32_MAX ? UINT32_MAX : (uint32_t)env_streams;
    scfg.default_rev_hb_ms = RF_DEFAULT_REV_HEARTBEAT_MS;
    scfg.max_rev_hb_ms = RF_MAX_REV_HEARTBEAT_MS;
    scfg.publish_global = 1u;
    rf_sched_init(&server.sched, &scfg);

    server.upload_store = rf_upload_default_store();
    unsigned msj = server.sched.max_jobs / 2u;
    if (msj < 1u) msj = 1u;
    if (msj > 8u) msj = 8u;
    server.max_stage_jobs = msj;

    server.inbound_mgr = rf_inbound_default_manager();

    server.header_timeout_ms = rf_env_u64("RF_HEADER_TIMEOUT_MS", RF_DEFAULT_HEADER_TIMEOUT_MS);
    server.body_timeout_ms = rf_env_u64("RF_BODY_TIMEOUT_MS", RF_DEFAULT_BODY_TIMEOUT_MS);
    server.idle_timeout_ms = rf_env_u64("RF_IDLE_TIMEOUT_MS", RF_DEFAULT_IDLE_TIMEOUT_MS);
    server.write_timeout_ms = rf_env_u64("RF_WRITE_TIMEOUT_MS", RF_DEFAULT_WRITE_TIMEOUT_MS);

    if (has_cert) {
        server.tls_ctx = rf_tls_ctx_create(cfg->certificate, cfg->private_key);
        if (!server.tls_ctx) {
            rf_sched_deinit(&server.sched);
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

    if (uv_async_init(&server.loop, &server.inbound_async, on_inbound_credit_wake) != 0) {
        rf_server_cleanup_partial(&server);
        return -1;
    }
    server.inbound_async.data = &server;
    server.inbound_async_open = true;

    unsigned workers = rf_sched_worker_count(server.sched.max_jobs, uv_available_parallelism());
    /* Blocking app callbacks can share one physical CPU while waiting for disk.
     * Keep an explicit deployment override inside the admission budget. */
    uint64_t configured_workers = rf_env_u64("ROC_WEB_WORKERS", workers);
    if (configured_workers > 0 && configured_workers <= 64 && configured_workers <= server.sched.max_jobs)
        workers = (unsigned)configured_workers;
    /* Keep enough producer pulls ready to fill the CPU pool across an event
     * loop turn, leaving admission slots for requests blocked on durable I/O. */
    if (server.sched.max_pull_jobs > 3 * workers) server.sched.max_pull_jobs = 3 * workers;
    size_t max_inb = workers > 1u ? (size_t)(workers / 2u) : 1u;
    if (max_inb > 16u) {
        max_inb = 16u;
    }
    server.max_inbound_streams = max_inb;

    const char *worker_override = getenv("ROC_WEB_WORKERS");
    unsigned limit = server.sched.max_jobs < 32 ? server.sched.max_jobs : 32;
    if ((worker_override && *worker_override) || limit < workers) limit = workers;
    if (!rf_job_pool_start(&server, workers, limit)) {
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

    int backlog = (int)(server.sched.max_connections < 4096u ? server.sched.max_connections : 4096u);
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

    rf_sched_deinit(&server.sched);

    return loop_rc == 0 ? 0 : -1;
}
