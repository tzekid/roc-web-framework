#ifndef ROC_WEB_TRANSPORT_INTERNAL_H
#define ROC_WEB_TRANSPORT_INTERNAL_H

#include "rf.h"
#include "cancel.h"
#include "transport_scheduler.h"
#include "inbound.h"
#include "upload.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Include libuv before OpenSSL so Windows winsock2.h precedes windows.h/winsock.h. */
#include <uv.h>
#include <llhttp.h>
#include <nghttp2/nghttp2.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define RF_DEFAULT_MAX_BODY_BYTES (16u * 1024u * 1024u)
#define RF_DEFAULT_MAX_CONNECTIONS 1024u
#define RF_DEFAULT_MAX_JOBS 64u
#define RF_MAX_WORKER_THREADS 16u
#define RF_MAX_HEADERS 256u
#define RF_MAX_HEADER_BYTES (64u * 1024u)
#define RF_MAX_TRAILERS 64u
#define RF_MAX_TRAILER_BYTES (16u * 1024u)
#define RF_MAX_H1_LEFTOVER_BYTES (128u * 1024u)
#define RF_WRITE_CHUNK_BYTES (64u * 1024u)
#define RF_WRITE_LOW_WATER_BYTES (32u * 1024u)
#define RF_WIRE_BUF_IDLE_KEEP_BYTES (8u * 1024u)
#define RF_PULL_CHUNK_BYTES (16u * 1024u)
#define RF_STAGE_MAX_PENDING_BYTES (256u * 1024u)
#define RF_STAGE_LOW_WATER_BYTES (128u * 1024u)
#define RF_SHUTDOWN_GRACE_MS 5000u
#define RF_OBS_PATH_MAX 256u
#define RF_OBS_OBSERVED 1u
#define RF_OBS_CAPTURED 2u

/* Bounded heartbeat range for RF_WAIT_REVISION streams when no commit arrives. */
#define RF_DEFAULT_REV_HEARTBEAT_MS 30000u
#define RF_MAX_REV_HEARTBEAT_MS 300000u

/* Default connection/header/body/write timeouts (overrideable via RF_*_TIMEOUT_MS). */
#define RF_DEFAULT_HEADER_TIMEOUT_MS 15000u
#define RF_DEFAULT_BODY_TIMEOUT_MS 30000u
#define RF_DEFAULT_IDLE_TIMEOUT_MS 60000u
#define RF_DEFAULT_WRITE_TIMEOUT_MS 30000u

/*
 * Terminal outcome codes passed to rf_config.observe(status, representation_bytes, terminal_code):
 *   RF_TERMINAL_COMPLETE   (0): full response body/representation written cleanly
 *   RF_TERMINAL_DISCONNECT (1): client disconnected, stream reset, write/flow-control stall, or shutdown abort
 *   RF_TERMINAL_ERROR      (2): producer returned RF_ERROR, length mismatch, or internal response error
 */
typedef enum {
    RF_TERMINAL_COMPLETE = 0,
    RF_TERMINAL_DISCONNECT = 1,
    RF_TERMINAL_ERROR = 2
} rf_terminal_code;

typedef struct rf_server rf_server;
typedef struct rf_conn rf_conn;
typedef struct rf_job rf_job;
typedef struct rf_h2_stream rf_h2_stream;
typedef struct rf_wait_timer rf_wait_timer;
typedef struct rf_upload_stage rf_upload_stage;

/* Growable binary-safe byte buffer. */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} rf_buf;

/* Owned header pair storage. */
typedef struct {
    rf_buf name;
    rf_buf value;
} rf_header_owned;

typedef struct {
    rf_header_owned *items;
    size_t len;
    size_t cap;
    size_t total_bytes;
} rf_header_list;

typedef enum {
    RF_JOB_HANDLER = 0,
    RF_JOB_PULL,
    RF_JOB_STAGE
} rf_job_kind;

/* Bounded asynchronous job sent to the worker pool. */
struct rf_job {
    struct rf_job *next;
    rf_job_kind kind;
    rf_server *server;
    rf_conn *conn;
    int32_t stream_id; /* 0 for H1; >0 for H2 stream */
    rf_cancel_token *cancel; /* refcounted request cancellation token (owned until job freed) */

    /* Handler job fields (RF_JOB_HANDLER) */
    uint64_t req_start_ms;
    uint8_t obs_method;
    uint8_t obs_protocol;
    rf_buf method_buf;
    rf_buf target_buf;
    rf_buf body_buf;
    rf_header_list headers_owned;
    rf_header *headers_view;
    rf_request request;
    rf_response response;
    rf_upload_handle *upload_handle;     /* released on worker immediately after handler returns */
    rf_inbound_stream *inbound_stream;   /* released on worker immediately after handler returns */

    /* Producer pull job fields (RF_JOB_PULL): producer is exclusively owned here while pulling. */
    rf_producer *producer;
    uint8_t *pull_buf;
    size_t pull_cap;
    size_t pull_written;
    unsigned pull_wait_ms;
    rf_pull_result pull_result;

    /* Inbound body staging fields (RF_JOB_STAGE): writer/handle exclusively owned while running. */
    rf_upload_stage *stage;
    rf_upload_writer *stage_writer;
    rf_upload_handle *stage_handle;
    rf_buf stage_buf;
    bool stage_do_finish;
    bool stage_do_abort;
    rf_upload_status stage_status;
    char stage_err[192];
};

/* Off-loop incremental body staging controller (loop-thread owned; writer moves onto RF_JOB_STAGE). */
struct rf_upload_stage {
    struct rf_upload_stage *q_prev;
    struct rf_upload_stage *q_next;
    bool queued;

    rf_server *server;
    rf_conn *conn;
    int32_t stream_id; /* 0 for H1; >0 for H2 */

    rf_upload_writer *writer;
    rf_upload_handle *handle;

    rf_buf pending_in;
    size_t inflight_bytes;

    bool eof_received;
    bool abort_requested;
    bool owner_detached;
    bool job_in_flight;
    bool failed;
    rf_upload_status fail_status;
    char fail_err[192];
};

/* Dedicated bounded worker thread pool. */
typedef struct {
    uv_mutex_t lock;
    uv_cond_t cond;
    uv_thread_t *threads;
    unsigned thread_count;
    unsigned thread_limit;
    unsigned base_threads;
    unsigned executing;
    unsigned waiting_writers;
    bool initialized;
    bool stopping;

    rf_job *pending_head;
    rf_job *pending_tail;

    rf_job *done_head;
    rf_job *done_tail;

    rf_server *server;
} rf_job_pool;

/* Detached wait timer for RF_WAIT and RF_WAIT_REVISION heartbeats without holding a worker. */
struct rf_wait_timer {
    uv_timer_t timer;
    rf_server *server;
    rf_conn *conn;
    int32_t stream_id; /* 0 for H1; >0 for H2 stream */
};

/* Connection protocol state. */
typedef enum {
    RF_PROTO_DETECT = 0,
    RF_PROTO_TLS_HANDSHAKE,
    RF_PROTO_H1,
    RF_PROTO_H2
} rf_proto_state;

/* Sans-I/O TLS memory-BIO state. */
typedef struct {
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    bool handshake_done;
    bool shutdown_sent;
} rf_tls_conn;

/* Sans-I/O HTTP/1.x state. */
typedef struct {
    llhttp_t parser;
    llhttp_settings_t settings;
    bool initialized;

    /* Current incoming request accumulation */
    bool in_message;
    bool headers_complete;
    bool message_complete;
    bool reject_too_large;
    bool reject_hdr_too_large;
    bool reject_bad_request;
    unsigned reject_upload_status;
    const char *reject_upload_code;
    unsigned reject_inbound_status;
    const char *reject_inbound_code;
    bool expect_100_continue;
    bool keep_alive;
    bool is_head;

    rf_buf method_buf;
    rf_buf target_buf;
    rf_buf body_buf;
    rf_buf cur_hdr_name;
    rf_buf cur_hdr_value;
    rf_header_list headers;

    /* Bounded chunked trailer accounting (trailers are discarded, never merged into headers) */
    size_t trailer_count;
    size_t trailer_bytes;

    /* Incremental inbound body staging (NULL for regular routes) */
    rf_upload_stage *stage;
    bool waiting_stage;

    /* Direct incremental inbound body stream (NULL for regular/staged routes) */
    rf_inbound_stream *inbound_stream;
    bool inbound_active;
    bool inbound_early_return;

    /* Leftover bytes after llhttp_pause for pipelining (consumed in O(1) via leftover_off) */
    rf_buf leftover;
    size_t leftover_off;

    /* Outbound response state (owned until write finishes) */
    bool waiting_job;
    rf_cancel_token *cancel;
    bool has_active_response;
    bool sending_body;
    rf_response active_response;
    size_t body_offset;
    bool close_after_response;

    /* Producer streaming state */
    bool producer_mode;
    bool chunked_response;
    int64_t producer_length;
    rf_wait_timer *wait_timer;
    unsigned after_data_revision_ms;
    rf_sched_stream sched_stream;

    /* Observation & duration state */
    uint64_t req_start_ms;
    uint64_t response_bytes_sent;
    char *obs_path;
    unsigned response_status;
    uint8_t obs_method;
    uint8_t obs_protocol;
    uint8_t obs_route_class;
    bool response_observed;
} rf_h1_conn;

/* HTTP/2 stream state. */
struct rf_h2_stream {
    struct rf_h2_stream *prev;
    struct rf_h2_stream *next;
    int32_t stream_id;

    rf_buf method_buf;
    rf_buf target_buf;
    rf_buf authority_buf;
    rf_buf body_buf;
    rf_header_list headers;

    /* Bounded trailing HEADERS accounting (trailers are discarded, never merged into headers) */
    size_t trailer_count;
    size_t trailer_bytes;

    bool has_host_header;
    bool has_content_length;
    int64_t declared_content_length;
    bool headers_complete;
    bool request_complete;
    bool is_head;
    bool too_large;
    bool hdr_too_large;
    bool stage_failed;
    bool timed_out;
    bool responded;
    bool waiting_stage;
    bool waiting_job;
    rf_cancel_token *cancel;
    bool has_response;

    /* Incremental inbound body staging (NULL for regular routes) */
    rf_upload_stage *stage;
    size_t stage_unconsumed_bytes;

    /* Direct incremental inbound body stream (NULL for regular/staged routes) */
    rf_inbound_stream *inbound;
    size_t inbound_unconsumed_bytes;
    bool inbound_early_response;

    rf_response response;
    size_t body_offset;

    /* Producer streaming state */
    bool producer_mode;
    bool data_deferred;
    bool needs_pull;
    int64_t producer_length;
    rf_buf pull_buf;
    size_t pull_offset;
    rf_wait_timer *wait_timer;
    unsigned after_data_revision_ms;
    rf_sched_stream sched_stream;

    /* Per-stream timeout & flow-control stall timestamps (uv_now ms) */
    uint64_t stream_start_ms;
    uint64_t last_rx_ms;
    uint64_t stall_since_ms;

    /* Observation state */
    uint64_t response_bytes_sent;
    char *obs_path;
    unsigned response_status;
    uint8_t obs_method;
    uint8_t obs_protocol;
    uint8_t obs_route_class;
    bool response_observed;
};

/* Sans-I/O HTTP/2 state. */
typedef struct {
    nghttp2_session *session;
    rf_h2_stream *streams_head;
    size_t active_streams;
    int32_t last_stream_id;
    bool goaway_sent;
} rf_h2_conn;

/* Per-connection reactor object. */
struct rf_conn {
    struct rf_conn *prev;
    struct rf_conn *next;
    rf_server *server;

    uv_tcp_t tcp;
    uv_write_t write_req;

    rf_proto_state proto;
    bool use_tls;
    bool reading;
    bool read_paused_backpressure;
    bool read_paused_stage;
    bool read_paused_inbound;
    bool peer_eof;
    bool closing;
    bool tcp_closed;
    bool write_in_flight;
    bool close_after_write;

    /* Monotonic timestamps in ms (from uv_now) for connection/header/body/write timeouts */
    uint64_t last_activity_ms;
    uint64_t header_start_ms;
    uint64_t write_start_ms;

    /* Number of async jobs referencing this connection */
    size_t pending_jobs;
    bool pump_queued;
    rf_conn *next_pump;

    /* Plaintext protocol detection buffer (up to 24 bytes for h2c preface) */
    uint8_t preface_buf[NGHTTP2_CLIENT_MAGIC_LEN];
    size_t preface_len;

    /* Double-buffered outbound wire data */
    rf_buf wire_out;
    rf_buf wire_inflight;

    /* Protocol engines */
    rf_tls_conn tls;
    rf_h1_conn h1;
    rf_h2_conn h2;
};

/* Server context (one per rf_serve invocation). */
struct rf_server {
    struct rf_server *global_next;

    uv_loop_t loop;
    uv_tcp_t listener;
    uv_signal_t sigint;
    uv_signal_t sigterm;
    uv_async_t job_done_async;
    uv_async_t wake_async;
    uv_async_t inbound_async;
    uv_timer_t shutdown_timer;
    uv_timer_t sweep_timer;

    bool loop_initialized;
    bool listener_open;
    bool sigint_open;
    bool sigterm_open;
    bool async_open;
    bool wake_async_open;
    bool inbound_async_open;
    bool wake_pending;
    bool application_stop_pending;
    void (*on_drain)(void);
    void (*heap_pressure)(uint64_t active);
    bool timer_open;
    bool sweep_open;

    rf_handler handler;
    rf_observer observe;
    rf_detail_observer observe_detail;
    unsigned observe_flags;
    size_t max_body_bytes;

    uint64_t header_timeout_ms;
    uint64_t body_timeout_ms;
    uint64_t idle_timeout_ms;
    uint64_t write_timeout_ms;

    SSL_CTX *tls_ctx;

    rf_conn *conns_head;
    rf_conn *pending_pumps;
    unsigned open_wait_timers;

    /* Off-loop inbound upload staging (NULL store when ROC_WEB_STAGE_PATH is unset) */
    rf_upload_store *upload_store;
    unsigned active_stage_jobs;
    unsigned max_stage_jobs;
    rf_upload_stage *stage_ready_head;
    rf_upload_stage *stage_ready_tail;

    /* Direct incremental inbound body streaming (NULL mgr when ROC_WEB_STREAM_PATH is unset) */
    rf_inbound_manager *inbound_mgr;
    size_t max_inbound_streams;

    /* Zig-owned deterministic admission, stream scheduler & finite-enum metrics */
    rf_scheduler sched;

    rf_job_pool pool;
};

/* Static non-NULL empty sentinel for zero-length request slices. */
extern const uint8_t rf_empty_bytes[1];
extern const rf_header rf_empty_header;

/* Buffer helpers (transport_jobs.c) */
void rf_buf_init(rf_buf *b);
void rf_buf_free(rf_buf *b);
void rf_buf_clear(rf_buf *b);
bool rf_buf_reserve(rf_buf *b, size_t add_len);
bool rf_buf_append(rf_buf *b, const void *src, size_t len);
bool rf_buf_append_str(rf_buf *b, const char *s);
void rf_buf_move(rf_buf *dst, rf_buf *src);

/* Header list, producer & validation helpers (transport_jobs.c) */
void rf_producer_free(rf_producer *p);
void rf_response_release_headers(rf_response *res, bool release_body);
void rf_header_list_init(rf_header_list *list);
void rf_header_list_free(rf_header_list *list);
bool rf_header_list_push(rf_header_list *list,
                         const uint8_t *name, size_t name_len,
                         const uint8_t *value, size_t value_len);
bool rf_header_list_push_reserved(rf_header_list *list,
                                  const uint8_t *name, size_t name_len,
                                  const uint8_t *value, size_t value_len);
bool rf_slice_eq_ci(const uint8_t *a, size_t a_len, const char *lit);
bool rf_header_name_valid(const uint8_t *p, size_t len);
bool rf_header_value_valid(const uint8_t *p, size_t len);
bool rf_parse_uint64_strict(const uint8_t *p, size_t len, uint64_t *out);
const char *rf_status_reason(unsigned status);
uint8_t rf_classify_method(const uint8_t *p, size_t len);
uint8_t rf_classify_response_route(const rf_response *res);
size_t rf_obs_sanitize_path(const uint8_t *src, size_t len, char *dst, size_t cap);
char *rf_obs_dup_sanitized_path(const uint8_t *src, size_t len);

/* Job pool & job helpers (transport_jobs.c) */
bool rf_job_pool_start(rf_server *server, unsigned worker_count, unsigned thread_limit);
void rf_job_pool_stop(rf_server *server);
void rf_job_pool_destroy(rf_server *server);
rf_job *rf_job_create(rf_server *server, rf_conn *conn, int32_t stream_id,
                      rf_buf *method_buf, rf_buf *target_buf, rf_buf *body_buf,
                      rf_header_list *headers);
rf_job *rf_job_create_pull(rf_server *server, rf_conn *conn, int32_t stream_id,
                           rf_producer *producer, size_t cap);
rf_job *rf_job_create_stage(rf_server *server, rf_conn *conn, int32_t stream_id,
                            rf_upload_stage *stage);
void rf_job_free_request_data(rf_job *job);
void rf_job_destroy(rf_job *job);
bool rf_job_pool_submit(rf_server *server, rf_job *job);
bool rf_job_pool_submit_pull(rf_server *server, rf_job *job, rf_sched_stream *st);
bool rf_job_pool_submit_stage(rf_server *server, rf_job *job);
rf_job *rf_job_pool_drain_done(rf_server *server);

/* Inbound body staging coordinator (transport.c) */
rf_upload_stage *rf_stage_create(rf_server *server, rf_conn *conn, int32_t stream_id,
                                 rf_upload_writer *writer);
void rf_stage_free(rf_upload_stage *stage);
void rf_stage_try_dispatch(rf_upload_stage *stage);
void rf_stage_abort_and_detach(rf_upload_stage **slot);
void rf_stage_release_handle_async(rf_server *server, rf_upload_handle *handle);
void rf_server_drain_stage_ready(rf_server *server);

/* Connection I/O, timer, wake, queue, observer & lifecycle callbacks (transport.c) */
void rf_server_wake_inbound(void *server_ptr);
uint64_t rf_server_now_ms(rf_server *server);
void rf_report(rf_conn *,unsigned,uint64_t,rf_terminal_code,uint64_t,uint8_t,uint8_t,uint8_t,rf_slice);
void rf_server_observe(rf_server *server, const rf_observation *ev);
bool rf_wait_timer_arm(rf_wait_timer **slot, rf_conn *conn, int32_t stream_id, unsigned delay_ms);
void rf_wait_timer_cancel(rf_wait_timer **slot);
void rf_server_drain_pull_ready(rf_server *server);
bool rf_conn_write_app(rf_conn *conn, const uint8_t *data, size_t len);
void rf_conn_flush_wire(rf_conn *conn);
bool rf_conn_outbound_backpressured(const rf_conn *conn);
void rf_conn_start_read(rf_conn *conn);
void rf_conn_stop_read(rf_conn *conn);
void rf_conn_close(rf_conn *conn);
void rf_conn_initiate_close_after_write(rf_conn *conn);
void rf_conn_maybe_free(rf_conn *conn);
void rf_conn_dispatch_app_data(rf_conn *conn, const uint8_t *data, size_t len);
void rf_server_check_shutdown(rf_server *server);

/* TLS engine (transport_tls.c) */
SSL_CTX *rf_tls_ctx_create(const char *cert_path, const char *key_path);
void rf_tls_ctx_destroy(SSL_CTX *ctx);
bool rf_tls_conn_init(rf_conn *conn);
void rf_tls_conn_cleanup(rf_conn *conn);
bool rf_tls_conn_on_wire_data(rf_conn *conn, const uint8_t *data, size_t len);
bool rf_tls_has_pending_input(const rf_conn *conn);
bool rf_tls_conn_drain_plaintext(rf_conn *conn);
bool rf_tls_conn_write(rf_conn *conn, const uint8_t *data, size_t len);
void rf_tls_conn_send_shutdown(rf_conn *conn);

/* HTTP/1.x engine (transport_h1.c) */
bool rf_h1_init(rf_conn *conn);
void rf_h1_cleanup(rf_conn *conn);
void rf_h1_on_data(rf_conn *conn, const uint8_t *data, size_t len);
void rf_h1_on_eof(rf_conn *conn);
void rf_h1_on_job_done(rf_conn *conn, rf_response *res);
void rf_h1_on_pull_done(rf_conn *conn, rf_job *job);
void rf_h1_on_stage_done(rf_conn *conn, rf_upload_stage *stage, rf_job *job, size_t staged_bytes);
void rf_h1_on_inbound_resume(rf_conn *conn);
void rf_h1_on_wait_timer(rf_conn *conn);
bool rf_h1_on_revision_wake(rf_conn *conn);
bool rf_h1_try_submit_pull(rf_conn *conn);
void rf_h1_on_write_complete(rf_conn *conn);
void rf_h1_on_sweep(rf_conn *conn, uint64_t now_ms);
void rf_h1_on_server_shutdown(rf_conn *conn);

/* HTTP/2 engine (transport_h2.c) */
bool rf_h2_init(rf_conn *conn);
void rf_h2_cleanup(rf_conn *conn);
void rf_h2_on_data(rf_conn *conn, const uint8_t *data, size_t len);
void rf_h2_on_job_done(rf_conn *conn, int32_t stream_id, rf_response *res, uint64_t req_start_ms,
                       uint8_t obs_method, uint8_t obs_protocol, rf_slice obs_path);
void rf_h2_on_pull_done(rf_conn *conn, rf_job *job);
void rf_h2_on_stage_done(rf_conn *conn, rf_upload_stage *stage, rf_job *job, size_t staged_bytes);
void rf_h2_check_drain_complete(rf_conn *conn);
void rf_h2_on_wait_timer(rf_conn *conn, int32_t stream_id);
bool rf_h2_on_revision_wake(rf_conn *conn, int32_t stream_id);
bool rf_h2_try_submit_pull(rf_conn *conn, int32_t stream_id);
void rf_h2_on_write_complete(rf_conn *conn);
void rf_h2_on_sweep(rf_conn *conn, uint64_t now_ms);
void rf_h2_on_server_shutdown(rf_conn *conn);
void rf_h2_pump_send(rf_conn *conn);

#endif /* ROC_WEB_TRANSPORT_INTERNAL_H */
