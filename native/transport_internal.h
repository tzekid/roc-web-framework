#ifndef ROC_WEB_TRANSPORT_INTERNAL_H
#define ROC_WEB_TRANSPORT_INTERNAL_H

#include "rf.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <llhttp.h>
#include <nghttp2/nghttp2.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <uv.h>

#define RF_DEFAULT_MAX_BODY_BYTES (16u * 1024u * 1024u)
#define RF_DEFAULT_MAX_CONNECTIONS 1024u
#define RF_DEFAULT_MAX_JOBS 64u
#define RF_MAX_WORKER_THREADS 16u
#define RF_MAX_HEADERS 256u
#define RF_MAX_HEADER_BYTES (64u * 1024u)
#define RF_WRITE_CHUNK_BYTES (64u * 1024u)
#define RF_SHUTDOWN_GRACE_MS 5000u

typedef struct rf_server rf_server;
typedef struct rf_conn rf_conn;
typedef struct rf_job rf_job;
typedef struct rf_h2_stream rf_h2_stream;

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

/* Bounded asynchronous job sent to the worker pool. */
struct rf_job {
    struct rf_job *next;
    rf_server *server;
    rf_conn *conn;
    int32_t stream_id; /* 0 for H1; >0 for H2 stream */

    rf_buf method_buf;
    rf_buf target_buf;
    rf_buf body_buf;
    rf_header_list headers_owned;
    rf_header *headers_view;

    rf_request request;
    rf_response response;
};

/* Dedicated bounded worker thread pool. */
typedef struct {
    uv_mutex_t lock;
    uv_cond_t cond;
    uv_thread_t *threads;
    unsigned thread_count;
    bool initialized;
    bool stopping;

    rf_job *pending_head;
    rf_job *pending_tail;

    rf_job *done_head;
    rf_job *done_tail;

    rf_server *server;
} rf_job_pool;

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
    bool expect_100_continue;
    bool cur_is_value;
    bool keep_alive;
    bool is_head;

    rf_buf method_buf;
    rf_buf target_buf;
    rf_buf body_buf;
    rf_buf cur_hdr_name;
    rf_buf cur_hdr_value;
    rf_header_list headers;

    /* Leftover bytes after llhttp_pause for pipelining */
    rf_buf leftover;

    /* Outbound response state (owned until write finishes) */
    bool waiting_job;
    bool has_active_response;
    bool sending_body;
    rf_response active_response;
    size_t body_offset;
    bool close_after_response;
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

    bool has_host_header;
    bool is_head;
    bool too_large;
    bool hdr_too_large;
    bool responded;
    bool waiting_job;
    bool has_response;

    rf_response response;
    size_t body_offset;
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
    bool peer_eof;
    bool closing;
    bool tcp_closed;
    bool write_in_flight;
    bool close_after_write;

    /* Number of async jobs referencing this connection */
    size_t pending_jobs;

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

/* Server context (one per rf_serve invocation; zero global state). */
struct rf_server {
    uv_loop_t loop;
    uv_tcp_t listener;
    uv_signal_t sigint;
    uv_signal_t sigterm;
    uv_async_t job_done_async;
    uv_timer_t shutdown_timer;

    bool loop_initialized;
    bool listener_open;
    bool sigint_open;
    bool sigterm_open;
    bool async_open;
    bool timer_open;
    bool shutting_down;
    bool pool_stopped;

    rf_handler handler;
    size_t max_body_bytes;
    unsigned max_connections;
    unsigned max_jobs;

    SSL_CTX *tls_ctx;

    rf_conn *conns_head;
    unsigned active_connections;
    unsigned active_jobs;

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

/* Header list & validation helpers (transport_jobs.c) */
void rf_header_list_init(rf_header_list *list);
void rf_header_list_free(rf_header_list *list);
bool rf_header_list_push(rf_header_list *list,
                         const uint8_t *name, size_t name_len,
                         const uint8_t *value, size_t value_len);
bool rf_slice_eq_ci(const uint8_t *a, size_t a_len, const char *lit);
bool rf_header_name_valid(const uint8_t *p, size_t len);
bool rf_header_value_valid(const uint8_t *p, size_t len);
bool rf_parse_uint64_strict(const uint8_t *p, size_t len, uint64_t *out);
const char *rf_status_reason(unsigned status);

/* Job pool & job helpers (transport_jobs.c) */
bool rf_job_pool_start(rf_server *server, unsigned worker_count);
void rf_job_pool_stop(rf_server *server);
void rf_job_pool_destroy(rf_server *server);
rf_job *rf_job_create(rf_server *server, rf_conn *conn, int32_t stream_id,
                      rf_buf *method_buf, rf_buf *target_buf, rf_buf *body_buf,
                      rf_header_list *headers);
void rf_job_free_request_data(rf_job *job);
void rf_job_destroy(rf_job *job);
bool rf_job_pool_submit(rf_server *server, rf_job *job);
rf_job *rf_job_pool_drain_done(rf_server *server);

/* Connection I/O & lifecycle callbacks (transport.c) */
bool rf_conn_write_app(rf_conn *conn, const uint8_t *data, size_t len);
void rf_conn_flush_wire(rf_conn *conn);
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
bool rf_tls_conn_write(rf_conn *conn, const uint8_t *data, size_t len);
void rf_tls_conn_send_shutdown(rf_conn *conn);

/* HTTP/1.x engine (transport_h1.c) */
bool rf_h1_init(rf_conn *conn);
void rf_h1_cleanup(rf_conn *conn);
void rf_h1_on_data(rf_conn *conn, const uint8_t *data, size_t len);
void rf_h1_on_eof(rf_conn *conn);
void rf_h1_on_job_done(rf_conn *conn, rf_response *res);
void rf_h1_on_write_complete(rf_conn *conn);
void rf_h1_on_server_shutdown(rf_conn *conn);

/* HTTP/2 engine (transport_h2.c) */
bool rf_h2_init(rf_conn *conn);
void rf_h2_cleanup(rf_conn *conn);
void rf_h2_on_data(rf_conn *conn, const uint8_t *data, size_t len);
void rf_h2_on_job_done(rf_conn *conn, int32_t stream_id, rf_response *res);
void rf_h2_on_write_complete(rf_conn *conn);
void rf_h2_on_server_shutdown(rf_conn *conn);
void rf_h2_pump_send(rf_conn *conn);

#endif /* ROC_WEB_TRANSPORT_INTERNAL_H */
