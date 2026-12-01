#ifndef ROC_WEB_INBOUND_H
#define ROC_WEB_INBOUND_H

#include "rf.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Bounded direct incremental inbound request body streaming (ROC_WEB_STREAM_PATH).
 *
 * Unlike ordinary buffered routes (full body in RAM before handler) and disk-staged
 * routes (ROC_WEB_STAGE_PATH: streamed to disk before handler), an opt-in exact
 * ROC_WEB_STREAM_PATH dispatches the request handler immediately upon header completion
 * with an empty req->body and a private, request-scoped handle token in
 * RF_INBOUND_HANDLE_HEADER.
 *
 * Transport (event-loop thread) pushes arriving H1/H2 body bytes into a bounded
 * circular ring (4 x 64 KiB = 256 KiB), applying H1 read suspension / H2 receive
 * flow-control backpressure when full. The handler worker consumes chunks via
 * rf_inbound_effect("inbound.read_chunk", ...) as soon as the first byte arrives,
 * returning credit to the event loop via a coalesced wake callback.
 */

#define RF_INBOUND_HANDLE_HEADER "x-roc-web-inbound-handle"
#define RF_INBOUND_TOKEN_LEN 32u

#define RF_INBOUND_CHUNK_BYTES (64u * 1024u)
#define RF_INBOUND_RING_CHUNKS 4u
#define RF_INBOUND_RING_CAPACITY (RF_INBOUND_RING_CHUNKS * RF_INBOUND_CHUNK_BYTES)
#define RF_INBOUND_HIGH_WATER_BYTES (2u * RF_INBOUND_CHUNK_BYTES)
#define RF_INBOUND_LOW_WATER_BYTES (1u * RF_INBOUND_CHUNK_BYTES)

#define RF_INBOUND_DEFAULT_MAX_BODY_BYTES (64ULL * 1024ULL * 1024ULL)
#define RF_INBOUND_DEFAULT_MAX_STREAMS 16u
#define RF_INBOUND_DEFAULT_TIMEOUT_MS 30000u

typedef struct rf_inbound_manager rf_inbound_manager;
typedef struct rf_inbound_stream rf_inbound_stream;

typedef void (*rf_inbound_credit_cb)(void *wake_ctx);

typedef enum {
    RF_INBOUND_OK = 0,
    RF_INBOUND_ERR_INVALID = 1,
    RF_INBOUND_ERR_TOO_LARGE = 2,
    RF_INBOUND_ERR_LIMIT = 3,
    RF_INBOUND_ERR_NOT_FOUND = 4,
    RF_INBOUND_ERR_CANCELED = 5,
    RF_INBOUND_ERR_TIMEOUT = 6,
    RF_INBOUND_ERR_CLOSED = 7,
    RF_INBOUND_ERR_OOM = 8
} rf_inbound_status;

typedef struct {
    size_t active_streams;
    size_t active_rings;
    uint64_t buffered_bytes;
    uint64_t total_admitted;
    uint64_t total_completed;
    uint64_t total_canceled;
    uint64_t total_timed_out;
    uint64_t total_early_closed;
    uint64_t total_rejected;
    uint64_t total_bytes_in;
    uint64_t total_bytes_read;
} rf_inbound_stats;

/* Reserved header spoof protection (strip on ALL incoming H1/H2 requests). */
bool rf_inbound_is_reserved_header(rf_slice name);

/* Status mapping helpers. */
unsigned rf_inbound_http_status(rf_inbound_status status);
const char *rf_inbound_status_code(rf_inbound_status status);

/* Process-wide default manager configured once from ROC_WEB_STREAM_* env vars.
 * Returns NULL when ROC_WEB_STREAM_PATH is unset, empty, or invalid. */
rf_inbound_manager *rf_inbound_default_manager(void);

/* Route matching & configured bounds. */
bool rf_inbound_should_stream(const rf_inbound_manager *mgr, rf_slice method, rf_slice target);
uint64_t rf_inbound_max_body_bytes(const rf_inbound_manager *mgr);
size_t rf_inbound_max_streams(const rf_inbound_manager *mgr);
uint64_t rf_inbound_default_timeout_ms(const rf_inbound_manager *mgr);
bool rf_inbound_manager_stats(rf_inbound_manager *mgr, rf_inbound_stats *out);

/* Transport (event-loop) stream lifecycle. */
rf_inbound_status rf_inbound_stream_begin(rf_inbound_manager *mgr,
                                          int64_t declared_length,
                                          size_t transport_max_streams,
                                          uint64_t timeout_ms,
                                          rf_inbound_credit_cb wake_cb,
                                          void *wake_ctx,
                                          rf_inbound_stream **out_stream,
                                          char *err,
                                          size_t err_cap);

const char *rf_inbound_stream_token(const rf_inbound_stream *st);

/* Push arriving request body bytes from event loop into bounded ring. */
rf_inbound_status rf_inbound_push(rf_inbound_stream *st,
                                  const uint8_t *data,
                                  size_t len,
                                  bool *out_high_water);

/* Signal clean end-of-body from event loop (wakes pending reader with EOF). */
void rf_inbound_finish_eof(rf_inbound_stream *st);

/* Cancel stream on disconnect, RST_STREAM, body timeout, or shutdown (wakes pending reader). */
void rf_inbound_cancel(rf_inbound_stream *st, rf_inbound_status reason, const char *detail);

/* Detach transport reference (sets *slot = NULL; clears wake callback). */
void rf_inbound_transport_detach(rf_inbound_stream **slot);

/* Abort a newly-begun stream whose handler job could not be admitted (drops both refs). */
void rf_inbound_abort_unstarted(rf_inbound_stream **slot);

/* Release handler-side reference when rf_handler returns (revokes token & frees ring). */
void rf_inbound_handler_release(rf_inbound_stream *st);

/* Backpressure & flow-control credit queries (event-loop thread). */
bool rf_inbound_can_resume_read(rf_inbound_stream *st);
bool rf_inbound_is_high_water(rf_inbound_stream *st);
size_t rf_inbound_take_credit(rf_inbound_stream *st);
bool rf_inbound_is_reader_closed(rf_inbound_stream *st);

/*
 * Host effect entrypoint matching rf_effect() conventions:
 *   Operations: "inbound.read_chunk", "inbound.close", "inbound.stats"
 *   Returns malloc-owned JSON: {"ok":...} or {"error":"<code>: <detail>"}.
 */
char *rf_inbound_effect(const char *operation, const char *json);

#ifdef __cplusplus
}
#endif

#endif /* ROC_WEB_INBOUND_H */
