#ifndef ROC_WEB_TRANSPORT_SCHEDULER_H
#define ROC_WEB_TRANSPORT_SCHEDULER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * C ABI for the Zig-owned deterministic admission and stream scheduler
 * implemented in native/scheduler.zig.
 *
 * Production C transport code (native/transport*.c) calls these exact
 * functions; the same compiled functions are exhaustively verified by
 * the 1,000-seed deterministic simulation in native/scheduler.zig.
 */

#define RF_SCHED_DROP_REASON_COUNT 11u
#define RF_SCHED_QUEUE_AGE_BUCKETS 10u
#define RF_SCHED_REQ_DURATION_BUCKETS 11u

/* Finite bounded drop reason enum (zero dynamic cardinality). */
typedef enum {
    RF_DROP_MAX_CONNECTIONS = 0,
    RF_DROP_MAX_JOBS = 1,
    RF_DROP_MAX_STREAMS = 2,
    RF_DROP_SHUTTING_DOWN = 3,
    RF_DROP_HEADER_TIMEOUT = 4,
    RF_DROP_BODY_TIMEOUT = 5,
    RF_DROP_IDLE_TIMEOUT = 6,
    RF_DROP_WRITE_TIMEOUT = 7,
    RF_DROP_BODY_TOO_LARGE = 8,
    RF_DROP_HEADER_TOO_LARGE = 9,
    RF_DROP_PRODUCER_ERROR = 10
} rf_sched_drop_reason;

/* Explicit finite stream scheduling states. */
typedef enum {
    RF_STREAM_INACTIVE = 0,
    RF_STREAM_IDLE = 1,
    RF_STREAM_QUEUED = 2,
    RF_STREAM_PULLING = 3,
    RF_STREAM_WAITING_TIMER = 4,
    RF_STREAM_WAITING_REV = 5,
    RF_STREAM_EOF = 6,
    RF_STREAM_CLOSED = 7
} rf_sched_stream_state;

/* Action returned to the C I/O shell after a pull worker completes. */
typedef enum {
    RF_PULL_ACT_DROP_LATE = 0,
    RF_PULL_ACT_EMIT_DATA = 1,
    RF_PULL_ACT_START_TIMER = 2,
    RF_PULL_ACT_START_REV_WAIT = 3,
    RF_PULL_ACT_REWAKE_NOW = 4,
    RF_PULL_ACT_EMIT_EOF = 5,
    RF_PULL_ACT_FAIL_ERROR = 6
} rf_sched_pull_action_kind;

typedef enum {
    RF_TIMER_ACT_IGNORE = 0,
    RF_TIMER_ACT_ENQUEUED = 1
} rf_sched_timer_action;

typedef struct {
    uint32_t max_connections;
    uint32_t max_jobs;
    uint32_t max_streams;
    uint32_t default_rev_hb_ms;
    uint32_t max_rev_hb_ms;
    uint8_t publish_global;
    uint8_t _pad[3];
} rf_sched_config;

typedef struct {
    uint32_t kind;     /* rf_sched_pull_action_kind */
    uint32_t timer_ms; /* non-zero for RF_PULL_ACT_START_TIMER / START_REV_WAIT */
} rf_sched_pull_action;

typedef struct {
    uint8_t cancel_timer;
    uint8_t had_inflight_pull;
    uint8_t _pad[2];
} rf_sched_close_result;

/* Intrusive per-stream scheduler node embedded in H1 conn and H2 stream. */
typedef struct rf_sched_stream {
    struct rf_sched_stream *prev;
    struct rf_sched_stream *next;
    void *ctx;
    uint64_t wake_epoch;
    uint64_t enqueue_ms;
    int32_t stream_id;
    uint32_t generation;
    uint8_t state;    /* rf_sched_stream_state */
    uint8_t admitted; /* 1 while counted in active_streams */
    uint8_t _pad[6];
} rf_sched_stream;

/* Bounded finite-enum transport metrics snapshot (all 64-bit, zero padding). */
typedef struct {
    uint64_t connections_active;
    uint64_t connections_high_water;
    uint64_t jobs_active;
    uint64_t jobs_high_water;
    uint64_t pull_jobs_active;
    uint64_t streams_active;
    uint64_t streams_high_water;
    uint64_t pull_queue_depth;
    uint64_t pull_queue_high_water;
    uint64_t rev_waiters_active;
    uint64_t rev_waiters_high_water;

    uint64_t connections_admitted_total;
    uint64_t handler_jobs_admitted_total;
    uint64_t pull_jobs_admitted_total;
    uint64_t streams_admitted_total;
    uint64_t streams_canceled_total;
    uint64_t rev_wakes_total;
    uint64_t rev_immediate_rewakes_total;
    uint64_t rev_heartbeats_total;
    uint64_t late_completions_total;

    uint64_t drops[RF_SCHED_DROP_REASON_COUNT];

    /* Non-cumulative per-bin counts: le ms bounds {0,1,5,10,25,50,100,500,1000,+Inf}. */
    uint64_t queue_age_buckets[RF_SCHED_QUEUE_AGE_BUCKETS];
    uint64_t queue_age_sum_ms;
    uint64_t queue_age_count;
    uint64_t queue_age_max_ms;

    /* Non-cumulative per-bin counts: le ms bounds {1,5,10,25,50,100,250,500,1000,5000,+Inf}. */
    uint64_t request_duration_buckets[RF_SCHED_REQ_DURATION_BUCKETS];
    uint64_t request_duration_sum_ms;
    uint64_t request_duration_count;
} rf_transport_metrics;

/* Scheduler state embedded inside rf_server (loop-thread owned). */
typedef struct {
    uint32_t max_connections;
    uint32_t max_jobs;
    uint32_t max_pull_jobs;
    uint32_t max_streams;
    uint32_t default_rev_hb_ms;
    uint32_t max_rev_hb_ms;

    uint32_t active_connections;
    uint32_t active_jobs;
    uint32_t active_handler_jobs;
    uint32_t active_pull_jobs;
    uint32_t active_streams;
    uint32_t queued_pulls;
    uint32_t active_timer_waiters;
    uint32_t active_rev_waiters;

    uint8_t shutting_down;
    uint8_t pool_stopped;
    uint8_t publish_global;
    uint8_t _pad[5];

    uint64_t pressure_window_peak;

    rf_sched_stream *rev_head;
    rf_sched_stream *rev_tail;
    rf_sched_stream *pull_ready_head;
    rf_sched_stream *pull_ready_tail;

    rf_transport_metrics metrics;
} rf_scheduler;

/*
 * Callback invoked by rf_sched_on_commit_wake for each woken revision waiter.
 * Return 1 to immediately enqueue the stream onto pull_ready, or 0 to leave it
 * idle (for example when closing or outbound-backpressured).
 */
typedef uint8_t (*rf_sched_wake_cb)(void *user_ctx, void *stream_ctx,
                                    int32_t stream_id, rf_sched_stream *stream);

/* Initialization & budget helpers */
void rf_sched_init(rf_scheduler *s, const rf_sched_config *cfg);
void rf_sched_deinit(rf_scheduler *s);
uint32_t rf_sched_worker_count(uint32_t max_jobs, uint32_t hw_parallelism);
uint32_t rf_sched_h2_max_concurrent_streams(const rf_scheduler *s);

/* Shutdown state */
void rf_sched_begin_shutdown(rf_scheduler *s);
void rf_sched_set_pool_stopped(rf_scheduler *s);
uint8_t rf_sched_can_complete_shutdown(const rf_scheduler *s, uint32_t open_wait_timers);

/* Connection admission & pressure-window peak sampling */
uint8_t rf_sched_admit_conn(rf_scheduler *s);
void rf_sched_release_conn(rf_scheduler *s);
uint64_t rf_sched_take_pressure_peak(rf_scheduler *s);

/* Handler job admission & completion */
uint8_t rf_sched_admit_handler_job(rf_scheduler *s);
void rf_sched_finish_handler_job(rf_scheduler *s, uint8_t late_canceled);

/* Stream admission, pull scheduling, revision wake, timer & close */
uint8_t rf_sched_stream_admit(rf_scheduler *s, rf_sched_stream *st,
                              void *ctx, int32_t stream_id);
uint8_t rf_sched_stream_request_pull(rf_scheduler *s, rf_sched_stream *st, uint64_t now_ms);
uint8_t rf_sched_pop_ready_pull(rf_scheduler *s, uint64_t now_ms, rf_sched_stream **out_stream);
uint8_t rf_sched_admit_pull_job(rf_scheduler *s, rf_sched_stream *st);
rf_sched_pull_action rf_sched_park_after_data(rf_scheduler *s, rf_sched_stream *st,
                                              uint64_t snap_epoch, uint32_t wait_ms,
                                              uint64_t cur_epoch, uint64_t now_ms);
rf_sched_pull_action rf_sched_stream_on_pull_result(rf_scheduler *s, rf_sched_stream *st,
                                                    uint32_t pull_result,
                                                    uint64_t snap_epoch,
                                                    uint32_t wait_ms,
                                                    uint64_t cur_epoch,
                                                    uint64_t now_ms);
void rf_sched_pull_complete_orphaned(rf_scheduler *s);
uint32_t rf_sched_stream_on_timer(rf_scheduler *s, rf_sched_stream *st, uint64_t now_ms);
uint32_t rf_sched_on_commit_wake(rf_scheduler *s, uint64_t cur_epoch, uint64_t now_ms,
                                 rf_sched_wake_cb wake_cb, void *user_ctx);
rf_sched_close_result rf_sched_stream_close(rf_scheduler *s, rf_sched_stream *st,
                                            uint8_t canceled);

/* Drop, duration & OpenMetrics formatting */
void rf_sched_record_drop(rf_scheduler *s, uint32_t reason);
void rf_sched_record_request_duration(rf_scheduler *s, uint64_t duration_ms);
void rf_sched_snapshot_metrics(const rf_scheduler *s, rf_transport_metrics *out);
size_t rf_sched_format_metrics(const rf_transport_metrics *m, char *buf, size_t cap,
                               uint8_t include_eof);

/* Thread-safe global metrics API for /metrics handlers (worker-thread safe). */
void rf_transport_metrics_snapshot(rf_transport_metrics *out);
size_t rf_transport_metrics_format(char *buf, size_t cap, uint8_t include_eof);

#ifdef __cplusplus
}
#endif

#endif
