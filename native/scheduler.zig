//! Deterministic admission and stream scheduling policy for the native C
//! HTTP/1.1 + HTTP/2 transport (`native/transport*.c`), plus bounded
//! finite-enum OpenMetrics exposition and a 1,000-seed simulation suite.
//!
//! All libuv, llhttp, nghttp2, OpenSSL, and OS thread bindings remain in C.
//! Production C code invokes these exact exported functions; the seeded
//! simulation below drives the same compiled state machine across enqueue,
//! timer wait, revision wait + commit notification, lost-wake race, cancel,
//! close, late completion, and graceful shutdown drain.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const AtomicU64 = std.atomic.Value(u64);

fn trapPanic(_: []const u8, _: ?usize) noreturn {
    @trap();
}

pub const panic = if (builtin.is_test)
    std.debug.FullPanic(std.debug.defaultPanic)
else
    std.debug.FullPanic(trapPanic);

pub const DROP_REASON_COUNT: usize = 11;
pub const QUEUE_AGE_BUCKETS: usize = 10;
pub const REQ_DURATION_BUCKETS: usize = 11;

pub const DEFAULT_MAX_CONNECTIONS: u32 = 1024;
pub const DEFAULT_MAX_JOBS: u32 = 64;
pub const DEFAULT_REV_HB_MS: u32 = 30_000;
pub const MAX_REV_HB_MS: u32 = 300_000;

/// Matches `rf_pull_result` in `native/rf.h`.
pub const PullResult = enum(u32) {
    data = 0,
    wait = 1,
    end = 2,
    err = 3,
    wait_revision = 4,
};

/// Finite bounded drop reasons (zero dynamic label cardinality).
pub const DropReason = enum(u32) {
    max_connections = 0,
    max_jobs = 1,
    max_streams = 2,
    shutting_down = 3,
    header_timeout = 4,
    body_timeout = 5,
    idle_timeout = 6,
    write_timeout = 7,
    body_too_large = 8,
    header_too_large = 9,
    producer_error = 10,

    pub fn label(self: DropReason) []const u8 {
        return switch (self) {
            .max_connections => "max_connections",
            .max_jobs => "max_jobs",
            .max_streams => "max_streams",
            .shutting_down => "shutting_down",
            .header_timeout => "header_timeout",
            .body_timeout => "body_timeout",
            .idle_timeout => "idle_timeout",
            .write_timeout => "write_timeout",
            .body_too_large => "body_too_large",
            .header_too_large => "header_too_large",
            .producer_error => "producer_error",
        };
    }
};

pub const StreamState = enum(u8) {
    inactive = 0,
    idle = 1,
    queued = 2,
    pulling = 3,
    waiting_timer = 4,
    waiting_rev = 5,
    eof = 6,
    closed = 7,
};

pub const PullActionKind = enum(u32) {
    drop_late = 0,
    emit_data = 1,
    start_timer = 2,
    start_rev_wait = 3,
    rewake_now = 4,
    emit_eof = 5,
    fail_error = 6,
};

pub const TimerAction = enum(u32) {
    ignore = 0,
    enqueued = 1,
};

pub const QUEUE_AGE_BOUNDS_MS = [QUEUE_AGE_BUCKETS - 1]u64{
    0, 1, 5, 10, 25, 50, 100, 500, 1000,
};

pub const QUEUE_AGE_LABELS = [QUEUE_AGE_BUCKETS][]const u8{
    "0", "1", "5", "10", "25", "50", "100", "500", "1000", "+Inf",
};

pub const REQ_DURATION_BOUNDS_MS = [REQ_DURATION_BUCKETS - 1]u64{
    1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000,
};

pub const REQ_DURATION_LABELS = [REQ_DURATION_BUCKETS][]const u8{
    "1", "5", "10", "25", "50", "100", "250", "500", "1000", "5000", "+Inf",
};

pub const Config = extern struct {
    max_connections: u32,
    max_jobs: u32,
    max_streams: u32,
    default_rev_hb_ms: u32,
    max_rev_hb_ms: u32,
    publish_global: u8,
    _pad: [3]u8 = .{ 0, 0, 0 },
};

pub const PullAction = extern struct {
    kind: u32,
    timer_ms: u32,
};

pub const CloseResult = extern struct {
    cancel_timer: u8,
    had_inflight_pull: u8,
    _pad: [2]u8 = .{ 0, 0 },
};

pub const Stream = extern struct {
    prev: ?*Stream,
    next: ?*Stream,
    ctx: ?*anyopaque,
    wake_epoch: u64,
    enqueue_ms: u64,
    stream_id: i32,
    generation: u32,
    state: u8,
    admitted: u8,
    _pad: [6]u8 = .{ 0, 0, 0, 0, 0, 0 },

    fn getState(self: *const Stream) StreamState {
        return @fromBackingInt(@intCast(self.state));
    }

    fn setState(self: *Stream, st: StreamState) void {
        self.state = @backingInt(st);
    }
};

pub const Metrics = extern struct {
    connections_active: u64 = 0,
    connections_high_water: u64 = 0,
    jobs_active: u64 = 0,
    jobs_high_water: u64 = 0,
    pull_jobs_active: u64 = 0,
    streams_active: u64 = 0,
    streams_high_water: u64 = 0,
    pull_queue_depth: u64 = 0,
    pull_queue_high_water: u64 = 0,
    rev_waiters_active: u64 = 0,
    rev_waiters_high_water: u64 = 0,

    connections_admitted_total: u64 = 0,
    handler_jobs_admitted_total: u64 = 0,
    pull_jobs_admitted_total: u64 = 0,
    streams_admitted_total: u64 = 0,
    streams_canceled_total: u64 = 0,
    rev_wakes_total: u64 = 0,
    rev_immediate_rewakes_total: u64 = 0,
    rev_heartbeats_total: u64 = 0,
    late_completions_total: u64 = 0,

    drops: [DROP_REASON_COUNT]u64 = @splat(0),

    queue_age_buckets: [QUEUE_AGE_BUCKETS]u64 = @splat(0),
    queue_age_sum_ms: u64 = 0,
    queue_age_count: u64 = 0,
    queue_age_max_ms: u64 = 0,

    request_duration_buckets: [REQ_DURATION_BUCKETS]u64 = @splat(0),
    request_duration_sum_ms: u64 = 0,
    request_duration_count: u64 = 0,
};

pub const Scheduler = extern struct {
    max_connections: u32,
    max_jobs: u32,
    max_pull_jobs: u32,
    max_streams: u32,
    default_rev_hb_ms: u32,
    max_rev_hb_ms: u32,

    active_connections: u32,
    active_jobs: u32,
    active_handler_jobs: u32,
    active_pull_jobs: u32,
    active_streams: u32,
    queued_pulls: u32,
    active_timer_waiters: u32,
    active_rev_waiters: u32,

    shutting_down: u8,
    pool_stopped: u8,
    publish_global: u8,
    _pad: [5]u8 = .{ 0, 0, 0, 0, 0 },

    pressure_window_peak: u64,

    rev_head: ?*Stream,
    rev_tail: ?*Stream,
    pull_ready_head: ?*Stream,
    pull_ready_tail: ?*Stream,

    metrics: Metrics,
};

pub const WakeCallback = ?*const fn (
    user_ctx: ?*anyopaque,
    stream_ctx: ?*anyopaque,
    stream_id: i32,
    stream: *Stream,
) callconv(.c) u8;

comptime {
    assert(@sizeOf(Config) == 24);
    assert(@sizeOf(PullAction) == 8);
    assert(@sizeOf(CloseResult) == 4);
    assert(@sizeOf(Metrics) == (20 + DROP_REASON_COUNT + QUEUE_AGE_BUCKETS + 3 + REQ_DURATION_BUCKETS + 2) * 8);
    assert(@sizeOf(DropReason) == 4);
    assert(@typeInfo(DropReason).@"enum".field_names.len == DROP_REASON_COUNT);
}

// ---- Lock-free atomic metrics mirror for thread-safe /metrics reads ----

const METRICS_U64_COUNT = @sizeOf(Metrics) / @sizeOf(u64);

const AtomicMetricsStore = struct {
    words: [METRICS_U64_COUNT]AtomicU64 = @splat(AtomicU64.init(0)),

    fn reset(self: *AtomicMetricsStore) void {
        for (&self.words) |*w| {
            w.store(0, .monotonic);
        }
    }

    fn publishFrom(self: *AtomicMetricsStore, m: *const Metrics) void {
        const src: *const [METRICS_U64_COUNT]u64 = @ptrCast(m);
        for (src, &self.words) |val, *dst| {
            dst.store(val, .monotonic);
        }
    }

    fn snapshotInto(self: *const AtomicMetricsStore, out: *Metrics) void {
        const dst: *[METRICS_U64_COUNT]u64 = @ptrCast(out);
        for (&self.words, dst) |*src, *d| {
            d.* = src.load(.monotonic);
        }
    }
};

var g_metrics: AtomicMetricsStore = .{};

inline fn syncGlobal(s: *const Scheduler) void {
    if (s.publish_global != 0) {
        g_metrics.publishFrom(&s.metrics);
    }
}

inline fn syncGlobalWord(s: *const Scheduler, comptime field: []const u8, val: u64) void {
    if (s.publish_global != 0) {
        const idx = @offsetOf(Metrics, field) / @sizeOf(u64);
        g_metrics.words[idx].store(val, .monotonic);
    }
}

inline fn syncGlobalArrayWord(s: *const Scheduler, comptime field: []const u8, elem: usize, val: u64) void {
    if (s.publish_global != 0) {
        const idx = (@offsetOf(Metrics, field) / @sizeOf(u64)) + elem;
        g_metrics.words[idx].store(val, .monotonic);
    }
}

// ---- Internal intrusive list & histogram helpers ----

fn computeMaxPullJobs(max_jobs: u32) u32 {
    if (max_jobs <= 1) return 1;
    if (max_jobs <= 4) return max_jobs - 1;
    return max_jobs - (max_jobs / 4);
}

fn bucketIndex(comptime N: usize, bounds: *const [N - 1]u64, val: u64) usize {
    for (bounds, 0..) |b, i| {
        if (val <= b) return i;
    }
    return N - 1;
}

fn revListPush(s: *Scheduler, st: *Stream, snap_epoch: u64) void {
    assert(st.prev == null and st.next == null);
    st.wake_epoch = snap_epoch;
    st.prev = s.rev_tail;
    st.next = null;
    if (s.rev_tail) |tail| {
        tail.next = st;
    } else {
        s.rev_head = st;
    }
    s.rev_tail = st;
    st.setState(.waiting_rev);
    s.active_rev_waiters += 1;
    s.metrics.rev_waiters_active = s.active_rev_waiters;
    syncGlobalWord(s, "rev_waiters_active", s.metrics.rev_waiters_active);
    if (s.active_rev_waiters > s.metrics.rev_waiters_high_water) {
        s.metrics.rev_waiters_high_water = s.active_rev_waiters;
        syncGlobalWord(s, "rev_waiters_high_water", s.metrics.rev_waiters_high_water);
    }
}

fn revListUnlink(s: *Scheduler, st: *Stream) void {
    assert(st.getState() == .waiting_rev);
    if (st.prev) |p| {
        p.next = st.next;
    } else {
        s.rev_head = st.next;
    }
    if (st.next) |n| {
        n.prev = st.prev;
    } else {
        s.rev_tail = st.prev;
    }
    st.prev = null;
    st.next = null;
    assert(s.active_rev_waiters > 0);
    s.active_rev_waiters -= 1;
    s.metrics.rev_waiters_active = s.active_rev_waiters;
    syncGlobalWord(s, "rev_waiters_active", s.metrics.rev_waiters_active);
}

fn pullQueuePush(s: *Scheduler, st: *Stream, now_ms: u64) void {
    assert(st.prev == null and st.next == null);
    st.enqueue_ms = now_ms;
    st.prev = s.pull_ready_tail;
    st.next = null;
    if (s.pull_ready_tail) |tail| {
        tail.next = st;
    } else {
        s.pull_ready_head = st;
    }
    s.pull_ready_tail = st;
    st.setState(.queued);
    s.queued_pulls += 1;
    s.metrics.pull_queue_depth = s.queued_pulls;
    syncGlobalWord(s, "pull_queue_depth", s.metrics.pull_queue_depth);
    if (s.queued_pulls > s.metrics.pull_queue_high_water) {
        s.metrics.pull_queue_high_water = s.queued_pulls;
        syncGlobalWord(s, "pull_queue_high_water", s.metrics.pull_queue_high_water);
    }
}

fn pullQueueUnlink(s: *Scheduler, st: *Stream) void {
    assert(st.getState() == .queued);
    if (st.prev) |p| {
        p.next = st.next;
    } else {
        s.pull_ready_head = st.next;
    }
    if (st.next) |n| {
        n.prev = st.prev;
    } else {
        s.pull_ready_tail = st.prev;
    }
    st.prev = null;
    st.next = null;
    assert(s.queued_pulls > 0);
    s.queued_pulls -= 1;
    s.metrics.pull_queue_depth = s.queued_pulls;
    syncGlobalWord(s, "pull_queue_depth", s.metrics.pull_queue_depth);
}

fn recordQueueAge(s: *Scheduler, age_ms: u64) void {
    const idx = bucketIndex(QUEUE_AGE_BUCKETS, &QUEUE_AGE_BOUNDS_MS, age_ms);
    s.metrics.queue_age_buckets[idx] += 1;
    s.metrics.queue_age_sum_ms +|= age_ms;
    s.metrics.queue_age_count += 1;
    syncGlobalArrayWord(s, "queue_age_buckets", idx, s.metrics.queue_age_buckets[idx]);
    syncGlobalWord(s, "queue_age_sum_ms", s.metrics.queue_age_sum_ms);
    syncGlobalWord(s, "queue_age_count", s.metrics.queue_age_count);
    if (age_ms > s.metrics.queue_age_max_ms) {
        s.metrics.queue_age_max_ms = age_ms;
        syncGlobalWord(s, "queue_age_max_ms", s.metrics.queue_age_max_ms);
    }
}

fn recordDropInternal(s: *Scheduler, reason: DropReason) void {
    const idx = @backingInt(reason);
    s.metrics.drops[idx] += 1;
    syncGlobalArrayWord(s, "drops", idx, s.metrics.drops[idx]);
}

// ---- Exported C ABI Functions ----

pub export fn rf_sched_init(s: *Scheduler, cfg_opt: ?*const Config) callconv(.c) void {
    const cfg: Config = if (cfg_opt) |c| c.* else .{
        .max_connections = 0,
        .max_jobs = 0,
        .max_streams = 0,
        .default_rev_hb_ms = 0,
        .max_rev_hb_ms = 0,
        .publish_global = 0,
    };

    const max_conns: u32 = if (cfg.max_connections > 0) cfg.max_connections else DEFAULT_MAX_CONNECTIONS;
    const max_jobs: u32 = if (cfg.max_jobs > 0) cfg.max_jobs else DEFAULT_MAX_JOBS;
    const default_streams: u32 = if (max_conns >= 64) max_conns else max_conns *| 4;
    const max_streams: u32 = if (cfg.max_streams > 0) cfg.max_streams else default_streams;
    const max_hb: u32 = if (cfg.max_rev_hb_ms > 0) cfg.max_rev_hb_ms else MAX_REV_HB_MS;
    const def_hb_raw: u32 = if (cfg.default_rev_hb_ms > 0) cfg.default_rev_hb_ms else DEFAULT_REV_HB_MS;
    const def_hb: u32 = @min(def_hb_raw, max_hb);

    s.* = .{
        .max_connections = max_conns,
        .max_jobs = max_jobs,
        .max_pull_jobs = computeMaxPullJobs(max_jobs),
        .max_streams = max_streams,
        .default_rev_hb_ms = def_hb,
        .max_rev_hb_ms = max_hb,

        .active_connections = 0,
        .active_jobs = 0,
        .active_handler_jobs = 0,
        .active_pull_jobs = 0,
        .active_streams = 0,
        .queued_pulls = 0,
        .active_timer_waiters = 0,
        .active_rev_waiters = 0,

        .shutting_down = 0,
        .pool_stopped = 0,
        .publish_global = if (cfg.publish_global != 0) 1 else 0,

        .pressure_window_peak = 0,

        .rev_head = null,
        .rev_tail = null,
        .pull_ready_head = null,
        .pull_ready_tail = null,

        .metrics = .{},
    };

    if (s.publish_global != 0) {
        g_metrics.reset();
    }
}

pub export fn rf_sched_deinit(s: *Scheduler) callconv(.c) void {
    s.metrics.connections_active = 0;
    s.metrics.jobs_active = 0;
    s.metrics.pull_jobs_active = 0;
    s.metrics.streams_active = 0;
    s.metrics.pull_queue_depth = 0;
    s.metrics.rev_waiters_active = 0;
    syncGlobal(s);
}

pub export fn rf_sched_worker_count(max_jobs: u32, hw_parallelism: u32) callconv(.c) u32 {
    var workers: u32 = hw_parallelism;
    // A handler can wait on a durable write or outbound I/O while reads continue.
    if (workers < 8) workers = 8;
    if (workers > 16) workers = 16;
    if (max_jobs > 0 and workers > max_jobs) workers = max_jobs;
    if (workers == 0) workers = 1;
    return workers;
}

pub export fn rf_sched_h2_max_concurrent_streams(s: *const Scheduler) callconv(.c) u32 {
    var max_streams: u32 = s.max_jobs *| 2;
    if (max_streams < 16) max_streams = 16;
    if (max_streams > 128) max_streams = 128;
    if (s.max_streams > 0 and max_streams > s.max_streams) {
        max_streams = s.max_streams;
    }
    if (max_streams == 0) max_streams = 1;
    return max_streams;
}

pub export fn rf_sched_begin_shutdown(s: *Scheduler) callconv(.c) void {
    s.shutting_down = 1;
}

pub export fn rf_sched_set_pool_stopped(s: *Scheduler) callconv(.c) void {
    s.pool_stopped = 1;
}

pub export fn rf_sched_can_complete_shutdown(s: *const Scheduler, open_wait_timers: u32) callconv(.c) u8 {
    if (s.shutting_down == 0) return 0;
    if (s.active_connections > 0 or s.active_jobs > 0 or open_wait_timers > 0) return 0;
    return 1;
}

pub export fn rf_sched_admit_conn(s: *Scheduler) callconv(.c) u8 {
    if (s.shutting_down != 0) {
        recordDropInternal(s, .shutting_down);
        return 0;
    }
    if (s.active_connections >= s.max_connections) {
        recordDropInternal(s, .max_connections);
        return 0;
    }
    s.active_connections += 1;
    s.metrics.connections_active = s.active_connections;
    s.metrics.connections_admitted_total += 1;
    syncGlobalWord(s, "connections_active", s.metrics.connections_active);
    syncGlobalWord(s, "connections_admitted_total", s.metrics.connections_admitted_total);
    if (s.active_connections > s.metrics.connections_high_water) {
        s.metrics.connections_high_water = s.active_connections;
        syncGlobalWord(s, "connections_high_water", s.metrics.connections_high_water);
    }
    const active_total: u64 = @as(u64, s.active_connections) + @as(u64, s.active_streams);
    if (active_total > s.pressure_window_peak) {
        s.pressure_window_peak = active_total;
    }
    return 1;
}

pub export fn rf_sched_release_conn(s: *Scheduler) callconv(.c) void {
    if (s.active_connections > 0) {
        s.active_connections -= 1;
    }
    s.metrics.connections_active = s.active_connections;
    syncGlobalWord(s, "connections_active", s.metrics.connections_active);
}

pub export fn rf_sched_admit_handler_job(s: *Scheduler) callconv(.c) u8 {
    if (s.shutting_down != 0) {
        recordDropInternal(s, .shutting_down);
        return 0;
    }
    if (s.active_jobs >= s.max_jobs) {
        recordDropInternal(s, .max_jobs);
        return 0;
    }
    s.active_jobs += 1;
    s.active_handler_jobs += 1;
    s.metrics.jobs_active = s.active_jobs;
    s.metrics.handler_jobs_admitted_total += 1;
    syncGlobalWord(s, "jobs_active", s.metrics.jobs_active);
    syncGlobalWord(s, "handler_jobs_admitted_total", s.metrics.handler_jobs_admitted_total);
    if (s.active_jobs > s.metrics.jobs_high_water) {
        s.metrics.jobs_high_water = s.active_jobs;
        syncGlobalWord(s, "jobs_high_water", s.metrics.jobs_high_water);
    }
    return 1;
}

pub export fn rf_sched_finish_handler_job(s: *Scheduler, late_canceled: u8) callconv(.c) void {
    if (s.active_jobs > 0) {
        s.active_jobs -= 1;
    }
    if (s.active_handler_jobs > 0) {
        s.active_handler_jobs -= 1;
    }
    s.metrics.jobs_active = s.active_jobs;
    syncGlobalWord(s, "jobs_active", s.metrics.jobs_active);
    if (late_canceled != 0) {
        s.metrics.late_completions_total += 1;
        syncGlobalWord(s, "late_completions_total", s.metrics.late_completions_total);
    }
}

pub export fn rf_sched_stream_admit(
    s: *Scheduler,
    st: *Stream,
    ctx: ?*anyopaque,
    stream_id: i32,
) callconv(.c) u8 {
    if (st.admitted != 0) {
        return 0;
    }
    if (s.active_streams >= s.max_streams) {
        recordDropInternal(s, .max_streams);
        return 0;
    }
    assert(st.prev == null and st.next == null);
    st.prev = null;
    st.next = null;
    st.ctx = ctx;
    st.wake_epoch = 0;
    st.enqueue_ms = 0;
    st.stream_id = stream_id;
    st.generation +%= 1;
    st.admitted = 1;
    st.setState(.idle);

    s.active_streams += 1;
    s.metrics.streams_active = s.active_streams;
    s.metrics.streams_admitted_total += 1;
    syncGlobalWord(s, "streams_active", s.metrics.streams_active);
    syncGlobalWord(s, "streams_admitted_total", s.metrics.streams_admitted_total);
    if (s.active_streams > s.metrics.streams_high_water) {
        s.metrics.streams_high_water = s.active_streams;
        syncGlobalWord(s, "streams_high_water", s.metrics.streams_high_water);
    }
    const active_total: u64 = @as(u64, s.active_connections) + @as(u64, s.active_streams);
    if (active_total > s.pressure_window_peak) {
        s.pressure_window_peak = active_total;
    }
    return 1;
}

pub export fn rf_sched_take_pressure_peak(s: *Scheduler) callconv(.c) u64 {
    const cur: u64 = @as(u64, s.active_connections) + @as(u64, s.active_streams);
    const peak: u64 = @max(s.pressure_window_peak, cur);
    s.pressure_window_peak = cur;
    return peak;
}

pub export fn rf_sched_stream_request_pull(s: *Scheduler, st: *Stream, now_ms: u64) callconv(.c) u8 {
    if (s.pool_stopped != 0 or st.admitted == 0) {
        return 0;
    }
    if (st.getState() != .idle) {
        return 0;
    }
    pullQueuePush(s, st, now_ms);
    return 1;
}

pub export fn rf_sched_pop_ready_pull(
    s: *Scheduler,
    now_ms: u64,
    out_stream: *?*Stream,
) callconv(.c) u8 {
    out_stream.* = null;
    if (s.pool_stopped != 0) return 0;
    if (s.active_jobs >= s.max_jobs) return 0;
    if (s.active_pull_jobs >= s.max_pull_jobs) return 0;
    const head = s.pull_ready_head orelse return 0;

    pullQueueUnlink(s, head);
    const age_ms: u64 = if (now_ms >= head.enqueue_ms) now_ms - head.enqueue_ms else 0;
    recordQueueAge(s, age_ms);
    head.setState(.idle);
    out_stream.* = head;
    return 1;
}

pub export fn rf_sched_admit_pull_job(s: *Scheduler, st: *Stream) callconv(.c) u8 {
    if (s.pool_stopped != 0 or st.admitted == 0) return 0;
    if (st.getState() != .idle) return 0;
    if (s.active_jobs >= s.max_jobs or s.active_pull_jobs >= s.max_pull_jobs) return 0;

    st.setState(.pulling);
    s.active_jobs += 1;
    s.active_pull_jobs += 1;
    s.metrics.jobs_active = s.active_jobs;
    s.metrics.pull_jobs_active = s.active_pull_jobs;
    s.metrics.pull_jobs_admitted_total += 1;
    syncGlobalWord(s, "jobs_active", s.metrics.jobs_active);
    syncGlobalWord(s, "pull_jobs_active", s.metrics.pull_jobs_active);
    syncGlobalWord(s, "pull_jobs_admitted_total", s.metrics.pull_jobs_admitted_total);
    if (s.active_jobs > s.metrics.jobs_high_water) {
        s.metrics.jobs_high_water = s.active_jobs;
        syncGlobalWord(s, "jobs_high_water", s.metrics.jobs_high_water);
    }
    return 1;
}

fn releasePullJobSlot(s: *Scheduler) void {
    if (s.active_jobs > 0) {
        s.active_jobs -= 1;
    }
    if (s.active_pull_jobs > 0) {
        s.active_pull_jobs -= 1;
    }
    s.metrics.jobs_active = s.active_jobs;
    s.metrics.pull_jobs_active = s.active_pull_jobs;
    syncGlobalWord(s, "jobs_active", s.metrics.jobs_active);
    syncGlobalWord(s, "pull_jobs_active", s.metrics.pull_jobs_active);
}

pub export fn rf_sched_pull_complete_orphaned(s: *Scheduler) callconv(.c) void {
    releasePullJobSlot(s);
    s.metrics.late_completions_total += 1;
    syncGlobalWord(s, "late_completions_total", s.metrics.late_completions_total);
}

// The regular wait arrives as a worker completion. A wait already attached to
// the last event bytes arrives on the event loop after output backpressure clears.
fn parkRevision(s: *Scheduler, st: *Stream, snap_epoch: u64, wait_ms: u32, cur_epoch: u64, now_ms: u64) PullAction {
    if (cur_epoch != snap_epoch) {
        s.metrics.rev_immediate_rewakes_total += 1;
        syncGlobalWord(s, "rev_immediate_rewakes_total", s.metrics.rev_immediate_rewakes_total);
        if (s.pool_stopped == 0) {
            pullQueuePush(s, st, now_ms);
        } else {
            st.setState(.idle);
        }
        return .{ .kind = @backingInt(PullActionKind.rewake_now), .timer_ms = 0 };
    }
    revListPush(s, st, snap_epoch);
    var hb: u32 = if (wait_ms > 0) wait_ms else s.default_rev_hb_ms;
    if (hb > s.max_rev_hb_ms) hb = s.max_rev_hb_ms;
    if (hb == 0) hb = 1;
    return .{ .kind = @backingInt(PullActionKind.start_rev_wait), .timer_ms = hb };
}

pub export fn rf_sched_park_after_data(s: *Scheduler, st: *Stream, snap_epoch: u64, wait_ms: u32, cur_epoch: u64, now_ms: u64) callconv(.c) PullAction {
    assert(st.admitted != 0 and st.getState() == .idle);
    return parkRevision(s, st, snap_epoch, wait_ms, cur_epoch, now_ms);
}

pub export fn rf_sched_stream_on_pull_result(
    s: *Scheduler,
    st: *Stream,
    pull_result: u32,
    snap_epoch: u64,
    wait_ms: u32,
    cur_epoch: u64,
    now_ms: u64,
) callconv(.c) PullAction {
    releasePullJobSlot(s);

    if (st.admitted == 0 or st.getState() != .pulling) {
        s.metrics.late_completions_total += 1;
        syncGlobalWord(s, "late_completions_total", s.metrics.late_completions_total);
        return .{ .kind = @backingInt(PullActionKind.drop_late), .timer_ms = 0 };
    }

    const res: PullResult = std.enums.fromInt(PullResult, pull_result) orelse .err;
    switch (res) {
        .data => {
            st.setState(.idle);
            return .{ .kind = @backingInt(PullActionKind.emit_data), .timer_ms = 0 };
        },
        .wait => {
            const delay: u32 = if (wait_ms > 0) wait_ms else 1;
            st.setState(.waiting_timer);
            s.active_timer_waiters += 1;
            return .{ .kind = @backingInt(PullActionKind.start_timer), .timer_ms = delay };
        },
        .wait_revision => return parkRevision(s, st, snap_epoch, wait_ms, cur_epoch, now_ms),
        .end => {
            st.setState(.eof);
            return .{ .kind = @backingInt(PullActionKind.emit_eof), .timer_ms = 0 };
        },
        .err => {
            st.setState(.idle);
            recordDropInternal(s, .producer_error);
            return .{ .kind = @backingInt(PullActionKind.fail_error), .timer_ms = 0 };
        },
    }
}

pub export fn rf_sched_stream_on_timer(s: *Scheduler, st: *Stream, now_ms: u64) callconv(.c) u32 {
    if (st.admitted == 0) {
        return @backingInt(TimerAction.ignore);
    }
    switch (st.getState()) {
        .waiting_timer => {
            assert(s.active_timer_waiters > 0);
            s.active_timer_waiters -= 1;
            if (s.pool_stopped != 0) {
                st.setState(.idle);
                return @backingInt(TimerAction.ignore);
            }
            pullQueuePush(s, st, now_ms);
            return @backingInt(TimerAction.enqueued);
        },
        .waiting_rev => {
            revListUnlink(s, st);
            s.metrics.rev_heartbeats_total += 1;
            syncGlobalWord(s, "rev_heartbeats_total", s.metrics.rev_heartbeats_total);
            if (s.pool_stopped != 0) {
                st.setState(.idle);
                return @backingInt(TimerAction.ignore);
            }
            pullQueuePush(s, st, now_ms);
            return @backingInt(TimerAction.enqueued);
        },
        else => return @backingInt(TimerAction.ignore),
    }
}

pub export fn rf_sched_on_commit_wake(
    s: *Scheduler,
    cur_epoch: u64,
    now_ms: u64,
    wake_cb: WakeCallback,
    user_ctx: ?*anyopaque,
) callconv(.c) u32 {
    var woken: u32 = 0;
    var cur = s.rev_head;
    while (cur) |w| {
        const next = w.next;
        if (w.wake_epoch != cur_epoch) {
            revListUnlink(s, w);
            w.setState(.idle);
            woken += 1;
            s.metrics.rev_wakes_total += 1;

            var should_enqueue: bool = true;
            if (wake_cb) |cb| {
                should_enqueue = (cb(user_ctx, w.ctx, w.stream_id, w) != 0);
            }
            // Callback might have closed the stream; re-check admitted & idle state.
            if (should_enqueue and s.pool_stopped == 0 and w.admitted != 0 and w.getState() == .idle) {
                pullQueuePush(s, w, now_ms);
            }
        }
        cur = next;
    }
    if (woken > 0) {
        syncGlobalWord(s, "rev_wakes_total", s.metrics.rev_wakes_total);
    }
    return woken;
}

pub export fn rf_sched_stream_close(
    s: *Scheduler,
    st: *Stream,
    canceled: u8,
) callconv(.c) CloseResult {
    if (st.admitted == 0) {
        return .{ .cancel_timer = 0, .had_inflight_pull = 0 };
    }

    var res: CloseResult = .{ .cancel_timer = 0, .had_inflight_pull = 0 };
    switch (st.getState()) {
        .queued => {
            pullQueueUnlink(s, st);
        },
        .waiting_timer => {
            assert(s.active_timer_waiters > 0);
            s.active_timer_waiters -= 1;
            res.cancel_timer = 1;
        },
        .waiting_rev => {
            revListUnlink(s, st);
            res.cancel_timer = 1;
        },
        .pulling => {
            res.had_inflight_pull = 1;
        },
        .idle, .eof, .inactive, .closed => {},
    }

    st.admitted = 0;
    st.ctx = null;
    st.setState(.closed);

    assert(s.active_streams > 0);
    s.active_streams -= 1;
    s.metrics.streams_active = s.active_streams;
    syncGlobalWord(s, "streams_active", s.metrics.streams_active);

    if (canceled != 0) {
        s.metrics.streams_canceled_total += 1;
        syncGlobalWord(s, "streams_canceled_total", s.metrics.streams_canceled_total);
    }
    return res;
}

pub export fn rf_sched_record_drop(s: *Scheduler, reason: u32) callconv(.c) void {
    const r = std.enums.fromInt(DropReason, reason) orelse return;
    recordDropInternal(s, r);
}

pub export fn rf_sched_record_request_duration(s: *Scheduler, duration_ms: u64) callconv(.c) void {
    const idx = bucketIndex(REQ_DURATION_BUCKETS, &REQ_DURATION_BOUNDS_MS, duration_ms);
    s.metrics.request_duration_buckets[idx] += 1;
    s.metrics.request_duration_sum_ms +|= duration_ms;
    s.metrics.request_duration_count += 1;
    syncGlobalArrayWord(s, "request_duration_buckets", idx, s.metrics.request_duration_buckets[idx]);
    syncGlobalWord(s, "request_duration_sum_ms", s.metrics.request_duration_sum_ms);
    syncGlobalWord(s, "request_duration_count", s.metrics.request_duration_count);
}

pub export fn rf_sched_snapshot_metrics(s: *const Scheduler, out: *Metrics) callconv(.c) void {
    out.* = s.metrics;
}

pub export fn rf_transport_metrics_snapshot(out: *Metrics) callconv(.c) void {
    g_metrics.snapshotInto(out);
}

// ---- Bounded OpenMetrics 1.0.0 Formatter ----

const FormatBuf = struct {
    buf: ?[*]u8,
    cap: usize,
    pos: usize = 0,

    fn writeBytes(self: *FormatBuf, bytes: []const u8) void {
        if (self.buf) |b| {
            if (self.cap > 1 and self.pos < self.cap - 1) {
                const avail = (self.cap - 1) - self.pos;
                const to_copy = @min(avail, bytes.len);
                @memcpy(b[self.pos .. self.pos + to_copy], bytes[0..to_copy]);
            }
        }
        self.pos += bytes.len;
    }

    fn writeU64(self: *FormatBuf, v_in: u64) void {
        var tmp: [20]u8 = undefined;
        var v = v_in;
        var i: usize = tmp.len;
        if (v == 0) {
            self.writeBytes("0");
            return;
        }
        while (v > 0) {
            i -= 1;
            tmp[i] = @intCast('0' + (v % 10));
            v /= 10;
        }
        self.writeBytes(tmp[i..]);
    }

    fn writeGauge(self: *FormatBuf, name: []const u8, val: u64) void {
        self.writeBytes("# TYPE ");
        self.writeBytes(name);
        self.writeBytes(" gauge\n");
        self.writeBytes(name);
        self.writeBytes(" ");
        self.writeU64(val);
        self.writeBytes("\n");
    }

    fn writeCounter(self: *FormatBuf, family: []const u8, val: u64) void {
        self.writeBytes("# TYPE ");
        self.writeBytes(family);
        self.writeBytes(" counter\n");
        self.writeBytes(family);
        self.writeBytes("_total ");
        self.writeU64(val);
        self.writeBytes("\n");
    }

    fn finish(self: *FormatBuf) usize {
        if (self.buf) |b| {
            if (self.cap > 0) {
                const nul_idx = @min(self.pos, self.cap - 1);
                b[nul_idx] = 0;
            }
        }
        return self.pos;
    }
};

pub export fn rf_sched_format_metrics(
    m: *const Metrics,
    buf: ?[*]u8,
    cap: usize,
    include_eof: u8,
) callconv(.c) usize {
    var w: FormatBuf = .{ .buf = buf, .cap = cap };

    // Active gauges & high-water marks
    w.writeGauge("roc_web_transport_connections_active", m.connections_active);
    w.writeGauge("roc_web_transport_connections_high_water", m.connections_high_water);
    w.writeGauge("roc_web_transport_jobs_active", m.jobs_active);
    w.writeGauge("roc_web_transport_jobs_high_water", m.jobs_high_water);
    w.writeGauge("roc_web_transport_pull_jobs_active", m.pull_jobs_active);
    w.writeGauge("roc_web_transport_streams_active", m.streams_active);
    w.writeGauge("roc_web_transport_streams_high_water", m.streams_high_water);
    w.writeGauge("roc_web_transport_pull_queue_depth", m.pull_queue_depth);
    w.writeGauge("roc_web_transport_pull_queue_high_water", m.pull_queue_high_water);
    w.writeGauge("roc_web_transport_revision_waiters_active", m.rev_waiters_active);
    w.writeGauge("roc_web_transport_revision_waiters_high_water", m.rev_waiters_high_water);
    w.writeGauge("roc_web_transport_pull_queue_age_max_milliseconds", m.queue_age_max_ms);

    // Lifecycle counters
    w.writeCounter("roc_web_transport_connections_admitted", m.connections_admitted_total);
    w.writeCounter("roc_web_transport_handler_jobs_admitted", m.handler_jobs_admitted_total);
    w.writeCounter("roc_web_transport_pull_jobs_admitted", m.pull_jobs_admitted_total);
    w.writeCounter("roc_web_transport_streams_admitted", m.streams_admitted_total);
    w.writeCounter("roc_web_transport_streams_canceled", m.streams_canceled_total);
    w.writeCounter("roc_web_transport_revision_wakes", m.rev_wakes_total);
    w.writeCounter("roc_web_transport_revision_immediate_rewakes", m.rev_immediate_rewakes_total);
    w.writeCounter("roc_web_transport_revision_heartbeats", m.rev_heartbeats_total);
    w.writeCounter("roc_web_transport_late_completions", m.late_completions_total);

    // Finite-enum drops
    w.writeBytes("# TYPE roc_web_transport_drops counter\n");
    inline for (@typeInfo(DropReason).@"enum".field_values) |v| {
        const reason: DropReason = @fromBackingInt(@intCast(v));
        w.writeBytes("roc_web_transport_drops_total{reason=\"");
        w.writeBytes(reason.label());
        w.writeBytes("\"} ");
        w.writeU64(m.drops[v]);
        w.writeBytes("\n");
    }

    // Pull-ready queue age histogram (cumulative OpenMetrics buckets)
    w.writeBytes("# TYPE roc_web_transport_pull_queue_age_milliseconds histogram\n");
    var q_cum: u64 = 0;
    for (QUEUE_AGE_LABELS, 0..) |lbl, i| {
        q_cum += m.queue_age_buckets[i];
        w.writeBytes("roc_web_transport_pull_queue_age_milliseconds_bucket{le=\"");
        w.writeBytes(lbl);
        w.writeBytes("\"} ");
        w.writeU64(q_cum);
        w.writeBytes("\n");
    }
    w.writeBytes("roc_web_transport_pull_queue_age_milliseconds_count ");
    w.writeU64(m.queue_age_count);
    w.writeBytes("\n");
    w.writeBytes("roc_web_transport_pull_queue_age_milliseconds_sum ");
    w.writeU64(m.queue_age_sum_ms);
    w.writeBytes("\n");

    // Request duration histogram (cumulative OpenMetrics buckets)
    w.writeBytes("# TYPE roc_web_transport_request_duration_milliseconds histogram\n");
    var r_cum: u64 = 0;
    for (REQ_DURATION_LABELS, 0..) |lbl, i| {
        r_cum += m.request_duration_buckets[i];
        w.writeBytes("roc_web_transport_request_duration_milliseconds_bucket{le=\"");
        w.writeBytes(lbl);
        w.writeBytes("\"} ");
        w.writeU64(r_cum);
        w.writeBytes("\n");
    }
    w.writeBytes("roc_web_transport_request_duration_milliseconds_count ");
    w.writeU64(m.request_duration_count);
    w.writeBytes("\n");
    w.writeBytes("roc_web_transport_request_duration_milliseconds_sum ");
    w.writeU64(m.request_duration_sum_ms);
    w.writeBytes("\n");

    if (include_eof != 0) {
        w.writeBytes("# EOF\n");
    }

    return w.finish();
}

pub export fn rf_transport_metrics_format(buf: ?[*]u8, cap: usize, include_eof: u8) callconv(.c) usize {
    var snap: Metrics = .{};
    rf_transport_metrics_snapshot(&snap);
    return rf_sched_format_metrics(&snap, buf, cap, include_eof);
}

// ============================================================================
// Deterministic 1,000-Seed Simulation & Unit Verification
// ============================================================================

const SimStream = struct {
    node: Stream = std.mem.zeroes(Stream),
    conn_idx: usize = 0,
    alive: bool = false,
    has_timer: bool = false,
    timer_fire_ms: u64 = 0,
    timer_is_rev: bool = false,
    has_inflight_pull: bool = false,
    pull_snap_epoch: u64 = 0,
    pull_done_ms: u64 = 0,
    backpressured: bool = false,
};

const SimHandlerJob = struct {
    active: bool = false,
    conn_idx: usize = 0,
    start_ms: u64 = 0,
    done_ms: u64 = 0,
    wants_stream: bool = false,
};

const SimConn = struct {
    open: bool = false,
};

const SimWorld = struct {
    sched: Scheduler = undefined,
    conns: [32]SimConn = @splat(.{}),
    handlers: [32]SimHandlerJob = @splat(.{}),
    streams: [48]SimStream = @splat(.{}),
    orphaned_pulls: u32 = 0,
    open_timers: u32 = 0,
    now_ms: u64 = 1000,
    epoch: u64 = 0,
    rng: std.Random = undefined,
    // Tracks streams woken during one rf_sched_on_commit_wake call to verify timer isolation.
    last_woken_count: u32 = 0,

    fn simWakeCb(
        user_ctx: ?*anyopaque,
        stream_ctx: ?*anyopaque,
        stream_id: i32,
        stream: *Stream,
    ) callconv(.c) u8 {
        _ = stream_id;
        const world: *SimWorld = @ptrCast(@alignCast(user_ctx.?));
        const ss: *SimStream = @ptrCast(@alignCast(stream_ctx.?));
        assert(&ss.node == stream);
        assert(ss.alive);
        assert(ss.timer_is_rev);
        if (ss.has_timer) {
            ss.has_timer = false;
            ss.timer_is_rev = false;
            assert(world.open_timers > 0);
            world.open_timers -= 1;
        }
        world.last_woken_count += 1;
        // Randomly simulate outbound backpressure leaving the stream idle until relieved.
        if (world.rng.uintLessThan(u8, 5) == 0) {
            ss.backpressured = true;
            return 0;
        }
        return 1;
    }

    fn verifyInvariants(self: *const SimWorld) !void {
        const s = &self.sched;
        try std.testing.expect(s.active_connections <= s.max_connections);
        try std.testing.expectEqual(s.active_jobs, s.active_handler_jobs + s.active_pull_jobs);
        try std.testing.expect(s.active_jobs <= s.max_jobs);
        try std.testing.expect(s.active_pull_jobs <= s.max_pull_jobs);
        try std.testing.expect(s.active_streams <= s.max_streams);

        // Verify pull_ready doubly-linked list forward and backward.
        var pq_fwd: u32 = 0;
        var cur = s.pull_ready_head;
        var prev: ?*Stream = null;
        while (cur) |n| {
            try std.testing.expectEqual(prev, n.prev);
            try std.testing.expectEqual(StreamState.queued, n.getState());
            try std.testing.expectEqual(@as(u8, 1), n.admitted);
            prev = n;
            cur = n.next;
            pq_fwd += 1;
            try std.testing.expect(pq_fwd <= s.max_streams);
        }
        try std.testing.expectEqual(prev, s.pull_ready_tail);
        try std.testing.expectEqual(s.queued_pulls, pq_fwd);

        // Verify rev_waiter doubly-linked list forward and backward.
        var rev_fwd: u32 = 0;
        cur = s.rev_head;
        prev = null;
        while (cur) |n| {
            try std.testing.expectEqual(prev, n.prev);
            try std.testing.expectEqual(StreamState.waiting_rev, n.getState());
            try std.testing.expectEqual(@as(u8, 1), n.admitted);
            prev = n;
            cur = n.next;
            rev_fwd += 1;
            try std.testing.expect(rev_fwd <= s.max_streams);
        }
        try std.testing.expectEqual(prev, s.rev_tail);
        try std.testing.expectEqual(s.active_rev_waiters, rev_fwd);

        // Cross-check oracle world counts against scheduler counters.
        var open_conns: u32 = 0;
        for (self.conns) |c| {
            if (c.open) open_conns += 1;
        }
        try std.testing.expectEqual(open_conns, s.active_connections);

        var active_h: u32 = 0;
        for (self.handlers) |h| {
            if (h.active) active_h += 1;
        }
        try std.testing.expectEqual(active_h, s.active_handler_jobs);

        var active_st: u32 = 0;
        var pulling_st: u32 = 0;
        var timer_st: u32 = 0;
        var rev_st: u32 = 0;
        var queued_st: u32 = 0;
        var timers_expected: u32 = 0;
        for (&self.streams) |*ss| {
            if (ss.has_timer) timers_expected += 1;
            if (ss.has_inflight_pull) pulling_st += 1;
            if (ss.alive) {
                active_st += 1;
                try std.testing.expectEqual(@as(u8, 1), ss.node.admitted);
                switch (ss.node.getState()) {
                    .queued => queued_st += 1,
                    .waiting_timer => {
                        timer_st += 1;
                        try std.testing.expect(ss.node.prev == null and ss.node.next == null);
                    },
                    .waiting_rev => rev_st += 1,
                    .pulling => {
                        try std.testing.expect(ss.has_inflight_pull);
                        try std.testing.expect(ss.node.prev == null and ss.node.next == null);
                    },
                    .idle, .eof => {
                        try std.testing.expect(ss.node.prev == null and ss.node.next == null);
                    },
                    .inactive, .closed => return error.TestUnexpectedResult,
                }
            } else {
                try std.testing.expectEqual(@as(u8, 0), ss.node.admitted);
                try std.testing.expect(ss.node.prev == null and ss.node.next == null);
            }
        }
        try std.testing.expectEqual(active_st, s.active_streams);
        try std.testing.expectEqual(pulling_st + self.orphaned_pulls, s.active_pull_jobs);
        try std.testing.expectEqual(timer_st, s.active_timer_waiters);
        try std.testing.expectEqual(rev_st, s.active_rev_waiters);
        try std.testing.expectEqual(queued_st, s.queued_pulls);
        try std.testing.expectEqual(timers_expected, self.open_timers);

        // Metrics high-water and histogram sum invariants.
        var snap: Metrics = .{};
        rf_sched_snapshot_metrics(s, &snap);
        try std.testing.expectEqual(@as(u64, s.active_connections), snap.connections_active);
        try std.testing.expect(snap.connections_active <= snap.connections_high_water);
        try std.testing.expect(snap.connections_high_water <= s.max_connections);
        try std.testing.expectEqual(@as(u64, s.active_jobs), snap.jobs_active);
        try std.testing.expect(snap.jobs_active <= snap.jobs_high_water);
        try std.testing.expect(snap.jobs_high_water <= s.max_jobs);
        try std.testing.expectEqual(@as(u64, s.active_streams), snap.streams_active);
        try std.testing.expect(snap.streams_active <= snap.streams_high_water);
        try std.testing.expect(snap.streams_high_water <= s.max_streams);
        try std.testing.expectEqual(@as(u64, s.queued_pulls), snap.pull_queue_depth);
        try std.testing.expect(snap.pull_queue_depth <= snap.pull_queue_high_water);
        try std.testing.expectEqual(@as(u64, s.active_rev_waiters), snap.rev_waiters_active);
        try std.testing.expect(snap.rev_waiters_active <= snap.rev_waiters_high_water);
        try std.testing.expect(s.pressure_window_peak >= @as(u64, s.active_connections) + @as(u64, s.active_streams));

        var qa_sum: u64 = 0;
        for (snap.queue_age_buckets) |b| qa_sum += b;
        try std.testing.expectEqual(snap.queue_age_count, qa_sum);

        var rd_sum: u64 = 0;
        for (snap.request_duration_buckets) |b| rd_sum += b;
        try std.testing.expectEqual(snap.request_duration_count, rd_sum);
    }

    fn drainReadyPulls(self: *SimWorld) void {
        var popped: ?*Stream = null;
        while (rf_sched_pop_ready_pull(&self.sched, self.now_ms, &popped) != 0) {
            const st = popped.?;
            const ss: *SimStream = @ptrCast(@alignCast(st.ctx.?));
            if (!ss.alive or !self.conns[ss.conn_idx].open) continue;
            // Randomly simulate outbound backpressure at dispatch time.
            if (self.rng.uintLessThan(u8, 8) == 0) {
                ss.backpressured = true;
                continue;
            }
            if (rf_sched_admit_pull_job(&self.sched, st) != 0) {
                ss.has_inflight_pull = true;
                ss.pull_snap_epoch = self.epoch;
                ss.pull_done_ms = self.now_ms + self.rng.intRangeAtMost(u64, 0, 20);
            }
        }
    }

    fn cancelStream(self: *SimWorld, ss: *SimStream, canceled: u8, orphan_memory: bool) void {
        const res = rf_sched_stream_close(&self.sched, &ss.node, canceled);
        ss.alive = false;
        ss.backpressured = false;
        if (res.cancel_timer != 0 and ss.has_timer) {
            ss.has_timer = false;
            ss.timer_is_rev = false;
            assert(self.open_timers > 0);
            self.open_timers -= 1;
        }
        if (res.had_inflight_pull != 0 and orphan_memory) {
            // Simulate H2 freeing the stream struct while a pull job is still in flight.
            assert(ss.has_inflight_pull);
            ss.has_inflight_pull = false;
            self.orphaned_pulls += 1;
        }
    }

    fn closeConn(self: *SimWorld, idx: usize) void {
        if (!self.conns[idx].open) return;
        self.conns[idx].open = false;
        for (&self.streams) |*ss| {
            if (ss.alive and ss.conn_idx == idx) {
                self.cancelStream(ss, 1, self.rng.boolean());
            }
        }
        rf_sched_release_conn(&self.sched);
    }
};

fn runOneSeed(seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();

    var world: SimWorld = .{ .rng = rng };
    const cfg: Config = .{
        .max_connections = rng.intRangeAtMost(u32, 1, 16),
        .max_jobs = rng.intRangeAtMost(u32, 1, 12),
        .max_streams = rng.intRangeAtMost(u32, 1, 20),
        .default_rev_hb_ms = rng.intRangeAtMost(u32, 50, 300),
        .max_rev_hb_ms = rng.intRangeAtMost(u32, 300, 1000),
        .publish_global = 0,
    };
    rf_sched_init(&world.sched, &cfg);
    try world.verifyInvariants();

    const total_steps: usize = 220;
    const shutdown_step: usize = rng.intRangeAtMost(usize, 150, 195);

    for (0..total_steps) |step| {
        world.now_ms += rng.intRangeAtMost(u64, 0, 15);

        if (step == shutdown_step) {
            rf_sched_begin_shutdown(&world.sched);
            // Verify new connections & handler jobs are strictly rejected during shutdown.
            const prev_drops = world.sched.metrics.drops[@backingInt(DropReason.shutting_down)];
            try std.testing.expectEqual(@as(u8, 0), rf_sched_admit_conn(&world.sched));
            try std.testing.expectEqual(@as(u8, 0), rf_sched_admit_handler_job(&world.sched));
            try std.testing.expectEqual(
                prev_drops + 2,
                world.sched.metrics.drops[@backingInt(DropReason.shutting_down)],
            );
        }

        const op = rng.uintLessThan(u8, 12);
        switch (op) {
            0 => {
                // Open connection
                for (&world.conns) |*c| {
                    if (!c.open) {
                        if (rf_sched_admit_conn(&world.sched) != 0) {
                            c.open = true;
                        }
                        break;
                    }
                }
            },
            1 => {
                // Close random open connection (cancels its streams; in-flight jobs finish late)
                const idx = rng.uintLessThan(usize, world.conns.len);
                world.closeConn(idx);
            },
            2 => {
                // Submit handler job on a random open connection
                const cidx = rng.uintLessThan(usize, world.conns.len);
                if (world.conns[cidx].open) {
                    for (&world.handlers) |*h| {
                        if (!h.active) {
                            // Verify handler reservation invariant: when max_jobs >= 2, not shutting down,
                            // and active_handler_jobs == 0, handler admission MUST succeed even under pull saturation!
                            const must_admit = (world.sched.shutting_down == 0 and
                                world.sched.max_jobs >= 2 and
                                world.sched.active_handler_jobs == 0);
                            const admitted = rf_sched_admit_handler_job(&world.sched);
                            if (must_admit) {
                                try std.testing.expectEqual(@as(u8, 1), admitted);
                            }
                            if (admitted != 0) {
                                h.* = .{
                                    .active = true,
                                    .conn_idx = cidx,
                                    .start_ms = world.now_ms,
                                    .done_ms = world.now_ms + rng.intRangeAtMost(u64, 0, 30),
                                    .wants_stream = rng.uintLessThan(u8, 10) < 7,
                                };
                            }
                            break;
                        }
                    }
                }
            },
            3 => {
                // Complete a handler job (possibly late after connection closed!)
                for (&world.handlers) |*h| {
                    if (h.active and (world.now_ms >= h.done_ms or rng.uintLessThan(u8, 3) == 0)) {
                        h.active = false;
                        const late: u8 = if (world.conns[h.conn_idx].open) 0 else 1;
                        rf_sched_finish_handler_job(&world.sched, late);
                        const dur = if (world.now_ms >= h.start_ms) world.now_ms - h.start_ms else 0;
                        rf_sched_record_request_duration(&world.sched, dur);
                        if (late == 0 and h.wants_stream) {
                            for (&world.streams, 0..) |*ss, sidx| {
                                if (!ss.alive and !ss.has_inflight_pull and !ss.has_timer) {
                                    if (rf_sched_stream_admit(
                                        &world.sched,
                                        &ss.node,
                                        ss,
                                        @intCast(sidx * 2 + 1),
                                    ) != 0) {
                                        ss.alive = true;
                                        ss.conn_idx = h.conn_idx;
                                        ss.backpressured = false;
                                        _ = rf_sched_stream_request_pull(&world.sched, &ss.node, world.now_ms);
                                    }
                                    break;
                                }
                            }
                        }
                        break;
                    }
                }
            },
            4 => {
                // Relieve backpressure / request pull (including redundant calls on non-idle streams)
                const sidx = rng.uintLessThan(usize, world.streams.len);
                const ss = &world.streams[sidx];
                ss.backpressured = false;
                _ = rf_sched_stream_request_pull(&world.sched, &ss.node, world.now_ms);
            },
            5 => {
                // Complete a worker pull job (normal OR late completion on canceled stream!)
                for (&world.streams) |*ss| {
                    if (ss.has_inflight_pull) {
                        ss.has_inflight_pull = false;
                        const pr: u32 = switch (rng.uintLessThan(u8, 10)) {
                            0, 1, 2 => @backingInt(PullResult.data),
                            3, 4 => @backingInt(PullResult.wait),
                            5, 6, 7 => @backingInt(PullResult.wait_revision),
                            8 => @backingInt(PullResult.end),
                            else => @backingInt(PullResult.err),
                        };
                        // Optionally inject a commit BEFORE registration to exercise lost-wake race!
                        if (pr == @backingInt(PullResult.wait_revision) and rng.uintLessThan(u8, 3) == 0) {
                            world.epoch += 1;
                        }
                        const wait_ms = rng.intRangeAtMost(u32, 0, 500);
                        const was_alive = ss.alive;
                        const snap = ss.pull_snap_epoch;
                        const act = rf_sched_stream_on_pull_result(
                            &world.sched,
                            &ss.node,
                            pr,
                            snap,
                            wait_ms,
                            world.epoch,
                            world.now_ms,
                        );
                        if (!was_alive) {
                            try std.testing.expectEqual(@backingInt(PullActionKind.drop_late), act.kind);
                        } else {
                            switch (@as(PullActionKind, @fromBackingInt(@intCast(act.kind)))) {
                                .emit_data => {
                                    // Immediately request next pull or simulate backpressure.
                                    if (rng.uintLessThan(u8, 4) != 0) {
                                        _ = rf_sched_stream_request_pull(&world.sched, &ss.node, world.now_ms);
                                    } else {
                                        ss.backpressured = true;
                                    }
                                },
                                .start_timer => {
                                    try std.testing.expect(act.timer_ms >= 1);
                                    ss.has_timer = true;
                                    ss.timer_is_rev = false;
                                    ss.timer_fire_ms = world.now_ms + act.timer_ms;
                                    world.open_timers += 1;
                                },
                                .start_rev_wait => {
                                    try std.testing.expectEqual(snap, world.epoch);
                                    try std.testing.expect(act.timer_ms >= 1 and act.timer_ms <= world.sched.max_rev_hb_ms);
                                    ss.has_timer = true;
                                    ss.timer_is_rev = true;
                                    ss.timer_fire_ms = world.now_ms + act.timer_ms;
                                    world.open_timers += 1;
                                },
                                .rewake_now => {
                                    // Lost-wake caught immediately: MUST NOT park in waiting_rev!
                                    try std.testing.expect(snap != world.epoch);
                                    try std.testing.expectEqual(StreamState.queued, ss.node.getState());
                                },
                                .emit_eof => {
                                    // Stream completes normally on EOF.
                                    world.cancelStream(ss, 0, false);
                                },
                                .fail_error => {
                                    world.cancelStream(ss, 1, false);
                                },
                                .drop_late => return error.TestUnexpectedResult,
                            }
                        }
                        break;
                    }
                }
            },
            6 => {
                // Complete an orphaned pull job (stream memory already freed before worker finished)
                if (world.orphaned_pulls > 0) {
                    world.orphaned_pulls -= 1;
                    rf_sched_pull_complete_orphaned(&world.sched);
                }
            },
            7 => {
                // Publish commit notification: verify ONLY revision waiters wake, NEVER RF_WAIT timer streams!
                world.epoch += 1;
                const timer_before = world.sched.active_timer_waiters;
                world.last_woken_count = 0;
                const woken = rf_sched_on_commit_wake(
                    &world.sched,
                    world.epoch,
                    world.now_ms,
                    SimWorld.simWakeCb,
                    &world,
                );
                try std.testing.expectEqual(world.last_woken_count, woken);
                try std.testing.expectEqual(timer_before, world.sched.active_timer_waiters);
            },
            8 => {
                // Fire a timer (either valid OR spurious/stale timer on any random stream)
                const sidx = rng.uintLessThan(usize, world.streams.len);
                const ss = &world.streams[sidx];
                if (ss.has_timer) {
                    ss.has_timer = false;
                    ss.timer_is_rev = false;
                    world.open_timers -= 1;
                    const ta = rf_sched_stream_on_timer(&world.sched, &ss.node, world.now_ms);
                    try std.testing.expectEqual(@backingInt(TimerAction.enqueued), ta);
                } else {
                    // Spurious / stale timer fire MUST be safely ignored!
                    const ta = rf_sched_stream_on_timer(&world.sched, &ss.node, world.now_ms);
                    try std.testing.expectEqual(@backingInt(TimerAction.ignore), ta);
                }
            },
            9 => {
                // Cancel a random stream (from ANY state, plus idempotent double-cancel)
                const sidx = rng.uintLessThan(usize, world.streams.len);
                const ss = &world.streams[sidx];
                world.cancelStream(ss, 1, rng.boolean());
                // Double-cancel must be a safe no-op!
                const dup = rf_sched_stream_close(&world.sched, &ss.node, 1);
                try std.testing.expectEqual(@as(u8, 0), dup.cancel_timer);
                try std.testing.expectEqual(@as(u8, 0), dup.had_inflight_pull);
            },
            10 => {
                // Record a protocol/timeout drop reason
                const dr = rng.intRangeAtMost(u32, 4, 9);
                rf_sched_record_drop(&world.sched, dr);
            },
            else => {
                // Drain ready pull queue
                world.drainReadyPulls();
            },
        }

        world.drainReadyPulls();
        if (step % 25 == 0) {
            const cur_total: u64 = @as(u64, world.sched.active_connections) + @as(u64, world.sched.active_streams);
            const peak = rf_sched_take_pressure_peak(&world.sched);
            try std.testing.expect(peak >= cur_total);
            try std.testing.expectEqual(cur_total, world.sched.pressure_window_peak);
        }
        try world.verifyInvariants();
    }

    // ---- Graceful shutdown & complete drain phase ----
    rf_sched_begin_shutdown(&world.sched);
    for (0..world.conns.len) |i| {
        world.closeConn(i);
    }
    for (&world.handlers) |*h| {
        if (h.active) {
            h.active = false;
            rf_sched_finish_handler_job(&world.sched, 1);
        }
    }
    for (&world.streams) |*ss| {
        if (ss.alive) {
            world.cancelStream(ss, 1, false);
        }
        if (ss.has_inflight_pull) {
            ss.has_inflight_pull = false;
            const act = rf_sched_stream_on_pull_result(
                &world.sched,
                &ss.node,
                @backingInt(PullResult.data),
                ss.pull_snap_epoch,
                0,
                world.epoch,
                world.now_ms,
            );
            try std.testing.expectEqual(@backingInt(PullActionKind.drop_late), act.kind);
        }
    }
    while (world.orphaned_pulls > 0) {
        world.orphaned_pulls -= 1;
        rf_sched_pull_complete_orphaned(&world.sched);
    }
    rf_sched_set_pool_stopped(&world.sched);

    try world.verifyInvariants();
    try std.testing.expectEqual(@as(u8, 1), rf_sched_can_complete_shutdown(&world.sched, world.open_timers));
    try std.testing.expectEqual(@as(u32, 0), world.sched.active_connections);
    try std.testing.expectEqual(@as(u32, 0), world.sched.active_jobs);
    try std.testing.expectEqual(@as(u32, 0), world.sched.active_streams);
    try std.testing.expectEqual(@as(u32, 0), world.sched.queued_pulls);
    try std.testing.expectEqual(@as(u32, 0), world.sched.active_timer_waiters);
    try std.testing.expectEqual(@as(u32, 0), world.sched.active_rev_waiters);

    // Spot-check OpenMetrics formatting on final snapshot.
    if (seed % 100 == 0) {
        var snap: Metrics = .{};
        rf_sched_snapshot_metrics(&world.sched, &snap);
        var buf: [8192]u8 = undefined;
        const n = rf_sched_format_metrics(&snap, &buf, buf.len, 1);
        try std.testing.expect(n > 200 and n < buf.len);
        const text = buf[0..n];
        try std.testing.expect(std.mem.indexOf(u8, text, "roc_web_transport_connections_high_water ") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "roc_web_transport_drops_total{reason=\"shutting_down\"} ") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "roc_web_transport_pull_queue_age_milliseconds_bucket{le=\"+Inf\"} ") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "roc_web_transport_request_duration_milliseconds_bucket{le=\"+Inf\"} ") != null);
        try std.testing.expect(std.mem.endsWith(u8, text, "# EOF\n"));
    }
    rf_sched_deinit(&world.sched);
}

test "seeded scheduler simulation (1000 seeds)" {
    for (1..1001) |seed| {
        try runOneSeed(@intCast(seed));
    }
}

test "lost-wake race, FIFO fairness, timer isolation, and OpenMetrics formatting" {
    var s: Scheduler = undefined;
    const cfg: Config = .{
        .max_connections = 4,
        .max_jobs = 2,
        .max_streams = 4,
        .default_rev_hb_ms = 30_000,
        .max_rev_hb_ms = 300_000,
        .publish_global = 1,
    };
    rf_sched_init(&s, &cfg);
    // max_jobs=2 reserves 1 handler slot -> max_pull_jobs=1
    try std.testing.expectEqual(@as(u32, 1), s.max_pull_jobs);

    var st_rev: Stream = std.mem.zeroes(Stream);
    var st_timer: Stream = std.mem.zeroes(Stream);
    try std.testing.expectEqual(@as(u8, 1), rf_sched_stream_admit(&s, &st_rev, null, 1));
    try std.testing.expectEqual(@as(u8, 1), rf_sched_stream_admit(&s, &st_timer, null, 3));

    // Request pulls on both -> FIFO pops st_rev first, st_timer stays queued while pull slot is full.
    try std.testing.expectEqual(@as(u8, 1), rf_sched_stream_request_pull(&s, &st_rev, 100));
    try std.testing.expectEqual(@as(u8, 1), rf_sched_stream_request_pull(&s, &st_timer, 100));

    var popped: ?*Stream = null;
    try std.testing.expectEqual(@as(u8, 1), rf_sched_pop_ready_pull(&s, 100, &popped));
    try std.testing.expectEqual(&st_rev, popped.?);
    try std.testing.expectEqual(@as(u8, 1), rf_sched_admit_pull_job(&s, &st_rev));

    // Second pop must wait because max_pull_jobs=1 is saturated, yet handler slot is STILL free!
    try std.testing.expectEqual(@as(u8, 0), rf_sched_pop_ready_pull(&s, 105, &popped));
    try std.testing.expectEqual(@as(u8, 1), rf_sched_admit_handler_job(&s));
    rf_sched_finish_handler_job(&s, 0);

    // Lost-wake race: st_rev snapshotted epoch=5, commit advanced epoch=6 before pull returned!
    const act1 = rf_sched_stream_on_pull_result(
        &s,
        &st_rev,
        @backingInt(PullResult.wait_revision),
        5,
        30_000,
        6,
        112,
    );
    try std.testing.expectEqual(@backingInt(PullActionKind.rewake_now), act1.kind);
    try std.testing.expectEqual(StreamState.queued, st_rev.getState());
    try std.testing.expectEqual(@as(u64, 1), s.metrics.rev_immediate_rewakes_total);

    // FIFO check: st_timer (queued at t=100) pops BEFORE st_rev (re-queued at t=112), recording queue_age=12ms!
    try std.testing.expectEqual(@as(u8, 1), rf_sched_pop_ready_pull(&s, 112, &popped));
    try std.testing.expectEqual(&st_timer, popped.?);
    try std.testing.expectEqual(@as(u64, 12), s.metrics.queue_age_max_ms);
    try std.testing.expectEqual(@as(u8, 1), rf_sched_admit_pull_job(&s, &st_timer));

    // st_timer parks on RF_WAIT(500ms); st_rev parks on RF_WAIT_REVISION(epoch=6).
    const act_t = rf_sched_stream_on_pull_result(&s, &st_timer, @backingInt(PullResult.wait), 0, 500, 6, 115);
    try std.testing.expectEqual(@backingInt(PullActionKind.start_timer), act_t.kind);
    try std.testing.expectEqual(@as(u32, 500), act_t.timer_ms);

    try std.testing.expectEqual(@as(u8, 1), rf_sched_pop_ready_pull(&s, 115, &popped));
    try std.testing.expectEqual(&st_rev, popped.?);
    try std.testing.expectEqual(@as(u8, 1), rf_sched_admit_pull_job(&s, &st_rev));
    const act_r = rf_sched_stream_on_pull_result(&s, &st_rev, @backingInt(PullResult.wait_revision), 6, 0, 6, 120);
    try std.testing.expectEqual(@backingInt(PullActionKind.start_rev_wait), act_r.kind);
    try std.testing.expectEqual(@as(u32, 30_000), act_r.timer_ms);

    // Commit advances epoch to 7 -> wakes ONLY st_rev, NEVER st_timer!
    const woken = rf_sched_on_commit_wake(&s, 7, 130, null, null);
    try std.testing.expectEqual(@as(u32, 1), woken);
    try std.testing.expectEqual(StreamState.queued, st_rev.getState());
    try std.testing.expectEqual(StreamState.waiting_timer, st_timer.getState());

    // Global atomic metrics mirror matches scheduler snapshot.
    var text: [8192]u8 = undefined;
    const n = rf_transport_metrics_format(&text, text.len, 0);
    try std.testing.expect(n > 200 and n < text.len);
    try std.testing.expect(std.mem.indexOf(u8, text[0..n], "roc_web_transport_revision_wakes_total 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text[0..n], "roc_web_transport_revision_immediate_rewakes_total 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text[0..n], "roc_web_transport_pull_queue_age_max_milliseconds 12\n") != null);
    try std.testing.expect(!std.mem.endsWith(u8, text[0..n], "# EOF\n"));

    _ = rf_sched_stream_close(&s, &st_rev, 0);
    _ = rf_sched_stream_close(&s, &st_timer, 0);
    rf_sched_deinit(&s);
}

test "pressure window peak captures sub-interval bursts" {
    var s: Scheduler = undefined;
    const cfg: Config = .{
        .max_connections = 64,
        .max_jobs = 8,
        .max_streams = 64,
        .default_rev_hb_ms = 30_000,
        .max_rev_hb_ms = 300_000,
        .publish_global = 0,
    };
    rf_sched_init(&s, &cfg);

    // Burst up to 3 connections + 2 streams (= 5) and tear all down before sweep tick.
    try std.testing.expectEqual(@as(u8, 1), rf_sched_admit_conn(&s));
    try std.testing.expectEqual(@as(u8, 1), rf_sched_admit_conn(&s));
    try std.testing.expectEqual(@as(u8, 1), rf_sched_admit_conn(&s));
    var st1: Stream = std.mem.zeroes(Stream);
    var st2: Stream = std.mem.zeroes(Stream);
    try std.testing.expectEqual(@as(u8, 1), rf_sched_stream_admit(&s, &st1, null, 1));
    try std.testing.expectEqual(@as(u8, 1), rf_sched_stream_admit(&s, &st2, null, 3));

    _ = rf_sched_stream_close(&s, &st1, 0);
    _ = rf_sched_stream_close(&s, &st2, 0);
    rf_sched_release_conn(&s);
    rf_sched_release_conn(&s);
    rf_sched_release_conn(&s);

    // Current active is 0, yet the sweep window peak captures 5 and resets to 0.
    try std.testing.expectEqual(@as(u64, 5), rf_sched_take_pressure_peak(&s));
    try std.testing.expectEqual(@as(u64, 0), rf_sched_take_pressure_peak(&s));
    rf_sched_deinit(&s);
}
