const std = @import("std");
const acme = @import("acme/client.zig");
const abi = @import("roc_platform_abi.zig");

comptime {
    _ = @import("scheduler.zig");
}

pub const std_options: std.Options = .{ .allow_stack_tracing = false };
const Slice = extern struct {
    ptr: ?[*]const u8 = null,
    len: usize = 0,

    fn bytes(self: Slice) []const u8 {
        return if (self.len == 0) "" else self.ptr.?[0..self.len];
    }

    fn copy(value: []const u8) !Slice {
        if (value.len == 0) return .{};
        const ptr: [*]u8 = @ptrCast(malloc(value.len) orelse return error.OutOfMemory);
        @memcpy(ptr[0..value.len], value);
        return .{ .ptr = ptr, .len = value.len };
    }
};
const Header = extern struct { name: Slice, value: Slice };
const CancelToken = opaque {};
const Request = extern struct {
    method: Slice,
    target: Slice,
    body: Slice,
    headers: ?[*]const Header,
    header_count: usize,
    cancel: ?*CancelToken = null,
};
const Response = extern struct {
    status: c_uint = 500,
    body: Slice = .{},
    headers: ?[*]Header = null,
    header_count: usize = 0,
    producer: ?*Producer = null,
    route_class: u8 = 0,
};
const Pull = enum(c_int) { data, wait, end, fail, revision, data_then_revision };
const Producer = extern struct {
    context: *anyopaque,
    length: i64,
    pull: *const fn (*anyopaque, [*]u8, usize, *usize, *c_uint) callconv(.c) Pull,
    close: *const fn (*anyopaque) callconv(.c) void,
    wake_epoch: u64 = 0,
};
const Config = extern struct {
    address: [*:0]const u8,
    port: c_uint,
    certificate: ?[*:0]const u8,
    private_key: ?[*:0]const u8,
    max_body_bytes: usize,
    max_connections: c_uint,
    max_jobs: c_uint,
    observe: ?*const fn (c_uint, u64, c_uint) callconv(.c) void = null,
    configure_tls: ?*const fn (*anyopaque) callconv(.c) void = null,
    on_drain: ?*const fn () callconv(.c) void = &onDrain,
    heap_pressure: ?*const fn (u64) callconv(.c) void = &rf_heap_pressure,
    observe_detail: ?*const fn (*const anyopaque) callconv(.c) void = &rf_observe_event,
    observe_flags: c_uint = 0,
};

const AppRequest = @typeInfo(@TypeOf(abi.rf_roc_respond)).@"fn".param_types[0].?;
const AppResponse = @typeInfo(@TypeOf(abi.rf_roc_respond)).@"fn".return_type.?;
var env: abi.RocEnv = .{ .allocator = std.heap.c_allocator, .roc_io = .default() };
var host: abi.RocHost = undefined;
const Api = struct {
    transform: @TypeOf(&abi.rf_roc_transform) = &abi.rf_roc_transform,
    drop_transform: @TypeOf(&abi.rf_roc_drop_transform) = &abi.rf_roc_drop_transform,
    init: @TypeOf(&abi.rf_roc_init) = &abi.rf_roc_init,
    respond: @TypeOf(&abi.rf_roc_respond) = &abi.rf_roc_respond,
    shutdown: @TypeOf(&abi.rf_roc_shutdown) = &abi.rf_roc_shutdown,
    advance: @TypeOf(&abi.rf_roc_advance) = &abi.rf_roc_advance,
    drop: @TypeOf(&abi.rf_roc_drop_source) = &abi.rf_roc_drop_source,
    run_job: @TypeOf(&abi.rf_roc_run_job) = &abi.rf_roc_run_job,
    drop_job: @TypeOf(&abi.rf_roc_drop_job) = &abi.rf_roc_drop_job,
};
const JobsRunner = opaque {};
const JobStepKind = enum(u32) {
    @"continue" = 0,
    stop = 1,
    @"error" = 2,
};
const JobStepResult = extern struct {
    kind: u32 = 0,
    has_next_handle: u32 = 0,
    delay_ms: u64 = 0,
    next_handle: ?*anyopaque = null,
    error_msg: [512]u8 = @splat(0),
};
comptime {
    if (@offsetOf(JobStepResult, "kind") != 0) @compileError("JobStepResult.kind offset mismatch");
    if (@offsetOf(JobStepResult, "has_next_handle") != 4) @compileError("JobStepResult.has_next_handle offset mismatch");
    if (@offsetOf(JobStepResult, "delay_ms") != 8) @compileError("JobStepResult.delay_ms offset mismatch");
    if (@offsetOf(JobStepResult, "next_handle") != 16) @compileError("JobStepResult.next_handle offset mismatch");
}
const JobExecFn = *const fn (*anyopaque, *anyopaque, u64, *JobStepResult) callconv(.c) void;
const JobDropFn = *const fn (*anyopaque, *anyopaque) callconv(.c) void;
const App = struct { api: Api, context: abi.RocBox, jobs: ?*JobsRunner = null };
const Generation = opaque {};
extern fn rf_heap_pressure(u64) callconv(.c) void;
extern fn rf_drain_started() callconv(.c) void;
extern fn rf_hook_started() void;
extern fn rf_guard_finished() void;
extern fn rf_generation_acquire() ?*Generation;
extern fn rf_generation_ref(*Generation) void;
extern fn rf_generation_unref(*Generation) void;
extern fn rf_generation_state(*Generation) *App;
extern fn rf_generation_start() c_int;
extern fn rf_generation_start_jobs() c_int;
extern fn rf_generation_stop() void;
extern fn rf_jobs_create(*anyopaque, JobExecFn, JobDropFn) ?*JobsRunner;
extern fn rf_jobs_register(*JobsRunner, [*]const u8, usize, u64, *anyopaque) ?[*:0]const u8;
extern fn rf_jobs_start(*JobsRunner) c_int;
extern fn rf_jobs_stop(*JobsRunner) void;
extern fn rf_jobs_destroy(*JobsRunner) void;
extern fn rf_jobs_begin_drain() void;
threadlocal var calling_api: Api = .{};
threadlocal var initializing = false;
threadlocal var initializing_app: ?*App = null;
var rehearsing = false;
threadlocal var active: ?*Generation = null;

fn onDrain() callconv(.c) void {
    rf_drain_started();
    rf_jobs_begin_drain();
}

fn copySanitizedError(dst: *[512]u8, src: []const u8) void {
    @memset(dst, 0);
    const max_len: usize = dst.len - 1;
    const truncated = src.len > max_len;
    const copy_len: usize = if (truncated) max_len - 3 else src.len;
    for (0..copy_len) |i| {
        const c = src[i];
        dst[i] = if (c == 0 or c == '\r' or c == '\n' or (c < 0x20 and c != '\t')) ' ' else c;
    }
    if (truncated) {
        dst[copy_len] = '.';
        dst[copy_len + 1] = '.';
        dst[copy_len + 2] = '.';
        dst[copy_len + 3] = 0;
    } else {
        dst[copy_len] = 0;
    }
}

fn execJob(raw_app: *anyopaque, raw_handle: *anyopaque, tick: u64, out: *JobStepResult) callconv(.c) void {
    const app: *App = @ptrCast(@alignCast(raw_app));
    const handle: abi.RocErasedCallable = @ptrCast(raw_handle);
    const prev_api = calling_api;
    calling_api = app.api;
    defer calling_api = prev_api;
    const step = blk: {
        var scope = LeaseContext{ .generation = @intFromPtr(app) };
        scope.bind();
        defer scope.finish();
        break :blk app.api.run_job(handle, tick);
    };
    switch (step.tag) {
        .ContinueJob => {
            const payload = step.payload_continue_job();
            out.* = .{
                .kind = @backingInt(JobStepKind.@"continue"),
                .has_next_handle = if (payload.job != null) 1 else 0,
                .delay_ms = payload.delay_ms,
                .next_handle = if (payload.job) |p| @ptrCast(p) else null,
            };
        },
        .StopJob => {
            out.* = .{
                .kind = @backingInt(JobStepKind.stop),
                .has_next_handle = 0,
                .delay_ms = 0,
                .next_handle = null,
            };
        },
        .ErrorJob => {
            const payload = step.payload_error_job();
            defer payload.message.decref(&host);
            out.* = .{
                .kind = @backingInt(JobStepKind.@"error"),
                .has_next_handle = if (payload.job != null) 1 else 0,
                .delay_ms = 0,
                .next_handle = if (payload.job) |p| @ptrCast(p) else null,
            };
            copySanitizedError(&out.error_msg, payload.message.asSlice());
        },
    }
}

fn dropJob(raw_app: *anyopaque, raw_handle: *anyopaque) callconv(.c) void {
    const app: *App = @ptrCast(@alignCast(raw_app));
    const handle: abi.RocErasedCallable = @ptrCast(raw_handle);
    const prev_api = calling_api;
    calling_api = app.api;
    defer calling_api = prev_api;
    app.api.drop_job(handle);
}

export fn rf_roc_schedule(name: abi.RocStr, initial_delay_ms: u64, job: abi.RocErasedCallable) callconv(.c) abi.RocStr {
    defer name.decref(&host);
    if (!initializing or initializing_app == null) {
        if (job != null) calling_api.drop_job(job);
        return .fromSlice("background jobs must be registered during init!", &host);
    }
    const app = initializing_app.?;
    const raw_job: *anyopaque = @ptrCast(job orelse return .fromSlice("invalid background job handle", &host));
    if (app.jobs == null) {
        app.jobs = rf_jobs_create(@ptrCast(app), &execJob, &dropJob) orelse {
            calling_api.drop_job(job);
            return .fromSlice("out of memory", &host);
        };
    }
    const slice = name.asSlice();
    if (rf_jobs_register(app.jobs.?, slice.ptr, slice.len, initial_delay_ms, raw_job)) |err_msg| {
        calling_api.drop_job(job);
        return .fromSlice(std.mem.span(err_msg), &host);
    }
    return .empty();
}

export fn rf_app_start_jobs(app: *App) callconv(.c) c_int {
    if (rehearsing) return 0;
    if (app.jobs) |runner| {
        return rf_jobs_start(runner);
    }
    return 0;
}

export fn rf_app_stop_jobs(app: *App) callconv(.c) void {
    if (app.jobs) |runner| {
        rf_jobs_stop(runner);
    }
}

export fn rf_create_app(symbols: ?[*]*anyopaque) callconv(.c) ?*App {
    const api: Api = if (symbols) |v| .{
        .init = @ptrCast(@alignCast(v[0])),
        .respond = @ptrCast(@alignCast(v[1])),
        .shutdown = @ptrCast(@alignCast(v[2])),
        .advance = @ptrCast(@alignCast(v[3])),
        .drop = @ptrCast(@alignCast(v[4])),
        .transform = @ptrCast(@alignCast(v[5])),
        .drop_transform = @ptrCast(@alignCast(v[6])),
        .run_job = @ptrCast(@alignCast(v[7])),
        .drop_job = @ptrCast(@alignCast(v[8])),
    } else .{};
    const state = std.heap.c_allocator.create(App) catch return null;
    state.* = .{ .api = api, .context = null, .jobs = null };
    const prev_api = calling_api;
    const prev_init_app = initializing_app;
    calling_api = api;
    initializing_app = state;
    defer {
        calling_api = prev_api;
        initializing_app = prev_init_app;
    }
    initializing = true;
    defer initializing = false;
    const init = blk: {
        var scope = LeaseContext{ .generation = @intFromPtr(state) };
        scope.bind();
        defer scope.finish();
        break :blk api.init();
    };
    if (init.tag == .Err) {
        const message = init.payload_err();
        defer message.decref(&host);
        std.debug.print("init failed: {s}\n", .{message.asSlice()});
        if (state.jobs) |runner| {
            rf_jobs_destroy(runner);
            state.jobs = null;
        }
        std.heap.c_allocator.destroy(state);
        return null;
    }
    state.context = init.payload_ok();
    if (rehearsing) {
        if (state.jobs) |runner| {
            rf_jobs_destroy(runner);
            state.jobs = null;
        }
    }
    return state;
}
export fn rf_destroy_app(app: *App) callconv(.c) void {
    if (app.jobs) |runner| {
        rf_jobs_destroy(runner);
        app.jobs = null;
    }
    const prev = calling_api;
    calling_api = app.api;
    defer calling_api = prev;
    {
        var scope = LeaseContext{ .generation = @intFromPtr(app) };
        scope.bind();
        defer scope.finish();
        app.api.shutdown(app.context);
    }
    std.heap.c_allocator.destroy(app);
}

extern fn rf_serve(*const Config, *const fn (*const Request, *Response) callconv(.c) void) c_int;
extern fn rf_response_free(*Response) void;
extern fn malloc(usize) ?*anyopaque;
extern fn calloc(usize, usize) ?*anyopaque;
extern fn free(?*anyopaque) void;
extern fn getenv([*:0]const u8) ?[*:0]const u8;
extern fn rf_optional([*:0]const u8, [*:0]const u8) ?[*:0]u8;
extern fn rf_view([*:0]const u8, [*:0]const u8) ?[*:0]u8;
extern fn rf_view_shutdown() void;
extern fn rf_inbound_effect([*:0]const u8, [*:0]const u8) ?[*:0]u8;
extern fn rf_feed_call_scoped(u64, [*:0]const u8, [*:0]const u8) ?[*:0]u8;
const FeedLookupResult = @typeInfo(@TypeOf(abi.rf_roc_feed_lookup)).@"fn".return_type.?;
const FeedHitView = extern struct {
    status: [*]const u8,
    status_len: usize,
    event: [*]const u8,
    event_len: usize,
    next_epoch: [*]const u8,
    next_epoch_len: usize,
    data: [*]const u8,
    data_len: usize,
    next_revision: i64,
    has_events: u8,
    has_more: u8,
};
comptime {
    if (@sizeOf(usize) == 8) {
        if (@offsetOf(FeedHitView, "status") != 0) @compileError("FeedHitView.status offset mismatch");
        if (@offsetOf(FeedHitView, "data") != 48) @compileError("FeedHitView.data offset mismatch");
        if (@offsetOf(FeedHitView, "next_revision") != 64) @compileError("FeedHitView.next_revision offset mismatch");
        if (@offsetOf(FeedHitView, "has_events") != 72) @compileError("FeedHitView.has_events offset mismatch");
        if (@offsetOf(FeedHitView, "has_more") != 73) @compileError("FeedHitView.has_more offset mismatch");
        if (@sizeOf(FeedHitView) != 80) @compileError("FeedHitView size mismatch");
    }
}
const FeedHitCopyFn = *const fn (*const FeedHitView, ?*anyopaque) callconv(.c) c_int;
extern fn rf_feed_hit_scoped(
    u64,
    ?[*]const u8,
    usize,
    ?[*]const u8,
    usize,
    ?[*]const u8,
    usize,
    i64,
    i64,
    FeedHitCopyFn,
    ?*anyopaque,
) callconv(.c) c_int;
extern fn rf_feed_on_commit() void;
extern fn rf_feed_invalidate() void;
extern fn rf_feed_shutdown() void;
extern fn rf_upload_effect(?*anyopaque, [*:0]const u8, [*:0]const u8) ?[*:0]u8;
extern fn rf_storage_scope_enter(u64) u64;
extern fn rf_storage_scope_leave(u64) void;
extern fn rf_storage_abort_scope(u64) callconv(.c) void;
extern fn rf_storage_scope_has_lease() c_int;
extern fn rf_cancel_is_canceled(?*const CancelToken) c_int;
extern fn rf_cancel_current() ?*CancelToken;
extern fn rf_cancel_attach_hook(?*CancelToken, *const fn (u64) callconv(.c) void, u64) c_int;
extern fn rf_cancel_detach_hook(?*CancelToken, u64) void;
threadlocal var lease_context: ?*LeaseContext = null;
const LeaseContext = struct {
    generation: u64,
    id: u64 = 0,
    cancel: ?*CancelToken = null,
    previous: ?*LeaseContext = null,

    fn bind(self: *LeaseContext) void {
        self.previous = lease_context;
        lease_context = self;
    }
    fn isCanceled(self: *const LeaseContext) bool {
        return self.cancel != null and rf_cancel_is_canceled(self.cancel) != 0;
    }
    fn finish(self: *LeaseContext) void {
        if (self.id != 0) {
            if (self.cancel) |tok| rf_cancel_detach_hook(tok, self.id);
            rf_storage_scope_leave(self.id);
            self.id = 0;
        }
        lease_context = self.previous;
    }
};

extern fn rf_data_call([*:0]const u8, [*:0]const u8) ?[*:0]u8;
extern fn rf_effect([*:0]const u8, [*:0]const u8) ?[*:0]u8;

export fn roc_alloc(size: usize, alignment: usize) callconv(.c) *anyopaque {
    return host.roc_alloc(&host, size, alignment);
}
export fn roc_realloc(ptr: *anyopaque, size: usize, alignment: usize) callconv(.c) *anyopaque {
    return host.roc_realloc(&host, ptr, size, alignment);
}
export fn roc_dealloc(ptr: *anyopaque, alignment: usize) callconv(.c) void {
    host.roc_dealloc(&host, ptr, alignment);
}
export fn roc_crashed(bytes: [*]const u8, len: usize) callconv(.c) void {
    abi.DefaultHandlers.rocCrashed(&host, bytes, len);
}
export fn roc_dbg(bytes: [*]const u8, len: usize) callconv(.c) void {
    abi.DefaultHandlers.rocDbg(&host, bytes, len);
}
export fn roc_expect_failed(bytes: [*]const u8, len: usize) callconv(.c) void {
    abi.DefaultHandlers.rocExpectFailed(&host, bytes, len);
}

export fn rf_roc_log(message: abi.RocStr) callconv(.c) void {
    defer message.decref(&host);
    std.debug.print("{s}\n", .{message.asSlice()});
}

fn perform(operation: []const u8, argument: []const u8) !abi.RocStr {
    if (std.mem.indexOfScalar(u8, operation, 0) != null or std.mem.indexOfScalar(u8, argument, 0) != null)
        return error.InvalidArgument;
    if (rehearsing and !std.mem.eql(u8, operation, "env.get") and
        (!std.mem.startsWith(u8, operation, "db.") or std.mem.eql(u8, operation, "db.backup") or std.mem.eql(u8, operation, "db.restore")))
        return abi.RocStr.fromSlice("{\"error\":\"effect unavailable during migration rehearsal\"}", &host);
    if (std.mem.startsWith(u8, operation, "db.")) {
        const transactional = std.mem.startsWith(u8, operation, "db.tx_");
        if (lease_context) |scope| {
            if (scope.isCanceled()) {
                if (transactional and !std.mem.eql(u8, operation, "db.tx_rollback")) {
                    return .fromSlice("{\"error\":\"lease_canceled: request was canceled by client\"}", &host);
                }
                if (std.mem.eql(u8, operation, "db.command") or
                    std.mem.eql(u8, operation, "db.exec") or
                    std.mem.eql(u8, operation, "db.ingest"))
                {
                    return .fromSlice("{\"error\":\"request_canceled: request was canceled by client\"}", &host);
                }
            }
            if (transactional and scope.id == 0) {
                scope.id = rf_storage_scope_enter(scope.generation);
                if (scope.id == 0) return error.OutOfMemory;
                if (scope.cancel) |tok| {
                    if (rf_cancel_attach_hook(tok, &rf_storage_abort_scope, scope.id) == 0) {
                        rf_storage_scope_leave(scope.id);
                        scope.id = 0;
                        return .fromSlice("{\"error\":\"lease_canceled: request was canceled by client\"}", &host);
                    }
                }
            } else if (!transactional and scope.id != 0 and
                !std.mem.eql(u8, operation, "db.info") and !std.mem.eql(u8, operation, "db.ping") and
                rf_storage_scope_has_lease() != 0)
            {
                return .fromSlice("{\"error\":\"lease_conflict: use the active transaction for this operation\"}", &host);
            }
        } else if (transactional) {
            return .fromSlice("{\"error\":\"lease_conflict: missing application scope\"}", &host);
        }
    }
    const allocator = std.heap.c_allocator;
    const op = try allocator.dupeSentinel(u8, operation, 0);
    defer allocator.free(op);
    const json = try allocator.dupeSentinel(u8, argument, 0);
    defer allocator.free(json);
    const raw = if (std.mem.startsWith(u8, op, "db."))
        rf_data_call(op.ptr, json.ptr)
    else if (std.mem.startsWith(u8, op, "feed."))
        rf_feed_call_scoped(if (lease_context) |scope| scope.generation else 0, op.ptr, json.ptr)
    else if (std.mem.startsWith(u8, op, "inbound."))
        rf_inbound_effect(op.ptr, json.ptr)
    else if (std.mem.startsWith(u8, op, "upload."))
        rf_upload_effect(null, op.ptr, json.ptr)
    else if (std.mem.startsWith(u8, op, "passkeys."))
        rf_optional(op.ptr, json.ptr)
    else if (std.mem.startsWith(u8, op, "view."))
        rf_view(op.ptr, json.ptr)
    else
        rf_effect(op.ptr, json.ptr);
    const reply = raw orelse return error.OutOfMemory;
    defer free(reply);
    const result = std.mem.span(reply);
    if (std.mem.eql(u8, op, "db.tx_begin") and std.mem.startsWith(u8, result, "{\"ok\":")) {
        if (lease_context) |scope| {
            if (scope.isCanceled()) {
                if (scope.id != 0) {
                    if (scope.cancel) |tok| rf_cancel_detach_hook(tok, scope.id);
                    rf_storage_scope_leave(scope.id);
                    scope.id = 0;
                }
                return .fromSlice("{\"error\":\"lease_canceled: request was canceled by client\"}", &host);
            }
        }
    }
    if (std.mem.startsWith(u8, result, "{\"ok\":")) {
        const resets_feed = std.mem.eql(u8, op, "db.restore") or std.mem.eql(u8, op, "db.prune_events") or std.mem.eql(u8, op, "db.migrate");
        if (resets_feed) rf_feed_invalidate();
        const committed = resets_feed or std.mem.eql(u8, op, "db.command") or std.mem.eql(u8, op, "db.exec") or std.mem.eql(u8, op, "db.ingest") or
            (std.mem.eql(u8, op, "db.tx_commit") and std.mem.indexOf(u8, result, "\"mode\":\"write\"") != null);
        if (committed) {
            rf_feed_on_commit();
            rf_notify_commit();
        }
    }
    return abi.RocStr.fromSlice(result, &host);
}

export fn rf_roc_perform(operation: abi.RocStr, argument: abi.RocStr) callconv(.c) abi.RocStr {
    defer operation.decref(&host);
    defer argument.decref(&host);
    return perform(operation.asSlice(), argument.asSlice()) catch abi.RocStr.fromSlice("{\"error\":\"invalid effect argument or allocation failure\"}", &host);
}

fn feedLookupMiss() FeedLookupResult {
    return .{
        .hit = false,
        .status = .empty(),
        .event = .empty(),
        .next_epoch = .empty(),
        .next_revision = 0,
        .has_events = false,
        .has_more = false,
        .data = .empty(),
    };
}

fn copyFeedHit(view: *const FeedHitView, raw_ctx: ?*anyopaque) callconv(.c) c_int {
    const out: *FeedLookupResult = @ptrCast(@alignCast(raw_ctx orelse return 0));
    const status = if (view.status_len == 0) "" else view.status[0..view.status_len];
    const event = if (view.event_len == 0) "" else view.event[0..view.event_len];
    const next_epoch = if (view.next_epoch_len == 0) "" else view.next_epoch[0..view.next_epoch_len];
    const data = if (view.data_len == 0) "" else view.data[0..view.data_len];
    out.* = .{
        .hit = true,
        .status = .fromSlice(status, &host),
        .event = .fromSlice(event, &host),
        .next_epoch = .fromSlice(next_epoch, &host),
        .next_revision = view.next_revision,
        .has_events = view.has_events != 0,
        .has_more = view.has_more != 0,
        .data = .fromSlice(data, &host),
    };
    return 1;
}

export fn rf_roc_feed_lookup(
    topic: abi.RocStr,
    projection: abi.RocStr,
    epoch: abi.RocStr,
    after_revision: i64,
    limit: i64,
) callconv(.c) FeedLookupResult {
    defer topic.decref(&host);
    defer projection.decref(&host);
    defer epoch.decref(&host);
    if (rehearsing) return feedLookupMiss();
    const topic_slice = topic.asSlice();
    const projection_slice = projection.asSlice();
    const epoch_slice = epoch.asSlice();
    if (topic_slice.len == 0 or topic_slice.len > 256 or
        projection_slice.len == 0 or projection_slice.len > 256 or
        epoch_slice.len > 256 or
        after_revision < 0 or limit < 1 or limit > 65536)
    {
        return feedLookupMiss();
    }
    var out = feedLookupMiss();
    const generation: u64 = if (lease_context) |scope| scope.generation else 0;
    if (rf_feed_hit_scoped(
        generation,
        topic_slice.ptr,
        topic_slice.len,
        projection_slice.ptr,
        projection_slice.len,
        if (epoch_slice.len == 0) null else epoch_slice.ptr,
        epoch_slice.len,
        after_revision,
        limit,
        &copyFeedHit,
        &out,
    ) != 0) {
        return out;
    }
    return feedLookupMiss();
}

fn validHead(req: *const Request) bool {
    if (!std.unicode.utf8ValidateSlice(req.target.bytes()) or !std.unicode.utf8ValidateSlice(req.method.bytes())) return false;
    for (0..req.header_count) |i| {
        const hdr = req.headers.?[i];
        if (!std.unicode.utf8ValidateSlice(hdr.name.bytes()) or !std.unicode.utf8ValidateSlice(hdr.value.bytes())) return false;
    }
    return true;
}

fn toApp(req: *const Request) AppRequest {
    const headers: @FieldType(AppRequest, "headers") = .allocate(req.header_count, &host);
    for (@constCast(headers.allocationItems()), 0..) |*dst, i| {
        const hdr = req.headers.?[i];
        dst.* = .{ .name = .fromSlice(hdr.name.bytes(), &host), .value = .fromSlice(hdr.value.bytes(), &host) };
    }
    return .{
        .method = .fromSlice(req.method.bytes(), &host),
        .target = .fromSlice(req.target.bytes(), &host),
        .body = .fromSlice(req.body.bytes(), &host),
        .headers = headers,
    };
}

fn copyResponse(app: AppResponse) !Response {
    var result: Response = .{ .status = app.status };
    errdefer rf_response_free(&result);
    result.body = try Slice.copy(app.body.items());
    const headers = app.headers.items();
    if (headers.len != 0) {
        result.headers = @ptrCast(@alignCast(calloc(headers.len, @sizeOf(Header)) orelse return error.OutOfMemory));
        result.header_count = headers.len;
        for (headers, result.headers.?[0..headers.len]) |src, *dst| {
            dst.name = try Slice.copy(src.name.asSlice());
            dst.value = try Slice.copy(src.value.asSlice());
        }
    }
    return result;
}

const EventStream = struct {
    source: abi.RocErasedCallable,
    owner: *Generation,
    has_source: bool = true,
    event: abi.RocListWith(u8, false) = .empty(),
    offset: usize = 0,
    delay: c_uint = 0,
    generation: u64 = 0,
    epoch: u64 = 0,
    revision_wait: bool = false,
    producer: ?*Producer = null,

    fn advance(self: *EventStream) !void {
        const stream_cancel = rf_cancel_current();
        if (stream_cancel != null and rf_cancel_is_canceled(stream_cancel) != 0) {
            return error.StreamCanceled;
        }
        self.epoch = rf_wake_epoch();
        self.has_source = false;
        self.generation +%= 1;
        const prev = calling_api;
        calling_api = rf_generation_state(self.owner).api;
        defer calling_api = prev;
        const step = blk: {
            var scope = LeaseContext{ .generation = @intFromPtr(self.owner), .cancel = stream_cancel };
            scope.bind();
            defer scope.finish();
            break :blk rf_generation_state(self.owner).api.advance(self.source, self.generation);
        };
        switch (step.tag) {
            .EndToHost => {},
            .ErrorToHost => {
                const msg = step.payload_error_to_host();
                defer msg.decref(&host);
                std.debug.print("event stream: {s}\n", .{msg.asSlice()});
                return error.StreamFailed;
            },
            .EmitToHost => {
                const payload = step.payload_emit_to_host();
                self.event = payload.item;
                self.offset = 0;
                self.source = payload.source;
                self.revision_wait = payload.on_revision;
                self.has_source = true;
                if (self.event.len() > 1024 * 1024 or payload.wait_millis > 86_400_000) return error.StreamLimit;
                self.delay = @intCast(payload.wait_millis);
            },
            .WaitToHost => {
                const payload = step.payload_wait_to_host();
                self.source = payload.source;
                self.revision_wait = payload.on_revision;
                self.has_source = true;
                if (payload.wait_millis > 86_400_000) return error.StreamLimit;
                self.delay = @intCast(@max(1, payload.wait_millis));
            },
        }
    }

    fn pull(raw: *anyopaque, out: [*]u8, cap: usize, written: *usize, wait: *c_uint) callconv(.c) Pull {
        const self: *EventStream = @ptrCast(@alignCast(raw));
        written.* = 0;
        wait.* = 0;
        while (true) {
            const remaining = self.event.items()[self.offset..];
            if (remaining.len != 0) {
                const count = @min(remaining.len, cap);
                @memcpy(out[0..count], remaining[0..count]);
                written.* = count;
                self.offset += count;
                if (self.offset == self.event.len()) {
                    self.event.decref(&host);
                    self.event = .empty();
                    self.offset = 0;
                    if (self.revision_wait and self.delay != 0) {
                        self.producer.?.wake_epoch = self.epoch;
                        wait.* = self.delay;
                        self.delay = 0;
                        return .data_then_revision;
                    }
                }
                return .data;
            }
            if (self.delay != 0) {
                wait.* = self.delay;
                self.delay = 0;
                if (self.revision_wait) {
                    self.producer.?.wake_epoch = self.epoch;
                    return .revision;
                }
                return .wait;
            }
            if (!self.has_source) return .end;
            self.advance() catch return .fail;
        }
    }

    fn close(raw: *anyopaque) callconv(.c) void {
        const self: *EventStream = @ptrCast(@alignCast(raw));
        if (self.has_source) rf_generation_state(self.owner).api.drop(self.source);
        self.event.decref(&host);
        rf_generation_unref(self.owner);
        std.heap.c_allocator.destroy(self);
    }

    fn create(source: abi.RocErasedCallable) !*Producer {
        const self = std.heap.c_allocator.create(EventStream) catch |err| {
            rf_generation_state(active.?).api.drop(source);
            return err;
        };
        rf_generation_ref(active.?);
        self.* = .{ .source = source, .owner = active.? };
        errdefer close(self);
        try self.advance();
        const prod: *Producer = @ptrCast(@alignCast(malloc(@sizeOf(Producer)) orelse return error.OutOfMemory));
        prod.* = .{ .context = self, .length = -1, .pull = pull, .close = close };
        self.producer = prod;
        return prod;
    }
};

const Plan = union(enum) { buffer, events: abi.RocErasedCallable, file: abi.RocStr };
threadlocal var response_plan: Plan = .buffer;

fn discardPlan() void {
    switch (response_plan) {
        .buffer => {},
        .events => |source| rf_generation_state(active.?).api.drop(source),
        .file => |path| path.decref(&host),
    }
    response_plan = .buffer;
}

export fn rf_roc_stream(source: abi.RocErasedCallable) callconv(.c) void {
    if (active == null) {
        calling_api.drop(source);
        return;
    }
    discardPlan();
    response_plan = .{ .events = source };
}
export fn rf_roc_file(path: abi.RocStr) callconv(.c) void {
    if (active == null) {
        path.decref(&host);
        return;
    }
    discardPlan();
    response_plan = .{ .file = path };
}

extern fn rf_wake_epoch() u64;
extern fn rf_notify_commit() void;
extern fn rf_public_request(*const Request, *Response) c_int;
extern fn rf_private_file(*const Request, *Response, [*]const u8, usize) void;
extern fn rf_prepare_response(*const Request, *Response) void;
extern fn rf_observe_event(*const anyopaque) callconv(.c) void;
extern fn rf_observe_flags() c_uint;
extern fn rf_observe_shutdown() void;

fn dispatch(req: *const Request, res: *Response) callconv(.c) void {
    const req_cancel = req.cancel orelse rf_cancel_current();
    if (req_cancel != null and rf_cancel_is_canceled(req_cancel) != 0) {
        res.* = .{ .status = 499 };
        return;
    }
    if (!validHead(req)) {
        res.* = .{ .status = 400 };
        return;
    }
    defer rf_prepare_response(req, res);
    if (rf_public_request(req, res) != 0) return;
    const gen = rf_generation_acquire() orelse {
        res.* = .{ .status = 503 };
        return;
    };
    active = gen;
    defer {
        active = null;
        rf_generation_unref(gen);
    }
    defer requestStopAfterReply();
    defer discardPlan();
    const app = rf_generation_state(gen);
    const prev = calling_api;
    calling_api = app.api;
    defer calling_api = prev;
    abi.increfBox(app.context, 1);
    const reply = blk: {
        var scope = LeaseContext{ .generation = @intFromPtr(gen), .cancel = req_cancel };
        scope.bind();
        defer scope.finish();
        break :blk app.api.respond(toApp(req), app.context);
    };
    defer reply.decref(&host);
    if (req_cancel != null and rf_cancel_is_canceled(req_cancel) != 0) {
        res.* = .{ .status = 499 };
        return;
    }
    res.* = copyResponse(reply) catch {
        res.* = .{};
        return;
    };
    switch (response_plan) {
        .buffer => {},
        .events => |source| {
            response_plan = .buffer;
            res.producer = EventStream.create(source) catch {
                rf_response_free(res);
                res.* = .{};
                return;
            };
        },
        .file => |path| rf_private_file(req, res, path.asSlice().ptr, path.asSlice().len),
    }
}

fn number(comptime T: type, key: [*:0]const u8, default: T) !T {
    const raw = getenv(key) orelse return default;
    return std.fmt.parseInt(T, std.mem.span(raw), 10);
}

extern fn rf_cert_start([*:0]const u8, [*:0]const u8, c_int) c_int;
extern fn rf_cert_stop() void;
extern fn rf_cert_attach(*anyopaque) callconv(.c) void;
fn acmeOptions() !?acme.Options {
    const directory = getenv("ROC_WEB_ACME_DIRECTORY") orelse return null;
    const dns = getenv("ROC_WEB_ACME_DOMAIN") orelse return error.MissingAcmeName;
    const state = getenv("ROC_WEB_ACME_STATE") orelse return error.MissingAcmeDirectory;
    if (!std.mem.startsWith(u8, std.mem.span(directory), "https://")) return error.AcmeRequiresHttps;
    return .{ .directory_url = std.mem.span(directory), .profile = if (getenv("ROC_WEB_ACME_PROFILE")) |v| std.mem.span(v) else null, .identifier = .{ .dns = std.mem.span(dns) }, .state_dir = std.mem.span(state), .http_port = try number(u16, "ROC_WEB_ACME_HTTP_PORT", 80), .ca_bundle_path = if (getenv("ROC_WEB_ACME_CA")) |v| std.mem.span(v) else null };
}
fn refresh() !void {
    const options = (try acmeOptions()) orelse return;
    var io: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer io.deinit();
    try acme.ensure(std.heap.smp_allocator, io.io(), options);
}
export fn rf_acme_refresh() callconv(.c) c_int {
    refresh() catch |err| {
        std.debug.print("certificate renewal: {t}\n", .{err});
        return 1;
    };
    return 0;
}

extern fn rf_schema_apply([*:0]const u8, [*:0]const u8) ?[*:0]u8;
extern fn sqlite3_free(?*anyopaque) void;
extern fn rf_rehearse_prepare() ?[*:0]u8;
extern fn rf_rehearse_end([*:0]u8) void;
extern fn rf_data_stop() void;
extern fn rf_effect_pool_stop() void;
const Mapper = struct { function: abi.RocErasedCallable, api: Api };
const MapCallback = *const fn (*Mapper, [*:0]const u8, [*:0]const u8, *c_int) callconv(.c) ?[*:0]u8;
extern fn rf_schema_apply_mapped([*:0]const u8, [*:0]const u8, ?*Mapper, ?MapCallback) ?[*:0]u8;
fn mapRow(mapper: *Mapper, name: [*:0]const u8, row: [*:0]const u8, ok: *c_int) callconv(.c) ?[*:0]u8 {
    abi.increfErasedCallable(mapper.function, 1);
    const result = mapper.api.transform(mapper.function, .fromSlice(std.mem.span(name), &host), .fromSlice(std.mem.span(row), &host));
    const text = if (result.tag == .Ok) result.payload_ok() else result.payload_err();
    defer text.decref(&host);
    const b = text.asSlice();
    ok.* = @intFromBool(result.tag == .Ok);
    if (b.len > 8 * 1024 * 1024 or std.mem.indexOfScalar(u8, b, 0) != null) {
        ok.* = 0;
        return null;
    }
    const ptr: [*]u8 = @ptrCast(malloc(b.len + 1) orelse return null);
    @memcpy(ptr[0..b.len], b);
    ptr[b.len] = 0;
    return @ptrCast(ptr);
}
export fn rf_roc_schema_map(ddl: abi.RocStr, ledger: abi.RocStr, callback: abi.RocErasedCallable) callconv(.c) abi.RocStr {
    var m: Mapper = .{ .function = callback, .api = calling_api };
    defer m.api.drop_transform(callback);
    return applySchema(ddl, ledger, &m);
}
export fn rf_roc_schema(ddl: abi.RocStr, ledger: abi.RocStr) callconv(.c) abi.RocStr {
    return applySchema(ddl, ledger, null);
}
fn applySchema(ddl: abi.RocStr, ledger: abi.RocStr, m: ?*Mapper) abi.RocStr {
    defer ddl.decref(&host);
    defer ledger.decref(&host);
    if (!initializing) return .fromSlice("schema migrations must run in init!", &host);
    const alloc = std.heap.c_allocator;
    if (std.mem.indexOfScalar(u8, ddl.asSlice(), 0) != null or std.mem.indexOfScalar(u8, ledger.asSlice(), 0) != null) return .fromSlice("NUL in schema", &host);
    const d = alloc.dupeSentinel(u8, ddl.asSlice(), 0) catch return .fromSlice("out of memory", &host);
    defer alloc.free(d);
    const l = alloc.dupeSentinel(u8, ledger.asSlice(), 0) catch return .fromSlice("out of memory", &host);
    defer alloc.free(l);
    const err = rf_schema_apply_mapped(d.ptr, l.ptr, m, if (m != null) &mapRow else null) orelse return .empty();
    defer sqlite3_free(err);
    return .fromSlice(std.mem.span(err), &host);
}
const AppDefaults = struct {
    address: [:0]u8,
    port: u16,
    connections: u32,
    jobs: u32,
    bytes: usize,
};
var app_defaults: ?AppDefaults = null;
var listening = false;
var exit_code = std.atomic.Value(i32).init(-1);
threadlocal var finish_code: ?u8 = null;
extern fn rf_request_stop() void;
export fn rf_roc_stop(code: u8) callconv(.c) void {
    if (active != null) finish_code = code;
}
fn requestStopAfterReply() void {
    if (finish_code) |code| {
        if (exit_code.cmpxchgStrong(-1, code, .acq_rel, .acquire) == null) rf_request_stop();
        finish_code = null;
    }
}
export fn rf_roc_configure(address: abi.RocStr, port: u16, connections: u32, jobs: u32, body: u64) callconv(.c) abi.RocStr {
    defer address.decref(&host);
    if (!initializing) return .fromSlice("configure the listener during init!", &host);
    const value = address.asSlice();
    if (value.len == 0 or value.len > 255 or std.mem.indexOfScalar(u8, value, 0) != null or connections == 0 or jobs == 0 or body > std.math.maxInt(usize))
        return .fromSlice("invalid listener settings", &host);
    if (listening) {
        const d = app_defaults orelse return .fromSlice("restart to change listener settings", &host);
        if (d.port != port or d.connections != connections or d.jobs != jobs or d.bytes != body or !std.mem.eql(u8, d.address, value))
            return .fromSlice("restart to change listener settings", &host);
        return .empty();
    }
    const owned = std.heap.c_allocator.dupeSentinel(u8, value, 0) catch return .fromSlice("out of memory", &host);
    if (app_defaults) |old| std.heap.c_allocator.free(old.address);
    app_defaults = .{ .address = owned, .port = port, .connections = connections, .jobs = jobs, .bytes = @intCast(body) };
    return .empty();
}
fn run() !c_int {
    host = abi.makeRocHost(&env);
    defer rf_guard_finished();
    defer rf_observe_shutdown();
    defer rf_effect_pool_stop();
    defer rf_view_shutdown();
    defer rf_feed_shutdown();
    if (getenv("ROC_WEB_REHEARSE")) |value| {
        if (std.mem.eql(u8, std.mem.span(value), "1")) {
            const temp = rf_rehearse_prepare() orelse return error.CannotCopyDatabase;
            defer rf_rehearse_end(temp);
            defer rf_data_stop();

            rehearsing = true;
            defer rehearsing = false;
            if (rf_generation_start() != 0) return 1;
            rf_generation_stop();
            std.debug.print("Migration rehearsal passed on a database copy.\n", .{});
            return 0;
        }
    }
    defer rf_data_stop();
    var cfg: Config = .{
        .observe_flags = rf_observe_flags(),
        .address = getenv("ROC_WEB_ADDRESS") orelse "127.0.0.1",
        .port = try number(u16, "ROC_WEB_PORT", 8080),
        .certificate = getenv("ROC_WEB_CERT"),
        .private_key = getenv("ROC_WEB_KEY"),
        .max_body_bytes = try number(usize, "ROC_WEB_BODY_BYTES", 1024 * 1024),
        .max_connections = try number(c_uint, "ROC_WEB_CONNECTIONS", 256),
        .max_jobs = try number(c_uint, "ROC_WEB_JOBS", 64),
    };
    if ((cfg.certificate == null) != (cfg.private_key == null) or cfg.max_connections == 0 or cfg.max_jobs == 0) return error.InvalidConfiguration;
    var cert_path: ?[:0]u8 = null;
    var key_path: ?[:0]u8 = null;
    defer if (cert_path) |p| std.heap.c_allocator.free(p);
    defer if (key_path) |p| std.heap.c_allocator.free(p);
    const options = try acmeOptions();
    if (options) |opt| {
        if (cfg.certificate != null) return error.ConflictingTlsConfiguration;
        try refresh();
        cert_path = try std.fmt.allocPrintSentinel(std.heap.c_allocator, "{s}/identity.pem", .{opt.state_dir}, 0);
        key_path = try std.fmt.allocPrintSentinel(std.heap.c_allocator, "{s}/identity.pem", .{opt.state_dir}, 0);
        cfg.certificate = cert_path.?.ptr;
        cfg.private_key = key_path.?.ptr;
    }
    if (cfg.certificate) |cert| {
        if (rf_cert_start(cert, cfg.private_key.?, @intFromBool(options != null)) != 0) return error.InvalidTlsKeyPair;
        cfg.configure_tls = &rf_cert_attach;
    }
    defer if (cfg.certificate != null) rf_cert_stop();
    if (rf_generation_start() != 0) return 1;
    defer {
        rf_hook_started();
        rf_generation_stop();
    }
    defer if (app_defaults) |d| std.heap.c_allocator.free(d.address);
    if (app_defaults) |d| {
        cfg.address = getenv("ROC_WEB_ADDRESS") orelse d.address.ptr;
        cfg.port = try number(u16, "ROC_WEB_PORT", d.port);
        cfg.max_connections = try number(c_uint, "ROC_WEB_CONNECTIONS", d.connections);
        cfg.max_jobs = try number(c_uint, "ROC_WEB_JOBS", d.jobs);
        cfg.max_body_bytes = try number(usize, "ROC_WEB_BODY_BYTES", d.bytes);
    }
    listening = true;
    if (rf_generation_start_jobs() != 0) return error.BackgroundJobsFailed;
    const result = rf_serve(&cfg, dispatch);
    const requested = exit_code.load(.acquire);
    return if (result == 0 and requested >= 0) requested else result;
}

export fn main() callconv(.c) c_int {
    return run() catch |err| {
        std.debug.print("server startup failed: {s}\n", .{@errorName(err)});
        return 1;
    };
}

extern fn RAND_bytes([*]u8, c_int) c_int;
extern fn CRYPTO_memcmp([*]const u8, [*]const u8, usize) c_int;
const Bytes = abi.RocListWith(u8, false);
const hex_chars = "0123456789abcdef";

export fn rf_roc_equal(a: abi.RocStr, b: abi.RocStr) callconv(.c) bool {
    defer a.decref(&host);
    defer b.decref(&host);
    const x = a.asSlice();
    const y = b.asSlice();
    return x.len == y.len and (x.len == 0 or CRYPTO_memcmp(x.ptr, y.ptr, x.len) == 0);
}
export fn rf_roc_token() callconv(.c) abi.RocStr {
    var random: [16]u8 = undefined;
    if (RAND_bytes(&random, random.len) != 1) @panic("OS entropy unavailable");
    var encoded: [32]u8 = undefined;
    for (random, 0..) |b, i| {
        encoded[2 * i] = hex_chars[b >> 4];
        encoded[2 * i + 1] = hex_chars[b & 15];
    }
    return abi.RocStr.fromSlice(&encoded, &host);
}
export fn rf_roc_hex(data: Bytes) callconv(.c) abi.RocStr {
    defer data.decref(&host);
    const input = data.items();
    const encoded = std.heap.c_allocator.alloc(u8, 2 * input.len) catch @panic("out of memory");
    defer std.heap.c_allocator.free(encoded);
    for (input, 0..) |b, i| {
        encoded[2 * i] = hex_chars[b >> 4];
        encoded[2 * i + 1] = hex_chars[b & 15];
    }
    return abi.RocStr.fromSlice(encoded, &host);
}
export fn rf_roc_unhex(text: abi.RocStr) callconv(.c) Bytes {
    defer text.decref(&host);
    const input = text.asSlice();
    if (input.len % 2 != 0) return .empty();
    const data = Bytes.allocate(input.len / 2, &host);
    for (@constCast(data.items()), 0..) |*b, i| {
        const hi = std.fmt.charToDigit(input[2 * i], 16) catch {
            data.decref(&host);
            return .empty();
        };
        const lo = std.fmt.charToDigit(input[2 * i + 1], 16) catch {
            data.decref(&host);
            return .empty();
        };
        b.* = hi * 16 + lo;
    }
    return data;
}
extern fn SHA256([*]const u8, usize, [*]u8) ?[*]u8;
export fn rf_roc_digest(text: abi.RocStr) callconv(.c) abi.RocStr {
    defer text.decref(&host);
    const input = text.asSlice();
    var sum: [32]u8 = undefined;
    if (SHA256(input.ptr, input.len, &sum) == null) @panic("SHA256 unavailable");
    var encoded: [64]u8 = undefined;
    for (sum, 0..) |b, i| {
        encoded[2 * i] = hex_chars[b >> 4];
        encoded[2 * i + 1] = hex_chars[b & 15];
    }
    return .fromSlice(&encoded, &host);
}
