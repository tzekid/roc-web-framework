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
const Request = extern struct {
    method: Slice,
    target: Slice,
    body: Slice,
    headers: ?[*]const Header,
    header_count: usize,
};
const Response = extern struct {
    status: c_uint = 500,
    body: Slice = .{},
    headers: ?[*]Header = null,
    header_count: usize = 0,
    producer: ?*Producer = null,
};
const Pull = enum(c_int) { data, wait, end, fail, revision };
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
    on_drain: ?*const fn () callconv(.c) void = &rf_drain_started,
    heap_pressure: ?*const fn (u64) callconv(.c) void = &rf_heap_pressure,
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
};
const App = struct { api: Api, context: abi.RocBox };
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
extern fn rf_generation_stop() void;
threadlocal var calling_api: Api = .{};
threadlocal var initializing = false;
var rehearsing = false;
threadlocal var active: ?*Generation = null;

export fn rf_create_app(symbols: ?[*]*anyopaque) callconv(.c) ?*App {
    const api: Api = if (symbols) |v| .{
        .init = @ptrCast(@alignCast(v[0])),
        .respond = @ptrCast(@alignCast(v[1])),
        .shutdown = @ptrCast(@alignCast(v[2])),
        .advance = @ptrCast(@alignCast(v[3])),
        .drop = @ptrCast(@alignCast(v[4])),
        .transform = @ptrCast(@alignCast(v[5])),
        .drop_transform = @ptrCast(@alignCast(v[6])),
    } else .{};
    const state = std.heap.c_allocator.create(App) catch return null;
    const prev_api = calling_api;
    calling_api = api;
    defer calling_api = prev_api;
    initializing = true;
    defer initializing = false;
    const init = api.init();
    if (init.tag == .Err) {
        const message = init.payload_err();
        defer message.decref(&host);
        std.debug.print("init failed: {s}\n", .{message.asSlice()});
        std.heap.c_allocator.destroy(state);
        return null;
    }
    state.* = .{ .api = api, .context = init.payload_ok() };
    return state;
}
export fn rf_destroy_app(app: *App) callconv(.c) void {
    const prev = calling_api;
    calling_api = app.api;
    defer calling_api = prev;
    app.api.shutdown(app.context);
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
extern fn rf_upload_effect(?*anyopaque, [*:0]const u8, [*:0]const u8) ?[*:0]u8;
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
    const allocator = std.heap.c_allocator;
    const op = try allocator.dupeSentinel(u8, operation, 0);
    defer allocator.free(op);
    const json = try allocator.dupeSentinel(u8, argument, 0);
    defer allocator.free(json);
    const reply = (if (std.mem.startsWith(u8, op, "db.")) rf_data_call(op.ptr, json.ptr) else if (std.mem.startsWith(u8, op, "passkeys.")) rf_optional(op.ptr, json.ptr) else if (std.mem.startsWith(u8, op, "view.")) rf_view(op.ptr, json.ptr) else if (std.mem.startsWith(u8, op, "upload.")) rf_upload_effect(null, op.ptr, json.ptr) else rf_effect(op.ptr, json.ptr)) orelse return error.OutOfMemory;
    defer free(reply);
    const result = std.mem.span(reply);
    if (std.mem.startsWith(u8, result, "{\"ok\":") and
        (std.mem.eql(u8, op, "db.command") or std.mem.eql(u8, op, "db.ingest") or std.mem.eql(u8, op, "db.restore") or std.mem.eql(u8, op, "db.prune_events")))
        rf_notify_commit();
    return abi.RocStr.fromSlice(result, &host);
}

export fn rf_roc_perform(operation: abi.RocStr, argument: abi.RocStr) callconv(.c) abi.RocStr {
    defer operation.decref(&host);
    defer argument.decref(&host);
    return perform(operation.asSlice(), argument.asSlice()) catch abi.RocStr.fromSlice("{\"error\":\"invalid effect argument or allocation failure\"}", &host);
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
        self.epoch = rf_wake_epoch();
        self.has_source = false;
        self.generation +%= 1;
        const prev = calling_api;
        calling_api = rf_generation_state(self.owner).api;
        defer calling_api = prev;
        const step = rf_generation_state(self.owner).api.advance(self.source, self.generation);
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
extern fn rf_observe(c_uint, u64, c_uint) callconv(.c) void;

fn dispatch(req: *const Request, res: *Response) callconv(.c) void {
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
    const reply = app.api.respond(toApp(req), app.context);
    defer reply.decref(&host);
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
    defer rf_effect_pool_stop();
    defer rf_view_shutdown();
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
        .observe = rf_observe,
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
