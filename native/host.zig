const std = @import("std");
const abi = @import("roc_platform_abi.zig");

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
const Pull = enum(c_int) { data, wait, end, fail };
const Producer = extern struct {
    context: *anyopaque,
    length: i64,
    pull: *const fn (*anyopaque, [*]u8, usize, *usize, *c_uint) callconv(.c) Pull,
    close: *const fn (*anyopaque) callconv(.c) void,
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
};

const AppRequest = @typeInfo(@TypeOf(abi.rf_roc_respond)).@"fn".param_types[0].?;
const AppResponse = @typeInfo(@TypeOf(abi.rf_roc_respond)).@"fn".return_type.?;
var env: abi.RocEnv = .{ .allocator = std.heap.smp_allocator, .roc_io = .default() };
var host: abi.RocHost = undefined;
var context: abi.RocBox = null;

extern fn rf_serve(*const Config, *const fn (*const Request, *Response) callconv(.c) void) c_int;
extern fn rf_response_free(*Response) void;
extern fn malloc(usize) ?*anyopaque;
extern fn calloc(usize, usize) ?*anyopaque;
extern fn free(?*anyopaque) void;
extern fn getenv([*:0]const u8) ?[*:0]const u8;
extern fn rf_storage([*:0]const u8, [*:0]const u8) ?[*:0]u8;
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
    const allocator = std.heap.c_allocator;
    const op = try allocator.dupeSentinel(u8, operation, 0);
    defer allocator.free(op);
    const json = try allocator.dupeSentinel(u8, argument, 0);
    defer allocator.free(json);
    const reply = (if (std.mem.startsWith(u8, op, "db.")) rf_storage(op.ptr, json.ptr) else rf_effect(op.ptr, json.ptr)) orelse return error.OutOfMemory;
    defer free(reply);
    return abi.RocStr.fromSlice(std.mem.span(reply), &host);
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
    has_source: bool = true,
    event: abi.RocListWith(u8, false) = .empty(),
    offset: usize = 0,
    delay: c_uint = 0,
    generation: u64 = 0,

    fn advance(self: *EventStream) !void {
        self.has_source = false;
        self.generation +%= 1;
        const step = abi.rf_roc_advance(self.source, self.generation);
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
                self.has_source = true;
                if (self.event.len() > 1024 * 1024 or payload.wait_millis > 86_400_000) return error.StreamLimit;
                self.delay = @intCast(payload.wait_millis);
            },
            .WaitToHost => {
                const payload = step.payload_wait_to_host();
                self.source = payload.source;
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
                return .wait;
            }
            if (!self.has_source) return .end;
            self.advance() catch return .fail;
        }
    }

    fn close(raw: *anyopaque) callconv(.c) void {
        const self: *EventStream = @ptrCast(@alignCast(raw));
        if (self.has_source) abi.rf_roc_drop_source(self.source);
        self.event.decref(&host);
        std.heap.c_allocator.destroy(self);
    }

    fn create(source: abi.RocErasedCallable) !*Producer {
        const self = std.heap.c_allocator.create(EventStream) catch |err| {
            abi.rf_roc_drop_source(source);
            return err;
        };
        self.* = .{ .source = source };
        errdefer close(self);
        try self.advance();
        const prod: *Producer = @ptrCast(@alignCast(malloc(@sizeOf(Producer)) orelse return error.OutOfMemory));
        prod.* = .{ .context = self, .length = -1, .pull = pull, .close = close };
        return prod;
    }
};

const Plan = union(enum) { buffer, events: abi.RocErasedCallable, file: abi.RocStr };
threadlocal var response_plan: Plan = .buffer;

fn discardPlan() void {
    switch (response_plan) {
        .buffer => {},
        .events => |source| abi.rf_roc_drop_source(source),
        .file => |path| path.decref(&host),
    }
    response_plan = .buffer;
}

export fn rf_roc_stream(source: abi.RocErasedCallable) callconv(.c) void {
    discardPlan();
    response_plan = .{ .events = source };
}
export fn rf_roc_file(path: abi.RocStr) callconv(.c) void {
    discardPlan();
    response_plan = .{ .file = path };
}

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
    defer discardPlan();
    abi.increfBox(context, 1);
    const reply = abi.rf_roc_respond(toApp(req), context);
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

fn run() !c_int {
    const cfg: Config = .{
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
    host = abi.makeRocHost(&env);
    const init = abi.rf_roc_init();
    if (init.tag == .Err) {
        const message = init.payload_err();
        defer message.decref(&host);
        std.debug.print("init failed: {s}\n", .{message.asSlice()});
        return 1;
    }
    context = init.payload_ok();
    defer abi.rf_roc_shutdown(context);
    return rf_serve(&cfg, dispatch);
}

export fn main() callconv(.c) c_int {
    return run() catch |err| {
        std.debug.print("server startup failed: {s}\n", .{@errorName(err)});
        return 1;
    };
}
