//! Standalone stdin->stdout CLI bridge for the opt-in passkey verifier.
//! Executes the exact same `passkeys_ffi.dispatchJson` protocol as `rf_passkeys_effect`.
const std = @import("std");
const ffi = @import("passkeys_ffi.zig");

const max_stdin_bytes: usize = 256 * 1024;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var args_it = try init.minimal.args.iterateAllocator(gpa);
    defer args_it.deinit();
    _ = args_it.next();
    const operation = args_it.next() orelse "";

    var in_buf: [8192]u8 = undefined;
    var stdin_reader = std.Io.File.stdin().reader(io, &in_buf);
    const body = stdin_reader.interface.allocRemaining(gpa, .limited(max_stdin_bytes)) catch |err| {
        var err_buf: [256]u8 = undefined;
        var out_w = std.Io.File.stdout().writer(io, &err_buf);
        try out_w.interface.print("{{\"error\":\"stdin_failed: {s}\"}}\n", .{@errorName(err)});
        try out_w.interface.flush();
        return;
    };
    defer gpa.free(body);

    const reply = try ffi.dispatchJson(io, gpa, operation, body);
    defer gpa.free(reply);

    var out_buf: [8192]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &out_buf);
    try stdout_writer.interface.writeAll(reply);
    try stdout_writer.interface.flush();
}
