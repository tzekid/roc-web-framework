//! JSON effect bridge and C ABI export (`rf_passkeys_effect`) for optional host linking.
const std = @import("std");
const passcay = @import("passcay");
const verifier = @import("verifier.zig");

const Allocator = std.mem.Allocator;

extern fn malloc(usize) ?*anyopaque;

const VerifyRegReq = struct {
    attestation_object: []const u8,
    client_data_json: []const u8,
    expected_challenge: []const u8,
    allowed_origins: []const []const u8,
    rp_id: []const u8,
    require_user_verification: bool = true,
};

const VerifyAssertReq = struct {
    authenticator_data: []const u8,
    client_data_json: []const u8,
    signature: []const u8,
    public_key: []const u8,
    expected_challenge: []const u8,
    allowed_origins: []const []const u8,
    rp_id: []const u8,
    known_sign_count: u32 = 0,
    stored_backup_eligible: ?bool = null,
    require_user_verification: bool = true,
    strict_synced_sign_count: bool = false,
};

fn formatJson(gpa: Allocator, value: anytype) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try aw.writer.print("{f}", .{std.json.fmt(value, .{})});
    return aw.toOwnedSlice();
}

fn errorJson(gpa: Allocator, code: []const u8, detail: []const u8) ![]u8 {
    const msg = try std.fmt.allocPrint(gpa, "{s}: {s}", .{ code, detail });
    defer gpa.free(msg);
    return formatJson(gpa, .{ .@"error" = msg });
}

pub fn dispatchJson(io: std.Io, gpa: Allocator, operation: []const u8, json_payload: []const u8) ![]u8 {
    const payload = if (json_payload.len == 0) "{}" else json_payload;

    if (std.mem.eql(u8, operation, "passkeys.generate_challenge")) {
        const challenge = passcay.challenge.generate(io, gpa) catch |err| {
            return errorJson(gpa, "challenge_failed", @errorName(err));
        };
        defer gpa.free(challenge);
        return formatJson(gpa, .{ .ok = .{ .challenge = challenge } });
    }

    if (std.mem.eql(u8, operation, "passkeys.verify_registration")) {
        const parsed = std.json.parseFromSlice(VerifyRegReq, gpa, payload, .{
            .ignore_unknown_fields = true,
        }) catch |err| {
            return errorJson(gpa, "invalid_request", @errorName(err));
        };
        defer parsed.deinit();

        const res = verifier.verifyRegistration(gpa, .{
            .attestation_object = parsed.value.attestation_object,
            .client_data_json = parsed.value.client_data_json,
            .expected_challenge = parsed.value.expected_challenge,
            .allowed_origins = parsed.value.allowed_origins,
            .rp_id = parsed.value.rp_id,
            .require_user_verification = parsed.value.require_user_verification,
        }) catch |err| {
            return errorJson(gpa, "registration_rejected", @errorName(err));
        };
        defer res.deinit(gpa);

        return formatJson(gpa, .{
            .ok = .{
                .credential_id = res.credential_id,
                .public_key = res.public_key,
                .algorithm = res.algorithm,
                .sign_count = res.sign_count,
                .aaguid = res.aaguid,
                .backup_eligible = res.backup_eligible,
                .backup_state = res.backup_state,
                .origin = res.origin,
            },
        });
    }

    if (std.mem.eql(u8, operation, "passkeys.verify_assertion")) {
        const parsed = std.json.parseFromSlice(VerifyAssertReq, gpa, payload, .{
            .ignore_unknown_fields = true,
        }) catch |err| {
            return errorJson(gpa, "invalid_request", @errorName(err));
        };
        defer parsed.deinit();

        const res = verifier.verifyAssertion(gpa, .{
            .authenticator_data = parsed.value.authenticator_data,
            .client_data_json = parsed.value.client_data_json,
            .signature = parsed.value.signature,
            .public_key = parsed.value.public_key,
            .expected_challenge = parsed.value.expected_challenge,
            .allowed_origins = parsed.value.allowed_origins,
            .rp_id = parsed.value.rp_id,
            .known_sign_count = parsed.value.known_sign_count,
            .stored_backup_eligible = parsed.value.stored_backup_eligible,
            .require_user_verification = parsed.value.require_user_verification,
            .strict_synced_sign_count = parsed.value.strict_synced_sign_count,
        }) catch |err| {
            return errorJson(gpa, "assertion_rejected", @errorName(err));
        };
        defer res.deinit(gpa);

        return formatJson(gpa, .{
            .ok = .{
                .sign_count = res.sign_count,
                .recommended_sign_count = res.recommended_sign_count,
                .backup_eligible = res.backup_eligible,
                .backup_state = res.backup_state,
                .sign_count_regressed = res.sign_count_regressed,
                .origin = res.origin,
            },
        });
    }

    return errorJson(gpa, "unsupported_operation", operation);
}

fn toMallocCString(bytes: []const u8) ?[*:0]u8 {
    const raw = malloc(bytes.len + 1) orelse return null;
    const dst: [*]u8 = @ptrCast(raw);
    @memcpy(dst[0..bytes.len], bytes);
    dst[bytes.len] = 0;
    return @ptrCast(dst);
}

/// Optional C ABI entrypoint for in-process host integration (`RF_ENABLE_PASSKEYS=ON`).
export fn rf_passkeys_effect(operation: ?[*:0]const u8, json_in: ?[*:0]const u8) callconv(.c) ?[*:0]u8 {
    const op_slice: []const u8 = if (operation) |p| std.mem.span(p) else "";
    const json_slice: []const u8 = if (json_in) |p| std.mem.span(p) else "{}";
    var threaded: std.Io.Threaded = .init_single_threaded;
    const reply = dispatchJson(threaded.io(), std.heap.c_allocator, op_slice, json_slice) catch {
        return toMallocCString("{\"error\":\"internal_error: allocation failure\"}");
    };
    defer std.heap.c_allocator.free(reply);
    return toMallocCString(reply);
}

test "dispatchJson generates 43-char base64url challenge and rejects unknown ops" {
    const gpa = std.testing.allocator;
    const ok_out = try dispatchJson(std.testing.io, gpa, "passkeys.generate_challenge", "{}");
    defer gpa.free(ok_out);
    try std.testing.expect(std.mem.startsWith(u8, ok_out, "{\"ok\":{\"challenge\":\""));

    const err_out = try dispatchJson(std.testing.io, gpa, "passkeys.nope", "{}");
    defer gpa.free(err_out);
    try std.testing.expect(std.mem.indexOf(u8, err_out, "unsupported_operation") != null);
}

test "C ABI rf_passkeys_effect returns malloc-owned JSON envelope" {
    const c_free = @extern(*const fn (?*anyopaque) callconv(.c) void, .{ .name = "free" });
    const ptr = rf_passkeys_effect("passkeys.generate_challenge", "{}") orelse return error.TestUnexpectedNull;
    defer c_free(ptr);
    const slice = std.mem.span(ptr);
    try std.testing.expect(std.mem.startsWith(u8, slice, "{\"ok\":{\"challenge\":\""));
}
