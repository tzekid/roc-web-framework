//! Server-side WebAuthn / passkey verification wrapping uzyn/passcay + r4gus/zbor.
//!
//! Security properties enforced here:
//! - Bounded input sizes before decoding or CBOR/JSON parsing.
//! - Rejects cross-origin iframe ceremonies (`crossOrigin == true` or `topOrigin != null`).
//! - Exact origin verification against a non-empty per-RP configured `allowed_origins` list.
//! - Exact RP ID SHA-256 hash verification, UP enforcement, configurable UV enforcement.
//! - COSE public-key algorithm allowlist (`ES256` -7, `RS256` -257, `EdDSA` -8).
//! - WebAuthn L3 backup flag validation (rejects `BS=1` without `BE=1`, and optional `BE` continuity).
//! - Synced vs device-bound counter semantics:
//!   - Device-bound (`backup_eligible == false`): enforces monotonic counter when `known_sign_count > 0`
//!     (rejects `sign_count <= known_sign_count` with `error.SignCountRegression`).
//!   - Synced passkeys (`backup_eligible == true`): permits zero and non-monotonic counters across
//!     synced devices while recording high-water `recommended_sign_count = @max(new, known)` and
//!     flagging `sign_count_regressed` as a risk signal.
const std = @import("std");
const passcay = @import("passcay");
const zbor = @import("zbor");

const Allocator = std.mem.Allocator;

pub const max_client_data_bytes: usize = 16 * 1024;
pub const max_attestation_bytes: usize = 128 * 1024;
pub const max_authenticator_data_bytes: usize = 8 * 1024;
pub const max_signature_bytes: usize = 8 * 1024;
pub const max_credential_id_bytes: usize = 1024;
pub const max_public_key_bytes: usize = 4096;

pub const flag_user_present: u8 = 0x01;
pub const flag_user_verified: u8 = 0x04;
pub const flag_backup_eligible: u8 = 0x08;
pub const flag_backup_state: u8 = 0x10;

pub const RegistrationInput = struct {
    attestation_object: []const u8,
    client_data_json: []const u8,
    expected_challenge: []const u8,
    allowed_origins: []const []const u8,
    rp_id: []const u8,
    require_user_verification: bool = true,
};

pub const RegistrationResult = struct {
    credential_id: []const u8,
    public_key: []const u8,
    algorithm: i32,
    sign_count: u32,
    aaguid: []const u8,
    backup_eligible: bool,
    backup_state: bool,
    origin: []const u8,

    pub fn deinit(self: RegistrationResult, gpa: Allocator) void {
        gpa.free(self.credential_id);
        gpa.free(self.public_key);
        gpa.free(self.aaguid);
        gpa.free(self.origin);
    }
};

pub const AssertionInput = struct {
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

pub const AssertionResult = struct {
    sign_count: u32,
    recommended_sign_count: u32,
    backup_eligible: bool,
    backup_state: bool,
    sign_count_regressed: bool,
    origin: []const u8,

    pub fn deinit(self: AssertionResult, gpa: Allocator) void {
        gpa.free(self.origin);
    }
};

pub fn verifyRegistration(gpa: Allocator, input: RegistrationInput) !RegistrationResult {
    if (input.rp_id.len == 0) return error.MissingRpId;
    if (input.expected_challenge.len == 0) return error.MissingChallenge;
    if (input.allowed_origins.len == 0) return error.MissingAllowedOrigins;

    try validateEncodedSize(input.client_data_json, max_client_data_bytes);
    try validateEncodedSize(input.attestation_object, max_attestation_bytes);

    const matched_origin = try guardAndMatchOrigin(gpa, input.client_data_json, input.allowed_origins);
    errdefer gpa.free(matched_origin);

    const verified = try passcay.register.verify(gpa, .{
        .attestation_object = input.attestation_object,
        .client_data_json = input.client_data_json,
    }, .{
        .challenge = input.expected_challenge,
        .origin = matched_origin,
        .rp_id = input.rp_id,
        .require_user_verification = input.require_user_verification,
        .require_user_presence = true,
        .attestation = null,
    });
    defer verified.deinit(gpa);

    try validateEncodedSize(verified.credential_id, max_credential_id_bytes);
    try validateEncodedSize(verified.public_key, max_public_key_bytes);

    const raw_pk = try passcay.util.decodeBase64Url(gpa, verified.public_key);
    defer gpa.free(raw_pk);
    const alg = try coseAlgorithm(raw_pk);
    if (alg != -7 and alg != -257 and alg != -8) return error.UnsupportedAlgorithm;

    try validateBackupFlags(verified.flags);

    const cred_id = try gpa.dupe(u8, verified.credential_id);
    errdefer gpa.free(cred_id);
    const pub_key = try gpa.dupe(u8, verified.public_key);
    errdefer gpa.free(pub_key);
    const aaguid = try gpa.dupe(u8, verified.aaguid);
    errdefer gpa.free(aaguid);

    return .{
        .credential_id = cred_id,
        .public_key = pub_key,
        .algorithm = alg,
        .sign_count = verified.sign_count,
        .aaguid = aaguid,
        .backup_eligible = hasFlag(verified.flags, flag_backup_eligible),
        .backup_state = hasFlag(verified.flags, flag_backup_state),
        .origin = matched_origin,
    };
}

pub fn verifyAssertion(gpa: Allocator, input: AssertionInput) !AssertionResult {
    if (input.rp_id.len == 0) return error.MissingRpId;
    if (input.expected_challenge.len == 0) return error.MissingChallenge;
    if (input.allowed_origins.len == 0) return error.MissingAllowedOrigins;

    try validateEncodedSize(input.client_data_json, max_client_data_bytes);
    try validateEncodedSize(input.authenticator_data, max_authenticator_data_bytes);
    try validateEncodedSize(input.signature, max_signature_bytes);
    try validateEncodedSize(input.public_key, max_public_key_bytes);

    const matched_origin = try guardAndMatchOrigin(gpa, input.client_data_json, input.allowed_origins);
    errdefer gpa.free(matched_origin);

    const verified = try passcay.auth.verify(gpa, .{
        .authenticator_data = input.authenticator_data,
        .client_data_json = input.client_data_json,
        .signature = input.signature,
    }, .{
        .public_key = input.public_key,
        .challenge = input.expected_challenge,
        .origin = matched_origin,
        .rp_id = input.rp_id,
        .require_user_verification = input.require_user_verification,
        .require_user_presence = true,
        // Enforced below with explicit WebAuthn L3 synced-vs-device-bound semantics.
        .enable_sign_count_check = false,
        .known_sign_count = input.known_sign_count,
    });
    defer verified.deinit(gpa);

    try validateBackupFlags(verified.flags);

    const assert_be = hasFlag(verified.flags, flag_backup_eligible);
    const assert_bs = hasFlag(verified.flags, flag_backup_state);
    if (input.stored_backup_eligible) |stored_be| {
        if (stored_be != assert_be) return error.BackupEligibilityChanged;
    }

    const effective_be = input.stored_backup_eligible orelse assert_be;
    const new_count = verified.sign_count;
    const known_count = input.known_sign_count;

    // WebAuthn Level 3 counter semantics:
    // - Device-bound keys (BE=0): monotonic counter enforced whenever known_count > 0.
    // - Synced passkeys (BE=1): counters may remain 0 or not advance monotonically across
    //   synced devices; record max(new, known) and report regressions as an audit signal.
    if (!effective_be or input.strict_synced_sign_count) {
        if (known_count > 0 and new_count <= known_count) {
            return error.SignCountRegression;
        }
    }

    const regressed = known_count > 0 and new_count > 0 and new_count <= known_count;
    return .{
        .sign_count = new_count,
        .recommended_sign_count = @max(new_count, known_count),
        .backup_eligible = effective_be,
        .backup_state = assert_bs,
        .sign_count_regressed = regressed,
        .origin = matched_origin,
    };
}

fn validateEncodedSize(value: []const u8, max_decoded: usize) !void {
    if (value.len == 0) return error.MissingWebAuthnField;
    if (value.len > (max_decoded * 4 / 3) + 8) return error.WebAuthnFieldTooLarge;
}

const ClientDataGuard = struct {
    origin: []const u8,
    crossOrigin: ?bool = null,
    topOrigin: ?[]const u8 = null,
};

fn guardAndMatchOrigin(gpa: Allocator, encoded_client_data: []const u8, allowed_origins: []const []const u8) ![]const u8 {
    const decoded = try passcay.util.decodeBase64Url(gpa, encoded_client_data);
    defer gpa.free(decoded);
    if (decoded.len > max_client_data_bytes) return error.WebAuthnFieldTooLarge;

    const parsed = std.json.parseFromSlice(ClientDataGuard, gpa, decoded, .{
        .ignore_unknown_fields = true,
    }) catch return error.InvalidClientDataJson;
    defer parsed.deinit();

    if (parsed.value.crossOrigin orelse false) return error.CrossOriginCeremony;
    if (parsed.value.topOrigin != null) return error.CrossOriginCeremony;

    for (allowed_origins) |allowed| {
        if (std.mem.eql(u8, parsed.value.origin, allowed)) {
            return try gpa.dupe(u8, allowed);
        }
    }
    return error.OriginMismatch;
}

fn validateBackupFlags(flags: u8) !void {
    if (hasFlag(flags, flag_backup_state) and !hasFlag(flags, flag_backup_eligible)) {
        return error.InvalidBackupFlags;
    }
}

fn coseAlgorithm(cose_key_bytes: []const u8) !i32 {
    const item = zbor.DataItem.new(cose_key_bytes) catch return error.InvalidCoseKey;
    var map = item.map() orelse return error.InvalidCoseKey;
    while (map.next()) |pair| {
        const label = pair.key.int() orelse continue;
        if (label != 3) continue;
        const val = pair.value.int() orelse return error.InvalidCoseKey;
        if (val < std.math.minInt(i32) or val > std.math.maxInt(i32)) return error.UnsupportedAlgorithm;
        return @intCast(val);
    }
    return error.InvalidCoseKey;
}

fn hasFlag(flags: u8, mask: u8) bool {
    return (flags & mask) != 0;
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

fn b64url(gpa: Allocator, raw: []const u8) ![]u8 {
    const n = std.base64.url_safe_no_pad.Encoder.calcSize(raw.len);
    const out = try gpa.alloc(u8, n);
    _ = std.base64.url_safe_no_pad.Encoder.encode(out, raw);
    return out;
}

/// Build a valid ES256 COSE_Key CBOR map for test vectors (using Zig stdlib crypto only).
fn encodeTestEs256CoseKey(gpa: Allocator, x: [32]u8, y: [32]u8) ![]u8 {
    // CBOR map(5): {1: 2, 3: -7, -1: 1, -2: bstr(32), -3: bstr(32)}
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    try buf.append(gpa, 0xA5); // map(5)
    try buf.appendSlice(gpa, &.{ 0x01, 0x02 }); // 1: 2 (EC2)
    try buf.appendSlice(gpa, &.{ 0x03, 0x26 }); // 3: -7 (ES256)
    try buf.appendSlice(gpa, &.{ 0x20, 0x01 }); // -1: 1 (P-256)
    try buf.appendSlice(gpa, &.{ 0x21, 0x58, 0x20 }); // -2: bytes(32)
    try buf.appendSlice(gpa, &x);
    try buf.appendSlice(gpa, &.{ 0x22, 0x58, 0x20 }); // -3: bytes(32)
    try buf.appendSlice(gpa, &y);
    return buf.toOwnedSlice(gpa);
}

fn signTestAssertion(
    gpa: Allocator,
    kp: std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair,
    rp_id: []const u8,
    flags: u8,
    sign_count: u32,
    challenge: []const u8,
    origin: []const u8,
) !struct { auth_data_b64: []u8, client_data_b64: []u8, sig_b64: []u8 } {
    var auth_data: [37]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(rp_id, auth_data[0..32], .{});
    auth_data[32] = flags;
    std.mem.writeInt(u32, auth_data[33..37], sign_count, .big);

    const cd_json = try std.fmt.allocPrint(
        gpa,
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{s}\",\"origin\":\"{s}\"}}",
        .{ challenge, origin },
    );
    defer gpa.free(cd_json);

    var cd_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cd_json, &cd_hash, .{});

    var signed_msg: [69]u8 = undefined;
    @memcpy(signed_msg[0..37], &auth_data);
    @memcpy(signed_msg[37..69], &cd_hash);

    const sig = try kp.sign(&signed_msg, null);
    var der_buf: [std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
    const der_sig = sig.toDer(&der_buf);

    return .{
        .auth_data_b64 = try b64url(gpa, &auth_data),
        .client_data_b64 = try b64url(gpa, cd_json),
        .sig_b64 = try b64url(gpa, der_sig),
    };
}

test "guard rejects crossOrigin and topOrigin and checks multi-origin allowlist" {
    const gpa = std.testing.allocator;
    const cross = try b64url(gpa, "{\"type\":\"webauthn.get\",\"challenge\":\"c\",\"origin\":\"https://a.example\",\"crossOrigin\":true}");
    defer gpa.free(cross);
    try std.testing.expectError(error.CrossOriginCeremony, guardAndMatchOrigin(gpa, cross, &.{"https://a.example"}));

    const top = try b64url(gpa, "{\"type\":\"webauthn.get\",\"challenge\":\"c\",\"origin\":\"https://a.example\",\"topOrigin\":\"https://parent.example\"}");
    defer gpa.free(top);
    try std.testing.expectError(error.CrossOriginCeremony, guardAndMatchOrigin(gpa, top, &.{"https://a.example"}));

    const ok_b = try b64url(gpa, "{\"type\":\"webauthn.get\",\"challenge\":\"c\",\"origin\":\"https://b.example\"}");
    defer gpa.free(ok_b);
    const matched = try guardAndMatchOrigin(gpa, ok_b, &.{ "https://a.example", "https://b.example" });
    defer gpa.free(matched);
    try std.testing.expectEqualStrings("https://b.example", matched);

    try std.testing.expectError(error.OriginMismatch, guardAndMatchOrigin(gpa, ok_b, &.{"https://a.example"}));
}

test "backup flags reject BS without BE" {
    try std.testing.expectError(error.InvalidBackupFlags, validateBackupFlags(flag_backup_state));
    try validateBackupFlags(flag_backup_eligible);
    try validateBackupFlags(flag_backup_eligible | flag_backup_state);
}

test "synced passkey vs device-bound counter semantics and BE immutability" {
    const gpa = std.testing.allocator;
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const kp = Ecdsa.KeyPair.generate(std.testing.io);
    const uncompressed = kp.public_key.toUncompressedSec1();
    const cose_bytes = try encodeTestEs256CoseKey(gpa, uncompressed[1..33].*, uncompressed[33..65].*);
    defer gpa.free(cose_bytes);
    const pk_b64 = try b64url(gpa, cose_bytes);
    defer gpa.free(pk_b64);

    const origins = &[_][]const u8{ "http://localhost:8080", "https://app.example" };

    // 1. Synced passkey (BE=1, BS=1): sign_count=0 allowed even when known=0; regression flagged, not rejected
    const synced_flags: u8 = flag_user_present | flag_user_verified | flag_backup_eligible | flag_backup_state;
    const a1 = try signTestAssertion(gpa, kp, "localhost", synced_flags, 0, "chal-1", "http://localhost:8080");
    defer gpa.free(a1.auth_data_b64);
    defer gpa.free(a1.client_data_b64);
    defer gpa.free(a1.sig_b64);

    const r1 = try verifyAssertion(gpa, .{
        .authenticator_data = a1.auth_data_b64,
        .client_data_json = a1.client_data_b64,
        .signature = a1.sig_b64,
        .public_key = pk_b64,
        .expected_challenge = "chal-1",
        .allowed_origins = origins,
        .rp_id = "localhost",
        .known_sign_count = 0,
        .stored_backup_eligible = true,
    });
    defer r1.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), r1.recommended_sign_count);
    try std.testing.expect(r1.backup_eligible);
    try std.testing.expect(r1.backup_state);
    try std.testing.expect(!r1.sign_count_regressed);

    // Synced passkey non-monotonic counter (known=10, new=5): succeeds, keeps max=10, flags regression
    const a2 = try signTestAssertion(gpa, kp, "localhost", synced_flags, 5, "chal-2", "http://localhost:8080");
    defer gpa.free(a2.auth_data_b64);
    defer gpa.free(a2.client_data_b64);
    defer gpa.free(a2.sig_b64);

    const r2 = try verifyAssertion(gpa, .{
        .authenticator_data = a2.auth_data_b64,
        .client_data_json = a2.client_data_b64,
        .signature = a2.sig_b64,
        .public_key = pk_b64,
        .expected_challenge = "chal-2",
        .allowed_origins = origins,
        .rp_id = "localhost",
        .known_sign_count = 10,
        .stored_backup_eligible = true,
    });
    defer r2.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 10), r2.recommended_sign_count);
    try std.testing.expect(r2.sign_count_regressed);

    // Flipping BE on assertion must fail BackupEligibilityChanged
    try std.testing.expectError(error.BackupEligibilityChanged, verifyAssertion(gpa, .{
        .authenticator_data = a2.auth_data_b64,
        .client_data_json = a2.client_data_b64,
        .signature = a2.sig_b64,
        .public_key = pk_b64,
        .expected_challenge = "chal-2",
        .allowed_origins = origins,
        .rp_id = "localhost",
        .known_sign_count = 10,
        .stored_backup_eligible = false,
    }));

    // 2. Device-bound key (BE=0): counter regression (known=10, new=10 or 5) MUST fail!
    const hw_flags: u8 = flag_user_present | flag_user_verified;
    const a3 = try signTestAssertion(gpa, kp, "localhost", hw_flags, 10, "chal-3", "http://localhost:8080");
    defer gpa.free(a3.auth_data_b64);
    defer gpa.free(a3.client_data_b64);
    defer gpa.free(a3.sig_b64);

    try std.testing.expectError(error.SignCountRegression, verifyAssertion(gpa, .{
        .authenticator_data = a3.auth_data_b64,
        .client_data_json = a3.client_data_b64,
        .signature = a3.sig_b64,
        .public_key = pk_b64,
        .expected_challenge = "chal-3",
        .allowed_origins = origins,
        .rp_id = "localhost",
        .known_sign_count = 10,
        .stored_backup_eligible = false,
    }));

    // Device-bound monotonic advance (known=10, new=11) succeeds
    const a4 = try signTestAssertion(gpa, kp, "localhost", hw_flags, 11, "chal-4", "http://localhost:8080");
    defer gpa.free(a4.auth_data_b64);
    defer gpa.free(a4.client_data_b64);
    defer gpa.free(a4.sig_b64);

    const r4 = try verifyAssertion(gpa, .{
        .authenticator_data = a4.auth_data_b64,
        .client_data_json = a4.client_data_b64,
        .signature = a4.sig_b64,
        .public_key = pk_b64,
        .expected_challenge = "chal-4",
        .allowed_origins = origins,
        .rp_id = "localhost",
        .known_sign_count = 10,
        .stored_backup_eligible = false,
    });
    defer r4.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 11), r4.recommended_sign_count);
    try std.testing.expect(!r4.sign_count_regressed);
}
