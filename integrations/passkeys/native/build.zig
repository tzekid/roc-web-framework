const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const zbor_mod = b.createModule(.{
        .root_source_file = b.path("../vendor/zbor/src/main.zig"),
        .target = target,
        .optimize = optimize,
    });

    const passcay_mod = b.createModule(.{
        .root_source_file = b.path("../vendor/passcay/src/public.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "zbor", .module = zbor_mod },
        },
    });

    // 1. Static C-ABI archive (`libpasskeys.a` / `passkeys.lib`) for optional host linking (`RF_ENABLE_PASSKEYS=ON`)
    const ffi_mod = b.createModule(.{
        .root_source_file = b.path("passkeys_ffi.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "passcay", .module = passcay_mod },
            .{ .name = "zbor", .module = zbor_mod },
        },
    });
    const lib = b.addLibrary(.{
        .name = "passkeys",
        .linkage = .static,
        .root_module = ffi_mod,
    });
    b.installArtifact(lib);

    // 2. Thin CLI bridge (`passkeys-verify`) sharing the exact same `dispatchJson` logic
    const cli_mod = b.createModule(.{
        .root_source_file = b.path("passkeys_cli.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "passcay", .module = passcay_mod },
            .{ .name = "zbor", .module = zbor_mod },
        },
    });
    const cli = b.addExecutable(.{
        .name = "passkeys-verify",
        .root_module = cli_mod,
    });
    b.installArtifact(cli);

    // 3. Tests: upstream passcay test suite + verifier.zig + passkeys_ffi.zig C ABI tests
    const test_step = b.step("test", "Run upstream passcay, verifier, and FFI unit tests");

    const passcay_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("../vendor/passcay/src/test_entry.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zbor", .module = zbor_mod },
            },
        }),
    });
    test_step.dependOn(&b.addRunArtifact(passcay_tests).step);

    const verifier_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("verifier.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "passcay", .module = passcay_mod },
                .{ .name = "zbor", .module = zbor_mod },
            },
        }),
    });
    test_step.dependOn(&b.addRunArtifact(verifier_tests).step);

    const ffi_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("passkeys_ffi.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "passcay", .module = passcay_mod },
                .{ .name = "zbor", .module = zbor_mod },
            },
        }),
    });
    test_step.dependOn(&b.addRunArtifact(ffi_tests).step);
}
