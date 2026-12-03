#!/usr/bin/env python3
"""Install, verify, inspect, and link against prebuilt native host SDK bundles.

Responsibilities:
- Strict qualification and integrity verification of SDK bundles and installed directories
  (SHA-256 checksum manifest, archive traversal safety, binary format + CPU arch inspection
  of host object, native runtime objects, and every static archive member, required notices,
  and leak prevention for private/temporary paths, credentials, and unrelated artifacts).
- Isolated installation into a target directory.
- Compiling and linking any Roc application against an installed SDK using `roc build` +
  `zig cc` as linker driver, with zero CMake, zero pkg-config, and zero C/OpenSSL/SQLite rebuilds.
- Clean isolated end-to-end install verification (`verify-install`).

CLI usage:
    python3 tools/sdk.py inspect <sdk_dir_or_archive> [--json]
    python3 tools/sdk.py verify <sdk_dir_or_archive> [--target <target>] [--json]
    python3 tools/sdk.py install <archive> --dest <dir> [--sha256 <hex>] [--target <target>] [--force] [--json]
    python3 tools/sdk.py build <app.roc> --sdk <sdk_dir> -o <output> [--opt speed|dev|size] [--json]
    python3 tools/sdk.py verify-install <archive_or_sdk_dir> [--json]
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import pathlib
import platform
import re
import shutil
import signal
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from dataclasses import dataclass, replace
from collections.abc import Callable
from typing import Any

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_FILENAME = "sdk-manifest.json"


class SdkError(Exception):
    """Raised when an SDK artifact is unqualified, corrupted, incompatible, or fails to link."""


@dataclass(frozen=True)
class TargetSpec:
    name: str
    roc_target: str
    zig_target: str
    binary_format: str  # "macho64", "elf64", "coff"
    arch: str  # "arm64", "x86_64"
    os_family: str  # "macos", "linux", "windows"
    libc: str  # "system", "musl", "glibc", "msvc"
    obj_ext: str  # ".o" or ".obj"
    lib_ext: str  # ".a" or ".lib"
    exe_ext: str  # "" or ".exe"
    default_archive_format: str  # "tar.gz" or "zip"
    system_link_flags: tuple[str, ...]


TARGETS: dict[str, TargetSpec] = {
    "arm64mac": TargetSpec(
        name="arm64mac",
        roc_target="arm64mac",
        zig_target="aarch64-macos",
        binary_format="macho64",
        arch="arm64",
        os_family="macos",
        libc="system",
        obj_ext=".o",
        lib_ext=".a",
        exe_ext="",
        default_archive_format="tar.gz",
        system_link_flags=(
            "-lm",
            "-lpthread",
            "-framework",
            "SystemConfiguration",
            "-framework",
            "CoreFoundation",
            "-framework",
            "CoreServices",
        ),
    ),
    "x64mac": TargetSpec(
        name="x64mac",
        roc_target="x64mac",
        zig_target="x86_64-macos",
        binary_format="macho64",
        arch="x86_64",
        os_family="macos",
        libc="system",
        obj_ext=".o",
        lib_ext=".a",
        exe_ext="",
        default_archive_format="tar.gz",
        system_link_flags=(
            "-lm",
            "-lpthread",
            "-framework",
            "SystemConfiguration",
            "-framework",
            "CoreFoundation",
            "-framework",
            "CoreServices",
        ),
    ),
    "x64musl": TargetSpec(
        name="x64musl",
        roc_target="x64musl",
        zig_target="x86_64-linux-musl",
        binary_format="elf64",
        arch="x86_64",
        os_family="linux",
        libc="musl",
        obj_ext=".o",
        lib_ext=".a",
        exe_ext="",
        default_archive_format="tar.gz",
        system_link_flags=("-lm", "-lpthread"),
    ),
    "arm64musl": TargetSpec(
        name="arm64musl",
        roc_target="arm64musl",
        zig_target="aarch64-linux-musl",
        binary_format="elf64",
        arch="arm64",
        os_family="linux",
        libc="musl",
        obj_ext=".o",
        lib_ext=".a",
        exe_ext="",
        default_archive_format="tar.gz",
        system_link_flags=("-lm", "-lpthread"),
    ),
    "x64glibc": TargetSpec(
        name="x64glibc",
        roc_target="x64glibc",
        zig_target="x86_64-linux-gnu.2.39",
        binary_format="elf64",
        arch="x86_64",
        os_family="linux",
        libc="glibc",
        obj_ext=".o",
        lib_ext=".a",
        exe_ext="",
        default_archive_format="tar.gz",
        system_link_flags=("-lm", "-lpthread", "-ldl"),
    ),
    "arm64glibc": TargetSpec(
        name="arm64glibc",
        roc_target="arm64glibc",
        zig_target="aarch64-linux-gnu.2.39",
        binary_format="elf64",
        arch="arm64",
        os_family="linux",
        libc="glibc",
        obj_ext=".o",
        lib_ext=".a",
        exe_ext="",
        default_archive_format="tar.gz",
        system_link_flags=("-lm", "-lpthread", "-ldl"),
    ),
    "x64win": TargetSpec(
        name="x64win",
        roc_target="x64win",
        zig_target="x86_64-windows-msvc",
        binary_format="coff",
        arch="x86_64",
        os_family="windows",
        libc="msvc",
        obj_ext=".obj",
        lib_ext=".lib",
        exe_ext=".exe",
        default_archive_format="zip",
        system_link_flags=(
            "-lws2_32",
            "-lntdll",
            "-lbcrypt",
            "-lcrypt32",
            "-lsecur32",
            "-liphlpapi",
            "-luserenv",
            "-ladvapi32",
            "-lkernel32", "-lpsapi", "-luser32", "-ldbghelp", "-lole32", "-lshell32",
            "-lsynchronization", "-lgdi32", "-loleaut32", "-luuid", "-lcomdlg32",
        ),
    ),
}

# Logical static dependency names (in canonical link order)
REQUIRED_STATIC_DEP_KEYS: tuple[str, ...] = (
    "libuv",
    "llhttp",
    "nghttp2",
    "sqlite",
    "curl",
    "zlib",
    "brotlienc",
    "brotlicommon",
    "zstd",
    "openssl_ssl",
    "openssl_crypto",
)

REQUIRED_NOTICE_PREFIXES: tuple[str, ...] = (
    "notices/THIRD_PARTY.md",
    "notices/vendor-sources.json",
    "notices/repo/roc.txt",
    "notices/repo/basic-webserver.txt",
    "notices/repo/fourneau.txt",
    "notices/vendor/brotli/",
    "notices/vendor/curl/",
    "notices/vendor/libuv/",
    "notices/vendor/llhttp/",
    "notices/vendor/nghttp2/",
    "notices/vendor/openssl/",
    "notices/vendor/sqlite/",
    "notices/vendor/zlib/",
    "notices/vendor/zstd/",
)

FORBIDDEN_BASENAMES = frozenset(
    {
        "app.a",
        "app.lib",
        "cmakecache.txt",
        "makefile",
        ".ds_store",
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "id_rsa",
        "id_ed25519",
    }
)

FORBIDDEN_EXTENSIONS = frozenset({".dylib", ".so", ".dll", ".exe", ".pdb", ".pem", ".key", ".p12", ".pfx", ".log"})

FORBIDDEN_DIR_SEGMENTS = frozenset({".git", ".build", ".zig-cache", "zig-cache", "cmakefiles", "__pycache__", ".venv"})

PRIVATE_PATH_PATTERNS = (
    re.compile(r"/Users/[^/\s\"']+"),
    re.compile(r"/home/[^/\s\"']+"),
    re.compile(r"/var/folders/[^/\s\"']+"),
    re.compile(r"/private/var/[^/\s\"']+"),
    re.compile(r"/tmp/[^/\s\"']+"),
    re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+"),
    re.compile(r"/opt/homebrew/"),
    re.compile(r"/usr/local/Cellar/"),
)

GLIBC_ONLY_MARKERS = (b"@GLIBC_", b"@@GLIBC_", b"__isoc99_", b"__isoc23_")


TARGETS["x64v1musl"] = replace(TARGETS["x64musl"], name="x64v1musl", roc_target="x64v1musl",
                               system_link_flags=(*TARGETS["x64musl"].system_link_flags,"-mcpu=baseline"))
def get_target_spec(target_name: str) -> TargetSpec:
    spec = TARGETS.get(target_name)
    if spec is None:
        supported = ", ".join(sorted(TARGETS.keys()))
        raise SdkError(f"Unsupported SDK target `{target_name}` (supported: {supported})")
    return spec


def host_target(prefer_musl: bool = True) -> str:
    cpu = {
        "arm64": "arm64",
        "aarch64": "arm64",
        "x86_64": "x64",
        "amd64": "x64",
    }.get(platform.machine().lower())
    sys_name = platform.system()
    if not cpu:
        raise SdkError(f"Unsupported host CPU architecture: {platform.machine()}")
    if sys_name == "Darwin":
        return f"{cpu}mac"
    if sys_name == "Windows":
        if cpu != "x64":
            raise SdkError(f"Unsupported Windows CPU architecture: {platform.machine()}")
        return "x64win"
    if sys_name == "Linux":
        return f"{cpu}musl" if prefer_musl else f"{cpu}glibc"
    raise SdkError(f"Unsupported host operating system: {sys_name}")


def host_can_execute_target(target_name: str) -> bool:
    """Return True if the target matches the current host OS and architecture."""
    spec = get_target_spec(target_name)
    cpu = {
        "arm64": "arm64",
        "aarch64": "arm64",
        "x86_64": "x86_64",
        "amd64": "x86_64",
    }.get(platform.machine().lower())
    sys_map = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}
    host_os = sys_map.get(platform.system())
    return cpu == spec.arch and host_os == spec.os_family


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Pure-Python Binary Format & Static Archive Header Qualification
# ---------------------------------------------------------------------------


def inspect_object_bytes(data: bytes, label: str) -> tuple[str, str]:
    """Return (binary_format, arch) for an object payload, or raise SdkError."""
    if len(data) < 20:
        raise SdkError(f"Object `{label}` is truncated ({len(data)} bytes)")

    magic4 = data[:4]
    # Mach-O 64-bit little-endian object
    if magic4 == b"\xcf\xfa\xed\xfe":
        cputype, _cpusub, filetype = struct.unpack("<III", data[4:16])
        if filetype != 1:  # MH_OBJECT
            raise SdkError(f"Mach-O `{label}` is not an object file (filetype={filetype})")
        arch_map = {0x0100000C: "arm64", 0x01000007: "x86_64"}
        arch = arch_map.get(cputype)
        if arch is None:
            raise SdkError(f"Mach-O `{label}` has unsupported cputype 0x{cputype:x}")
        return "macho64", arch

    # Mach-O fat/universal binary (refused inside single-target SDK)
    if magic4 in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        raise SdkError(f"Universal/fat Mach-O `{label}` is not allowed; package per-target single-arch objects")

    # ELF 64-bit little-endian relocatable object
    if magic4 == b"\x7fELF":
        ei_class = data[4]
        ei_data = data[5]
        if ei_class != 2 or ei_data != 1:
            raise SdkError(f"ELF `{label}` must be 64-bit little-endian (class={ei_class}, data={ei_data})")
        e_type, e_machine = struct.unpack("<HH", data[16:20])
        if e_type != 1:  # ET_REL
            raise SdkError(f"ELF `{label}` is not a relocatable object (e_type={e_type})")
        arch_map = {183: "arm64", 62: "x86_64"}
        arch = arch_map.get(e_machine)
        if arch is None:
            raise SdkError(f"ELF `{label}` has unsupported e_machine {e_machine}")
        return "elf64", arch

    # Windows COFF standard or BigObj / Import stub
    sig1, sig2 = struct.unpack("<HH", data[0:4])
    if sig1 == 0x0000 and sig2 == 0xFFFF:
        # Anonymous object (BigObj ver=2 or Import Header ver=0)
        ver, machine = struct.unpack("<HH", data[4:8])
        if ver in (0, 2):
            arch_map = {0x8664: "x86_64", 0xAA64: "arm64"}
            arch = arch_map.get(machine)
            if arch is None:
                raise SdkError(f"COFF `{label}` has unsupported machine 0x{machine:04x}")
            return "coff", arch
    elif sig1 in (0x8664, 0xAA64):
        arch = "x86_64" if sig1 == 0x8664 else "arm64"
        return "coff", arch

    raise SdkError(f"Unrecognized binary object format in `{label}` (magic={magic4.hex()})")


def qualify_object_file(path: pathlib.Path, spec: TargetSpec, label: str | None = None) -> None:
    name = label or str(path)
    data = path.read_bytes()
    fmt, arch = inspect_object_bytes(data, name)
    if fmt != spec.binary_format or arch != spec.arch:
        raise SdkError(
            f"Unqualified object `{name}`: expected {spec.binary_format}/{spec.arch} for target `{spec.name}`, "
            f"found {fmt}/{arch}"
        )
    if spec.libc == "musl":
        for marker in GLIBC_ONLY_MARKERS:
            if marker in data:
                raise SdkError(
                    f"Unqualified musl object `{name}`: contains glibc-specific symbol marker `{marker.decode('ascii')}`"
                )


def qualify_static_archive(path: pathlib.Path, spec: TargetSpec, label: str | None = None) -> int:
    """Verify static archive format and EVERY object member inside it. Returns object member count."""
    name = label or str(path)
    data = path.read_bytes()
    if len(data) < 8 or data[:8] != b"!<arch>\n":
        raise SdkError(f"Unqualified static archive `{name}`: missing `!<arch>\\n` header")

    pos = 8
    n = len(data)
    object_count = 0
    symtab_names = frozenset({"", "/", "//", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED"})

    while pos < n:
        if pos + 60 > n:
            raise SdkError(f"Truncated ar member header at offset {pos} in `{name}`")
        hdr = data[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise SdkError(f"Corrupt ar member terminator at offset {pos} in `{name}`")
        raw_name = hdr[0:16].decode("latin1").rstrip(" ")
        size_str = hdr[48:58].decode("ascii", errors="replace").strip()
        try:
            member_size = int(size_str)
        except ValueError as exc:
            raise SdkError(f"Invalid ar member size `{size_str}` in `{name}`") from exc

        payload_start = pos + 60
        payload_end = payload_start + member_size
        if payload_end > n:
            raise SdkError(f"Truncated ar member `{raw_name}` in `{name}`")

        payload = data[payload_start:payload_end]
        member_name = raw_name

        # BSD extended filename: `#1/<length>` stored at the beginning of payload
        if raw_name.startswith("#1/"):
            try:
                ext_len = int(raw_name[3:])
            except ValueError as exc:
                raise SdkError(f"Invalid BSD extended name `{raw_name}` in `{name}`") from exc
            if ext_len > len(payload):
                raise SdkError(f"Truncated BSD extended name in `{name}`")
            member_name = payload[:ext_len].rstrip(b"\x00").decode("latin1")
            payload = payload[ext_len:]

        norm_name = member_name.rstrip("/")
        is_meta = member_name in symtab_names or norm_name in symtab_names or raw_name.startswith("//")
        if not is_meta and len(payload) > 0:
            fmt, arch = inspect_object_bytes(payload, f"{name}({member_name})")
            if fmt != spec.binary_format or arch != spec.arch:
                raise SdkError(
                    f"Unqualified archive member `{name}({member_name})`: expected {spec.binary_format}/{spec.arch} "
                    f"for target `{spec.name}`, found {fmt}/{arch}"
                )
            if spec.libc == "musl":
                for marker in GLIBC_ONLY_MARKERS:
                    if marker in payload:
                        raise SdkError(
                            f"Unqualified musl archive member `{name}({member_name})`: "
                            f"contains glibc symbol marker `{marker.decode('ascii')}`"
                        )
            object_count += 1

        pos = payload_end + (member_size & 1)

    if object_count == 0:
        raise SdkError(f"Unqualified static archive `{name}`: contains zero object members")
    return object_count


# ---------------------------------------------------------------------------
# Path Hygiene & Leak Auditing
# ---------------------------------------------------------------------------


def validate_rel_sdk_path(rel_path: str) -> None:
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        raise SdkError(f"Unsafe SDK path `{rel_path}`: must be a normalized relative POSIX path")
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise SdkError(f"Unsafe SDK path `{rel_path}`: contains forbidden traversal segment")
    lower_parts = [p.lower() for p in parts]
    for seg in lower_parts[:-1]:
        if seg in FORBIDDEN_DIR_SEGMENTS:
            raise SdkError(f"Forbidden directory `{seg}` inside SDK path `{rel_path}`")
    base = lower_parts[-1]
    if base in FORBIDDEN_BASENAMES or base.startswith(".env.") or "credential" in base or "secret" in base:
        raise SdkError(f"Forbidden file `{rel_path}` inside SDK bundle")
    for ext in FORBIDDEN_EXTENSIONS:
        if base.endswith(ext) or f"{ext}." in base:
            raise SdkError(f"Forbidden binary/secret artifact `{rel_path}` inside SDK bundle")


def audit_no_private_path_leaks(text: str, label: str) -> None:
    for pat in PRIVATE_PATH_PATTERNS:
        m = pat.search(text)
        if m:
            raise SdkError(f"Private/host path leak `{m.group(0)}` detected in `{label}`")


# ---------------------------------------------------------------------------
# Safe Archive Extraction
# ---------------------------------------------------------------------------


def _detect_archive_kind(path: pathlib.Path) -> str:
    if zipfile.is_zipfile(path):
        return "zip"
    if tarfile.is_tarfile(path):
        return "tar"
    raise SdkError(f"Unsupported or unreadable SDK archive format: `{path}`")


def safe_extract_archive(archive_path: pathlib.Path, extract_root: pathlib.Path) -> pathlib.Path:
    """Safely extract `.tar.gz` or `.zip` SDK archive and return the unpacked SDK root dir."""
    kind = _detect_archive_kind(archive_path)
    extract_root.mkdir(parents=True, exist_ok=True)
    resolved_root = extract_root.resolve()
    top_dirs: set[str] = set()

    if kind == "tar":
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise SdkError(f"Refused unsafe archive entry `{member.name}` (symlink/link/special file)")
                clean = member.name.rstrip("/")
                if not clean:
                    continue
                if clean.startswith("/") or "\\" in clean:
                    raise SdkError(f"Refused unsafe archive path `{member.name}`")
                parts = clean.split("/")
                if any(p in ("", ".", "..") for p in parts):
                    raise SdkError(f"Refused path traversal archive entry `{member.name}`")
                top_dirs.add(parts[0])
                if len(parts) > 1 and not member.isdir():
                    validate_rel_sdk_path("/".join(parts[1:]))
                dest = (resolved_root / clean).resolve()
                try:
                    dest.relative_to(resolved_root)
                except ValueError as exc:
                    raise SdkError(f"Archive entry `{member.name}` escapes target directory") from exc
                if member.isdir():
                    dest.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    src_fh = tf.extractfile(member)
                    if src_fh is None:
                        raise SdkError(f"Failed to read archive entry `{member.name}`")
                    with src_fh, dest.open("wb") as dst_fh:
                        shutil.copyfileobj(src_fh, dst_fh)
    else:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                # Detect Unix symlinks encoded in external_attr
                mode = info.external_attr >> 16
                if (mode & 0o170000) == 0o120000:
                    raise SdkError(f"Refused symlink entry `{info.filename}` in zip archive")
                clean = info.filename.rstrip("/")
                if not clean:
                    continue
                if clean.startswith("/") or "\\" in clean:
                    raise SdkError(f"Refused unsafe zip path `{info.filename}`")
                parts = clean.split("/")
                if any(p in ("", ".", "..") for p in parts):
                    raise SdkError(f"Refused path traversal zip entry `{info.filename}`")
                top_dirs.add(parts[0])
                if len(parts) > 1 and not info.is_dir():
                    validate_rel_sdk_path("/".join(parts[1:]))
                dest = (resolved_root / clean).resolve()
                try:
                    dest.relative_to(resolved_root)
                except ValueError as exc:
                    raise SdkError(f"Zip entry `{info.filename}` escapes target directory") from exc
                if info.is_dir():
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src_fh, dest.open("wb") as dst_fh:
                        shutil.copyfileobj(src_fh, dst_fh)

    if len(top_dirs) != 1:
        raise SdkError(f"SDK archive must contain a single top-level root directory (found {sorted(top_dirs)})")
    sdk_dir = resolved_root / next(iter(top_dirs))
    if not (sdk_dir / MANIFEST_FILENAME).is_file():
        raise SdkError(f"SDK archive is missing `{MANIFEST_FILENAME}` inside `{sdk_dir.name}/`")
    return sdk_dir


# ---------------------------------------------------------------------------
# Full SDK Qualification & Verification
# ---------------------------------------------------------------------------


def verify_sdk_dir(
    sdk_dir: pathlib.Path,
    expected_target: str | None = None,
    require_qualified: bool = True,
) -> dict[str, Any]:
    """Verify every manifest checksum, notice, platform file, and binary header in `sdk_dir`."""
    root = sdk_dir.resolve()
    manifest_path = root / MANIFEST_FILENAME
    if not manifest_path.is_file():
        raise SdkError(f"Missing `{MANIFEST_FILENAME}` in `{sdk_dir}`")

    raw_manifest = manifest_path.read_text(encoding="utf-8")
    audit_no_private_path_leaks(raw_manifest, MANIFEST_FILENAME)

    try:
        manifest = json.loads(raw_manifest)
    except json.JSONDecodeError as exc:
        raise SdkError(f"Malformed `{MANIFEST_FILENAME}`: {exc}") from exc

    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise SdkError(
            f"Unsupported SDK manifest schema_version `{manifest.get('schema_version')}` "
            f"(expected {MANIFEST_SCHEMA_VERSION})"
        )

    target_name = manifest.get("target")
    if not isinstance(target_name, str):
        raise SdkError("Manifest missing string `target`")
    spec = get_target_spec(target_name)

    if expected_target is not None and target_name != expected_target:
        raise SdkError(f"SDK target mismatch: expected `{expected_target}`, found `{target_name}`")

    if require_qualified:
        if manifest.get("qualified") is not True:
            raise SdkError(f"SDK `{target_name}` is marked unqualified (`qualified != true`)")
        qual = manifest.get("qualification") or {}
        if not qual.get("locked_sources_only") or qual.get("system_libs") or qual.get("dev_host"):
            raise SdkError(
                f"SDK `{target_name}` failed qualification flags (must have locked_sources_only=true, "
                "system_libs=false, dev_host=false)"
            )

    if manifest.get("binary_format") != spec.binary_format or manifest.get("arch") != spec.arch:
        raise SdkError(
            f"Manifest binary_format/arch ({manifest.get('binary_format')}/{manifest.get('arch')}) "
            f"disagrees with target `{spec.name}` ({spec.binary_format}/{spec.arch})"
        )

    # Verify every file listed in manifest + detect any unlisted/extra/symlink files on disk
    file_entries = manifest.get("files")
    if not isinstance(file_entries, list) or not file_entries:
        raise SdkError("Manifest `files` list is missing or empty")

    listed_paths: set[str] = set()
    for entry in file_entries:
        rel = entry.get("path")
        expected_sha = entry.get("sha256")
        expected_size = entry.get("size")
        if not isinstance(rel, str) or not isinstance(expected_sha, str) or not isinstance(expected_size, int):
            raise SdkError(f"Malformed manifest file entry: {entry!r}")
        validate_rel_sdk_path(rel)
        if rel in listed_paths:
            raise SdkError(f"Duplicate manifest entry `{rel}`")
        listed_paths.add(rel)

        abs_file = root / rel
        if abs_file.is_symlink() or not abs_file.is_file():
            raise SdkError(f"Manifest file `{rel}` is missing or a symlink")
        actual_size = abs_file.stat().st_size
        if actual_size != expected_size:
            raise SdkError(f"Size mismatch for `{rel}`: expected {expected_size}, found {actual_size}")
        actual_sha = sha256_file(abs_file)
        if actual_sha != expected_sha:
            raise SdkError(f"SHA-256 mismatch for `{rel}`: expected {expected_sha}, found {actual_sha}")

    # Walk directory to reject ANY unlisted files or symlinks
    for dirpath, dirs, files in os.walk(root):
        for d in dirs:
            dp = pathlib.Path(dirpath) / d
            if dp.is_symlink():
                raise SdkError(f"Symlink directory `{dp.relative_to(root)}` not allowed in SDK")
        for fname in files:
            fp = pathlib.Path(dirpath) / fname
            rel = fp.relative_to(root).as_posix()
            if rel == MANIFEST_FILENAME:
                continue
            if fp.is_symlink():
                raise SdkError(f"Symlink file `{rel}` not allowed in SDK")
            validate_rel_sdk_path(rel)
            if rel not in listed_paths:
                raise SdkError(f"Unlisted extra file `{rel}` present in SDK directory")

    # Verify platform files
    platform_section = manifest.get("platform") or {}
    entry_roc = platform_section.get("entrypoint")
    platform_files = platform_section.get("files") or []
    if entry_roc != "platform/main.roc" or "platform/main.roc" not in listed_paths:
        raise SdkError("SDK is missing `platform/main.roc`")
    for pf in ("platform/Web.roc", "platform/Host.roc", "platform/Html.roc"):
        if pf not in listed_paths or pf not in platform_files:
            raise SdkError(f"SDK is missing required platform module `{pf}`")

    # Verify native host object, C objects, and static archives
    native_sec = manifest.get("native") or {}
    host_obj_rel = native_sec.get("host_object")
    obj_rels = native_sec.get("objects") or []
    lib_rels = native_sec.get("static_libs") or []
    if not isinstance(host_obj_rel, str) or host_obj_rel not in listed_paths:
        raise SdkError(f"SDK missing host object `{host_obj_rel}`")
    if not isinstance(obj_rels, list) or not obj_rels:
        raise SdkError("SDK manifest lists no compiled native C runtime objects")
    if not isinstance(lib_rels, list) or len(lib_rels) < len(REQUIRED_STATIC_DEP_KEYS):
        raise SdkError(
            f"SDK manifest lists only {len(lib_rels) if isinstance(lib_rels, list) else 0} static libs "
            f"(expected at least {len(REQUIRED_STATIC_DEP_KEYS)} locked dependencies)"
        )

    qualify_object_file(root / host_obj_rel, spec, host_obj_rel)
    for rel in obj_rels:
        if rel not in listed_paths:
            raise SdkError(f"Native object `{rel}` is not in manifest `files`")
        qualify_object_file(root / rel, spec, rel)

    total_archive_members = 0
    for rel in lib_rels:
        if rel not in listed_paths:
            raise SdkError(f"Static archive `{rel}` is not in manifest `files`")
        total_archive_members += qualify_static_archive(root / rel, spec, rel)

    # Verify required notices & licenses
    notice_rels = manifest.get("notices") or []
    for req in REQUIRED_NOTICE_PREFIXES:
        if req.endswith("/"):
            if not any(n.startswith(req) and n in listed_paths for n in notice_rels):
                raise SdkError(f"SDK is missing required notice under `{req}`")
        else:
            if req not in notice_rels or req not in listed_paths:
                raise SdkError(f"SDK is missing required notice `{req}`")

    return {
        "ok": True,
        "sdk_dir": str(root),
        "target": target_name,
        "sdk_version": manifest.get("sdk_version"),
        "roc_version": (manifest.get("toolchain") or {}).get("roc_version"),
        "zig_version": (manifest.get("toolchain") or {}).get("zig_version"),
        "qualified": manifest.get("qualified"),
        "file_count": len(file_entries),
        "native_object_count": 1 + len(obj_rels),
        "static_lib_count": len(lib_rels),
        "static_archive_member_count": total_archive_members,
        "notice_count": len(notice_rels),
        "manifest": manifest,
    }


def verify_sdk(
    sdk_path: pathlib.Path,
    expected_target: str | None = None,
    require_qualified: bool = True,
) -> dict[str, Any]:
    """Verify either an installed SDK directory or an SDK archive file."""
    p = sdk_path.resolve()
    if p.is_dir():
        return verify_sdk_dir(p, expected_target=expected_target, require_qualified=require_qualified)
    if p.is_file():
        with tempfile.TemporaryDirectory(prefix="rf-sdk-verify-") as tmp:
            extracted = safe_extract_archive(p, pathlib.Path(tmp))
            res = verify_sdk_dir(extracted, expected_target=expected_target, require_qualified=require_qualified)
            res["archive"] = str(p)
            res["archive_sha256"] = sha256_file(p)
            return res
    raise SdkError(f"SDK path does not exist: `{sdk_path}`")


def _read_sidecar_sha256(archive_path: pathlib.Path) -> str | None:
    sidecar = pathlib.Path(str(archive_path) + ".sha256")
    if not sidecar.is_file():
        return None
    tokens = sidecar.read_text(encoding="utf-8").split()
    token = tokens[0].lower() if tokens else ""
    if re.fullmatch(r"[0-9a-f]{64}", token):
        return token
    raise SdkError(f"Malformed checksum file `{sidecar}`")


def install_sdk(
    archive_path: pathlib.Path,
    dest_dir: pathlib.Path,
    expected_sha256: str | None = None,
    expected_target: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Verify and atomically install an SDK archive into `dest_dir`."""
    arc = archive_path.resolve()
    if not arc.is_file():
        raise SdkError(f"SDK archive not found: `{archive_path}`")

    actual_sha = sha256_file(arc)
    want_sha = expected_sha256.lower() if expected_sha256 else _read_sidecar_sha256(arc)
    if want_sha is not None and actual_sha != want_sha:
        raise SdkError(f"Archive SHA-256 mismatch for `{arc.name}`: expected {want_sha}, found {actual_sha}")

    if dest_dir.is_symlink():
        raise SdkError(f"Choose an installation directory instead of a symlink: {dest_dir}")
    dest = dest_dir.resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    if __package__:
        from .build_lock import locked
    else:
        from build_lock import locked
    with tempfile.TemporaryDirectory(prefix=".rf-sdk-install-", dir=str(dest.parent)) as stage_tmp:
        extracted = safe_extract_archive(arc, pathlib.Path(stage_tmp))
        verified = verify_sdk_dir(extracted, expected_target=expected_target, require_qualified=True)
        with locked(dest.parent / ("." + dest.name + ".install.lock")):
            backup = pathlib.Path(stage_tmp) / "previous"
            if dest.exists():
                if not force:
                    raise SdkError(f"Destination `{dest}` already exists (pass --force to replace)")
                if not (dest / MANIFEST_FILENAME).is_file():
                    raise SdkError(f"Destination `{dest}` is not an installed framework SDK")
                dest.rename(backup)
            try:
                extracted.rename(dest)
            except OSError:
                if backup.exists():
                    backup.rename(dest)
                raise

    verified["sdk_dir"] = str(dest)
    verified["archive"] = str(arc)
    verified["archive_sha256"] = actual_sha
    return verified


# ---------------------------------------------------------------------------
# App Compilation & Zig Linker Driver (NO CMake, NO pkg-config)
# ---------------------------------------------------------------------------


def build_link_command(
    sdk_dir: pathlib.Path,
    manifest: dict[str, Any],
    app_archive: pathlib.Path,
    output_binary: pathlib.Path,
    zig_bin: str = "zig",
    macos_sdk_path: str | None = None,
) -> list[str]:
    """Construct the target link command from a verified SDK manifest."""
    spec = get_target_spec(manifest["target"])
    root = sdk_dir.resolve()
    native_sec = manifest["native"]

    host_obj = str(root / native_sec["host_object"])
    objs = [str(root / rel) for rel in native_sec["objects"]]
    libs = [str(root / rel) for rel in native_sec["static_libs"]]
    sys_flags = list(spec.system_link_flags)

    if spec.os_family == "windows":
        # Roc and Zig ship weak COFF runtime aliases. Use MSVC's linker, the
        # same linker used by the source build, with its native Windows SDK.
        windows_libs = [f"{flag[2:]}.lib" for flag in sys_flags]
        return ["link.exe", "/NOLOGO", "/MACHINE:X64", "/SUBSYSTEM:CONSOLE",
                f"/OUT:{output_binary}", host_obj, *objs, str(app_archive), *libs, *windows_libs]
    cmd: list[str] = [zig_bin, "cc"]

    if spec.os_family == "macos":
        if macos_sdk_path:
            cmd.extend(["-target", spec.zig_target, f"--sysroot={macos_sdk_path}", "-F/System/Library/Frameworks", "-L/usr/lib"])
        elif not host_can_execute_target(spec.name):
            cmd.extend(["-target", spec.zig_target])
    else:
        cmd.extend(["-target", spec.zig_target])

    cmd.extend([host_obj, *objs])

    if spec.binary_format == "elf64":
        cmd.append("-Wl,--start-group")
        cmd.append(str(app_archive))
        cmd.extend(libs)
        cmd.append("-Wl,--end-group")
    else:
        cmd.append(str(app_archive))
        cmd.extend(libs)

    cmd.extend(sys_flags)
    cmd.extend(["-o", str(output_binary)])
    return cmd


def _find_macos_sdk(env: dict[str, str] | None = None) -> str | None:
    if platform.system() != "Darwin":
        return None
    xcrun = shutil.which("xcrun", path=(env or os.environ).get("PATH"))
    if not xcrun:
        return None
    proc = subprocess.run([xcrun, "--show-sdk-path"], capture_output=True, text=True)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return None


def platform_replacement_args(app: pathlib.Path, sdk_dir: pathlib.Path) -> list[str]:
    """Point the Roc compiler at the installed SDK's platform modules."""
    source = app.read_text(encoding="utf-8")
    # Treat strings as single tokens so a # inside a path or URL remains literal.
    tokens = re.finditer(r'#[^\n]*|"(?:\\.|[^"\\])*"|\w+|[^\s]', source)
    previous = None
    for match in tokens:
        token = match[0]
        if token.startswith("#"):
            continue
        if previous == "platform" and token.startswith('"'):
            declared = token[1:-1]
            break
        previous = token
    else:
        raise SdkError("Cannot locate the platform dependency in the Roc app header")
    original = declared if "://" in declared else str((app.parent / declared).resolve())
    bundled = str((sdk_dir / "platform/main.roc").resolve())
    return [] if original == bundled else ["--replace-dep", original, bundled]


def build_app_with_sdk(
    app_path: pathlib.Path,
    sdk_dir: pathlib.Path,
    output_path: pathlib.Path,
    opt: str = "speed",
    roc_bin: str | None = None,
    zig_bin: str | None = None,
    env: dict[str, str] | None = None,
    *,
    require_runnable: bool = False,
    prepare_app: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Compile and link for the verified SDK target, optionally requiring a local executable."""
    app = app_path.resolve()
    if not app.is_file():
        raise SdkError(f"Roc application file does not exist: `{app_path}`")

    verified = verify_sdk_dir(sdk_dir, require_qualified=True)
    manifest = verified["manifest"]
    target_name = manifest["target"]
    spec = get_target_spec(target_name)

    if not host_can_execute_target(target_name):
        if require_runnable:
            raise SdkError(
                f"Cannot run SDK target `{target_name}` on {platform.system()}/{platform.machine()}."
            )
        # Zig supplies the musl sysroot. Other foreign targets need host-specific link support.
        if spec.libc != "musl" or platform.system() not in ("Darwin", "Linux"):
            raise SdkError(
                f"Installed SDK target `{target_name}` ({spec.os_family}/{spec.arch}) cannot be linked natively "
                f"on host {platform.system()}/{platform.machine()}"
            )
        host_target()  # Require a supported build host architecture.

    run_env = dict(os.environ if env is None else env)
    roc = roc_bin or shutil.which("roc", path=run_env.get("PATH"))
    zig = zig_bin or shutil.which("zig", path=run_env.get("PATH"))
    if not roc:
        raise SdkError("`roc` compiler not found on PATH")
    if not zig:
        raise SdkError("`zig` compiler/linker driver not found on PATH")

    out = output_path.resolve()
    if out == app:
        raise SdkError("Output path would overwrite the Roc application source file")
    if prepare_app is not None:
        prepare_app()
    out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".rf-sdk-link-", dir=str(out.parent)) as tmp_str:
        tmp = pathlib.Path(tmp_str)
        app_archive = tmp / f"app{spec.lib_ext}"
        staged_exe = tmp / f"staged_app{spec.exe_ext}"

        replacements = platform_replacement_args(app, sdk_dir)
        roc_cmd = [roc, "build", f"--opt={opt}", f"--target={spec.roc_target}", f"--output={app_archive}", *replacements, str(app)]
        proc_roc = subprocess.run(roc_cmd, env=run_env, capture_output=True, text=True)
        if proc_roc.returncode != 0:
            detail = (proc_roc.stdout + proc_roc.stderr).strip()
            raise SdkError(f"`roc build` failed (exit {proc_roc.returncode}):\n{detail}")
        if not app_archive.is_file():
            raise SdkError(f"`roc build` did not produce expected archive `{app_archive}`")

        macos_sdk = _find_macos_sdk(run_env) if spec.os_family == "macos" else None
        zig_cmd = build_link_command(
            sdk_dir=sdk_dir,
            manifest=manifest,
            app_archive=app_archive,
            output_binary=staged_exe,
            zig_bin=zig,
            macos_sdk_path=macos_sdk,
        )
        proc_zig = subprocess.run(zig_cmd, env=run_env, capture_output=True, text=True)
        if proc_zig.returncode != 0:
            detail = (proc_zig.stdout + proc_zig.stderr).strip()
            raise SdkError(f"`{zig_cmd[0]}` link failed (exit {proc_zig.returncode}):\n{detail}")

        staged_exe.replace(out)

    return {
        "ok": True,
        "app": str(app),
        "sdk": str(sdk_dir.resolve()),
        "target": target_name,
        "output": str(out),
        "linker": "MSVC link" if spec.os_family == "windows" else "zig cc",
    }


# ---------------------------------------------------------------------------
# Isolated Clean Install Verification (NO CMake, NO pkg-config)
# ---------------------------------------------------------------------------


def _make_tool_isolated_env(roc_bin: str, zig_bin: str, shim_dir: pathlib.Path) -> dict[str, str]:
    """Create an env whose PATH shadows `cmake` and `pkg-config` so any hidden call fails loudly."""
    shim_dir.mkdir(parents=True, exist_ok=True)
    for forbidden in ("cmake", "pkg-config", "pkgconf"):
        if os.name == "nt":
            shim = shim_dir / f"{forbidden}.cmd"
            shim.write_text(f"@echo ERROR: {forbidden} must not be invoked when using prebuilt SDK 1>&2\r\n@exit /b 99\r\n", encoding="utf-8")
        else:
            shim = shim_dir / forbidden
            shim.write_text(f"#!/bin/sh\necho 'ERROR: {forbidden} must not be invoked when using prebuilt SDK' >&2\nexit 99\n", encoding="utf-8")
            shim.chmod(0o755)

    env = dict(os.environ)
    extra_dirs = [str(shim_dir), str(pathlib.Path(roc_bin).resolve().parent), str(pathlib.Path(zig_bin).resolve().parent)]
    base_path = env.get("PATH", "")
    env["PATH"] = os.pathsep.join(extra_dirs + ([base_path] if base_path else []))
    return env


def verify_clean_install(
    sdk_source: pathlib.Path,
    roc_bin: str | None = None,
    zig_bin: str | None = None,
    opt: str = "dev",
) -> dict[str, Any]:
    """Install SDK into an isolated dir, compile+link a fresh Roc app with Zig, and exercise HTTP."""
    roc = roc_bin or shutil.which("roc")
    zig = zig_bin or shutil.which("zig")
    if not roc:
        raise SdkError("`roc` compiler not found on PATH")
    if not zig:
        raise SdkError("`zig` compiler/linker driver not found on PATH")

    src = sdk_source.resolve()
    with tempfile.TemporaryDirectory(prefix="rf-sdk-clean-verify-") as tmp_str:
        tmp = pathlib.Path(tmp_str)
        installed_dir = tmp / "installed-sdk"
        if src.is_file():
            install_info = install_sdk(src, installed_dir)
        elif src.is_dir():
            shutil.copytree(src, installed_dir, symlinks=False)
            install_info = verify_sdk_dir(installed_dir, require_qualified=True)
        else:
            raise SdkError(f"SDK source does not exist: `{sdk_source}`")

        target_name = install_info["target"]
        spec = get_target_spec(target_name)
        if not host_can_execute_target(target_name):
            raise SdkError(
                f"Cannot run clean-install execution verification for `{target_name}` on host "
                f"{platform.system()}/{platform.machine()}"
            )

        # Write a fresh standalone Roc app outside the repository pointing ONLY at the installed SDK platform
        app_dir = tmp / "fresh-app"
        app_dir.mkdir()
        pf_rel = os.path.relpath(installed_dir / "platform" / "main.roc", app_dir).replace(os.sep, "/")
        app_roc = app_dir / "main.roc"
        app_roc.write_text(
            f'''app [Context, program] {{ pf: platform "{pf_rel}" }}

import pf.Html
import pf.Url
import pf.Web

Context : Str

program = {{ init!, respond!, shutdown! }}

init! : () => Try(Context, [InitFailed(Str)])
init! = || Ok("Prebuilt SDK <OK>")

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |request, greeting| Ok(
\tmatch (request.method, request.target) {{
\t\t("GET", "/") => Html.ok(Html.element("h1", [], [Html.text(greeting)]))
\t\t("POST", "/echo") => Web.bytes(200, "application/octet-stream", request.body)
\t\t("GET", "/url") =>
\t\t\tmatch Url.parse("https://Example.COM${{request.target}}") {{
\t\t\t\tOk(parsed) => Web.text(200, "${{Url.host(parsed)}}${{Url.path(parsed)}}")
\t\t\t\tErr(_) => Web.text(400, "bad")
\t\t\t}}
\t\t_ => Web.text(404, "Not found")
\t}},
)

shutdown! : Context => {{}}
shutdown! = |_ctx| {{}}
''',
            encoding="utf-8",
        )

        # Build with cmake & pkg-config explicitly shadowed to prove zero use-time dependency on them
        iso_env = _make_tool_isolated_env(roc, zig, tmp / "no-cmake-shims")
        exe_path = app_dir / f"fresh-app{spec.exe_ext}"
        build_info = build_app_with_sdk(
            app_path=app_roc,
            sdk_dir=installed_dir,
            output_path=exe_path,
            opt=opt,
            roc_bin=roc,
            zig_bin=zig,
            env=iso_env,
        )

        # On macOS, verify the linked binary has zero Homebrew or /usr/local dynamic dependencies
        linked_dylibs: list[str] = []
        if spec.os_family == "macos" and shutil.which("otool"):
            otool_out = subprocess.check_output(["otool", "-L", str(exe_path)], text=True)
            for line in otool_out.splitlines()[1:]:
                dep = line.strip().split(" (", 1)[0]
                linked_dylibs.append(dep)
                if dep.startswith("/opt/homebrew/") or dep.startswith("/usr/local/"):
                    raise SdkError(f"Linked binary unexpectedly depends on host package library `{dep}`")

        # Run the compiled binary on localhost ephemeral port and verify real HTTP responses
        run_env = {**os.environ, "ROC_WEB_ADDRESS": "127.0.0.1", "ROC_WEB_PORT": "0"}
        popen_kwargs: dict[str, Any] = {
            "env": run_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen([str(exe_path)], **popen_kwargs)
        try:
            assert proc.stdout is not None
            port: int | None = None
            captured_lines: list[str] = []
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                captured_lines.append(line.rstrip("\n"))
                if line.startswith("LISTEN "):
                    port = int(line.split()[1])
                    break
            if port is None:
                detail = "\n".join(captured_lines[-20:])
                raise SdkError(f"Compiled SDK app exited before listening (rc={proc.poll()}): {detail}")

            # Retry initial connection briefly if kernel backlog or event loop is still warming up
            last_exc: Exception | None = None
            for attempt in range(5):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
                try:
                    conn.request("GET", "/")
                    r1 = conn.getresponse()
                    b1 = r1.read()
                    if r1.status != 200 or b1 != b"<h1>Prebuilt SDK &lt;OK&gt;</h1>":
                        raise SdkError(f"Unexpected GET / response: status={r1.status}, body={b1!r}")

                    payload = bytes(range(256)) * 8
                    conn.request("POST", "/echo", body=payload)
                    r2 = conn.getresponse()
                    b2 = r2.read()
                    if r2.status != 200 or b2 != payload:
                        raise SdkError(f"Unexpected POST /echo response: status={r2.status}, len={len(b2)}")

                    conn.request("GET", "/url")
                    r3 = conn.getresponse()
                    b3 = r3.read()
                    if r3.status != 200 or b3 != b"example.com/url":
                        raise SdkError(f"Unexpected GET /url response: status={r3.status}, body={b3!r}")

                    conn.request("GET", "/missing")
                    r4 = conn.getresponse()
                    b4 = r4.read()
                    if r4.status != 404 or b4 != b"Not found":
                        raise SdkError(f"Unexpected GET /missing response: status={r4.status}, body={b4!r}")
                    last_exc = None
                    break
                except OSError as exc:
                    last_exc = exc
                    if attempt < 4:
                        time.sleep(0.1)
                finally:
                    conn.close()
            if last_exc is not None:
                raise SdkError(f"HTTP verification against 127.0.0.1:{port} failed: {last_exc}") from last_exc
        finally:
            if proc.poll() is None:
                if os.name == "nt":
                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    os.killpg(proc.pid, signal.SIGTERM)
            try:
                exit_code = proc.wait(timeout=12.0)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    proc.kill()
                else:
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                raise SdkError("Compiled SDK app did not exit cleanly on shutdown signal")
            if proc.stdout:
                proc.stdout.close()

        if exit_code != 0:
            raise SdkError(f"Compiled SDK app exited with non-zero code {exit_code} on shutdown")

        return {
            "ok": True,
            "target": target_name,
            "sdk_version": install_info["sdk_version"],
            "linker": build_info["linker"],
            "cmake_used": False,
            "pkg_config_used": False,
            "http_checks_passed": ["GET /", "POST /echo", "GET /url", "GET /missing"],
            "linked_dylibs": linked_dylibs,
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sdk.py",
        description="Install, verify, inspect, and link Roc apps against prebuilt native host SDKs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect an SDK directory or archive.")
    p_inspect.add_argument("sdk", type=pathlib.Path, help="Installed SDK directory or archive file.")
    p_inspect.add_argument("--json", action="store_true", help="Emit JSON summary.")

    p_verify = sub.add_parser("verify", help="Verify checksums, binary headers, notices, and hygiene.")
    p_verify.add_argument("sdk", type=pathlib.Path, help="Installed SDK directory or archive file.")
    p_verify.add_argument("--target", default=None, help="Require a specific SDK target.")
    p_verify.add_argument("--json", action="store_true", help="Emit JSON result.")

    p_install = sub.add_parser("install", help="Verify and install an SDK archive into a directory.")
    p_install.add_argument("archive", type=pathlib.Path, help="Path to SDK .tar.gz or .zip archive.")
    p_install.add_argument("--dest", required=True, type=pathlib.Path, help="Destination install directory.")
    p_install.add_argument("--sha256", default=None, help="Expected archive SHA-256 (overrides sidecar .sha256).")
    p_install.add_argument("--target", default=None, help="Require a specific SDK target.")
    p_install.add_argument("--force", action="store_true", help="Replace existing destination directory.")
    p_install.add_argument("--json", action="store_true", help="Emit JSON result.")

    p_build = sub.add_parser("build", help="Compile a Roc app and link it with an installed SDK via Zig.")
    p_build.add_argument("app", type=pathlib.Path, help="Path to Roc application entrypoint (e.g. main.roc).")
    p_build.add_argument("--sdk", required=True, type=pathlib.Path, help="Path to installed SDK directory.")
    p_build.add_argument("-o", "--output", required=True, type=pathlib.Path, help="Output executable path.")
    p_build.add_argument("--opt", default="speed", choices=("dev", "speed", "size"), help="Roc build optimization mode.")
    p_build.add_argument("--roc", default=None, help="Explicit path to roc binary.")
    p_build.add_argument("--zig", default=None, help="Explicit path to zig binary.")
    p_build.add_argument("--json", action="store_true", help="Emit JSON result.")

    p_vinst = sub.add_parser(
        "verify-install",
        help="Run isolated clean install, Zig link (without CMake/pkg-config), and live HTTP test.",
    )
    p_vinst.add_argument("sdk", type=pathlib.Path, help="SDK archive or installed SDK directory.")
    p_vinst.add_argument("--opt", default="dev", choices=("dev", "speed", "size"), help="Roc build optimization mode.")
    p_vinst.add_argument("--roc", default=None, help="Explicit path to roc binary.")
    p_vinst.add_argument("--zig", default=None, help="Explicit path to zig binary.")
    p_vinst.add_argument("--json", action="store_true", help="Emit JSON result.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            res = verify_sdk(args.sdk, require_qualified=False)
        elif args.command == "verify":
            res = verify_sdk(args.sdk, expected_target=args.target, require_qualified=True)
        elif args.command == "install":
            res = install_sdk(
                archive_path=args.archive,
                dest_dir=args.dest,
                expected_sha256=args.sha256,
                expected_target=args.target,
                force=args.force,
            )
        elif args.command == "build":
            res = build_app_with_sdk(
                app_path=args.app,
                sdk_dir=args.sdk,
                output_path=args.output,
                opt=args.opt,
                roc_bin=args.roc,
                zig_bin=args.zig,
            )
        elif args.command == "verify-install":
            res = verify_clean_install(
                sdk_source=args.sdk,
                roc_bin=args.roc,
                zig_bin=args.zig,
                opt=args.opt,
            )
        else:
            parser.error(f"Unknown command: {args.command}")
            return 2
    except SdkError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"sdk error: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "json", False):
        out = {k: v for k, v in res.items() if k != "manifest"}
        print(json.dumps(out, indent=2))
    elif args.command in ("inspect", "verify"):
        print(
            f"sdk {args.command} ok: target={res['target']} version={res['sdk_version']} "
            f"qualified={res['qualified']} objects={res['native_object_count']} "
            f"libs={res['static_lib_count']} ({res['static_archive_member_count']} members) "
            f"notices={res['notice_count']}"
        )
    elif args.command == "install":
        print(f"sdk installed: {res['target']} ({res['sdk_version']}) -> {res['sdk_dir']}")
    elif args.command == "build":
        print(res["output"])
    elif args.command == "verify-install":
        print(
            f"sdk clean install ok: target={res['target']} version={res['sdk_version']} "
            f"linker={res['linker']} http={','.join(res['http_checks_passed'])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
