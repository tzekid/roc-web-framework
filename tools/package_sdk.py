#!/usr/bin/env python3
"""Package reusable, installable prebuilt native host SDK bundles per target.

Collects:
- Roc platform modules (`platform/*.roc`)
- Compiled Zig host object (`roc-host.o` / `roc-host.obj`)
- Compiled native C runtime objects (`native/*.c` -> `native/objects/*`)
- All 11 static native dependency archives built from locked sources (`RF_SYSTEM_LIBS=OFF`,
  `RF_DEV_HOST=OFF`): libuv, llhttp, nghttp2, rf_sqlite, libcurl, zlib, brotlienc,
  brotlicommon, zstd, libssl, libcrypto
- Required repository and vendored dependency license/notice files
- Deterministic `sdk-manifest.json` checksum & qualification manifest

Refuses unqualified builds (system dynamic libs, dev-host builds, mismatched architectures,
glibc symbols inside musl targets, missing notices, forbidden/unrelated files, or private
path leaks). Never bundles `app.a`, `.dylib`/`.so`/`.dll`, credentials, or work dirs.

CLI usage:
    python3 tools/package_sdk.py package --out-dir .build/sdk-dist --build --verify
    python3 tools/package_sdk.py package --out-dir .build/sdk-dist --build-dir <cmake_dir> --verify
    python3 tools/package_sdk.py package --out-dir .build/sdk-dist --git-ref HEAD --verify
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from typing import Any

_TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import sdk as sdk_lib  # noqa: E402
from sdk import SdkError, TargetSpec  # noqa: E402

REPO_ROOT = _TOOLS_DIR.parent

# Canonical static archive lookup order matching CMakeLists.txt link dependencies.
# Each entry: (logical_key, canonical_unix_name, canonical_win_name, candidate_rel_paths)
STATIC_LIB_SPECS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "libuv",
        "libuv.a",
        "uv_a.lib",
        ("deps/libuv/libuv.a", "deps/libuv/libuv_a.a", "deps/libuv/Release/uv_a.lib", "deps/libuv/Release/libuv.lib", "deps/libuv/uv_a.lib"),
    ),
    (
        "llhttp",
        "libllhttp.a",
        "llhttp.lib",
        ("deps/llhttp/libllhttp.a", "deps/llhttp/Release/llhttp.lib", "deps/llhttp/Release/libllhttp.lib", "deps/llhttp/llhttp.lib"),
    ),
    (
        "nghttp2",
        "libnghttp2.a",
        "nghttp2.lib",
        ("deps/nghttp2/lib/libnghttp2.a", "deps/nghttp2/lib/Release/nghttp2.lib", "deps/nghttp2/lib/Release/nghttp2_static.lib", "deps/nghttp2/lib/nghttp2.lib"),
    ),
    (
        "sqlite",
        "librf_sqlite.a",
        "rf_sqlite.lib",
        ("librf_sqlite.a", "Release/rf_sqlite.lib", "rf_sqlite.lib"),
    ),
    (
        "curl",
        "libcurl.a",
        "libcurl.lib",
        ("deps/curl/lib/libcurl.a", "deps/curl/lib/Release/libcurl.lib", "deps/curl/lib/Release/libcurl_a.lib", "deps/curl/lib/libcurl.lib"),
    ),
    (
        "zlib",
        "libz.a",
        "zlibstatic.lib",
        (
            "deps/zlib/libz.a",
            "deps/zlib/libzlibstatic.a",
            "deps/zlib/Release/zlibstatic.lib",
            "deps/zlib/Release/zs.lib",
            "deps/zlib/Release/z.lib",
            "deps/zlib/zlibstatic.lib",
        ),
    ),
    (
        "brotlienc",
        "libbrotlienc.a",
        "brotlienc.lib",
        ("deps/brotli/libbrotlienc.a", "deps/brotli/Release/brotlienc.lib", "deps/brotli/Release/brotlienc-static.lib", "deps/brotli/brotlienc.lib"),
    ),
    (
        "brotlicommon",
        "libbrotlicommon.a",
        "brotlicommon.lib",
        ("deps/brotli/libbrotlicommon.a", "deps/brotli/Release/brotlicommon.lib", "deps/brotli/Release/brotlicommon-static.lib", "deps/brotli/brotlicommon.lib"),
    ),
    (
        "zstd",
        "libzstd.a",
        "zstd_static.lib",
        (
            "deps/zstd/lib/libzstd.a",
            "deps/zstd/lib/Release/zstd_static.lib",
            "deps/zstd/lib/zstd_static.lib",
            "deps/zstd/lib/Release/zstd.lib",
        ),
    ),
)

VENDOR_NOTICE_FILES: dict[str, tuple[str, ...]] = {
    "brotli": ("LICENSE",),
    "curl": ("COPYING",),
    "libuv": ("LICENSE", "LICENSE-extra"),
    "llhttp": ("LICENSE", "LICENSE-MIT"),
    "nghttp2": ("COPYING",),
    "openssl": ("LICENSE.txt",),
    "zlib": ("LICENSE",),
    "zstd": ("LICENSE", "COPYING"),
}


def default_sdk_version(source_root: pathlib.Path) -> str:
    roc_ver = (source_root / ".roc-version").read_text(encoding="utf-8").strip() if (source_root / ".roc-version").is_file() else "0.1.0"
    proc = subprocess.run(["git", "rev-parse", "--short=10", "HEAD"], cwd=str(source_root), capture_output=True, text=True)
    if proc.returncode == 0 and proc.stdout.strip():
        return f"{roc_ver}-dev.{proc.stdout.strip()}"
    return f"{roc_ver}-local"


def _find_native_cmake() -> str:
    """Prefer native arm64 cmake on Apple Silicon if an x86_64 Rosetta cmake precedes it on PATH."""
    if platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"):
        hb = pathlib.Path("/opt/homebrew/bin/cmake")
        if hb.is_file():
            return str(hb)
    found = shutil.which("cmake")
    if not found:
        raise SdkError("`cmake` is required to build locked native SDK artifacts")
    return found


def _parse_cmake_cache(cache_path: pathlib.Path) -> dict[str, str]:
    if not cache_path.is_file():
        raise SdkError(f"CMake build directory is missing `CMakeCache.txt`: `{cache_path.parent}`")
    values: dict[str, str] = {}
    for line in cache_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//") or "=" not in line:
            continue
        lhs, rhs = line.split("=", 1)
        key = lhs.split(":", 1)[0]
        values[key] = rhs
    return values


def _extract_sqlite_notice(sqlite_dir: pathlib.Path) -> str:
    header = sqlite_dir / "sqlite3.h"
    if not header.is_file():
        raise SdkError(f"Vendored SQLite header not found at `{header}`")
    lines = header.read_text(encoding="utf-8", errors="replace").splitlines()
    notice_lines: list[str] = []
    for line in lines[:25]:
        notice_lines.append(line)
        if "*******" in line:
            break
    text = "\n".join(notice_lines).strip()
    if "disclaims copyright" not in text.lower():
        raise SdkError(f"Could not extract SQLite public-domain notice from `{header}`")
    return text + "\n"


def _find_host_object(build_dir: pathlib.Path, spec: TargetSpec) -> pathlib.Path:
    candidates = [
        build_dir / f"roc-host{spec.obj_ext}",
        build_dir / "Release" / f"roc-host{spec.obj_ext}",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise SdkError(f"Compiled Zig host object `roc-host{spec.obj_ext}` not found in `{build_dir}`")


def _find_native_c_objects(source_root: pathlib.Path, build_dir: pathlib.Path, spec: TargetSpec) -> list[tuple[str, pathlib.Path]]:
    c_sources = sorted((source_root / "native").glob("*.c"))
    if not c_sources:
        raise SdkError(f"No `native/*.c` sources found under `{source_root}`")

    found: list[tuple[str, pathlib.Path]] = []
    for c_src in c_sources:
        stem = c_src.stem
        candidates = [
            build_dir / "CMakeFiles" / "roc-web-app.dir" / "native" / f"{stem}.c{spec.obj_ext}",
            build_dir / "CMakeFiles" / "roc-web-app.dir" / "native" / f"{stem}{spec.obj_ext}",
            build_dir / "roc-web-app.dir" / "Release" / f"{stem}{spec.obj_ext}",
            build_dir / "roc-web-app.dir" / "Release" / f"{stem}.c{spec.obj_ext}",
            build_dir / "roc-web-app.dir" / "Release" / "native" / f"{stem}{spec.obj_ext}",
        ]
        matched = next((p for p in candidates if p.is_file()), None)
        if matched is None:
            raise SdkError(
                f"Compiled object for `native/{c_src.name}` not found in `{build_dir}` "
                f"(checked {[str(c.relative_to(build_dir)) for c in candidates]})"
            )
        canonical_name = f"{stem}.c{spec.obj_ext}"
        found.append((canonical_name, matched))
    return found


def _find_static_archives(
    build_dir: pathlib.Path,
    tls_prefix: pathlib.Path,
    spec: TargetSpec,
) -> list[tuple[str, str, pathlib.Path]]:
    """Return list of (logical_key, canonical_filename, abs_path) in exact link order."""
    result: list[tuple[str, str, pathlib.Path]] = []
    for key, unix_name, win_name, rel_cands in STATIC_LIB_SPECS:
        matched = next((build_dir / rel for rel in rel_cands if (build_dir / rel).is_file()), None)
        if matched is None:
            raise SdkError(
                f"Required static dependency archive `{key}` not found in `{build_dir}` "
                f"(checked {', '.join(rel_cands)})"
            )
        canon = win_name if spec.os_family == "windows" else unix_name
        result.append((key, canon, matched))

    # OpenSSL static archives from locked TLS prefix
    ssl_cands = ("lib/libssl.a", "lib/libssl.lib", "lib/ssl.lib")
    crypto_cands = ("lib/libcrypto.a", "lib/libcrypto.lib", "lib/crypto.lib")
    ssl_path = next((tls_prefix / rel for rel in ssl_cands if (tls_prefix / rel).is_file()), None)
    crypto_path = next((tls_prefix / rel for rel in crypto_cands if (tls_prefix / rel).is_file()), None)
    if ssl_path is None or crypto_path is None:
        raise SdkError(f"Required OpenSSL static archives (`libssl`, `libcrypto`) not found under `{tls_prefix}`")

    result.append(("openssl_ssl", "libssl.lib" if spec.os_family == "windows" else "libssl.a", ssl_path))
    result.append(("openssl_crypto", "libcrypto.lib" if spec.os_family == "windows" else "libcrypto.a", crypto_path))
    if spec.os_family == "windows":
        runtime = build_dir / "rf-compiler-runtime.lib"
        if not runtime.is_file():
            raise SdkError("Missing separately linked Windows compiler runtime")
        result.append(("zig_runtime", runtime.name, runtime))
    return result


# ---------------------------------------------------------------------------
# Building Locked Native Artifacts (Normal, Musl, or Staged Git Checkout)
# ---------------------------------------------------------------------------


def _build_musl_openssl(vendor_dir: pathlib.Path, tls_prefix: pathlib.Path, spec: TargetSpec, jobs: int) -> pathlib.Path:
    """Build locked OpenSSL 3.6.5 static archives targeting Linux musl via `zig cc`."""
    zig = shutil.which("zig")
    if not zig:
        raise SdkError("`zig` is required to build musl OpenSSL static archives")

    lock_json = json.loads((REPO_ROOT / "vendor" / "sources.json").read_text(encoding="utf-8"))
    stamp_file = tls_prefix / ".rf-source"
    stamp = f"{lock_json['openssl']['sha256']}:{spec.zig_target}"
    if stamp_file.is_file() and stamp_file.read_text(encoding="utf-8").strip() == stamp:
        return tls_prefix

    work = tls_prefix.parent / f"tls-build-{spec.name}"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    wrappers = work / "wrappers"
    wrappers.mkdir()
    cc_wrap = wrappers / "zig-cc"
    cc_wrap.write_text(f'#!/bin/sh\nexec "{zig}" cc -target {spec.zig_target} "$@"\n', encoding="utf-8")
    cc_wrap.chmod(0o755)
    ar_wrap = wrappers / "zig-ar"
    ar_wrap.write_text(f'#!/bin/sh\nexec "{zig}" ar "$@"\n', encoding="utf-8")
    ar_wrap.chmod(0o755)
    ranlib_wrap = wrappers / "zig-ranlib"
    ranlib_wrap.write_text(f'#!/bin/sh\nexec "{zig}" ranlib "$@"\n', encoding="utf-8")
    ranlib_wrap.chmod(0o755)

    openssl_target = "linux-x86_64" if spec.arch == "x86_64" else "linux-aarch64"
    env = {
        **os.environ,
        "CC": str(cc_wrap),
        "AR": str(ar_wrap),
        "RANLIB": str(ranlib_wrap),
    }
    subprocess.run(
        [
            "perl",
            str(vendor_dir / "openssl" / "Configure"),
            openssl_target,
            "no-shared",
            "no-tests",
            "no-module",
            "no-async",
            "--libdir=lib",
            "--prefix=/usr", "--openssldir=/etc/ssl",
        ],
        cwd=str(work),
        env=env,
        check=True,
    )
    subprocess.run(["make",f"-j{jobs}","build_sw"],cwd=str(work),env=env,check=True)
    from vendor import install_tls_artifacts
    install_tls_artifacts(vendor_dir/"openssl",work,tls_prefix)
    stamp_file.write_text(stamp, encoding="utf-8")
    return tls_prefix


def build_locked_cmake_dir(
    source_root: pathlib.Path,
    work_dir: pathlib.Path,
    spec: TargetSpec,
    jobs: int,
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    """Build locked CMake native host + static deps in `work_dir`. Returns (build_dir, vendor_dir, tls_prefix)."""
    roc = shutil.which("roc")
    zig = shutil.which("zig")
    if not roc:
        raise SdkError("`roc` compiler not found on PATH")
    if not zig:
        raise SdkError("`zig` compiler not found on PATH")
    cmake = _find_native_cmake()

    # Materialize locked vendor sources (and TLS for non-musl targets)
    vendor_script = source_root / "tools" / "vendor.py"
    if not vendor_script.is_file():
        raise SdkError(f"Missing `{vendor_script}`")

    vendor_args = [sys.executable, str(vendor_script), "-j", str(jobs)]
    if spec.libc == "musl":
        vendor_args.append("--sources-only")
    subprocess.run(vendor_args, cwd=str(source_root), check=True)

    vendor_dir = source_root / ".build" / "vendor"
    tls_prefix = source_root / ".build" / "tls"
    if spec.libc == "musl":
        # CMakeLists.txt reads `${CMAKE_CURRENT_SOURCE_DIR}/.build/tls`; build musl OpenSSL there
        _build_musl_openssl(vendor_dir, tls_prefix, spec, jobs)

    build_dir = work_dir.resolve()
    build_dir.mkdir(parents=True, exist_ok=True)

    # Compile examples/hello/main.roc into a throwaway app.a ONLY to satisfy CMake's RF_APP_ARCHIVE
    dummy_app_archive = build_dir / f"dummy_app{spec.lib_ext}"
    hello_roc = source_root / "examples" / "hello" / "main.roc"
    subprocess.run(
        [roc, "build", "--opt=speed", f"--target={spec.roc_target}", f"--output={dummy_app_archive}", str(hello_roc)],
        cwd=str(source_root),
        check=True,
    )

    cmake_args = [
        cmake,
        "-S",
        str(source_root),
        "-B",
        str(build_dir),
        "-DCMAKE_BUILD_TYPE=Release",
        f"-DRF_APP_ARCHIVE={dummy_app_archive}",
        "-DRF_DEV_HOST=OFF",
        f"-DRF_BASELINE={'ON' if spec.name=='x64v1musl' else 'OFF'}",
        "-DRF_SYSTEM_LIBS=OFF",
    ]
    env = dict(os.environ)

    if spec.os_family == "macos":
        osx_arch = "arm64" if spec.arch == "arm64" else "x86_64"
        cmake_args.append(f"-DCMAKE_OSX_ARCHITECTURES={osx_arch}")
    elif spec.libc == "musl":
        wrappers = build_dir / "musl-wrappers"
        wrappers.mkdir(exist_ok=True)
        cc_wrap = wrappers / "zig-cc"
        cc_wrap.write_text(f'#!/bin/sh\nexec "{zig}" cc -target {spec.zig_target} "$@"\n', encoding="utf-8")
        cc_wrap.chmod(0o755)
        cxx_wrap = wrappers / "zig-cxx"
        cxx_wrap.write_text(f'#!/bin/sh\nexec "{zig}" c++ -target {spec.zig_target} "$@"\n', encoding="utf-8")
        cxx_wrap.chmod(0o755)
        ar_wrap = wrappers / "zig-ar"
        ar_wrap.write_text(f'#!/bin/sh\nexec "{zig}" ar "$@"\n', encoding="utf-8")
        ar_wrap.chmod(0o755)
        ranlib_wrap = wrappers / "zig-ranlib"
        ranlib_wrap.write_text(f'#!/bin/sh\nexec "{zig}" ranlib "$@"\n', encoding="utf-8")
        ranlib_wrap.chmod(0o755)
        cmake_args.extend(
            [
                f"-DCMAKE_C_COMPILER={cc_wrap}",
                f"-DCMAKE_CXX_COMPILER={cxx_wrap}",
                f"-DCMAKE_AR={ar_wrap}",
                f"-DCMAKE_RANLIB={ranlib_wrap}",
            ]
        )

    subprocess.run(cmake_args, cwd=str(source_root), env=env, check=True)

    # For Linux musl on a glibc host, compile roc-host.o explicitly targeting musl BEFORE cmake --build
    # so CMake treats it as up-to-date and links all objects cleanly against musl.
    if spec.libc == "musl":
        host_obj = build_dir / f"roc-host{spec.obj_ext}"
        subprocess.run(
            [
                zig,
                "build-obj",
                str(source_root / "native" / "host.zig"),
                "-target",
                spec.zig_target,
                *(["-mcpu=baseline"] if spec.name=="x64v1musl" else []),
                "-O",
                "ReleaseSafe",
                "-lc",
                "-fPIC",
                "-fcompiler-rt","-fstrip",
                f"-femit-bin={host_obj}",
            ],
            cwd=str(source_root),
            check=True,
        )

    subprocess.run(
        [cmake, "--build", str(build_dir), "--config", "Release", "--target", "roc-web-app", "--parallel", str(jobs)],
        cwd=str(source_root),
        env=env,
        check=True,
    )

    return build_dir, vendor_dir, tls_prefix


def stage_git_checkout(repo_root: pathlib.Path, git_ref: str, dest_dir: pathlib.Path) -> pathlib.Path:
    """Export a clean source tree from `git_ref` into `dest_dir` (no untracked/private files)."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    tar_path = dest_dir / ".git-stage.tar"
    proc = subprocess.run(
        ["git", "archive", "--format=tar", f"--output={tar_path}", git_ref],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise SdkError(f"`git archive {git_ref}` failed: {(proc.stdout + proc.stderr).strip()}")
    src_dir = dest_dir / "src"
    src_dir.mkdir()
    with tarfile.open(tar_path, "r:") as tf:
        tf.extractall(src_dir, filter="data")
    tar_path.unlink()

    # Reuse locked distfile downloads cache if already present locally (still SHA-256 verified by vendor.py!)
    local_distfiles = repo_root / ".build" / "distfiles"
    if local_distfiles.is_dir():
        staged_dist = src_dir / ".build" / "distfiles"
        staged_dist.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(local_distfiles, staged_dist)
    return src_dir


# ---------------------------------------------------------------------------
# Reproducible Archive Writer
# ---------------------------------------------------------------------------


def _write_reproducible_tar_gz(stage_parent: pathlib.Path, root_folder_name: str, out_archive: pathlib.Path) -> None:
    out_archive.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sdk_tar_", dir=str(out_archive.parent))
    os.close(fd)
    try:
        root_dir = stage_parent / root_folder_name
        entries: list[pathlib.Path] = [root_dir]
        for dirpath, dirs, files in os.walk(root_dir):
            dirs[:] = sorted(dirs)
            for d in dirs:
                entries.append(pathlib.Path(dirpath) / d)
            for f in sorted(files):
                entries.append(pathlib.Path(dirpath) / f)

        with open(tmp_name, "wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
                with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                    for item in entries:
                        arcname = item.relative_to(stage_parent).as_posix()
                        ti = tf.gettarinfo(str(item), arcname=arcname)
                        ti.uid = 0
                        ti.gid = 0
                        ti.uname = ""
                        ti.gname = ""
                        ti.mtime = 0
                        ti.mode = 0o755 if item.is_dir() else 0o644
                        if item.is_dir():
                            tf.addfile(ti)
                        else:
                            with item.open("rb") as fh:
                                tf.addfile(ti, fh)
        os.replace(tmp_name, out_archive)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_reproducible_zip(stage_parent: pathlib.Path, root_folder_name: str, out_archive: pathlib.Path) -> None:
    out_archive.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sdk_zip_", dir=str(out_archive.parent))
    os.close(fd)
    try:
        root_dir = stage_parent / root_folder_name
        with zipfile.ZipFile(tmp_name, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for dirpath, dirs, files in os.walk(root_dir):
                dirs[:] = sorted(dirs)
                for f in sorted(files):
                    item = pathlib.Path(dirpath) / f
                    arcname = item.relative_to(stage_parent).as_posix()
                    zi = zipfile.ZipInfo(filename=arcname, date_time=(1980, 1, 1, 0, 0, 0))
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    zi.external_attr = 0o100644 << 16
                    zf.writestr(zi, item.read_bytes())
        os.replace(tmp_name, out_archive)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Main Packaging Pipeline
# ---------------------------------------------------------------------------


def package_sdk(
    target_name: str,
    out_dir: pathlib.Path,
    version: str | None = None,
    archive_format: str | None = None,
    source_root: pathlib.Path = REPO_ROOT,
    build_dir: pathlib.Path | None = None,
    vendor_dir: pathlib.Path | None = None,
    tls_prefix: pathlib.Path | None = None,
    do_build: bool = False,
    work_dir: pathlib.Path | None = None,
    git_ref: str | None = None,
    jobs: int | None = None,
    run_clean_verify: bool = False,
) -> dict[str, Any]:
    """Assemble, qualify, checksum, and archive a prebuilt native host SDK."""
    spec = sdk_lib.get_target_spec(target_name)
    fmt = archive_format or spec.default_archive_format
    if fmt not in ("tar.gz", "zip"):
        raise SdkError(f"Unsupported archive format `{fmt}` (use `tar.gz` or `zip`)")
    if sum(bool(x) for x in (build_dir is not None, do_build, git_ref is not None)) != 1:
        raise SdkError("Specify exactly one of `--build-dir`, `--build`, or `--git-ref`")

    cpu_jobs = jobs or min(8, os.cpu_count() or 1)
    src_root = source_root.resolve()
    sdk_ver = version or os.getenv("RF_SDK_VERSION") or default_sdk_version(src_root)
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+-]{0,80}", sdk_ver):
        raise SdkError("Use a version composed of letters, digits, dots, plus or minus signs")
    if not re.fullmatch(r"[A-Za-z0-9._+-]+", sdk_ver):
        raise SdkError(f"Invalid SDK version string `{sdk_ver}`")

    with tempfile.TemporaryDirectory(prefix="rf-sdk-pkg-") as temp_root_str:
        temp_root = pathlib.Path(temp_root_str)

        if git_ref is not None:
            active_src = stage_git_checkout(src_root, git_ref, temp_root / "git-stage")
            active_build_dir, active_vendor_dir, active_tls_prefix = build_locked_cmake_dir(
                active_src, temp_root / "cmake-build", spec, cpu_jobs
            )
        elif do_build:
            active_src = src_root
            chosen_work = work_dir.resolve() if work_dir else (src_root / ".build" / "sdk-build" / spec.name)
            active_build_dir, active_vendor_dir, active_tls_prefix = build_locked_cmake_dir(
                active_src, chosen_work, spec, cpu_jobs
            )
        else:
            assert build_dir is not None
            active_src = src_root
            active_build_dir = build_dir.resolve()
            active_vendor_dir = (vendor_dir.resolve() if vendor_dir else (active_src / ".build" / "vendor"))
            active_tls_prefix = (tls_prefix.resolve() if tls_prefix else (active_src / ".build" / "tls"))

        # Strict CMakeCache qualification on the build directory
        cache = _parse_cmake_cache(active_build_dir / "CMakeCache.txt")
        if cache.get("RF_ENABLE_PASSKEYS","").upper()=="ON":
            raise SdkError("The base SDK must be packaged from a host without optional integrations")
        if spec.name=="x64v1musl" and cache.get("RF_BASELINE","").upper()!="ON":
            raise SdkError("The baseline CPU SDK needs a native build configured with RF_BASELINE=ON")
        if cache.get("RF_SYSTEM_LIBS", "").upper() != "OFF":
            raise SdkError(
                f"Refused unqualified build dir `{active_build_dir}`: RF_SYSTEM_LIBS={cache.get('RF_SYSTEM_LIBS')!r} "
                "(must be OFF; SDKs must link locked static archives, not host dynamic libraries)"
            )
        if cache.get("RF_DEV_HOST", "OFF").upper() != "OFF":
            raise SdkError(
                f"Refused unqualified build dir `{active_build_dir}`: RF_DEV_HOST={cache.get('RF_DEV_HOST')!r} "
                "(must be OFF for release SDK packaging)"
            )
        if not active_vendor_dir.is_dir():
            raise SdkError(f"Locked vendor sources directory not found at `{active_vendor_dir}` (needed for notices)")

        # Locate and qualify all native binaries BEFORE staging
        host_obj_src = _find_host_object(active_build_dir, spec)
        native_objs = _find_native_c_objects(active_src, active_build_dir, spec)
        static_libs = _find_static_archives(active_build_dir, active_tls_prefix, spec)

        sdk_lib.qualify_object_file(host_obj_src, spec, f"host:{host_obj_src.name}")
        for canon_name, obj_path in native_objs:
            sdk_lib.qualify_object_file(obj_path, spec, f"native/{canon_name}")
        for key, canon_name, lib_path in static_libs:
            sdk_lib.qualify_static_archive(lib_path, spec, f"{key}:{canon_name}")

        # Stage clean SDK directory
        root_folder = f"roc-web-sdk-{sdk_ver}-{spec.name}"
        stage_parent = temp_root / "stage"
        sdk_stage = stage_parent / root_folder
        sdk_stage.mkdir(parents=True)

        file_records: list[dict[str, Any]] = []

        def stage_copy(src_file: pathlib.Path, rel_dst: str, role: str) -> str:
            sdk_lib.validate_rel_sdk_path(rel_dst)
            dst_file = sdk_stage / rel_dst
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_file, dst_file)
            file_records.append(
                {
                    "path": rel_dst,
                    "role": role,
                    "size": dst_file.stat().st_size,
                    "sha256": sdk_lib.sha256_file(dst_file),
                }
            )
            return rel_dst

        def stage_bytes(content: bytes, rel_dst: str, role: str) -> str:
            sdk_lib.validate_rel_sdk_path(rel_dst)
            dst_file = sdk_stage / rel_dst
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            dst_file.write_bytes(content)
            file_records.append(
                {
                    "path": rel_dst,
                    "role": role,
                    "size": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
            )
            return rel_dst

        # 1. Platform .roc files (only *.roc directly under platform/)
        platform_dir = active_src / "platform"
        roc_files = sorted(p for p in platform_dir.glob("*.roc") if p.is_file() and not p.is_symlink())
        if not any(p.name == "main.roc" for p in roc_files):
            raise SdkError(f"Missing `platform/main.roc` under `{active_src}`")
        platform_rels = [stage_copy(p, f"platform/{p.name}", "platform") for p in roc_files]

        # 2. Zig host object
        host_obj_rel = stage_copy(host_obj_src, f"native/host/roc-host{spec.obj_ext}", "host_object")

        # 3. Native C runtime objects
        obj_rels = [stage_copy(p, f"native/objects/{canon}", "native_object") for canon, p in native_objs]

        # 4. Static native dependency archives (in exact link order)
        lib_rels = [stage_copy(p, f"native/libs/{canon}", "static_lib") for _, canon, p in static_libs]

        # 5. Required notices & third-party licenses
        notice_rels: list[str] = []
        third_party = active_src / "THIRD_PARTY.md"
        vendor_sources = active_src / "vendor" / "sources.json"
        if not third_party.is_file() or not vendor_sources.is_file():
            raise SdkError("Missing required `THIRD_PARTY.md` or `vendor/sources.json`")
        notice_rels.append(stage_copy(third_party, "notices/THIRD_PARTY.md", "notice"))
        notice_rels.append(stage_copy(vendor_sources, "notices/vendor-sources.json", "notice"))

        repo_license = active_src / "LICENSE"
        if repo_license.is_file():
            notice_rels.append(stage_copy(repo_license, "notices/LICENSE", "notice"))

        repo_licenses_dir = active_src / "licenses"
        if not repo_licenses_dir.is_dir():
            raise SdkError("Missing `licenses/` directory")
        for lic in sorted(repo_licenses_dir.glob("*.txt")):
            if lic.is_file() and not lic.is_symlink():
                notice_rels.append(stage_copy(lic, f"notices/repo/{lic.name}", "notice"))

        for dep, filenames in sorted(VENDOR_NOTICE_FILES.items()):
            dep_dir = active_vendor_dir / dep
            if not dep_dir.is_dir():
                raise SdkError(f"Missing vendored dependency directory `{dep}` under `{active_vendor_dir}`")
            found_any = False
            for fname in filenames:
                cand = dep_dir / fname
                if cand.is_file():
                    notice_rels.append(stage_copy(cand, f"notices/vendor/{dep}/{fname}", "notice"))
                    found_any = True
            if not found_any:
                raise SdkError(f"No required license file found for `{dep}` in `{dep_dir}` (checked {filenames})")

        # SQLite public-domain blessing notice
        sqlite_notice = _extract_sqlite_notice(active_vendor_dir / "sqlite")
        notice_rels.append(stage_bytes(sqlite_notice.encode("utf-8"), "notices/vendor/sqlite/NOTICE.txt", "notice"))

        # Compute ABI and metadata hashes
        abi_file = active_src / "native" / "roc_platform_abi.zig"
        abi_sha = sdk_lib.sha256_file(abi_file) if abi_file.is_file() else ""
        roc_ver = (active_src / ".roc-version").read_text(encoding="utf-8").strip() if (active_src / ".roc-version").is_file() else ""
        zig_ver = (active_src / ".zig-version").read_text(encoding="utf-8").strip() if (active_src / ".zig-version").is_file() else ""

        file_records.sort(key=lambda r: r["path"])
        manifest: dict[str, Any] = {
            "schema_version": sdk_lib.MANIFEST_SCHEMA_VERSION,
            "sdk_version": sdk_ver,
            "target": spec.name,
            "roc_target": spec.roc_target,
            "zig_target": spec.zig_target,
            "binary_format": spec.binary_format,
            "arch": spec.arch,
            "qualified": True,
            "qualification": {
                "locked_sources_only": True,
                "system_libs": False,
                "dev_host": False,
                "verified_binary_headers": True,
                "verified_notices": True,
            },
            "toolchain": {
                "roc_version": roc_ver,
                "zig_version": zig_ver,
            },
            "abi_sha256": abi_sha,
            "vendor_sources_sha256": sdk_lib.sha256_file(vendor_sources),
            "platform": {
                "entrypoint": "platform/main.roc",
                "files": sorted(platform_rels),
            },
            "native": {
                "host_object": host_obj_rel,
                "objects": sorted(obj_rels),
                "static_libs": lib_rels,  # Preserve exact link order!
                "system_link_flags": list(spec.system_link_flags),
            },
            "notices": sorted(notice_rels),
            "files": file_records,
        }

        manifest_text = json.dumps(manifest, indent=2) + "\n"
        sdk_lib.audit_no_private_path_leaks(manifest_text, sdk_lib.MANIFEST_FILENAME)
        (sdk_stage / sdk_lib.MANIFEST_FILENAME).write_text(manifest_text, encoding="utf-8")

        # Self-verify staged directory before archiving
        verified_stage = sdk_lib.verify_sdk_dir(sdk_stage, expected_target=spec.name, require_qualified=True)

        # Write reproducible archive + sidecar .sha256
        out_root = out_dir.resolve()
        out_root.mkdir(parents=True, exist_ok=True)
        ext = "tar.gz" if fmt == "tar.gz" else "zip"
        archive_path = out_root / f"{root_folder}.{ext}"
        if fmt == "tar.gz":
            _write_reproducible_tar_gz(stage_parent, root_folder, archive_path)
        else:
            _write_reproducible_zip(stage_parent, root_folder, archive_path)

        archive_sha = sdk_lib.sha256_file(archive_path)
        sha_path = pathlib.Path(str(archive_path) + ".sha256")
        sha_path.write_text(f"{archive_sha}  {archive_path.name}\n", encoding="utf-8")

    clean_verify_result: dict[str, Any] | None = None
    if run_clean_verify:
        clean_verify_result = sdk_lib.verify_clean_install(archive_path)

    return {
        "ok": True,
        "target": spec.name,
        "sdk_version": sdk_ver,
        "archive": str(archive_path),
        "archive_size": archive_path.stat().st_size,
        "archive_sha256": archive_sha,
        "sha256_file": str(sha_path),
        "file_count": verified_stage["file_count"],
        "native_object_count": verified_stage["native_object_count"],
        "static_lib_count": verified_stage["static_lib_count"],
        "static_archive_member_count": verified_stage["static_archive_member_count"],
        "notice_count": verified_stage["notice_count"],
        "clean_install_verified": clean_verify_result is not None,
        "clean_install": clean_verify_result,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="package_sdk.py",
        description="Build and package prebuilt native host SDK archives per target.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pkg = sub.add_parser("package", help="Package a target SDK archive and checksum file.")
    p_pkg.add_argument(
        "--target",
        default=None,
        help="Target triple ID (arm64mac, x64mac, x64musl, arm64musl, x64glibc, arm64glibc, x64win). Defaults to host target.",
    )
    p_pkg.add_argument("--out-dir", required=True, type=pathlib.Path, help="Output directory for SDK archive and .sha256.")
    p_pkg.add_argument("--version", default=None, help="SDK version label (defaults to .roc-version + git short SHA).")
    p_pkg.add_argument("--format", dest="archive_format", choices=("tar.gz", "zip"), default=None, help="Archive format.")
    p_pkg.add_argument("--source-root", type=pathlib.Path, default=REPO_ROOT, help="Repository root directory.")

    mode = p_pkg.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build-dir", type=pathlib.Path, help="Reuse an existing locked CMake build directory.")
    mode.add_argument("--build", action="store_true", help="Build locked CMake artifacts in --work-dir before packaging.")
    mode.add_argument("--git-ref", default=None, help="Stage a clean checkout from a Git ref and build with locked sources.")

    p_pkg.add_argument("--work-dir", type=pathlib.Path, default=None, help="CMake build dir when using --build.")
    p_pkg.add_argument("--vendor-dir", type=pathlib.Path, default=None, help="Override vendor sources dir when using --build-dir.")
    p_pkg.add_argument("--tls-prefix", type=pathlib.Path, default=None, help="Override OpenSSL TLS prefix when using --build-dir.")
    p_pkg.add_argument("-j", "--jobs", type=int, default=None, help="Parallel build jobs.")
    p_pkg.add_argument("--verify", action="store_true", help="Run isolated clean install verification on the packaged archive.")
    p_pkg.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        target = args.target or sdk_lib.host_target()
        res = package_sdk(
            target_name=target,
            out_dir=args.out_dir,
            version=args.version,
            archive_format=args.archive_format,
            source_root=args.source_root,
            build_dir=args.build_dir,
            vendor_dir=args.vendor_dir,
            tls_prefix=args.tls_prefix,
            do_build=args.build,
            work_dir=args.work_dir,
            git_ref=args.git_ref,
            jobs=args.jobs,
            run_clean_verify=args.verify,
        )
    except (SdkError, subprocess.CalledProcessError) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"package_sdk error: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    else:
        print(
            f"sdk packaged: {res['archive']} ({res['archive_size']} bytes, sha256={res['archive_sha256'][:16]}..., "
            f"objects={res['native_object_count']}, libs={res['static_lib_count']}, notices={res['notice_count']})"
        )
        if res["clean_install_verified"]:
            print("sdk clean install verification: PASSED (no CMake or pkg-config)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
