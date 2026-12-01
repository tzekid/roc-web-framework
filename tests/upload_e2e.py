#!/usr/bin/env python3
"""
End-to-end verification suite for incremental inbound body staging (native/upload.c).

Exercises:
  1. Native unit + security + concurrency stress suite under ASan + UBSan (tests/upload_test.c)
  2. Real loopback TCP HTTP/1.1 streaming tests (tests/upload_http_harness.c):
       - Large 16 MiB binary multipart upload (arbitrary bytes, NULs, selective publish,
         unpublished part auto-cleanup, compact metadata JSON, 0 leftover staging bytes)
       - Large 10 MiB raw binary upload (application/octet-stream, SHA-256 verification)
       - Interrupted TCP upload (client streams 4 MiB, real 0600 temp file observed on disk,
         abrupt TCP disconnect -> temp file immediately unlinked & disk bytes drop to 0)
       - Concurrent aggregate disk quota over 2 live TCP connections (5 MiB cap -> HTTP 507
         on 2nd connection + immediate partial cleanup, 1st completes -> 3rd succeeds)
       - Exact route filtering (GET /upload, POST /other, POST /upload/ bypass staging)
         and reserved client header stripping
  3. Cross-platform strict ISO C11 compilation matrix (macOS, Linux musl/glibc, Windows x64)
     plus verification of zero POSIX-only headers in the Windows x64 build.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NATIVE_DIR = ROOT / "native"
TESTS_DIR = ROOT / "tests"


def run_cmd(cmd: list[str], *, cwd: Path = ROOT, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def http_read_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    chunks = []
    while True:
        try:
            data = sock.recv(65536)
        except ConnectionResetError:
            if chunks:
                break
            raise
        if not data:
            break
        chunks.append(data)
    raw = b"".join(chunks)
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        raise RuntimeError(f"Incomplete HTTP response: {raw[:200]!r}")
    head = raw[:sep].decode("latin-1")
    body = raw[sep + 4 :]
    lines = head.split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def get_stats(port: int) -> dict:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"GET /stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        status, _, body = http_read_response(s)
        assert status == 200, f"GET /stats returned {status}: {body!r}"
        data = json.loads(body.decode("utf-8"))
        assert "ok" in data, f"unexpected stats response: {data}"
        return data["ok"]


def wait_until(pred, timeout: float = 5.0, interval: float = 0.02) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(interval)
    raise AssertionError("Timed out waiting for condition")


def staging_files_and_bytes(stage_dir: Path) -> tuple[list[Path], int]:
    files = [p for p in stage_dir.iterdir() if p.is_file()]
    total = sum(p.stat().st_size for p in files)
    return files, total


def make_binary_blob(size: int, seed_byte: int) -> bytes:
    """Fast deterministic binary payload containing NUL, 0xFF, and CRLF bytes."""
    block = bytearray(4096)
    for i in range(4096):
        block[i] = (i * 131 + seed_byte) & 0xFF
    block[0] = 0x00
    block[1] = 0xFF
    block[2] = 0x0D
    block[3] = 0x0A
    block[100:112] = b"\r\n--FakeBoun"
    reps = (size // len(block)) + 1
    return (bytes(block) * reps)[:size]


def test_native_asan_ubsan(tmp: Path) -> None:
    print("[1/3] Compiling & running tests/upload_test.c under ASan + UBSan...")
    bin_path = tmp / "upload_test_asan"
    run_cmd(
        [
            "cc",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-Wshadow",
            "-Wformat=2",
            "-g",
            "-O1",
            "-fsanitize=address,undefined",
            "-I",
            str(NATIVE_DIR),
            str(NATIVE_DIR / "upload.c"),
            str(TESTS_DIR / "upload_test.c"),
            "-lpthread",
            "-o",
            str(bin_path),
        ]
    )
    res = run_cmd([str(bin_path)])
    print(f"      {res.stdout.strip()}")


def test_tcp_e2e_harness(tmp: Path) -> None:
    print("[2/3] Running live TCP loopback streaming E2E tests...")
    harness_bin = tmp / "upload_http_harness"
    run_cmd(
        [
            "cc",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-Wshadow",
            "-Wformat=2",
            "-O2",
            "-I",
            str(NATIVE_DIR),
            str(NATIVE_DIR / "upload.c"),
            str(TESTS_DIR / "upload_http_harness.c"),
            "-lpthread",
            "-o",
            str(harness_bin),
        ]
    )

    stage_dir = tmp / "stage"
    pub_dir = tmp / "publish"
    pub_dir.mkdir(parents=True, exist_ok=True)

    # First server instance: generous disk cap (32 MiB) for large 16 MiB & 10 MiB uploads + disconnect.
    env = os.environ.copy()
    env.update(
        {
            "ROC_WEB_STAGE_PATH": "/upload",
            "ROC_WEB_STAGE_ROOT": str(stage_dir),
            "ROC_WEB_STAGE_MAX_BODY_BYTES": str(32 * 1024 * 1024),
            "ROC_WEB_STAGE_MAX_PART_BYTES": str(24 * 1024 * 1024),
            "ROC_WEB_STAGE_MAX_DISK_BYTES": str(32 * 1024 * 1024),
            "RF_UPLOAD_TEST_PUBLISH_ROOT": str(pub_dir),
        }
    )

    proc = subprocess.Popen(
        [str(harness_bin), "0"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc.stdout.readline().strip()
        assert ready_line.startswith("READY "), f"Harness failed to start: {ready_line!r}"
        port = int(ready_line.split()[1])

        # (a) Exact route filtering + reserved header stripping.
        for method, target in [("GET", "/upload"), ("POST", "/other"), ("POST", "/upload/")]:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                req = (
                    f"{method} {target} HTTP/1.1\r\n"
                    f"Host: localhost\r\n"
                    f"X-Roc-Web-Upload-Handle: 0123456789abcdef0123456789abcdef\r\n"
                    f"Content-Length: 0\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                s.sendall(req)
                status, _, body = http_read_response(s)
                assert status == 200, f"Unexpected {status} on {method} {target}"
                js = json.loads(body.decode("utf-8"))
                assert js["staged"] is False and js["stripped_reserved"] is True
        print("      - Exact route matching & reserved header stripping: OK")

        # (b) Large 16 MiB binary multipart upload (12 MiB accepted + 4 MiB rejected/unlinked).
        part_keep = make_binary_blob(12 * 1024 * 1024, 0x37)
        part_drop = make_binary_blob(4 * 1024 * 1024, 0xA5)
        keep_sha = hashlib.sha256(part_keep).hexdigest()
        drop_sha = hashlib.sha256(part_drop).hexdigest()
        boundary = "----RocLiveBoundary77"
        mp_body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="album"\r\n\r\n'
            f"summer-2026\r\n"
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="primary"; filename="../../evil/movie.bin"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8") + part_keep + (
            f"\r\n--{boundary}\r\n"
            f'Content-Disposition: form-data; name="extra"; filename="ignored.bin"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8") + part_drop + f"\r\n--{boundary}--\r\n".encode("utf-8")

        with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
            hdr = (
                f"POST /upload?publish_part=1&dest=media/movie.bin HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
                f"Content-Length: {len(mp_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            s.sendall(hdr)
            # Stream in 32 KiB wire chunks.
            mv = memoryview(mp_body)
            for off in range(0, len(mp_body), 32768):
                s.sendall(mv[off : off + 32768])
            status, _, body = http_read_response(s)
            assert status == 200, f"16 MiB multipart failed ({status}): {body!r}"
            assert len(body) < 4096, f"Metadata response too large ({len(body)} bytes)!"
            js = json.loads(body.decode("utf-8"))
            assert js["staged"] is True
            meta = js["metadata"]
            assert meta["mode"] == "multipart"
            assert len(meta["parts"]) == 3
            assert meta["parts"][0]["kind"] == "field" and meta["parts"][0]["value"] == "summer-2026"
            assert meta["parts"][1]["filename"] == "movie.bin" and meta["parts"][1]["sha256"] == keep_sha
            assert meta["parts"][2]["filename"] == "ignored.bin" and meta["parts"][2]["sha256"] == drop_sha
            assert js["publish"]["ok"]["bytes"] == len(part_keep)
            assert js["publish"]["ok"]["sha256"] == keep_sha

        published_file = pub_dir / "media" / "movie.bin"
        assert published_file.stat().st_size == len(part_keep)
        assert hashlib.sha256(published_file.read_bytes()).hexdigest() == keep_sha
        wait_until(lambda: staging_files_and_bytes(stage_dir) == ([], 0))
        st = get_stats(port)
        assert st["staged_disk_bytes"] == 0 and st["staged_files"] == 0 and st["active_sessions"] == 0
        print("      - 16 MiB binary multipart streaming + selective publish + cleanup: OK")

        # (c) Large 10 MiB raw binary upload (PUT /upload, application/octet-stream).
        raw_blob = make_binary_blob(10 * 1024 * 1024, 0x5C)
        raw_sha = hashlib.sha256(raw_blob).hexdigest()
        with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
            hdr = (
                f"PUT /upload?publish_part=0&dest=raw/blob10m.bin HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Length: {len(raw_blob)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            s.sendall(hdr)
            mv = memoryview(raw_blob)
            for off in range(0, len(raw_blob), 32768):
                s.sendall(mv[off : off + 32768])
            status, _, body = http_read_response(s)
            assert status == 200, f"10 MiB raw failed ({status}): {body!r}"
            js = json.loads(body.decode("utf-8"))
            assert js["metadata"]["mode"] == "raw"
            assert js["publish"]["ok"]["sha256"] == raw_sha

        raw_pub = pub_dir / "raw" / "blob10m.bin"
        assert hashlib.sha256(raw_pub.read_bytes()).hexdigest() == raw_sha
        wait_until(lambda: staging_files_and_bytes(stage_dir) == ([], 0))
        print("      - 10 MiB raw binary staging + SHA-256 publish: OK")

        # (d) Real interrupted TCP upload (stream 4 MiB of 12 MiB, observe 0600 temp file on disk,
        #     abruptly close TCP socket -> verify instant cleanup to 0 bytes / 0 files!).
        partial = make_binary_blob(4 * 1024 * 1024, 0x99)
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        hdr = (
            f"POST /upload HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f"Content-Length: {12 * 1024 * 1024}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        s.sendall(hdr)
        s.sendall(partial)

        # Wait until the harness actually staged the 4 MiB chunk to a private 0600 temp file!
        wait_until(lambda: staging_files_and_bytes(stage_dir)[1] >= 4 * 1024 * 1024)
        files, disk_bytes = staging_files_and_bytes(stage_dir)
        assert len(files) == 1 and disk_bytes == 4 * 1024 * 1024
        mode = stat.S_IMODE(files[0].stat().st_mode)
        assert mode == 0o600, f"Expected private 0600 temp file, got {oct(mode)}"

        # Abruptly disconnect client mid-upload!
        s.close()

        # Verify temp file is immediately unlinked and stats return to 0!
        wait_until(lambda: staging_files_and_bytes(stage_dir) == ([], 0))
        wait_until(lambda: get_stats(port)["active_sessions"] == 0)
        st = get_stats(port)
        assert st["staged_disk_bytes"] == 0 and st["staged_files"] == 0 and st["total_aborted"] >= 1
        print("      - Interrupted TCP upload (4 MiB observed 0600 -> abrupt close -> 0 bytes): OK")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    # Second server instance: strict 5 MiB aggregate disk quota across 2 concurrent TCP uploads!
    stage_dir2 = tmp / "stage_quota"
    env2 = env.copy()
    env2["ROC_WEB_STAGE_ROOT"] = str(stage_dir2)
    env2["ROC_WEB_STAGE_MAX_DISK_BYTES"] = str(5 * 1024 * 1024)
    proc2 = subprocess.Popen(
        [str(harness_bin), "0"],
        env=env2,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = proc2.stdout.readline().strip()
        assert ready_line.startswith("READY "), f"Quota harness failed: {ready_line!r}"
        port2 = int(ready_line.split()[1])

        chunk_3_5m = make_binary_blob(3584 * 1024, 0x11)
        chunk_0_5m = make_binary_blob(512 * 1024, 0x22)
        chunk_2_0m = make_binary_blob(2048 * 1024, 0x33)

        # Conn 1 sends 3.5 MiB of a 4.0 MiB upload and pauses (holds 3.5 MiB on disk).
        s1 = socket.create_connection(("127.0.0.1", port2), timeout=10)
        s1.sendall(
            (
                f"POST /upload?publish_part=0&dest=quota/conn1.bin HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Length: {len(chunk_3_5m) + len(chunk_0_5m)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
        )
        s1.sendall(chunk_3_5m)
        wait_until(lambda: get_stats(port2)["staged_disk_bytes"] == len(chunk_3_5m))

        # Conn 2 tries to upload 2.0 MiB (3.5 + 2.0 = 5.5 MiB > 5 MiB aggregate quota -> 507!).
        with socket.create_connection(("127.0.0.1", port2), timeout=10) as s2:
            s2.sendall(
                (
                    f"POST /upload HTTP/1.1\r\n"
                    f"Host: localhost\r\n"
                    f"Content-Type: application/octet-stream\r\n"
                    f"Content-Length: {len(chunk_2_0m)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            import select as _select
            off = 0
            while off < len(chunk_2_0m):
                r_ready, _, _ = _select.select([s2], [], [], 0)
                if r_ready:
                    break
                try:
                    sent = s2.send(chunk_2_0m[off : off + 65536])
                    if sent <= 0:
                        break
                    off += sent
                except (BrokenPipeError, ConnectionResetError):
                    break
            status2, _, body2 = http_read_response(s2)
            assert status2 == 507, f"Expected HTTP 507 on aggregate quota, got {status2}: {body2!r}"

        # Conn 2's partial temp file must already be cleaned up; only Conn 1's 3.5 MiB remains!
        wait_until(lambda: get_stats(port2)["staged_disk_bytes"] == len(chunk_3_5m))
        files_q, _ = staging_files_and_bytes(stage_dir2)
        assert len(files_q) == 1

        # Finish Conn 1 -> succeeds and drops disk usage to 0!
        s1.sendall(chunk_0_5m)
        status1, _, body1 = http_read_response(s1)
        s1.close()
        assert status1 == 200, f"Conn 1 finish failed ({status1}): {body1!r}"
        wait_until(lambda: staging_files_and_bytes(stage_dir2) == ([], 0))
        wait_until(lambda: get_stats(port2)["staged_disk_bytes"] == 0)

        # Conn 3 now stages 2.0 MiB cleanly after Conn 1 released quota!
        with socket.create_connection(("127.0.0.1", port2), timeout=10) as s3:
            s3.sendall(
                (
                    f"POST /upload HTTP/1.1\r\n"
                    f"Host: localhost\r\n"
                    f"Content-Type: application/octet-stream\r\n"
                    f"Content-Length: {len(chunk_2_0m)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            s3.sendall(chunk_2_0m)
            status3, _, body3 = http_read_response(s3)
            assert status3 == 200, f"Conn 3 failed ({status3}): {body3!r}"
        wait_until(lambda: staging_files_and_bytes(stage_dir2) == ([], 0))
        print("      - Concurrent TCP aggregate disk quota (507 + cleanup + recovery): OK")
    finally:
        proc2.terminate()
        try:
            proc2.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc2.kill()
            proc2.wait()


def test_cross_compile_matrix(tmp: Path) -> None:
    print("[3/3] Validating strict C11 cross-compilation matrix (POSIX + Windows x64)...")
    flags = [
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wpedantic",
        "-Wshadow",
        "-Wformat=2",
        "-Wstrict-prototypes",
        "-Wold-style-definition",
        "-I",
        str(NATIVE_DIR),
        "-c",
        str(NATIVE_DIR / "upload.c"),
    ]
    run_cmd(["cc", *flags, "-o", str(tmp / "upload_host.o")])
    print("      - Host cc (-std=c11 -Werror): OK")

    zig = shutil.which("zig")
    if not zig:
        print("      - zig not found in PATH; skipping cross-target matrix")
        return

    for target in ["aarch64-linux-musl", "x86_64-linux-gnu", "x86_64-windows-gnu"]:
        run_cmd([zig, "cc", "-target", target, *flags, "-o", str(tmp / f"upload_{target}.o")])
        print(f"      - zig cc -target {target}: OK")

    # Confirm zero POSIX-only headers appear in the Windows x64 include graph.
    hdr_proc = run_cmd(
        [
            zig,
            "cc",
            "-target",
            "x86_64-windows-gnu",
            "-std=c11",
            "-I",
            str(NATIVE_DIR),
            "-H",
            "-c",
            str(NATIVE_DIR / "upload.c"),
            "-o",
            str(tmp / "upload_win_hdrs.o"),
        ]
    )
    posix_only = ("unistd.h", "pthread.h", "dirent.h", "fcntl.h", "sys/stat.h", "sys/time.h")
    leaked = [
        line.strip()
        for line in hdr_proc.stderr.splitlines()
        if any(h in line for h in posix_only)
    ]
    assert not leaked, f"POSIX-only headers leaked into Windows build: {leaked}"
    print("      - Windows x64 include audit (0 POSIX-only headers): OK")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="rf_upload_e2e_") as td:
        tmp = Path(td)
        test_native_asan_ubsan(tmp)
        test_tcp_e2e_harness(tmp)
        test_cross_compile_matrix(tmp)
    print("ALL UPLOAD STAGING E2E TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
