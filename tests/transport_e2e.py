#!/usr/bin/env python3
"""End-to-end test runner for the native C HTTP/1.1 + HTTP/2 + TLS transport."""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import json
import os
import shlex
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / ".build" / "transport-e2e"
NATIVE_SOURCES = [
    ROOT / "native" / "transport.c",
    ROOT / "native" / "transport_jobs.c",
    ROOT / "native" / "transport_h1.c",
    ROOT / "native" / "transport_h2.c",
    ROOT / "native" / "transport_tls.c",
    ROOT / "native" / "upload.c",
    ROOT / "native" / "cancel.c",
    ROOT / "native" / "inbound.c",
    ROOT / "native" / "pressure.c",
]
SCHEDULER_SOURCE = ROOT / "native" / "scheduler.zig"
SCHEDULER_OBJ = BUILD_DIR / "scheduler.o"
SERVER_SOURCE = ROOT / "tests" / "transport_test_server.c"
BIN_ASAN = BUILD_DIR / "test_server_asan"
BIN_TSAN = BUILD_DIR / "test_server_tsan"
BIN_OPT = BUILD_DIR / "test_server_opt"
CERT_FILE = BUILD_DIR / "server.crt"
KEY_FILE = BUILD_DIR / "server.key"

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def log(msg: str) -> None:
    print(f"[e2e] {msg}", flush=True)


def pkg_config_flags() -> list[str]:
    out = subprocess.check_output(
        ["pkg-config", "--cflags", "--libs", "libuv", "libllhttp", "libnghttp2", "openssl"],
        text=True,
    )
    return shlex.split(out)


def build_binaries() -> None:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    flags = pkg_config_flags()
    srcs = [str(p) for p in NATIVE_SOURCES] + [str(SERVER_SOURCE), str(SCHEDULER_OBJ)]

    log("Building Zig scheduler object (native/scheduler.zig)...")
    subprocess.check_call(
        [
            "zig", "build-obj", str(SCHEDULER_SOURCE),
            "-O", "ReleaseSafe", "-fPIC",
            f"-femit-bin={SCHEDULER_OBJ}",
        ]
    )

    common = [
        "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
        "-DNGHTTP2_NO_SSIZE_T", f"-I{ROOT / 'native'}",
    ]

    log("Building ASan/UBSan test server...")
    subprocess.check_call(
        common + ["-g", "-O1", "-fsanitize=address,undefined"] + srcs + flags + ["-o", str(BIN_ASAN)]
    )

    log("Building TSan test server...")
    subprocess.check_call(
        common + ["-g", "-O1", "-fsanitize=thread"] + srcs + flags + ["-o", str(BIN_TSAN)]
    )

    log("Building optimized (-O2) test server...")
    subprocess.check_call(
        common + ["-O2"] + srcs + flags + ["-o", str(BIN_OPT)]
    )


def generate_tls_cert() -> None:
    log("Generating self-signed TLS certificate...")
    subprocess.check_call(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(KEY_FILE),
            "-out", str(CERT_FILE),
            "-days", "1", "-nodes",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


class RunningServer:
    def __init__(self, binary: Path, *args: str, env_extra: dict[str, str] | None = None):
        self.binary = binary
        self.args = list(args)
        env = os.environ.copy()
        # Ensure ASan fails fast and reports cleanly without interactive prompts.
        env.setdefault("ASAN_OPTIONS", "abort_on_error=0:detect_stack_use_after_return=1")
        if env_extra:
            env.update(env_extra)
        self.proc = subprocess.Popen(
            [str(binary), *self.args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self.port = self._read_listen_port()

    def _read_listen_port(self) -> int:
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            rc = self.proc.wait(timeout=5)
            err = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.stderr else ""
            raise RuntimeError(f"Server exited early (rc={rc}): {err}")
        text = line.decode("ascii").strip()
        if not text.startswith("LISTEN "):
            raise RuntimeError(f"Expected 'LISTEN <port>', got {text!r}")
        return int(text.split()[1])

    def stop(self, sig: int = signal.SIGTERM, timeout: float = 5.0) -> tuple[int, str]:
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            raise
        stderr = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.stderr else ""
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        assert rc == 0, f"Expected exit 0 on signal {sig}, got {rc}\nstderr:\n{stderr}"
        assert "ERROR: AddressSanitizer" not in stderr, f"ASan error:\n{stderr}"
        assert "WARNING: ThreadSanitizer" not in stderr, f"TSan error:\n{stderr}"
        assert "runtime error:" not in stderr, f"UBSan error:\n{stderr}"
        assert "LeakSanitizer" not in stderr, f"LSan error:\n{stderr}"
        return rc, stderr

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)


def set_rst_linger(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


def deterministic_large(n: int) -> bytes:
    return bytes(((i * 131 + 17) & 0xFF) for i in range(n))


def curl_request(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: list[str] | None = None,
    extra_args: list[str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, str, dict[str, list[str]], bytes]:
    with tempfile.NamedTemporaryFile(delete=False) as hdr_f, \
         tempfile.NamedTemporaryFile(delete=False) as out_f:
        hdr_path = hdr_f.name
        out_path = out_f.name
    body_path = None
    try:
        cmd = [
            "curl", "-sS", "-D", hdr_path, "-o", out_path,
            "-w", "%{http_code} %{http_version}",
            "-X", method,
        ]
        if extra_args:
            cmd.extend(extra_args)
        if headers:
            for h in headers:
                cmd.extend(["-H", h])
        if body is not None:
            with tempfile.NamedTemporaryFile(delete=False) as bf:
                bf.write(body)
                body_path = bf.name
            cmd.extend(["--data-binary", f"@{body_path}"])
        cmd.append(url)
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        assert res.returncode == 0, f"curl failed ({res.returncode}): {res.stderr}"
        parts = res.stdout.strip().split()
        code = int(parts[0])
        http_ver = parts[1] if len(parts) > 1 else ""
        raw_hdrs = Path(hdr_path).read_bytes().decode("latin-1")
        parsed_hdrs: dict[str, list[str]] = {}
        # Take the final response header block (skips 100 Continue block if any).
        blocks = [b for b in raw_hdrs.split("\r\n\r\n") if b.strip()]
        if blocks:
            for line in blocks[-1].split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    parsed_hdrs.setdefault(k.strip().lower(), []).append(v.strip())
        out_bytes = Path(out_path).read_bytes()
        return code, http_ver, parsed_hdrs, out_bytes
    finally:
        for p in (hdr_path, out_path, body_path):
            if p and os.path.exists(p):
                os.unlink(p)


# Minimal raw HTTP/2 frame helpers for protocol edge-case tests (fragmented preface, RST_STREAM).
def h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    ln = len(payload)
    hdr = bytes([(ln >> 16) & 0xFF, (ln >> 8) & 0xFF, ln & 0xFF, ftype, flags])
    hdr += struct.pack("!I", stream_id & 0x7FFFFFFF)
    return hdr + payload


def hpack_lit_never(name: bytes, value: bytes) -> bytes:
    """HPACK literal header field without indexing (new name), raw ASCII lengths < 127."""
    assert len(name) < 127 and len(value) < 127
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


def h2_recv_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    hdr = b""
    while len(hdr) < 9:
        chunk = sock.recv(9 - len(hdr))
        if not chunk:
            raise EOFError("EOF reading H2 frame header")
        hdr += chunk
    ln = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    flags = hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = b""
    while len(payload) < ln:
        chunk = sock.recv(ln - len(payload))
        if not chunk:
            raise EOFError("EOF reading H2 frame payload")
        payload += chunk
    return ftype, flags, sid, payload


def test_config_validation() -> None:
    log("Suite 1: C API self-test, config validation & IPv4/IPv6 port 0 LISTEN")
    subprocess.check_call([str(BIN_ASAN), "--self-test"])
    # Cert without key must fail cleanly.
    r = subprocess.run([str(BIN_ASAN), "--cert", str(CERT_FILE)], capture_output=True)
    assert r.returncode != 0
    # Nonexistent cert/key must fail cleanly.
    r = subprocess.run(
        [str(BIN_ASAN), "--cert", "/nonexistent/c.pem", "--key", "/nonexistent/k.pem"],
        capture_output=True,
    )
    assert r.returncode != 0
    # Invalid IP address must fail cleanly.
    r = subprocess.run([str(BIN_ASAN), "--address", "not-an-ip"], capture_output=True)
    assert r.returncode != 0

    # IPv6 loopback bind on port 0.
    srv6 = RunningServer(BIN_ASAN, "--address", "::1", "--port", "0")
    try:
        s = socket.create_connection(("::1", srv6.port), timeout=5)
        s.sendall(b"GET / HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n")
        resp = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            resp += d
        s.close()
        assert b"HTTP/1.1 200 OK" in resp and resp.endswith(b"ok\n")
    finally:
        srv6.stop(signal.SIGINT)


def test_h1_suite() -> None:
    log("Suite 2: HTTP/1.1 protocol, binary echo, pipelining, chunked, 100-continue, 413, half-close")
    srv = RunningServer(BIN_ASAN, "--port", "0", "--max-body", "300000", "--max-jobs", "8")
    try:
        # Binary echo (all 256 byte values + NULs + 256 KiB random binary) over keep-alive.
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
        p1 = bytes(range(256)) * 16 + b"\x00\x00\xff\xfe\x00end\x00"
        conn.request("POST", "/echo?a=1&b=2", body=p1, headers={"X-Test-Header": "binary-ok"})
        r = conn.getresponse()
        b1 = r.read()
        assert r.status == 200 and b1 == p1
        assert r.getheader("X-Echo-Method") == "POST"
        assert r.getheader("X-Echo-Target") == "/echo?a=1&b=2"
        assert r.getheader("X-Echo-Test-Header") == "binary-ok"
        assert r.getheader("X-Echo-Body-Len") == str(len(p1))
        assert r.getheader("X-Echo-Host") is not None

        p2 = os.urandom(262144)
        conn.request("PUT", "/echo", body=p2)
        r = conn.getresponse()
        b2 = r.read()
        assert r.status == 200 and b2 == p2

        # HEAD with Content-Length preserved and zero body bytes on wire.
        conn.request("HEAD", "/head-cl")
        r = conn.getresponse()
        assert r.status == 200 and r.getheader("Content-Length") == "12345" and r.read() == b""

        # 204 No Content.
        conn.request("GET", "/status/204")
        r = conn.getresponse()
        assert r.status == 204 and r.getheader("Content-Length") is None and r.read() == b""

        # Edge headers: CRLF injection stripped, multiple Set-Cookie kept.
        conn.request("GET", "/headers-edge")
        r = conn.getresponse()
        b_edge = r.read()
        assert r.status == 200 and b_edge == b"headers-ok\n"
        assert r.getheader("X-Mixed-Case") == "Works"
        assert r.getheader("X-Evil-CRLF") is None
        assert r.getheader("X-Injected") is None
        cookies = r.headers.get_all("Set-Cookie")
        assert cookies == ["a=1", "b=2"], cookies
        conn.close()

        # Pipelining: 4 requests in one TCP write.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(
            b"POST /echo HTTP/1.1\r\nHost: p\r\nContent-Length: 3\r\n\r\n\x00\x01\x02"
            b"GET /status/204 HTTP/1.1\r\nHost: p\r\n\r\n"
            b"POST /echo HTTP/1.1\r\nHost: p\r\nContent-Length: 4\r\n\r\nTEST"
            b"GET / HTTP/1.1\r\nHost: p\r\nConnection: close\r\n\r\n"
        )
        raw = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            raw += d
        s.close()
        assert raw.count(b"HTTP/1.1 200 OK") == 3 and raw.count(b"HTTP/1.1 204 No Content") == 1
        assert b"\x00\x01\x02HTTP/1.1 204" in raw and b"TESTHTTP/1.1 200" in raw and raw.endswith(b"ok\n")

        # 1-byte-at-a-time fragmented HTTP/1.1 request.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        req = b"POST /echo HTTP/1.1\r\nHost: frag\r\nContent-Length: 6\r\nConnection: close\r\n\r\n\x00a\xffb\x00c"
        for i in range(len(req)):
            s.sendall(req[i:i + 1])
        raw = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            raw += d
        s.close()
        assert b"HTTP/1.1 200 OK" in raw and raw.endswith(b"\x00a\xffb\x00c")

        # Chunked upload + Expect: 100-continue.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(
            b"POST /echo HTTP/1.1\r\nHost: c\r\nExpect: 100-continue\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        cont = s.recv(1024)
        assert b"HTTP/1.1 100 Continue\r\n\r\n" in cont, cont
        s.sendall(b"4\r\n\x00\x01\x02\x03\r\n3\r\n\xfe\xff\x00\r\n0\r\n\r\n")
        raw = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            raw += d
        s.close()
        assert b"HTTP/1.1 200 OK" in raw and raw.endswith(b"\x00\x01\x02\x03\xfe\xff\x00")

        # Oversized Content-Length -> 413.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 400000\r\n\r\n")
        resp = s.recv(4096)
        s.close()
        assert b"413 Payload Too Large" in resp

        # Oversized chunked body -> 413.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        big_chunk = b"a" * 310000
        s.sendall(
            f"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{len(big_chunk):x}\r\n".encode()
        )
        try:
            s.sendall(big_chunk + b"\r\n0\r\n\r\n")
        except OSError:
            pass
        resp = s.recv(4096)
        s.close()
        assert b"413 Payload Too Large" in resp

        # Bad request -> 400.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(b"NOT_HTTP GARBAGE\r\n\r\n")
        resp = s.recv(4096)
        s.close()
        assert b"400 Bad Request" in resp

        # Half-close (SHUT_WR) during slow request still returns 200 OK.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(b"GET /slow?ms=80 HTTP/1.1\r\nHost: half\r\n\r\n")
        s.shutdown(socket.SHUT_WR)
        raw = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            raw += d
        s.close()
        assert b"HTTP/1.1 200 OK" in raw and b"slept=80" in raw

        # Large 1 MiB streaming download over H1.
        code, ver, _, data = curl_request(
            f"http://127.0.0.1:{srv.port}/large?bytes=1048576",
            extra_args=["--http1.1"],
        )
        assert code == 200 and ver == "1.1" and data == deterministic_large(1048576)
    finally:
        srv.stop(signal.SIGTERM)


def test_h2c_suite() -> None:
    log("Suite 3: HTTP/2 cleartext (h2c prior knowledge) binary echo, headers, 413, fragmented preface, h2load")
    srv = RunningServer(BIN_ASAN, "--port", "0", "--max-body", "300000", "--max-jobs", "32")
    try:
        # Binary echo (all 256 bytes + NULs + 256 KiB random) over h2c prior knowledge.
        payload = bytes(range(256)) * 8 + b"\x00\x01\x00\xff" + os.urandom(200000)
        code, ver, hdrs, body = curl_request(
            f"http://127.0.0.1:{srv.port}/echo?proto=h2c",
            method="POST",
            body=payload,
            headers=["X-Test-Header: h2c-bin"],
            extra_args=["--http2-prior-knowledge"],
        )
        assert code == 200 and ver == "2", (code, ver)
        assert body == payload
        assert hdrs.get("x-echo-method") == ["POST"]
        assert hdrs.get("x-echo-target") == ["/echo?proto=h2c"]
        assert hdrs.get("x-echo-test-header") == ["h2c-bin"]
        assert hdrs.get("x-echo-host") == [f"127.0.0.1:{srv.port}"]

        # Edge headers over H2: mixed-case lowercased, forbidden hop-by-hop stripped, CRLF stripped.
        code, ver, hdrs, body = curl_request(
            f"http://127.0.0.1:{srv.port}/headers-edge",
            extra_args=["--http2-prior-knowledge"],
        )
        assert code == 200 and ver == "2" and body == b"headers-ok\n"
        assert hdrs.get("x-mixed-case") == ["Works"]
        assert hdrs.get("set-cookie") == ["a=1", "b=2"]
        for forbidden in ("connection", "keep-alive", "transfer-encoding", "upgrade", "x-evil-crlf", "x-injected"):
            assert forbidden not in hdrs, f"Forbidden header {forbidden} leaked: {hdrs}"

        # HEAD and 204 over h2c (--head makes curl write headers to output, ending at CRLFCRLF with 0 body bytes).
        code, ver, hdrs, body = curl_request(
            f"http://127.0.0.1:{srv.port}/head-cl",
            method="HEAD",
            extra_args=["--http2-prior-knowledge", "--head"],
        )
        assert code == 200 and ver == "2" and hdrs.get("content-length") == ["12345"] and body.endswith(b"\r\n\r\n")

        code, ver, hdrs, body = curl_request(
            f"http://127.0.0.1:{srv.port}/status/204",
            extra_args=["--http2-prior-knowledge"],
        )
        assert code == 204 and ver == "2" and body == b""

        # Large 1 MiB download over h2c.
        code, ver, _, data = curl_request(
            f"http://127.0.0.1:{srv.port}/large?bytes=1048576",
            extra_args=["--http2-prior-knowledge"],
        )
        assert code == 200 and ver == "2" and data == deterministic_large(1048576)

        # Oversized body -> 413 over h2c.
        code, ver, _, _ = curl_request(
            f"http://127.0.0.1:{srv.port}/echo",
            method="POST",
            body=b"x" * 350000,
            extra_args=["--http2-prior-knowledge"],
        )
        assert code == 413 and ver == "2", (code, ver)

        # Fragmented h2c preface sent 3 bytes at a time + raw H2 request & RST_STREAM test.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        for i in range(0, len(H2_PREFACE), 3):
            s.sendall(H2_PREFACE[i:i + 3])
            time.sleep(0.005)
        # Send empty client SETTINGS frame.
        s.sendall(h2_frame(0x04, 0x00, 0, b""))
        # Read server SETTINGS frame.
        ftype, flags, sid, _ = h2_recv_frame(s)
        assert ftype == 0x04 and sid == 0, (ftype, flags, sid)
        # Ack server SETTINGS.
        s.sendall(h2_frame(0x04, 0x01, 0, b""))

        # Stream 1: slow request that we will immediately cancel with RST_STREAM!
        hb1 = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/slow?ms=200")
        )
        # Stream 3: fast echo request on the same connection.
        hb3 = (
            hpack_lit_never(b":method", b"POST")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/echo")
        )
        s.sendall(h2_frame(0x01, 0x05, 1, hb1))  # END_HEADERS | END_STREAM
        time.sleep(0.03)
        # Cancel stream 1 while handler is sleeping in worker thread!
        s.sendall(h2_frame(0x03, 0x00, 1, struct.pack("!I", 0x08)))  # RST_STREAM(CANCEL)
        # Open stream 3 with binary DATA payload.
        s.sendall(h2_frame(0x01, 0x04, 3, hb3))  # END_HEADERS
        s.sendall(h2_frame(0x00, 0x01, 3, b"\x00h2-alive\xff"))  # DATA | END_STREAM

        got_stream3_data = b""
        got_stream3_end = False
        while not got_stream3_end:
            ft, fl, st, pl = h2_recv_frame(s)
            if st == 3 and ft == 0x00:
                got_stream3_data += pl
            if st == 3 and (fl & 0x01):
                got_stream3_end = True
        assert got_stream3_data == b"\x00h2-alive\xff", got_stream3_data
        s.close()
        time.sleep(0.25)  # Allow stream 1's canceled worker job to finish and free response.

        # nghttp verification (if installed).
        if subprocess.run(["which", "nghttp"], capture_output=True).returncode == 0:
            r = subprocess.run(
                ["nghttp", f"http://127.0.0.1:{srv.port}/"],
                capture_output=True, text=True, timeout=5,
            )
            assert r.returncode == 0 and r.stdout == "ok\n", (r.returncode, r.stdout, r.stderr)

        # Multiplexed concurrent streams via h2load (if installed).
        if subprocess.run(["which", "h2load"], capture_output=True).returncode == 0:
            r = subprocess.run(
                ["h2load", "-n", "60", "-c", "4", "-m", "8", f"http://127.0.0.1:{srv.port}/"],
                capture_output=True, text=True, timeout=15,
            )
            assert r.returncode == 0 and "60 2xx, 0 3xx, 0 4xx, 0 5xx" in r.stdout, r.stdout
    finally:
        srv.stop(signal.SIGTERM)


def test_tls_alpn_suite() -> None:
    log("Suite 4: TLS + ALPN (h2, http/1.1, no-ALPN fallback), binary echo, large stream, bad TLS client")
    srv = RunningServer(
        BIN_ASAN, "--port", "0",
        "--cert", str(CERT_FILE), "--key", str(KEY_FILE),
        "--max-body", "300000", "--max-jobs", "32",
    )
    try:
        payload = bytes(range(256)) * 8 + b"\x00tls-binary\xff\x00" + os.urandom(180000)

        # 1. TLS ALPN h2 binary echo.
        code, ver, hdrs, body = curl_request(
            f"https://127.0.0.1:{srv.port}/echo?tls=h2",
            method="POST",
            body=payload,
            headers=["X-Test-Header: tls-h2"],
            extra_args=["-k", "--http2"],
        )
        assert code == 200 and ver == "2", (code, ver)
        assert body == payload
        assert hdrs.get("x-echo-test-header") == ["tls-h2"]

        # 2. TLS ALPN http/1.1 binary echo.
        code, ver, hdrs, body = curl_request(
            f"https://127.0.0.1:{srv.port}/echo?tls=h1",
            method="POST",
            body=payload,
            headers=["X-Test-Header: tls-h1"],
            extra_args=["-k", "--http1.1"],
        )
        assert code == 200 and ver == "1.1", (code, ver)
        assert body == payload
        assert hdrs.get("x-echo-test-header") == ["tls-h1"]

        # 3. TLS without ALPN -> falls back to HTTP/1.1.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as raw_s:
            with ctx.wrap_socket(raw_s, server_hostname="localhost") as tls_s:
                assert tls_s.selected_alpn_protocol() is None
                tls_s.sendall(
                    b"POST /echo HTTP/1.1\r\nHost: noalpn\r\nContent-Length: 5\r\nConnection: close\r\n\r\n\x00A\xffB\x00"
                )
                resp = b""
                while True:
                    d = tls_s.recv(4096)
                    if not d:
                        break
                    resp += d
                assert b"HTTP/1.1 200 OK" in resp and resp.endswith(b"\x00A\xffB\x00")

        # 4. Large 1 MiB download over both TLS h2 and TLS http/1.1.
        expected_1m = deterministic_large(1048576)
        code, ver, _, d_h2 = curl_request(
            f"https://127.0.0.1:{srv.port}/large?bytes=1048576",
            extra_args=["-k", "--http2"],
        )
        assert code == 200 and ver == "2" and d_h2 == expected_1m

        code, ver, _, d_h1 = curl_request(
            f"https://127.0.0.1:{srv.port}/large?bytes=1048576",
            extra_args=["-k", "--http1.1"],
        )
        assert code == 200 and ver == "1.1" and d_h1 == expected_1m

        # 5. Plaintext garbage sent to TLS port -> handshake fails cleanly without hurting server.
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.sendall(b"GET / HTTP/1.1\r\nHost: plain\r\n\r\n")
        _ = s.recv(1024)
        s.close()

        # Verify server is still healthy after TLS error and cfg->configure_tls ran once.
        code, ver, _, body = curl_request(f"https://127.0.0.1:{srv.port}/stats", extra_args=["-k", "--http2"])
        assert code == 200 and ver == "2" and b"tls_cfg=1 " in body, body

        # 6. Multiplexed TLS h2 via h2load (if installed).
        if subprocess.run(["which", "h2load"], capture_output=True).returncode == 0:
            r = subprocess.run(
                ["h2load", "-n", "60", "-c", "4", "-m", "8", f"https://127.0.0.1:{srv.port}/"],
                capture_output=True, text=True, timeout=15,
            )
            assert r.returncode == 0 and "60 2xx, 0 3xx, 0 4xx, 0 5xx" in r.stdout, r.stdout
    finally:
        srv.stop(signal.SIGTERM)


def test_bounded_jobs_and_connections() -> None:
    log("Suite 5: Bounded asynchronous jobs (max_jobs) and max_connections")

    # 5a. Bounded async jobs (max_jobs = 2) on H1 and H2.
    srv = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "2", "--max-conns", "32")
    try:
        # First verify true parallel async execution: 2 x 200ms requests finish in < 380ms.
        def hit_slow_h1(ms: int) -> tuple[int, int]:
            c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            c.request("GET", f"/slow?ms={ms}")
            r = c.getresponse()
            _ = r.read()
            peak = int(r.getheader("X-Peak-Concurrency") or "0")
            c.close()
            return r.status, peak

        t0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            futs = [ex.submit(hit_slow_h1, 200) for _ in range(2)]
            res2 = [f.result() for f in futs]
        dt = time.monotonic() - t0
        assert all(st == 200 for st, _ in res2), res2
        assert max(p for _, p in res2) == 2, f"Expected concurrency 2, got {res2}"
        assert dt < 0.39, f"Jobs did not run in parallel! Elapsed {dt:.3f}s"

        # Now flood with 8 simultaneous 250ms requests -> max 2 in-flight, excess shed with 503!
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = [ex.submit(hit_slow_h1, 250) for _ in range(8)]
            results = [f.result() for f in futs]
        ok_cnt = sum(1 for st, _ in results if st == 200)
        rej_cnt = sum(1 for st, _ in results if st == 503)
        max_peak = max(p for _, p in results)
        assert ok_cnt >= 2 and rej_cnt >= 1 and ok_cnt + rej_cnt == 8, results
        assert max_peak <= 2, f"Concurrency exceeded max_jobs=2: peak={max_peak}"

        # Same check over h2c prior knowledge.
        def hit_slow_h2(ms: int) -> int:
            code, _, _, _ = curl_request(
                f"http://127.0.0.1:{srv.port}/slow?ms={ms}",
                extra_args=["--http2-prior-knowledge"],
            )
            return code

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            h2_codes = [f.result() for f in [ex.submit(hit_slow_h2, 250) for _ in range(6)]]
        assert h2_codes.count(200) >= 2 and h2_codes.count(503) >= 1, h2_codes

        # Verify server recovered cleanly with zero leaked job slots.
        code, _, _, body = curl_request(f"http://127.0.0.1:{srv.port}/stats", extra_args=["--http1.1"])
        assert code == 200 and b"peak=2 " in body, body
    finally:
        srv.stop(signal.SIGTERM)

    # 5b. max_connections = 2.
    srv_c = RunningServer(BIN_ASAN, "--port", "0", "--max-conns", "2", "--max-jobs", "4")
    try:
        held1 = socket.create_connection(("127.0.0.1", srv_c.port), timeout=5)
        held2 = socket.create_connection(("127.0.0.1", srv_c.port), timeout=5)
        time.sleep(0.05)

        # 3rd connection should be immediately dropped when we try to use it.
        extra_rejected = False
        try:
            s3 = socket.create_connection(("127.0.0.1", srv_c.port), timeout=2)
            s3.settimeout(2.0)
            s3.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            data = s3.recv(1024)
            s3.close()
            if data == b"":
                extra_rejected = True
        except OSError:
            extra_rejected = True
        assert extra_rejected, "Expected 3rd connection to be rejected when max_connections=2"

        # Release one held connection -> new request succeeds immediately!
        held1.close()
        time.sleep(0.05)
        code, _, _, body = curl_request(f"http://127.0.0.1:{srv_c.port}/", extra_args=["--http1.1"])
        assert code == 200 and body == b"ok\n"
        held2.close()
    finally:
        srv_c.stop(signal.SIGTERM)


def test_disconnect_and_lifetime_stress() -> None:
    log("Suite 6: Disconnect, uv_close, mid-job & mid-write RST lifetime stress (ASan/UBSan)")

    # Plaintext (H1 + h2c)
    srv = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "16")
    try:
        # 1. Mid-job TCP RST on H1.
        for _ in range(6):
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            set_rst_linger(s)
            s.sendall(b"GET /slow?ms=120 HTTP/1.1\r\nHost: rst\r\n\r\n")
            time.sleep(0.015)
            s.close()

        # 2. Mid-write TCP RST on 2 MiB H1 streaming response.
        for _ in range(6):
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            set_rst_linger(s)
            s.sendall(b"GET /large?bytes=2097152 HTTP/1.1\r\nHost: rst\r\n\r\n")
            _ = s.recv(4096)
            s.close()

        # 3. Mid-job TCP RST on h2c prior knowledge.
        for _ in range(4):
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            set_rst_linger(s)
            hb = (
                hpack_lit_never(b":method", b"GET")
                + hpack_lit_never(b":scheme", b"http")
                + hpack_lit_never(b":authority", b"localhost")
                + hpack_lit_never(b":path", b"/slow?ms=120")
            )
            s.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b"") + h2_frame(0x01, 0x05, 1, hb))
            time.sleep(0.015)
            s.close()

        # 4. Mid-write TCP RST on 2 MiB h2c streaming response.
        for _ in range(4):
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            set_rst_linger(s)
            hb = (
                hpack_lit_never(b":method", b"GET")
                + hpack_lit_never(b":scheme", b"http")
                + hpack_lit_never(b":authority", b"localhost")
                + hpack_lit_never(b":path", b"/large?bytes=2097152")
            )
            s.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b"") + h2_frame(0x01, 0x05, 1, hb))
            _ = s.recv(4096)
            s.close()

        # 5. Partial headers & partial h2c preface abrupt EOF.
        for partial in (b"GET /ech", b"PRI * HTTP/2.0\r\n", b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 500\r\n\r\nhi"):
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            s.sendall(partial)
            s.close()

        time.sleep(0.25)
        code, _, _, body = curl_request(f"http://127.0.0.1:{srv.port}/", extra_args=["--http1.1"])
        assert code == 200 and body == b"ok\n"
    finally:
        srv.stop(signal.SIGTERM)

    # TLS (H1 + H2) mid-job and mid-write disconnects.
    srv_tls = RunningServer(
        BIN_ASAN, "--port", "0", "--cert", str(CERT_FILE), "--key", str(KEY_FILE), "--max-jobs", "16"
    )
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])

        for _ in range(4):
            raw = socket.create_connection(("127.0.0.1", srv_tls.port), timeout=5)
            ts = ctx.wrap_socket(raw, server_hostname="localhost")
            set_rst_linger(ts)
            ts.sendall(b"GET /slow?ms=120 HTTP/1.1\r\nHost: tlsrst\r\n\r\n")
            time.sleep(0.015)
            ts.close()
            raw.close()

        for _ in range(4):
            raw = socket.create_connection(("127.0.0.1", srv_tls.port), timeout=5)
            ts = ctx.wrap_socket(raw, server_hostname="localhost")
            set_rst_linger(ts)
            ts.sendall(b"GET /large?bytes=2097152 HTTP/1.1\r\nHost: tlsrst\r\n\r\n")
            _ = ts.recv(4096)
            ts.close()
            raw.close()

        # TLS ALPN h2 mid-job & mid-write TCP RST.
        ctx_h2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_h2.check_hostname = False
        ctx_h2.verify_mode = ssl.CERT_NONE
        ctx_h2.set_alpn_protocols(["h2"])

        for path, read_first in (("/slow?ms=120", False), ("/large?bytes=2097152", True)):
            for _ in range(3):
                raw = socket.create_connection(("127.0.0.1", srv_tls.port), timeout=5)
                ts = ctx_h2.wrap_socket(raw, server_hostname="localhost")
                assert ts.selected_alpn_protocol() == "h2"
                set_rst_linger(ts)
                hb = (
                    hpack_lit_never(b":method", b"GET")
                    + hpack_lit_never(b":scheme", b"https")
                    + hpack_lit_never(b":authority", b"localhost")
                    + hpack_lit_never(b":path", path.encode())
                )
                ts.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b"") + h2_frame(0x01, 0x05, 1, hb))
                if read_first:
                    _ = ts.recv(4096)
                else:
                    time.sleep(0.015)
                ts.close()
                raw.close()

        # Truncated TLS ClientHello abrupt close.
        raw = socket.create_connection(("127.0.0.1", srv_tls.port), timeout=5)
        raw.sendall(b"\x16\x03\x01\x00\x20\x01\x00\x00")
        raw.close()

        time.sleep(0.25)
        code, ver, _, body = curl_request(f"https://127.0.0.1:{srv_tls.port}/", extra_args=["-k", "--http2"])
        assert code == 200 and ver == "2" and body == b"ok\n"
    finally:
        srv_tls.stop(signal.SIGTERM)


def test_graceful_shutdown_suite() -> None:
    log("Suite 7: Graceful SIGINT/SIGTERM draining in-flight H1 & H2 requests and idle keep-alive sockets")

    def wait_inflight_request(port: int, use_tls: bool = False, timeout: float = 3.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if use_tls:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=1, context=ctx)
                else:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                c.request("GET", "/stats", headers={"Connection": "close"})
                r = c.getresponse()
                b = r.read().decode("ascii", "replace")
                c.close()
                # /stats itself counts as 1 active request, so active >= 2 means /slow is in flight!
                kv = dict(tok.split("=", 1) for tok in b.strip().split() if "=" in tok)
                if int(kv.get("active", "0")) >= 2:
                    return
            except OSError:
                pass
            time.sleep(0.015)
        raise AssertionError("Timed out waiting for /slow request to enter handler")

    # 7a. SIGINT while an H1 /slow request is in-flight + an idle keep-alive socket is open.
    srv1 = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "8")
    idle_sock = socket.create_connection(("127.0.0.1", srv1.port), timeout=5)
    # Prime idle keep-alive connection.
    idle_sock.sendall(b"GET / HTTP/1.1\r\nHost: idle\r\n\r\n")
    assert b"200 OK" in idle_sock.recv(1024)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(
            curl_request,
            f"http://127.0.0.1:{srv1.port}/slow?ms=300",
            extra_args=["--http1.1"],
        )
        wait_inflight_request(srv1.port, use_tls=False)
        srv1.proc.send_signal(signal.SIGINT)
        code, ver, _, body = fut.result(timeout=5)
        assert code == 200 and ver == "1.1" and b"slept=300" in body, (code, body)

    idle_sock.close()
    srv1.stop(signal.SIGINT)

    # 7b. SIGTERM while an H2 (TLS ALPN) /slow request is in-flight!
    srv2 = RunningServer(
        BIN_ASAN, "--port", "0", "--cert", str(CERT_FILE), "--key", str(KEY_FILE), "--max-jobs", "8"
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(
            curl_request,
            f"https://127.0.0.1:{srv2.port}/slow?ms=300",
            extra_args=["-k", "--http2"],
        )
        wait_inflight_request(srv2.port, use_tls=True)
        srv2.proc.send_signal(signal.SIGTERM)
        code, ver, _, body = fut.result(timeout=5)
        assert code == 200 and ver == "2" and b"slept=300" in body, (code, ver, body)

    srv2.stop(signal.SIGTERM)


def test_optimized_smoke() -> None:
    log("Suite 8: Optimized (-O2) binary verification across H1, h2c, and ALPN TLS")
    srv_plain = RunningServer(BIN_OPT, "--port", "0", "--max-jobs", "32")
    try:
        payload = os.urandom(65536)
        for extra, expected_ver in ((["--http1.1"], "1.1"), (["--http2-prior-knowledge"], "2")):
            code, ver, _, body = curl_request(
                f"http://127.0.0.1:{srv_plain.port}/echo",
                method="POST",
                body=payload,
                extra_args=extra,
            )
            assert code == 200 and ver == expected_ver and body == payload
    finally:
        srv_plain.stop(signal.SIGTERM)

    srv_tls = RunningServer(
        BIN_OPT, "--port", "0", "--cert", str(CERT_FILE), "--key", str(KEY_FILE), "--max-jobs", "32"
    )
    try:
        payload = os.urandom(65536)
        for extra, expected_ver in ((["-k", "--http1.1"], "1.1"), (["-k", "--http2"], "2")):
            code, ver, _, body = curl_request(
                f"https://127.0.0.1:{srv_tls.port}/echo",
                method="POST",
                body=payload,
                extra_args=extra,
            )
            assert code == 200 and ver == expected_ver and body == payload
    finally:
        srv_tls.stop(signal.SIGTERM)


def test_tsan_concurrency_and_disconnects() -> None:
    log("Suite 9: ThreadSanitizer concurrency, H1/h2c/TLS binary echo, disconnects & graceful stop")
    srv = RunningServer(
        BIN_TSAN, "--port", "0",
        "--cert", str(CERT_FILE), "--key", str(KEY_FILE),
        "--max-jobs", "8",
    )
    try:
        payload = os.urandom(65536) + b"\x00\xff\x00"
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            futs = [
                ex.submit(
                    curl_request,
                    f"https://127.0.0.1:{srv.port}/echo?i={i}",
                    method="POST",
                    body=payload,
                    extra_args=["-k", "--http2" if i % 2 == 0 else "--http1.1"],
                )
                for i in range(12)
            ]
            metric_futs = [
                ex.submit(
                    curl_request,
                    f"https://127.0.0.1:{srv.port}/metrics",
                    extra_args=["-k", "--http2" if i % 2 == 0 else "--http1.1"],
                )
                for i in range(6)
            ]
            for f in futs:
                code, _, _, body = f.result(timeout=10)
                assert code == 200 and body == payload
            for f in metric_futs:
                code, _, _, body = f.result(timeout=10)
                assert code == 200 and b"# EOF\n" in body

        # Concurrent mid-job disconnects under TSan.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        for _ in range(4):
            raw = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            ts = ctx.wrap_socket(raw, server_hostname="localhost")
            set_rst_linger(ts)
            ts.sendall(b"GET /slow?ms=100 HTTP/1.1\r\nHost: tsan\r\n\r\n")
            time.sleep(0.015)
            ts.close()
            raw.close()
        time.sleep(0.2)
    finally:
        srv.stop(signal.SIGTERM)


def test_macos_leaks() -> None:
    if sys.platform != "darwin" or subprocess.run(["which", "leaks"], capture_output=True).returncode != 0:
        return
    log("Suite 10: macOS leaks --atExit zero-leak check (plaintext H1+h2c & TLS H1+H2)")

    def run_case(extra_args: list[str], use_tls: bool) -> None:
        cmd = ["leaks", "--atExit", "--", str(BIN_OPT), "--port", "0", "--max-jobs", "16", *extra_args]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdout is not None
        line = proc.stdout.readline().decode("ascii").strip()
        assert line.startswith("LISTEN "), line
        port = int(line.split()[1])
        payload = os.urandom(65536) + b"\x00\xff\x00"

        if not use_tls:
            for extra in (["--http1.1"], ["--http2-prior-knowledge"]):
                code, _, _, body = curl_request(
                    f"http://127.0.0.1:{port}/echo", method="POST", body=payload, extra_args=extra
                )
                assert code == 200 and body == payload
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            set_rst_linger(s)
            s.sendall(b"GET /slow?ms=100 HTTP/1.1\r\nHost: lk\r\n\r\n")
            time.sleep(0.02)
            s.close()
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            set_rst_linger(s)
            s.sendall(b"GET /large?bytes=1048576 HTTP/1.1\r\nHost: lk\r\n\r\n")
            _ = s.recv(4096)
            s.close()
        else:
            for extra in (["-k", "--http1.1"], ["-k", "--http2"]):
                code, _, _, body = curl_request(
                    f"https://127.0.0.1:{port}/echo", method="POST", body=payload, extra_args=extra
                )
                assert code == 200 and body == payload
                code, _, _, sse = curl_request(
                    f"https://127.0.0.1:{port}/stream-sse?events=3&wait=15", extra_args=extra
                )
                assert code == 200 and sse == b"data: event-0\n\ndata: event-1\n\ndata: event-2\n\n"
                code, _, _, fixed = curl_request(
                    f"https://127.0.0.1:{port}/stream-fixed?bytes=32768&chunk=4096", extra_args=extra
                )
                assert code == 200 and fixed == deterministic_large(32768)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            for path in ("/slow?ms=100", "/stream-slow-pull?ms=100"):
                raw = socket.create_connection(("127.0.0.1", port), timeout=5)
                ts = ctx.wrap_socket(raw, server_hostname="localhost")
                set_rst_linger(ts)
                ts.sendall(f"GET {path} HTTP/1.1\r\nHost: lk\r\n\r\n".encode())
                time.sleep(0.02)
                ts.close()
                raw.close()

        time.sleep(0.2)
        subprocess.run(["pkill", "-TERM", "-P", str(proc.pid)], check=False)
        out, err = proc.communicate(timeout=10)
        text = out.decode("utf-8", "replace") + err.decode("utf-8", "replace")
        assert proc.returncode == 0, text
        assert "0 leaks for 0 total leaked bytes" in text, text

    run_case(["--max-body", "300000"], use_tls=False)
    run_case(["--cert", str(CERT_FILE), "--key", str(KEY_FILE), "--max-body", "300000"], use_tls=True)


def test_producers_and_observer_suite() -> None:
    log("Suite 11: rf_producer streaming (fixed, SSE RF_WAIT, RF_ERROR, HEAD, mid-pull RST) & rf_observer")
    # Use max_jobs=2 to ALSO prove 4 concurrent SSE RF_WAIT streams do NOT hold worker slots!
    srv = RunningServer(
        BIN_ASAN, "--port", "0",
        "--cert", str(CERT_FILE), "--key", str(KEY_FILE),
        "--max-jobs", "2",
    )
    try:
        expected_fixed = deterministic_large(131072)

        # 1. Fixed-length producer over BOTH H1 TLS and H2 TLS.
        for extra, exp_ver in ((["-k", "--http1.1"], "1.1"), (["-k", "--http2"], "2")):
            code, ver, hdrs, body = curl_request(
                f"https://127.0.0.1:{srv.port}/stream-fixed?bytes=131072&chunk=3000",
                extra_args=extra,
            )
            assert code == 200 and ver == exp_ver
            assert hdrs.get("content-length") == ["131072"], hdrs
            assert body == expected_fixed

        # 2. HEAD on fixed-length producer emits Content-Length, 0 body bytes, and performs ZERO pulls!
        def get_stats(port: int, tls: bool = True) -> dict[str, int]:
            url = f"{'https' if tls else 'http'}://127.0.0.1:{port}/stats"
            extra = ["-k", "--http2"] if tls else ["--http1.1"]
            c, _, _, b = curl_request(url, extra_args=extra)
            assert c == 200
            return {k: int(v) for k, v in (tok.split("=", 1) for tok in b.decode().strip().split())}

        pulls_before = get_stats(srv.port)["pulls"]
        for extra, exp_ver in ((["-k", "--http1.1", "--head"], "1.1"), (["-k", "--http2", "--head"], "2")):
            code, ver, hdrs, body = curl_request(
                f"https://127.0.0.1:{srv.port}/stream-fixed?bytes=98765",
                method="HEAD",
                extra_args=extra,
            )
            assert code == 200 and ver == exp_ver
            assert hdrs.get("content-length") == ["98765"], hdrs
            assert body.endswith(b"\r\n\r\n")
        pulls_after = get_stats(srv.port)["pulls"]
        assert pulls_after == pulls_before, f"HEAD invoked producer pull! before={pulls_before} after={pulls_after}"

        # 2b. Zero-byte fixed-length producer on both H1 and H2.
        for extra, exp_ver in ((["-k", "--http1.1"], "1.1"), (["-k", "--http2"], "2")):
            code, ver, hdrs, body = curl_request(
                f"https://127.0.0.1:{srv.port}/stream-fixed?bytes=0",
                extra_args=extra,
            )
            assert code == 200 and ver == exp_ver
            assert hdrs.get("content-length") == ["0"], hdrs
            assert body == b""

        # 3. Unknown-length SSE producer with RF_WAIT over BOTH H1 (chunked) and H2 (deferred DATA).
        expected_sse = b"data: event-0\n\ndata: event-1\n\ndata: event-2\n\ndata: event-3\n\n"
        for extra, exp_ver in ((["-k", "--http1.1"], "1.1"), (["-k", "--http2"], "2")):
            code, ver, hdrs, body = curl_request(
                f"https://127.0.0.1:{srv.port}/stream-sse?events=4&wait=20",
                extra_args=extra,
            )
            assert code == 200 and ver == exp_ver
            assert "content-length" not in hdrs, hdrs
            if exp_ver == "1.1":
                assert hdrs.get("transfer-encoding") == ["chunked"], hdrs
            assert body == expected_sse, body

        # 4. RF_WAIT does NOT hold worker slots: 4 concurrent TLS SSE streams on max_jobs=2!
        # Open one by one until each delivers event-0 (so active_handler_jobs==0 and
        # active_pull_jobs<=max_pull_jobs(1)<max_jobs(2) is an exact invariant, never 503),
        # then verify all 4 overlap in RF_WAIT and complete concurrently!
        sse_tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        sse_tls_ctx.check_hostname = False
        sse_tls_ctx.verify_mode = ssl.CERT_NONE
        sse_tls_ctx.set_alpn_protocols(["http/1.1"])
        sse_conns: list[tuple[ssl.SSLSocket, bytearray]] = []
        t_sse = time.monotonic()
        try:
            for _ in range(4):
                raw = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
                ts = sse_tls_ctx.wrap_socket(raw, server_hostname="localhost")
                ts.settimeout(5.0)
                ts.sendall(
                    b"GET /stream-sse?events=3&wait=220 HTTP/1.1\r\n"
                    b"Host: sse\r\nConnection: close\r\n\r\n"
                )
                buf = bytearray()
                while b"event-0" not in buf:
                    chunk = ts.recv(4096)
                    assert chunk, buf
                    buf.extend(chunk)
                assert b"200 OK" in buf and b"event-2" not in buf, buf
                sse_conns.append((ts, buf))

            def finish_sse(item: tuple[ssl.SSLSocket, bytearray]) -> bytes:
                ts, buf = item
                while True:
                    chunk = ts.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                return bytes(buf)

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                finished = list(ex.map(finish_sse, sse_conns))
            for raw_resp in finished:
                assert b"data: event-0\n\n" in raw_resp
                assert b"data: event-1\n\n" in raw_resp
                assert b"data: event-2\n\n" in raw_resp
                assert b"0\r\n\r\n" in raw_resp
            assert (time.monotonic() - t_sse) < 0.85, "SSE streams did not overlap in RF_WAIT!"
        finally:
            for ts, _ in sse_conns:
                try:
                    ts.close()
                except OSError:
                    pass

        # 5. RF_ERROR mid-stream on H1 and H2 (client sees stream error/truncation; observer records error!).
        for extra in (["-k", "--http1.1"], ["-k", "--http2"]):
            r = subprocess.run(
                ["curl", "-sS", *extra, f"https://127.0.0.1:{srv.port}/stream-err"],
                capture_output=True, timeout=5,
            )
            assert r.returncode != 0, f"Expected curl error on RF_ERROR stream ({extra})"

        # 6. Mid-pull client disconnect on /stream-slow-pull (verifies producer->close waits for pull!).
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        for _ in range(2):
            raw = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            ts = ctx.wrap_socket(raw, server_hostname="localhost")
            set_rst_linger(ts)
            ts.sendall(b"GET /stream-slow-pull?ms=120 HTTP/1.1\r\nHost: sp\r\n\r\n")
            time.sleep(0.03)
            ts.close()
            raw.close()

        # Mid-pull H2 RST_STREAM on /stream-slow-pull!
        ctx_h2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_h2.check_hostname = False
        ctx_h2.verify_mode = ssl.CERT_NONE
        ctx_h2.set_alpn_protocols(["h2"])
        raw = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        ts = ctx_h2.wrap_socket(raw, server_hostname="localhost")
        hb = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"https")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/stream-slow-pull?ms=120")
        )
        ts.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b"") + h2_frame(0x01, 0x05, 1, hb))
        time.sleep(0.03)
        ts.sendall(h2_frame(0x03, 0, 1, struct.pack("!I", 0x08)))  # RST_STREAM(CANCEL)
        time.sleep(0.2)
        ts.close()
        raw.close()

        time.sleep(0.2)

        # 7. Verify rf_observer counts and zero leaked producers via /stats!
        code, _, _, stats = curl_request(f"https://127.0.0.1:{srv.port}/stats", extra_args=["-k", "--http2"])
        assert code == 200, stats
        text = stats.decode("ascii")
        fields = dict(tok.split("=", 1) for tok in text.strip().split())
        assert int(fields["prod_open"]) == 0, fields
        assert int(fields["obs_ok"]) >= 10, fields
        assert int(fields["obs_disc"]) >= 2, fields
        assert int(fields["obs_err"]) >= 2, fields
        assert int(fields["obs_bytes"]) >= 2 * 131072, fields
    finally:
        srv.stop(signal.SIGTERM)


def test_backpressure_and_timeouts_suite() -> None:
    log("Suite 12: H2 flow-control backpressure, multiplexed parked SSE, stream cap & header/body/idle/write timeouts")

    # 12a. Negotiated H2 flow-control backpressure + 4 parked SSE streams on ONE H2 connection (max_jobs=2).
    srv = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "2", "--max-conns", "16")
    try:
        # Step 1: Tiny initial stream window (4096 bytes) on 65536-byte fixed producer (chunk=4096).
        s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s.settimeout(5.0)
        # SETTINGS_INITIAL_WINDOW_SIZE (0x04) = 4096
        s.sendall(H2_PREFACE + h2_frame(0x04, 0x00, 0, struct.pack("!HI", 0x04, 4096)))
        ftype, _, _, _ = h2_recv_frame(s)
        assert ftype == 0x04
        s.sendall(h2_frame(0x04, 0x01, 0, b""))  # SETTINGS ACK

        hb = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/stream-fixed?bytes=65536&chunk=4096")
        )
        s.sendall(h2_frame(0x01, 0x05, 1, hb))

        received = bytearray()
        ended = False
        # Receive first 4096 bytes (exhausts stream 1's 4096-byte negotiated window!).
        while len(received) < 4096 and not ended:
            ft, fl, sid, pl = h2_recv_frame(s)
            if sid == 1 and ft == 0x00:
                received.extend(pl)
            if sid == 1 and (fl & 0x01):
                ended = True
        assert len(received) == 4096 and not ended

        # Give server a moment and verify it paused pulling (did NOT pull all 16 chunks!).
        time.sleep(0.08)
        code, _, _, st_body = curl_request(f"http://127.0.0.1:{srv.port}/stats", extra_args=["--http1.1"])
        assert code == 200
        st_map = {k: int(v) for k, v in (tok.split("=", 1) for tok in st_body.decode().strip().split())}
        assert st_map["pulls"] <= 3, f"Expected flow-control backpressure to cap pulls, got {st_map}"

        # Feed WINDOW_UPDATE in 8192-byte increments until all 65536 bytes + END_STREAM arrive!
        while not ended:
            if len(received) < 65536:
                s.sendall(h2_frame(0x08, 0x00, 0, struct.pack("!I", 8192)))
                s.sendall(h2_frame(0x08, 0x00, 1, struct.pack("!I", 8192)))
                target = min(65536, len(received) + 8192)
                while len(received) < target and not ended:
                    ft, fl, sid, pl = h2_recv_frame(s)
                    if sid == 1 and ft == 0x00:
                        received.extend(pl)
                    if sid == 1 and (fl & 0x01):
                        ended = True
            else:
                ft, fl, sid, pl = h2_recv_frame(s)
                if sid == 1 and ft == 0x00:
                    received.extend(pl)
                if sid == 1 and (fl & 0x01):
                    ended = True
        assert bytes(received) == deterministic_large(65536)

        # Step 2: 4 concurrent parked SSE streams on the SAME H2 connection with max_jobs=2!
        # Open streams 3, 5, 7, 9 one by one, waiting until each delivers event-0 before
        # opening the next. Once a stream delivers event-0 its rf_handler has completed
        # (active_handler_jobs == 0) and max_pull_jobs == 1 < max_jobs (2), so opening the
        # next stream is guaranteed a free handler slot (never races with pull 2 for 503).
        # With wait=250ms, all 4 streams overlap concurrently in RF_WAIT on one H2 connection!
        s.sendall(h2_frame(0x08, 0x00, 0, struct.pack("!I", 65536)))
        sse_hb = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/stream-sse?events=3&wait=250")
        )
        stream_ids = [3, 5, 7, 9]
        stream_bufs = {sid: bytearray() for sid in stream_ids}
        stream_done = set()
        for open_sid in stream_ids:
            s.sendall(h2_frame(0x01, 0x05, open_sid, sse_hb))
            while b"event-0" not in stream_bufs[open_sid]:
                ft, fl, sid, pl = h2_recv_frame(s)
                if sid in stream_bufs and ft == 0x00:
                    stream_bufs[sid].extend(pl)
                if sid in stream_bufs and (fl & 0x01):
                    stream_done.add(sid)
                    if sid == open_sid:
                        break
            assert b"event-0" in stream_bufs[open_sid], (open_sid, stream_bufs[open_sid])
        assert len(stream_done) == 0, f"Expected all 4 SSE streams concurrently open, done={stream_done}"
        while len(stream_done) < len(stream_ids):
            ft, fl, sid, pl = h2_recv_frame(s)
            if sid in stream_bufs and ft == 0x00:
                stream_bufs[sid].extend(pl)
            if sid in stream_bufs and (fl & 0x01):
                stream_done.add(sid)
        expected_sse3 = b"data: event-0\n\ndata: event-1\n\ndata: event-2\n\n"
        for sid in stream_ids:
            assert bytes(stream_bufs[sid]) == expected_sse3, (sid, stream_bufs[sid])
        s.close()
    finally:
        srv.stop(signal.SIGTERM)

    # 12b. Connection / header / body / idle / write timeouts (and parked SSE exemption!).
    short_env = {
        "RF_HEADER_TIMEOUT_MS": "200",
        "RF_BODY_TIMEOUT_MS": "200",
        "RF_IDLE_TIMEOUT_MS": "250",
        "RF_WRITE_TIMEOUT_MS": "250",
    }
    srv_to = RunningServer(
        BIN_ASAN, "--port", "0", "--max-jobs", "8",
        env_extra=short_env,
    )
    try:
        # 1. H1 slowloris header drip -> 408 Request Timeout.
        s = socket.create_connection(("127.0.0.1", srv_to.port), timeout=5)
        s.settimeout(2.0)
        s.sendall(b"GET / HTTP/1.1\r\nHost: s")
        for _ in range(7):
            time.sleep(0.04)
            try:
                s.sendall(b"x")
            except OSError:
                break
        resp = b""
        while True:
            try:
                d = s.recv(4096)
                if not d:
                    break
                resp += d
            except OSError:
                break
        s.close()
        assert b"408 Request Timeout" in resp, resp

        # 2. H1 stalled request body -> 408 Request Timeout.
        s = socket.create_connection(("127.0.0.1", srv_to.port), timeout=5)
        s.settimeout(2.0)
        s.sendall(b"POST /echo HTTP/1.1\r\nHost: b\r\nContent-Length: 100\r\n\r\nhello")
        resp = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            resp += d
        s.close()
        assert b"408 Request Timeout" in resp, resp

        # 3. H1 idle keep-alive connection -> silent close around 250ms (EOF, no 408).
        s = socket.create_connection(("127.0.0.1", srv_to.port), timeout=5)
        s.settimeout(2.0)
        s.sendall(b"GET / HTTP/1.1\r\nHost: idle\r\n\r\n")
        first = s.recv(4096)
        assert b"200 OK" in first
        t0 = time.monotonic()
        eof = s.recv(4096)
        dt = time.monotonic() - t0
        s.close()
        assert eof == b"" and 0.15 <= dt <= 1.5, (eof, dt)

        # 4. Plaintext detect timeout (connect and send nothing).
        s = socket.create_connection(("127.0.0.1", srv_to.port), timeout=5)
        s.settimeout(2.0)
        eof = s.recv(1024)
        s.close()
        assert eof == b""

        # 5. H2 stalled request body -> 408 Request Timeout on that stream!
        s = socket.create_connection(("127.0.0.1", srv_to.port), timeout=5)
        s.settimeout(2.0)
        s.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
        ft, _, _, _ = h2_recv_frame(s)
        assert ft == 0x04
        s.sendall(h2_frame(0x04, 0x01, 0, b""))
        # Send POST HEADERS *without* END_STREAM (flags=0x04 END_HEADERS only), then stall.
        hb_post = (
            hpack_lit_never(b":method", b"POST")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/echo")
        )
        s.sendall(h2_frame(0x01, 0x04, 1, hb_post))
        got_timeout_body = b""
        got_end_or_rst = False
        while not got_end_or_rst:
            ft, fl, sid, pl = h2_recv_frame(s)
            if sid == 1 and ft == 0x00:
                got_timeout_body += pl
            if sid == 1 and ((fl & 0x01) or ft == 0x03):
                got_end_or_rst = True
        assert b"Request Timeout" in got_timeout_body, got_timeout_body

        # 6. Idle H2 connection (0 active streams) receives GOAWAY and closes around 250ms!
        got_goaway = False
        while True:
            try:
                ft, _, _, _ = h2_recv_frame(s)
                if ft == 0x07:  # GOAWAY
                    got_goaway = True
            except EOFError:
                break
        s.close()
        assert got_goaway, "Expected GOAWAY on idle H2 connection"

        # 7. H2 flow-control wedged slow reader -> server resets stream around 250ms!
        s = socket.create_connection(("127.0.0.1", srv_to.port), timeout=5)
        s.settimeout(2.0)
        s.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, struct.pack("!HI", 0x04, 4096)))
        ft, _, _, _ = h2_recv_frame(s)
        assert ft == 0x04
        s.sendall(h2_frame(0x04, 0x01, 0, b""))
        hb_big = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/stream-fixed?bytes=65536&chunk=4096")
        )
        s.sendall(h2_frame(0x01, 0x05, 1, hb_big))
        got_rst = False
        while not got_rst:
            ft, _, sid, _ = h2_recv_frame(s)
            if sid == 1 and ft == 0x03:  # RST_STREAM
                got_rst = True
        s.close()
        assert got_rst

        # 8. Parked SSE EXEMPTION: 5 events x 110ms wait (~440ms > all 200ms/250ms timeouts!) completes!
        expected_sse5 = b"".join(f"data: event-{i}\n\n".encode() for i in range(5))
        for extra in (["--http1.1"], ["--http2-prior-knowledge"]):
            code, _, _, body = curl_request(
                f"http://127.0.0.1:{srv_to.port}/stream-sse?events=5&wait=110",
                extra_args=extra,
            )
            assert code == 200 and body == expected_sse5, (extra, code, body)
    finally:
        srv_to.stop(signal.SIGTERM)

    # 12c. TLS handshake timeout + bounded active stream count (RF_MAX_STREAMS=2).
    srv_tls_to = RunningServer(
        BIN_ASAN, "--port", "0",
        "--cert", str(CERT_FILE), "--key", str(KEY_FILE),
        "--max-jobs", "4",
        env_extra={"RF_HEADER_TIMEOUT_MS": "200", "RF_MAX_STREAMS": "2"},
    )
    try:
        # TLS handshake stall -> closed cleanly around 200ms.
        s = socket.create_connection(("127.0.0.1", srv_tls_to.port), timeout=5)
        s.settimeout(2.0)
        s.sendall(b"\x16\x03\x01\x00\x80\x01\x00\x00")
        eof = s.recv(1024)
        s.close()
        assert eof == b""

        # Bounded active streams (RF_MAX_STREAMS=2): 4 concurrent 200ms SSE streams -> 2 succeed, 2 get 503!
        def hit_sse(_: int) -> int:
            c, _, _, _ = curl_request(
                f"https://127.0.0.1:{srv_tls_to.port}/stream-sse?events=3&wait=120",
                extra_args=["-k", "--http1.1"],
            )
            return c

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            codes = list(ex.map(hit_sse, range(4)))
        assert codes.count(200) >= 2 and codes.count(503) >= 1, codes
    finally:
        srv_tls_to.stop(signal.SIGTERM)


def test_wake_on_publication_suite() -> None:
    log("Suite 13: Wake-on-publication (RF_WAIT_REVISION, lost-wake race, timer isolation, slow reader, cancel)")
    srv = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "4", "--max-conns", "64")
    try:
        def get_stats() -> dict[str, int]:
            c, _, _, b = curl_request(f"http://127.0.0.1:{srv.port}/stats", extra_args=["--http1.1"])
            assert c == 200
            return {k: int(v) for k, v in (tok.split("=", 1) for tok in b.decode().strip().split())}

        def publish(n: int = 1) -> int:
            c, _, _, b = curl_request(
                f"http://127.0.0.1:{srv.port}/publish?n={n}",
                method="POST",
                extra_args=["--http1.1"],
            )
            assert c == 200, (c, b)
            return int(b.decode().strip().split("=")[1])

        def read_h1_until(sock: socket.socket, needle: bytes, timeout: float = 3.0) -> bytes:
            sock.settimeout(timeout)
            buf = bytearray()
            while needle not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)

        # 13a. Instant wake on commit for H1 + H2 revision waiters parked with a 30s heartbeat!
        s_h1 = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_h1.sendall(b"GET /stream-rev?target=2&hb=30000 HTTP/1.1\r\nHost: pub\r\n\r\n")
        init_h1 = read_h1_until(s_h1, b"data: ready\n\n")
        assert b"200 OK" in init_h1 and b"data: ready\n\n" in init_h1

        s_h2 = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_h2.settimeout(3.0)
        s_h2.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
        ft, _, _, _ = h2_recv_frame(s_h2)
        assert ft == 0x04
        s_h2.sendall(h2_frame(0x04, 0x01, 0, b""))
        hb_rev2 = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/stream-rev?target=2&hb=30000")
        )
        s_h2.sendall(h2_frame(0x01, 0x05, 1, hb_rev2))
        h2_buf = bytearray()
        while b"data: ready\n\n" not in h2_buf:
            ft, _, sid, pl = h2_recv_frame(s_h2)
            if sid == 1 and ft == 0x00:
                h2_buf.extend(pl)

        # Allow both streams to register as RF_WAIT_REVISION waiters, then publish twice.
        time.sleep(0.03)
        t0 = time.monotonic()
        r1 = publish(1)
        got1_h1 = read_h1_until(s_h1, f"data: rev-{r1}\n\n".encode())
        assert f"data: rev-{r1}\n\n".encode() in got1_h1
        while f"data: rev-{r1}\n\n".encode() not in h2_buf:
            ft, _, sid, pl = h2_recv_frame(s_h2)
            if sid == 1 and ft == 0x00:
                h2_buf.extend(pl)
        r2 = publish(1)
        got2_h1 = read_h1_until(s_h1, b"0\r\n\r\n")
        assert f"data: rev-{r2}\n\n".encode() in got2_h1
        h2_done = False
        while not h2_done:
            ft, fl, sid, pl = h2_recv_frame(s_h2)
            if sid == 1 and ft == 0x00:
                h2_buf.extend(pl)
            if sid == 1 and (fl & 0x01):
                h2_done = True
        dt = time.monotonic() - t0
        assert f"data: rev-{r2}\n\n".encode() in h2_buf
        assert dt < 1.0, f"Commit wake took too long ({dt:.3f}s)"
        s_h1.close()
        s_h2.close()

        # 13b. Lost-wake race test (commit fires AFTER worker snapshots epoch, BEFORE RF_WAIT_REVISION registers!).
        s_race_h1 = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_race_h1.sendall(b"GET /stream-rev?target=1&hb=30000&race_ms=120 HTTP/1.1\r\nHost: race\r\n\r\n")
        assert b"data: ready\n\n" in read_h1_until(s_race_h1, b"data: ready\n\n")

        s_race_h2 = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_race_h2.settimeout(3.0)
        s_race_h2.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
        ft, _, _, _ = h2_recv_frame(s_race_h2)
        assert ft == 0x04
        s_race_h2.sendall(h2_frame(0x04, 0x01, 0, b""))
        hb_race = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/stream-rev?target=1&hb=30000&race_ms=120")
        )
        s_race_h2.sendall(h2_frame(0x01, 0x05, 1, hb_race))
        race_h2_buf = bytearray()
        while b"data: ready\n\n" not in race_h2_buf:
            ft, _, sid, pl = h2_recv_frame(s_race_h2)
            if sid == 1 and ft == 0x00:
                race_h2_buf.extend(pl)

        # Wait 35ms so both workers have snapshotted epoch & entered the 120ms pre-register sleep, then commit!
        time.sleep(0.035)
        t_race = time.monotonic()
        r_race = publish(1)
        got_race_h1 = read_h1_until(s_race_h1, b"0\r\n\r\n", timeout=3.0)
        assert f"data: rev-{r_race}\n\n".encode() in got_race_h1, got_race_h1
        race_h2_done = False
        while not race_h2_done:
            ft, fl, sid, pl = h2_recv_frame(s_race_h2)
            if sid == 1 and ft == 0x00:
                race_h2_buf.extend(pl)
            if sid == 1 and (fl & 0x01):
                race_h2_done = True
        assert f"data: rev-{r_race}\n\n".encode() in race_h2_buf, race_h2_buf
        assert (time.monotonic() - t_race) < 1.5, "Lost wake occurred (fell back to 30s heartbeat)!"
        s_race_h1.close()
        s_race_h2.close()

        # 13c. Unrelated RF_WAIT timer streams are NOT woken early by rf_notify_commit()!
        s_timer = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_timer.sendall(b"GET /stream-timer-only?events=2&wait=600 HTTP/1.1\r\nHost: t\r\n\r\n")
        assert b"data: event-0\n\n" in read_h1_until(s_timer, b"data: event-0\n\n")
        time.sleep(0.03)  # Timer stream has now executed pull 2 -> RF_WAIT(600ms).
        tp_before = get_stats()["timer_pulls"]
        for _ in range(5):
            publish(1)
        time.sleep(0.05)
        tp_after_pub = get_stats()["timer_pulls"]
        assert tp_after_pub == tp_before, (
            f"rf_notify_commit woke unrelated RF_WAIT timer stream! before={tp_before} after={tp_after_pub}"
        )
        # Verify the timer stream still finishes naturally after its 600ms wait.
        rest_timer = read_h1_until(s_timer, b"0\r\n\r\n", timeout=3.0)
        assert b"data: event-1\n\n" in rest_timer
        s_timer.close()

        # 13d. Slow reader + healthy broadcast + handler fairness + cancellation!
        # Slow H2 reader with tiny 32-byte stream window stops reading after 'ready'.
        s_slow = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_slow.settimeout(3.0)
        s_slow.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, struct.pack("!HI", 0x04, 32)))
        ft, _, _, _ = h2_recv_frame(s_slow)
        assert ft == 0x04
        s_slow.sendall(h2_frame(0x04, 0x01, 0, b""))
        hb_slow = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/stream-rev?target=5&hb=30000&pad=4096")
        )
        s_slow.sendall(h2_frame(0x01, 0x05, 1, hb_slow))
        slow_buf = bytearray()
        while b"data: ready\n\n" not in slow_buf:
            ft, _, sid, pl = h2_recv_frame(s_slow)
            if sid == 1 and ft == 0x00:
                slow_buf.extend(pl)

        # Open 6 healthy H1 revision waiters and 2 extra waiters we will cancel before commit!
        healthy = []
        for _ in range(6):
            hs = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            hs.sendall(b"GET /stream-rev?target=1&hb=30000 HTTP/1.1\r\nHost: h\r\n\r\n")
            assert b"data: ready\n\n" in read_h1_until(hs, b"data: ready\n\n")
            healthy.append(hs)

        canceled = []
        for _ in range(2):
            cs = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            set_rst_linger(cs)
            cs.sendall(b"GET /stream-rev?target=1&hb=30000 HTTP/1.1\r\nHost: c\r\n\r\n")
            assert b"data: ready\n\n" in read_h1_until(cs, b"data: ready\n\n")
            canceled.append(cs)

        time.sleep(0.03)
        for cs in canceled:
            cs.close()
        time.sleep(0.02)

        # Publish: all 6 healthy readers complete rapidly while slow reader stays backpressured,
        # and fresh GET / requests succeed concurrently (handler slots reserved!).
        r_broad = publish(1)
        code_probe, _, _, body_probe = curl_request(f"http://127.0.0.1:{srv.port}/", extra_args=["--http1.1"])
        assert code_probe == 200 and body_probe == b"ok\n"
        for hs in healthy:
            got = read_h1_until(hs, b"0\r\n\r\n", timeout=3.0)
            assert f"data: rev-{r_broad}\n\n".encode() in got
            hs.close()

        # Cancel slow H2 reader cleanly with RST_STREAM and publish again to confirm no stale waiter.
        s_slow.sendall(h2_frame(0x03, 0, 1, struct.pack("!I", 0x08)))
        time.sleep(0.03)
        publish(1)
        s_slow.close()

        # 13e. Bounded heartbeat fallback fires when no commit arrives.
        s_hb = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_hb.sendall(b"GET /stream-rev?target=1&hb=80 HTTP/1.1\r\nHost: hb\r\n\r\n")
        assert b"data: ready\n\n" in read_h1_until(s_hb, b"data: ready\n\n")
        time.sleep(0.02)
        pulls_before_hb = get_stats()["pulls"]
        time.sleep(0.22)
        pulls_after_hb = get_stats()["pulls"]
        assert pulls_after_hb > pulls_before_hb, (pulls_before_hb, pulls_after_hb)
        r_hb = publish(1)
        assert f"data: rev-{r_hb}\n\n".encode() in read_h1_until(s_hb, b"0\r\n\r\n", timeout=3.0)
        s_hb.close()

        time.sleep(0.08)
        st = get_stats()
        assert st["prod_open"] == 0, st
    finally:
        srv.stop(signal.SIGTERM)


def parse_openmetrics(text: str) -> dict[str, int]:
    assert text.endswith("# EOF\n"), f"OpenMetrics missing # EOF: {text[-80:]!r}"
    out: dict[str, int] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        key, val = line.rsplit(" ", 1)
        out[key] = int(val)
    return out


def test_scheduler_sim_and_metrics_suite() -> None:
    log("Suite 14: Zig scheduler 1,000-seed simulation & bounded /metrics OpenMetrics exposition")

    # 14a. Run the 1,000-seed deterministic simulation directly against native/scheduler.zig.
    subprocess.check_call(["zig", "test", str(SCHEDULER_SOURCE)])

    # 14b. Exercise live transport server and verify bounded finite-enum /metrics over H1 & H2.
    srv = RunningServer(
        BIN_ASAN, "--port", "0",
        "--max-jobs", "3", "--max-conns", "8", "--max-body", "1024",
        env_extra={"RF_MAX_STREAMS": "2", "RF_HEADER_TIMEOUT_MS": "200"},
    )
    try:
        def read_h1_until(sock: socket.socket, needle: bytes, timeout: float = 3.0) -> bytes:
            sock.settimeout(timeout)
            buf = bytearray()
            while needle not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)

        def fetch_metrics(proto_flag: str = "--http1.1") -> dict[str, int]:
            c, _, hdrs, b = curl_request(
                f"http://127.0.0.1:{srv.port}/metrics",
                extra_args=[proto_flag],
            )
            assert c == 200, (c, b)
            ct = hdrs.get("content-type", [""])[0]
            assert ct == "application/openmetrics-text; version=1.0.0; charset=utf-8", ct
            return parse_openmetrics(b.decode("utf-8"))

        # 1. Trigger 413 body_too_large drop.
        c413, _, _, _ = curl_request(
            f"http://127.0.0.1:{srv.port}/echo",
            method="POST", body=b"x" * 2048, extra_args=["--http1.1"],
        )
        assert c413 == 413

        # 2. Trigger 408 header_timeout drop.
        s_to = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_to.settimeout(2.0)
        s_to.sendall(b"GET / HTTP/1.1\r\nHost: slow")
        r_to = b""
        while True:
            chunk = s_to.recv(1024)
            if not chunk:
                break
            r_to += chunk
        s_to.close()
        assert b"408 Request Timeout" in r_to

        # 3. Trigger RF_WAIT_REVISION commit wake, max_streams drop, stream cancel & lost-wake race.
        s_r1 = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_r1.sendall(b"GET /stream-rev?target=1&hb=30000 HTTP/1.1\r\nHost: r1\r\n\r\n")
        assert b"data: ready\n\n" in read_h1_until(s_r1, b"data: ready\n\n")

        s_r2 = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_r2.sendall(b"GET /stream-rev?target=1&hb=60 HTTP/1.1\r\nHost: r2\r\n\r\n")
        assert b"data: ready\n\n" in read_h1_until(s_r2, b"data: ready\n\n")

        # 3rd stream exceeds RF_MAX_STREAMS=2 -> 503 max_streams drop!
        c503, _, _, _ = curl_request(
            f"http://127.0.0.1:{srv.port}/stream-rev?target=1&hb=30000",
            extra_args=["--http1.1"],
        )
        assert c503 == 503

        # Wait for s_r2's 60ms heartbeat to fire once, then wake both with /publish.
        time.sleep(0.11)
        cpub, _, _, _ = curl_request(
            f"http://127.0.0.1:{srv.port}/publish?n=1",
            method="POST", extra_args=["--http1.1"],
        )
        assert cpub == 200
        assert b"0\r\n\r\n" in read_h1_until(s_r1, b"0\r\n\r\n")
        assert b"0\r\n\r\n" in read_h1_until(s_r2, b"0\r\n\r\n")
        s_r1.close()
        s_r2.close()

        # Lost-wake race -> increments revision_immediate_rewakes_total!
        s_race = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_race.sendall(b"GET /stream-rev?target=1&hb=30000&race_ms=100 HTTP/1.1\r\nHost: race\r\n\r\n")
        assert b"data: ready\n\n" in read_h1_until(s_race, b"data: ready\n\n")
        time.sleep(0.03)
        cpub2, _, _, _ = curl_request(
            f"http://127.0.0.1:{srv.port}/publish?n=1",
            method="POST", extra_args=["--http1.1"],
        )
        assert cpub2 == 200
        assert b"0\r\n\r\n" in read_h1_until(s_race, b"0\r\n\r\n")
        s_race.close()

        # Stream cancel + producer_error + BOTH late completion paths:
        # (a) H1 mid-pull RST on /stream-slow-pull -> rf_sched_pull_complete_orphaned
        # (b) H2 mid-handler RST_STREAM on /slow -> rf_sched_finish_handler_job(late=1)
        s_can = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        set_rst_linger(s_can)
        s_can.sendall(b"GET /stream-rev?target=1&hb=30000 HTTP/1.1\r\nHost: can\r\n\r\n")
        assert b"data: ready\n\n" in read_h1_until(s_can, b"data: ready\n\n")
        s_can.close()

        s_late_pull = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        set_rst_linger(s_late_pull)
        s_late_pull.sendall(b"GET /stream-slow-pull?ms=120 HTTP/1.1\r\nHost: lp\r\n\r\n")
        time.sleep(0.03)
        s_late_pull.close()

        s_late_h2 = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        s_late_h2.settimeout(3.0)
        hb_slow = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
            + hpack_lit_never(b":path", b"/slow?ms=120")
        )
        s_late_h2.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b"") + h2_frame(0x01, 0x05, 1, hb_slow))
        time.sleep(0.03)
        s_late_h2.sendall(h2_frame(0x03, 0, 1, struct.pack("!I", 0x08)))  # RST_STREAM(CANCEL)
        time.sleep(0.02)

        r_err = subprocess.run(
            ["curl", "-sS", "--http1.1", f"http://127.0.0.1:{srv.port}/stream-err"],
            capture_output=True, timeout=5,
        )
        assert r_err.returncode != 0
        time.sleep(0.18)
        s_late_h2.close()

        # Scrape /metrics over BOTH HTTP/1.1 and HTTP/2 (h2c prior knowledge).
        m_h1 = fetch_metrics("--http1.1")
        m_h2 = fetch_metrics("--http2-prior-knowledge")

        # Validate exact bounded cardinality & every required family.
        drop_reasons = [
            "max_connections", "max_jobs", "max_streams", "shutting_down",
            "header_timeout", "body_timeout", "idle_timeout", "write_timeout",
            "body_too_large", "header_too_large", "producer_error",
        ]
        drop_keys = [k for k in m_h2 if k.startswith("roc_web_transport_drops_total{")]
        assert len(drop_keys) == len(drop_reasons), drop_keys
        for r in drop_reasons:
            assert f'roc_web_transport_drops_total{{reason="{r}"}}' in m_h2

        assert m_h2["roc_web_transport_connections_high_water"] >= 2
        assert m_h2["roc_web_transport_jobs_high_water"] >= 1
        assert m_h2["roc_web_transport_streams_high_water"] == 2
        assert m_h2["roc_web_transport_streams_active"] == 0
        assert m_h2["roc_web_transport_revision_waiters_high_water"] >= 1
        assert m_h2["roc_web_transport_revision_waiters_active"] == 0
        assert m_h2["roc_web_transport_revision_wakes_total"] >= 1
        assert m_h2["roc_web_transport_revision_immediate_rewakes_total"] >= 1
        assert m_h2["roc_web_transport_revision_heartbeats_total"] >= 1
        assert m_h2["roc_web_transport_streams_canceled_total"] >= 1
        assert m_h2["roc_web_transport_late_completions_total"] >= 2, m_h2

        assert m_h2['roc_web_transport_drops_total{reason="max_streams"}'] >= 1
        assert m_h2['roc_web_transport_drops_total{reason="body_too_large"}'] >= 1
        assert m_h2['roc_web_transport_drops_total{reason="header_timeout"}'] >= 1
        assert m_h2['roc_web_transport_drops_total{reason="producer_error"}'] >= 1

        # Verify cumulative queue age histogram & request duration histogram invariants.
        q_labels = ["0", "1", "5", "10", "25", "50", "100", "500", "1000", "+Inf"]
        q_vals = [m_h2[f'roc_web_transport_pull_queue_age_milliseconds_bucket{{le="{l}"}}'] for l in q_labels]
        assert q_vals == sorted(q_vals), q_vals
        assert q_vals[-1] == m_h2["roc_web_transport_pull_queue_age_milliseconds_count"]
        assert q_vals[-1] >= 5

        d_labels = ["1", "5", "10", "25", "50", "100", "250", "500", "1000", "5000", "+Inf"]
        d_vals = [m_h2[f'roc_web_transport_request_duration_milliseconds_bucket{{le="{l}"}}'] for l in d_labels]
        assert d_vals == sorted(d_vals), d_vals
        assert d_vals[-1] == m_h2["roc_web_transport_request_duration_milliseconds_count"]
        assert d_vals[-1] > m_h1["roc_web_transport_request_duration_milliseconds_count"] - 1
        assert d_vals[-1] >= 8
    finally:
        srv.stop(signal.SIGTERM)


def build_multipart_body(boundary: bytes, parts: list[tuple[str, str | None, str, bytes]]) -> bytes:
    chunks: list[bytes] = []
    for name, filename, content_type, data in parts:
        chunks.append(b"--" + boundary + b"\r\n")
        if filename is not None:
            chunks.append(
                f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode()
            )
            chunks.append(f"Content-Type: {content_type}\r\n\r\n".encode())
        else:
            chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        chunks.append(data)
        chunks.append(b"\r\n")
    chunks.append(b"--" + boundary + b"--\r\n")
    return b"".join(chunks)


def test_inbound_upload_staging_suite() -> None:
    log("Suite 15: Off-loop inbound upload staging (H1/H2 raw+multipart, spoof strip, credit/backpressure, abort)")
    with tempfile.TemporaryDirectory(prefix="rf-stage-e2e-") as tmp:
        stage_dir = Path(tmp) / "stage"
        pub_dir = Path(tmp) / "pub"
        stage_dir.mkdir(parents=True)
        pub_dir.mkdir(parents=True)

        stage_env = {
            "ROC_WEB_STAGE_PATH": "/upload",
            "ROC_WEB_STAGE_ROOT": str(stage_dir),
            "ROC_WEB_PUBLISH_ROOT": str(pub_dir),
            "ROC_WEB_STAGE_MAX_BODY_BYTES": str(4 * 1024 * 1024),
            "ROC_WEB_STAGE_MAX_PART_BYTES": str(4 * 1024 * 1024),
            "ROC_WEB_STAGE_MAX_DISK_BYTES": str(16 * 1024 * 1024),
        }

        # Use small regular --max-body (32 KiB) vs 4 MiB upload limit to prove staged routes
        # bypass RAM buffering while regular routes stay strictly unchanged!
        srv_plain = RunningServer(
            BIN_ASAN, "--port", "0",
            "--max-body", "32768", "--max-jobs", "8", "--max-conns", "32",
            env_extra=stage_env,
        )
        try:
            def upload_stats() -> dict[str, int]:
                c, _, _, b = curl_request(
                    f"http://127.0.0.1:{srv_plain.port}/upload-stats",
                    extra_args=["--http1.1"],
                )
                assert c == 200, (c, b)
                return {k: int(v) for k, v in (tok.split("=", 1) for tok in b.decode().strip().split())}

            # 1. Reserved header spoofing is stripped on ALL routes (H1 & h2c).
            spoof_tok = "0" * 32
            for flag in ("--http1.1", "--http2-prior-knowledge"):
                c, _, _, b = curl_request(
                    f"http://127.0.0.1:{srv_plain.port}/check-reserved",
                    extra_args=[
                        flag,
                        "-H", f"X-Roc-Web-Upload-Handle: {spoof_tok}",
                        "-H", f"x-ROC-web-UPLOAD-handle: {spoof_tok}",
                    ],
                )
                assert c == 200 and b"has_reserved=0" in b, (flag, c, b)

            # 2. Regular routes remain strictly unchanged (<= 32 KiB succeeds, > 32 KiB -> 413).
            small_bin = os.urandom(16384)
            for flag in ("--http1.1", "--http2-prior-knowledge"):
                c, _, _, b = curl_request(
                    f"http://127.0.0.1:{srv_plain.port}/echo",
                    method="POST", body=small_bin, extra_args=[flag],
                )
                assert c == 200 and b == small_bin
                c413, _, _, _ = curl_request(
                    f"http://127.0.0.1:{srv_plain.port}/echo",
                    method="POST", body=b"A" * 40960, extra_args=[flag],
                )
                assert c413 == 413, (flag, c413)

            # 3. 1.5 MiB raw binary upload (> 32 KiB regular cap AND > 256 KiB credit window)
            # over BOTH H1 (Content-Length + chunked + spoofed header attempt) and h2c!
            raw_1_5m = deterministic_large(1536 * 1024)
            raw_sha = hashlib.sha256(raw_1_5m).hexdigest()

            for label, flag, extra_hdrs, pub_name in (
                ("h1_discard", "--http1.1", ["-H", f"X-Roc-Web-Upload-Handle: {spoof_tok}"], None),
                ("h1_chunked_pub", "--http1.1", ["-H", "Transfer-Encoding: chunked"], "raw_h1.bin"),
                ("h2c_discard", "--http2-prior-knowledge", ["-H", f"x-roc-web-upload-handle: {spoof_tok}"], None),
                ("h2c_pub", "--http2-prior-knowledge", [], "raw_h2c.bin"),
            ):
                q = f"?publish={pub_name}" if pub_name else ""
                c, _, hdrs, b = curl_request(
                    f"http://127.0.0.1:{srv_plain.port}/upload{q}",
                    method="POST", body=raw_1_5m,
                    extra_args=[flag, "-H", "Content-Type: application/octet-stream", *extra_hdrs],
                    timeout=15.0,
                )
                assert c == 200, (label, c, b)
                tok = hdrs["x-upload-token"][0]
                assert tok != spoof_tok and len(tok) == 32
                assert hdrs["x-upload-body-len"] == ["0"]
                meta = json.loads(b.decode("utf-8"))
                assert meta["mode"] == "raw" and meta["total_bytes"] == len(raw_1_5m)
                assert len(meta["parts"]) == 1
                assert meta["parts"][0]["sha256"] == raw_sha
                assert meta["parts"][0]["bytes"] == len(raw_1_5m)
                # Token MUST be revoked immediately once handler returns!
                ci, _, _, _ = curl_request(
                    f"http://127.0.0.1:{srv_plain.port}/upload-inspect?token={tok}",
                    extra_args=["--http1.1"],
                )
                assert ci == 404, f"Token not revoked after handler return ({label}): {ci}"
                if pub_name:
                    assert hdrs["x-published-sha256"] == [raw_sha]
                    assert (pub_dir / pub_name).read_bytes() == raw_1_5m

            # 4. Multipart/form-data (fields + 2 binary files: 1 published, 1 auto-discarded) over H1 & h2c!
            file_a = deterministic_large(600 * 1024)
            file_b = os.urandom(96 * 1024)
            sha_a = hashlib.sha256(file_a).hexdigest()
            sha_b = hashlib.sha256(file_b).hexdigest()
            boundary = b"----RfStageBoundary987654321"
            mp_body = build_multipart_body(
                boundary,
                [
                    ("title", None, "text/plain", b"hello-roc"),
                    ("file1", "../../evil/report.bin", "application/octet-stream", file_a),
                    ("file2", "unused.bin", "application/octet-stream", file_b),
                ],
            )
            mp_ct = f"multipart/form-data; boundary={boundary.decode()}"
            for flag, pub_name in (("--http1.1", "mp_h1.bin"), ("--http2-prior-knowledge", "mp_h2c.bin")):
                c, _, hdrs, b = curl_request(
                    f"http://127.0.0.1:{srv_plain.port}/upload?publish={pub_name}&part=1",
                    method="POST", body=mp_body,
                    extra_args=[flag, "-H", f"Content-Type: {mp_ct}"],
                    timeout=15.0,
                )
                assert c == 200, (flag, c, b)
                assert hdrs["x-upload-body-len"] == ["0"]
                assert hdrs["x-published-sha256"] == [sha_a]
                meta = json.loads(b.decode("utf-8"))
                assert meta["mode"] == "multipart" and len(meta["parts"]) == 3
                assert meta["parts"][0]["kind"] == "field" and meta["parts"][0]["value"] == "hello-roc"
                assert meta["parts"][1]["kind"] == "file" and meta["parts"][1]["sha256"] == sha_a
                assert ".." not in meta["parts"][1]["filename"]
                assert meta["parts"][2]["kind"] == "file" and meta["parts"][2]["sha256"] == sha_b
                assert (pub_dir / pub_name).read_bytes() == file_a

            # 5. Zero-byte raw upload + Expect: 100-continue accept & oversize reject!
            for flag in ("--http1.1", "--http2-prior-knowledge"):
                c, _, _, b = curl_request(
                    f"http://127.0.0.1:{srv_plain.port}/upload",
                    method="POST", body=b"",
                    extra_args=[flag, "-H", "Content-Type: application/octet-stream"],
                )
                assert c == 200, (flag, c, b)
                assert json.loads(b.decode())["total_bytes"] == 0

            # Expect: 100-continue valid upload -> receives 100 Continue then 200 OK.
            s100 = socket.create_connection(("127.0.0.1", srv_plain.port), timeout=5)
            s100.settimeout(3.0)
            s100.sendall(
                b"POST /upload HTTP/1.1\r\nHost: ex\r\nContent-Type: application/octet-stream\r\n"
                b"Expect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
            )
            pre = s100.recv(256)
            assert b"100 Continue" in pre, pre
            s100.sendall(b"hello")
            rest = b""
            while True:
                ch = s100.recv(4096)
                if not ch:
                    break
                rest += ch
            s100.close()
            assert b"200 OK" in rest and b'"total_bytes":5' in rest, rest

            # Expect: 100-continue with declared Content-Length > 4 MiB -> 413 WITHOUT 100 Continue!
            s413 = socket.create_connection(("127.0.0.1", srv_plain.port), timeout=5)
            s413.settimeout(3.0)
            s413.sendall(
                b"POST /upload HTTP/1.1\r\nHost: ex\r\nContent-Type: application/octet-stream\r\n"
                b"Expect: 100-continue\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n"
            )
            r413 = b""
            while True:
                ch = s413.recv(4096)
                if not ch:
                    break
                r413 += ch
            s413.close()
            assert b"100 Continue" not in r413 and b"413 Payload Too Large" in r413, r413

            # 6. Malformed multipart (missing boundary) -> 400; chunked oversize -> 413!
            c400, _, _, _ = curl_request(
                f"http://127.0.0.1:{srv_plain.port}/upload",
                method="POST", body=b"bad",
                extra_args=["--http1.1", "-H", "Content-Type: multipart/form-data"],
            )
            assert c400 == 400, c400

            over_5m = b"Z" * (5 * 1024 * 1024)
            c_over_h2, _, _, _ = curl_request(
                f"http://127.0.0.1:{srv_plain.port}/upload",
                method="POST", body=over_5m,
                extra_args=["--http2-prior-knowledge", "-H", "Content-Type: application/octet-stream"],
                timeout=15.0,
            )
            assert c_over_h2 == 413, c_over_h2

            # 7. Single H2 connection: 1.5 MiB upload on stream 1 + sibling GETs on streams 3 & 5!
            s_mux = socket.create_connection(("127.0.0.1", srv_plain.port), timeout=5)
            s_mux.settimeout(5.0)
            s_mux.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
            ft, _, _, _ = h2_recv_frame(s_mux)
            assert ft == 0x04
            s_mux.sendall(h2_frame(0x04, 0x01, 0, b""))
            hb_up = (
                hpack_lit_never(b":method", b"POST")
                + hpack_lit_never(b":scheme", b"http")
                + hpack_lit_never(b":authority", b"localhost")
                + hpack_lit_never(b":path", b"/upload")
                + hpack_lit_never(b"content-type", b"application/octet-stream")
            )
            hb_get = (
                hpack_lit_never(b":method", b"GET")
                + hpack_lit_never(b":scheme", b"http")
                + hpack_lit_never(b":authority", b"localhost")
                + hpack_lit_never(b":path", b"/")
            )
            # Send upload headers + initial 256 KiB (fills stream 1's 256 KiB receive window!),
            # then send sibling GET on stream 3 BEFORE waiting for upload WINDOW_UPDATE!
            s_mux.sendall(h2_frame(0x01, 0x04, 1, hb_up))
            sent_off = 0
            stream1_win = 256 * 1024
            while sent_off < 256 * 1024:
                chunk = raw_1_5m[sent_off:sent_off + 16384]
                s_mux.sendall(h2_frame(0x00, 0x00, 1, chunk))
                sent_off += len(chunk)
                stream1_win -= len(chunk)
            s_mux.sendall(h2_frame(0x01, 0x05, 3, hb_get))

            mux_bodies = {1: bytearray(), 3: bytearray()}
            mux_done: set[int] = set()
            while len(mux_done) < 2:
                # Pump remaining upload bytes only as server grants WINDOW_UPDATE credit!
                while sent_off < len(raw_1_5m) and stream1_win >= 16384:
                    chunk = raw_1_5m[sent_off:sent_off + 16384]
                    sent_off += len(chunk)
                    stream1_win -= len(chunk)
                    flags_d = 0x01 if sent_off == len(raw_1_5m) else 0x00
                    s_mux.sendall(h2_frame(0x00, flags_d, 1, chunk))
                ft, fl, sid, pl = h2_recv_frame(s_mux)
                if ft == 0x08 and sid == 1 and len(pl) == 4:
                    stream1_win += struct.unpack("!I", pl)[0] & 0x7FFFFFFF
                elif sid in mux_bodies:
                    if ft == 0x00:
                        mux_bodies[sid].extend(pl)
                    if fl & 0x01:
                        mux_done.add(sid)
            assert bytes(mux_bodies[3]) == b"ok\n"
            assert json.loads(bytes(mux_bodies[1]).decode())["parts"][0]["sha256"] == raw_sha

            # 8. Mid-upload H2 RST_STREAM on the SAME connection: partial file removed AND
            # connection receive credit recovered so stream 7 still succeeds!
            s_mux.sendall(h2_frame(0x01, 0x04, 5, hb_up))
            for _ in range(12):  # 192 KiB partial body -> creates temp file on disk
                s_mux.sendall(h2_frame(0x00, 0x00, 5, b"P" * 16384))
            time.sleep(0.04)
            s_mux.sendall(h2_frame(0x03, 0x00, 5, struct.pack("!I", 0x08)))  # RST_STREAM(CANCEL)
            s_mux.sendall(h2_frame(0x01, 0x05, 7, hb_get))
            s7_buf = bytearray()
            s7_done = False
            while not s7_done:
                ft, fl, sid, pl = h2_recv_frame(s_mux)
                if sid == 7 and ft == 0x00:
                    s7_buf.extend(pl)
                if sid == 7 and (fl & 0x01):
                    s7_done = True
            assert bytes(s7_buf) == b"ok\n"
            s_mux.close()

            # 9. Mid-upload H1 disconnect (RST after 384 KiB of 2 MiB): partial file removed!
            s_disc = socket.create_connection(("127.0.0.1", srv_plain.port), timeout=5)
            set_rst_linger(s_disc)
            s_disc.sendall(
                b"POST /upload HTTP/1.1\r\nHost: disc\r\nContent-Type: application/octet-stream\r\n"
                b"Content-Length: 2097152\r\n\r\n" + (b"D" * (384 * 1024))
            )
            time.sleep(0.04)
            s_disc.close()

            time.sleep(0.12)
            st = upload_stats()
            assert st["active_writers"] == 0 and st["active_handles"] == 0, st
            assert st["active_sessions"] == 0 and st["staged_files"] == 0, st
            assert st["staged_disk_bytes"] == 0, st
            assert st["aborted"] >= 2, st
            leftover_files = [p.name for p in stage_dir.iterdir()]
            assert leftover_files == [], f"Leftover partial temp files in staging_root: {leftover_files}"
        finally:
            srv_plain.stop(signal.SIGTERM)

        # 10. TLS ALPN (H1+H2) + TSan concurrent upload staging & disconnect stress!
        srv_tsan = RunningServer(
            BIN_TSAN, "--port", "0",
            "--cert", str(CERT_FILE), "--key", str(KEY_FILE),
            "--max-body", "32768", "--max-jobs", "8",
            env_extra=stage_env,
        )
        try:
            def run_tls_upload(i: int) -> None:
                data = deterministic_large(320 * 1024 + i * 1024)
                sha = hashlib.sha256(data).hexdigest()
                flag = "--http2" if i % 2 == 0 else "--http1.1"
                c, _, hdrs, b = curl_request(
                    f"https://127.0.0.1:{srv_tsan.port}/upload",
                    method="POST", body=data,
                    extra_args=["-k", flag, "-H", "Content-Type: application/octet-stream"],
                    timeout=15.0,
                )
                assert c == 200, (i, flag, c, b)
                assert hdrs["x-upload-body-len"] == ["0"]
                assert json.loads(b.decode())["parts"][0]["sha256"] == sha

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                list(ex.map(run_tls_upload, range(6)))

            # Verify zero leftover staging files after concurrent TSan run.
            time.sleep(0.08)
            assert list(stage_dir.iterdir()) == []
        finally:
            srv_tsan.stop(signal.SIGTERM)


def test_audit_pressure_drain_and_cert_rotation_suite() -> None:
    log("Suite 16: High-capacity pressure peak, graceful drain (rf_request_stop/H2 reset), live cert rotation")

    # 16a. rf_request_stop() from inside an H1 keep-alive handler -> full reply with Connection: close,
    #      fast exit (<1.5s), and cfg->on_drain invoked exactly once.
    srv_h1 = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "4")
    try:
        t0 = time.monotonic()
        c = http.client.HTTPConnection("127.0.0.1", srv_h1.port, timeout=5)
        c.request("GET", "/stop", headers={"Connection": "keep-alive"})
        r = c.getresponse()
        body = r.read()
        conn_hdr = (r.getheader("Connection") or "").lower()
        c.close()
        assert r.status == 200 and body == b"stopping\n", (r.status, body)
        assert conn_hdr == "close", conn_hdr

        rc = srv_h1.proc.wait(timeout=2.0)
        elapsed = time.monotonic() - t0
        err = srv_h1.proc.stderr.read().decode("utf-8", "replace") if srv_h1.proc.stderr else ""
        if srv_h1.proc.stdout:
            srv_h1.proc.stdout.close()
        if srv_h1.proc.stderr:
            srv_h1.proc.stderr.close()
        assert rc == 0 and elapsed < 1.5, (rc, elapsed, err)
        assert "DRAIN_COUNT=1" in err, err
        assert "ERROR: AddressSanitizer" not in err and "runtime error:" not in err, err
    finally:
        if srv_h1.proc.poll() is None:
            srv_h1.stop(signal.SIGTERM)

    # 16a (H2). rf_request_stop() from inside an H2 handler -> receives GOAWAY + full 200 body,
    #           fast exit (<1.5s), cfg->on_drain invoked exactly once.
    srv_h2 = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "4")
    try:
        t0 = time.monotonic()
        s = socket.create_connection(("127.0.0.1", srv_h2.port), timeout=5)
        s.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
        hdr_block = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":path", b"/stop")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
        )
        s.sendall(h2_frame(0x01, 0x05, 1, hdr_block))
        saw_goaway = False
        s1_data = bytearray()
        s1_done = False
        s.settimeout(3.0)
        try:
            while not (s1_done and saw_goaway):
                ft, fl, sid, pl = h2_recv_frame(s)
                if ft == 0x04 and not (fl & 0x01):
                    s.sendall(h2_frame(0x04, 0x01, 0, b""))
                elif ft == 0x07:
                    saw_goaway = True
                elif sid == 1 and ft == 0x00:
                    s1_data.extend(pl)
                if sid == 1 and ft in (0x00, 0x01) and (fl & 0x01):
                    s1_done = True
        except EOFError:
            pass
        s.close()
        assert s1_done and bytes(s1_data) == b"stopping\n", (s1_done, s1_data)
        assert saw_goaway, "Expected GOAWAY frame during H2 rf_request_stop() drain"

        rc = srv_h2.proc.wait(timeout=2.0)
        elapsed = time.monotonic() - t0
        err = srv_h2.proc.stderr.read().decode("utf-8", "replace") if srv_h2.proc.stderr else ""
        if srv_h2.proc.stdout:
            srv_h2.proc.stdout.close()
        if srv_h2.proc.stderr:
            srv_h2.proc.stderr.close()
        assert rc == 0 and elapsed < 1.5, (rc, elapsed, err)
        assert "DRAIN_COUNT=1" in err, err
    finally:
        if srv_h2.proc.poll() is None:
            srv_h2.stop(signal.SIGTERM)

    # 16b. H2 stream reset mid-handler-job during graceful drain must close immediately when the
    #      orphaned job finishes (NOT hang for the 5s RF_SHUTDOWN_GRACE_MS timeout!).
    srv_rst_job = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "4")
    try:
        s = socket.create_connection(("127.0.0.1", srv_rst_job.port), timeout=5)
        s.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
        hdr_block = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":path", b"/slow?ms=250")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
        )
        s.sendall(h2_frame(0x01, 0x05, 1, hdr_block))
        time.sleep(0.05)

        t_sig = time.monotonic()
        srv_rst_job.proc.send_signal(signal.SIGTERM)
        # Wait for GOAWAY, then RST stream 1 while its 250ms handler job is still running!
        s.settimeout(2.0)
        saw_goaway = False
        while not saw_goaway:
            ft, fl, sid, pl = h2_recv_frame(s)
            if ft == 0x04 and not (fl & 0x01):
                s.sendall(h2_frame(0x04, 0x01, 0, b""))
            elif ft == 0x07:
                saw_goaway = True
        s.sendall(h2_frame(0x03, 0, 1, struct.pack("!I", 8)))  # RST_STREAM CANCEL

        # Keep socket open so the server itself must initiate close (proving no 5s hang).
        rc = srv_rst_job.proc.wait(timeout=2.0)
        elapsed = time.monotonic() - t_sig
        err = srv_rst_job.proc.stderr.read().decode("utf-8", "replace") if srv_rst_job.proc.stderr else ""
        if srv_rst_job.proc.stdout:
            srv_rst_job.proc.stdout.close()
        if srv_rst_job.proc.stderr:
            srv_rst_job.proc.stderr.close()
        s.close()
        assert rc == 0 and elapsed < 1.8, f"H2 reset-mid-job drain hung! rc={rc}, elapsed={elapsed:.2f}s\n{err}"
        assert "DRAIN_COUNT=1" in err, err
    finally:
        if srv_rst_job.proc.poll() is None:
            srv_rst_job.stop(signal.SIGTERM)

    # 16c. H2 stream reset mid-pull-job during graceful drain must also close promptly (<1.8s)
    #      and release all producers (prod_open=0).
    srv_rst_pull = RunningServer(BIN_ASAN, "--port", "0", "--max-jobs", "4")
    try:
        s = socket.create_connection(("127.0.0.1", srv_rst_pull.port), timeout=5)
        s.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
        hdr_block = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":path", b"/stream-slow-pull?ms=250&events=4")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
        )
        s.sendall(h2_frame(0x01, 0x05, 1, hdr_block))
        # Read initial HEADERS so stream 1 enters active producer pull mode.
        s.settimeout(2.0)
        got_hdrs = False
        while not got_hdrs:
            ft, fl, sid, pl = h2_recv_frame(s)
            if ft == 0x04 and not (fl & 0x01):
                s.sendall(h2_frame(0x04, 0x01, 0, b""))
            elif sid == 1 and ft == 0x01:
                got_hdrs = True

        t_sig = time.monotonic()
        srv_rst_pull.proc.send_signal(signal.SIGTERM)
        saw_goaway = False
        while not saw_goaway:
            ft, fl, sid, pl = h2_recv_frame(s)
            if ft == 0x07:
                saw_goaway = True
        s.sendall(h2_frame(0x03, 0, 1, struct.pack("!I", 8)))  # RST_STREAM CANCEL

        rc = srv_rst_pull.proc.wait(timeout=2.0)
        elapsed = time.monotonic() - t_sig
        err = srv_rst_pull.proc.stderr.read().decode("utf-8", "replace") if srv_rst_pull.proc.stderr else ""
        if srv_rst_pull.proc.stdout:
            srv_rst_pull.proc.stdout.close()
        if srv_rst_pull.proc.stderr:
            srv_rst_pull.proc.stderr.close()
        s.close()
        assert rc == 0 and elapsed < 1.8, f"H2 reset-mid-pull drain hung! rc={rc}, elapsed={elapsed:.2f}s\n{err}"
        assert "DRAIN_COUNT=1" in err, err
    finally:
        if srv_rst_pull.proc.poll() is None:
            srv_rst_pull.stop(signal.SIGTERM)

    # 16d. Sub-second high-capacity burst captured by pressure_window_peak (even with 1000ms sweep).
    srv_p = RunningServer(
        BIN_ASAN, "--port", "0", "--max-conns", "256", "--max-jobs", "128",
        env_extra={"RF_IDLE_TIMEOUT_MS": "60000", "RF_HEADER_TIMEOUT_MS": "15000"},
    )
    try:
        # Wait briefly so server is ready, then burst 80 H2 SSE streams open & closed in <400ms.
        time.sleep(0.15)
        t_burst = time.monotonic()
        conns = []
        hdr_sse = (
            hpack_lit_never(b":method", b"GET")
            + hpack_lit_never(b":path", b"/stream-rev?hb=30000")
            + hpack_lit_never(b":scheme", b"http")
            + hpack_lit_never(b":authority", b"localhost")
        )
        for _ in range(4):
            sc = socket.create_connection(("127.0.0.1", srv_p.port), timeout=5)
            sc.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
            conns.append(sc)
        # Send two 40-stream waves (< max_jobs=64) so all 80 SSE streams are admitted simultaneously.
        for wave in range(2):
            for sc in conns:
                buf = bytearray()
                for k in range(10):
                    sid = 1 + 2 * (wave * 10 + k)
                    buf.extend(h2_frame(0x01, 0x05, sid, hdr_sse))
                sc.sendall(buf)
            for sc in conns:
                sc.settimeout(3.0)
                hdrs_seen = 0
                while hdrs_seen < 10:
                    ft, fl, sid, pl = h2_recv_frame(sc)
                    if ft == 0x04 and not (fl & 0x01):
                        sc.sendall(h2_frame(0x04, 0x01, 0, b""))
                    elif ft == 0x01 and sid > 0:
                        hdrs_seen += 1
        for sc in conns:
            sc.close()
        burst_dur = time.monotonic() - t_burst
        assert burst_dur < 1.0, f"Burst took {burst_dur:.2f}s (expected sub-second)"

        # Wait for the 1000ms sweep timer to tick after the burst has already subsided to 0.
        time.sleep(1.2)
        code, _, _, body = curl_request(f"http://127.0.0.1:{srv_p.port}/stats", extra_args=["--http1.1"])
        assert code == 200, code
        kv = dict(tok.split("=", 1) for tok in body.decode().strip().split() if "=" in tok)
        assert int(kv["p_peak"]) >= 84, f"Sub-second burst missed by heap_pressure peak: {kv}"
        assert int(kv["p_last"]) == 0, f"Expected settled p_last=0 after close: {kv}"
        assert int(kv["prod_open"]) == 0, kv
    finally:
        srv_p.stop(signal.SIGTERM)

    # 16e. Live certificate rotation via cfg->configure_tls (SSL_CTX_set_cert_cb) over TLS H1/H2
    #      + fatal TLS record error while an H1 SSE stream is parked closes immediately (<0.5s).
    with tempfile.TemporaryDirectory(prefix="rf-cert-rot-") as td:
        td_path = Path(td)
        cert_a, key_a = td_path / "a.crt", td_path / "a.key"
        cert_b, key_b = td_path / "b.crt", td_path / "b.key"
        for cn, cf, kf in (("cert-alpha.local", cert_a, key_a), ("cert-beta.local", cert_b, key_b)):
            subprocess.check_call(
                [
                    "openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-keyout", str(kf), "-out", str(cf),
                    "-days", "1", "-nodes", "-subj", f"/CN={cn}",
                    "-addext", f"subjectAltName=DNS:{cn},DNS:localhost,IP:127.0.0.1",
                ],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

        def fetch_peer_cn(port: int, ca_file: Path, alpn: list[str]) -> tuple[str, str | None]:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=str(ca_file))
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.set_alpn_protocols(alpn)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as ts:
                    cert = ts.getpeercert()
                    assert cert is not None
                    cns = [v for rdn in cert.get("subject", ()) for k, v in rdn if k == "commonName"]
                    return cns[0], ts.selected_alpn_protocol()

        srv_tls = RunningServer(
            BIN_ASAN, "--port", "0",
            "--cert", str(cert_a), "--key", str(key_a),
            "--cert2", str(cert_b), "--key2", str(key_b),
            "--max-jobs", "8",
        )
        try:
            # Verify initial cert A on both H1 and H2 ALPN.
            cn1, alpn1 = fetch_peer_cn(srv_tls.port, cert_a, ["http/1.1"])
            cn2, alpn2 = fetch_peer_cn(srv_tls.port, cert_a, ["h2"])
            assert cn1 == "cert-alpha.local" and alpn1 == "http/1.1", (cn1, alpn1)
            assert cn2 == "cert-alpha.local" and alpn2 == "h2", (cn2, alpn2)

            # Open persistent keep-alive TLS H1 connection under cert A, rotate live to cert B,
            # and verify the existing connection continues uninterrupted.
            ctx_a = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_a.load_verify_locations(cafile=str(cert_a))
            ctx_a.check_hostname = False
            ctx_a.verify_mode = ssl.CERT_REQUIRED
            ctx_a.set_alpn_protocols(["http/1.1"])
            ka = http.client.HTTPSConnection("127.0.0.1", srv_tls.port, timeout=5, context=ctx_a)
            ka.request("POST", "/rotate-cert")
            r_rot = ka.getresponse()
            assert r_rot.status == 200 and r_rot.read() == b"active=1\n"

            # Existing keep-alive connection stays alive across rotation!
            ka.request("GET", "/stats")
            r_ka = ka.getresponse()
            ka_body = r_ka.read()
            assert r_ka.status == 200 and b"tls_cfg=1 " in ka_body, ka_body
            ka.close()

            # New TLS H1 and TLS H2 clients immediately receive rotated cert B!
            cn1b, alpn1b = fetch_peer_cn(srv_tls.port, cert_b, ["http/1.1"])
            cn2b, alpn2b = fetch_peer_cn(srv_tls.port, cert_b, ["h2"])
            assert cn1b == "cert-beta.local" and alpn1b == "http/1.1", (cn1b, alpn1b)
            assert cn2b == "cert-beta.local" and alpn2b == "h2", (cn2b, alpn2b)

            # Corrupt TLS record sent while H1 SSE stream is parked -> server closes & cleans up
            # immediately (NOT stalled for 30s heartbeat!).
            ctx_b = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_b.load_verify_locations(cafile=str(cert_b))
            ctx_b.check_hostname = False
            ctx_b.verify_mode = ssl.CERT_REQUIRED
            ctx_b.set_alpn_protocols(["http/1.1"])
            raw_sse = socket.create_connection(("127.0.0.1", srv_tls.port), timeout=5)
            tls_sse = ctx_b.wrap_socket(raw_sse, server_hostname="localhost")
            try:
                tls_sse.sendall(b"GET /stream-rev?hb=30000 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                chunk = tls_sse.recv(4096)
                assert b"200 OK" in chunk, chunk
                # Confirm producer is genuinely open & parked before injecting TLS corruption.
                c_pre, _, _, b_pre = curl_request(
                    f"https://127.0.0.1:{srv_tls.port}/stats",
                    extra_args=["-k", "--http2"],
                )
                assert c_pre == 200
                kv_pre = dict(tok.split("=", 1) for tok in b_pre.decode().strip().split() if "=" in tok)
                assert int(kv_pre["prod_open"]) == 1, kv_pre
                # Inject a corrupt TLS application_data record directly onto the underlying TCP fd!
                os.write(tls_sse.fileno(), b"\x17\x03\x03\x00\x20" + b"\xff" * 32)
                # Server must close immediately and release the parked producer.
                deadline = time.monotonic() + 1.5
                prod_zero = False
                while time.monotonic() < deadline:
                    c_st, _, _, b_st = curl_request(
                        f"https://127.0.0.1:{srv_tls.port}/stats",
                        extra_args=["-k", "--http2"],
                    )
                    assert c_st == 200
                    kv = dict(tok.split("=", 1) for tok in b_st.decode().strip().split() if "=" in tok)
                    if int(kv["prod_open"]) == 0:
                        prod_zero = True
                        break
                    time.sleep(0.05)
                assert prod_zero, "Parked H1 TLS SSE stream leaked after fatal TLS decryption error!"
            finally:
                tls_sse.close()
        finally:
            srv_tls.stop(signal.SIGTERM)


def main() -> int:
    t_start = time.monotonic()
    build_binaries()
    generate_tls_cert()
    test_config_validation()
    test_h1_suite()
    test_h2c_suite()
    test_tls_alpn_suite()
    test_bounded_jobs_and_connections()
    test_disconnect_and_lifetime_stress()
    test_graceful_shutdown_suite()
    test_optimized_smoke()
    test_tsan_concurrency_and_disconnects()
    test_macos_leaks()
    test_producers_and_observer_suite()
    test_backpressure_and_timeouts_suite()
    test_wake_on_publication_suite()
    test_scheduler_sim_and_metrics_suite()
    test_inbound_upload_staging_suite()
    test_audit_pressure_drain_and_cert_rotation_suite()
    log(f"ALL 16 E2E SUITES PASSED in {time.monotonic() - t_start:.2f}s!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
