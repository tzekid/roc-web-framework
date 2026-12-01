#!/usr/bin/env python3
"""End-to-end proof of direct incremental inbound body streaming (ROC_WEB_STREAM_PATH)
through an actual compiled Roc application (`tests/fixtures/inbound/main.roc` +
`platform/Inbound.roc`) over our owned HTTP/1.1 and HTTP/2 listener.

Leaves `native/host.zig` and `platform/main.roc` untouched by staging a temporary
build copy in `.build/inbound-app-test/` that applies only the exact 4-line
integration documented in `.build/inbound-integration.txt`.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / ".build" / "inbound-app-test"
FIXTURE = ROOT / "tests" / "fixtures" / "inbound" / "main.roc"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def log(msg: str) -> None:
    print(f"[inbound-e2e] {msg}", flush=True)


def build_compiled_roc_app() -> Path:
    """Compile the checked-out fixture through the supported public CLI."""
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    binary = BUILD_DIR / ("inbound-app.exe" if os.name == "nt" else "inbound-app")
    subprocess.run([sys.executable, ROOT / "web", "build", ROOT / "tests/fixtures/inbound/main.roc",
                    "--system-libs", "-o", binary], cwd=ROOT, check=True)
    return binary


def h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    n = len(payload)
    hdr = bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags])
    return hdr + struct.pack("!I", stream_id & 0x7FFFFFFF) + payload


def h2_recv_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    hdr = bytearray()
    while len(hdr) < 9:
        chunk = sock.recv(9 - len(hdr))
        if not chunk:
            raise EOFError("H2 EOF reading header")
        hdr.extend(chunk)
    ln = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype, flags = hdr[3], hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    pl = bytearray()
    while len(pl) < ln:
        chunk = sock.recv(ln - len(pl))
        if not chunk:
            raise EOFError("H2 EOF reading payload")
        pl.extend(chunk)
    return ftype, flags, sid, bytes(pl)


def hpack_int(val: int, prefix_bits: int, first_mask: int) -> bytes:
    max_pref = (1 << prefix_bits) - 1
    if val < max_pref:
        return bytes([first_mask | val])
    out = bytearray([first_mask | max_pref])
    val -= max_pref
    while val >= 128:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def hpack_lit(name: bytes, value: bytes) -> bytes:
    return b"\x10" + hpack_int(len(name), 7, 0) + name + hpack_int(len(value), 7, 0) + value


def set_rst_linger(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


def count_open_fds(pid: int) -> int:
    out = subprocess.check_output(["lsof", "-a", "-p", str(pid)], text=True)
    return max(0, len(out.strip().splitlines()) - 1)


def h1_get_json(port: int, path: str) -> tuple[int, dict]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Connection": "close"})
    r = c.getresponse()
    raw = r.read()
    c.close()
    return r.status, json.loads(raw.decode("utf-8"))


def wait_observed(port: int, req_id: str, kind: str = "chunk1", timeout: float = 3.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        code, obj = h1_get_json(port, f"/observed?id={req_id}&kind={kind}")
        assert code == 200, (code, obj)
        if obj.get("found"):
            return str(obj["value"])
        time.sleep(0.015)
    raise AssertionError(f"Timed out waiting for observed marker {kind}-{req_id}")


def h1_read_http_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    buf = bytearray()
    sock.settimeout(5.0)
    while b"\r\n\r\n" not in buf:
        d = sock.recv(4096)
        if not d:
            break
        buf.extend(d)
    sep = buf.index(b"\r\n\r\n")
    head = bytes(buf[:sep]).decode("latin-1")
    rest = bytearray(buf[sep + 4 :])
    lines = head.split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    cl = int(hdrs["content-length"]) if "content-length" in hdrs else None
    while cl is None or len(rest) < cl:
        d = sock.recv(4096)
        if not d:
            break
        rest.extend(d)
    body = bytes(rest[:cl] if cl is not None else rest)
    return status, hdrs, body


def expected_hex_sha256(payload: bytes) -> str:
    return hashlib.sha256(payload.hex().encode("ascii")).hexdigest()


def run_tests(binary: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="rf-inbound-e2e-") as td:
        td_path = Path(td)
        obs_root = td_path / "obs"
        stage_root = td_path / "stage"
        obs_root.mkdir()
        stage_root.mkdir()

        env = os.environ.copy()
        env.update(
            {
                "ROC_WEB_ADDRESS": "127.0.0.1",
                "ROC_WEB_PORT": "0",
                "ROC_WEB_CONNECTIONS": "256",
                "ROC_WEB_JOBS": "16",
                "ROC_WEB_STREAM_PATH": "/stream-in",
                "ROC_WEB_STREAM_MAX_STREAMS": "2",
                "ROC_WEB_STREAM_TIMEOUT_MS": "15000",
                "ROC_WEB_STAGE_PATH": "/upload",
                "ROC_WEB_STAGE_ROOT": str(stage_root),
                "INBOUND_OBS_ROOT": str(obs_root),
            }
        )

        proc = subprocess.Popen(
            [str(binary)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            assert proc.stdout is not None
            first_line = proc.stdout.readline().decode("ascii", "replace").strip()
            if not first_line.startswith("LISTEN "):
                rc = proc.wait(timeout=5)
                err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
                raise RuntimeError(f"Server failed to start (rc={rc}): {first_line!r} {err}")
            port = int(first_line.split()[1])
            log(f"Compiled Roc app listening on 127.0.0.1:{port} (pid={proc.pid})")

            base_fds = count_open_fds(proc.pid)

            # 1. H1 chunked incremental proof:
            #    Send Chunk 1 ONLY, verify compiled Roc app writes observable receipt BEFORE Chunk 2 is sent,
            #    then send Chunk 2 + large 384 KiB backpressure Chunk 3 (> 256 KiB ring) and verify exact bytes + End!
            log("1. HTTP/1.1 incremental streaming (chunk-1 action BEFORE chunk-2 + >256 KiB ring backpressure)")
            c1 = b"\x00H1-CHUNK-ONE-\xff-BEFORE-TWO"
            c2 = b"H1-CHUNK-TWO-AFTER-OBS\n"
            c3 = bytes(((i * 131 + 7) & 0xFF) for i in range(384 * 1024))
            full_h1 = c1 + c2 + c3

            s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s1.sendall(
                b"POST /stream-in?id=h1-inc HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Connection: keep-alive\r\n\r\n"
                + f"{len(c1):x}\r\n".encode("ascii")
                + c1
                + b"\r\n"
            )
            # Chunk 2 has NOT been sent yet! Compiled Roc app MUST already act on Chunk 1!
            obs1 = wait_observed(port, "h1-inc", "chunk1")
            assert obs1 == f"{len(c1)}:{c1.hex()}", f"Unexpected H1 chunk-1 receipt: {obs1!r}"
            log(f"   H1 chunk-1 observed BEFORE chunk-2 sent: {len(c1)} bytes verified")

            # Now send Chunk 2 + 384 KiB Chunk 3 (exercises H1 read pause/resume across 4x64KiB ring) + 0-EOF!
            s1.sendall(f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n")
            off = 0
            while off < len(c3):
                piece = c3[off : off + 32768]
                s1.sendall(f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n")
                off += len(piece)
            s1.sendall(b"0\r\n\r\n")

            st_code, hdrs, raw_body = h1_read_http_response(s1)
            assert st_code == 200, (st_code, raw_body)
            assert hdrs.get("connection", "").lower() == "keep-alive", hdrs
            res_h1 = json.loads(raw_body.decode("utf-8"))
            assert res_h1["req_body_len"] == 0, res_h1
            assert res_h1["total_bytes"] == len(full_h1), res_h1
            assert res_h1["first_chunk_hex"] == c1.hex(), res_h1
            assert res_h1["payload_hex_sha256"] == expected_hex_sha256(full_h1), res_h1
            captured_token = res_h1["token"]
            assert len(captured_token) == 32, captured_token

            # Reuse the SAME keep-alive socket for a zero-byte streaming request + ordinary /health!
            s1.sendall(
                b"POST /stream-in HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            z_code, _, z_body = h1_read_http_response(s1)
            s1.close()
            assert z_code == 200, (z_code, z_body)
            z_obj = json.loads(z_body.decode("utf-8"))
            assert z_obj["chunks"] == 0 and z_obj["total_bytes"] == 0, z_obj

            # 2. HTTP/2 (h2c) incremental proof:
            #    Send HEADERS + Chunk 1 DATA (no END_STREAM), verify chunk-1 action BEFORE Chunk 2,
            #    then send Chunk 2 + 384 KiB (>256 KiB H2 initial window -> proves H2 WINDOW_UPDATE credit!).
            log("2. HTTP/2 incremental streaming (chunk-1 action BEFORE chunk-2 + >256 KiB H2 flow-control credit)")
            h2_c1 = b"\x00H2-CHUNK-ONE-\xfe-BEFORE-TWO"
            h2_c2 = b"H2-CHUNK-TWO-AFTER-OBS\n"
            h2_c3 = bytes(((i * 97 + 19) & 0xFF) for i in range(384 * 1024))
            full_h2 = h2_c1 + h2_c2 + h2_c3

            s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s2.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
            hdr_h2 = (
                hpack_lit(b":method", b"POST")
                + hpack_lit(b":path", b"/stream-in?id=h2-inc")
                + hpack_lit(b":scheme", b"http")
                + hpack_lit(b":authority", b"localhost")
            )
            # END_HEADERS (0x04), NO END_STREAM!
            s2.sendall(h2_frame(0x01, 0x04, 1, hdr_h2) + h2_frame(0x00, 0x00, 1, h2_c1))

            # Chunk 2 has NOT been sent yet! Compiled Roc app MUST already act on Chunk 1!
            obs2 = wait_observed(port, "h2-inc", "chunk1")
            assert obs2 == f"{len(h2_c1)}:{h2_c1.hex()}", f"Unexpected H2 chunk-1 receipt: {obs2!r}"
            log(f"   H2 chunk-1 observed BEFORE chunk-2 sent: {len(h2_c1)} bytes verified")

            # Send Chunk 2 + 384 KiB Chunk 3 in 16 KiB H2 DATA frames, honoring server WINDOW_UPDATE credit!
            s2.sendall(h2_frame(0x00, 0x00, 1, h2_c2))
            s2.settimeout(5.0)
            # Drain initial server SETTINGS & any WINDOW_UPDATEs while streaming 384 KiB.
            stream_win = 256 * 1024 - len(h2_c1) - len(h2_c2)
            off = 0
            s2_resp = bytearray()
            s2_done = False

            saw_window_update = False

            def pump_h2_rx(nonblocking: bool) -> None:
                nonlocal stream_win, s2_done, saw_window_update
                s2.settimeout(0.01 if nonblocking else 5.0)
                while True:
                    try:
                        ft, fl, sid, pl = h2_recv_frame(s2)
                    except TimeoutError:
                        break
                    if ft == 0x04 and not (fl & 0x01):
                        s2.sendall(h2_frame(0x04, 0x01, 0, b""))
                    elif ft == 0x08 and sid == 1:
                        inc = struct.unpack("!I", pl)[0] & 0x7FFFFFFF
                        stream_win += inc
                        saw_window_update = True
                    elif ft == 0x00 and sid == 1:
                        s2_resp.extend(pl)
                    if sid == 1 and ft in (0x00, 0x01) and (fl & 0x01):
                        s2_done = True
                        break

            while off < len(h2_c3):
                while stream_win < 16384:
                    pump_h2_rx(nonblocking=False)
                piece = h2_c3[off : off + 16384]
                off += len(piece)
                flags = 0x01 if off >= len(h2_c3) else 0x00
                s2.sendall(h2_frame(0x00, flags, 1, piece))
                stream_win -= len(piece)
                pump_h2_rx(nonblocking=True)

            assert saw_window_update, "Expected H2 WINDOW_UPDATE credit replenishment across >256 KiB body"
            while not s2_done:
                pump_h2_rx(nonblocking=False)

            res_h2 = json.loads(bytes(s2_resp).decode("utf-8"))
            assert res_h2["req_body_len"] == 0, res_h2
            assert res_h2["total_bytes"] == len(full_h2), res_h2
            assert res_h2["first_chunk_hex"] == h2_c1.hex(), res_h2
            assert res_h2["payload_hex_sha256"] == expected_hex_sha256(full_h2), res_h2
            s2.close()

            # 3. Early return before client finishes body (H1 and H2):
            log("3. Early return on H1 (Connection: close) and H2 (multiplexed connection stays alive)")
            s_eh1 = socket.create_connection(("127.0.0.1", port), timeout=5)
            ec1 = b"EARLY-H1-FIRST"
            s_eh1.sendall(
                f"POST /stream-in?id=early-h1&early=1 HTTP/1.1\r\n"
                f"Host: localhost\r\nContent-Length: 524288\r\nConnection: keep-alive\r\n\r\n".encode("ascii")
                + ec1
            )
            e_code, e_hdrs, e_body = h1_read_http_response(s_eh1)
            s_eh1.close()
            assert e_code == 201, (e_code, e_body)
            assert e_hdrs.get("connection", "").lower() == "close", e_hdrs
            e_obj = json.loads(e_body.decode("utf-8"))
            assert e_obj["early"] is True and e_obj["total_bytes"] == len(ec1), e_obj

            s_eh2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s_eh2.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
            hdr_eh2 = (
                hpack_lit(b":method", b"POST")
                + hpack_lit(b":path", b"/stream-in?id=early-h2&early=1")
                + hpack_lit(b":scheme", b"http")
                + hpack_lit(b":authority", b"localhost")
            )
            ec2 = b"EARLY-H2-FIRST"
            s_eh2.sendall(h2_frame(0x01, 0x04, 1, hdr_eh2) + h2_frame(0x00, 0x00, 1, ec2))
            s_eh2.settimeout(5.0)
            eh2_data = bytearray()
            eh2_done = False
            while not eh2_done:
                ft, fl, sid, pl = h2_recv_frame(s_eh2)
                if ft == 0x04 and not (fl & 0x01):
                    s_eh2.sendall(h2_frame(0x04, 0x01, 0, b""))
                elif sid == 1 and ft == 0x00:
                    eh2_data.extend(pl)
                if sid == 1 and ft in (0x00, 0x01) and (fl & 0x01):
                    eh2_done = True
            eh2_obj = json.loads(bytes(eh2_data).decode("utf-8"))
            assert eh2_obj["early"] is True and eh2_obj["total_bytes"] == len(ec2), eh2_obj
            # Verify stream 3 on the SAME H2 connection still works after stream 1's early response!
            hdr_hlth = (
                hpack_lit(b":method", b"GET")
                + hpack_lit(b":path", b"/health")
                + hpack_lit(b":scheme", b"http")
                + hpack_lit(b":authority", b"localhost")
            )
            s_eh2.sendall(h2_frame(0x01, 0x05, 3, hdr_hlth))
            h_data = bytearray()
            h_done = False
            while not h_done:
                ft, fl, sid, pl = h2_recv_frame(s_eh2)
                if sid == 3 and ft == 0x00:
                    h_data.extend(pl)
                if sid == 3 and ft in (0x00, 0x01) and (fl & 0x01):
                    h_done = True
            assert bytes(h_data) == b"ok", h_data
            s_eh2.close()

            # 4. Deadline timeout & narrowed limit check:
            log("4. Read deadline timeout (408) & caller narrowed limit (413)")
            s_to = socket.create_connection(("127.0.0.1", port), timeout=5)
            t_to = time.monotonic()
            s_to.sendall(
                b"POST /stream-in?id=to-h1&timeout_ms=200 HTTP/1.1\r\n"
                b"Host: localhost\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n"
            )
            to_code, _, to_body = h1_read_http_response(s_to)
            to_elapsed = time.monotonic() - t_to
            s_to.close()
            assert to_code == 408 and to_elapsed < 1.5, (to_code, to_elapsed, to_body)
            assert json.loads(to_body.decode("utf-8"))["error"] == "timeout"

            s_lim = socket.create_connection(("127.0.0.1", port), timeout=5)
            s_lim.sendall(
                b"POST /stream-in?limit=1024 HTTP/1.1\r\n"
                b"Host: localhost\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"
                + (b"X" * 4096)
            )
            lim_code, _, lim_body = h1_read_http_response(s_lim)
            s_lim.close()
            assert lim_code == 413, (lim_code, lim_body)
            assert json.loads(lim_body.decode("utf-8"))["error"] == "too_large"

            # 5. Bounded admission (max_streams=2): hold 2 suspended streaming clients -> 3rd gets 503,
            #    while /health STILL responds 200 ok immediately; then cancel BOTH (H1 RST + H2 RST_STREAM)
            #    and prove immediate reader wakeup + 100% resource recovery!
            log("5. Bounded admission + suspended client cancellation (H1 RST & H2 RST_STREAM) + recovery")
            s_can_h1 = socket.create_connection(("127.0.0.1", port), timeout=5)
            set_rst_linger(s_can_h1)
            s_can_h1.sendall(
                b"POST /stream-in?id=cancel-h1 HTTP/1.1\r\n"
                b"Host: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
                b"7\r\nHOLD-H1\r\n"
            )
            assert wait_observed(port, "cancel-h1", "chunk1") == f"7:{b'HOLD-H1'.hex()}"

            s_can_h2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s_can_h2.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
            hdr_can = (
                hpack_lit(b":method", b"POST")
                + hpack_lit(b":path", b"/stream-in?id=cancel-h2")
                + hpack_lit(b":scheme", b"http")
                + hpack_lit(b":authority", b"localhost")
            )
            s_can_h2.sendall(h2_frame(0x01, 0x04, 1, hdr_can) + h2_frame(0x00, 0x00, 1, b"HOLD-H2"))
            assert wait_observed(port, "cancel-h2", "chunk1") == f"7:{b'HOLD-H2'.hex()}"

            # Both streaming slots (ROC_WEB_STREAM_MAX_STREAMS=2) are now occupied & blocked in read!
            code_st_mid, mid_stats = h1_get_json(port, "/inbound-stats")
            assert code_st_mid == 200 and mid_stats["active_streams"] == 2 and mid_stats["active_rings"] == 2, mid_stats

            # 3rd streaming request must be rejected cleanly with 503 while regular /health still succeeds!
            s_503 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s_503.sendall(
                b"POST /stream-in HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest"
            )
            code_503, _, _ = h1_read_http_response(s_503)
            s_503.close()
            assert code_503 == 503, f"Expected 503 when streaming slots full, got {code_503}"

            c_hlth = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c_hlth.request("GET", "/health", headers={"Connection": "close"})
            r_hlth = c_hlth.getresponse()
            assert r_hlth.status == 200 and r_hlth.read() == b"ok"
            c_hlth.close()

            # Now abruptly cancel BOTH suspended clients!
            t_cancel = time.monotonic()
            s_can_h1.close()  # TCP RST via SO_LINGER
            s_can_h2.sendall(h2_frame(0x03, 0, 1, struct.pack("!I", 8)))  # H2 RST_STREAM CANCEL

            err_h1 = wait_observed(port, "cancel-h1", "err", timeout=2.0)
            err_h2 = wait_observed(port, "cancel-h2", "err", timeout=2.0)
            cancel_elapsed = time.monotonic() - t_cancel
            assert err_h1.startswith("canceled:"), err_h1
            assert err_h2.startswith("canceled:"), err_h2
            assert cancel_elapsed < 1.5, f"Cancellation wake took too long: {cancel_elapsed:.2f}s"
            log(f"   Both suspended readers woke with Canceled in {cancel_elapsed * 1000:.1f}ms")

            # Verify H2 connection is still healthy after RST_STREAM cancel on stream 1!
            s_can_h2.sendall(h2_frame(0x01, 0x05, 3, hdr_hlth))
            s_can_h2.settimeout(3.0)
            h_buf = bytearray()
            h_fin = False
            while not h_fin:
                ft, fl, sid, pl = h2_recv_frame(s_can_h2)
                if ft == 0x04 and not (fl & 0x01):
                    s_can_h2.sendall(h2_frame(0x04, 0x01, 0, b""))
                elif sid == 3 and ft == 0x00:
                    h_buf.extend(pl)
                if sid == 3 and ft in (0x00, 0x01) and (fl & 0x01):
                    h_fin = True
            assert bytes(h_buf) == b"ok", h_buf
            s_can_h2.close()

            # 6. Security & non-regression: spoof strip, expired token replay, buffered /echo, staged /upload.
            log("6. Spoof strip, token expiry, ordinary /echo, and staged /upload preservation")
            c_sp = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c_sp.request(
                "POST",
                "/spoof",
                body=b"plain",
                headers={
                    "X-Roc-Web-Inbound-Handle": "0123456789abcdef0123456789abcdef",
                    "Connection": "close",
                },
            )
            r_sp = c_sp.getresponse()
            sp_obj = json.loads(r_sp.read().decode("utf-8"))
            c_sp.close()
            assert r_sp.status == 200 and sp_obj["reserved_header_count"] == 0, sp_obj
            assert sp_obj["opened_not_streaming"] is True and sp_obj["body_len"] == 5, sp_obj

            p_code, p_obj = h1_get_json(port, f"/probe-token?token={captured_token}")
            assert p_code == 200 and p_obj["expired"] is True, p_obj

            # Ordinary buffered route unchanged.
            c_ec = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            blob = b"\x00buffered-ok-\xff" * 64
            c_ec.request("POST", "/echo", body=blob, headers={"Connection": "close"})
            r_ec = c_ec.getresponse()
            assert r_ec.status == 200 and r_ec.read() == blob
            c_ec.close()

            # Staged disk upload route (`ROC_WEB_STAGE_PATH=/upload`) preserved unchanged!
            c_up = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            up_blob = os.urandom(96 * 1024)
            c_up.request(
                "POST",
                "/upload",
                body=up_blob,
                headers={"Content-Type": "application/octet-stream", "Connection": "close"},
            )
            r_up = c_up.getresponse()
            up_obj = json.loads(r_up.read().decode("utf-8"))
            c_up.close()
            assert r_up.status == 200 and up_obj["total_bytes"] == len(up_blob), up_obj
            assert up_obj["req_body_len"] == 0, up_obj

            # 7. Final resource recovery verification (stats + FDs).
            time.sleep(0.1)
            code_fin, fin_stats = h1_get_json(port, "/inbound-stats")
            assert code_fin == 200, fin_stats
            assert fin_stats["active_streams"] == 0, fin_stats
            assert fin_stats["active_rings"] == 0, fin_stats
            assert fin_stats["buffered_bytes"] == 0, fin_stats
            assert fin_stats["total_completed"] >= 3, fin_stats
            assert fin_stats["total_canceled"] >= 2, fin_stats
            assert fin_stats["total_timed_out"] >= 1, fin_stats
            assert fin_stats["total_early_closed"] >= 2, fin_stats
            assert fin_stats["total_rejected"] >= 1, fin_stats
            fin_fds = count_open_fds(proc.pid)
            assert fin_fds <= base_fds + 2, f"FD leak: base={base_fds} final={fin_fds}"
            log(f"   Resource recovery verified: stats={fin_stats}, fds={base_fds}->{fin_fds}")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=5)
                err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
                assert rc == 0, f"Compiled Roc app non-zero exit ({rc}):\n{err}"


def main() -> int:
    t0 = time.monotonic()
    binary = build_compiled_roc_app()
    run_tests(binary)
    log(f"COMPILED ROC APP INBOUND STREAMING E2E PASSED in {time.monotonic() - t0:.2f}s!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
