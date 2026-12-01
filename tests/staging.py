#!/usr/bin/env python3
"""End-to-end staged upload proof through a real compiled Roc application across H1 and H2."""
from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from http_app import listener, stop

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "staging" / "main.roc"
AUTH_HEADER = "Bearer staging-secret"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def deterministic_blob(size: int, seed: int) -> bytes:
    """Deterministic binary payload with NUL, 0xFF, CRLF, and near-boundary decoys."""
    block = bytearray(4096)
    for i in range(4096):
        block[i] = (i * 131 + seed) & 0xFF
    block[0] = 0x00
    block[1] = 0xFF
    block[2] = 0x0D
    block[3] = 0x0A
    block[64:84] = b"\r\n--FakeBoundaryDeco"
    reps = (size // len(block)) + 1
    return (bytes(block) * reps)[:size]


def build_multipart(boundary: bytes, parts: list[tuple[str, str | None, str, bytes]]) -> bytes:
    out: list[bytes] = []
    for name, filename, content_type, data in parts:
        out.append(b"--" + boundary + b"\r\n")
        if filename is not None:
            out.append(
                f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode("utf-8")
            )
            out.append(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
        else:
            out.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
        out.append(data)
        out.append(b"\r\n")
    out.append(b"--" + boundary + b"--\r\n")
    return b"".join(out)


def curl_req(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    extra_args: list[str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, str, dict[str, list[str]], bytes]:
    """Run curl and return (status_code, http_version, headers_lower, body_bytes)."""
    with tempfile.TemporaryDirectory(prefix="rf-curl-") as td:
        hdr_file = Path(td) / "headers.txt"
        out_file = Path(td) / "body.bin"
        in_file: Path | None = None

        cmd = [
            "curl",
            "-sS",
            "--no-buffer",
            *(["-I"] if method == "HEAD" else ["-X", method]),
            "-D",
            str(hdr_file),
            "-o",
            os.devnull if method == "HEAD" else str(out_file),
            "-w",
            "%{http_code} %{http_version}",
        ]
        if body is not None:
            in_file = Path(td) / "in.bin"
            in_file.write_bytes(body)
            cmd.extend(["--data-binary", f"@{in_file}"])
        if extra_args:
            cmd.extend(extra_args)
        cmd.append(url)

        proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(
                f"curl failed ({proc.returncode}) for {method} {url}:\n"
                f"STDERR: {proc.stderr.decode(errors='replace')}"
            )
        meta_txt = proc.stdout.decode("ascii").strip()
        code_s, ver_s = meta_txt.split(" ", 1)
        status = int(code_s)

        raw_hdrs = hdr_file.read_bytes().decode("latin-1")
        blocks = [b for b in raw_hdrs.split("\r\n\r\n") if b.strip()]
        headers: dict[str, list[str]] = {}
        if blocks:
            for line in blocks[-1].split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers.setdefault(k.strip().lower(), []).append(v.strip())
        data = out_file.read_bytes() if out_file.exists() else b""
        return status, ver_s, headers, data


def wait_until(pred, *, timeout: float = 5.0, interval: float = 0.02) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(interval)
    raise AssertionError("Timed out waiting for staging cleanup condition")


def h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    n = len(payload)
    hdr = bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags])
    return hdr + struct.pack("!I", stream_id & 0x7FFFFFFF) + payload


def h2_recv_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    hdr = bytearray()
    while len(hdr) < 9:
        chunk = sock.recv(9 - len(hdr))
        if not chunk:
            raise EOFError("H2 connection closed while reading frame header")
        hdr.extend(chunk)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype, flags = hdr[3], hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = bytearray()
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            raise EOFError("H2 connection closed while reading frame payload")
        payload.extend(chunk)
    return ftype, flags, sid, bytes(payload)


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


def generate_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )


def ensure_binary(arg_binary: str | None, work: Path) -> Path:
    if arg_binary:
        p = Path(arg_binary).resolve(strict=True)
        return p
    out = work / ("staging-app.exe" if os.name == "nt" else "staging-app")
    subprocess.run(
        [sys.executable, str(ROOT / "web"), "build", str(FIXTURE), "-o", str(out)],
        cwd=str(ROOT),
        check=True,
    )
    return out


def verify_plaintext(binary: Path, work: Path) -> None:
    stage_dir = work / "plain_stage"
    files_dir = work / "plain_files"
    stage_dir.mkdir()
    files_dir.mkdir()

    proc, port = listener(
        binary,
        ROC_WEB_STAGE_PATH="/upload",
        ROC_WEB_STAGE_ROOT=str(stage_dir),
        ROC_WEB_FILES=str(files_dir),
        ROC_WEB_STAGE_MAX_BODY_BYTES=str(4 * 1024 * 1024),
        ROC_WEB_STAGE_MAX_PART_BYTES=str(4 * 1024 * 1024),
        ROC_WEB_STAGE_MAX_DISK_BYTES=str(8 * 1024 * 1024),
        STAGING_AUTH=AUTH_HEADER,
    )

    def stats() -> dict:
        c, _, _, b = curl_req(f"http://127.0.0.1:{port}/stats", extra_args=["--http1.1"])
        assert c == 200, (c, b)
        return json.loads(b.decode("utf-8"))

    def assert_stage_clean() -> None:
        wait_until(
            lambda: list(stage_dir.iterdir()) == []
            and stats()["staged_disk_bytes"] == 0
            and stats()["staged_files"] == 0
            and stats()["active_sessions"] == 0,
            timeout=5.0,
        )

    try:
        base = f"http://127.0.0.1:{port}"
        spoof_tok = "0123456789abcdef0123456789abcdef"
        auth_args = ["-H", f"Authorization: {AUTH_HEADER}"]

        # 1. Reserved handle spoof prevention on non-staged routes (H1 & h2c).
        for flag in ("--http1.1", "--http2-prior-knowledge"):
            for method in ("GET", "POST"):
                c, ver, _, b = curl_req(
                    f"{base}/spoof",
                    method=method,
                    body=b"ping" if method == "POST" else None,
                    extra_args=[
                        flag,
                        "-H",
                        f"X-Roc-Web-Upload-Handle: {spoof_tok}",
                        "-H",
                        f"x-ROC-web-UPLOAD-handle: {spoof_tok}",
                    ],
                )
                assert c == 200, (flag, method, c, b)
                js = json.loads(b.decode("utf-8"))
                assert js["reserved_header_count"] == 0, (flag, method, js)
                assert js["inspected_not_staged"] is True, (flag, method, js)
                if flag == "--http2-prior-knowledge":
                    assert ver == "2", ver
        print("  [H1+h2c] Reserved handle spoof prevention on non-staged routes: OK")

        # 2. Regular route body limit (32 KiB configured via Settings.configure!) preserved.
        small = deterministic_blob(16 * 1024, 0x11)
        over_regular = b"A" * (40 * 1024)
        for flag in ("--http1.1", "--http2-prior-knowledge"):
            c, _, _, b = curl_req(f"{base}/echo", method="POST", body=small, extra_args=[flag])
            assert c == 200 and b == small, (flag, c, len(b))
            c413, _, _, _ = curl_req(f"{base}/echo", method="POST", body=over_regular, extra_args=[flag])
            assert c413 == 413, (flag, c413)
        print("  [H1+h2c] Regular route 32 KiB body cap preserved: OK")

        # 3. Genuine 1.5 MiB raw binary upload -> publish -> one-shot check -> revoke -> Web.file download!
        raw_blob = deterministic_blob(1536 * 1024, 0x42)
        raw_sha = hashlib.sha256(raw_blob).hexdigest()

        raw_cases = [
            ("h1_cl", "--http1.1", "POST", "raw/h1.bin", ["-H", f"X-Roc-Web-Upload-Handle: {spoof_tok}"], True),
            ("h1_chunked", "--http1.1", "PUT", "raw/h1_chunked.bin", ["-H", "Transfer-Encoding: chunked"], False),
            ("h2c", "--http2-prior-knowledge", "POST", "raw/h2c.bin", ["-H", f"x-roc-web-upload-handle: {spoof_tok}"], True),
        ]
        for label, flag, method, dest, extra, check_double in raw_cases:
            q = f"dest={dest}" + ("&double_publish=1" if check_double else "")
            c, ver, _, b = curl_req(
                f"{base}/upload?{q}",
                method=method,
                body=raw_blob,
                extra_args=[flag, *auth_args, "-H", "Content-Type: application/octet-stream", *extra],
            )
            assert c == 200, (label, c, b)
            if flag == "--http2-prior-knowledge":
                assert ver == "2", (label, ver)
            js = json.loads(b.decode("utf-8"))
            assert js["body_len"] == 0, (label, js)
            assert js["reserved_header_count"] == 1, (label, js)
            tok = js["observed_handle"]
            assert len(tok) == 32 and tok != spoof_tok, (label, tok)
            assert js["info"]["mode"] == "raw", js
            assert js["info"]["total_bytes"] == len(raw_blob), js
            assert len(js["info"]["parts"]) == 1, js
            assert js["info"]["parts"][0]["kind"] == "raw", js
            assert js["info"]["parts"][0]["sha256"] == raw_sha, js
            assert js["published"]["bytes"] == len(raw_blob), js
            assert js["published"]["sha256"] == raw_sha, js
            assert js["published"]["path"] == dest, js
            if check_double:
                assert js["double_publish_error"].startswith("already_consumed:"), js

            # Handle MUST be revoked immediately after response completes!
            cp, _, _, pb = curl_req(f"{base}/probe-token?token={tok}", extra_args=["--http1.1"])
            assert cp == 404 and b"not_found" in pb, (label, cp, pb)

            # Authorized download via Web.file(dest) over the same protocol!
            c_unauth, _, _, _ = curl_req(f"{base}/files/{dest}", extra_args=[flag])
            assert c_unauth == 401, (label, c_unauth)

            cd, verd, dhdrs, dbody = curl_req(f"{base}/files/{dest}", extra_args=[flag, *auth_args])
            assert cd == 200, (label, cd)
            assert hashlib.sha256(dbody).hexdigest() == raw_sha and dbody == raw_blob, (label, len(dbody))
            assert "attachment" in dhdrs.get("content-disposition", [""])[0].lower(), dhdrs
            assert "no-store" in dhdrs.get("cache-control", [""])[0].lower(), dhdrs
            etag = dhdrs["etag"][0]

            # HEAD, Range 206, and If-None-Match 304 on published private file!
            ch, _, hhdrs, hbody = curl_req(f"{base}/files/{dest}", method="HEAD", extra_args=[flag, *auth_args])
            assert ch == 200 and hbody == b"" and int(hhdrs["content-length"][0]) == len(raw_blob), (label, ch, hhdrs)
            if flag == "--http1.1":
                hc = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    hc.request("HEAD", f"/files/{dest}", headers={"Authorization": AUTH_HEADER})
                    hr = hc.getresponse()
                    assert hr.status == 200 and hr.read() == b"" and int(hr.getheader("content-length")) == len(raw_blob)
                finally:
                    hc.close()

            cr, _, rhdrs, rbody = curl_req(
                f"{base}/files/{dest}",
                extra_args=[flag, *auth_args, "-H", "Range: bytes=4096-12287"],
            )
            assert cr == 206 and rbody == raw_blob[4096:12288], (label, cr, len(rbody))
            assert "content-range" in rhdrs, rhdrs

            c304, _, _, b304 = curl_req(
                f"{base}/files/{dest}",
                extra_args=[flag, *auth_args, "-H", f"If-None-Match: {etag}"],
            )
            assert c304 == 304 and b304 == b"", (label, c304, b304)
            if flag == "--http2-prior-knowledge":
                assert verd == "2", verd

        assert_stage_clean()
        print("  [H1+h2c] 1.5 MiB raw upload (CL/chunked/h2c), publish, one-shot, revoke & Web.file download: OK")

        # 4. Collision (409) & path traversal escape (403) + cleanup!
        c409, _, _, b409 = curl_req(
            f"{base}/upload?dest=raw/h1.bin",
            method="POST",
            body=b"clobber-attempt",
            extra_args=["--http1.1", *auth_args, "-H", "Content-Type: application/octet-stream"],
        )
        assert c409 == 409 and b"already_exists:" in b409, (c409, b409)
        assert (files_dir / "raw" / "h1.bin").read_bytes() == raw_blob

        c403, _, _, b403 = curl_req(
            f"{base}/upload?action=escape",
            method="POST",
            body=b"escape-attempt",
            extra_args=["--http2-prior-knowledge", *auth_args, "-H", "Content-Type: application/octet-stream"],
        )
        assert c403 == 403 and b"path_escape:" in b403, (c403, b403)
        assert not (work / "escape.bin").exists()
        assert_stage_clean()
        print("  [H1+h2c] Collision 409 & path-escape 403 rejection + cleanup: OK")

        # 5. Genuine Multipart/Form-Data (field + 2 binary files: publish 1, discard/auto-clean 1) + download!
        mp_keep = deterministic_blob(1200 * 1024, 0x7A)
        mp_drop = deterministic_blob(256 * 1024, 0xC3)
        keep_sha = hashlib.sha256(mp_keep).hexdigest()
        drop_sha = hashlib.sha256(mp_drop).hexdigest()
        boundary = b"----RocWebStageBoundary2026"
        mp_body = build_multipart(
            boundary,
            [
                ("title", None, "text/plain", b"Quarterly Binary Report"),
                ("primary", "../../etc/evil_report.bin", "application/octet-stream", mp_keep),
                ("unused", ".htaccess", "application/octet-stream", mp_drop),
            ],
        )
        mp_ct = f"multipart/form-data; boundary={boundary.decode()}"

        for label, flag, dest, discard_q in (
            ("mp_h1_explicit_discard", "--http1.1", "mp/h1_report.bin", "&discard_part=2"),
            ("mp_h2c_auto_cleanup", "--http2-prior-knowledge", "mp/h2c_report.bin", ""),
        ):
            c, ver, _, b = curl_req(
                f"{base}/upload?part=1&dest={dest}{discard_q}",
                method="POST",
                body=mp_body,
                extra_args=[
                    flag,
                    *auth_args,
                    "-H",
                    f"Content-Type: {mp_ct}",
                    "-H",
                    f"X-Roc-Web-Upload-Handle: {spoof_tok}",
                ],
            )
            assert c == 200, (label, c, b)
            js = json.loads(b.decode("utf-8"))
            assert js["body_len"] == 0, js
            assert js["reserved_header_count"] == 1 and js["observed_handle"] != spoof_tok, js
            info = js["info"]
            assert info["mode"] == "multipart" and len(info["parts"]) == 3, info
            assert info["parts"][0]["kind"] == "field" and info["parts"][0]["name"] == "title", info
            assert info["parts"][1]["kind"] == "file" and info["parts"][1]["name"] == "primary", info
            assert info["parts"][1]["filename"] == "evil_report.bin", info["parts"][1]
            assert ".." not in info["parts"][1]["filename"] and "/" not in info["parts"][1]["filename"]
            assert info["parts"][1]["sha256"] == keep_sha, info["parts"][1]
            assert info["parts"][2]["kind"] == "file" and info["parts"][2]["sha256"] == drop_sha, info["parts"][2]
            assert info["parts"][2]["filename"] == "htaccess", info["parts"][2]
            assert js["published"]["sha256"] == keep_sha and js["published"]["bytes"] == len(mp_keep), js
            if discard_q:
                assert js["discarded_ok"] is True, js

            # Token dead after return.
            cp, _, _, _ = curl_req(f"{base}/probe-token?token={js['observed_handle']}", extra_args=["--http1.1"])
            assert cp == 404, (label, cp)

            # Download published multipart file via Web.file!
            cd, _, _, dbody = curl_req(f"{base}/files/{dest}", extra_args=[flag, *auth_args])
            assert cd == 200 and dbody == mp_keep and hashlib.sha256(dbody).hexdigest() == keep_sha, (label, cd)

        assert_stage_clean()
        print("  [H1+h2c] 1.45 MiB multipart (field+2 files), filename sanitize, selective publish/discard & download: OK")

        # 6. Unauthorized rejection, inspect-only, and discard-all all clean up temp files!
        small_staged = deterministic_blob(128 * 1024, 0x91)
        c_noauth, _, _, _ = curl_req(
            f"{base}/upload?dest=raw/never.bin",
            method="POST",
            body=small_staged,
            extra_args=["--http1.1", "-H", "Content-Type: application/octet-stream"],
        )
        assert c_noauth == 403, c_noauth
        assert not (files_dir / "raw" / "never.bin").exists()

        c_insp, _, _, b_insp = curl_req(
            f"{base}/upload?action=inspect-only",
            method="POST",
            body=small_staged,
            extra_args=["--http2-prior-knowledge", *auth_args, "-H", "Content-Type: application/octet-stream"],
        )
        assert c_insp == 200 and json.loads(b_insp)["body_len"] == 0, (c_insp, b_insp)

        c_disc, _, _, b_disc = curl_req(
            f"{base}/upload?action=discard-all",
            method="POST",
            body=small_staged,
            extra_args=["--http1.1", *auth_args, "-H", "Content-Type: application/octet-stream"],
        )
        assert c_disc == 200 and json.loads(b_disc)["discarded"] == 1, (c_disc, b_disc)
        assert_stage_clean()
        print("  [H1+h2c] Unauthorized 403, inspect-only, and discard-all cleanup: OK")

        # 7. Malformed multipart (400) & oversize staged upload (413) -> clean!
        c400, _, _, _ = curl_req(
            f"{base}/upload?dest=raw/bad.bin",
            method="POST",
            body=b"no-boundary",
            extra_args=["--http1.1", *auth_args, "-H", "Content-Type: multipart/form-data"],
        )
        assert c400 == 400, c400

        over_5m = b"Z" * (5 * 1024 * 1024)
        for flag in ("--http1.1", "--http2-prior-knowledge"):
            c_big, _, _, _ = curl_req(
                f"{base}/upload?dest=raw/too_big.bin",
                method="POST",
                body=over_5m,
                extra_args=[flag, *auth_args, "-H", "Content-Type: application/octet-stream"],
            )
            assert c_big == 413, (flag, c_big)
        assert_stage_clean()
        print("  [H1+h2c] Malformed multipart 400 & oversize 413 rejection: OK")

        # 8. Interrupted uploads: H1 abrupt TCP RST & H2 mid-stream RST_STREAM(CANCEL)!
        aborted_before = stats()["total_aborted"]

        # 8a. H1 disconnect mid-upload after writing 512 KiB of 2 MiB.
        s_h1 = socket.create_connection(("127.0.0.1", port), timeout=5)
        s_h1.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s_h1.sendall(
            (
                f"POST /upload?dest=raw/aborted_h1.bin HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Authorization: {AUTH_HEADER}\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Length: {2 * 1024 * 1024}\r\n\r\n"
            ).encode("ascii")
            + (b"D" * (512 * 1024))
        )
        wait_until(lambda: stats()["staged_disk_bytes"] > 0 or len(list(stage_dir.iterdir())) > 0, timeout=3.0)
        s_h1.close()

        # 8b. H2 mid-upload RST_STREAM(CANCEL) + sibling GET /health on same H2 connection!
        s_h2 = socket.create_connection(("127.0.0.1", port), timeout=5)
        s_h2.settimeout(5.0)
        s_h2.sendall(H2_PREFACE + h2_frame(0x04, 0, 0, b""))
        ft, _, _, _ = h2_recv_frame(s_h2)
        assert ft == 0x04
        s_h2.sendall(h2_frame(0x04, 0x01, 0, b""))

        hb_up = (
            hpack_lit(b":method", b"POST")
            + hpack_lit(b":scheme", b"http")
            + hpack_lit(b":authority", b"localhost")
            + hpack_lit(b":path", b"/upload?dest=raw/aborted_h2.bin")
            + hpack_lit(b"authorization", AUTH_HEADER.encode("ascii"))
            + hpack_lit(b"content-type", b"application/octet-stream")
        )
        hb_health = (
            hpack_lit(b":method", b"GET")
            + hpack_lit(b":scheme", b"http")
            + hpack_lit(b":authority", b"localhost")
            + hpack_lit(b":path", b"/health")
        )
        s_h2.sendall(h2_frame(0x01, 0x04, 1, hb_up))
        for _ in range(12):  # 192 KiB staged to disk
            s_h2.sendall(h2_frame(0x00, 0x00, 1, b"P" * 16384))
        time.sleep(0.05)
        s_h2.sendall(h2_frame(0x03, 0x00, 1, struct.pack("!I", 0x08)))  # RST_STREAM(CANCEL)
        s_h2.sendall(h2_frame(0x01, 0x05, 3, hb_health))

        health_body = bytearray()
        while True:
            ft, fl, sid, pl = h2_recv_frame(s_h2)
            if sid == 3 and ft == 0x00:
                health_body.extend(pl)
            if sid == 3 and (fl & 0x01):
                break
        s_h2.close()
        assert bytes(health_body) == b"ok", health_body

        assert_stage_clean()
        final_st = stats()
        assert final_st["total_aborted"] >= aborted_before + 2, (aborted_before, final_st)
        print("  [H1+h2c] Interrupted H1 RST & H2 RST_STREAM cleanup + sibling H2 health: OK")
    finally:
        assert stop(proc) == 0


def verify_tls_alpn(binary: Path, work: Path) -> None:
    if not shutil.which("openssl"):
        print("  [TLS] openssl not found; skipping TLS ALPN check")
        return

    cert = work / "server.crt"
    key = work / "server.key"
    generate_self_signed_cert(cert, key)

    stage_dir = work / "tls_stage"
    files_dir = work / "tls_files"
    stage_dir.mkdir()
    files_dir.mkdir()

    proc, port = listener(
        binary,
        ROC_WEB_CERT=str(cert),
        ROC_WEB_KEY=str(key),
        ROC_WEB_STAGE_PATH="/upload",
        ROC_WEB_STAGE_ROOT=str(stage_dir),
        ROC_WEB_FILES=str(files_dir),
        ROC_WEB_STAGE_MAX_BODY_BYTES=str(4 * 1024 * 1024),
        ROC_WEB_STAGE_MAX_PART_BYTES=str(4 * 1024 * 1024),
        ROC_WEB_STAGE_MAX_DISK_BYTES=str(8 * 1024 * 1024),
        STAGING_AUTH=AUTH_HEADER,
    )

    try:
        base = f"https://127.0.0.1:{port}"
        auth_args = ["-k", "-H", f"Authorization: {AUTH_HEADER}"]
        spoof_tok = "fedcba9876543210fedcba9876543210"

        # TLS ALPN H2 & TLS H1 raw + multipart upload, spoof strip, publish & Web.file download!
        raw_tls = deterministic_blob(1280 * 1024, 0x5E)
        raw_sha = hashlib.sha256(raw_tls).hexdigest()
        mp_tls_file = deterministic_blob(1024 * 1024, 0x8B)
        mp_sha = hashlib.sha256(mp_tls_file).hexdigest()
        boundary = b"----RocTlsAlpnBoundary"
        mp_body = build_multipart(
            boundary,
            [
                ("note", None, "text/plain", b"tls-alpn"),
                ("doc", "../../bad/tls_doc.bin", "application/octet-stream", mp_tls_file),
                ("extra", "drop.bin", "application/octet-stream", b"discard-me" * 1024),
            ],
        )

        for label, flag, want_ver in (("tls_h2", "--http2", "2"), ("tls_h1", "--http1.1", "1.1")):
            # Spoof check on non-staged TLS route
            cs, vs, _, bs = curl_req(
                f"{base}/spoof",
                extra_args=["-k", flag, "-H", f"X-Roc-Web-Upload-Handle: {spoof_tok}"],
            )
            assert cs == 200 and vs == want_ver, (label, cs, vs, bs)
            assert json.loads(bs)["reserved_header_count"] == 0

            # Raw binary upload + publish + download over TLS
            dest_raw = f"tls/{label}_raw.bin"
            c, v, _, b = curl_req(
                f"{base}/upload?dest={dest_raw}&double_publish=1",
                method="POST",
                body=raw_tls,
                extra_args=[
                    flag,
                    *auth_args,
                    "-H",
                    "Content-Type: application/octet-stream",
                    "-H",
                    f"X-Roc-Web-Upload-Handle: {spoof_tok}",
                ],
            )
            assert c == 200 and v == want_ver, (label, c, v, b)
            js = json.loads(b)
            assert js["body_len"] == 0 and js["observed_handle"] != spoof_tok
            assert js["published"]["sha256"] == raw_sha
            assert js["double_publish_error"].startswith("already_consumed:")

            cd, vd, _, dbody = curl_req(f"{base}/files/{dest_raw}", extra_args=[flag, *auth_args])
            assert cd == 200 and vd == want_ver and dbody == raw_tls

            # Multipart upload + selective publish + Range download over TLS
            dest_mp = f"tls/{label}_mp.bin"
            cm, vm, _, bm = curl_req(
                f"{base}/upload?part=1&dest={dest_mp}",
                method="POST",
                body=mp_body,
                extra_args=[
                    flag,
                    *auth_args,
                    "-H",
                    f"Content-Type: multipart/form-data; boundary={boundary.decode()}",
                ],
            )
            assert cm == 200 and vm == want_ver, (label, cm, vm, bm)
            jsm = json.loads(bm)
            assert jsm["body_len"] == 0 and jsm["info"]["parts"][1]["filename"] == "tls_doc.bin"
            assert jsm["published"]["sha256"] == mp_sha

            cr, vr, _, rbody = curl_req(
                f"{base}/files/{dest_mp}",
                extra_args=[flag, *auth_args, "-H", "Range: bytes=0-65535"],
            )
            assert cr == 206 and vr == want_ver and rbody == mp_tls_file[:65536]

        # Concurrent TLS ALPN H2 + H1 publish & download stress (6 parallel workers).
        def run_concurrent(idx: int) -> None:
            flag = "--http2" if idx % 2 == 0 else "--http1.1"
            want_ver = "2" if idx % 2 == 0 else "1.1"
            blob = deterministic_blob(512 * 1024 + idx * 4096, 0x20 + idx)
            sha = hashlib.sha256(blob).hexdigest()
            dest = f"tls/conc_{idx}.bin"
            c, v, _, b = curl_req(
                f"{base}/upload?dest={dest}",
                method="POST",
                body=blob,
                extra_args=[flag, *auth_args, "-H", "Content-Type: application/octet-stream"],
            )
            assert c == 200 and v == want_ver, (idx, c, v, b)
            js = json.loads(b)
            assert js["body_len"] == 0 and js["published"]["sha256"] == sha
            cd, vd, _, db = curl_req(f"{base}/files/{dest}", extra_args=[flag, *auth_args])
            assert cd == 200 and vd == want_ver and db == blob

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(run_concurrent, range(6)))

        wait_until(lambda: list(stage_dir.iterdir()) == [], timeout=5.0)
        cst, _, _, bst = curl_req(f"{base}/stats", extra_args=["-k", "--http2"])
        assert cst == 200, (cst, bst)
        st = json.loads(bst)
        assert st["staged_disk_bytes"] == 0 and st["staged_files"] == 0 and st["active_sessions"] == 0, st
        print("  [TLS ALPN H2+H1] Raw, multipart, concurrent publish, spoof strip, Range download & cleanup: OK")
    finally:
        assert stop(proc) == 0


def verify(arg_binary: str | None = None) -> None:
    with tempfile.TemporaryDirectory(prefix="rf-roc-staging-") as td:
        work = Path(td)
        binary = ensure_binary(arg_binary, work)
        print(f"Testing compiled Roc staging app: {binary}")
        verify_plaintext(binary, work)
        verify_tls_alpn(binary, work)
    print("Compiled Roc staged upload E2E proof (H1, h2c, TLS ALPN H2/H1) passed.")


if __name__ == "__main__":
    verify(sys.argv[1] if len(sys.argv) > 1 else None)
