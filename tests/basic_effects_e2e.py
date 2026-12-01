#!/usr/bin/env python3
"""Compiled Roc end-to-end verification for Basic effects gaps, native streaming
HTTP downloads, binary-safe OsPath metadata/list, independent stdout/stderr,
request-scoped one-shot staged chunk readers (Upload.PartReader), and explicit-cursor
buffered body reads (Body / Upload.buffered_*) across HTTP/1.1 and HTTP/2 (h2c).

Usage:
    PATH="/opt/homebrew/bin:$PATH" python3 web build tests/fixtures/basic_effects/main.roc -o .build/basic-effects-fixture
    python3 tests/basic_effects_e2e.py .build/basic-effects-fixture
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


def fnv_checksum(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h = ((h * 131) + b + 1) % 4294967291
    return h


def make_binary_payload(size: int, seed: int) -> bytes:
    # Deterministic binary stream containing NUL (0x00), 0xFE, 0xFF, and full byte range.
    out = bytearray(size)
    x = seed & 0xFFFFFFFF
    for i in range(size):
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
        out[i] = (x >> 24) & 0xFF
    if size >= 4:
        out[0] = 0x00
        out[1] = 0xFF
        out[2] = 0xFE
        out[3] = 0x00
    return bytes(out)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class QuietHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        return


def start_upstream_server(payload_2m: bytes):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path == "/payload-2m":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(payload_2m)))
                self.end_headers()
                try:
                    # Stream in 32 KiB chunks to exercise real incremental writes.
                    for off in range(0, len(payload_2m), 32768):
                        self.wfile.write(payload_2m[off : off + 32768])
                except (BrokenPipeError, ConnectionResetError):
                    pass
            elif self.path == "/redir":
                body = b"REDIRECT_JUNK_MUST_BE_REWOUND"
                self.send_response(302)
                self.send_header("Location", "/small")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/small":
                body = b"FINAL_SMALL_BODY"
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b"not-found"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    srv = QuietHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, port


def curl_req(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    content_type: str | None = None,
    h2c: bool = False,
) -> tuple[int, bytes]:
    cmd = ["curl", "-sS", "-X", method, "-w", "\n%{http_code}"]
    if h2c:
        cmd.append("--http2-prior-knowledge")
    else:
        cmd.append("--http1.1")
    if content_type:
        cmd.extend(["-H", f"Content-Type: {content_type}"])
    if body is not None:
        cmd.extend(["--data-binary", "@-"])
    cmd.append(url)
    proc = subprocess.run(cmd, input=body, capture_output=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"curl failed ({proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}")
    out = proc.stdout
    nl = out.rfind(b"\n")
    assert nl >= 0, f"unexpected curl output: {out!r}"
    status = int(out[nl + 1 :].decode("ascii"))
    return status, out[:nl]


def wait_health(base: str, proc: subprocess.Popen):
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Server exited early with code {proc.returncode}")
        try:
            st, body = curl_req("GET", f"{base}/health")
            if st == 200 and body == b"ok":
                return
        except Exception:
            pass
        time.sleep(0.05)
    raise RuntimeError("Timed out waiting for /health")


def build_multipart(boundary: str, parts: list[tuple[str, str | None, bytes]]) -> tuple[str, bytes]:
    b = boundary.encode("ascii")
    chunks = []
    for name, filename, data in parts:
        chunks.append(b"--" + b + b"\r\n")
        if filename is not None:
            cd = f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
            ct = "Content-Type: application/octet-stream\r\n\r\n"
        else:
            cd = f'Content-Disposition: form-data; name="{name}"\r\n'
            ct = "Content-Type: text/plain\r\n\r\n"
        chunks.append(cd.encode("utf-8"))
        chunks.append(ct.encode("utf-8"))
        chunks.append(data)
        chunks.append(b"\r\n")
    chunks.append(b"--" + b + b"--\r\n")
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python3 tests/basic_effects_e2e.py <compiled-fixture-binary>", file=sys.stderr)
        return 2
    binary = Path(sys.argv[1]).resolve()
    assert binary.is_file(), f"Missing compiled fixture binary: {binary}"

    payload_2m = make_binary_payload(2 * 1024 * 1024, 0xCAFEBABE)
    payload_2m_sha = hashlib.sha256(payload_2m).hexdigest()
    upstream, up_port = start_upstream_server(payload_2m)
    up_base = f"http://127.0.0.1:{up_port}"

    with tempfile.TemporaryDirectory(prefix="rf_basic_fx_") as td:
        tmp = Path(td)
        stage_dir = tmp / "stage"
        files_dir = tmp / "files"
        stage_dir.mkdir(mode=0o700)
        files_dir.mkdir(mode=0o700)

        port = free_port()
        base = f"http://127.0.0.1:{port}"
        env = os.environ.copy()
        env["ROC_WEB_HOST"] = "127.0.0.1"
        env["ROC_WEB_PORT"] = str(port)
        env["ROC_WEB_STAGE_PATH"] = "/stage-read"
        env["ROC_WEB_STAGE_ROOT"] = str(stage_dir)
        env["ROC_WEB_FILES"] = str(files_dir)
        env["ROC_WEB_CMD_JOBS"]="1"
        env["TEST_CHILD_EXECUTABLE"]=sys.executable

        proc = subprocess.Popen(
            [str(binary)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )

        stdout_buf = bytearray()
        stderr_buf = bytearray()
        buf_lock = threading.Lock()

        def drain(stream, target):
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                with buf_lock:
                    target.extend(chunk)

        t_out = threading.Thread(target=drain, args=(proc.stdout, stdout_buf), daemon=True)
        t_err = threading.Thread(target=drain, args=(proc.stderr, stderr_buf), daemon=True)
        t_out.start()
        t_err.start()

        try:
            wait_health(base, proc)

            # 1. Independent stdout / stderr binary & line writes
            st, body = curl_req("POST", f"{base}/stdio")
            assert st == 200, f"/stdio failed: {st} {body!r}"
            res = json.loads(body)
            assert res["stdout_bytes"] == 21, res
            assert res["stderr_bytes"] == 19, res

            exp_stdout = b"STDOUT_RAW:LINE1\n\x00\x01\xfe\xff"
            exp_stderr = b"STDERR_RAW:ERR1\n\xff\x00\xab"
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with buf_lock:
                    if exp_stdout in stdout_buf and exp_stderr in stderr_buf:
                        break
                time.sleep(0.02)
            with buf_lock:
                got_out = bytes(stdout_buf)
                got_err = bytes(stderr_buf)
            assert exp_stdout in got_out, f"stdout missing exact bytes: {got_out!r}"
            assert exp_stderr not in got_out, f"stderr leaked into stdout: {got_out!r}"
            assert exp_stderr in got_err, f"stderr missing exact bytes: {got_err!r}"
            assert exp_stdout not in got_err, f"stdout leaked into stderr: {got_err!r}"
            print("[PASS] 1. Independent binary-safe stdout & stderr writes (zero cross-talk)")

            # 2. Binary-safe OsPath, enriched FileMetadata, lossless fs_list_os, bounded validators
            st, body = curl_req("POST", f"{base}/fs-os")
            assert st == 200, f"/fs-os failed: {st} {body!r}"
            fs_res = json.loads(body)
            for k in (
                "good_name_ok",
                "bad_dot_rej",
                "bad_win_rej",
                "bad_len_rej",
                "bad_esc_rej",
                "meta_exists",
                "meta_is_file",
                "meta_readable",
                "meta_writable",
                "meta_mtime_pos",
                "meta_atime_pos",
                "found_entry",
                "read_matches",
                "cwd_nonempty",
                "tmp_nonempty",
                "unpaired_rej",
            ):
                assert fs_res[k] is True, f"/fs-os {k} failed: {fs_res}"
            assert fs_res["written_bytes"] == 6 and fs_res["meta_size"] == 6, fs_res
            assert fs_res["raw_unix_mode"] in ("roundtrip_ok", "vfs_rejected_eilseq"), fs_res
            print(f"[PASS] 2. Binary-safe OsPath, FileMetadata, fs_list_os, bounded path rules ({fs_res['raw_unix_mode']})")

            # 3. Native streaming outgoing HTTP download (2 MiB binary + SHA-256 + redirect + caps + errors)
            def post_dl(
                url: str,
                dest: str,
                *,
                max_bytes: int = 16 * 1024 * 1024,
                only_on_2xx: bool = True,
                overwrite: bool = False,
                follow: bool = False,
                raw_dest: bool = False,
                sha256: str = "",
            ):
                payload = json.dumps(
                    {
                        "url": url,
                        "dest": dest,
                        "max_bytes": max_bytes,
                        "only_on_2xx": only_on_2xx,
                        "overwrite": overwrite,
                        "follow": follow,
                        "raw_dest": raw_dest,
                        "sha256": sha256,
                    }
                ).encode("utf-8")
                return curl_req("POST", f"{base}/download", body=payload, content_type="application/json")

            st, body = post_dl(
                f"{up_base}/payload-2m",
                "downloads/blob2m.bin",
                max_bytes=4 * 1024 * 1024,
                sha256=payload_2m_sha,
            )
            assert st == 200, f"/download 2m failed: {st} {body!r}"
            dl = json.loads(body)
            assert dl["status"] == 200 and dl["bytes"] == len(payload_2m), dl
            assert dl["sha256"] == payload_2m_sha and dl["path"] == "downloads/blob2m.bin", dl
            disk_bytes = (files_dir / "downloads" / "blob2m.bin").read_bytes()
            assert disk_bytes == payload_2m, "downloaded 2 MiB file bytes mismatch"

            # overwrite=False collision rejected
            st, body = post_dl(
                f"{up_base}/payload-2m",
                "downloads/blob2m.bin",
                max_bytes=4 * 1024 * 1024,
                sha256=payload_2m_sha,
            )
            assert st == 422 and json.loads(body)["err"] == "already_exists", (st, body)

            # redirect rewind check
            st, body = post_dl(f"{up_base}/redir", "downloads/redir.bin", follow=True)
            assert st == 200, (st, body)
            dl_red = json.loads(body)
            assert dl_red["redirects"] == 1 and dl_red["bytes"] == len(b"FINAL_SMALL_BODY"), dl_red
            assert (files_dir / "downloads" / "redir.bin").read_bytes() == b"FINAL_SMALL_BODY"

            # max_bytes cap failure leaves no file
            st, body = post_dl(f"{up_base}/payload-2m", "downloads/too_big.bin", max_bytes=65536)
            assert st == 422 and json.loads(body)["err"] == "limit_exceeded", (st, body)
            assert not (files_dir / "downloads" / "too_big.bin").exists()

            # only_on_2xx=True rejects 404
            st, body = post_dl(f"{up_base}/missing", "downloads/not_saved.bin", only_on_2xx=True)
            assert st == 422 and json.loads(body)["err"] == "protocol_error", (st, body)
            assert not (files_dir / "downloads" / "not_saved.bin").exists()

            # SHA-256 mismatch rejected without commit
            st, body = post_dl(f"{up_base}/small", "downloads/bad_sha.bin", sha256="0" * 64)
            assert st == 422 and json.loads(body)["err"] == "io_error", (st, body)
            assert not (files_dir / "downloads" / "bad_sha.bin").exists()

            # Path escape blocked by both Roc validator and native host
            st, body = post_dl(f"{up_base}/small", "../escape.bin")
            assert st == 400 and json.loads(body)["err"] == "path_escape", (st, body)
            st, body = post_dl(f"{up_base}/small", "../escape.bin", raw_dest=True)
            assert st == 422 and json.loads(body)["err"] == "path_escape", (st, body)

            dl_leftovers = [p.name for p in (files_dir / "downloads").iterdir() if ".rf_tmp_" in p.name]
            assert dl_leftovers == [], f"leaked download temps: {dl_leftovers}"
            print("[PASS] 3. Native streaming http.download (2 MiB binary + SHA-256 + redirect + caps + cleanup)")

            # 4. Request-scoped one-shot staged chunk reader (RAW + MULTIPART over H1 & h2c)
            raw_400k = make_binary_payload(409600, 0x12345678)
            raw_400k_cs = fnv_checksum(raw_400k)

            # 4a. RAW fold over HTTP/1.1 (exceeds normal 256 KiB body_bytes limit!)
            st, body = curl_req(
                "POST",
                f"{base}/stage-read?mode=fold&part=0&chunk=23456",
                body=raw_400k,
                content_type="application/octet-stream",
                h2c=False,
            )
            assert st == 200, f"raw fold H1 failed: {st} {body!r}"
            r = json.loads(body)
            assert r["mode"] == "raw" and r["total"] == len(raw_400k), r
            assert r["chunks"] == 18 and r["checksum"] == raw_400k_cs, r
            assert r["end_repeat_ok"] is True, r
            assert r["second_open_rejected"] is True and r["publish_rejected"] is True, r

            # 4b. RAW mixed partial read + remainder read_all over HTTP/2 (h2c)
            st, body = curl_req(
                "POST",
                f"{base}/stage-read?mode=mixed&part=0&chunk=777",
                body=raw_400k,
                content_type="application/octet-stream",
                h2c=True,
            )
            assert st == 200, f"raw mixed h2c failed: {st} {body!r}"
            r = json.loads(body)
            assert r["first_len"] == 777 and r["rem_len"] == len(raw_400k) - 777, r
            assert r["total"] == len(raw_400k) and r["checksum"] == raw_400k_cs, r
            assert r["end_repeat_ok"] is True and r["second_open_rejected"] is True, r

            # 4c. RAW narrowed limit TooLarge
            st, body = curl_req(
                "POST",
                f"{base}/stage-read?mode=narrow_fail&part=0&chunk=4096&limit=10000",
                body=raw_400k,
                content_type="application/octet-stream",
                h2c=False,
            )
            assert st == 413, f"raw narrow_fail expected 413: {st} {body!r}"
            r = json.loads(body)
            assert r["err"] == "too_large" and r["limit_bytes"] == 10000 and r["received_at_least"] > 10000, r

            # 4d. MULTIPART: field part 0 + 300 KiB file part 1 + 120 KiB file part 2
            field_bytes = b"field-metadata-value"
            file1_bytes = make_binary_payload(300000, 0x99887766)
            file2_bytes = make_binary_payload(120000, 0x55443322)
            mp_ct, mp_body = build_multipart(
                "rf-basic-boundary-99",
                [
                    ("note", None, field_bytes),
                    ("blob1", "first.bin", file1_bytes),
                    ("blob2", "second.bin", file2_bytes),
                ],
            )

            # Part 0 (in-memory FIELD) fold in 4-byte chunks
            st, body = curl_req(
                "POST",
                f"{base}/stage-read?mode=fold&part=0&chunk=4",
                body=mp_body,
                content_type=mp_ct,
                h2c=False,
            )
            assert st == 200, f"mp field fold failed: {st} {body!r}"
            r = json.loads(body)
            assert r["mode"] == "multipart" and r["part_count"] == 3, r
            assert r["total"] == len(field_bytes) and r["chunks"] == 5, r
            assert r["checksum"] == fnv_checksum(field_bytes) and r["end_repeat_ok"] is True, r

            # Part 1 (300 KiB file) mixed partial read + remainder read_all over h2c
            st, body = curl_req(
                "POST",
                f"{base}/stage-read?mode=mixed&part=1&chunk=1234",
                body=mp_body,
                content_type=mp_ct,
                h2c=True,
            )
            assert st == 200, f"mp file1 mixed h2c failed: {st} {body!r}"
            r = json.loads(body)
            assert r["first_len"] == 1234 and r["rem_len"] == len(file1_bytes) - 1234, r
            assert r["checksum"] == fnv_checksum(file1_bytes) and r["end_repeat_ok"] is True, r
            assert r["second_open_rejected"] is True and r["publish_rejected"] is True, r

            # Part 2 narrowed limit TooLarge
            st, body = curl_req(
                "POST",
                f"{base}/stage-read?mode=narrow_fail&part=2&chunk=4096&limit=5000",
                body=mp_body,
                content_type=mp_ct,
                h2c=True,
            )
            assert st == 413, f"mp narrow_fail expected 413: {st} {body!r}"
            r = json.loads(body)
            assert r["err"] == "too_large" and r["limit_bytes"] == 5000 and r["received_at_least"] > 5000, r

            # 4e. Scoped lifetime expiry after handler returns (even with read_fd actively open!)
            st, body = curl_req(
                "POST",
                f"{base}/stage-read?mode=return_token&part=0",
                body=raw_400k[:4096],
                content_type="application/octet-stream",
            )
            assert st == 200, f"return_token failed: {st} {body!r}"
            tok_res = json.loads(body)
            assert tok_res["first_len"] == 16 and len(tok_res["token"]) >= 32, tok_res

            st, body = curl_req("POST", f"{base}/expired-read?token={tok_res['token']}")
            assert st == 200, f"expired-read failed: {st} {body!r}"
            exp_res = json.loads(body)
            assert exp_res["read_expired"] is True and exp_res["open_expired"] is True, exp_res

            # Verify zero staged files / zero disk bytes remain
            (files_dir/"lines.txt").write_bytes(b"first line\nlast line")
            st, body=curl_req("POST", f"{base}/file-journey")
            assert st==200,(st,body)
            journey=json.loads(body)
            assert journey["first"]=="first line\n" and journey["last"]=="last line" and journey["os"] and journey["executable"],journey
            assert not (files_dir/"folder").exists()
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                statuses=list(pool.map(lambda _:curl_req("POST",f"{base}/child")[0],range(4)))
            assert statuses.count(200)==1 and statuses.count(503)==3,statuses
            st, body = curl_req("GET", f"{base}/stats")
            assert st == 200, (st, body)
            stats = json.loads(body)
            assert stats["active_sessions"] == 0 and stats["staged_files"] == 0 and stats["staged_disk_bytes"] == 0, stats
            assert list(stage_dir.iterdir()) == [], f"leaked stage files: {list(stage_dir.iterdir())}"
            assert not (files_dir / "should_not_exist.bin").exists()
            print("[PASS] 4. Upload.PartReader one-shot chunk reads/fold/mixed/narrow/expiry (RAW + Multipart, H1 + h2c)")

            # 5. Ordinary buffered body explicit cursor (Body / Upload.buffered_*) over H1 & h2c
            buf_12k = make_binary_payload(12288, 0xFEEDFACE)
            buf_12k_cs = fnv_checksum(buf_12k)

            st, body = curl_req(
                "POST",
                f"{base}/buffered?mode=mixed&chunk=37",
                body=buf_12k,
                content_type="application/octet-stream",
                h2c=False,
            )
            assert st == 200, f"buffered mixed H1 failed: {st} {body!r}"
            r = json.loads(body)
            assert r["first_len"] == 37 and r["rem_len"] == len(buf_12k) - 37, r
            assert r["checksum"] == buf_12k_cs and r["end_repeat_ok"] is True, r

            st, body = curl_req(
                "POST",
                f"{base}/buffered?mode=fold&chunk=1000",
                body=buf_12k,
                content_type="application/octet-stream",
                h2c=True,
            )
            assert st == 200, f"buffered fold h2c failed: {st} {body!r}"
            r = json.loads(body)
            assert r["total"] == len(buf_12k) and r["chunks"] == 13, r
            assert r["checksum"] == buf_12k_cs and r["end_repeat_ok"] is True, r

            st, body = curl_req(
                "POST",
                f"{base}/buffered?mode=narrow_fail&limit=100",
                body=buf_12k,
                content_type="application/octet-stream",
                h2c=True,
            )
            assert st == 413, f"buffered narrow_fail expected 413: {st} {body!r}"
            r = json.loads(body)
            assert r["err"] == "too_large" and r["limit_bytes"] == 100 and r["received_at_least"] > 100, r
            print("[PASS] 5. Buffered Body explicit-cursor reads/fold/mixed/narrow/End (H1 + h2c)")

            print("\nALL COMPILED BASIC-EFFECTS + STAGED-READER E2E TESTS PASSED!")
            return 0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            upstream.shutdown()
            upstream.server_close()


if __name__ == "__main__":
    sys.exit(main())
