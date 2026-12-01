#!/usr/bin/env python3
"""End-to-end conformance for checked Roc generation retention and operator inspection.

Proves against a real compiled Roc application (`tests/fixtures/generation/`):
1. `./web check` passes for the fixture (routes, views, and Roc type checking).
2. Operator inspection in `./web dev` (`RF_DEV_HOST`):
   - `/_dev` HTML inspector, `/_dev/status` JSON (generation, error, routes/views catalogs),
     `/_dev/data` read-only schema-only SQLite inspection (never leaking row data),
     `/_dev/metrics` OpenMetrics counters/gauges, `HEAD` support, `405` on `POST`, and
     `Cache-Control: no-store`.
3. Static-to-dynamic generation retention (Gen 0 -> Gen 1) with an active SSE stream:
   - An event source `S0` opened on Gen 0 pins Gen 0 across a live hot swap to Gen 1.
   - New ordinary requests and a new event source `S1` see Gen 1 code & fresh Context.
   - Gen 0's `shutdown!` does NOT run while `S0` remains open.
   - After unblocking, `S0` finishes cleanly using Gen 0's own code formula and retained state,
     and only then does Gen 0's `shutdown!` callback execute — strictly once.
4. Build-failure preservation and dynamic-to-dynamic library retention (Gen 1 `.dylib`/`.so` -> Gen 2):
   - A broken edit surfaces `error` in `/_dev/status` while keeping Gen 1 serving and `S1` intact.
   - A subsequent valid swap loads Gen 2 while `S1` still pins Gen 1's shared library; Gen 1 is
     neither unloaded nor shut down until `S1` finishes on Gen 1's own code/state, after which
     Gen 1's `shutdown!` executes strictly once.
5. Production boundary (`./web build`):
   - `/_dev`, `/_dev/status`, `/_dev/data`, and `/_dev/metrics` return 404 even when dev env vars
     are set, while explicit `ROC_WEB_METRICS` serves OpenMetrics and shutdown runs strictly once.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "generation"
WEB_CLI = ROOT / "web"


def native_tool_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    if platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"):
        hb = Path("/opt/homebrew/bin")
        if hb.is_dir():
            env["PATH"] = str(hb) + os.pathsep + env.get("PATH", "")
    if extra:
        env.update(extra)
    return env

INIT_RE = re.compile(r"^GEN_INIT gen=(\S+) token=(\S+)$")
SHUTDOWN_RE = re.compile(r"^GEN_SHUTDOWN gen=(\S+) token=(\S+)$")


class ProcessLog:
    """Thread-safe line collector for a running dev/prod server process."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self.proc = proc
        self._cond = threading.Condition()
        self.lines: list[str] = []
        self.eof = False
        self.inits: list[tuple[str, str]] = []
        self.shutdowns: list[tuple[str, str]] = []
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def _reader(self) -> None:
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            line = raw.rstrip("\r\n")
            with self._cond:
                self.lines.append(line)
                m_init = INIT_RE.match(line)
                if m_init:
                    self.inits.append((m_init.group(1), m_init.group(2)))
                m_shut = SHUTDOWN_RE.match(line)
                if m_shut:
                    self.shutdowns.append((m_shut.group(1), m_shut.group(2)))
                self._cond.notify_all()
        with self._cond:
            self.eof = True
            self._cond.notify_all()

    def tail(self, n: int = 40) -> list[str]:
        with self._cond:
            return list(self.lines[-n:])

    def wait_prefix(self, prefix: str, *, after_index: int = 0, timeout: float = 120.0) -> tuple[int, str]:
        deadline = time.monotonic() + timeout
        with self._cond:
            idx = after_index
            while True:
                while idx < len(self.lines):
                    line = self.lines[idx]
                    if line.startswith(prefix):
                        return idx, line
                    idx += 1
                if self.eof:
                    raise AssertionError(
                        f"Process exited before emitting {prefix!r}. Tail:\n" + "\n".join(self.lines[-40:])
                    )
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise AssertionError(
                        f"Timed out waiting for {prefix!r}. Tail:\n" + "\n".join(self.lines[-40:])
                    )
                self._cond.wait(timeout=min(rem, 0.5))

    def wait_init(self, gen: str, *, timeout: float = 20.0) -> str:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for g, tok in self.inits:
                    if g == gen:
                        return tok
                if self.eof:
                    raise AssertionError(f"Process exited before GEN_INIT for {gen}. Tail:\n" + "\n".join(self.lines[-40:]))
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise AssertionError(f"Timed out waiting for GEN_INIT gen={gen}. Inits={self.inits}")
                self._cond.wait(timeout=min(rem, 0.25))

    def wait_shutdown(self, gen: str, token: str, *, timeout: float = 15.0) -> None:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                if (gen, token) in self.shutdowns:
                    return
                if self.eof:
                    raise AssertionError(
                        f"Process exited before GEN_SHUTDOWN ({gen}, {token}). Shutdowns={self.shutdowns}\nTail:\n"
                        + "\n".join(self.lines[-40:])
                    )
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise AssertionError(
                        f"Timed out waiting for GEN_SHUTDOWN ({gen}, {token}). Shutdowns={self.shutdowns}\nTail:\n"
                        + "\n".join(self.lines[-40:])
                    )
                self._cond.wait(timeout=min(rem, 0.25))

    def shutdown_count(self, gen: str, token: str | None = None) -> int:
        with self._cond:
            if token is None:
                return sum(1 for g, _ in self.shutdowns if g == gen)
            return sum(1 for g, t in self.shutdowns if g == gen and t == token)

    def init_count(self, gen: str) -> int:
        with self._cond:
            return sum(1 for g, _ in self.inits if g == gen)

    def listen_count(self) -> int:
        with self._cond:
            return sum(1 for line in self.lines if line.startswith("LISTEN "))


class ChunkedSseClient:
    """Minimal raw HTTP/1.1 chunked SSE reader for deterministic streaming tests."""

    def __init__(self, port: int, path: str, timeout: float = 15.0) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = bytearray()
        self._sse_buf = bytearray()
        self._eof = False

        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Accept: text/event-stream\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
        self.sock.sendall(req)

        raw_head = self._read_until(b"\r\n\r\n")
        head_lines = raw_head.decode("latin-1").split("\r\n")
        status_parts = head_lines[0].split(" ", 2)
        self.status = int(status_parts[1])
        self.headers: dict[str, str] = {}
        for line in head_lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                self.headers[k.strip().lower()] = v.strip()

        assert self.status == 200, f"SSE {path} returned {self.status}: {head_lines}"
        assert self.headers.get("content-type", "").startswith("text/event-stream"), self.headers
        assert "chunked" in self.headers.get("transfer-encoding", "").lower(), self.headers

    def _fill(self) -> None:
        data = self.sock.recv(4096)
        if not data:
            raise EOFError("Unexpected EOF while reading HTTP/1.1 chunked SSE stream")
        self._buf.extend(data)

    def _read_until(self, delim: bytes) -> bytes:
        while True:
            idx = self._buf.find(delim)
            if idx != -1:
                out = bytes(self._buf[:idx])
                del self._buf[: idx + len(delim)]
                return out
            self._fill()

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            self._fill()
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_chunk(self) -> bytes | None:
        if self._eof:
            return None
        size_line = self._read_until(b"\r\n").decode("ascii")
        size_hex = size_line.split(";", 1)[0].strip()
        size = int(size_hex, 16)
        if size == 0:
            # Consume optional trailer lines ending with empty CRLF.
            while True:
                line = self._read_until(b"\r\n")
                if line == b"":
                    break
            self._eof = True
            return None
        payload = self._read_exact(size)
        crlf = self._read_exact(2)
        assert crlf == b"\r\n", f"Invalid chunk terminator: {crlf!r}"
        return payload

    def next_event(self, timeout: float = 15.0) -> dict[str, str] | None:
        self.sock.settimeout(timeout)
        while True:
            sep = self._sse_buf.find(b"\n\n")
            if sep != -1:
                block = bytes(self._sse_buf[:sep]).decode("utf-8")
                del self._sse_buf[: sep + 2]
                data_lines = [ln[5:].lstrip(" ") for ln in block.split("\n") if ln.startswith("data:")]
                if not data_lines:
                    continue
                payload = "\n".join(data_lines)
                parsed: dict[str, str] = {}
                for part in payload.split("|"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        parsed[k] = v
                return parsed
            chunk = self._read_chunk()
            if chunk is None:
                assert len(self._sse_buf) == 0, f"Dangling incomplete SSE bytes at EOF: {self._sse_buf!r}"
                return None
            self._sse_buf.extend(chunk)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def http_request(port: int, method: str, path: str, timeout: float = 10.0) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, headers={"Accept-Encoding": "identity"})
        resp = conn.getresponse()
        body = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body
    finally:
        conn.close()


def parse_metric_value(metrics_text: str, metric_name: str) -> float:
    for line in metrics_text.splitlines():
        if line.startswith(metric_name + " "):
            return float(line.split(" ", 1)[1].strip())
    raise AssertionError(f"Metric {metric_name!r} not found in:\n{metrics_text}")


def wait_metric_equal(port: int, path: str, metric_name: str, expected: float, timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    last_val: float | None = None
    last_text = ""
    while time.monotonic() < deadline:
        status, _, body = http_request(port, "GET", path)
        assert status == 200, (path, status)
        last_text = body.decode("utf-8")
        last_val = parse_metric_value(last_text, metric_name)
        if last_val == expected:
            return last_text
        time.sleep(0.05)
    raise AssertionError(f"Expected {metric_name}=={expected}, got {last_val}\n{last_text}")


def atomic_write(path: Path, text: str) -> None:
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def copy_fixture(dest: Path) -> Path:
    shutil.copytree(FIXTURE_DIR, dest)
    pf_rel = os.path.relpath((ROOT / "platform" / "main.roc").resolve(), dest.resolve()).replace(os.sep, "/")
    main_roc = dest / "main.roc"
    main_roc.write_text(
        main_roc.read_text(encoding="utf-8").replace("../../../platform/main.roc", pf_rel),
        encoding="utf-8",
    )
    return main_roc


def stop_process(proc: subprocess.Popen[str], timeout: float = 20.0) -> int:
    if proc.poll() is None:
        proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise


def render_generation_source(template_source: str, label: str, note: str, formula_expr: str) -> str:
    out = template_source.replace('gen_label = "gen0"', f'gen_label = "{label}"', 1)
    out = out.replace('state_note = "alpha-v0"', f'state_note = "{note}"', 1)
    out = out.replace(
        'step_formula = |step| "g0-code:${(step * 10 + 1).to_str()}"',
        f"step_formula = |step| {formula_expr}",
        1,
    )
    assert label in out and note in out and formula_expr in out, "Generation template substitution failed"
    return out


def verify_dev_inspector(port: int, expected_gen: int, *, expect_error: bool = False) -> dict:
    # 1. HTML inspector page + HEAD + 405 enforcement
    status, hdrs, body = http_request(port, "GET", "/_dev")
    assert status == 200, status
    assert "text/html" in hdrs.get("content-type", ""), hdrs
    assert hdrs.get("cache-control") == "no-store", hdrs
    for marker in (b"Application inspector", b"/_dev/status", b"/_dev/data", b"/_dev/metrics"):
        assert marker in body, f"Missing {marker!r} in /_dev"

    for path in ("/_dev", "/_dev/status", "/_dev/data", "/_dev/metrics"):
        h_status, _, h_body = http_request(port, "HEAD", path)
        assert (h_status, h_body) == (200, b""), (path, h_status, len(h_body))
        p_status, p_hdrs, _ = http_request(port, "POST", path)
        assert p_status == 405, (path, p_status)
        assert p_hdrs.get("allow") == "GET, HEAD", (path, p_hdrs)

    # 2. /_dev/status JSON (generation, error, generated route + view catalogs)
    status, hdrs, body = http_request(port, "GET", "/_dev/status")
    assert status == 200, status
    assert hdrs.get("content-type") == "application/json", hdrs
    assert hdrs.get("cache-control") == "no-store", hdrs
    info = json.loads(body.decode("utf-8"))
    assert info["generation"] == expected_gen, info
    if expect_error:
        assert isinstance(info["error"], str) and len(info["error"]) > 0, info
    else:
        assert info["error"] is None, info
    catalogs = info["catalogs"]
    assert "routes" in catalogs and "views" in catalogs, catalogs
    route_names = {r["name"] for r in catalogs["routes"]["routes"]}
    assert {"home", "info", "stream"}.issubset(route_names), route_names
    template_names = {t["name"] for t in catalogs["views"]["templates"]}
    assert "Panel" in template_names, template_names

    # 3. /_dev/data read-only schema-only inspection (never leaking row contents)
    status, hdrs, body = http_request(port, "GET", "/_dev/data")
    assert status == 200, status
    assert hdrs.get("content-type") == "application/json", hdrs
    assert hdrs.get("cache-control") == "no-store", hdrs
    assert b"PRIVATE_ROW_SECRET_999" not in body, "Database row data leaked via /_dev/data!"
    schema = json.loads(body.decode("utf-8"))
    assert schema["state"] == "open", schema
    tables = {t["name"]: t["columns"] for t in schema["tables"]}
    assert "items" in tables, tables
    cols = {c["name"]: c for c in tables["items"]}
    assert cols["id"]["primary_key"] == 1 and cols["label"]["type"] == "TEXT", cols

    # 4. /_dev/metrics OpenMetrics exposition
    status, hdrs, body = http_request(port, "GET", "/_dev/metrics")
    assert status == 200, status
    assert hdrs.get("content-type", "").startswith("application/openmetrics-text"), hdrs
    assert body.endswith(b"# EOF\n"), body[-40:]
    text = body.decode("utf-8")
    for metric in (
        "roc_web_responses_total",
        "roc_web_terminations_total",
        "roc_web_transport_streams_active",
        "roc_web_transport_connections_active",
    ):
        assert metric in text, f"Missing {metric} in /_dev/metrics"

    return info


def run_dev_generation_retention_test(system_libs: bool) -> dict:
    with tempfile.TemporaryDirectory(prefix="gen-stream-") as work_str:
        work = Path(work_str)
        app_dir = work / "app"
        gate_dir = work / "gates"
        gate_dir.mkdir()
        main_roc = copy_fixture(app_dir)
        base_source = main_roc.read_text(encoding="utf-8")

        db_path = work / "private.db"
        with sqlite3.connect(db_path) as conn:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL) STRICT")
            conn.execute("INSERT INTO items VALUES (1, 'PRIVATE_ROW_SECRET_999')")

        dev_bin = work / ("gen-dev-server.exe" if os.name == "nt" else "gen-dev-server")
        cmd = [sys.executable, str(WEB_CLI), "dev", str(main_roc), "-o", str(dev_bin)]
        if system_libs:
            cmd.append("--system-libs")

        env = native_tool_env(
            {
                "ROC_WEB_PORT": "0",
                "ROC_WEB_DB": str(db_path),
                "GEN_GATE_DIR": str(gate_dir),
            }
        )
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        log = ProcessLog(proc)
        s0: ChunkedSseClient | None = None
        s1: ChunkedSseClient | None = None
        s2: ChunkedSseClient | None = None

        try:
            idx_listen, listen_line = log.wait_prefix("LISTEN ", timeout=300.0)
            port = int(listen_line.split()[1])
            tok0 = log.wait_init("gen0")

            # Phase A: Gen 0 baseline handler + full operator inspection
            st, _, body = http_request(port, "GET", "/info")
            assert st == 200 and json.loads(body) == {"gen": "gen0", "token": tok0, "note": "alpha-v0"}, (st, body)

            st, _, html_g0 = http_request(port, "GET", "/")
            assert st == 200 and f'data-gen="gen0" data-token="{tok0}"'.encode() in html_g0, html_g0
            assert b'<p id="note">alpha-v0</p>' in html_g0

            verify_dev_inspector(port, expected_gen=0, expect_error=False)
            wait_metric_equal(port, "/_dev/metrics", "roc_web_transport_streams_active", 0.0)

            # Phase B: Open old-generation SSE stream S0 on Gen 0
            s0 = ChunkedSseClient(port, "/stream/s0")
            ev_s0_0 = s0.next_event()
            assert ev_s0_0 is not None
            assert ev_s0_0["phase"] == "0"
            assert ev_s0_0["stream"] == "s0"
            assert ev_s0_0["gen"] == "gen0"
            assert ev_s0_0["token"] == tok0
            assert ev_s0_0["note"] == "alpha-v0"
            assert ev_s0_0["calc"] == "g0-code:1"
            nonce0 = ev_s0_0["nonce"]
            assert len(nonce0) == 32

            wait_metric_equal(port, "/_dev/metrics", "roc_web_transport_streams_active", 1.0)

            # Phase C: Hot-swap to Gen 1 while S0 stays open and pinned to Gen 0
            gen1_source = render_generation_source(
                base_source,
                label="gen1",
                note="beta-v1",
                formula_expr='"g1-code:${(step * 100 + 2).to_str()}"',
            )
            atomic_write(main_roc, gen1_source)
            idx_r1, reload1_line = log.wait_prefix("Reload ready:", after_index=idx_listen + 1, timeout=120.0)
            rev1 = int(reload1_line.split(":", 1)[1].strip())
            assert rev1 == 1, reload1_line
            assert log.listen_count() == 1, "Listener must not restart across generation swaps"

            # Trigger poll_generation() via ordinary request -> new handler sees Gen 1
            st, _, body = http_request(port, "GET", "/info")
            tok1 = log.wait_init("gen1")
            assert tok1 != tok0
            assert st == 200 and json.loads(body) == {"gen": "gen1", "token": tok1, "note": "beta-v1"}, (st, body)

            st, _, html_g1 = http_request(port, "GET", "/")
            assert st == 200 and f'data-gen="gen1" data-token="{tok1}"'.encode() in html_g1
            assert b'<p id="note">beta-v1</p>' in html_g1

            verify_dev_inspector(port, expected_gen=rev1, expect_error=False)

            # Open new-generation stream S1 on Gen 1 concurrently with old stream S0
            s1 = ChunkedSseClient(port, "/stream/s1")
            ev_s1_0 = s1.next_event()
            assert ev_s1_0 is not None
            assert ev_s1_0["phase"] == "0"
            assert ev_s1_0["stream"] == "s1"
            assert ev_s1_0["gen"] == "gen1"
            assert ev_s1_0["token"] == tok1
            assert ev_s1_0["note"] == "beta-v1"
            assert ev_s1_0["calc"] == "g1-code:2"
            nonce1 = ev_s1_0["nonce"]
            assert nonce1 != nonce0

            wait_metric_equal(port, "/_dev/metrics", "roc_web_transport_streams_active", 2.0)

            # Critical retention proof: Gen 0 MUST NOT shut down while S0 is open
            time.sleep(0.25)
            assert log.shutdown_count("gen0") == 0, f"Gen 0 shut down prematurely while S0 active! {log.shutdowns}"
            assert log.shutdown_count("gen1") == 0

            # Phase D: Unblock S0 -> must complete on Gen 0's own code & retained state, then retire Gen 0 once
            atomic_write(gate_dir / "s0.release", "after-gen1-swap")
            ev_s0_1 = s0.next_event()
            ev_s0_2 = s0.next_event()
            ev_s0_eof = s0.next_event()
            s0.close()
            s0 = None

            assert ev_s0_1 is not None and ev_s0_2 is not None and ev_s0_eof is None
            assert ev_s0_1["phase"] == "1" and ev_s0_1["gen"] == "gen0" and ev_s0_1["token"] == tok0
            assert ev_s0_1["note"] == "alpha-v0" and ev_s0_1["nonce"] == nonce0
            assert ev_s0_1["calc"] == "g0-code:11", ev_s0_1
            assert ev_s0_1["gate"] == "after-gen1-swap", ev_s0_1
            assert int(ev_s0_1["polls"]) >= 1, ev_s0_1

            assert ev_s0_2["phase"] == "2" and ev_s0_2["gen"] == "gen0" and ev_s0_2["token"] == tok0
            assert ev_s0_2["note"] == "alpha-v0" and ev_s0_2["nonce"] == nonce0
            assert ev_s0_2["calc"] == "g0-code:21", ev_s0_2

            log.wait_shutdown("gen0", tok0)
            assert log.shutdown_count("gen0", tok0) == 1, log.shutdowns
            assert log.shutdown_count("gen1") == 0, log.shutdowns
            wait_metric_equal(port, "/_dev/metrics", "roc_web_transport_streams_active", 1.0)

            # Phase E: Failed build preserves dynamic Gen 1 + surfaces error in /_dev/status
            broken_source = gen1_source.replace('state_note = "beta-v1"', "state_note = undefined_symbol_for_test")
            atomic_write(main_roc, broken_source)
            idx_fail, _ = log.wait_prefix("Build failed, previous generation still serves", after_index=idx_r1 + 1, timeout=120.0)
            verify_dev_inspector(port, expected_gen=rev1, expect_error=True)

            st, _, body = http_request(port, "GET", "/info")
            assert st == 200 and json.loads(body) == {"gen": "gen1", "token": tok1, "note": "beta-v1"}
            assert log.shutdown_count("gen1") == 0

            # Phase F: Dynamic-to-dynamic hot swap (Gen 1 .dylib/.so pinned by S1 -> Gen 2 .dylib/.so)
            gen2_source = render_generation_source(
                base_source,
                label="gen2",
                note="gamma-v2",
                formula_expr='"g2-code:${(step * 1000 + 3).to_str()}"',
            )
            atomic_write(main_roc, gen2_source)
            _, reload2_line = log.wait_prefix("Reload ready:", after_index=idx_fail + 1, timeout=120.0)
            rev2 = int(reload2_line.split(":", 1)[1].strip())
            assert rev2 > rev1, (rev1, rev2)
            assert log.listen_count() == 1

            st, _, body = http_request(port, "GET", "/info")
            tok2 = log.wait_init("gen2")
            assert tok2 not in {tok0, tok1}
            assert st == 200 and json.loads(body) == {"gen": "gen2", "token": tok2, "note": "gamma-v2"}
            verify_dev_inspector(port, expected_gen=rev2, expect_error=False)

            s2 = ChunkedSseClient(port, "/stream/s2")
            ev_s2_0 = s2.next_event()
            assert ev_s2_0 is not None
            assert ev_s2_0["gen"] == "gen2" and ev_s2_0["token"] == tok2 and ev_s2_0["calc"] == "g2-code:3"
            nonce2 = ev_s2_0["nonce"]
            wait_metric_equal(port, "/_dev/metrics", "roc_web_transport_streams_active", 2.0)

            # Dynamic Gen 1 shared module must stay loaded and un-retired while S1 is active
            time.sleep(0.25)
            assert log.shutdown_count("gen1") == 0, f"Dynamic Gen 1 shut down while S1 active! {log.shutdowns}"
            assert log.shutdown_count("gen2") == 0

            # Unblock S1 -> completes on dynamic Gen 1 code & state, then retires Gen 1 once
            atomic_write(gate_dir / "s1.release", "after-gen2-swap")
            ev_s1_1 = s1.next_event()
            ev_s1_2 = s1.next_event()
            ev_s1_eof = s1.next_event()
            s1.close()
            s1 = None

            assert ev_s1_1 is not None and ev_s1_2 is not None and ev_s1_eof is None
            assert ev_s1_1["gen"] == "gen1" and ev_s1_1["token"] == tok1 and ev_s1_1["nonce"] == nonce1
            assert ev_s1_1["calc"] == "g1-code:102" and ev_s1_1["gate"] == "after-gen2-swap"
            assert int(ev_s1_1["polls"]) >= 1
            assert ev_s1_2["gen"] == "gen1" and ev_s1_2["token"] == tok1 and ev_s1_2["nonce"] == nonce1
            assert ev_s1_2["calc"] == "g1-code:202"

            log.wait_shutdown("gen1", tok1)
            assert log.shutdown_count("gen1", tok1) == 1, log.shutdowns
            assert log.shutdown_count("gen0", tok0) == 1, log.shutdowns
            assert log.shutdown_count("gen2") == 0, log.shutdowns

            # Finish S2 on current Gen 2 (must NOT shut down Gen 2 while it remains current)
            atomic_write(gate_dir / "s2.release", "finish-gen2")
            ev_s2_1 = s2.next_event()
            ev_s2_2 = s2.next_event()
            ev_s2_eof = s2.next_event()
            s2.close()
            s2 = None
            assert ev_s2_1 is not None and ev_s2_2 is not None and ev_s2_eof is None
            assert ev_s2_1["gen"] == "gen2" and ev_s2_1["token"] == tok2 and ev_s2_1["nonce"] == nonce2
            assert ev_s2_1["calc"] == "g2-code:1003" and ev_s2_2["calc"] == "g2-code:2003"

            wait_metric_equal(port, "/_dev/metrics", "roc_web_transport_streams_active", 0.0)
            time.sleep(0.1)
            assert log.shutdown_count("gen2") == 0, "Current generation should remain live until process stop"
        finally:
            for stream in (s0, s1, s2):
                if stream is not None:
                    stream.close()
            rc = stop_process(proc)

        assert rc == 0, f"Dev server exited with {rc}. Tail:\n" + "\n".join(log.tail())
        # Give reader thread a brief moment to drain final buffered lines after process exit.
        log._thread.join(timeout=5.0)

        assert log.listen_count() == 1
        assert (log.init_count("gen0"), log.init_count("gen1"), log.init_count("gen2")) == (1, 1, 1), log.inits
        assert log.shutdown_count("gen0", tok0) == 1, log.shutdowns
        assert log.shutdown_count("gen1", tok1) == 1, log.shutdowns
        assert log.shutdown_count("gen2", tok2) == 1, log.shutdowns
        assert len(log.shutdowns) == 3, log.shutdowns

        return {
            "dev_generations": ["gen0", "gen1", "gen2"],
            "reloads": [rev1, rev2],
            "s0_polls": int(ev_s0_1["polls"]),
            "s1_polls": int(ev_s1_1["polls"]),
            "shutdowns": len(log.shutdowns),
        }


def run_production_inspector_boundary_test(system_libs: bool) -> dict:
    with tempfile.TemporaryDirectory(prefix="gen-prod-") as work_str:
        work = Path(work_str)
        prod_bin = work / ("gen-prod-server.exe" if os.name == "nt" else "gen-prod-server")
        cmd = [sys.executable, str(WEB_CLI), "build", str(FIXTURE_DIR / "main.roc"), "-o", str(prod_bin)]
        if system_libs:
            cmd.append("--system-libs")
        subprocess.run(cmd, cwd=ROOT, env=native_tool_env(), check=True)

        db_path = work / "private.db"
        with sqlite3.connect(db_path) as conn:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL) STRICT")
            conn.execute("INSERT INTO items VALUES (1, 'PROD_SECRET_ROW')")

        dummy_info = work / "status.json"
        dummy_info.write_text('{"generation":99,"error":null,"catalogs":{}}\n', encoding="utf-8")
        dummy_manifest = work / "manifest"
        dummy_manifest.write_text("0\n/nonexistent/module.so\n99\n", encoding="utf-8")

        env = {
            **os.environ,
            "ROC_WEB_PORT": "0",
            "ROC_WEB_DB": str(db_path),
            "ROC_WEB_METRICS": "/metrics",
            "ROC_WEB_DEV_INFO": str(dummy_info),
            "ROC_WEB_DEV_MANIFEST": str(dummy_manifest),
        }
        env.pop("GEN_GATE_DIR", None)

        proc = subprocess.Popen(
            [str(prod_bin)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        log = ProcessLog(proc)
        try:
            _, listen_line = log.wait_prefix("LISTEN ", timeout=20.0)
            port = int(listen_line.split()[1])
            tok0 = log.wait_init("gen0")

            # Production binary MUST NOT expose /_dev* endpoints
            for dev_path in ("/_dev", "/_dev/status", "/_dev/data", "/_dev/metrics"):
                st, _, _ = http_request(port, "GET", dev_path)
                assert st == 404, f"Production build unexpectedly exposed {dev_path} with status {st}"

            # Production explicit ROC_WEB_METRICS works normally
            st, hdrs, metrics_body = http_request(port, "GET", "/metrics")
            assert st == 200 and hdrs.get("content-type", "").startswith("application/openmetrics-text")
            assert b"roc_web_responses_total" in metrics_body and metrics_body.endswith(b"# EOF\n")

            # App endpoints and SSE stream work without gate dir
            st, _, info_body = http_request(port, "GET", "/info")
            assert st == 200 and json.loads(info_body) == {"gen": "gen0", "token": tok0, "note": "alpha-v0"}

            stream = ChunkedSseClient(port, "/stream/prod")
            try:
                events = []
                while True:
                    ev = stream.next_event()
                    if ev is None:
                        break
                    events.append(ev)
            finally:
                stream.close()
            assert [e["phase"] for e in events] == ["0", "1", "2"], events
            assert all(e["gen"] == "gen0" and e["token"] == tok0 for e in events), events
        finally:
            rc = stop_process(proc)

        assert rc == 0, f"Production binary exited with {rc}. Tail:\n" + "\n".join(log.tail())
        log._thread.join(timeout=5.0)
        assert log.init_count("gen0") == 1, log.inits
        assert log.shutdown_count("gen0", tok0) == 1, log.shutdowns
        assert len(log.shutdowns) == 1, log.shutdowns
        return {"prod_dev_routes_404": 4, "prod_stream_events": len(events), "prod_shutdowns": 1}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--system-libs", action="store_true", help="Pass --system-libs to ./web dev and ./web build")
    args = ap.parse_args(argv)

    # 1. Verify the checked fixture itself type-checks cleanly via ./web check
    subprocess.run(
        [sys.executable, str(WEB_CLI), "check", str(FIXTURE_DIR / "main.roc")],
        cwd=ROOT,
        env=native_tool_env(),
        check=True,
    )

    # 2. Run dev generation retention + operator inspection E2E
    dev_receipt = run_dev_generation_retention_test(args.system_libs)

    # 3. Run production boundary verification
    prod_receipt = run_production_inspector_boundary_test(args.system_libs)

    summary = {"ok": True, **dev_receipt, **prod_receipt}
    print(
        "Generation retention, dynamic module retirement (exact-once shutdown!), "
        "and dev/prod operator inspection passed: " + json.dumps(summary, sort_keys=True),
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
