#!/usr/bin/env python3
"""End-to-end verification suite for the optional Roc passkeys integration.

Covers:
1. Zig unit tests: all 80 upstream uzyn/passcay tests + verifier.zig + C ABI FFI tests,
   plus static library (`libpasskeys.a`), CMake object (`zig build-obj`), and CLI binary builds.
2. Roc 0.1.0 checks & unit tests: `integrations/passkeys/main.roc` package + `example/main.roc`.
3. Base host isolation: compiled base host does NOT link `rf_passkeys_effect` and refuses
   `NativeEffect` with 503 `verifier_unavailable` unless opted in.
4. Real headless Chromium CDP virtual authenticator E2E against a compiled native Roc+Zig app:
   - WebAuthn registration (`navigator.credentials.create`) + SQLite COSE public-key persistence
   - Single-use challenge consumption & registration replay refusal
   - WebAuthn assertion (`navigator.credentials.get`) + `Session.create!` `__Host-session` cookie
   - Authenticated `Session.lookup!` (`/api/me`, `/api/credentials`) & hashed `web_sessions` check
   - Assertion replay refusal, expired challenge refusal, and mismatched-origin refusal
   - Discoverable (usernameless) assertion
   - Persistence across server restart on same port + same SQLite database + CSRF logout
   - Synced passkey (`BE=1`) high-water counter & regression signaling vs device-bound (`BE=0`)
     strict monotonic counter regression rejection.
"""
from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import urlparse


ROOT = Path(__file__).resolve().parent.parent
PASSKEYS_DIR = ROOT / "integrations" / "passkeys"
PASSKEYS_NATIVE = PASSKEYS_DIR / "native"
PASSKEYS_VENDOR = PASSKEYS_DIR / "vendor"
PASSKEYS_EXAMPLE = PASSKEYS_DIR / "example" / "main.roc"


def build_env() -> dict[str, str]:
    env = dict(os.environ)
    if platform.system() == "Darwin" and platform.machine().lower() in {"arm64", "aarch64"}:
        hb = "/opt/homebrew/bin"
        if Path(hb).is_dir():
            env["PATH"] = f"{hb}:{env.get('PATH', '')}"
    return env


def run_checked(argv, *, cwd=None, env=None, input_text=None, timeout=180):
    proc = subprocess.run(
        [str(x) for x in argv],
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Command failed ({proc.returncode}): {argv}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )
    return proc


def find_chrome() -> str:
    candidates = [
        os.environ.get("CHROME_BIN", ""),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        shutil.which("google-chrome") or "",
        shutil.which("chromium") or "",
        shutil.which("chromium-browser") or "",
    ]
    for path in candidates:
        if path and Path(path).is_file():
            return path
    raise RuntimeError("No Chrome/Chromium binary found (set CHROME_BIN to override)")


def reserve_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_roc_server(binary: Path, port: int, extra_env: dict[str, str]) -> subprocess.Popen:
    env = {
        **build_env(),
        "ROC_WEB_ADDRESS": "127.0.0.1",
        "ROC_WEB_PORT": str(port),
        **extra_env,
    }
    proc = subprocess.Popen(
        [str(binary)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stderr_chunks: list[str] = []

    def drain_stream(stream, sink=None):
        try:
            for line in stream:
                if sink is not None:
                    sink.append(line)
        except ValueError:
            pass

    assert proc.stdout is not None and proc.stderr is not None
    threading.Thread(target=drain_stream, args=(proc.stdout,), daemon=True).start()
    threading.Thread(target=drain_stream, args=(proc.stderr, stderr_chunks), daemon=True).start()

    deadline = time.monotonic() + 15.0
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"Roc server exited prematurely (rc={proc.returncode}): {''.join(stderr_chunks)}"
                )
            try:
                status, body, _ = http_json(port, "GET", "/health")
                if status == 200 and body == "ok":
                    return proc
            except OSError:
                pass
            time.sleep(0.05)
        raise TimeoutError(f"Roc server did not answer /health on port {port}: {''.join(stderr_chunks)}")
    except BaseException:
        stop_proc(proc)
        raise


def stop_proc(proc: subprocess.Popen, *, expect_zero: bool = False) -> int:
    try:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                rc = proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait(timeout=5)
        else:
            rc = proc.returncode
    finally:
        for stream in (proc.stdout, proc.stderr, proc.stdin):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    if expect_zero and rc != 0:
        raise AssertionError(f"Expected clean exit code 0, got {rc}")
    return rc


def db_query(db_path: Path, sql: str, params=()):
    with closing(sqlite3.connect(db_path)) as con:
        return con.execute(sql, params).fetchall()


def db_exec(db_path: Path, sql: str, params=()) -> None:
    with closing(sqlite3.connect(db_path)) as con:
        con.execute(sql, params)
        con.commit()


def http_json(port: int, method: str, path: str, body=None, headers=None) -> tuple[int, object, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        hdrs = dict(headers or {})
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("content-type", "application/json")
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            parsed = data
        return resp.status, parsed, {k.lower(): v for k, v in resp.getheaders()}
    finally:
        conn.close()


class SimpleCDPClient:
    """Minimal pure-stdlib RFC 6455 WebSocket + Chrome DevTools Protocol client."""

    def __init__(self, ws_url: str, timeout: float = 20.0):
        parsed = urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = bytearray()
        self._next_id = 0
        self._events: list[dict] = []

        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        while b"\r\n\r\n" not in self._buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("EOF during WebSocket handshake")
            self._buf.extend(chunk)
        head_end = self._buf.index(b"\r\n\r\n")
        head = bytes(self._buf[:head_end]).decode("iso-8859-1")
        del self._buf[: head_end + 4]
        if "101 " not in head.splitlines()[0]:
            raise RuntimeError(f"WebSocket upgrade failed: {head}")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in head:
            raise RuntimeError("Invalid Sec-WebSocket-Accept header")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("Unexpected EOF on CDP WebSocket")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = secrets.token_bytes(4)
        header = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> str:
        fragments: list[bytes] = []
        while True:
            b0, b1 = self._read_exact(2)
            fin = (b0 & 0x80) != 0
            opcode = b0 & 0x0F
            masked = (b1 & 0x80) != 0
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            data = self._read_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise RuntimeError("CDP WebSocket closed by browser")
            if opcode == 0x9:
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:
                continue
            fragments.append(data)
            if fin:
                return b"".join(fragments).decode("utf-8")

    def call(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        req_id = self._next_id
        msg = {"id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send_frame(0x1, json.dumps(msg).encode("utf-8"))
        while True:
            raw = self._recv_message()
            obj = json.loads(raw)
            if obj.get("id") == req_id:
                if "error" in obj:
                    raise RuntimeError(f"CDP {method} failed: {obj['error']}")
                return obj.get("result", {})
            self._events.append(obj)

    def navigate(self, url: str) -> None:
        self.call("Page.enable")
        self._events.clear()
        self.call("Page.navigate", {"url": url})
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            # Check buffered events first
            for idx, ev in enumerate(self._events):
                if ev.get("method") == "Page.loadEventFired":
                    del self._events[idx]
                    return
            # Evaluate document.readyState as a reliable cross-version completion check
            res = self.evaluate("document.readyState + '|' + window.location.href")
            if isinstance(res, str) and res.startswith("complete|") and url in res:
                return
            time.sleep(0.05)
        raise TimeoutError(f"Timed out waiting for navigation to {url}")

    def evaluate(self, expression: str):
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": True,
                "returnByValue": True,
            },
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception in {expression!r}: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")


class HeadlessChrome:
    def __init__(self, chrome_bin: str, user_data_dir: Path):
        self.proc = subprocess.Popen(
            [
                chrome_bin,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--disable-extensions",
                "--no-first-run",
                "--no-default-browser-check",
                "--remote-debugging-port=0",
                f"--user-data-dir={user_data_dir}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stderr is not None
        stderr_lines: list[str] = []
        ws_browser_url = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            line = self.proc.stderr.readline()
            if not line:
                break
            stderr_lines.append(line)
            m = re.search(r"DevTools listening on (ws://\S+)", line)
            if m:
                ws_browser_url = m.group(1)
                break
        if not ws_browser_url:
            self.close()
            raise RuntimeError(f"Chrome did not expose DevTools endpoint: {''.join(stderr_lines)}")

        parsed = urlparse(ws_browser_url)
        self.debug_host = parsed.hostname or "127.0.0.1"
        self.debug_port = parsed.port
        assert self.debug_port is not None

        # Drain remaining stderr so Chrome cannot block on pipe buffer.
        def drain():
            assert self.proc.stderr is not None
            try:
                for _ in self.proc.stderr:
                    pass
            except ValueError:
                pass

        threading.Thread(target=drain, daemon=True).start()

    def connect_page(self) -> SimpleCDPClient:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            conn = http.client.HTTPConnection(self.debug_host, self.debug_port, timeout=5)
            try:
                conn.request("GET", "/json/list")
                resp = conn.getresponse()
                targets = json.loads(resp.read().decode("utf-8"))
            finally:
                conn.close()
            for t in targets:
                if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                    return SimpleCDPClient(t["webSocketDebuggerUrl"])
            time.sleep(0.05)
        raise RuntimeError("No debuggable Chrome page target found")

    def close(self) -> None:
        stop_proc(self.proc)


class PasskeysIntegrationTests(unittest.TestCase):
    temp_dir: tempfile.TemporaryDirectory
    work_dir: Path
    helper_bin: Path
    app_bin: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory(prefix="roc-passkeys-test-")
        cls.addClassCleanup(cls.temp_dir.cleanup)
        cls.work_dir = Path(cls.temp_dir.name)
        zig_prefix = cls.work_dir / "zig-out"
        zig_cache = cls.work_dir / "zig-cache"

        # Build passkeys static library & helper binary into temp prefix (keeps repo clean).
        run_checked(
            [
                "zig",
                "build",
                "-Doptimize=ReleaseSafe",
                "--prefix",
                zig_prefix,
                "--cache-dir",
                zig_cache,
            ],
            cwd=PASSKEYS_NATIVE,
            env=build_env(),
        )
        cls.helper_bin = zig_prefix / "bin" / "passkeys-verify"
        cls.static_lib = zig_prefix / "lib" / "libpasskeys.a"
        assert cls.helper_bin.is_file(), f"Missing {cls.helper_bin}"
        assert cls.static_lib.is_file(), f"Missing {cls.static_lib}"

        # Build the real native Roc+Zig application binary via ./web build.
        cls.app_bin = cls.work_dir / "passkeys-demo"
        cmd = [sys.executable, ROOT / "web", "build"]
        if (ROOT / ".build" / "vendor" / "llhttp" / "CMakeLists.txt").is_file() and (
            ROOT / ".build" / "tls" / "include" / "openssl" / "ssl.h"
        ).is_file():
            pass  # use prebuilt locked vendor libraries if available
        else:
            cmd.append("--system-libs")
        if platform.system() == "Darwin":
            # Prefer fast system libs if pkg-config finds them; else default locked vendor.
            if "--system-libs" not in cmd:
                pkg = subprocess.run(
                    ["pkg-config", "--exists", "libuv", "libllhttp", "libnghttp2", "openssl", "libcurl", "sqlite3"],
                    env=build_env(),
                    capture_output=True,
                )
                if pkg.returncode == 0:
                    cmd.append("--system-libs")
        cmd.extend([PASSKEYS_EXAMPLE, "-o", cls.app_bin])
        run_checked(cmd, cwd=ROOT, env=build_env(), timeout=240)
        assert cls.app_bin.is_file(), f"Missing built app binary {cls.app_bin}"

    def test_01_zig_passcay_and_verifier_tests(self) -> None:
        zig_cache = self.work_dir / "zig-test-cache"
        run_checked(
            ["zig", "build", "test", "--cache-dir", zig_cache],
            cwd=PASSKEYS_NATIVE,
            env=build_env(),
        )

        # Verify static library exports the optional C ABI symbol.
        nm = run_checked(["nm", "-gU", self.static_lib], env=build_env())
        self.assertIn("rf_passkeys_effect", nm.stdout)

        # Verify the CMake zig build-obj invocation compiles cleanly and exports rf_passkeys_effect.
        obj_path = self.work_dir / "rf-passkeys-cmake-check.o"
        run_checked(
            [
                "zig",
                "build-obj",
                "-O",
                "ReleaseSafe",
                "-lc",
                "-fPIC",
                "-fno-compiler-rt",
                f"-femit-bin={obj_path}",
                "--dep",
                "passcay",
                "--dep",
                "zbor",
                f"-Mroot={PASSKEYS_NATIVE / 'passkeys_ffi.zig'}",
                "--dep",
                "zbor",
                f"-Mpasscay={PASSKEYS_VENDOR / 'passcay' / 'src' / 'public.zig'}",
                f"-Mzbor={PASSKEYS_VENDOR / 'zbor' / 'src' / 'main.zig'}",
            ],
            env=build_env(),
        )
        nm_obj = run_checked(["nm", "-gU", obj_path], env=build_env())
        self.assertIn("rf_passkeys_effect", nm_obj.stdout)

        # Smoke-test CLI helper directly.
        chal_res = run_checked(
            [self.helper_bin, "passkeys.generate_challenge"],
            input_text="{}",
            env=build_env(),
        )
        chal_data = json.loads(chal_res.stdout)
        self.assertIn("ok", chal_data)
        self.assertEqual(len(chal_data["ok"]["challenge"]), 43)

    def test_02_roc_package_and_example_unit_tests(self) -> None:
        run_checked(["roc", "check", PASSKEYS_DIR / "main.roc"], cwd=ROOT, env=build_env())
        run_checked(["roc", "test", PASSKEYS_DIR / "Passkeys.roc"], cwd=ROOT, env=build_env())
        run_checked(["roc", "check", PASSKEYS_EXAMPLE], cwd=ROOT, env=build_env())
        run_checked(["roc", "test", PASSKEYS_EXAMPLE], cwd=ROOT, env=build_env())

    def test_03_base_host_keeps_passkeys_out_unless_opted_in(self) -> None:
        # Base host binary built without RF_ENABLE_PASSKEYS must NOT contain rf_passkeys_effect.
        nm = subprocess.run(["nm", "-gU", str(self.app_bin)], capture_output=True, text=True, env=build_env())
        self.assertNotIn("rf_passkeys_effect", nm.stdout)

        # Running example app in NativeEffect mode (no PASSKEY_VERIFIER_BIN) against base host
        # must cleanly fail with 503 verifier_unavailable (unsupported_operation).
        port = reserve_free_port()
        db_path = self.work_dir / "base_host_check.sqlite"
        proc = start_roc_server(
            self.app_bin,
            port,
            {
                "ROC_WEB_DB": str(db_path),
                "PASSKEY_RP_ID": "localhost",
                "PASSKEY_ORIGINS": f"http://localhost:{port}",
                "PASSKEY_VERIFIER_BIN": "",
            },
        )
        try:
            status, body, _ = http_json(
                port,
                "POST",
                "/passkeys/register/begin",
                {"actor": "alice", "display_name": "Alice"},
            )
            self.assertEqual(status, 503, (status, body))
            self.assertIsInstance(body, dict)
            self.assertIn("verifier_unavailable", body["error"])
            self.assertIn("unsupported_operation", body["error"])
        finally:
            stop_proc(proc, expect_zero=True)

    def test_04_chromium_cdp_e2e_passkeys_persistence_and_security(self) -> None:
        chrome_bin = find_chrome()
        port = reserve_free_port()
        origin = f"http://localhost:{port}"
        db_path = self.work_dir / "e2e_passkeys.sqlite"
        chrome_profile = self.work_dir / "chrome-profile"
        chrome_profile.mkdir(parents=True, exist_ok=True)

        server_env = {
            "ROC_WEB_DB": str(db_path),
            "PASSKEY_RP_ID": "localhost",
            "PASSKEY_RP_NAME": "Roc Localhost RP",
            "PASSKEY_ORIGINS": origin,
            "PASSKEY_CHALLENGE_TTL": "120",
            "PASSKEY_SESSION_TTL": "3600",
            "PASSKEY_REQUIRE_UV": "true",
            "PASSKEY_STRICT_SYNCED_COUNTER": "false",
            "PASSKEY_VERIFIER_BIN": str(self.helper_bin),
        }

        server = start_roc_server(self.app_bin, port, server_env)
        chrome = HeadlessChrome(chrome_bin, chrome_profile)
        cdp: SimpleCDPClient | None = None
        wrong_server: subprocess.Popen | None = None
        try:
            cdp = chrome.connect_page()
            cdp.call("Network.enable")
            cdp.call("WebAuthn.enable", {"enableUI": False})

            # Create a synced-passkey virtual authenticator (BE=1, BS=1) first.
            auth_synced = cdp.call(
                "WebAuthn.addVirtualAuthenticator",
                {
                    "options": {
                        "protocol": "ctap2",
                        "transport": "internal",
                        "hasResidentKey": True,
                        "hasUserVerification": True,
                        "isUserVerified": True,
                        "automaticPresenceSimulation": True,
                        "defaultBackupEligibility": True,
                        "defaultBackupState": True,
                    }
                },
            )["authenticatorId"]

            cdp.navigate(f"{origin}/")
            self.assertTrue(cdp.evaluate("window.isSecureContext"), "localhost must be a Secure Context")

            # 1. Unauthenticated /api/me -> 401
            me0 = cdp.evaluate("window.fetchMe()")
            self.assertEqual(me0["status"], 401, me0)

            # 2. Register synced passkey for "alice" via real navigator.credentials.create
            reg = cdp.evaluate("window.registerPasskey('alice', 'Alice Synced')")
            self.assertEqual(reg["status"], 201, reg)
            cred_id = reg["body"]["credential_id"]
            self.assertEqual(reg["body"]["actor"], "alice")
            self.assertEqual(reg["body"]["rp_id"], "localhost")
            self.assertEqual(reg["body"]["origin"], origin)
            self.assertEqual(reg["body"]["algorithm"], -7)  # ES256
            self.assertTrue(reg["body"]["backup_eligible"], reg["body"])
            self.assertTrue(reg["body"]["backup_state"], reg["body"])

            # Verify public key persisted in SQLite and challenge atomically consumed.
            rows = db_query(
                db_path,
                "SELECT actor, rp_id, public_key, algorithm, backup_eligible, backup_state "
                "FROM passkey_credentials WHERE credential_id = ?",
                (cred_id,),
            )
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row[0], "alice")
            self.assertEqual(row[1], "localhost")
            self.assertGreater(len(row[2]), 30)
            self.assertEqual(row[3], -7)
            self.assertEqual(row[4], 1)
            self.assertEqual(row[5], 1)
            rem_chals = db_query(db_path, "SELECT COUNT(*) FROM passkey_challenges")[0][0]
            self.assertEqual(rem_chals, 0)

            # 3. Registration challenge replay MUST fail (single-use consumed!)
            reg_replay = cdp.evaluate(f"window.replayRegistration({json.dumps(reg['payload'])})")
            self.assertEqual(reg_replay["status"], 401, reg_replay)
            self.assertIn("invalid_or_expired_challenge", reg_replay["body"]["error"])

            # 4. Authenticate with passkey -> issues __Host-session cookie via Session.create!
            login1 = cdp.evaluate("window.loginPasskey('alice')")
            self.assertEqual(login1["status"], 200, login1)
            self.assertEqual(login1["body"]["actor"], "alice")
            self.assertEqual(login1["body"]["credential_id"], cred_id)
            self.assertEqual(login1["body"]["origin"], origin)
            csrf1 = login1["body"]["csrf"]
            self.assertEqual(len(csrf1), 32)

            # Verify Chromium stored the real __Host-session cookie with Secure + HttpOnly + SameSite=Lax.
            cookies = cdp.call("Network.getCookies", {"urls": [origin]})["cookies"]
            sess_cookies = [c for c in cookies if c["name"] == "__Host-session"]
            self.assertEqual(len(sess_cookies), 1, cookies)
            sc = sess_cookies[0]
            self.assertTrue(sc["httpOnly"], sc)
            self.assertTrue(sc["secure"], sc)
            self.assertEqual(sc["sameSite"], "Lax", sc)
            self.assertEqual(sc["path"], "/", sc)
            self.assertEqual(len(sc["value"]), 32, sc)

            # Verify web_sessions stores SHA-256 hash, never raw cookie token.
            sess_rows = db_query(db_path, "SELECT token_hash, actor FROM web_sessions")
            self.assertEqual(len(sess_rows), 1)
            self.assertEqual(len(sess_rows[0][0]), 64)
            self.assertNotIn(sc["value"], sess_rows[0][0])
            self.assertEqual(sess_rows[0][1], "alice")

            # Verify /api/me & /api/credentials authenticate with the new Session cookie.
            me1 = cdp.evaluate("window.fetchMe()")
            self.assertEqual(me1["status"], 200, me1)
            self.assertEqual(me1["body"]["actor"], "alice")
            self.assertEqual(me1["body"]["csrf"], csrf1)

            creds_resp = cdp.evaluate("window.fetchCredentials()")
            self.assertEqual(creds_resp["status"], 200, creds_resp)
            self.assertEqual(len(creds_resp["body"]["credentials"]), 1)
            self.assertEqual(creds_resp["body"]["credentials"][0]["credential_id"], cred_id)

            # 5. Assertion challenge replay MUST fail (single-use consumed!)
            assert_replay = cdp.evaluate(f"window.replayAssertion({json.dumps(login1['payload'])})")
            self.assertEqual(assert_replay["status"], 401, assert_replay)
            self.assertIn("invalid_or_expired_challenge", assert_replay["body"]["error"])

            # 6. Discoverable (usernameless) assertion succeeds when actor is empty.
            login_disc = cdp.evaluate("window.loginPasskey('')")
            self.assertEqual(login_disc["status"], 200, login_disc)
            self.assertEqual(login_disc["body"]["actor"], "alice")
            csrf_disc = login_disc["body"]["csrf"]

            # 7. Expired challenge rejection: mint challenge, backdate expires in SQLite, verify 401.
            b_status, b_opts, _ = http_json(port, "POST", "/passkeys/login/begin", {"actor": "alice"})
            self.assertEqual(b_status, 200, b_opts)
            expired_chal = b_opts["challenge"]
            db_exec(
                db_path,
                "UPDATE passkey_challenges SET expires = unixepoch() - 10 WHERE challenge = ?",
                (expired_chal,),
            )
            exp_status, exp_body, _ = http_json(
                port,
                "POST",
                "/passkeys/login/complete",
                {
                    "challenge": expired_chal,
                    "credential_id": cred_id,
                    "authenticator_data": login1["payload"]["authenticator_data"],
                    "client_data_json": login1["payload"]["client_data_json"],
                    "signature": login1["payload"]["signature"],
                },
            )
            self.assertEqual(exp_status, 401, (exp_status, exp_body))
            self.assertIn("invalid_or_expired_challenge", exp_body["error"])

            # 8. Synced passkey (BE=1) counter semantics:
            #    Simulate another synced device having recorded sign_count=50 while this authenticator
            #    emits a lower counter (e.g. 3): MUST SUCCEED, retain high-water 50, and record regression.
            db_exec(
                db_path,
                "UPDATE passkey_credentials SET sign_count = 50 WHERE credential_id = ?",
                (cred_id,),
            )
            login_synced = cdp.evaluate("window.loginPasskey('alice')")
            self.assertEqual(login_synced["status"], 200, login_synced)
            self.assertEqual(login_synced["body"]["recommended_sign_count"], 50, login_synced["body"])
            self.assertTrue(login_synced["body"]["backup_eligible"], login_synced["body"])
            sc_after, reg_count = db_query(
                db_path,
                "SELECT sign_count, sign_count_regressions FROM passkey_credentials WHERE credential_id = ?",
                (cred_id,),
            )[0]
            self.assertEqual(sc_after, 50)
            if login_synced["body"]["sign_count"] > 0:
                self.assertTrue(login_synced["body"]["sign_count_regressed"])
                self.assertEqual(reg_count, 1)

            # 9. Restart the compiled Roc+Zig server on the EXACT SAME port & SQLite DB!
            stop_proc(server, expect_zero=True)
            server = start_roc_server(self.app_bin, port, server_env)

            # Existing __Host-session cookie STILL works across server restart!
            me_after_restart = cdp.evaluate("window.fetchMe()")
            self.assertEqual(me_after_restart["status"], 200, me_after_restart)
            self.assertEqual(me_after_restart["body"]["actor"], "alice")
            csrf_after_restart = me_after_restart["body"]["csrf"]

            # Revoke session via CSRF-protected /logout, confirm 401.
            logout_res = cdp.evaluate(f"window.logoutSession({json.dumps(csrf_after_restart)})")
            self.assertEqual(logout_res["status"], 200, logout_res)
            me_logged_out = cdp.evaluate("window.fetchMe()")
            self.assertEqual(me_logged_out["status"], 401, me_logged_out)

            # Log back in with persisted public key loaded from SQLite after restart -> fresh Session!
            login_after_restart = cdp.evaluate("window.loginPasskey('alice')")
            self.assertEqual(login_after_restart["status"], 200, login_after_restart)
            self.assertEqual(login_after_restart["body"]["actor"], "alice")
            me_reauthed = cdp.evaluate("window.fetchMe()")
            self.assertEqual(me_reauthed["status"], 200, me_reauthed)
            self.assertEqual(me_reauthed["body"]["actor"], "alice")

            # 10. Device-bound (BE=0) passkey counter semantics:
            #     Replace virtual authenticator with non-backup-eligible (BE=0, BS=0) authenticator,
            #     register "bob", verify normal login advances counter, then force stored sign_count=99
            #     and confirm assertion is REJECTED with SignCountRegression!
            cdp.call("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": auth_synced})
            auth_hw = cdp.call(
                "WebAuthn.addVirtualAuthenticator",
                {
                    "options": {
                        "protocol": "ctap2",
                        "transport": "usb",
                        "hasResidentKey": True,
                        "hasUserVerification": True,
                        "isUserVerified": True,
                        "automaticPresenceSimulation": True,
                        "defaultBackupEligibility": False,
                        "defaultBackupState": False,
                    }
                },
            )["authenticatorId"]

            reg_bob = cdp.evaluate("window.registerPasskey('bob', 'Bob Hardware')")
            self.assertEqual(reg_bob["status"], 201, reg_bob)
            bob_cred_id = reg_bob["body"]["credential_id"]
            self.assertFalse(reg_bob["body"]["backup_eligible"], reg_bob["body"])
            self.assertFalse(reg_bob["body"]["backup_state"], reg_bob["body"])

            login_bob_ok = cdp.evaluate("window.loginPasskey('bob')")
            self.assertEqual(login_bob_ok["status"], 200, login_bob_ok)
            self.assertEqual(login_bob_ok["body"]["actor"], "bob")

            # Force known_sign_count=99 in SQLite for device-bound key (BE=0): next assertion with
            # counter <= 99 MUST fail with SignCountRegression!
            db_exec(
                db_path,
                "UPDATE passkey_credentials SET sign_count = 99 WHERE credential_id = ?",
                (bob_cred_id,),
            )
            login_bob_regressed = cdp.evaluate("window.loginPasskey('bob')")
            self.assertEqual(login_bob_regressed["status"], 401, login_bob_regressed)
            self.assertIn("SignCountRegression", login_bob_regressed["body"]["error"])

            # 11. Wrong origin rejection: second server configured for a different allowed origin.
            wrong_port = reserve_free_port()
            wrong_server = start_roc_server(
                self.app_bin,
                wrong_port,
                {
                    **server_env,
                    "PASSKEY_ORIGINS": "https://other-rp.example",
                },
            )
            cdp.navigate(f"http://localhost:{wrong_port}/")
            wrong_reg = cdp.evaluate("window.registerPasskey('mallory', 'Mallory')")
            self.assertEqual(wrong_reg["status"], 401, wrong_reg)
            self.assertIn("OriginMismatch", wrong_reg["body"]["error"])
            mallory_cnt = db_query(
                db_path,
                "SELECT COUNT(*) FROM passkey_credentials WHERE actor = 'mallory'",
            )[0][0]
            self.assertEqual(mallory_cnt, 0)

            cdp.call("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": auth_hw})
        finally:
            if cdp is not None:
                cdp.close()
            chrome.close()
            stop_proc(server, expect_zero=True)
            if wrong_server is not None:
                stop_proc(wrong_server, expect_zero=True)

    def test_05_in_process_native_passkeys_flag_e2e(self) -> None:
        """Verify `./web build --passkeys` links rf_passkeys_effect in-process (NativeEffect)."""
        chrome_bin = find_chrome()
        native_bin = self.work_dir / "passkeys-demo-native"
        cmd = [sys.executable, ROOT / "web", "build", "--passkeys"]
        if platform.system() == "Darwin":
            pkg = subprocess.run(
                ["pkg-config", "--exists", "libuv", "libllhttp", "libnghttp2", "openssl", "libcurl", "sqlite3"],
                env=build_env(),
                capture_output=True,
            )
            if pkg.returncode == 0:
                cmd.append("--system-libs")
        cmd.extend([PASSKEYS_EXAMPLE, "-o", native_bin])
        run_checked(cmd, cwd=ROOT, env=build_env(), timeout=240)
        self.assertTrue(native_bin.is_file())

        nm = run_checked(["nm", "-gU", native_bin], env=build_env())
        self.assertIn("rf_passkeys_effect", nm.stdout)

        port = reserve_free_port()
        origin = f"http://localhost:{port}"
        db_path = self.work_dir / "e2e_native_passkeys.sqlite"
        chrome_profile = self.work_dir / "chrome-profile-native"
        chrome_profile.mkdir(parents=True, exist_ok=True)

        server = start_roc_server(
            native_bin,
            port,
            {
                "ROC_WEB_DB": str(db_path),
                "PASSKEY_RP_ID": "localhost",
                "PASSKEY_RP_NAME": "Roc Native Passkeys",
                "PASSKEY_ORIGINS": origin,
                "PASSKEY_CHALLENGE_TTL": "120",
                "PASSKEY_SESSION_TTL": "3600",
                "PASSKEY_VERIFIER_BIN": "",  # Force NativeEffect (in-process rf_passkeys_effect)
            },
        )
        chrome = HeadlessChrome(chrome_bin, chrome_profile)
        cdp: SimpleCDPClient | None = None
        try:
            cdp = chrome.connect_page()
            cdp.call("Network.enable")
            cdp.call("WebAuthn.enable", {"enableUI": False})
            auth_id = cdp.call(
                "WebAuthn.addVirtualAuthenticator",
                {
                    "options": {
                        "protocol": "ctap2",
                        "transport": "internal",
                        "hasResidentKey": True,
                        "hasUserVerification": True,
                        "isUserVerified": True,
                        "automaticPresenceSimulation": True,
                        "defaultBackupEligibility": True,
                        "defaultBackupState": True,
                    }
                },
            )["authenticatorId"]

            cdp.navigate(f"{origin}/")
            reg = cdp.evaluate("window.registerPasskey('carol', 'Carol Native')")
            self.assertEqual(reg["status"], 201, reg)
            self.assertEqual(reg["body"]["actor"], "carol")

            replay = cdp.evaluate(f"window.replayRegistration({json.dumps(reg['payload'])})")
            self.assertEqual(replay["status"], 401, replay)
            self.assertIn("invalid_or_expired_challenge", replay["body"]["error"])

            login = cdp.evaluate("window.loginPasskey('carol')")
            self.assertEqual(login["status"], 200, login)
            self.assertEqual(login["body"]["actor"], "carol")

            me = cdp.evaluate("window.fetchMe()")
            self.assertEqual(me["status"], 200, me)
            self.assertEqual(me["body"]["actor"], "carol")

            cdp.call("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": auth_id})
        finally:
            if cdp is not None:
                cdp.close()
            chrome.close()
            stop_proc(server, expect_zero=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
