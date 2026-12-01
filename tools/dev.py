#!/usr/bin/env python3
"""Development build-and-reload supervisor for Roc web applications.

Capabilities:
- Watches views, routes, application code, and optional static markup directories by content hash
- Runs `tools/views.py` and `tools/routes.py` generation before invoking an external build command
- Reports crisp `file:line:col` diagnostics for template, route, and compiler failures
- Preserves the last good running service untouched while builds run or fail
- Supports fast markup reload (static asset reload without restart, optional contract-preserving
  template markup reload hook/signal, and optional HTTP reverse proxy with SSE `/_dev/events`
  live browser reload injection)

CLI usage:
    python3 tools/dev.py once --root examples/authoring --views-src ... --build-cmd "..."
    python3 tools/dev.py run --root examples/authoring --build-cmd "..." --run-cmd "..."
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import queue
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any

# Allow importing sibling tools/views.py and tools/routes.py regardless of cwd
_TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import routes as routes_tool  # noqa: E402
import views as views_tool  # noqa: E402

IGNORED_DIRS = frozenset(
    {
        ".git",
        ".zig-cache",
        "zig-cache",
        "zig-out",
        ".build",
        ".roc",
        ".venv",
        "__pycache__",
        "node_modules",
    }
)

CODE_EXTENSIONS = frozenset({".roc", ".zig", ".c", ".h", ".sql", ".json"})

RELOAD_SCRIPT = (
    '<script data-dev-reload="1">'
    "(function(){"
    "var es=new EventSource('/_dev/events');"
    "es.addEventListener('reload',function(){window.location.reload();});"
    "})();"
    "</script>"
)

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


@dataclass
class DevConfig:
    root: pathlib.Path
    views_src: pathlib.Path | None = None
    views_out: pathlib.Path | None = None
    html_import: str = "pf.Html"
    routes_spec: pathlib.Path | None = None
    routes_out: pathlib.Path | None = None
    routes_module: str | None = None
    build_cmd: str | None = None
    run_cmd: str | None = None
    markup_reload_cmd: str | None = None
    markup_reload_signal: str | None = None
    static_dirs: list[pathlib.Path] = field(default_factory=list)
    extra_watch: list[pathlib.Path] = field(default_factory=list)
    state_dir: pathlib.Path | None = None
    app_host: str = "127.0.0.1"
    app_port: int | None = None
    proxy_host: str = "127.0.0.1"
    proxy_port: int | None = None
    inject_reload: bool = True
    poll_interval: float = 0.15
    debounce: float = 0.05
    ready_timeout: float = 10.0
    build_timeout: float = 120.0
    max_passes: int | None = None
    json_events: bool = False

    def resolved_state_dir(self) -> pathlib.Path:
        if self.state_dir is not None:
            return self.state_dir.resolve()
        return (self.root / ".build" / "dev").resolve()


def _atomic_write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".dev_tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _sha256_file(path: pathlib.Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return hashlib.sha256(data).hexdigest()


def _is_generated_roc(path: pathlib.Path) -> bool:
    if path.suffix != ".roc":
        return False
    try:
        with path.open("r", encoding="utf-8") as fh:
            first = fh.readline()
    except (OSError, UnicodeDecodeError):
        return False
    return first.startswith(views_tool.GENERATED_HEADER_PREFIX) or first.startswith(
        routes_tool.GENERATED_HEADER_PREFIX
    )


def _is_under(path: pathlib.Path, parent: pathlib.Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def snapshot_sources(config: DevConfig) -> dict[str, tuple[str, str]]:
    """Return mapping of abs_path -> (kind, sha256) for all watched inputs."""
    snap: dict[str, tuple[str, str]] = {}
    state_dir = config.resolved_state_dir()
    views_src = config.views_src.resolve() if config.views_src else None
    views_out = config.views_out.resolve() if config.views_out else None
    routes_spec = config.routes_spec.resolve() if config.routes_spec else None
    routes_out = config.routes_out.resolve() if config.routes_out else None
    static_dirs = [p.resolve() for p in config.static_dirs]
    root = config.root.resolve()

    def record(path: pathlib.Path, kind: str) -> None:
        resolved = path.resolve()
        if _is_under(resolved, state_dir):
            return
        if routes_out is not None and resolved == routes_out:
            return
        if views_out is not None and _is_under(resolved, views_out) and _is_generated_roc(resolved):
            return
        digest = _sha256_file(resolved)
        if digest is not None:
            snap[str(resolved)] = (kind, digest)

    # 1. Views source directory
    if views_src and views_src.exists():
        for dirpath, dirs, files in os.walk(views_src):
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in IGNORED_DIRS)
            for fname in sorted(files):
                if fname.startswith("."):
                    continue
                p = pathlib.Path(dirpath) / fname
                if p.suffix in views_tool.TEMPLATE_EXTENSIONS:
                    record(p, "views")

    # 2. Routes spec + mounted specs (or sibling JSONs if spec currently invalid)
    if routes_spec and routes_spec.exists():
        record(routes_spec, "routes")
        try:
            _, _, mounted_files = routes_tool.load_route_spec(routes_spec, module_override=config.routes_module)
            for mf in mounted_files:
                record(mf, "routes")
        except routes_tool.RouteError:
            # Watch all JSON files beside spec so fixing a broken mounted file triggers a pass
            if routes_spec.parent.exists():
                for candidate in sorted(routes_spec.parent.glob("*.json")):
                    record(candidate, "routes")

    # 3. Static markup / asset directories
    for sdir in static_dirs:
        if not sdir.exists():
            continue
        for dirpath, dirs, files in os.walk(sdir):
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in IGNORED_DIRS)
            for fname in sorted(files):
                if fname.startswith("."):
                    continue
                record(pathlib.Path(dirpath) / fname, "static")

    # 4. Application code under root and extra_watch paths
    watch_roots = [root] + [p.resolve() for p in config.extra_watch]
    for wroot in watch_roots:
        if not wroot.exists():
            continue
        if wroot.is_file():
            if str(wroot) not in snap:
                record(wroot, "code")
            continue
        for dirpath, dirs, files in os.walk(wroot):
            cur_dir = pathlib.Path(dirpath).resolve()
            if _is_under(cur_dir, state_dir):
                dirs[:] = []
                continue
            dirs[:] = sorted(
                d
                for d in dirs
                if not d.startswith(".")
                and d not in IGNORED_DIRS
                and not _is_under((cur_dir / d).resolve(), state_dir)
                and not any(_is_under((cur_dir / d).resolve(), sd) for sd in static_dirs)
            )
            for fname in sorted(files):
                if fname.startswith("."):
                    continue
                p = (cur_dir / fname).resolve()
                if str(p) in snap:
                    continue
                if p.suffix in CODE_EXTENSIONS:
                    record(p, "code")

    return snap


def diff_snapshots(
    before: dict[str, tuple[str, str]],
    after: dict[str, tuple[str, str]],
) -> tuple[set[str], list[str]]:
    changed_kinds: set[str] = set()
    changed_files: list[str] = []
    all_keys = sorted(set(before.keys()) | set(after.keys()))
    for key in all_keys:
        prev = before.get(key)
        curr = after.get(key)
        if prev != curr:
            kind = curr[0] if curr is not None else prev[0]  # type: ignore[index]
            changed_kinds.add(kind)
            changed_files.append(key)
    return changed_kinds, changed_files


# ---------------------------------------------------------------------------
# External Build Diagnostic Extraction
# ---------------------------------------------------------------------------

_FILE_LINE_COL_RE = re.compile(r"([^\s:]+?\.(?:roc|zig|c|h|html|rocstache|json)):(\d+)(?::(\d+))?")


def parse_external_diagnostics(output: str, stage: str) -> list[dict[str, Any]]:
    """Extract structured diagnostic entries from external compiler/tool output."""
    text = output.strip()
    if not text:
        return [{"stage": stage, "file": "", "line": 0, "col": 0, "message": f"{stage} failed with no output", "formatted": f"{stage} failed"}]

    diagnostics: list[dict[str, Any]] = []
    lines = text.splitlines()
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        m = _FILE_LINE_COL_RE.search(stripped)
        if m:
            diagnostics.append(
                {
                    "stage": stage,
                    "file": m.group(1),
                    "line": int(m.group(2)),
                    "col": int(m.group(3) or 1),
                    "message": stripped,
                    "formatted": stripped,
                }
            )
    if not diagnostics:
        # Preserve up to first 20 meaningful lines
        summary = "\n".join(lines[:20])
        diagnostics.append(
            {
                "stage": stage,
                "file": "",
                "line": 0,
                "col": 0,
                "message": summary,
                "formatted": summary,
            }
        )
    return diagnostics


# ---------------------------------------------------------------------------
# SSE Broadcaster & Built-in Dev Proxy (Python stdlib)
# ---------------------------------------------------------------------------


class EventHub:
    """Thread-safe SSE fan-out hub for `/_dev/events`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._clients: set[queue.Queue[tuple[str, str] | None]] = set()
        self._closed = False

    def subscribe(self) -> queue.Queue[tuple[str, str] | None]:
        q: queue.Queue[tuple[str, str] | None] = queue.Queue(maxsize=64)
        with self._lock:
            if self._closed:
                q.put_nowait(None)
            else:
                self._clients.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, str] | None]) -> None:
        with self._lock:
            self._clients.discard(q)

    def publish(self, event_name: str, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, separators=(",", ":"))
        with self._lock:
            for q in list(self._clients):
                try:
                    q.put_nowait((event_name, data))
                except queue.Full:
                    pass

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for q in list(self._clients):
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass
            self._clients.clear()


def _inject_reload_script(body: bytes) -> bytes:
    snippet = RELOAD_SCRIPT.encode("utf-8")
    lower = body.lower()
    idx = lower.rfind(b"</body>")
    if idx != -1:
        return body[:idx] + snippet + body[idx:]
    idx = lower.rfind(b"</html>")
    if idx != -1:
        return body[:idx] + snippet + body[idx:]
    return body + snippet


class DevProxyServer:
    """Lightweight reverse proxy + `/_dev/events`, `/_dev/status`, `/_dev/diagnostics`."""

    def __init__(
        self,
        host: str,
        port: int,
        app_host: str,
        app_port: int | None,
        inject_reload: bool,
        get_status: Any,
        hub: EventHub,
    ) -> None:
        self.host = host
        self.app_host = app_host
        self.app_port = app_port
        self.inject_reload = inject_reload
        self.get_status = get_status
        self.hub = hub
        self._stop_event = threading.Event()

        proxy_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return  # Keep stderr clean for build diagnostics

            def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: list[tuple[str, str]] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for k, v in extra_headers:
                        self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _handle_dev_events(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()

                st = proxy_ref.get_status()
                ready_payload = json.dumps(
                    {
                        "state": st.get("state"),
                        "build": st.get("active_build", 0),
                        "reload": st.get("reload_count", 0),
                    },
                    separators=(",", ":"),
                )
                try:
                    self.wfile.write(f"event: ready\ndata: {ready_payload}\n\n".encode("utf-8"))
                    self.wfile.flush()
                except OSError:
                    return

                sub = proxy_ref.hub.subscribe()
                try:
                    while not proxy_ref._stop_event.is_set():
                        try:
                            item = sub.get(timeout=0.5)
                        except queue.Empty:
                            try:
                                self.wfile.write(b": keepalive\n\n")
                                self.wfile.flush()
                            except OSError:
                                break
                            continue
                        if item is None:
                            break
                        ev_name, ev_data = item
                        try:
                            self.wfile.write(f"event: {ev_name}\ndata: {ev_data}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except OSError:
                            break
                finally:
                    proxy_ref.hub.unsubscribe(sub)

            def _handle_all(self) -> None:
                path_only = self.path.split("?", 1)[0]
                if self.command == "GET" and path_only == "/_dev/status":
                    body = json.dumps(proxy_ref.get_status(), indent=2).encode("utf-8")
                    self._send_bytes(200, "application/json; charset=utf-8", body)
                    return
                if self.command == "GET" and path_only == "/_dev/diagnostics":
                    st = proxy_ref.get_status()
                    lines = [d.get("formatted", d.get("message", "")) for d in st.get("diagnostics", [])]
                    body = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
                    self._send_bytes(200, "text/plain; charset=utf-8", body)
                    return
                if self.command == "GET" and path_only == "/_dev/events":
                    self._handle_dev_events()
                    return

                if proxy_ref.app_port is None:
                    self._send_bytes(503, "text/plain; charset=utf-8", b"No upstream app port configured.\n")
                    return

                req_len = int(self.headers.get("Content-Length", "0") or "0")
                req_body = self.rfile.read(req_len) if req_len > 0 else b""
                fwd_headers = {
                    k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "host"
                }
                fwd_headers["Host"] = f"{proxy_ref.app_host}:{proxy_ref.app_port}"

                try:
                    conn = http.client.HTTPConnection(proxy_ref.app_host, proxy_ref.app_port, timeout=10.0)
                    conn.request(self.command, self.path, body=req_body if req_body else None, headers=fwd_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    resp_headers = resp.getheaders()
                    resp_status = resp.status
                    conn.close()
                except OSError as exc:
                    st = proxy_ref.get_status()
                    diag_lines = [d.get("formatted", d.get("message", "")) for d in st.get("diagnostics", [])]
                    msg = f"Dev upstream unavailable ({exc}).\n"
                    if diag_lines:
                        msg += "\nLatest diagnostics:\n" + "\n".join(diag_lines) + "\n"
                    self._send_bytes(503, "text/plain; charset=utf-8", msg.encode("utf-8"))
                    return

                content_type = ""
                content_encoding = ""
                filtered_headers: list[tuple[str, str]] = []
                for k, v in resp_headers:
                    kl = k.lower()
                    if kl in HOP_BY_HOP_HEADERS or kl == "content-length":
                        continue
                    if kl == "content-type":
                        content_type = v
                    if kl == "content-encoding":
                        content_encoding = v
                    filtered_headers.append((k, v))

                if (
                    proxy_ref.inject_reload
                    and self.command != "HEAD"
                    and "text/html" in content_type.lower()
                    and not content_encoding
                ):
                    resp_body = _inject_reload_script(resp_body)

                self.send_response(resp_status)
                for k, v in filtered_headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(resp_body)

            def do_GET(self) -> None:
                self._handle_all()

            def do_HEAD(self) -> None:
                self._handle_all()

            def do_POST(self) -> None:
                self._handle_all()

            def do_PUT(self) -> None:
                self._handle_all()

            def do_PATCH(self) -> None:
                self._handle_all()

            def do_DELETE(self) -> None:
                self._handle_all()

            def do_OPTIONS(self) -> None:
                self._handle_all()

        class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = ReusableThreadingHTTPServer((host, port), Handler)
        self.bound_port = int(self._server.server_address[1])
        self.url = f"http://{host}:{self.bound_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.hub.close()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Managed Service Process & Dev Supervisor
# ---------------------------------------------------------------------------


def _wait_tcp_ready(host: str, port: int, proc: subprocess.Popen[Any], timeout: float) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            return False, f"service exited prematurely with exit code {rc}"
        try:
            with socket.create_connection((host, port), timeout=0.15):
                return True, ""
        except OSError:
            time.sleep(0.025)
    return False, f"service did not accept connections on {host}:{port} within {timeout:.1f}s"


def _stop_process_group(proc: subprocess.Popen[Any], grace_seconds: float = 3.0) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except PermissionError:
        proc.terminate()

    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.02)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        proc.kill()
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


class DevSupervisor:
    """Coordinates generation, external compilation, service preservation, and reload."""

    def __init__(self, config: DevConfig) -> None:
        self.config = config
        self.state_dir = config.resolved_state_dir()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.hub = EventHub()
        self.proxy: DevProxyServer | None = None
        self._lock = threading.Lock()
        self._child: subprocess.Popen[Any] | None = None
        self._child_log_file: Any = None
        self._stopping = False

        self.pass_id = 0
        self.active_build = 0
        self.last_good_build = 0
        self.reload_count = 0
        self.state = "starting"
        self.diagnostics: list[dict[str, Any]] = []
        self.last_duration_ms = 0.0
        self.views_contract_hash: str | None = None
        self.views_markup_hash: str | None = None
        self.routes_hash: str | None = None
        self.proxy_url: str | None = None

    def get_status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "state": self.state,
                "pass_id": self.pass_id,
                "active_build": self.active_build,
                "last_good_build": self.last_good_build,
                "reload_count": self.reload_count,
                "service_running": self._child is not None and self._child.poll() is None,
                "service_pid": self._child.pid if (self._child is not None and self._child.poll() is None) else None,
                "proxy_url": self.proxy_url,
                "views_contract_hash": self.views_contract_hash,
                "views_markup_hash": self.views_markup_hash,
                "routes_hash": self.routes_hash,
                "last_duration_ms": round(self.last_duration_ms, 2),
                "diagnostics": list(self.diagnostics),
            }

    def _persist_status(self) -> None:
        snap = self.get_status_snapshot()
        _atomic_write(self.state_dir / "status.json", json.dumps(snap, indent=2) + "\n")
        diag_text = "\n".join(d.get("formatted", d.get("message", "")) for d in snap["diagnostics"])
        if diag_text:
            diag_text += "\n"
        _atomic_write(self.state_dir / "diagnostics.txt", diag_text)

    def _emit_event(self, payload: dict[str, Any]) -> None:
        if self.config.json_events:
            print(json.dumps(payload), flush=True)

    def _make_env(self, next_build_id: int, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        env["DEV_PASS_ID"] = str(self.pass_id)
        env["DEV_BUILD_ID"] = str(next_build_id)
        env["DEV_ROOT"] = str(self.config.root.resolve())
        env["DEV_STATE_DIR"] = str(self.state_dir)
        env["DEV_APP_HOST"] = self.config.app_host
        if self.config.app_port is not None:
            env["DEV_APP_PORT"] = str(self.config.app_port)
        if self.proxy is not None:
            env["DEV_PROXY_PORT"] = str(self.proxy.bound_port)
        if extra:
            env.update(extra)
        return env

    def _record_failure(self, stage: str, diagnostics: list[dict[str, Any]], elapsed_ms: float) -> dict[str, Any]:
        with self._lock:
            self.state = "error"
            self.diagnostics = diagnostics
            self.last_duration_ms = elapsed_ms
            serving = self.last_good_build
            pid = self._child.pid if (self._child is not None and self._child.poll() is None) else None
        self._persist_status()
        self.hub.publish(
            "error",
            {
                "pass_id": self.pass_id,
                "stage": stage,
                "active_build": serving,
                "diagnostics": diagnostics,
            },
        )
        for d in diagnostics:
            print(d.get("formatted", d.get("message", "")), file=sys.stderr)
        preserved = f"; build {serving} still serving" if serving > 0 else ""
        print(
            f"dev: pass {self.pass_id} failed ({stage}) in {elapsed_ms:.1f} ms{preserved}",
            file=sys.stderr,
            flush=True,
        )
        result = {
            "ok": False,
            "event": "pass",
            "pass_id": self.pass_id,
            "stage": stage,
            "active_build": serving,
            "last_good_build": serving,
            "service_pid": pid,
            "duration_ms": round(elapsed_ms, 2),
            "diagnostics": diagnostics,
        }
        self._emit_event(result)
        return result

    def _run_markup_reload_hook(self, reload_kind: str, changed_files: list[str]) -> tuple[bool, list[dict[str, Any]]]:
        if self.config.markup_reload_cmd:
            env = self._make_env(
                self.active_build,
                {
                    "DEV_RELOAD_KIND": reload_kind,
                    "DEV_CHANGED_FILES": os.pathsep.join(changed_files),
                },
            )
            try:
                proc = subprocess.run(
                    self.config.markup_reload_cmd,
                    shell=True,
                    cwd=str(self.config.root.resolve()),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.config.build_timeout,
                )
            except subprocess.TimeoutExpired:
                return False, [
                    {
                        "stage": "markup_reload",
                        "file": "",
                        "line": 0,
                        "col": 0,
                        "message": "markup reload command timed out",
                        "formatted": "markup reload command timed out",
                    }
                ]
            if proc.returncode != 0:
                combined = "\n".join(p for p in (proc.stdout, proc.stderr) if p)
                return False, parse_external_diagnostics(combined, "markup_reload")
        elif self.config.markup_reload_signal and self._child is not None and self._child.poll() is None:
            sig_name = self.config.markup_reload_signal.upper()
            if not sig_name.startswith("SIG"):
                sig_name = "SIG" + sig_name
            sig = getattr(signal, sig_name, None)
            if sig is None:
                return False, [
                    {
                        "stage": "markup_reload",
                        "file": "",
                        "line": 0,
                        "col": 0,
                        "message": f"unknown signal `{self.config.markup_reload_signal}`",
                        "formatted": f"unknown signal `{self.config.markup_reload_signal}`",
                    }
                ]
            try:
                os.kill(self._child.pid, sig)
            except OSError as exc:
                return False, [
                    {
                        "stage": "markup_reload",
                        "file": "",
                        "line": 0,
                        "col": 0,
                        "message": f"failed to send {sig_name}: {exc}",
                        "formatted": f"failed to send {sig_name}: {exc}",
                    }
                ]
        return True, []

    def _restart_service(self, next_build_id: int) -> tuple[bool, list[dict[str, Any]]]:
        assert self.config.run_cmd is not None
        # Stop previous service ONLY after build succeeded
        self.stop_service()

        log_path = self.state_dir / f"service-build-{next_build_id}.log"
        log_fh = log_path.open("w+", encoding="utf-8")
        env = self._make_env(next_build_id)

        try:
            child = subprocess.Popen(
                self.config.run_cmd,
                shell=True,
                cwd=str(self.config.root.resolve()),
                env=env,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except OSError as exc:
            log_fh.close()
            return False, [
                {
                    "stage": "run",
                    "file": "",
                    "line": 0,
                    "col": 0,
                    "message": f"failed to launch service: {exc}",
                    "formatted": f"failed to launch service: {exc}",
                }
            ]

        if self.config.app_port is not None:
            ready, reason = _wait_tcp_ready(self.config.app_host, self.config.app_port, child, self.config.ready_timeout)
            if not ready:
                _stop_process_group(child)
                log_fh.flush()
                log_fh.seek(0)
                tail = log_fh.read().strip()
                log_fh.close()
                msg = f"{reason}\n{tail}".strip()
                return False, parse_external_diagnostics(msg, "run")
        else:
            time.sleep(0.05)
            rc = child.poll()
            if rc is not None and rc != 0:
                log_fh.flush()
                log_fh.seek(0)
                tail = log_fh.read().strip()
                log_fh.close()
                msg = f"service exited with code {rc}\n{tail}".strip()
                return False, parse_external_diagnostics(msg, "run")

        with self._lock:
            self._child = child
            self._child_log_file = log_fh
        return True, []

    def stop_service(self) -> None:
        with self._lock:
            child = self._child
            log_fh = self._child_log_file
            self._child = None
            self._child_log_file = None
        if child is not None:
            _stop_process_group(child)
        if log_fh is not None:
            try:
                log_fh.close()
            except OSError:
                pass

    def run_pass(
        self,
        changed_kinds: set[str] | None = None,
        changed_files: list[str] | None = None,
        launch_service: bool = True,
    ) -> dict[str, Any]:
        """Execute one deterministic generation -> build -> reload pass."""
        self.pass_id += 1
        t0 = time.monotonic()
        kinds = set(changed_kinds or {"initial"})
        files = list(changed_files or [])
        steps: list[str] = []

        # Fast path 1: static-only markup/asset reload (no compile, no restart)
        if self.pass_id > 1 and kinds == {"static"} and self.last_good_build > 0:
            ok, diags = self._run_markup_reload_hook("static", files)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            if not ok:
                return self._record_failure("markup_reload", diags, elapsed_ms)
            with self._lock:
                self.reload_count += 1
                self.state = "ok"
                self.diagnostics = []
                self.last_duration_ms = elapsed_ms
                cur_build = self.active_build
                cur_reload = self.reload_count
            self._persist_status()
            self.hub.publish(
                "reload",
                {"kind": "static_markup", "build": cur_build, "reload": cur_reload, "changed": files},
            )
            print(
                f"dev: build {cur_build} ok (static markup reload #{cur_reload}) in {elapsed_ms:.1f} ms",
                file=sys.stderr,
                flush=True,
            )
            ev = {
                "ok": True,
                "event": "pass",
                "mode": "static_markup_reload",
                "pass_id": self.pass_id,
                "active_build": cur_build,
                "last_good_build": self.last_good_build,
                "reload_count": cur_reload,
                "duration_ms": round(elapsed_ms, 2),
                "diagnostics": [],
            }
            self._emit_event(ev)
            return ev

        # Step 1: Views generation
        views_contract_changed = True
        new_contract_hash = self.views_contract_hash
        new_markup_hash = self.views_markup_hash
        if self.config.views_src is not None and self.config.views_out is not None:
            try:
                vres = views_tool.compile_views(
                    src_dir=self.config.views_src,
                    out_dir=self.config.views_out,
                    html_import=self.config.html_import,
                    write=True,
                    manifest_path=self.state_dir / "views-manifest.json",
                )
            except views_tool.ViewError as exc:
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                diags = [{"stage": "views", **d.to_dict()} for d in exc.diagnostics]
                return self._record_failure("views", diags, elapsed_ms)
            new_contract_hash = vres["contract_hash"]
            new_markup_hash = vres["markup_hash"]
            views_contract_changed = self.views_contract_hash is None or (new_contract_hash != self.views_contract_hash)
            steps.append("views")

        # Step 2: Routes generation
        new_routes_hash = self.routes_hash
        if self.config.routes_spec is not None and self.config.routes_out is not None:
            try:
                rres = routes_tool.compile_routes(
                    spec_path=self.config.routes_spec,
                    out_path=self.config.routes_out,
                    module_override=self.config.routes_module,
                    write=True,
                    manifest_path=self.state_dir / "routes-manifest.json",
                )
            except routes_tool.RouteError as exc:
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                diags = [{"stage": "routes", **d.to_dict()} for d in exc.diagnostics]
                return self._record_failure("routes", diags, elapsed_ms)
            new_routes_hash = rres["output_hash"]
            steps.append("routes")

        # Fast path 2: contract-preserving template markup reload (when reload hook/signal configured)
        has_reload_hook = bool(self.config.markup_reload_cmd or self.config.markup_reload_signal)
        if (
            self.pass_id > 1
            and kinds.issubset({"views", "static"})
            and self.last_good_build > 0
            and not views_contract_changed
            and has_reload_hook
        ):
            ok, diags = self._run_markup_reload_hook("template_markup", files)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            if not ok:
                return self._record_failure("markup_reload", diags, elapsed_ms)
            with self._lock:
                self.views_contract_hash = new_contract_hash
                self.views_markup_hash = new_markup_hash
                self.routes_hash = new_routes_hash
                self.reload_count += 1
                self.state = "ok"
                self.diagnostics = []
                self.last_duration_ms = elapsed_ms
                cur_build = self.active_build
                cur_reload = self.reload_count
            self._persist_status()
            self.hub.publish(
                "reload",
                {"kind": "template_markup", "build": cur_build, "reload": cur_reload, "changed": files},
            )
            print(
                f"dev: build {cur_build} ok (template markup reload #{cur_reload}) in {elapsed_ms:.1f} ms",
                file=sys.stderr,
                flush=True,
            )
            ev = {
                "ok": True,
                "event": "pass",
                "mode": "template_markup_reload",
                "pass_id": self.pass_id,
                "active_build": cur_build,
                "last_good_build": self.last_good_build,
                "reload_count": cur_reload,
                "duration_ms": round(elapsed_ms, 2),
                "diagnostics": [],
            }
            self._emit_event(ev)
            return ev

        # Step 3: External build command
        next_build_id = self.last_good_build + 1
        if self.config.build_cmd:
            env = self._make_env(
                next_build_id,
                {
                    "DEV_VIEWS_CONTRACT_CHANGED": "1" if views_contract_changed else "0",
                    "DEV_CHANGED_FILES": os.pathsep.join(files),
                },
            )
            try:
                proc = subprocess.run(
                    self.config.build_cmd,
                    shell=True,
                    cwd=str(self.config.root.resolve()),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.config.build_timeout,
                )
            except subprocess.TimeoutExpired:
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                return self._record_failure(
                    "build",
                    [
                        {
                            "stage": "build",
                            "file": "",
                            "line": 0,
                            "col": 0,
                            "message": f"build command timed out after {self.config.build_timeout:.1f}s",
                            "formatted": f"build command timed out after {self.config.build_timeout:.1f}s",
                        }
                    ],
                    elapsed_ms,
                )
            if proc.returncode != 0:
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                combined = "\n".join(p for p in (proc.stdout, proc.stderr) if p)
                diags = parse_external_diagnostics(combined, "build")
                return self._record_failure(f"build, exit {proc.returncode}", diags, elapsed_ms)
            steps.append("build")

        # Step 4: Service launch / atomic restart
        if launch_service and self.config.run_cmd:
            ok, diags = self._restart_service(next_build_id)
            if not ok:
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                return self._record_failure("run", diags, elapsed_ms)
            steps.append("restart" if self.last_good_build > 0 else "start")

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        with self._lock:
            self.active_build = next_build_id
            self.last_good_build = next_build_id
            self.views_contract_hash = new_contract_hash
            self.views_markup_hash = new_markup_hash
            self.routes_hash = new_routes_hash
            self.state = "ok"
            self.diagnostics = []
            self.last_duration_ms = elapsed_ms
            pid = self._child.pid if (self._child is not None and self._child.poll() is None) else None
        self._persist_status()
        self.hub.publish(
            "reload",
            {
                "kind": "rebuild",
                "build": next_build_id,
                "pass_id": self.pass_id,
                "reload": self.reload_count,
                "steps": steps,
            },
        )
        steps_label = ", ".join(steps) if steps else "noop"
        print(
            f"dev: build {next_build_id} ok ({steps_label}) in {elapsed_ms:.1f} ms",
            file=sys.stderr,
            flush=True,
        )
        ev = {
            "ok": True,
            "event": "pass",
            "mode": "rebuild",
            "pass_id": self.pass_id,
            "active_build": next_build_id,
            "last_good_build": next_build_id,
            "reload_count": self.reload_count,
            "service_pid": pid,
            "steps": steps,
            "duration_ms": round(elapsed_ms, 2),
            "diagnostics": [],
        }
        self._emit_event(ev)
        return ev

    def start_proxy_if_configured(self) -> None:
        if self.config.proxy_port is None:
            return
        self.proxy = DevProxyServer(
            host=self.config.proxy_host,
            port=self.config.proxy_port,
            app_host=self.config.app_host,
            app_port=self.config.app_port,
            inject_reload=self.config.inject_reload,
            get_status=self.get_status_snapshot,
            hub=self.hub,
        )
        self.proxy.start()
        with self._lock:
            self.proxy_url = self.proxy.url
        self._persist_status()
        print(f"dev: proxy listening on {self.proxy.url}", file=sys.stderr, flush=True)
        self._emit_event({"event": "proxy_ready", "proxy_url": self.proxy.url, "port": self.proxy.bound_port})

    def shutdown(self) -> None:
        self._stopping = True
        if self.proxy is not None:
            self.proxy.stop()
            self.proxy = None
        self.stop_service()

    def run_loop(self) -> int:
        def _handle_sig(_signum: int, _frame: Any) -> None:
            self._stopping = True

        prev_int = signal.signal(signal.SIGINT, _handle_sig)
        prev_term = signal.signal(signal.SIGTERM, _handle_sig)
        try:
            self.start_proxy_if_configured()
            baseline = snapshot_sources(self.config)
            self.run_pass(changed_kinds={"initial"}, changed_files=[], launch_service=True)

            while not self._stopping:
                if self.config.max_passes is not None and self.pass_id >= self.config.max_passes:
                    break
                time.sleep(self.config.poll_interval)
                if self._stopping:
                    break
                current = snapshot_sources(self.config)
                changed_kinds, changed_files = diff_snapshots(baseline, current)
                if not changed_kinds:
                    continue

                # Debounce rapid consecutive writes
                debounce_deadline = time.monotonic() + min(0.5, max(self.config.debounce * 4.0, 0.1))
                latest = current
                while not self._stopping and time.monotonic() < debounce_deadline:
                    time.sleep(self.config.debounce)
                    probe = snapshot_sources(self.config)
                    if probe == latest:
                        break
                    latest = probe

                changed_kinds, changed_files = diff_snapshots(baseline, latest)
                baseline = latest
                if changed_kinds:
                    self.run_pass(changed_kinds=changed_kinds, changed_files=changed_files, launch_service=True)
                    # Refresh baseline after generation so generator writes do not trigger another pass
                    baseline = snapshot_sources(self.config)
        finally:
            self.shutdown()
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)
        return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--root", type=pathlib.Path, default=pathlib.Path("."), help="Application root directory.")
    p.add_argument("--views-src", type=pathlib.Path, default=None, help="Templates source directory.")
    p.add_argument("--views-out", type=pathlib.Path, default=None, help="Generated view .roc output directory.")
    p.add_argument("--html-import", default="pf.Html", help="Roc import path for Html module (default: pf.Html).")
    p.add_argument("--routes-spec", type=pathlib.Path, default=None, help="Root routes JSON specification file.")
    p.add_argument("--routes-out", type=pathlib.Path, default=None, help="Generated routes .roc output file.")
    p.add_argument("--routes-module", default=None, help="Override generated routes module name.")
    p.add_argument("--build-cmd", default=None, help="External command used to compile the application.")
    p.add_argument("--state-dir", type=pathlib.Path, default=None, help="Directory for status.json and diagnostics.txt.")
    p.add_argument("--build-timeout", type=float, default=120.0, help="External build command timeout in seconds.")
    p.add_argument("--json", action="store_true", help="Emit structured JSON pass events to stdout.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dev.py",
        description="Watch, generate views/routes, compile via external command, and manage dev reload.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_once = sub.add_parser("once", help="Run one generation + external build pass and exit.")
    _add_common_args(p_once)

    p_run = sub.add_parser("run", help="Continuously watch, rebuild, preserve last good service, and reload.")
    _add_common_args(p_run)
    p_run.add_argument("--run-cmd", default=None, help="External command that starts the compiled service.")
    p_run.add_argument(
        "--markup-reload-cmd",
        default=None,
        help="Optional command invoked on static or contract-preserving markup edits without full rebuild.",
    )
    p_run.add_argument(
        "--markup-reload-signal",
        default=None,
        help="Optional signal (e.g. USR1) sent to running service on contract-preserving markup edits.",
    )
    p_run.add_argument(
        "--static-dir",
        type=pathlib.Path,
        action="append",
        default=[],
        help="Static markup/CSS directory watched for fast no-restart reload (repeatable).",
    )
    p_run.add_argument(
        "--watch",
        type=pathlib.Path,
        action="append",
        default=[],
        help="Additional file or directory to watch for code changes (repeatable).",
    )
    p_run.add_argument("--app-host", default="127.0.0.1", help="Host where the managed service listens.")
    p_run.add_argument("--app-port", type=int, default=None, help="Port where the managed service listens.")
    p_run.add_argument("--proxy-host", default="127.0.0.1", help="Host for optional dev reverse proxy.")
    p_run.add_argument(
        "--proxy-port",
        type=int,
        default=None,
        help="Port for optional dev proxy with `/_dev/events` live reload (0 for ephemeral port).",
    )
    p_run.add_argument(
        "--no-reload-inject",
        action="store_true",
        help="Disable automatic live-reload `<script>` injection into proxied HTML responses.",
    )
    p_run.add_argument("--poll-interval", type=float, default=0.15, help="Watch poll interval in seconds.")
    p_run.add_argument("--debounce", type=float, default=0.05, help="Debounce quiet window in seconds.")
    p_run.add_argument("--ready-timeout", type=float, default=10.0, help="Seconds to wait for service readiness.")
    p_run.add_argument("--max-passes", type=int, default=None, help="Exit cleanly after N passes (for automation/tests).")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if (args.views_src is None) != (args.views_out is None):
        parser.error("--views-src and --views-out must be provided together")
    if (args.routes_spec is None) != (args.routes_out is None):
        parser.error("--routes-spec and --routes-out must be provided together")

    if args.command == "once":
        config = DevConfig(
            root=args.root,
            views_src=args.views_src,
            views_out=args.views_out,
            html_import=args.html_import,
            routes_spec=args.routes_spec,
            routes_out=args.routes_out,
            routes_module=args.routes_module,
            build_cmd=args.build_cmd,
            state_dir=args.state_dir,
            build_timeout=args.build_timeout,
            json_events=args.json,
        )
        sup = DevSupervisor(config)
        res = sup.run_pass(changed_kinds={"initial"}, changed_files=[], launch_service=False)
        return 0 if res["ok"] else 1

    if args.command == "run":
        config = DevConfig(
            root=args.root,
            views_src=args.views_src,
            views_out=args.views_out,
            html_import=args.html_import,
            routes_spec=args.routes_spec,
            routes_out=args.routes_out,
            routes_module=args.routes_module,
            build_cmd=args.build_cmd,
            run_cmd=args.run_cmd,
            markup_reload_cmd=args.markup_reload_cmd,
            markup_reload_signal=args.markup_reload_signal,
            static_dirs=args.static_dir,
            extra_watch=args.watch,
            state_dir=args.state_dir,
            app_host=args.app_host,
            app_port=args.app_port,
            proxy_host=args.proxy_host,
            proxy_port=args.proxy_port,
            inject_reload=not args.no_reload_inject,
            poll_interval=args.poll_interval,
            debounce=args.debounce,
            ready_timeout=args.ready_timeout,
            build_timeout=args.build_timeout,
            max_passes=args.max_passes,
            json_events=args.json,
        )
        sup = DevSupervisor(config)
        return sup.run_loop()

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
