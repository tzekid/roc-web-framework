#!/usr/bin/env python3
"""Loopback-only closed-loop capacity runner for the native Roc web transport.

Starts the supplied local server binary itself on 127.0.0.1 with private port 0
and declared connection/stream budgets. Measures achieved idle keep-alive
connections and parked SSE streams, server RSS and open FD counts (baseline,
peak, and post-close recovery), probe latency under load, and optional
commit-wake publication fan-out latency.
"""

from __future__ import annotations

import argparse
import errno
import http.client
import json
import os
import platform
import queue
import resource
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

LOOPBACK_ADDR = "127.0.0.1"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def log(msg: str) -> None:
    print(f"[capacity] {msg}", flush=True)


def validate_rel_path(value: str, label: str) -> str:
    if not value.startswith("/") or any(c in value for c in ("\r", "\n", " ", "\t")):
        raise ValueError(f"{label} must be a valid request path starting with '/': {value!r}")
    return value


def sysctl_int(name: str) -> int | None:
    if sys.platform != "darwin":
        return None
    try:
        out = subprocess.check_output(["sysctl", "-n", name], text=True, stderr=subprocess.DEVNULL)
        return int(out.strip())
    except Exception:
        return None


def inspect_host_limits(required: int = 0) -> dict[str, Any]:
    soft_nofile, hard_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = max(65536,required+1024)
    target_nofile = min(hard_nofile, wanted) if hard_nofile != resource.RLIM_INFINITY else wanted
    if soft_nofile < target_nofile:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target_nofile, hard_nofile))
            soft_nofile, hard_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
        except OSError:
            pass

    ephemeral_ports: int | None = None
    maxfiles_per_proc: int | None = None
    mem_bytes: int | None = None
    tcp_pcbcount: int | None = None

    if sys.platform == "darwin":
        first = sysctl_int("net.inet.ip.portrange.first")
        last = sysctl_int("net.inet.ip.portrange.last")
        if first is not None and last is not None and last >= first:
            ephemeral_ports = last - first + 1
        maxfiles_per_proc = sysctl_int("kern.maxfilesperproc")
        mem_bytes = sysctl_int("hw.memsize")
        tcp_pcbcount = sysctl_int("net.inet.tcp.pcbcount")
    elif sys.platform.startswith("linux"):
        try:
            parts = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()
            ephemeral_ports = int(parts[1]) - int(parts[0]) + 1
        except OSError:
            pass
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    mem_bytes = int(line.split()[1]) * 1024
                    break
        except OSError:
            pass

    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpus": os.cpu_count() or 1,
        "mem_gib": round(mem_bytes / (1024**3), 2) if mem_bytes else None,
        "rlimit_nofile_soft": soft_nofile,
        "kern_maxfilesperproc": maxfiles_per_proc,
        "ephemeral_ports": ephemeral_ports,
        "baseline_tcp_pcbcount": tcp_pcbcount,
    }


def sample_process_rss_kib(pid: int) -> int:
    if sys.platform.startswith("linux"):
        try:
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
        except OSError:
            return 0
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True)
        return int(out.strip())
    except Exception:
        return 0


def sample_process_open_fds(pid: int) -> int:
    if sys.platform.startswith("linux"):
        try:
            with os.scandir(f"/proc/{pid}/fd") as it:
                return sum(1 for _ in it)
        except OSError:
            return -1
    try:
        out = subprocess.check_output(
            ["lsof", "-n", "-P", "-F", "f", "-p", str(pid)],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return sum(1 for line in out.splitlines() if len(line) > 1 and line[0] == "f" and line[1:].isdigit())
    except Exception:
        return -1


def process_cpu_seconds(pid: int) -> float | None:
    if not sys.platform.startswith("linux"):
        return None
    # comm is parenthesized and can contain whitespace or a closing parenthesis.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def memory_snapshot(pid: int) -> dict:
    if not sys.platform.startswith("linux"):
        return {}
    def selected(path, keys):
        try:
            rows = (line.replace(":", " ").split() for line in Path(path).read_text().splitlines())
            return {r[0]: int(r[1]) for r in rows if len(r) >= 2 and r[0] in keys}
        except OSError:
            return {}
    return {
        "server_kib": selected(f"/proc/{pid}/smaps_rollup", {"Pss", "Rss", "Private_Dirty", "Private_Clean"}),
        "server_status_kib": selected(f"/proc/{pid}/status", {"VmHWM", "VmSize", "VmStk"}),
        "host_kib_includes_load_generator": selected("/proc/meminfo", {"MemAvailable", "Slab", "SReclaimable", "SUnreclaim", "KernelStack"}),
        "cgroup_bytes_includes_load_generator": selected("/sys/fs/cgroup/memory.stat", {"sock", "slab", "kernel_stack", "kernel"}),
    }


def idle_sample(pid: int, duration: float) -> dict:
    before = process_cpu_seconds(pid)
    start = time.monotonic()
    time.sleep(duration)
    elapsed = time.monotonic() - start
    after = process_cpu_seconds(pid)
    return {
        "seconds": round(elapsed, 4),
        "server_cpu_percent_one_core": None if before is None else round((after-before)/elapsed*100, 2),
    }


def percentile_ms(samples: list[float], p: float) -> float:
    if not samples:
        return 0.0
    s = sorted(samples)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx] * 1000.0, 3)


def probe_http(port: int, path: str, count: int = 20, method: str = "GET") -> tuple[int, list[float]]:
    ok = 0
    latencies: list[float] = []
    for _ in range(count):
        t0 = time.monotonic()
        conn = http.client.HTTPConnection(LOOPBACK_ADDR, port, timeout=10)
        try:
            conn.request(method, path, headers={"Connection": "close"})
            resp = conn.getresponse()
            _ = resp.read()
            if resp.status == 200:
                ok += 1
                latencies.append(time.monotonic() - t0)
        finally:
            conn.close()
    return ok, latencies


class ManagedLoopbackServer:
    """Starts the supplied binary strictly on 127.0.0.1:0 and manages its lifecycle."""

    def __init__(self, binary: Path, env_overrides: dict[str, str]):
        env = os.environ.copy()
        env.update(env_overrides)
        env["ROC_WEB_ADDRESS"] = LOOPBACK_ADDR
        env["ROC_WEB_PORT"] = "0"

        self.proc = subprocess.Popen(
            [str(binary)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.port = self._wait_for_listen()

    def _wait_for_listen(self) -> int:
        assert self.proc.stdout is not None
        lines: queue.Queue[str] = queue.Queue()

        def reader() -> None:
            assert self.proc.stdout is not None
            for line in self.proc.stdout:
                lines.put(line)
            lines.put("")

        threading.Thread(target=reader, daemon=True).start()
        deadline = time.monotonic() + 15.0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                self.kill()
                raise RuntimeError("Timed out waiting for 'LISTEN <port>'")
            line = lines.get(timeout=rem)
            if not line:
                rc = self.proc.wait(timeout=5)
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"Server exited before LISTEN (rc={rc}): {err}")
            stripped = line.strip()
            if stripped.startswith("LISTEN "):
                return int(stripped.split()[1])

    def stop(self, timeout: float = 10.0) -> int:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            raise
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        return rc

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)


@dataclass
class _ConnState:
    sock: socket.socket
    phase: str  # "connect" | "write" | "read"
    send_buf: bytes
    started_at: float
    send_off: int = 0
    recv_buf: bytearray = field(default_factory=bytearray)


def _close_sockets(sockets: list[socket.socket], fast_reset: bool = False) -> None:
    linger = struct.pack("ii", 1, 0) if fast_reset else None
    for s in sockets:
        try:
            if linger is not None:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        except OSError:
            pass
        try:
            s.close()
        except OSError:
            pass
    sockets.clear()


def memory_room() -> bool:
    if not sys.platform.startswith("linux"):
        return True
    available = int(next(l.split()[1] for l in Path("/proc/meminfo").read_text().splitlines() if l.startswith("MemAvailable:")))*1024
    cap = Path("/sys/fs/cgroup/memory.max")
    if cap.is_file() and (v:=cap.read_text().strip()) != "max":
        available = min(available, int(v)-int(cap.with_name("memory.current").read_text()))
    return available > 1536 * 1024**2


def _establish_h1_sockets(
    port: int,
    budget: int,
    request_bytes: bytes,
    is_complete,
    batch_size: int = 32,
    timeout_s: float = 90.0,
    per_conn_timeout_s: float = 4.0,
) -> tuple[list[socket.socket], int, float]:
    """Open `budget` non-blocking H1 connections and verify each reaches its ready state."""
    sel = selectors.DefaultSelector()
    established: list[socket.socket] = []
    failed = 0
    retries = 0
    stall_waves = 0
    max_retries = max(budget // 4, 256)
    t0 = time.monotonic()
    deadline = t0 + timeout_s

    serial = 0
    sources = max(1,(budget+7999)//8000) if sys.platform.startswith("linux") else 1
    last_memory_check = 0.0
    def spawn_one() -> None:
        nonlocal failed, serial
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setblocking(False)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        if sources>1:
            serial+=1
            index=serial%sources+2
            s.bind((f"127.0.{index//255}.{index%255}",0))
        now = time.monotonic()
        rc = s.connect_ex((LOOPBACK_ADDR, port))
        if rc == 0:
            st = _ConnState(sock=s, phase="write", send_buf=request_bytes, started_at=now)
            sel.register(s, selectors.EVENT_WRITE, st)
        elif rc in (errno.EINPROGRESS, errno.EWOULDBLOCK):
            st = _ConnState(sock=s, phase="connect", send_buf=request_bytes, started_at=now)
            sel.register(s, selectors.EVENT_WRITE, st)
        else:
            s.close()
            failed += 1

    try:
        while (len(established) + failed) < budget:
            now = time.monotonic()
            if now > deadline:
                break
            if now-last_memory_check>=1:
                last_memory_check=now
                if not memory_room():
                    log(f"Memory reserve reached at {len(established)} sockets")
                    break
            inflight = len(sel.get_map())
            needed = budget - len(established) - failed - inflight
            while needed > 0 and inflight < batch_size:
                spawn_one()
                inflight = len(sel.get_map())
                needed -= 1

            events = sel.select(timeout=0.05)
            for key, mask in events:
                st: _ConnState = key.data
                s = st.sock
                if st.phase == "connect":
                    err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if err != 0:
                        sel.unregister(s)
                        s.close()
                        if retries < max_retries:
                            retries += 1
                        else:
                            failed += 1
                        continue
                    st.phase = "write"
                if st.phase == "write" and (mask & selectors.EVENT_WRITE):
                    try:
                        n = s.send(st.send_buf[st.send_off:])
                        st.send_off += n
                    except BlockingIOError:
                        continue
                    except OSError:
                        sel.unregister(s)
                        s.close()
                        if retries < max_retries:
                            retries += 1
                        else:
                            failed += 1
                        continue
                    if st.send_off >= len(st.send_buf):
                        st.phase = "read"
                        sel.modify(s, selectors.EVENT_READ, st)
                elif st.phase == "read" and (mask & selectors.EVENT_READ):
                    try:
                        chunk = s.recv(4096)
                    except BlockingIOError:
                        continue
                    except OSError:
                        sel.unregister(s)
                        s.close()
                        failed += 1
                        continue
                    if not chunk:
                        sel.unregister(s)
                        s.close()
                        failed += 1
                        continue
                    st.recv_buf.extend(chunk)
                    if is_complete(st.recv_buf):
                        sel.unregister(s)
                        established.append(s)
                        stall_waves = 0

            # Evict any stalled connect/handshake socket with brief backoff so OS SYN pauses recover.
            now = time.monotonic()
            evicted = 0
            for key in list(sel.get_map().values()):
                st = key.data
                if (now - st.started_at) >= per_conn_timeout_s:
                    sel.unregister(st.sock)
                    try:
                        st.sock.close()
                    except OSError:
                        pass
                    evicted += 1
                    if st.phase == "connect" and retries < max_retries:
                        retries += 1
                    else:
                        failed += 1
            if evicted > 0:
                stall_waves += 1
                if stall_waves >= 5:
                    break
                time.sleep(0.2)
    finally:
        for key in list(sel.get_map().values()):
            s = key.fileobj
            sel.unregister(s)
            try:
                s.close()  # type: ignore[union-attr]
            except OSError:
                pass
        sel.close()

    return established, failed, time.monotonic() - t0


def _h1_keepalive_complete(buf: bytearray) -> bool:
    idx = buf.find(b"\r\n\r\n")
    if idx < 0:
        return False
    hdrs = bytes(buf[:idx])
    if b" 200 " not in hdrs.split(b"\r\n", 1)[0]:
        return False
    cl = 0
    for line in hdrs.split(b"\r\n")[1:]:
        low = line.lower()
        if low.startswith(b"content-length:"):
            cl = int(line.split(b":", 1)[1].strip())
            break
    return len(buf) >= idx + 4 + cl


def _h1_sse_parked(buf: bytearray) -> bool:
    idx = buf.find(b"\r\n\r\n")
    if idx < 0:
        return False
    if b" 200 " not in bytes(buf[:idx]).split(b"\r\n", 1)[0]:
        return False
    return b"data:" in buf[idx + 4:]


def _h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    ln = len(payload)
    return (
        bytes([(ln >> 16) & 0xFF, (ln >> 8) & 0xFF, ln & 0xFF, ftype, flags])
        + struct.pack("!I", stream_id & 0x7FFFFFFF)
        + payload
    )


def _hpack_lit_never(name: bytes, value: bytes) -> bytes:
    assert len(name) < 127 and len(value) < 127
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


def _establish_h2_sse_streams(
    port: int,
    budget: int,
    sse_path: str,
    streams_per_conn: int = 100,
    timeout_s: float = 60.0,
) -> tuple[list[socket.socket], int, float]:
    """Open `budget` parked SSE streams multiplexed over h2c prior-knowledge connections."""
    t0 = time.monotonic()
    conns: list[socket.socket] = []
    achieved = 0
    hb = (
        _hpack_lit_never(b":method", b"GET")
        + _hpack_lit_never(b":scheme", b"http")
        + _hpack_lit_never(b":authority", LOOPBACK_ADDR.encode())
        + _hpack_lit_never(b":path", sse_path.encode())
    )
    remaining = budget
    while remaining > 0 and (time.monotonic() - t0) < timeout_s:
        if len(conns)%16==0 and not memory_room():
            log(f"Memory reserve reached at {achieved} HTTP/2 streams")
            break
        n_streams = min(remaining, streams_per_conn)
        s = socket.create_connection((LOOPBACK_ADDR, port), timeout=10)
        s.settimeout(10.0)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        # Send preface + empty SETTINGS + connection WINDOW_UPDATE + SETTINGS ACK.
        s.sendall(
            H2_PREFACE
            + _h2_frame(0x04, 0x00, 0, b"")
            + _h2_frame(0x08, 0x00, 0, struct.pack("!I", 1024 * 1024))
        )
        # Read server initial frames until server SETTINGS arrives, then ACK.
        def recv_exact(n: int) -> bytes:
            out = bytearray()
            while len(out) < n:
                c = s.recv(n - len(out))
                if not c:
                    raise EOFError("EOF during H2 setup")
                out.extend(c)
            return bytes(out)

        def recv_frame() -> tuple[int, int, int, bytes]:
            hdr = recv_exact(9)
            ln = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
            ft = hdr[3]
            fl = hdr[4]
            sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
            pl = recv_exact(ln) if ln else b""
            return ft, fl, sid, pl

        while True:
            ft, fl, sid, _ = recv_frame()
            if ft == 0x04 and not (fl & 0x01):
                s.sendall(_h2_frame(0x04, 0x01, 0, b""))
                break

        # Open streams in waves of <= 32 so initial rf_handler never trips max_jobs!
        ready_streams: set[int] = set()
        next_sid = 1
        opened = 0
        while len(ready_streams) < n_streams:
            wave = min(n_streams - opened, 32)
            if wave > 0:
                frames = bytearray()
                for _ in range(wave):
                    frames.extend(_h2_frame(0x01, 0x05, next_sid, hb))
                    next_sid += 2
                    opened += 1
                s.sendall(frames)
            target_ready = opened
            while len(ready_streams) < target_ready:
                ft, fl, sid, pl = recv_frame()
                if ft == 0x00 and sid > 0 and b"data:" in pl:
                    ready_streams.add(sid)
                elif ft == 0x03 and sid > 0:
                    raise RuntimeError(f"H2 stream {sid} reset while opening SSE")
        achieved += len(ready_streams)
        conns.append(s)
        remaining -= n_streams

    return conns, achieved, time.monotonic() - t0


def _wait_fd_recovery(pid: int, baseline_fds: int, tolerance: int = 32, timeout_s: float = 6.0) -> tuple[int, int]:
    deadline = time.monotonic() + timeout_s
    fds = sample_process_open_fds(pid)
    rss = sample_process_rss_kib(pid)
    while time.monotonic() < deadline:
        fds = sample_process_open_fds(pid)
        rss = sample_process_rss_kib(pid)
        if fds >= 0 and fds <= baseline_fds + tolerance:
            break
        time.sleep(0.1)
    # Kernel descriptors can retire before the allocator returns pages to the OS.
    # Measure after the loop's quiescent maintenance pass instead of recording immediately.
    time.sleep(3)
    return sample_process_open_fds(pid), sample_process_rss_kib(pid)


def run_keepalive_phase(
    binary: Path,
    budget: int,
    probe_path: str,
    max_jobs: int,
    hold_seconds: float,
    extra_env: dict[str, str],
    fast_close: bool,
) -> dict[str, Any]:
    log(f"Keep-alive phase: declared budget={budget} on 127.0.0.1:0")
    env = {
        **extra_env,
        "ROC_WEB_CONNECTIONS": str(max(budget + 512, 1024)),
        "ROC_WEB_JOBS": str(max_jobs),
        "RF_IDLE_TIMEOUT_MS": str(max(180000,budget*2)),
        "RF_HEADER_TIMEOUT_MS": "30000",
        "RF_BODY_TIMEOUT_MS": "30000",
        "RF_WRITE_TIMEOUT_MS": "30000",
    }
    srv = ManagedLoopbackServer(binary, env)
    sockets: list[socket.socket] = []
    try:
        # Warm baseline probe
        ok0, _ = probe_http(srv.port, probe_path, count=1)
        assert ok0 == 1, "Baseline probe failed"
        base_rss = sample_process_rss_kib(srv.proc.pid)
        base_fds = sample_process_open_fds(srv.proc.pid)
        base_memory = memory_snapshot(srv.proc.pid)

        req = f"GET {probe_path} HTTP/1.1\r\nHost: {LOOPBACK_ADDR}\r\n\r\n".encode("ascii")
        sockets, failed, ramp_s = _establish_h1_sockets(
            srv.port, budget, req, _h1_keepalive_complete, batch_size=32, timeout_s=max(90.,budget/1250)
        )
        achieved = len(sockets)
        hold = idle_sample(srv.proc.pid, hold_seconds)
        peak_memory = memory_snapshot(srv.proc.pid)

        peak_rss = sample_process_rss_kib(srv.proc.pid)
        peak_fds = sample_process_open_fds(srv.proc.pid)
        log(f"Reached {achieved:,}/{budget:,} after {ramp_s:.3f}s; server FDs={peak_fds:,}, RSS={peak_rss:,} KiB; pid_status={srv.proc.poll()}")
        probe_ok, probe_lats = probe_http(srv.port, probe_path, count=20)

        # Verify sockets are still alive (non-blocking peek returns EAGAIN, not EOF).
        still_alive = 0
        for s in sockets:
            try:
                data = s.recv(1, socket.MSG_PEEK)
                if data:
                    still_alive += 1
            except BlockingIOError:
                still_alive += 1
            except OSError:
                pass

        close_started = time.monotonic()
        _close_sockets(sockets, fast_reset=fast_close)
        rec_fds, rec_rss = _wait_fd_recovery(srv.proc.pid, base_fds)
        drain_seconds = time.monotonic() - close_started
        recovered_memory = memory_snapshot(srv.proc.pid)
        rec_probe_ok, reconnect = probe_http(srv.port, probe_path, count=3)
    finally:
        _close_sockets(sockets, fast_reset=True)
        exit_rc = srv.stop()

    kib_per_conn = round(max(0, peak_rss - base_rss) / achieved, 2) if achieved > 0 else 0.0
    receipt = {
        "budget": budget,
        "achieved": achieved,
        "still_alive_after_hold": still_alive,
        "failed": failed,
        "ramp_seconds": round(ramp_s, 3),
        "idle_hold": hold,
        "drain_and_quiet_seconds": round(drain_seconds, 3),
        "fresh_connection_probe_ms": [round(x*1000,3) for x in reconnect],
        "memory": {"baseline": base_memory, "peak": peak_memory, "after_close": recovered_memory},
        "baseline_rss_kib": base_rss,
        "peak_rss_kib": peak_rss,
        "recovered_rss_kib": rec_rss,
        "kib_per_connection": kib_per_conn,
        "baseline_fds": base_fds,
        "peak_fds": peak_fds,
        "recovered_fds": rec_fds,
        "probe_ok": probe_ok,
        "probe_p50_ms": percentile_ms(probe_lats, 50),
        "probe_p95_ms": percentile_ms(probe_lats, 95),
        "probe_p99_ms": percentile_ms(probe_lats, 99),
        "post_recovery_probe_ok": rec_probe_ok,
        "shutdown_exit_code": exit_rc,
    }
    log(
        f"Keep-alive result: achieved={achieved}/{budget} (alive={still_alive}) "
        f"rss={base_rss}->{peak_rss}->{rec_rss} KiB ({kib_per_conn} KiB/conn) "
        f"fds={base_fds}->{peak_fds}->{rec_fds} "
        f"probe p50/p95/p99={receipt['probe_p50_ms']}/{receipt['probe_p95_ms']}/{receipt['probe_p99_ms']}ms "
        f"rc={exit_rc}"
    )
    receipt["qualified"] = achieved==budget
    assert still_alive == achieved, f"Keep-alive dropped sockets during hold: {still_alive}/{budget}"
    assert probe_ok == 20, f"Keep-alive probes under load failed: {probe_ok}/20"
    assert rec_probe_ok == 3, f"Post-recovery probes failed: {rec_probe_ok}/3"
    assert rec_fds <= base_fds + 32, f"FD leak after keep-alive recovery: base={base_fds} rec={rec_fds}"
    assert exit_rc == 0, f"Non-zero shutdown exit code: {exit_rc}"
    return receipt


def run_sse_phase(
    binary: Path,
    budget: int,
    sse_mode: str,
    sse_path: str,
    probe_path: str,
    publish_path: str | None,
    max_jobs: int,
    hold_seconds: float,
    extra_env: dict[str, str],
    fast_close: bool,
) -> dict[str, Any]:
    log(f"Parked SSE phase ({sse_mode}): declared budget={budget} path={sse_path} on 127.0.0.1:0")
    needed_conns = budget if sse_mode == "h1" else (budget // 100 + 64)
    env = {
        **extra_env,
        "ROC_WEB_CONNECTIONS": str(max(needed_conns + 512, 1024)),
        "ROC_WEB_JOBS": str(max_jobs),
        "RF_MAX_STREAMS": str(max(budget + 512, 1024)),
        "RF_IDLE_TIMEOUT_MS": str(max(180000,budget*2)),
        "RF_HEADER_TIMEOUT_MS": "30000",
        "RF_BODY_TIMEOUT_MS": "30000",
        "RF_WRITE_TIMEOUT_MS": "30000",
    }
    srv = ManagedLoopbackServer(binary, env)
    sockets: list[socket.socket] = []
    publish_receipt: dict[str, Any] | None = None
    try:
        ok0, _ = probe_http(srv.port, probe_path, count=1)
        assert ok0 == 1, "Baseline probe failed"
        base_rss = sample_process_rss_kib(srv.proc.pid)
        base_fds = sample_process_open_fds(srv.proc.pid)
        base_memory = memory_snapshot(srv.proc.pid)

        if sse_mode == "h1":
            req = f"GET {sse_path} HTTP/1.1\r\nHost: {LOOPBACK_ADDR}\r\n\r\n".encode("ascii")
            sockets, failed, ramp_s = _establish_h1_sockets(
                srv.port, budget, req, _h1_sse_parked, batch_size=32, timeout_s=max(90.,budget/1250)
            )
            achieved = len(sockets)
        else:
            sockets, achieved, ramp_s = _establish_h2_sse_streams(
                srv.port, budget, sse_path, streams_per_conn=100, timeout_s=max(90.,budget/1000)
            )
            failed = budget - achieved

        hold = idle_sample(srv.proc.pid, hold_seconds)
        peak_memory = memory_snapshot(srv.proc.pid)
        peak_rss = sample_process_rss_kib(srv.proc.pid)
        peak_fds = sample_process_open_fds(srv.proc.pid)
        log(f"Reached {achieved:,}/{budget:,} after {ramp_s:.3f}s; server FDs={peak_fds:,}, RSS={peak_rss:,} KiB; pid_status={srv.proc.poll()}")
        probe_ok, probe_lats = probe_http(srv.port, probe_path, count=20)

        # Optional live wake-on-publication fan-out check across all parked SSE streams (H1 or H2).
        if publish_path and achieved > 0:
            sel = selectors.DefaultSelector()
            pending_bufs: dict[socket.socket, bytearray] = {}
            h2_woken_sets: dict[socket.socket, set[int]] = {}
            h2_targets: dict[socket.socket, int] = {}
            if sse_mode == "h2":
                rem_t = achieved
                for s in sockets:
                    s.setblocking(False)
                    pending_bufs[s] = bytearray()
                    h2_woken_sets[s] = set()
                    h2_targets[s] = min(rem_t, 100)
                    rem_t -= h2_targets[s]
                    sel.register(s, selectors.EVENT_READ, s)
            else:
                for s in sockets:
                    s.setblocking(False)
                    pending_bufs[s] = bytearray()
                    sel.register(s, selectors.EVENT_READ, s)

            t_pub = time.monotonic()
            pub_ok, _ = probe_http(srv.port, publish_path, count=1, method="POST")
            assert pub_ok == 1, "Publish POST failed"
            woken = 0
            pub_deadline = t_pub + 30.0
            while woken < achieved and time.monotonic() < pub_deadline:
                for key, _ in sel.select(timeout=0.05):
                    s = key.data
                    try:
                        chunk = s.recv(16384)
                    except BlockingIOError:
                        continue
                    except OSError:
                        sel.unregister(s)
                        continue
                    if not chunk:
                        sel.unregister(s)
                        continue
                    b = pending_bufs[s]
                    b.extend(chunk)
                    if sse_mode == "h1":
                        if b"data: rev-" in b:
                            woken += 1
                            sel.unregister(s)
                    else:
                        # Parse H2 frames incrementally for DATA containing "data: rev-".
                        ws = h2_woken_sets[s]
                        while len(b) >= 9:
                            ln = (b[0] << 16) | (b[1] << 8) | b[2]
                            if len(b) < 9 + ln:
                                break
                            ft = b[3]
                            sid = struct.unpack("!I", b[5:9])[0] & 0x7FFFFFFF
                            pl = bytes(b[9:9 + ln])
                            del b[:9 + ln]
                            if ft == 0x00 and sid > 0 and b"data: rev-" in pl and sid not in ws:
                                ws.add(sid)
                                woken += 1
                        if len(ws) >= h2_targets[s]:
                            sel.unregister(s)
            fanout_ms = round((time.monotonic() - t_pub) * 1000.0, 2)
            sel.close()
            publish_receipt = {
                "woken_streams": woken,
                "expected_streams": achieved,
                "fanout_complete_ms": fanout_ms,
            }
            log(f"Publication fan-out ({sse_mode}): {woken}/{achieved} streams woken in {fanout_ms}ms")
            assert woken == achieved, f"Only {woken}/{achieved} parked SSE streams woke on publish!"

        actual_sockets = len(sockets)
        close_started = time.monotonic()
        _close_sockets(sockets, fast_reset=fast_close)
        rec_fds, rec_rss = _wait_fd_recovery(srv.proc.pid, base_fds)
        drain_seconds = time.monotonic() - close_started
        recovered_memory = memory_snapshot(srv.proc.pid)
        rec_probe_ok, reconnect = probe_http(srv.port, probe_path, count=3)
    finally:
        _close_sockets(sockets, fast_reset=True)
        exit_rc = srv.stop()

    kib_per_stream = round(max(0, peak_rss - base_rss) / achieved, 2) if achieved > 0 else 0.0
    receipt = {
        "mode": sse_mode,
        "budget": budget,
        "achieved": achieved,
        "tcp_connections": actual_sockets,
        "failed": failed,
        "ramp_seconds": round(ramp_s, 3),
        "idle_hold": hold,
        "drain_and_quiet_seconds": round(drain_seconds, 3),
        "fresh_connection_probe_ms": [round(x*1000,3) for x in reconnect],
        "memory": {"baseline": base_memory, "peak": peak_memory, "after_close": recovered_memory},
        "baseline_rss_kib": base_rss,
        "peak_rss_kib": peak_rss,
        "recovered_rss_kib": rec_rss,
        "kib_per_stream": kib_per_stream,
        "baseline_fds": base_fds,
        "peak_fds": peak_fds,
        "recovered_fds": rec_fds,
        "probe_ok": probe_ok,
        "probe_p50_ms": percentile_ms(probe_lats, 50),
        "probe_p95_ms": percentile_ms(probe_lats, 95),
        "probe_p99_ms": percentile_ms(probe_lats, 99),
        "publish_fanout": publish_receipt,
        "post_recovery_probe_ok": rec_probe_ok,
        "shutdown_exit_code": exit_rc,
    }
    log(
        f"Parked SSE ({sse_mode}) result: achieved={achieved}/{budget} "
        f"rss={base_rss}->{peak_rss}->{rec_rss} KiB ({kib_per_stream} KiB/stream) "
        f"fds={base_fds}->{peak_fds}->{rec_fds} "
        f"probe p50/p95/p99={receipt['probe_p50_ms']}/{receipt['probe_p95_ms']}/{receipt['probe_p99_ms']}ms "
        f"rc={exit_rc}"
    )
    receipt["qualified"] = achieved==budget
    assert probe_ok == 20, f"SSE probes under load failed: {probe_ok}/20"
    assert rec_probe_ok == 3, f"Post-recovery probes failed: {rec_probe_ok}/3"
    assert rec_fds <= base_fds + 32, f"FD leak after SSE recovery: base={base_fds} rec={rec_fds}"
    assert exit_rc == 0, f"Non-zero shutdown exit code: {exit_rc}"
    return receipt


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Loopback-only closed-loop capacity runner (launches supplied local binary on 127.0.0.1:0)."
    )
    ap.add_argument("binary", help="Path to local server executable to launch on 127.0.0.1:0")
    ap.add_argument("--keepalive", type=int, default=1000, help="Declared idle keep-alive connection budget (0 to skip)")
    ap.add_argument("--sse", type=int, default=1000, help="Declared parked SSE stream budget (0 to skip)")
    ap.add_argument("--sse-mode", choices=("h1", "h2"), default="h1", help="SSE transport mode (h1=1 conn/stream, h2=multiplexed)")
    ap.add_argument("--probe-path", default="/", help="Request path for keep-alive and latency probes")
    ap.add_argument("--sse-path", default="/stream-rev?target=1&hb=60000", help="Request path for parked SSE streams")
    ap.add_argument("--publish-path", default=None, help="Optional POST path to trigger commit wake across parked SSE streams")
    ap.add_argument("--max-jobs", type=int, default=64, help="Declared ROC_WEB_JOBS budget")
    ap.add_argument("--hold-seconds", type=float, default=0.5, help="Hold duration at peak before sampling & release")
    ap.add_argument("--env", action="append", default=[], help="Extra server env var KEY=VAL (cannot override ADDRESS/PORT)")
    ap.add_argument("--json-out", default=None, help="Optional path to write JSON capacity receipt")
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"Server binary not found or not executable: {binary}")

    probe_path = validate_rel_path(args.probe_path, "--probe-path")
    sse_path = validate_rel_path(args.sse_path, "--sse-path")
    publish_path = validate_rel_path(args.publish_path, "--publish-path") if args.publish_path else None

    extra_env: dict[str, str] = {}
    for item in args.env:
        if "=" not in item:
            raise SystemExit(f"Invalid --env entry (expected KEY=VAL): {item!r}")
        k, v = item.split("=", 1)
        if k in ("ROC_WEB_ADDRESS", "ROC_WEB_PORT"):
            raise SystemExit(f"Cannot override loopback-only setting {k}")
        extra_env[k] = v

    host_limits = inspect_host_limits(max(args.keepalive, args.sse if args.sse_mode=="h1" else (args.sse+99)//100))
    log(f"Host limits: {json.dumps(host_limits)}")

    # Avoid client ephemeral-port / TCP PCB TIME_WAIT starvation on large loopback phases.
    ephemeral = host_limits.get("ephemeral_ports") or 16384
    total_h1_sockets = args.keepalive + (args.sse if args.sse_mode == "h1" else 0)
    fast_close = total_h1_sockets >= 2000 or total_h1_sockets > int(ephemeral * 0.5)

    receipt: dict[str, Any] = {
        "binary": binary.name,
        "binary_bytes": binary.stat().st_size,
        "loopback_only": LOOPBACK_ADDR,
        "host_limits": host_limits,
        "declared_budgets": {
            "keepalive": args.keepalive,
            "sse": args.sse,
            "sse_mode": args.sse_mode,
            "max_jobs": args.max_jobs,
        },
        "keepalive": None,
        "sse": None,
    }

    if args.keepalive > 0:
        receipt["keepalive"] = run_keepalive_phase(
            binary, args.keepalive, probe_path, args.max_jobs, args.hold_seconds, extra_env, fast_close
        )
    if args.sse > 0:
        receipt["sse"] = run_sse_phase(
            binary, args.sse, args.sse_mode, sse_path, probe_path, publish_path,
            args.max_jobs, args.hold_seconds, extra_env, fast_close,
        )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(receipt, indent=2) + "\n")
        log(f"Wrote receipt to {out_path}")

    log("CAPACITY RECEIPT VERIFIED.")
    return 0 if all(phase is None or phase["qualified"] for phase in (receipt["keepalive"],receipt["sse"])) else 2


if __name__ == "__main__":
    sys.exit(main())
