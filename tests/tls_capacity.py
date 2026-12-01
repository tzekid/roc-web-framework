"""Measure TLS connections to a local child, including the cost of the handshake."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import ssl
import struct
import subprocess
import tempfile
import time

from capacity import (
    H2_PREFACE,
    ManagedLoopbackServer,
    _h2_frame,
    _hpack_lit_never,
    inspect_host_limits,
    memory_room,
    memory_snapshot,
    process_cpu_seconds,
    sample_process_open_fds,
    sample_process_rss_kib,
)


async def measure(binary, count, h2, output):
    per_connection = 100 if h2 else 1
    connections = (count + per_connection - 1) // per_connection
    host = inspect_host_limits(connections)
    with tempfile.TemporaryDirectory() as work:
        cert, key = Path(work) / "localhost.pem", Path(work) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key,
                "-out",
                cert,
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        ctx = ssl.create_default_context(cafile=str(cert))
        ctx.set_alpn_protocols(["h2" if h2 else "http/1.1"])
        server = ManagedLoopbackServer(
            binary,
            {
                "ROC_WEB_CERT": str(cert),
                "ROC_WEB_KEY": str(key),
                "ROC_WEB_CONNECTIONS": str(connections + 256),
                "ROC_WEB_JOBS": "1024",
                "RF_MAX_STREAMS": str(count + 2048),
                "RF_IDLE_TIMEOUT_MS": "600000",
            },
        )
        keep = []
        pid = server.proc.pid

        def snapshot():
            return {
                "rss_kib": sample_process_rss_kib(pid),
                "fds": sample_process_open_fds(pid),
                "memory": memory_snapshot(pid),
                "cpu_seconds": process_cpu_seconds(pid),
            }

        async def open_one(n):
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", server.port, ssl=ctx, server_hostname="localhost"
            )
            keep.append((reader, writer))
            ssl_obj = writer.get_extra_info("ssl_object")
            assert ssl_obj.selected_alpn_protocol() == ("h2" if h2 else "http/1.1")
            if not h2:
                writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await writer.drain()
                headers = await reader.readuntil(b"\r\n\r\n")
                assert (
                    headers.startswith(b"HTTP/1.1 200")
                    and await reader.readexactly(2) == b"ok"
                )
                return
            fields = (
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", b"/events"),
            )
            headers = b"".join(_hpack_lit_never(k, v) for k, v in fields)
            writer.write(H2_PREFACE + _h2_frame(4, 0, 0, b""))
            ready = set()
            for start in range(0, n, 16):
                end = min(n, start + 16)
                for i in range(start, end):
                    writer.write(_h2_frame(1, 5, 2 * i + 1, headers))
                await writer.drain()
                while len(ready) < end:
                    frame = await reader.readexactly(9)
                    length = int.from_bytes(frame[:3], "big")
                    kind, flags, sid = (
                        frame[3],
                        frame[4],
                        struct.unpack("!I", frame[5:])[0] & 0x7FFFFFFF,
                    )
                    data = await reader.readexactly(length)
                    if kind == 4 and not flags & 1:
                        writer.write(_h2_frame(4, 1, 0, b""))
                        await writer.drain()
                    elif kind == 0 and b"data: ready" in data:
                        ready.add(sid)
                    elif kind in (3, 7):
                        raise AssertionError((kind, sid, data))

        async def close_all():
            # Limit simultaneous TLS shutdowns. The timing includes close handshakes.
            for start in range(0, len(keep), 128):
                batch = keep[start : start + 128]
                for _, w in batch:
                    w.close()
                await asyncio.gather(
                    *(w.wait_closed() for _, w in batch), return_exceptions=True
                )
            keep.clear()

        try:
            baseline = snapshot()
            start = time.monotonic()
            for offset in range(0, connections, 16):
                if not memory_room():
                    raise RuntimeError("Host memory reserve reached")
                await asyncio.wait_for(
                    asyncio.gather(
                        *(
                            open_one(min(count - i * per_connection, per_connection))
                            for i in range(offset, min(offset + 16, connections))
                        )
                    ),
                    timeout=40,
                )
            ramp = time.monotonic() - start
            ready = snapshot()
            t0 = time.monotonic()
            await asyncio.sleep(2)
            assert all(not r.at_eof() for r, _ in keep)
            peak = snapshot()
            idle_interval = time.monotonic() - t0
            start = time.monotonic()
            await close_all()
            await asyncio.sleep(3)
            recovered = snapshot()
            assert recovered["fds"] <= baseline["fds"] + 8, (baseline, recovered)
            await asyncio.wait_for(open_one(1), timeout=10)
            await close_all()
            result = {
                "fixture": "bench/idle/main.roc",
                "kind": "H2 SSE" if h2 else "H1 keep-alive",
                "streams_or_connections": count,
                "tls_connections": connections,
                "host": host,
                "ramp_seconds": round(ramp, 3),
                "recovery_seconds_including_quiet": round(time.monotonic() - start, 3),
                "hold_seconds": idle_interval,
                "baseline": baseline,
                "end_of_ramp": ready,
                "peak": peak,
                "after_close": recovered,
                "reconnect_verified": True,
            }
        finally:
            await close_all()
            exit_code = server.stop(timeout=15)
        assert exit_code == 0, exit_code
        result["shutdown_exit_code"] = exit_code
        output.write_text(json.dumps(result, indent=2) + "\n")
        print(
            f"{count:,} {result['kind']} over {connections:,} TLS connections; RSS {peak['rss_kib']:,} to {recovered['rss_kib']:,} KiB"
        )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary", type=Path)
    ap.add_argument("--count", type=int, required=True)
    ap.add_argument("--h2", action="store_true")
    ap.add_argument("--output", type=Path, required=True)
    opts = ap.parse_args()
    if not 1 <= opts.count <= 100000:
        ap.error("count must be 1..100000")
    asyncio.run(measure(opts.binary.resolve(), opts.count, opts.h2, opts.output))
