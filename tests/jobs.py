#!/usr/bin/env python3
"""Real end-to-end verification for bounded in-process background Roc jobs."""
import argparse
import http.client
import json
import os
from pathlib import Path
import queue
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def start_server(binary, env_extra):
    env = {**os.environ, "ROC_WEB_PORT": "0", **env_extra}
    proc = subprocess.Popen(
        [str(Path(binary).resolve())],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
    )
    out_q = queue.Queue()
    err_lines = []
    err_lock = threading.Lock()

    def read_stdout():
        for line in proc.stdout:
            out_q.put(line)
        out_q.put("")

    def read_stderr():
        for line in proc.stderr:
            with err_lock:
                err_lines.append(line.rstrip("\r\n"))

    threading.Thread(target=read_stdout, daemon=True).start()
    t_err = threading.Thread(target=read_stderr, daemon=True)
    t_err.start()

    try:
        while True:
            line = out_q.get(timeout=20)
            if not line:
                t_err.join(timeout=2)
                raise RuntimeError(
                    f"server exited before LISTEN (rc={proc.poll()}): {err_lines}"
                )
            if line.startswith("LISTEN "):
                port = int(line.split()[1])
                return proc, port, err_lines, err_lock, t_err
    except BaseException:
        proc.kill()
        proc.wait()
        raise


def stop_server(proc, t_err=None):
    if proc.poll() is None:
        proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
    try:
        rc = proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    if t_err is not None:
        t_err.join(timeout=5)
    return rc


def http_get(port, path, headers=None, timeout=10):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body, dict((k.lower(), v) for k, v in resp.getheaders())
    finally:
        conn.close()


def read_sse_events(port, path, count, timeout=10):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    events = []
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        assert resp.status == 200, resp.status
        buf = b""
        deadline = time.monotonic() + timeout
        while len(events) < count:
            assert time.monotonic() < deadline, f"timed out waiting for {count} SSE events; got {events}"
            chunk = resp.read(1)
            assert chunk, f"SSE stream ended early after {len(events)} events"
            buf += chunk
            if buf.endswith(b"\n\n"):
                events.append(buf.decode("utf-8"))
                buf = b""
            assert len(buf) < 8192
        return events
    finally:
        conn.close()


def query_sqlite(db_path, sql, params=()):
    with sqlite3.connect(db_path) as con:
        return con.execute(sql, params).fetchall()


def find_libuv_archive():
    import platform
    want_arch = platform.machine().lower()
    candidates = sorted((ROOT / ".build" / "apps").glob("*/deps/libuv/libuv.a"))
    candidates += sorted((ROOT / ".build").rglob("libuv*.a"))
    for candidate in candidates:
        if not candidate.is_file():
            continue
        if sys.platform == "darwin":
            info = subprocess.run(
                ["lipo", "-info", str(candidate)],
                capture_output=True,
                text=True,
            )
            if info.returncode != 0 or want_arch not in info.stdout.rsplit(":", 1)[-1]:
                continue
        return candidate
    return None


def build_env():
    env = os.environ.copy()
    if sys.platform == "darwin" and Path("/opt/homebrew/bin/cmake").is_file():
        env["PATH"] = f"/opt/homebrew/bin:{env.get('PATH', '')}"
    return env


def test_native_sanitizers():
    if os.name == "nt":
        return
    uv_inc = ROOT / ".build" / "vendor" / "libuv" / "include"
    uv_lib = find_libuv_archive()
    if not uv_inc.is_dir() or uv_lib is None:
        raise RuntimeError("Vendored libuv include/archive not found; build fixture first")

    out_dir = ROOT / ".build" / "jobs-native"
    out_dir.mkdir(parents=True, exist_ok=True)
    common = [
        "cc",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wpedantic",
        "-Wshadow",
        "-g",
        "-O1",
        f"-I{uv_inc}",
        str(ROOT / "native" / "jobs.c"),
        str(ROOT / "tests" / "jobs_native_test.c"),
        str(uv_lib),
        "-lpthread",
    ]
    if sys.platform.startswith("linux"):
        common.extend(["-ldl", "-lm"])

    asan_bin = out_dir / "jobs_native_asan"
    subprocess.run(
        [*common, "-fsanitize=address,undefined", "-o", str(asan_bin)], check=True
    )
    res = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)

    tsan_bin = out_dir / "jobs_native_tsan"
    subprocess.run([*common, "-fsanitize=thread", "-o", str(tsan_bin)], check=True)
    res = subprocess.run([str(tsan_bin)], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)

    if sys.platform == "darwin" and shutil.which("leaks"):
        plain_bin = out_dir / "jobs_native_plain"
        subprocess.run([*common, "-o", str(plain_bin)], check=True)
        res = subprocess.run(
            ["leaks", "--atExit", "--", str(plain_bin)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, (res.returncode, res.stdout, res.stderr)
    print("Native C jobs scheduler ASan/UBSan, TSan, and leak checks passed.")


def test_zero_request_publish_subscribe_and_shutdown(exe):
    with tempfile.TemporaryDirectory() as work:
        db = Path(work) / "jobs.sqlite"
        proc, port, err_lines, err_lock, t_err = start_server(
            exe, {"ROC_WEB_DB": str(db), "JOBS_MODE": "publish"}
        )
        try:
            # Strict requirement: NO HTTP requests while background publication runs!
            time.sleep(0.45)

            status, body, _ = http_get(port, "/inspect")
            assert status == 200, (status, body)
            data = json.loads(body.decode("utf-8"))
            rev = data["cursor"]["ok"]["revision"]
            epoch = data["cursor"]["ok"]["epoch"]
            bg_events = data["background"]["ok"]["events"]
            hb_events = data["heartbeat"]["ok"]["events"]
            assert rev >= 4, data
            assert len(bg_events) >= 3, bg_events
            assert len(hb_events) >= 2, hb_events
            payloads = [e["payload"] for e in bg_events]
            assert payloads[:3] == ["seq-1", "seq-2", "seq-3"], payloads

            # Later SSE subscribe: receives durable history AND live background pushes
            # with zero POST requests!
            events = read_sse_events(port, f"/events?after={epoch}:0", count=3, timeout=10)
            assert all("event: revision" in ev and "data: ok" in ev for ev in events), events
            ids = []
            for ev in events:
                for line in ev.splitlines():
                    if line.startswith("id: "):
                        ids.append(int(line.split(":", 2)[2]))
            assert len(ids) == 3 and ids[0] >= 3 and ids[2] > ids[0], ids

            # Registering outside init! must be rejected cleanly.
            st, msg, _ = http_get(port, "/schedule-outside-init")
            assert st == 400 and b"init!" in msg, (st, msg)
        finally:
            rc = stop_server(proc, t_err)
            assert rc == 0, (rc, err_lines)

        with err_lock:
            assert err_lines.count("jobs-fixture shutdown") == 1, err_lines

        # Verify SQLite integrity and durable persisted events after graceful shutdown.
        assert query_sqlite(db, "PRAGMA integrity_check") == [("ok",)]
        rows = query_sqlite(
            db,
            "SELECT stream, event_type, payload_json FROM _rf_events ORDER BY revision",
        )
        bg_rows = [r for r in rows if r[0] == "background"]
        hb_rows = [r for r in rows if r[0] == "heartbeat"]
        assert len(bg_rows) >= 4 and len(hb_rows) >= 2, rows

        # Also verify Web.stop_after! graceful shutdown with active background jobs.
        proc2, port2, err_lines2, _, t_err2 = start_server(
            exe, {"ROC_WEB_DB": str(db), "JOBS_MODE": "publish"}
        )
        try:
            time.sleep(0.15)
            st, body, _ = http_get(port2, "/stop")
            assert (st, body) == (200, b"stopping")
            rc2 = proc2.wait(timeout=10)
            t_err2.join(timeout=5)
            assert rc2 == 0, (rc2, err_lines2)
            assert err_lines2.count("jobs-fixture shutdown") == 1, err_lines2
        finally:
            if proc2.poll() is None:
                proc2.kill()
                proc2.wait()

    print("Zero-request background publication, live SSE subscribe, and graceful shutdown passed.")


def test_rehearsal_suppresses_jobs(exe):
    with tempfile.TemporaryDirectory() as work:
        db = Path(work) / "rehearse.sqlite"
        with sqlite3.connect(db) as con:
            con.execute("CREATE TABLE attempts(id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT NOT NULL) STRICT")
            con.execute("INSERT INTO attempts(note) VALUES('before-rehearsal')")
        env = {
            **os.environ,
            "ROC_WEB_DB": str(db),
            "ROC_WEB_REHEARSE": "1",
            "JOBS_MODE": "publish",
        }
        res = subprocess.run([str(exe)], env=env, capture_output=True, text=True, timeout=15)
        assert res.returncode == 0, (res.returncode, res.stderr)
        assert "Migration rehearsal passed on a database copy." in res.stderr, res.stderr
        assert "bg-tick:" not in res.stderr, res.stderr
        tables = [r[0] for r in query_sqlite(db, "SELECT name FROM sqlite_master WHERE type='table'")]
        assert "_rf_events" not in tables, tables
        assert query_sqlite(db, "SELECT note FROM attempts") == [("before-rehearsal",)]
    print("Rehearsal background job suppression passed.")


def test_failed_init_and_registration_bounds(exe):
    cases = [
        ("fail_after_register", "intentional init failure"),
        ("too_many", "maximum background jobs (16) reached"),
        ("duplicate", "duplicate background job name"),
        ("bad_delay_low", "between 10 and 86400000"),
        ("bad_delay_high", "exceeds 86400000"),
        ("bad_name", "must not be empty"),
        ("bad_name_ctrl", "invalid control characters"),
    ]
    with tempfile.TemporaryDirectory() as work:
        for mode, expected in cases:
            db = Path(work) / f"{mode}.sqlite"
            env = {**os.environ, "ROC_WEB_DB": str(db), "JOBS_MODE": mode}
            res = subprocess.run([str(exe)], env=env, capture_output=True, text=True, timeout=15)
            assert res.returncode != 0, (mode, res.returncode, res.stderr)
            assert expected in res.stderr, (mode, expected, res.stderr)
            assert "bg-tick:" not in res.stderr, (mode, res.stderr)
            if db.exists():
                tables = [r[0] for r in query_sqlite(db, "SELECT name FROM sqlite_master WHERE type='table'")]
                if "_rf_events" in tables:
                    assert query_sqlite(db, "SELECT COUNT(*) FROM _rf_events")[0][0] == 0
    print("Failed init handle discard and registration bounds passed.")


def test_bounded_runtime_errors_and_delays(exe):
    with tempfile.TemporaryDirectory() as work:
        # 1. Persistent erroring job stops after 5 consecutive errors, truncates/sanitizes log,
        #    while healthy sibling job continues publishing durably.
        db1 = Path(work) / "errors.sqlite"
        proc, port, err_lines, err_lock, t_err = start_server(
            exe, {"ROC_WEB_DB": str(db1), "JOBS_MODE": "failing_job"}
        )
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                with err_lock:
                    if any("background job 'flaky' stopped after 5 consecutive errors" in l for l in err_lines):
                        break
                time.sleep(0.05)
            else:
                raise AssertionError(f"flaky job did not hit 5-error cap: {err_lines}")

            # Wait extra time to ensure flaky never runs a 6th time!
            time.sleep(0.35)
            st, body, _ = http_get(port, "/inspect")
            assert st == 200
            healthy = json.loads(body.decode("utf-8"))["healthy"]["ok"]["events"]
            assert len(healthy) >= 4, healthy
        finally:
            assert stop_server(proc, t_err) == 0

        flaky_lines = [l for l in err_lines if l.startswith("background job 'flaky' failed")]
        assert len(flaky_lines) == 5, flaky_lines
        for line in flaky_lines:
            assert len(line) <= 600, len(line)
            assert "..." in line, line
            assert "boom with control " in line, line

        # 2. Transient error recovers on tick 3 and publishes durable event then stops cleanly.
        db2 = Path(work) / "transient.sqlite"
        proc2, port2, err_lines2, err_lock2, t_err2 = start_server(
            exe, {"ROC_WEB_DB": str(db2), "JOBS_MODE": "transient_error"}
        )
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                with err_lock2:
                    if any("transient-recovered:3" in l for l in err_lines2):
                        break
                time.sleep(0.05)
            else:
                raise AssertionError(f"transient job did not recover: {err_lines2}")
            st, body, _ = http_get(port2, "/inspect")
            assert st == 200
            ev = json.loads(body.decode("utf-8"))["transient"]["ok"]["events"]
            assert len(ev) == 1 and ev[0]["payload"] == "attempt-3", ev
        finally:
            assert stop_server(proc2, t_err2) == 0

        # 3. Out-of-range runtime delay stops cleanly after 5 errors.
        db3 = Path(work) / "baddelay.sqlite"
        proc3, _, err_lines3, err_lock3, t_err3 = start_server(
            exe, {"ROC_WEB_DB": str(db3), "JOBS_MODE": "bad_runtime_delay"}
        )
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                with err_lock3:
                    if any("background job 'invalid-delay' stopped after 5 consecutive errors" in l for l in err_lines3):
                        break
                time.sleep(0.05)
            else:
                raise AssertionError(f"bad-delay job did not stop: {err_lines3}")
        finally:
            assert stop_server(proc3, t_err3) == 0
    print("Bounded runtime errors, sanitization, recovery, and delay caps passed.")


def test_off_loop_and_graceful_drain(exe):
    with tempfile.TemporaryDirectory() as work:
        db = Path(work) / "drain.sqlite"
        proc, port, err_lines, err_lock, t_err = start_server(
            exe, {"ROC_WEB_DB": str(db), "JOBS_MODE": "slow_drain"}
        )
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with err_lock:
                    if "slow-job-started" in err_lines:
                        break
                time.sleep(0.01)
            else:
                raise AssertionError(f"slow job did not start: {err_lines}")

            # While the 350ms job is mid-sleep, HTTP /ping must respond immediately!
            t0 = time.monotonic()
            st, body, _ = http_get(port, "/ping")
            elapsed = time.monotonic() - t0
            assert (st, body) == (200, b"pong")
            assert elapsed < 0.2, f"HTTP blocked by background job ({elapsed:.3f}s)"

            # Trigger SIGTERM while the 350ms background job is STILL running!
            rc = stop_server(proc, t_err)
            assert rc == 0, (rc, err_lines)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        assert "slow-job-finished" in err_lines, err_lines
        assert "jobs-fixture shutdown" in err_lines, err_lines
        assert err_lines.index("slow-job-finished") < err_lines.index("jobs-fixture shutdown"), err_lines
        rows = query_sqlite(
            db,
            "SELECT stream, event_type, payload_json FROM _rf_events WHERE stream='drain'",
        )
        assert len(rows) == 1 and "finished-cleanly" in rows[0][2], rows
    print("Off-loop concurrency and graceful in-flight drain passed.")


def test_generation_retirement_reload():
    with tempfile.TemporaryDirectory() as work:
        work_path = Path(work).resolve()
        app_dir = work_path / "reload_app"
        app_dir.mkdir()
        db = work_path / "reload.sqlite"
        rel_pf = os.path.relpath(ROOT / "platform" / "main.roc", app_dir).replace(os.sep, "/")

        def write_app(tag, fail_init=False):
            init_tail = (
                'Err(InitFailed("reject gen"))'
                if fail_init
                else "Ok({})"
            )
            source = f'''app [Context, program] {{ pf: platform "{rel_pf}" }}
import pf.Web
import pf.Jobs
import pf.Live
import pf.Host

Context : {{}}
program = {{ init!, respond!, shutdown! }}

init! : () => Try(Context, [InitFailed(Str)])
init! = || {{
\tJobs.every!("{tag}", 25, || Live.publish!("reloads", "{tag}", "{tag}"))?
\t{init_tail}
}}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |_req, _ctx| Ok(Web.text(200, "{tag}"))

shutdown! : Context => {{}}
shutdown! = |_ctx| Host.log!("shutdown:{tag}")
'''
            (app_dir / "main.roc").write_text(source, encoding="utf-8")

        write_app("gen1")
        cmd = [
            sys.executable,
            str(ROOT / "web"),
            "dev",
            str(app_dir / "main.roc"),
            "-o",
            str(work_path / ("dev-server.exe" if os.name == "nt" else "dev-server")),
        ]
        env = {**build_env(), "ROC_WEB_PORT": "0", "ROC_WEB_DB": str(db)}
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            env=env,
        )
        lines = queue.Queue()
        tail = []

        def reader():
            for line in proc.stdout:
                tail.append(line.rstrip())
                del tail[:-80]
                lines.put(line)
            lines.put("")

        threading.Thread(target=reader, daemon=True).start()

        def until(prefix, timeout=180):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    line = lines.get(timeout=0.5)
                except queue.Empty:
                    continue
                if line.startswith(prefix):
                    return line
                if line == "":
                    break
            raise AssertionError((prefix, tail))

        try:
            port = int(until("LISTEN ", 240).split()[1])
            # Gen 1 publishes with NO requests yet.
            time.sleep(0.25)
            rows1 = query_sqlite(db, "SELECT event_type FROM _rf_events WHERE stream='reloads'")
            assert len(rows1) >= 3 and all(r[0] == "gen1" for r in rows1), rows1

            # Swap to Gen 2.
            write_app("gen2")
            until("Reload ready: 1")
            st, body, _ = http_get(port, "/")
            assert (st, body) == (200, b"gen2"), (st, body)

            # Record max revision right after gen1 retired and gen2 took over.
            swap_rev = query_sqlite(db, "SELECT COALESCE(MAX(revision), 0) FROM _rf_events")[0][0]
            time.sleep(0.30)
            after_rows = query_sqlite(
                db,
                "SELECT revision, event_type FROM _rf_events WHERE stream='reloads' AND revision > ? ORDER BY revision",
                (swap_rev,),
            )
            assert len(after_rows) >= 3, after_rows
            assert all(r[1] == "gen2" for r in after_rows), f"old gen1 leaked after retirement: {after_rows}"

            # Attempt reload to Gen 3 that registers a job and fails init!
            write_app("gen3", fail_init=True)
            until("Reload ready: 2")
            st, body, _ = http_get(port, "/")
            assert (st, body) == (200, b"gen2"), (st, body)
            time.sleep(0.25)
            gen3_rows = query_sqlite(db, "SELECT COUNT(*) FROM _rf_events WHERE event_type='gen3'")[0][0]
            assert gen3_rows == 0, f"failed gen3 job leaked/ran: {gen3_rows}"
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
            try:
                rc = proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            assert rc == 0, (rc, tail)

    print("Live hot-reload generation retirement and failed-reload discard passed.")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary", nargs="?", help="Prebuilt jobs fixture binary")
    ap.add_argument("--skip-reload", action="store_true")
    ap.add_argument("--skip-native", action="store_true")
    args = ap.parse_args()

    if args.binary:
        exe = Path(args.binary).resolve()
    else:
        exe = ROOT / ".build" / ("jobs-fixture.exe" if os.name == "nt" else "jobs-fixture")
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "web"),
                "build",
                str(ROOT / "tests" / "fixtures" / "jobs" / "main.roc"),
                "-o",
                str(exe),
            ],
            cwd=ROOT,
            env=build_env(),
            check=True,
        )

    if not args.skip_native:
        test_native_sanitizers()
    test_zero_request_publish_subscribe_and_shutdown(exe)
    test_rehearsal_suppresses_jobs(exe)
    test_failed_init_and_registration_bounds(exe)
    test_bounded_runtime_errors_and_delays(exe)
    test_off_loop_and_graceful_drain(exe)
    if not args.skip_reload:
        test_generation_retirement_reload()

    print("All background Jobs E2E and safety gates passed.")


if __name__ == "__main__":
    main()
