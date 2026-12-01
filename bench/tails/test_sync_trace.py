#!/usr/bin/env python3
"""Focused Linux unit tests for bench/tails/sync_trace.c."""

from __future__ import annotations

import argparse
import errno
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


TAILS_DIR = Path(__file__).resolve().parent


def run(cmd: list[str], *, env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, env=env, cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(f"failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def parse_trace(path: Path) -> tuple[dict, list[dict]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines, f"empty trace: {path}"
    objs = [json.loads(line) for line in lines]
    meta, events = objs[0], objs[1:]
    assert meta["type"] == "meta" and meta["version"] == 1 and meta["clock"] == "CLOCK_MONOTONIC"
    assert meta["init_mono_ns"] > 0 and meta["init_realtime_ns"] > 0
    for ev in events:
        assert ev["type"] == "sync" and ev["op"] in ("fsync", "fdatasync")
        assert ev["cls"] in ("wal", "main", "other")
        assert ev["start_ns"] > 0 and ev["end_ns"] >= ev["start_ns"]
        assert ev["dur_ns"] == ev["end_ns"] - ev["start_ns"]
        assert ev["pid"] == meta["pid"] and ev["tid"] > 0
    return meta, events


def parse_kv(text: str) -> dict[str, str]:
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def build_native(build_dir: Path) -> tuple[Path, Path]:
    cc = os.environ.get("CC", "cc")
    so_path = build_dir / "sync_trace.so"
    drv_path = build_dir / "test_sync_trace"
    run([cc, "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
         "-o", str(so_path), str(TAILS_DIR / "sync_trace.c"), "-ldl", "-pthread"])
    run([cc, "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
         "-o", str(drv_path), str(TAILS_DIR / "test_sync_trace.c")])
    return so_path, drv_path


def test_suite(so_path: Path, drv_path: Path, tmp: Path) -> None:
    workdir = tmp / "suite"
    workdir.mkdir()
    trace = tmp / "suite.jsonl"
    env = {
        **os.environ,
        "LD_PRELOAD": str(so_path),
        "RF_SYNC_TRACE": str(trace),
        "ROC_WEB_DB": str(workdir / "custom_store"),
    }
    kv = parse_kv(run([str(drv_path), "suite", str(workdir)], env=env).stdout)
    parent_pid, main_tid, reuse_fd = int(kv["PARENT_PID"]), int(kv["MAIN_TID"]), int(kv["REUSE_FD"])
    worker_tids = {int(x) for x in kv["WORKER_TIDS"].split(",")}
    assert len(worker_tids) == 4

    meta, events = parse_trace(trace)
    assert (meta["pid"], meta["total"], meta["recorded"], meta["dropped"]) == (parent_pid, 55, 55, 0)
    assert len(events) == 55

    expected_prefix = [
        ("fsync", "main", 0, 0),
        ("fdatasync", "wal", 0, 0),
        ("fsync", "other", -1, errno.EBADF),
        ("fdatasync", "other", -1, errno.EBADF),
        # fd reuse on reuse_fd: close+open, dup2, raw SYS_close, deleted WAL
        ("fsync", "main", 0, 0),
        ("fdatasync", "wal", 0, 0),
        ("fsync", "other", 0, 0),
        ("fdatasync", "wal", 0, 0),
        ("fsync", "main", 0, 0),
        ("fsync", "other", 0, 0),
        ("fdatasync", "wal", 0, 0),
        # dir fd, custom ROC_WEB_DB main & wal, post-fork parent sync
        ("fsync", "other", 0, 0),
        ("fsync", "main", 0, 0),
        ("fdatasync", "wal", 0, 0),
        ("fsync", "main", 0, 0),
    ]
    for i, exp in enumerate(expected_prefix):
        ev = events[i]
        assert (ev["op"], ev["cls"], ev["rc"], ev["err"]) == exp, f"event[{i}]={ev} != {exp}"
        assert ev["tid"] == main_tid
    for i in range(4, 11):
        assert events[i]["fd"] == reuse_fd, f"event[{i}] expected reused fd {reuse_fd}: {events[i]}"

    worker_events = events[15:]
    assert len(worker_events) == 40
    assert {e["tid"] for e in worker_events} == worker_tids
    assert meta["summary"] == {
        "fsync": {"wal": 0, "main": 25, "other": 4},
        "fdatasync": {"wal": 25, "main": 0, "other": 1},
    }, meta["summary"]
    print("PASS: full suite (rc/errno, classes, fd reuse, fork, threads, env strip)")


def test_overflow(so_path: Path, drv_path: Path, tmp: Path) -> None:
    trace = tmp / "overflow.jsonl"
    env = {**os.environ, "LD_PRELOAD": str(so_path), "RF_SYNC_TRACE": str(trace)}
    run([str(drv_path), "overflow", str(tmp / "cap.sqlite-wal"), "16400"], env=env)
    meta, events = parse_trace(trace)
    assert (meta["cap"], meta["total"], meta["recorded"], meta["dropped"]) == (16384, 16400, 16384, 16)
    assert len(events) == 16384 and meta["summary"]["fdatasync"]["wal"] == 16400
    print("PASS: bounded 16384 static array overflow (total=16400, dropped=16, summary=16400)")


def test_comm_and_scope(so_path: Path, drv_path: Path, tmp: Path) -> None:
    # Mimics taskset pre-exec: launcher != RF_SYNC_TRACE_COMM, exec'd target == RF_SYNC_TRACE_COMM.
    target = tmp / "approvals"
    shutil.copy2(drv_path, target)
    target.chmod(0o755)
    trace = tmp / "comm.jsonl"
    env = {
        **os.environ,
        "LD_PRELOAD": str(so_path),
        "RF_SYNC_TRACE": str(trace),
        "RF_SYNC_TRACE_COMM": "approvals",
    }
    kv = parse_kv(run([str(drv_path), "comm-launcher", str(target), str(tmp / "q.sqlite-wal")], env=env).stdout)
    meta, events = parse_trace(trace)
    assert meta["pid"] == int(kv["NOOP_PID"]) and meta["total"] == 2
    assert [(e["op"], e["cls"]) for e in events] == [("fsync", "wal"), ("fdatasync", "wal")]
    print("PASS: RF_SYNC_TRACE_COMM skips pre-exec launcher and traces target binary only")

    # Relative RF_SYNC_TRACE survives chdir("/").
    rel_dir = tmp / "reldir"
    rel_dir.mkdir()
    env = {**os.environ, "LD_PRELOAD": str(so_path), "RF_SYNC_TRACE": "rel.jsonl"}
    run([str(drv_path), "chdir-rel", str(rel_dir / "app.sqlite")], env=env, cwd=rel_dir)
    meta, events = parse_trace(rel_dir / "rel.jsonl")
    assert meta["total"] == 1 and events[0]["cls"] == "main"
    print("PASS: relative RF_SYNC_TRACE preserved across chdir(/)")

    # Dormant when RF_SYNC_TRACE unset.
    env = {k: v for k, v in os.environ.items() if k != "RF_SYNC_TRACE"}
    env["LD_PRELOAD"] = str(so_path)
    run([str(drv_path), "noop", str(tmp / "dormant.sqlite")], env=env)
    print("PASS: dormant pass-through when RF_SYNC_TRACE unset")


def test_sqlite_pair(so_path: Path, baseline_bin: Path, candidate_bin: Path, tmp: Path) -> None:
    for label, bin_path, expected_op in [("baseline", baseline_bin, "fsync"), ("candidate", candidate_bin, "fdatasync")]:
        db_dir = tmp / f"sqlite-{label}"
        db_dir.mkdir()
        db_path, trace = db_dir / "bench.sqlite", tmp / f"sqlite-{label}.jsonl"
        env = {**os.environ, "LD_PRELOAD": str(so_path), "RF_SYNC_TRACE": str(trace), "ROC_WEB_DB": str(db_path)}
        run([str(bin_path), str(db_path), "20"], env=env)
        meta, events = parse_trace(trace)
        assert meta["dropped"] == 0 and all(e["rc"] == 0 for e in events)
        assert {e["op"] for e in events} == {expected_op}
        assert {"wal", "main"} <= {e["cls"] for e in events}
        print(f"PASS: unchanged SQLite FULL {label} -> op={expected_op}, total={meta['total']}, summary={meta['summary'][expected_op]}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--so", type=Path)
    ap.add_argument("--driver", type=Path)
    ap.add_argument("--sqlite-baseline", type=Path)
    ap.add_argument("--sqlite-candidate", type=Path)
    ap.add_argument("--tmpdir", type=Path)
    args = ap.parse_args()
    if sys.platform != "linux":
        raise SystemExit("test_sync_trace.py must run on Linux")

    with tempfile.TemporaryDirectory(prefix="rf-sync-trace-", dir=args.tmpdir) as td:
        tmp = Path(td)
        so_path, drv_path = (args.so.resolve(), args.driver.resolve()) if (args.so and args.driver) else build_native(tmp)
        test_suite(so_path, drv_path, tmp)
        test_overflow(so_path, drv_path, tmp)
        test_comm_and_scope(so_path, drv_path, tmp)
        if args.sqlite_baseline and args.sqlite_candidate:
            test_sqlite_pair(so_path, args.sqlite_baseline.resolve(), args.sqlite_candidate.resolve(), tmp)

    print("ALL SYNC TRACE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
