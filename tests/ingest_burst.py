"""Admit an ingest burst into unused writer slots while an independent reader makes progress."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time

from feed_fast_hit import AUTH, http_json, post_ingest
from http_app import listener, stop


def exercise(binary):
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "analytics.db"
        proc, port = listener(binary, ROC_WEB_DB=str(path), ROC_WEB_DB_SYNCHRONOUS="FULL",
                              ROC_WEB_METRICS="/metrics", ROC_WEB_JOBS="64", ANALYTICS_VIEWER_AUTH=AUTH)
        try:
            post_ingest(port, "warm", 1)
            with closing(sqlite3.connect(path)) as gate, ThreadPoolExecutor(max_workers=24) as pool:
                gate.execute("BEGIN IMMEDIATE")
                try:
                    writes = [pool.submit(post_ingest, port, f"burst-{i}", 1) for i in range(22)]
                    deadline = time.monotonic() + 0.8
                    while True:
                        status, metrics = http_json(port, "GET", "/metrics")
                        assert status == 200
                        match = re.search(r'roc_web_writer_queue_depth\{lane="ingest"\} (\d+)', metrics)
                        if match and int(match[1]) >= 20:
                            break
                        assert time.monotonic() < deadline, (match[1] if match else "missing ingest gauge", [str(f.exception()) for f in writes if f.done()])
                        time.sleep(0.003)
                    status, snapshot = http_json(port, "GET", "/summary")
                    assert status == 200 and snapshot["stored_events"] == 1, snapshot
                finally:
                    gate.rollback()
                assert all(f.result(timeout=5)["ok"] for f in writes)
                assert gate.execute("SELECT count(DISTINCT batch_id) FROM analytics_events").fetchone() == (23,)
        finally:
            assert stop(proc) == 0
    print("22 queued ingests committed, and a reader saw the previous snapshot while the writer was locked.")


if __name__ == "__main__":
    exercise(Path(sys.argv[1]).resolve())
