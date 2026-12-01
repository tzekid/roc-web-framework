"""A stalled durable writer must leave capacity for readers on the previous WAL snapshot."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import closing
import http.client
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import threading
import time

from approvals import EDITOR, READER, Page, form, request
from http_app import listener, stop


def wait_depth(port, depth, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        metrics = request(port, "/metrics")[1]
        high = re.search(rb'roc_web_writer_queue_high_water\{lane="interactive"\} (\d+)', metrics)
        current = re.search(rb'roc_web_writer_queue_depth\{lane="interactive"\} (\d+)', metrics)
        if high and current and int(high[1]) > 0:
            active = int(current[1])
            if (depth == 0 and active == 0) or (depth > 0 and active >= depth):
                return
        time.sleep(0.003)
    raise AssertionError(f"Writer queue did not reach depth {depth}")


def exercise(binary):
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "approval.sqlite"
        proc, port = listener(
            binary,
            ROC_WEB_DB=str(db),
            ROC_WEB_DB_SYNCHRONOUS="FULL",
            ROC_WEB_DB_MAX_STMT_MS="3000",
            ROC_WEB_JOBS="32",
            ROC_WEB_WORKERS="",
            ROC_WEB_METRICS="/metrics",
            APPROVALS_EDITOR_AUTH=EDITOR,
            APPROVALS_READER_AUTH=READER,
        )
        try:
            page = Page()
            page.feed(request(port, "/", EDITOR)[1].decode())
            sent = [threading.Event() for _ in range(20)]

            def submit(i, title=None):
                data, headers = form(
                    {**page.fields, "title": title or f"queued-{i}", "key": f"{i:032x}"},
                    b"proof",
                )
                con = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
                try:
                    con.request(
                        "POST", "/approvals", data, {**headers, "Authorization": EDITOR}
                    )
                    if i < len(sent):
                        sent[i].set()
                    response = con.getresponse()
                    response.read()
                    return response.status
                finally:
                    con.close()

            with (
                closing(sqlite3.connect(db)) as lock,
                ThreadPoolExecutor(max_workers=22) as pool,
            ):
                lock.execute("BEGIN IMMEDIATE")
                writers = []
                try:
                    # Put exactly one command in the SQLite busy handler before
                    # filling the queue. Otherwise the first dequeue can take a
                    # group and the expected five queued commands never exist.
                    writers.append(pool.submit(submit, 0))
                    assert sent[0].wait(1)
                    wait_depth(port, 0, 1)
                    for i in range(1, 6):
                        writers.append(pool.submit(submit, i))
                    wait_depth(port, 1, 1)
                    for i in range(6, len(sent)):
                        writers.append(pool.submit(submit, i))
                    for event in sent:
                        assert event.wait(1)
                    assert not any(f.done() for f in writers)
                    started = time.monotonic()
                    read = pool.submit(request, port, "/", READER)
                    try:
                        status, html, _ = read.result(timeout=0.8)
                        assert status == 200 and b"queued-" not in html
                        immediate = True
                    except TimeoutError:
                        immediate = False
                    elapsed = time.monotonic() - started
                finally:
                    lock.rollback()
                assert all(f.result(timeout=5) == 303 for f in writers)
            persisted = request(port, "/", READER)[1]
            assert persisted.count(b"queued-") == len(sent)
            metric = re.search(rb"roc_web_writer_grouped_commands_total (\d+)", request(port, "/metrics")[1])
            grouped = int(metric[1]) if metric else 0
            assert not immediate or grouped >= 2, grouped
            # A trigger makes this backlog ineligible for a group. Its slow
            # first member must not postpone later callers' one-second timeout.
            with closing(sqlite3.connect(db)) as gate, ThreadPoolExecutor(max_workers=6) as pool:
                gate.execute("""CREATE TRIGGER slow_approval AFTER INSERT ON approvals
                    WHEN NEW.title='deadline-slow' BEGIN
                    SELECT sum(x) FROM (WITH RECURSIVE seq(x) AS
                    (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<100000000) SELECT x FROM seq); END""")
                gate.execute("BEGIN IMMEDIATE")
                try:
                    first = pool.submit(submit, 30, "deadline-first")
                    time.sleep(0.05)
                    slow = pool.submit(submit, 31, "deadline-slow")
                    wait_depth(port, 1, 0.6)
                    followers = [pool.submit(submit, i, f"deadline-follower-{i}") for i in range(32, 35)]
                    wait_depth(port, 4, 0.5)
                finally:
                    gate.rollback()
                assert first.result(timeout=1) == 303
                for follower in followers:
                    assert follower.result(timeout=1.5) != 303
                assert not slow.done(), "A waiting caller retired only after the slow transaction ended"
                assert slow.result(timeout=7) != 303
                assert gate.execute("SELECT count(*) FROM approvals WHERE title LIKE 'deadline-follower-%'").fetchone() == (0,)
            print(
                json.dumps(
                    {
                        "read_completed_while_writer_locked": immediate,
                        "probe_ms": round(elapsed * 1000, 2),
                        "committed_after_unlock": len(sent),
                        "commands_in_group_commits": grouped,
                        "queued_followers_expired_before_slow_write": len(followers),
                    }
                ),
                flush=True,
            )
            return immediate
        finally:
            assert stop(proc) == 0


if __name__ == "__main__":
    if not exercise(Path(sys.argv[1]).resolve()):
        raise SystemExit(1)
