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


def exercise(binary):
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "approval.sqlite"
        proc, port = listener(
            binary,
            ROC_WEB_DB=str(db),
            ROC_WEB_DB_SYNCHRONOUS="FULL",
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

            def submit(i):
                data, headers = form(
                    {**page.fields, "title": f"queued-{i}", "key": f"{i:032x}"},
                    b"proof",
                )
                con = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
                try:
                    con.request(
                        "POST", "/approvals", data, {**headers, "Authorization": EDITOR}
                    )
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
                    for i in range(6):
                        writers.append(pool.submit(submit, i))
                    deadline = time.monotonic() + 2
                    while time.monotonic() < deadline:
                        metrics = request(port, "/metrics")[1]
                        m = re.search(
                            rb'roc_web_writer_queue_depth\{lane="interactive"\} (\d+)',
                            metrics,
                        )
                        if m and int(m[1]) >= 5:
                            break
                        time.sleep(0.005)
                    else:
                        raise AssertionError("Write queue did not fill behind the lock")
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
            print(
                json.dumps(
                    {
                        "read_completed_while_writer_locked": immediate,
                        "probe_ms": round(elapsed * 1000, 2),
                        "committed_after_unlock": len(sent),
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
