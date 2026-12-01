"""Rebuild a running Roc application and keep the last working generation."""

import argparse
from contextlib import closing
import http.client
import json
import sqlite3
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def main(system_libs):
    with tempfile.TemporaryDirectory() as work:
        app = Path(work) / "app"
        subprocess.run([sys.executable, ROOT / "web", "new", app], check=True)
        cmd = [
            sys.executable,
            ROOT / "web",
            "dev",
            app / "main.roc",
            "-o",
            Path(work) / "server",
        ]
        if system_libs:
            cmd.append("--system-libs")
        db = Path(work) / "private.db"
        with closing(sqlite3.connect(db)) as store, store:
            store.execute(
                "CREATE TABLE example (id INTEGER PRIMARY KEY, title TEXT NOT NULL) STRICT"
            )
            store.execute("INSERT INTO example VALUES (1,'private sample value')")
        p = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            env={**os.environ, "ROC_WEB_PORT": "0", "ROC_WEB_DB": str(db)},
        )
        lines = queue.Queue()
        tail = []

        def read():
            for line in p.stdout:
                tail.append(line.rstrip())
                del tail[:-40]
                lines.put(line)
            lines.put("")

        threading.Thread(target=read, daemon=True).start()

        def until(prefix, timeout=120):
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
            port = int(until("LISTEN ", 300).split()[1])

            def get(path="/"):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", path)
                r = c.getresponse()
                data = r.read()
                c.close()
                assert r.status == 200
                return data

            assert b"Database schema" in get("/_dev")
            data = get("/_dev/data")
            assert b"private sample value" not in data
            schema = json.loads(data)
            assert (
                schema["state"] == "open"
                and schema["tables"][0]["columns"][0]["name"] == "id"
            ), schema
            assert b"streams_active" in get("/_dev/metrics")
            original = (app / "main.roc").read_text()
            assert get() == b"Hello from Roc!"
            (app / "main.roc").write_text(
                original.replace("Hello from Roc!", "Another generation")
            )
            until("Reload ready:")
            assert get() == b"Another generation", tail
            (app / "main.roc").write_text(
                original.replace("Hello from Roc!", "Unfinished").replace(
                    'Ok("Unfinished")', "undefined_value"
                )
            )
            until("Build failed, previous generation still serves")
            assert get() == b"Another generation"
            (app / "main.roc").write_text(original)
            until("Reload ready:")
            assert get() == b"Hello from Roc!"
            assert sum(s.startswith("LISTEN ") for s in tail) == 1
            print(
                "A live listener served two generation swaps and retained the last good build."
            )
        finally:
            p.send_signal(
                signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM
            )
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--system-libs", action="store_true")
    main(ap.parse_args().system_libs)
