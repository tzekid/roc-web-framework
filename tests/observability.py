"""Read the deployed log and metric formats after actual requests and shutdown."""

import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from http_app import stop


def run(binary, paths, root):
    (root / "sample.txt").write_bytes(b"fixture response" * 300)
    with tempfile.TemporaryFile(mode="w+b") as logs:
        env = {
            **os.environ,
            "ROC_WEB_PORT": "0",
            "ROC_WEB_ADDRESS": "127.0.0.1",
            "ROC_WEB_ACCESS_LOG": "1",
            "ROC_WEB_ACCESS_LOG_PATH": str(int(paths)),
            "ROC_WEB_METRICS": "/metrics",
            "ROC_WEB_PUBLIC": str(root),
            "ROC_WEB_DB": str(root / "app.sqlite"),
            "APPROVALS_EDITOR_AUTH": "fixture-ed",
            "APPROVALS_READER_AUTH": "fixture-rd",
        }
        proc = subprocess.Popen(
            [str(binary)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=logs,
            text=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        try:
            line = proc.stdout.readline().strip()
            assert line.startswith("LISTEN "), line
            port = int(line.split()[1])
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                c.request(
                    "GET",
                    "/assets/sample.txt?private=hidden-value",
                    headers={"Range": "bytes=0-6", "Authorization": "secret-header"},
                )
                r = c.getresponse()
                assert (r.status, r.read()) == (206, b"fixture")
                c.request("GET", "/")
                r = c.getresponse()
                r.read()
                assert r.status == 401
                c.request("GET", "/metrics")
                r = c.getresponse()
                metrics = r.read()
                assert r.status == 200 and metrics.count(b"# EOF") == 1
                for field in [
                    b"roc_web_writer_",
                    b"roc_web_transport_",
                    b'route_class="asset"',
                ]:
                    assert field in metrics, field
            finally:
                c.close()
        finally:
            assert stop(proc) == 0
        logs.seek(0)
        raw = logs.read()
    assert b"hidden-value" not in raw and b"secret-header" not in raw
    events = [json.loads(line) for line in raw.splitlines() if line.startswith(b"{")]
    assert len(events) == 3, events
    asset, app, metric = events
    assert (
        asset["method"],
        asset["route_class"],
        asset["status"],
        asset["terminal"],
    ) == ("GET", "asset", 206, "complete"), asset
    assert (
        asset["duration_ms"] >= 0
        and asset["representation_bytes"] == 7
        and asset["protocol"]
    ), asset
    assert ("path" in asset) == paths
    if paths:
        assert asset["path"] == "/assets/sample.txt"
    assert (
        app["status"] == 401
        and app["route_class"] == "app"
        and metric["route_class"] == "metrics"
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        for enabled in (False, True):
            run(Path(sys.argv[1]).resolve(), enabled, Path(work))
    print(
        "Application, file and metrics responses logged once; optional paths sanitized and log drained."
    )
