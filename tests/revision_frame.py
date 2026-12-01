"""Read successive durable revisions through each encoding and both HTTP transports."""

import http.client
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading

from http_app import listener, stop


def check_stream(port, protocol, encoding, directory, index):
    headers = directory / "response.headers"
    proc = subprocess.Popen(
        [
            os.environ.get("CURL", "curl"),
            protocol,
            "--compressed",
            "--no-buffer",
            "--silent",
            "--show-error",
            "-H",
            f"Accept-Encoding: {encoding}",
            "-D",
            str(headers),
            f"http://127.0.0.1:{port}/events",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    frames = queue.Queue()

    def read():
        event, data = "", []
        for line in proc.stdout:
            line = line.rstrip("\r\n")
            if line.startswith("event: "):
                event = line[7:]
            elif line.startswith("data: "):
                data.append(line[6:])
            elif not line and data:
                frames.put((event, json.loads("\n".join(data))))
                event, data = "", []

    threading.Thread(target=read, daemon=True).start()
    try:
        name, payload = frames.get(timeout=4)
        assert name == "ready", name
        last = payload["revision"]
        text = headers.read_text().lower()
        assert (
            "http/2 200" if protocol == "--http2-prior-knowledge" else "http/1.1 200"
        ) in text, text
        if encoding != "identity":
            assert "content-encoding: " + encoding in text, text
        for i in range(3):
            con = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                data = json.dumps(
                    {
                        "id": f"command-{index}-{i}",
                        "action": "set_threshold",
                        "target": "cpu",
                        "value": 12,
                    }
                )
                con.request(
                    "POST", "/commands", data, {"Content-Type": "application/json"}
                )
                response = con.getresponse()
                body = json.loads(response.read())
                assert response.status == 200 and body["ok"], body
            finally:
                con.close()
            name, payload = frames.get(timeout=4)
            assert (
                name == "update"
                and payload["revs"] == [last + 1]
                and body["revision"] == last + 1
            ), (name, payload, body)
            last += 1
    finally:
        proc.terminate()
        proc.communicate(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        server, port = listener(
            Path(sys.argv[1]).resolve(),
            ROC_WEB_DB=str(root / "test.db"),
            ROC_WEB_DB_SYNCHRONOUS="FULL",
            ANALYTICS_VIEWER_AUTH="",
        )
        try:
            for i, protocol in enumerate(("--http1.1", "--http2-prior-knowledge")):
                for j, coding in enumerate(("identity", "gzip", "br", "zstd")):
                    print(protocol, coding, flush=True)
                    check_stream(port, protocol, coding, root, i * 4 + j)
        finally:
            assert stop(server) == 0
    print(
        "24 durable updates passed over H1 and H2 with identity, gzip, Brotli and Zstandard."
    )
