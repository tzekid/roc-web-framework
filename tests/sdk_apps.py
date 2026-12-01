"""Install a release archive and exercise two applications using its public build path."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import http.client
import json
import os
import subprocess
import sys
import tempfile

from approvals import verify
from http_app import listener, stop

ROOT = Path(__file__).resolve().parents[1]


def exercise(archive):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        sdk = root / "sdk"
        subprocess.run(
            [sys.executable, ROOT / "web", "sdk", "install", archive, "--dest", sdk],
            check=True,
        )

        def app(name, source):
            exe = root / (name + (".exe" if os.name == "nt" else ""))
            subprocess.run(
                [
                    sys.executable,
                    ROOT / "web",
                    "build",
                    ROOT / source,
                    "--sdk",
                    sdk,
                    "-o",
                    exe,
                ],
                check=True,
            )
            return exe

        verify(app("approvals", "examples/approvals/main.roc"))
        binary = app("io", "tests/fixtures/basic_effects/main.roc")
        files = root / "files"
        files.mkdir()
        (files / "lines.txt").write_bytes(b"first line\nlast line")
        proc, port = listener(
            binary,
            ROC_WEB_FILES=str(files),
            ROC_WEB_CMD_JOBS="1",
            TEST_CHILD_EXECUTABLE=sys.executable,
        )

        def post(path):
            con = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
            try:
                con.request("POST", path, body=b"")
                r = con.getresponse()
                return r.status, r.read()
            finally:
                con.close()

        try:
            status, raw = post("/file-journey")
            assert status == 200, (status, raw)
            d = json.loads(raw)
            assert (
                d["first"] == "first line\n"
                and d["last"] == "last line"
                and d["os"]
                and d["executable"]
            ), d
            assert not (files / "folder").exists()
            with ThreadPoolExecutor(max_workers=4) as pool:
                codes = [r[0] for r in pool.map(post, ["/child"] * 4)]
            assert sorted(codes) == [200, 503, 503, 503], codes
        finally:
            assert stop(proc) == 0
    print(
        "Installed SDK served the approval queue, bounded commands, and rooted file operations."
    )


if __name__ == "__main__":
    exercise(Path(sys.argv[1]).resolve())
