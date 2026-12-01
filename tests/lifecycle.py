import os
from pathlib import Path
import subprocess
import http.client
import sys


def verify(binary):
    env = os.environ.copy()
    env.pop("ROC_WEB_PORT", None)
    proc = subprocess.Popen(
        [str(Path(binary).resolve())],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    try:
        line = proc.stdout.readline().strip()
        assert line.startswith("LISTEN "), line
        con = http.client.HTTPConnection("127.0.0.1", int(line.split()[1]), timeout=10)
        con.request("GET", "/stop")
        r = con.getresponse()
        assert (r.status, r.read()) == (200, b"complete")
        con.close()
        assert proc.wait(timeout=10) == 7
        assert proc.stderr.read().count("application shutdown") == 1
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    print(
        "Application listener configuration, final response and once-only shutdown hook passed."
    )


if __name__ == "__main__":
    verify(sys.argv[1])
