"""Measure four locally launched file servers against the same directory and bytes."""

import argparse
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


@contextmanager
def serve(name, root, exe, caddy):
    config = None
    if name == "Caddy":
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = root.parent / "Caddyfile"
        config.write_text(
            "{\n admin off\n auto_https off\n persist_config off\n}\nhttp://127.0.0.1:"
            + str(port)
            + ' {\n handle_path /assets/* {\n root * "'
            + str(root)
            + '"\n file_server\n }\n}\n'
        )
        args = [caddy, "run", "--config", config, "--adapter", "caddyfile"]
    else:
        args = [exe] if name == "Roc" else [exe, root]
    process = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env={
            **os.environ,
            "ROC_WEB_ADDRESS": "127.0.0.1",
            "ROC_WEB_PORT": "0",
            "ROC_WEB_PUBLIC": str(root),
        },
    )
    try:
        if config is None:
            line = process.stdout.readline().strip()
            if not line.startswith("LISTEN "):
                raise RuntimeError((name, line, process.poll()))
            port = int(line.split()[1])
        for _ in range(120):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError(name + " failed to bind")
        yield port
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def get(port, headers=None):
    con = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        con.request("GET", "/assets/item.txt", headers=headers or {})
        response = con.getresponse()
        return (
            response.status,
            dict((k.lower(), v) for k, v in response.getheaders()),
            response.read(),
        )
    finally:
        con.close()


def main(opts):
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        assets = work / "public"
        assets.mkdir()
        data = (b"event record: 00123456789abcdef\n" * 256)[:8192]
        (assets / "item.txt").write_bytes(data)
        go = work / "go-server"
        subprocess.run(
            ["go", "build", "-o", go, ROOT / "bench/static/go/main.go"], check=True
        )
        cargo = ROOT / ".build" / "comparison-rust"
        subprocess.run(
            [
                "cargo",
                "build",
                "--locked",
                "--release",
                "--manifest-path",
                ROOT / "bench/static/rust/Cargo.toml",
                "--target-dir",
                cargo,
            ],
            check=True,
        )
        programs = {
            "Roc": str(opts.server.resolve()),
            "Go": str(go),
            "tower-http": str(cargo / "release/static-comparator"),
            "Caddy": str(opts.caddy.resolve()),
        }
        results = {}
        names = list(programs)
        order = []
        for repetition in range(opts.rounds):
            sequence = (
                names[repetition % len(names) :] + names[: repetition % len(names)]
            )
            order.append(sequence)
            for name in sequence:
                with serve(name, assets, programs[name], programs["Caddy"]) as port:
                    status, headers, body = get(port, {"Accept-Encoding": "identity"})
                    assert status == 200 and body == data, name
                    range_status, _, partial = get(
                        port, {"Range": "bytes=11-53", "Accept-Encoding": "identity"}
                    )
                    assert range_status == 206 and partial == data[11:54], name
                    fresh = get(port, {"If-Modified-Since": headers["last-modified"]})[
                        0
                    ]
                    assert fresh == 304, (name, fresh)
                    enc = get(port, {"Accept-Encoding": "gzip"})[1].get(
                        "content-encoding", "identity"
                    )
                    url = f"http://127.0.0.1:{port}/assets/item.txt"
                    common = [
                        "oha",
                        "-w",
                        "--no-tui",
                        "--output-format",
                        "json",
                        "--disable-compression",
                        "-c",
                        "32",
                        "-H",
                        "Accept-Encoding: identity",
                    ]
                    subprocess.run(
                        [*common, "-n", "512", url],
                        stdout=subprocess.DEVNULL,
                        check=True,
                    )
                    report = json.loads(
                        subprocess.check_output(
                            [*common, "-z", f"{opts.seconds}s", url]
                        )
                    )
                    codes = report["statusCodeDistribution"]
                    errors = report.get("errorDistribution", {})
                    assert set(codes) == {"200"} and not any(errors.values()), (
                        name,
                        codes,
                        errors,
                    )
                    entry = results.setdefault(
                        name,
                        {
                            "range": range_status,
                            "revalidation": fresh,
                            "encoding_on_gzip_request": enc,
                            "rounds": [],
                        },
                    )
                    entry["rounds"].append(
                        {
                            "rps": report["summary"]["requestsPerSec"],
                            "p99_ms": 1000 * report["latencyPercentiles"]["p99"],
                            "status": codes,
                            "errors": errors,
                        }
                    )
        for result in results.values():
            result["median_rps"] = statistics.median(r["rps"] for r in result["rounds"])

        def version(*command):
            return subprocess.check_output(command, text=True).strip().splitlines()[0]

        cpu_model = (
            version("sysctl", "-n", "machdep.cpu.brand_string")
            if platform.system() == "Darwin"
            else platform.processor()
        )
        payload = {
            "revision": version("git", "rev-parse", "HEAD"),
            "os": platform.platform(),
            "cpu": platform.machine(),
            "cpu_model": cpu_model,
            "logical_cpus": os.cpu_count(),
            "file_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "binary_bytes": opts.server.stat().st_size,
            "seconds_per_round": opts.seconds,
            "concurrency": 32,
            "warmup_per_process": 512,
            "order": order,
            "transport": "plaintext HTTP/1.1, identity",
            "loader": version("oha", "--version"),
            "go": version("go", "version"),
            "caddy": version(opts.caddy.resolve(), "version"),
            "rust": version("rustc", "--version"),
            "results": results,
        }
        opts.output.parent.mkdir(exist_ok=True, parents=True)
        opts.output.write_text(json.dumps(payload, indent=2) + "\n")
        print(json.dumps({k: round(v["median_rps"]) for k, v in results.items()}))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("server", type=Path)
    ap.add_argument("--caddy", type=Path, required=True)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--seconds", type=int, default=3)
    ap.add_argument("--output", type=Path, required=True)
    a = ap.parse_args()
    if not (1 <= a.rounds <= 20 and 1 <= a.seconds <= 60):
        ap.error("rounds must be 1..20 and seconds 1..60")
    main(a)
