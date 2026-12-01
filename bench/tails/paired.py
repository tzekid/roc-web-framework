"""Run both FULL binaries on one Linux VM, alternating which binary goes first."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def system_sample():
    sample = {"unix_ns": time.time_ns()}
    for name in ("cpu", "io", "memory"):
        path = Path("/proc/pressure") / name
        if path.is_file():
            sample[name + "_psi_us"] = {
                line.split()[0]: int(line.split("total=")[1])
                for line in path.read_text().splitlines()
            }
    return sample


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("kind", choices=["approvals", "analytics"])
    ap.add_argument("--runner", type=int, required=True)
    ap.add_argument("--pairs", type=int, choices=range(1, 7), default=3)
    ap.add_argument(
        "--one-untraced",
        action="store_true",
        help="Run one complete pair per host without the sync observer",
    )
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    opts = ap.parse_args()
    root = opts.root.resolve()
    output = opts.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    args = (
        ["-rate", "500", "-seconds", "20", "-pin-cpu", "auto"]
        if opts.kind == "approvals"
        else [
            "-streams",
            "2000",
            "-sse-mode",
            "h2",
            "-streams-per-conn",
            "100",
            "-logical-rate",
            "10000",
            "-batch-size",
            "250",
            "-interactive-rate",
            "20",
            "-seconds",
            "15",
            "-drain-seconds",
            "15",
            "-jobs",
            "64",
            "-readers",
            "16",
            "-shared=true",
        ]
    )
    meter = root / (opts.kind + "-meter")
    probe = root / "sync_trace.so"
    binaries = {
        version: root / version / opts.kind for version in ("release", "candidate")
    }
    meta = {
        "runner": opts.runner,
        "workload": opts.kind,
        "kernel": platform.release(),
        "meter_sha256": digest(meter),
        "probe_sha256": digest(probe),
        "binaries": {k: digest(v) for k, v in binaries.items()},
        "filesystem": subprocess.check_output(
            ["findmnt", "-no", "FSTYPE,OPTIONS", "-T", "/tmp"], text=True
        ).strip(),
        "arguments": args + ["-synchronous", "FULL"],
        "trials": [],
    }
    bad = False
    for pair in range(1, opts.pairs + 1):
        sequence = (
            ("release", "candidate")
            if (pair + opts.runner) % 2 == 0
            else ("candidate", "release")
        )
        traced = not opts.one_untraced or pair != 1 + (opts.runner - 1) % opts.pairs
        for order, version in enumerate(sequence, 1):
            name = f"pair-{pair}-{version}"
            receipt = output / (name + ".json")
            trace = output / (name + ".sync")
            env = dict(os.environ)
            for k in ("RF_BENCH_PRELOAD", "RF_SYNC_TRACE", "RF_SYNC_TRACE_COMM"):
                env.pop(k, None)
            if traced:
                env.update(
                    RF_BENCH_PRELOAD=str(probe),
                    RF_SYNC_TRACE=str(trace),
                    RF_SYNC_TRACE_COMM=opts.kind,
                )
            before = system_sample()
            with (output / (name + ".log")).open("w") as log:
                try:
                    code = subprocess.run(
                        [
                            meter,
                            "-server",
                            binaries[version],
                            *args,
                            "-synchronous",
                            "FULL",
                            "-output",
                            receipt,
                        ],
                        env=env,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        timeout=150,
                    ).returncode
                except subprocess.TimeoutExpired:
                    code = 124
            after = system_sample()
            row = {
                "pair": pair,
                "traced": traced,
                "order": order,
                "version": version,
                "exit": code,
                "start": before,
                "end": after,
            }
            if receipt.exists():
                r = json.loads(receipt.read_text())
                if opts.kind == "approvals":
                    row.update(
                        rps=r["achieved_rps"],
                        p99_ms=r["all"]["p99_ms"],
                        errors=r["errors"],
                    )
                    good = (
                        r["errors"] == 0
                        and r["requests"] == 10000
                        and r["server_cpu_pin"]["applied"]
                    )
                else:
                    err = r["errors_and_gaps"]
                    row.update(
                        rps=r["logical_throughput"]["achieved_logical_events_per_sec"],
                        interactive_ms=r["interactive_commands"]["command_latency_ms"][
                            "p99_ms"
                        ],
                        delivery_ms=r["receipt_latency"]["commit_to_client_all_ms"][
                            "p99_ms"
                        ],
                    )
                    good = (
                        all(
                            not v
                            for k, v in err.items()
                            if k != "sqlite_durability_verified"
                        )
                        and err["sqlite_durability_verified"]
                        and r["fanout"]["durable_event_deliveries_total"] == 1800000
                        and r["fanout"]["caught_up_streams"] == 2000
                    )
                good = (
                    good
                    and r["sqlite_synchronous"] == "FULL"
                    and r["sqlite_synchronous_pragma_value"] == 2
                )
            else:
                good = False
            row["complete"] = bool(
                code == 0
                and good
                and (not traced or trace.is_file() and trace.stat().st_size > 0)
            )
            meta["trials"].append(row)
            (output / "trials.json").write_text(json.dumps(meta, indent=2) + "\n")
            print(
                opts.kind,
                opts.runner,
                pair,
                version,
                {k: v for k, v in row.items() if k not in ("start", "end")},
                flush=True,
            )
            bad |= not row["complete"]
    return int(bad)


if __name__ == "__main__":
    raise SystemExit(main())
