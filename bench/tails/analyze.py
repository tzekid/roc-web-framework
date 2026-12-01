"""Summarize paired.py receipts. Keep one observation per fresh server and database."""

import argparse
from collections import Counter
import json
from pathlib import Path
import statistics


def q(values, fraction):
    values = sorted(values)
    return round(values[int((len(values) - 1) * fraction)], 3) if values else None


def disk(trace, r):
    with trace.open() as src:
        meta = json.loads(next(src))
        events = [json.loads(line) for line in src]
    assert (
        meta["dropped"] == 0
        and meta.get("uncommitted", 0) == 0
        and len(events) == meta["recorded"]
        and all(e["rc"] == 0 for e in events)
    ), trace
    offset = meta["init_realtime_ns"] - meta["init_mono_ns"]
    start = r["window_start_unix_ns"]
    end = r["window_end_unix_ns"]
    events = [e for e in events if start <= e["end_ns"] + offset <= end]
    wal = [e for e in events if e["cls"] == "wal"]
    assert wal, f"No WAL barriers in {trace}"
    # The committing connection has one writer thread; checkpoints can sync the same WAL.
    tid, _ = Counter(e["tid"] for e in wal).most_common(1)[0]
    syncs = [e for e in wal if e["tid"] == tid]
    ds = [e["dur_ns"] / 1e6 for e in syncs]
    other = [
        e["dur_ns"] / 1e6
        for e in events
        if e["tid"] != tid and e["cls"] in ("wal", "main")
    ]
    d = {
        "wal_calls": len(wal),
        "modal_wal_thread_calls": len(ds),
        "modal_wal_p99_ms": q(ds, 0.99),
        "modal_wal_max_ms": max(ds),
        "modal_wal_total_ms": round(sum(ds), 3),
        "modal_wal_over_25_ms": sum(x > 25 for x in ds),
        "other_database_sync_max_ms": max(other, default=0),
        "trace_dropped": meta["dropped"],
    }
    if "diagnostics" in r:
        worst = r["diagnostics"]["worst_samples"]["overall_top_16"]
        overlap = []
        for a in worst:
            # Window from client HTTP start through body receipt. Avoid counting a late launch as a server wait.
            finish = start + int(1e6 * (a["offset_ms"] + a["total_ms"]))
            begin = finish - int(1e6 * a["http_rtt_ms"])
            shared = [
                max(
                    0,
                    min(finish, e["end_ns"] + offset)
                    - max(begin, e["start_ns"] + offset),
                )
                for e in syncs
            ]
            overlap.append(sum(shared) / 1e6)
        d.update(
            worst_requests=len(worst),
            worst_overlapping_25ms_in_wal=sum(x >= 25 for x in overlap),
            worst_request_wal_overlap_max_ms=round(max(overlap, default=0), 3),
        )
    return d


def summarize(folder):
    all_rows = []
    for f in sorted(folder.rglob("trials.json")):
        m = json.loads(f.read_text())
        for trial in m["trials"]:
            key = f"pair-{trial['pair']}-{trial['version']}"
            r = json.loads((f.parent / (key + ".json")).read_text())
            row = {
                k: trial[k] for k in ("version", "order", "pair", "exit", "complete")
            }
            row.update(
                runner=m["runner"],
                workload=m["workload"],
                meter_sha256=m["meter_sha256"],
                binary_sha256=m["binaries"][trial["version"]],
                trace_sha256=m["probe_sha256"],
                clock_start_ns=r["window_start_unix_ns"],
                synchronous=r["sqlite_synchronous"],
                disk=disk(f.parent / (key + ".sync"), r)
                if trial.get("traced", True)
                else None,
                traced=trial.get("traced", True),
            )
            row["system_pressure_us"] = {
                resource: {
                    k: v - trial["start"][resource][k] for k, v in values.items()
                }
                for resource, values in trial["end"].items()
                if isinstance(values, dict)
            }
            if m["workload"] == "approvals":
                diag = r["diagnostics"]
                row.update(
                    host=r["cpu_model"],
                    kernel=r["kernel_release"],
                    p99=r["all"]["p99_ms"],
                    reads_p99=r["reads"]["p99_ms"],
                    writes_p99=r["writes"]["p99_ms"],
                    rps=r["achieved_rps"],
                    reads=r["read_count"],
                    writes=r["write_count"],
                    errors=r["errors"],
                    launch_p99_ms=diag["latency_breakdown"]["all"]["launch_delay_ms"][
                        "p99_ms"
                    ],
                    ttfb_p99_ms=diag["latency_breakdown"]["all"]["ttfb_ms"]["p99_ms"],
                    writer=diag["runtime_correlation"]["writer_interactive"],
                    relief_workers=next(
                        (
                            int(l.rsplit(" ", 1)[1])
                            for l in r["writer_and_admission_metrics"]
                            if l.startswith("roc_web_writer_relief_workers_total ")
                        ),
                        0,
                    ),
                )
            else:
                row.update(
                    host=r["host"]["cpu_model"],
                    kernel=r["host"]["kernel_release"],
                    p99=r["receipt_latency"]["commit_to_client_all_ms"]["p99_ms"],
                    interactive_p99=r["interactive_commands"]["command_latency_ms"][
                        "p99_ms"
                    ],
                    rps=r["logical_throughput"]["achieved_logical_events_per_sec"],
                    logical_rows=r["logical_throughput"]["logical_events_committed"],
                    deliveries=r["fanout"]["durable_event_deliveries_total"],
                    caught_up=r["fanout"]["caught_up_streams"],
                    errors_and_gaps=r["errors_and_gaps"],
                    fanout=r["per_revision_fanout"],
                    write_stages=r["write_stages"],
                    wire_frames=r["coalescing"]["coalesced_frames"]
                    + r["coalescing"]["uncoalesced_frames"],
                    cache_stats=r["server"].get("feed_cache", {}),
                    client_usage=r.get("client_during_workload", {}),
                    cpu_s=r["server"]["user_cpu_seconds"]
                    + r["server"]["sys_cpu_seconds"],
                    pulls=r["server"]["transport_metrics"][
                        "roc_web_transport_pull_jobs_admitted_total"
                    ],
                    immediate_rewakes=r["server"]["transport_metrics"][
                        "roc_web_transport_revision_immediate_rewakes_total"
                    ],
                )
            if m["workload"] == "approvals":
                metric_rows = r["writer_and_admission_metrics"]
                counters = {
                    line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1])
                    for line in metric_rows
                }
                counters.update(
                    diag["runtime_correlation"].get("extra_storage_metrics", {})
                )
            else:
                counters = r["server"]["transport_metrics"]
            row["storage_counters"] = {
                key: val
                for key, val in counters.items()
                if key.startswith(("roc_web_checkpoint_", "roc_web_writer_group"))
            }
            all_rows.append(row)
    return all_rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("folder", type=Path)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--runners", type=int, default=4)
    ap.add_argument("--pairs", type=int, default=3)
    a = ap.parse_args()
    rows = summarize(a.folder)
    assert all(x["synchronous"] == "FULL" for x in rows)
    summary = {}
    for kind, field, target in [
        ("approvals", "p99", 25),
        ("analytics", "p99", 50),
        ("analytics", "interactive_p99", 25),
    ]:
        groups = {
            v: sorted(
                (r for r in rows if r["version"] == v and r["workload"] == kind),
                key=lambda r: (r["runner"], r["pair"]),
            )
            for v in ("release", "candidate")
        }
        a1, a2 = groups.values()
        expected = {
            (host, pair)
            for host in range(1, a.runners + 1)
            for pair in range(1, a.pairs + 1)
        }
        assert {(r["runner"], r["pair"]) for r in a1} == expected and len(a1) == len(
            expected
        )
        assert [(r["runner"], r["pair"]) for r in a1] == [
            (r["runner"], r["pair"]) for r in a2
        ]
        clean_pairs = [
            (x, b) for x, b in zip(a1, a2) if x["complete"] and b["complete"]
        ]
        summary[kind + "_" + field] = {
            "threshold_ms": target,
            "total_pairs": len(a1),
            "both_completed": len(clean_pairs),
            "candidate_faster_clean_pairs": sum(
                b[field] < x[field] for x, b in clean_pairs
            ),
            "median_paired_difference_ms": round(
                statistics.median(b[field] - x[field] for x, b in clean_pairs), 3
            )
            if clean_pairs
            else None,
        }
        for version, g in groups.items():
            times = [r[field] for r in g if r["complete"]]
            summary[kind + "_" + field][version] = {
                "completed": len(times),
                "median_completed_ms": round(statistics.median(times), 3)
                if times
                else None,
                "min_completed_ms": min(times, default=None),
                "max_completed_ms": max(times, default=None),
                "passing_all_attempts": sum(
                    t <= target if kind == "approvals" else t < target for t in times
                ),
            }
    a.output.write_text(
        json.dumps(
            {
                "release": "v0.1.0",
                "candidate": a.candidate,
                "run": a.run,
                "summary": summary,
                "trials": rows,
            },
            indent=2,
        )
        + "\n"
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
