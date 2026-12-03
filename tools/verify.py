"""Build the native framework and run its user journeys."""

import argparse
import json
from pathlib import Path
import os
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def main(args):
    if args.system_libs:
        os.environ["ROC_WEB_TEST_SYSTEM_LIBS"]="1"
    build = ROOT / ".build" / "verification"
    build.mkdir(parents=True, exist_ok=True)
    records = []

    def command(name, *cmd, env=None):
        start = time.monotonic()
        result = subprocess.run([str(x) for x in cmd], cwd=ROOT, env=env)
        records.append(
            {
                "case": name,
                "seconds": round(time.monotonic() - start, 3),
                "exit_code": result.returncode,
            }
        )
        (build / "results.json").write_text(json.dumps(records, indent=2) + "\n")
        if result.returncode:
            raise SystemExit(result.returncode)

    options = ["--system-libs"] if args.system_libs else []

    def app(name, source):
        exe = build / (name + (".exe" if os.name == "nt" else ""))
        command(
            "build " + name, sys.executable, "zal", "build", source, "-o", exe, *options
        )
        return exe

    command("generated ABI", sys.executable, "tools/glue.py", "--check")
    approval = app("approvals", "examples/approvals/main.roc")
    command(
        "two-tab HTTP contract and replay",
        sys.executable,
        "tests/approvals.py",
        approval,
    )
    command("files and observability", sys.executable, "tests/files.py", approval)
    command(
        "structured telemetry and shutdown flush",
        sys.executable,
        "tests/observability.py",
        approval,
    )
    if args.browsers:
        command("browser form and live reader", "node", "tests/browser.cjs", approval)
    lifecycle = app("lifecycle", "tests/fixtures/lifecycle/main.roc")
    command(
        "configured listener and application shutdown",
        sys.executable,
        "tests/lifecycle.py",
        lifecycle,
    )
    session = app("session", "tests/fixtures/session/main.roc")
    command("sessions and CSRF", sys.executable, "tests/sessions.py", session)
    migration = app("transform", "tests/fixtures/transform/main.roc")
    command(
        "native Roc transforms and rehearsal",
        sys.executable,
        "tests/transforms.py",
        migration,
    )
    command("template LSP", sys.executable, "tests/lsp.py")
    command("template and route generator", sys.executable, "tests/authoring_test.py")
    if os.name != "nt":
        command(
            "storage faults, queries and migrations",
            sys.executable,
            "tests/storage_e2e.py",
        )
        command("typed native effects", sys.executable, "tests/effects_e2e.py")
        command("declarative schema reconciliation", sys.executable, "tests/schema.py")
    if args.qualification:
        command(
            "live inbound first chunk and cancellation",
            sys.executable,
            "tests/transport_inbound_e2e.py",
        )
        command(
            "request-scoped leases and statement reuse",
            sys.executable,
            "tests/leases.py",
        )
        command(
            "normalized SQL unions and cardinality",
            sys.executable,
            "tests/sql_unions_e2e.py",
        )
        basic = app("basic-effects", "tests/fixtures/basic_effects/main.roc")
        command(
            "raw OS effects and body cursors",
            sys.executable,
            "tests/basic_effects_e2e.py",
            basic,
        )
        jobs = app("jobs", "tests/fixtures/jobs/main.roc")
        command(
            "request-free background publication", sys.executable, "tests/jobs.py", jobs
        )

        stage = app("staging", "tests/fixtures/staging/main.roc")
        command(
            "staged raw and multipart uploads",
            sys.executable,
            "tests/staging.py",
            stage,
        )
        command(
            "protocol equivalence with an independent server",
            sys.executable,
            "tests/differential.py",
            *options,
        )
        command("scheduler and disk simulation", sys.executable, "tests/simulations.py")
        command(
            "upload storage and native targets", sys.executable, "tests/upload_e2e.py"
        )
        command(
            "sanitized transport and cancellation",
            sys.executable,
            "tests/transport_e2e.py",
        )
        command(
            "markup-only and structural view changes",
            sys.executable,
            "tests/view_hot_e2e.py",
        )
        command(
            "passkey registration, restart and sign-in",
            sys.executable,
            "tests/passkeys_test.py",
        )
        command(
            "in-flight stream and code retirement",
            sys.executable,
            "tests/generation_stream.py",
            *options,
        )
    if args.reload or args.qualification:
        command("live Roc generations", sys.executable, "tests/reload.py", *options)
    if args.pebble:
        if not args.pebble_source:
            raise SystemExit(
                "--pebble-source must identify the matching Pebble checkout"
            )
        command(
            "ACME issuance, renewal and rotation",
            sys.executable,
            "tests/acme.py",
            approval,
            "--pebble",
            args.pebble,
            "--pebble-source",
            args.pebble_source,
        )
    print(f"{len(records)} verified operations. Receipt: {build / 'results.json'}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--system-libs", action="store_true")
    ap.add_argument("--browsers", action="store_true")
    ap.add_argument("--reload", action="store_true")
    ap.add_argument(
        "--qualification",
        action="store_true",
        help="include protocol, storage simulator, transport sanitizer, hot view and passkey suites",
    )
    ap.add_argument("--pebble", type=Path)
    ap.add_argument("--pebble-source", type=Path)
    main(ap.parse_args())
