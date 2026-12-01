"""Build the native framework and run its user journeys."""
import argparse
import json
from pathlib import Path
import os
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
def main(args):
    build=ROOT/".build"/"verification"
    build.mkdir(parents=True,exist_ok=True)
    records=[]
    def command(name,*cmd,env=None):
        start=time.monotonic()
        result=subprocess.run([str(x) for x in cmd],cwd=ROOT,env=env)
        records.append({"case":name,"seconds":round(time.monotonic()-start,3),"exit_code":result.returncode})
        (build/"results.json").write_text(json.dumps(records,indent=2)+"\n")
        if result.returncode:raise SystemExit(result.returncode)
    options=["--system-libs"] if args.system_libs else []
    def app(name,source):
        exe=build/(name+(".exe" if os.name=="nt" else ""))
        command("build "+name,sys.executable,"web","build",source,"-o",exe,*options)
        return exe
    command("generated ABI",sys.executable,"tools/glue.py","--check")
    approval=app("approvals","examples/approvals/main.roc")
    command("two-tab HTTP contract and replay",sys.executable,"tests/approvals.py",approval)
    command("files and observability",sys.executable,"tests/files.py",approval)
    if args.browsers:
        command("browser form and live reader","node","tests/browser.cjs",approval)
    session=app("session","tests/fixtures/session/main.roc")
    command("sessions and CSRF",sys.executable,"tests/sessions.py",session)
    migration=app("transform","tests/fixtures/transform/main.roc")
    command("native Roc transforms and rehearsal",sys.executable,"tests/transforms.py",migration)
    command("template LSP",sys.executable,"tests/lsp.py")
    command("template and route generator",sys.executable,"tests/authoring_test.py")
    if os.name!="nt":
        command("storage faults, queries and migrations",sys.executable,"tests/storage_e2e.py")
        command("typed native effects",sys.executable,"tests/effects_e2e.py")
        command("declarative schema reconciliation",sys.executable,"tests/schema.py")
    if args.reload:
        command("live Roc generations",sys.executable,"tests/reload.py",*options)
    if args.pebble:
        if not args.pebble_source:raise SystemExit("--pebble-source must identify the matching Pebble checkout")
        command("ACME issuance, renewal and rotation",sys.executable,"tests/acme.py",approval,"--pebble",args.pebble,"--pebble-source",args.pebble_source)
    print(f"{len(records)} verified operations. Receipt: {build/'results.json'}")

if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--system-libs",action="store_true");ap.add_argument("--browsers",action="store_true");ap.add_argument("--reload",action="store_true")
    ap.add_argument("--pebble",type=Path);ap.add_argument("--pebble-source",type=Path);main(ap.parse_args())
