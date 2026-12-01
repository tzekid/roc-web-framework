"""Rebuild Roc modules without restarting the development HTTP listener."""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def fingerprint(app_dir):
    watched = []
    for directory, dirs, names in os.walk(app_dir):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in {"node_modules","zig-out","targets","vendor"}]
        for name in sorted(names):
            p = Path(directory) / name
            if p.suffix in {".roc",".html",".sql",".rocstache",".json",".css",".js"}:
                try:
                    stat = p.stat()
                    watched.append((str(p),stat.st_size,stat.st_mtime_ns))
                except FileNotFoundError:
                    pass
    return tuple(sorted(watched))


def module(app, dest, target, sdk):
    archive = dest.with_suffix(".a")
    subprocess.run(["roc","build","--opt=speed",f"--target={target}",f"--output={archive}",app],check=True)
    if sys.platform=="darwin":
        args = ["cc","-dynamiclib","-Wl,-undefined,dynamic_lookup",f"-Wl,-force_load,{archive}","-o",dest]
    elif os.name=="nt":
        args = ["link","/DLL","/NOLOGO",f"/OUT:{dest}",f"/WHOLEARCHIVE:{archive}",sdk,
                "/EXPORT:rf_roc_init","/EXPORT:rf_roc_shutdown","/EXPORT:rf_roc_respond","/EXPORT:rf_roc_advance","/EXPORT:rf_roc_drop_source"]
    else:
        args = ["cc","-shared","-Wl,--whole-archive",archive,"-Wl,--no-whole-archive","-o",dest]
    subprocess.run(args,check=True)
    archive.unlink()


def serve(root, app, server, target, generate, sdk):
    abi = hashlib.sha256((root/"native/roc_platform_abi.zig").read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="dev-",dir=root/".build") as directory:
        directory=Path(directory)
        manifest=directory/"current"
        snapshot=fingerprint(app.parent)
        info=directory/"status.json"
        def report(revision, error=None):
            catalogs={}
            for f in (app.parent/"generated").glob("*.json"):
                if f.stat().st_size<=65536:
                    catalogs[f.stem]=json.loads(f.read_text())
            new=directory/"new-status"
            new.write_text(json.dumps({"generation":revision,"error":error,"catalogs":catalogs}),encoding="utf-8")
            new.replace(info)
        report(0)
        env={**os.environ,"ROC_WEB_ADDRESS":"127.0.0.1","ROC_WEB_DEV_MANIFEST":str(manifest),"ROC_WEB_DEV_INFO":str(info)}
        proc=subprocess.Popen([server],env=env)
        running=True
        def stop(*_):
            nonlocal running
            running=False
        signals=[signal.SIGINT,signal.SIGTERM]
        previous=[signal.signal(s,stop) for s in signals]
        try:
            revision=0
            while proc.poll() is None and running:
                time.sleep(.2)
                current=fingerprint(app.parent)
                if snapshot==current:
                    continue
                snapshot=current
                revision+=1
                suffix=".dll" if os.name=="nt" else ".dylib" if sys.platform=="darwin" else ".so"
                dest=directory/f"app-{revision}{suffix}"
                try:
                    generate()
                    module(app,dest,target,sdk)
                except (subprocess.CalledProcessError,OSError) as exc:
                    report(revision,str(exc))
                    print(f"Build failed, previous generation still serves: {exc}",file=sys.stderr,flush=True)
                    continue
                staged=directory/"next"
                staged.write_text(f"{abi}\n{dest}\n",encoding="utf-8")
                staged.replace(manifest)
                report(revision)
                print(f"Reload ready: {revision}",flush=True)
                snapshot=fingerprint(app.parent)
        finally:
            for sig,old in zip(signals,previous):
                signal.signal(sig,old)
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        return proc.returncode
