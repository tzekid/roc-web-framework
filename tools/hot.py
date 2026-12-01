"""Rebuild Roc modules without restarting the development HTTP listener."""
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import shutil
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
        header=(Path(__file__).resolve().parents[1]/"platform/main.roc").read_text()
        provides=header.partition("provides {")[2].partition("}")[0]
        exports=re.findall(r'"(rf_roc_[a-z_]+)"\s*:',provides)
        if not exports: raise RuntimeError("The platform declares no app exports")
        args=["link","/DLL","/NOENTRY","/NOLOGO",f"/OUT:{dest}",f"/WHOLEARCHIVE:{archive}",sdk,
              *[f"/EXPORT:{symbol}" for symbol in exports]]
    else:
        args = ["cc","-shared","-Wl,--whole-archive",archive,"-Wl,--no-whole-archive","-o",dest]
    subprocess.run(args,check=True)
    archive.unlink()


def serve(root, app, server, target, generate, sdk):
    from tools.view_hot import ViewHotSession
    abi = hashlib.sha256((root/"native/roc_platform_abi.zig").read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="dev-",dir=root/".build") as directory:
        directory=Path(directory)
        manifest=directory/"current"
        snapshot=fingerprint(app.parent)
        view_dir=directory/"views";view_dir.mkdir()
        views=ViewHotSession(app.parent,view_dir,generation=0)
        views.initialize()
        def storage_contract(snap):
            return tuple(row for row in snap if (p:=Path(row[0])).is_relative_to(app.parent/"db") and
                         (p.name in {"schema.sql","ledger.sql"} or "transforms" in p.parts or "migrations" in p.parts))
        initial_storage=storage_contract(snapshot)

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
        env={**os.environ,"ROC_WEB_ADDRESS":"127.0.0.1","ROC_WEB_DEV_MANIFEST":str(manifest),"ROC_WEB_DEV_INFO":str(info),"ROC_WEB_VIEW_DEV_DIR":str(view_dir)}
        if os.name=="nt":
            # The PE import table in each app DLL names the executable that
            # provided its import library. Keep that module name at runtime.
            named_host=directory/"roc-web-app.exe"
            shutil.copyfile(server,named_host)
            server=named_host
        proc=subprocess.Popen([server],env=env,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name=="nt" else 0)
        running=True
        def stop(*_):
            nonlocal running
            running=False
        signals=[signal.SIGINT,signal.SIGTERM]
        if os.name=="nt": signals.append(signal.SIGBREAK)
        previous=[signal.signal(s,stop) for s in signals]
        try:
            revision=0
            serving_revision=0
            while proc.poll() is None and running:
                time.sleep(.2)
                current=fingerprint(app.parent)
                if snapshot==current:
                    continue
                snapshot=current
                if storage_contract(current)!=initial_storage:
                    message="Restart the development process to apply changed database migrations."
                    report(serving_revision,message);print(message,file=sys.stderr,flush=True)
                    continue
                decision=views.classify_and_apply(generation=serving_revision)
                if decision.action=="hot_swapped":
                    report(serving_revision)
                    print(f"View hot reload ready: rev={decision.revision}",flush=True)
                    snapshot=fingerprint(app.parent)
                    continue
                if decision.action=="error":
                    report(serving_revision,decision.error)
                    print(f"View check failed, last good view still serves: {decision.error}",file=sys.stderr,flush=True)
                    snapshot=fingerprint(app.parent)
                    continue
                revision+=1
                suffix=".dll" if os.name=="nt" else ".dylib" if sys.platform=="darwin" else ".so"
                dest=directory/f"app-{revision}{suffix}"
                try:
                    generate()
                    module(app,dest,target,sdk)
                except (subprocess.CalledProcessError,OSError) as exc:
                    report(serving_revision,str(exc))
                    print(f"Build failed, previous generation still serves: {exc}",file=sys.stderr,flush=True)
                    continue
                staged=directory/"next"
                staged.write_text(f"{abi}\n{dest}\n{revision}\n",encoding="utf-8")
                staged.replace(manifest)
                serving_revision=revision
                views.on_generation_swapped(generation=revision)
                report(revision)
                print(f"Reload ready: {revision}",flush=True)
                snapshot=fingerprint(app.parent)
        finally:
            for sig,old in zip(signals,previous):
                signal.signal(sig,old)
            if proc.poll() is None:
                proc.send_signal(signal.CTRL_BREAK_EVENT if os.name=="nt" else signal.SIGTERM)
            try:
                proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        return proc.returncode
