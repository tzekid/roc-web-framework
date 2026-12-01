"""Rehearse and deploy a compiled pure Roc migration against a previous schema."""
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from http_app import listener,stop


def verify(exe):
    exe=Path(exe).resolve()
    with tempfile.TemporaryDirectory() as work:
        for fail in (False,True):
            db=Path(work)/("fail.sqlite" if fail else "good.sqlite")
            env={**os.environ,"ROC_WEB_DB":str(db),"ROC_WEB_REHEARSE":"1"}
            initial=[" first ","refuse" if fail else "second"]
            with sqlite3.connect(db) as con:
                con.execute("CREATE TABLE item(id INTEGER PRIMARY KEY, label TEXT NOT NULL) STRICT")
                con.executemany("INSERT INTO item(label) VALUES(?)",[(s,) for s in initial])
            def labels():
                with sqlite3.connect(db) as con:return [row[0] for row in con.execute("SELECT label FROM item ORDER BY id")]
            run=subprocess.run([exe],env=env,capture_output=True,timeout=10)
            assert (run.returncode!=0)==fail,(run.returncode,run.stderr)
            assert labels()==initial
            if fail:
                env.pop("ROC_WEB_REHEARSE");bad=subprocess.run([exe],env=env,capture_output=True,timeout=10)
                assert bad.returncode!=0 and labels()==initial
            else:
                p,_=listener(exe,ROC_WEB_DB=str(db));stop(p)
                assert labels()==["first!","second!"]
                p,_=listener(exe,ROC_WEB_DB=str(db));stop(p)
                assert labels()==["first!","second!"]
                assert list((Path(str(db)+".before-ledger")).glob("backup-*"))
        print("Compiled pure Roc migration ran once, failed atomically, and rehearsed on a copy.")
if __name__=="__main__":verify(sys.argv[1])
