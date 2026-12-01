"""Reconcile two real STRICT schemas and inspect an actual pre-ledger backup."""
import ctypes
import os
from pathlib import Path
import shlex
import sqlite3
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
def main():
    with tempfile.TemporaryDirectory() as work:
        tmp=Path(work);library=tmp/"schema.so"
        flags=shlex.split(subprocess.check_output(["pkg-config","--cflags","--libs","sqlite3","libuv"],text=True))
        subprocess.run(["cc","-shared","-fPIC",ROOT/"native/schema.c",*flags,"-o",library],check=True)
        bridge=ctypes.CDLL(str(library));bridge.rf_schema_apply.argtypes=[ctypes.c_char_p,ctypes.c_char_p];bridge.rf_schema_apply.restype=ctypes.c_void_p
        bridge.sqlite3_free.argtypes=[ctypes.c_void_p]
        def apply(ddl,ledger=""):
            ptr=bridge.rf_schema_apply(ddl.encode(),ledger.encode())
            if not ptr:return None
            try:return ctypes.string_at(ptr).decode()
            finally:bridge.sqlite3_free(ptr)
        file=tmp/"queue.db";os.environ["ROC_WEB_DB"]=str(file)
        initial="CREATE TABLE item(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL) STRICT;"
        assert apply(initial) is None
        with sqlite3.connect(file) as db:
            db.execute("INSERT INTO item(title) VALUES('first')")
            db.execute("INSERT INTO item(title) VALUES('deleted')")
            db.execute("DELETE FROM item WHERE id=2")
        changed="CREATE TABLE item(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0) STRICT; CREATE INDEX rank_item ON item(priority);"
        assert apply(changed),"implicit loss of column should be rejected"
        ledger="ALTER TABLE item RENAME COLUMN title TO name;"
        assert apply(changed,ledger) is None
        with sqlite3.connect(file) as db:
            assert db.execute("SELECT id,name,priority FROM item").fetchall()==[(1,"first",0)]
            assert db.execute("INSERT INTO item(name) VALUES('next')").lastrowid==3
        assert apply(changed,ledger) is None
        assert apply(changed,"ALTER TABLE item RENAME COLUMN title TO label;")
        assert apply(changed,ledger+"\nINSERT INTO nonexistent VALUES(1);")
        backups=list((tmp/"queue.db.before-ledger").glob("backup-*"));assert backups
        assert any(sqlite3.connect(p).execute("SELECT sql FROM sqlite_schema WHERE name='item'").fetchone()[0]==initial.rstrip(";") for p in backups)
        with sqlite3.connect(file) as db:assert db.execute("SELECT count(*) FROM item").fetchone()==(2,)
        print("Declarative migration, protected rename, rollback, backup and AUTOINCREMENT preservation passed.")
if __name__=="__main__":main()
