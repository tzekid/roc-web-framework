"""Cross-check compiler metadata and query plans against the pinned SQLite engine."""

from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def native_tool():
    from .build_lock import locked

    spec = json.loads((ROOT / "vendor/sources.json").read_text())["sqlite"]
    key = (
        spec["sha256"][:12]
        + hashlib.sha256((ROOT / "tools/sqlmeta.c").read_bytes()).hexdigest()[:10]
    )
    tool = (
        ROOT
        / ".build"
        / "sqlmeta"
        / key
        / ("sqlmeta.exe" if os.name == "nt" else "sqlmeta")
    )
    with locked(tool.with_suffix(".lock")):
        if tool.exists():
            return tool
        src = ROOT / ".build/vendor/sqlite"
        if (
            not (src / ".rf-source").is_file()
            or (src / ".rf-source").read_text() != spec["sha256"]
        ):
            subprocess.run(
                [sys.executable, ROOT / "tools/vendor.py", "--only", "sqlite"],
                check=True,
            )
        cmd = [
            "zig",
            "cc",
            "-O2",
            "-DSQLITE_ENABLE_COLUMN_METADATA",
            "-DSQLITE_OMIT_LOAD_EXTENSION",
            "-DSQLITE_DQS=0",
            "-DSQLITE_THREADSAFE=1",
            "-I",
            src,
            ROOT / "tools/sqlmeta.c",
            src / "sqlite3.c",
            "-o",
            tool,
        ]
        if os.name != "nt":
            cmd += ["-lm", "-lpthread"]
        subprocess.run(cmd, check=True)
    return tool


def catalog(migrations, queries):
    from . import db

    registry = db.parse_named_queries(queries)
    tool = native_tool()
    with tempfile.TemporaryDirectory() as work:
        d = Path(work)
        schema = d / "schema.sql"
        schema.write_text(
            "\n".join(
                st.rstrip().rstrip(";") + ";"
                for m in db.load_migrations(migrations)
                for st in m.statements
            )
        )
        rows = []
        for query in registry:
            source = d / "query.sql"
            source.write_text(query.sql)
            run = subprocess.run([tool, schema, source], text=True, capture_output=True)
            if run.returncode:
                raise SystemExit(f"{queries}, {query.name}: {run.stderr}")
            meta = run.stdout.splitlines()
            version, readonly, nparams, ncols = meta[0].split("\t")
            n = int(ncols)
            rows.append(
                {
                    "query": query.name,
                    "sqlite": version,
                    "readonly": readonly == "1",
                    "parameters": int(nparams),
                    "columns": [v.split("\t") for v in meta[1 : n + 1]],
                    "plan": meta[n + 1 :],
                }
            )
        return rows
