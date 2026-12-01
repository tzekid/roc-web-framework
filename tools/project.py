"""Generate application-owned modules before the Roc compiler reads the app."""
from pathlib import Path
import subprocess
import sys
import tempfile
import re
import hashlib
import os
import shutil
import json
from .sqlmeta import catalog


def dependency_path(platform, project):
    """Use a relocatable Roc import when both paths share a filesystem drive."""
    if platform.drive.casefold() == project.drive.casefold():
        return Path(os.path.relpath(platform, project)).as_posix()
    # Roc rejects absolute platform imports. A project on another Windows
    # volume gets a private copy of the exact selected platform modules.
    dest = project / ".roc-web-platform"
    if dest.exists():
        raise FileExistsError(f"Platform destination already exists: {dest}")
    with tempfile.TemporaryDirectory(dir=project) as tmp:
        staged = Path(tmp) / "platform"
        shutil.copytree(platform.parent, staged, ignore=shutil.ignore_patterns(".roc", ".build"))
        staged.rename(dest)
    return (dest.relative_to(project) / platform.name).as_posix()


def generate(app, root):
    base = Path(app).resolve().parent
    gen = base / "generated"
    def call(tool, *args):
        gen.mkdir(exist_ok=True)
        subprocess.run([sys.executable, root / "tools" / (tool + ".py"), *args], check=True)

    for name in ("templates","views"):
        source=base/name
        if source.is_dir():
            call("views","build","--src",source,"--out",gen,"--manifest",gen/(name+".json"))
    routes=base/"routes.json"
    if routes.is_file():
        call("routes","build","--spec",routes,"--out",gen/"Routes.roc","--manifest",gen/"routes.json")
    db=base/"db"
    if db.is_dir():
        migrations=db/"migrations"
        desired=db/"schema.sql"
        def queries_for(versions):
            for queries in sorted(db.glob("*.sql")):
                if queries.stem in ("schema","ledger"):
                    continue
                name="".join(word[:1].upper()+word[1:] for word in queries.stem.split("_"))
                call("db","generate","--migrations",versions,"--queries",queries,"--out",gen/(name+".roc"),"--module",name)
                metadata=json.dumps(catalog(versions,queries),indent=2)+"\n"
                index=gen/(name+".queries.json")
                if not index.exists() or index.read_text()!=metadata:index.write_text(metadata)
        if desired.is_file():
            if migrations.exists():
                raise SystemExit("Choose either db/schema.sql with an optional ledger.sql, or numbered db/migrations.")
            gen.mkdir(exist_ok=True)
            ledger=db/"ledger.sql"
            header='import "../db/ledger.sql" as ledger : Str' if ledger.is_file() else 'ledger : Str\nledger = ""'
            source=('import pf.Schema\nimport "../db/schema.sql" as ddl : Str\n'+header+
                    '\nDatabase := [].{\n    open! : () => Try({},[InitFailed(Str)])\n    open! = || Schema.apply!(ddl, ledger)\n}\n')
            transforms={f.stem:f for f in (db/"transforms").glob("*.roc")}
            if transforms:
                if not ledger.is_file():raise SystemExit("Roc transforms require db/ledger.sql")
                def source_hash(f,seen):
                    f=f.resolve()
                    if f in seen:return b""
                    seen.add(f);source=f.read_bytes();digest=hashlib.sha256(source)
                    for imported in re.findall(r"^import\s+([./A-Za-z0-9_]+)",source.decode(),re.M):
                        dep=(f.parent/imported).with_suffix(".roc")
                        if dep.is_file():digest.update(source_hash(dep,seen))
                    return digest.digest()
                names={n:n+"@"+source_hash(f,set()).hex() for n,f in transforms.items()}
                for name in names:
                    if not re.fullmatch(r"[A-Z][A-Za-z0-9_]*",name):raise SystemExit(f"Invalid transform module name: {name}")
                def stamped(m):
                    if m[2] not in names:raise SystemExit(f"Missing Roc transform module {m[2]}")
                    return m[1]+names[m[2]]+m[3]
                steps=re.sub(r"(?im)^(\s*SELECT\s+roc_transform\s*\(\s*')([A-Za-z0-9_]+)(')",stamped,ledger.read_text())
                stepfile=gen/"transforms.sql"
                if not stepfile.is_file() or stepfile.read_text()!=steps:stepfile.write_text(steps)
                imports="".join(f"import ../db/transforms/{n}\n" for n in sorted(names))
                cases="".join(f'            "{names[n]}" => {n}.row(input)\n' for n in sorted(names))
                source=('import pf.Schema\nimport "../db/schema.sql" as ddl : Str\nimport "transforms.sql" as ledger : Str\n'+imports+
                        'Database := [].{\n    open! : () => Try({},[InitFailed(Str)])\n    open! = || Schema.with_transforms!(ddl,ledger,|name,input| match name {\n'+cases+
                        '            _ => Err("Unknown migration transform")\n        })\n}\n')
            dest=gen/"Database.roc"
            if not dest.is_file() or dest.read_text()!=source:
                dest.write_text(source)
            with tempfile.TemporaryDirectory() as tmp:
                versions=Path(tmp);(versions/"001_schema.sql").write_bytes(desired.read_bytes())
                queries_for(versions)
        elif migrations.is_dir():
            queries_for(migrations)
        else:
            raise SystemExit(f"{db}: expected schema.sql or a migrations directory")
