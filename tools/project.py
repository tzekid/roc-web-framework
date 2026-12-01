"""Generate application-owned modules before the Roc compiler reads the app."""
from pathlib import Path
import subprocess
import sys
import tempfile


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
        if desired.is_file():
            if migrations.exists():
                raise SystemExit("Choose either db/schema.sql with an optional ledger.sql, or numbered db/migrations.")
            gen.mkdir(exist_ok=True)
            ledger=db/"ledger.sql"
            header='import "../db/ledger.sql" as ledger : Str' if ledger.is_file() else 'ledger : Str\nledger = ""'
            source=('import pf.Schema\nimport "../db/schema.sql" as ddl : Str\n'+header+
                    '\nDatabase := [].{\n    open! : () => Try({},[InitFailed(Str)])\n    open! = || Schema.apply!(ddl, ledger)\n}\n')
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
