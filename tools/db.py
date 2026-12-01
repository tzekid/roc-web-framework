#!/usr/bin/env python3
"""
Build-time checked SQLite migration ledger, upgrade rehearsal, and typed Roc 0.1.0
SQL code generator for the Roc web framework.

Zero third-party dependencies — Python standard library + native sqlite3 only.
"""

from __future__ import annotations

import argparse
import dataclasses
from dataclasses import dataclass, field
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


# ============================================================================
# Constants & Type Mapping (Roc 0.1.0 + platform/Db.roc)
# ============================================================================

MIGRATION_FILE_RE = re.compile(r"^(\d+)_([A-Za-z0-9][A-Za-z0-9_-]*)\.sql$")
ROC_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]*$")
ROC_TYPE_NAME_RE = re.compile(r"^[A-Z][A-Za-z0-9_]*$")
QUERY_NAME_RE = re.compile(r"^--\s*name:\s*([a-z][a-z0-9_]*)\s+:([a-z_]+)\s*$")
PARAM_ANNOT_RE = re.compile(r"^--\s*param:\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+([A-Za-z0-9_]+(?:\([A-Z][A-Za-z0-9_]*\))?)\s*$")
COL_ANNOT_RE = re.compile(r"^--\s*col:\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+([A-Za-z0-9_]+(?:\([A-Z][A-Za-z0-9_]*\))?)\s*$")
TYPE_ANNOT_RE = re.compile(r"^--\s*type:\s*([A-Z][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
TYPED_JSON_RE = re.compile(r"^(Json|NullJson)\(([A-Z][A-Za-z0-9_]*)\)$")
DOC_ANNOT_RE = re.compile(r"^--\s*doc:\s*(.*)$")

VALID_QUERY_KINDS = {"one", "many", "exec", "one_exec", "many_exec"}
READ_KINDS = {"one", "many"}
WRITE_KINDS = {"exec", "one_exec", "many_exec"}
ROW_RETURNING_KINDS = {"one", "many", "one_exec", "many_exec"}

WRITE_OPCODES = {
    "OpenWrite",
    "NewRowid",
    "Insert",
    "Delete",
    "Destroy",
    "Clear",
    "DropTable",
    "DropIndex",
    "DropTrigger",
    "CreateBtree",
    "ParseSchema",
}

TYPE_ALIASES: Dict[str, str] = {
    "I64": "I64",
    "Int": "I64",
    "Integer": "I64",
    "F64": "F64",
    "Real": "F64",
    "Float": "F64",
    "Str": "Str",
    "Text": "Str",
    "Json": "Json",
    "JSON": "Json",
    "Bool": "Bool",
    "SqlBool": "Bool",
    "Blob": "Blob",
    "NullI64": "NullI64",
    "NullInt": "NullI64",
    "NullF64": "NullF64",
    "NullReal": "NullF64",
    "NullStr": "NullStr",
    "NullText": "NullStr",
    "NullJson": "NullJson",
    "NullBool": "NullBool",
    "NullBlob": "NullBlob",
}

ROC_ROW_TYPE: Dict[str, str] = {
    "I64": "I64",
    "F64": "F64",
    "Str": "Str",
    "Json": "Str",
    "Bool": "Db.SqlBool",
    "Blob": "Db.Blob",
    "NullI64": "Db.NullI64",
    "NullF64": "Db.NullF64",
    "NullStr": "Db.NullStr",
    "NullJson": "Db.NullStr",
    "NullBool": "Db.NullBool",
    "NullBlob": "Db.NullBlob",
}

ROC_PARAM_TYPE: Dict[str, str] = {
    "I64": "I64",
    "F64": "F64",
    "Str": "Str",
    "Json": "Str",
    "Bool": "Bool",
    "Blob": "Db.Blob",
    "NullI64": "Db.NullI64",
    "NullF64": "Db.NullF64",
    "NullStr": "Db.NullStr",
    "NullJson": "Db.NullStr",
    "NullBool": "Db.NullBool",
    "NullBlob": "Db.NullBlob",
}

DUMMY_SQLITE_VALUE: Dict[str, Any] = {
    "I64": 1,
    "F64": 1.5,
    "Str": "{}",
    "Json": "{}",
    "Bool": 1,
    "Blob": b"\x00",
    "NullI64": 1,
    "NullF64": 1.5,
    "NullStr": "{}",
    "NullJson": "{}",
    "NullBool": 1,
    "NullBlob": b"\x00",
}

INTERNAL_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS _rf_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _rf_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS _rf_idempotency (
    scope TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    response_json TEXT NOT NULL,
    revision INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at INTEGER,
    PRIMARY KEY (scope, idem_key)
);
CREATE INDEX IF NOT EXISTS idx_rf_idempotency_expires
    ON _rf_idempotency (expires_at) WHERE expires_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS _rf_events (
    revision INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch TEXT NOT NULL,
    stream TEXT NOT NULL,
    event_type TEXT NOT NULL,
    entity_id TEXT,
    payload_json TEXT NOT NULL,
    idempotency_scope TEXT,
    idempotency_key TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rf_events_stream_rev
    ON _rf_events (stream, revision);
CREATE INDEX IF NOT EXISTS idx_rf_events_type_rev
    ON _rf_events (event_type, revision);
"""


# ============================================================================
# Exceptions & Data Models
# ============================================================================


class DbToolError(Exception):
    """Structured error raised on invalid SQL, schema drift, or bad configuration."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    filename: str
    path: Path
    description: str
    sql: str
    statements: Tuple[str, ...]
    checksum: str


@dataclass(frozen=True)
class RocTypeDef:
    name: str
    expr: str
    source_file: str
    line_no: int


@dataclass(frozen=True)
class QueryParam:
    name: str
    type_name: str


@dataclass(frozen=True)
class QueryColumn:
    name: str
    type_name: str
    inferred: bool = False


@dataclass(frozen=True)
class NamedQuery:
    name: str
    kind: str
    sql: str
    source_file: str
    line_no: int
    docs: Tuple[str, ...] = ()
    params: Tuple[QueryParam, ...] = ()
    columns: Tuple[QueryColumn, ...] = ()


@dataclass(frozen=True)
class QuerySuite:
    types: Tuple[RocTypeDef, ...]
    queries: Tuple[NamedQuery, ...]


@dataclass(frozen=True)
class TableColumnInfo:
    name: str
    sql_type: str
    notnull: bool
    default: Optional[str]
    pk: int


# ============================================================================
# SQLite-Aware SQL Lexer, Splitter & Parameter Extractor
# ============================================================================


def normalize_sql_text(raw: str) -> str:
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    return text.strip()


def compute_sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def split_sql_statements(sql: str) -> List[str]:
    """
    Split a SQLite SQL script into individual statements, correctly respecting:
    - single-quoted string literals ('...' with '' escapes)
    - double-quoted identifiers ("..." with "" escapes)
    - backtick and bracket identifiers (`...`, [...])
    - -- line comments and /* ... */ block comments
    - CREATE TRIGGER ... BEGIN ...; ...; END; blocks via sqlite3.complete_statement
    """
    statements: List[str] = []
    n = len(sql)
    i = 0
    buf: List[str] = []
    has_code = False

    def flush() -> None:
        nonlocal buf, has_code
        stmt = "".join(buf).strip()
        if stmt and has_code:
            statements.append(stmt)
        buf = []
        has_code = False

    while i < n:
        ch = sql[i]

        # Line comment
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            j = sql.find("\n", i + 2)
            if j == -1:
                buf.append(sql[i:])
                i = n
            else:
                buf.append(sql[i : j + 1])
                i = j + 1
            continue

        # Block comment
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            j = sql.find("*/", i + 2)
            if j == -1:
                raise DbToolError("Unterminated SQL block comment /* ... */")
            buf.append(sql[i : j + 2])
            i = j + 2
            continue

        # Single-quoted string
        if ch == "'":
            has_code = True
            start = i
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise DbToolError("Unterminated SQL single-quoted string literal")
            buf.append(sql[start:i])
            continue

        # Double-quoted identifier
        if ch == '"':
            has_code = True
            start = i
            i += 1
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise DbToolError("Unterminated SQL double-quoted identifier")
            buf.append(sql[start:i])
            continue

        # Backtick identifier
        if ch == "`":
            has_code = True
            start = i
            i += 1
            while i < n:
                if sql[i] == "`":
                    if i + 1 < n and sql[i + 1] == "`":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise DbToolError("Unterminated SQL backtick identifier")
            buf.append(sql[start:i])
            continue

        # Bracket identifier
        if ch == "[":
            has_code = True
            j = sql.find("]", i + 1)
            if j == -1:
                raise DbToolError("Unterminated SQL bracket identifier [...]")
            buf.append(sql[i : j + 1])
            i = j + 1
            continue

        if ch == ";":
            buf.append(";")
            candidate = "".join(buf)
            if has_code and sqlite3.complete_statement(candidate):
                flush()
            i += 1
            continue

        if not ch.isspace():
            has_code = True
        buf.append(ch)
        i += 1

    if has_code:
        flush()
    return statements


def extract_sql_params(sql: str) -> Tuple[List[str], int]:
    """
    Scan SQL (ignoring comments and quoted strings/identifiers) and return:
      (ordered_unique_named_params, positional_question_mark_count)
    Recognizes :name, @name, $name (stripped of prefix).
    """
    named: List[str] = []
    seen: Set[str] = set()
    positional = 0
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            j = sql.find("\n", i + 2)
            i = n if j == -1 else j + 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            j = sql.find("*/", i + 2)
            if j == -1:
                raise DbToolError("Unterminated SQL block comment")
            i = j + 2
            continue
        if ch in ("'", '"', "`"):
            q = ch
            i += 1
            while i < n:
                if sql[i] == q:
                    if i + 1 < n and sql[i + 1] == q:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "[":
            j = sql.find("]", i + 1)
            i = n if j == -1 else j + 1
            continue

        if ch == "?":
            positional += 1
            i += 1
            while i < n and sql[i].isdigit():
                i += 1
            continue

        if ch in (":", "@", "$"):
            # Ignore SQLite cast-like double colon '::' if encountered
            if ch == ":" and i + 1 < n and sql[i + 1] == ":":
                i += 2
                continue
            if i + 1 < n and (sql[i + 1].isalpha() or sql[i + 1] == "_"):
                j = i + 2
                while j < n and (sql[j].isalnum() or sql[j] == "_"):
                    j += 1
                pname = sql[i + 1 : j]
                if pname not in seen:
                    seen.add(pname)
                    named.append(pname)
                i = j
                continue

        i += 1

    return named, positional


def strip_sql_comments_and_strings(sql: str) -> str:
    """Replace string literals and comments with spaces for lightweight clause parsing."""
    out: List[str] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            j = sql.find("\n", i + 2)
            i = n if j == -1 else j + 1
            out.append(" ")
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            j = sql.find("*/", i + 2)
            i = n if j == -1 else j + 2
            out.append(" ")
            continue
        if ch == "'":
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" '' ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


# ============================================================================
# Migrations Loading & Live SQLite Application
# ============================================================================


def load_migrations(migrations_dir: Path) -> List[Migration]:
    if not migrations_dir.exists() or not migrations_dir.is_dir():
        raise DbToolError(f"Migrations directory does not exist: {migrations_dir}")

    sql_files = sorted(p for p in migrations_dir.iterdir() if p.is_file() and p.suffix == ".sql")
    migrations: List[Migration] = []
    seen_versions: Dict[int, str] = {}

    for path in sql_files:
        m = MIGRATION_FILE_RE.match(path.name)
        if not m:
            raise DbToolError(
                f"Invalid migration filename '{path.name}': expected '<NNN>_<name>.sql' (e.g. 001_init.sql)"
            )
        version = int(m.group(1))
        slug = m.group(2)
        if version <= 0:
            raise DbToolError(f"Migration version must be >= 1: {path.name}")
        if version in seen_versions:
            raise DbToolError(
                f"Duplicate migration version {version}: '{seen_versions[version]}' and '{path.name}'"
            )
        seen_versions[version] = path.name

        raw_text = path.read_text(encoding="utf-8")
        # Everything before optional '-- @rollback' marker is forward migration SQL
        forward_lines: List[str] = []
        description = ""
        for line in raw_text.replace("\r\n", "\n").split("\n"):
            stripped = line.strip()
            if stripped.lower().startswith("-- @rollback"):
                break
            if stripped.lower().startswith("-- @description:"):
                description = stripped.split(":", 1)[1].strip()
            forward_lines.append(line)

        normalized = normalize_sql_text("\n".join(forward_lines))
        if not normalized:
            raise DbToolError(f"Migration '{path.name}' has no SQL statements")

        stmts = split_sql_statements(normalized)
        if not stmts:
            raise DbToolError(f"Migration '{path.name}' produced zero executable SQL statements")

        checksum = compute_sha256_str(normalized)
        migrations.append(
            Migration(
                version=version,
                name=f"{m.group(1)}_{slug}",
                filename=path.name,
                path=path,
                description=description,
                sql=normalized,
                statements=tuple(stmts),
                checksum=checksum,
            )
        )

    migrations.sort(key=lambda item: item.version)
    return migrations


def utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        + "Z"
    )


def ensure_internal_schema(conn: sqlite3.Connection, is_memory: bool = False) -> None:
    conn.execute("PRAGMA foreign_keys = ON;")
    if not is_memory:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute("PRAGMA busy_timeout = 5000;")

    with conn:
        for stmt in split_sql_statements(INTERNAL_SCHEMA_SQL):
            conn.execute(stmt)
        cur = conn.execute("SELECT value FROM _rf_meta WHERE key = 'db_epoch';")
        if cur.fetchone() is None:
            conn.execute(
                "INSERT INTO _rf_meta (key, value) VALUES ('db_epoch', ?);",
                (secrets.token_hex(16),),
            )
        if conn.execute("SELECT 1 FROM _rf_meta WHERE key = 'head_revision';").fetchone() is None:
            max_rev = conn.execute("SELECT COALESCE(MAX(revision), 0) FROM _rf_events;").fetchone()[0]
            conn.execute(
                "INSERT INTO _rf_meta (key, value) VALUES ('head_revision', ?);",
                (str(max_rev),),
            )
        if conn.execute("SELECT 1 FROM _rf_meta WHERE key = 'min_retained_revision';").fetchone() is None:
            conn.execute("INSERT INTO _rf_meta (key, value) VALUES ('min_retained_revision', '1');")
        if conn.execute("SELECT 1 FROM _rf_meta WHERE key = 'schema_version';").fetchone() is None:
            max_ver = conn.execute("SELECT COALESCE(MAX(version), 0) FROM _rf_migrations;").fetchone()[0]
            conn.execute(
                "INSERT INTO _rf_meta (key, value) VALUES ('schema_version', ?);",
                (str(max_ver),),
            )


def check_db_integrity(conn: sqlite3.Connection, context: str) -> None:
    rows = conn.execute("PRAGMA integrity_check;").fetchall()
    if len(rows) != 1 or rows[0][0] != "ok":
        details = "; ".join(str(r[0]) for r in rows)
        raise DbToolError(f"SQLite integrity_check failed ({context}): {details}")
    fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
    if fk_rows:
        sample = ", ".join(f"{r[0]}(rowid={r[1]})->{r[2]}" for r in fk_rows[:5])
        raise DbToolError(f"SQLite foreign_key_check failed ({context}): {sample}")


def apply_migrations(
    conn: sqlite3.Connection,
    migrations: Sequence[Migration],
    target_version: Optional[int] = None,
    verify_each_step: bool = True,
) -> Dict[str, Any]:
    """
    Apply pending migrations atomically with checksum verification against _rf_migrations.
    """
    applied: List[int] = []
    already_applied: List[int] = []

    existing: Dict[int, Tuple[str, str]] = {
        row[0]: (row[1], row[2])
        for row in conn.execute(
            "SELECT version, name, checksum FROM _rf_migrations ORDER BY version ASC;"
        ).fetchall()
    }

    for mig in migrations:
        if target_version is not None and mig.version > target_version:
            continue

        if mig.version in existing:
            old_name, old_chk = existing[mig.version]
            if old_chk != mig.checksum:
                raise DbToolError(
                    f"Migration checksum mismatch for version {mig.version} ({old_name}): "
                    f"database has {old_chk}, file '{mig.filename}' has {mig.checksum}"
                )
            already_applied.append(mig.version)
            continue

        conn.execute("BEGIN IMMEDIATE;")
        try:
            for idx, stmt in enumerate(mig.statements, start=1):
                try:
                    conn.execute(stmt)
                except sqlite3.Error as exc:
                    raise DbToolError(
                        f"Migration {mig.filename} (version {mig.version}) failed at statement #{idx}: "
                        f"{exc}\n  SQL: {stmt.splitlines()[0][:120]}"
                    ) from exc

            fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
            if fk_rows:
                sample = ", ".join(f"{r[0]}(rowid={r[1]})->{r[2]}" for r in fk_rows[:5])
                raise DbToolError(
                    f"Migration {mig.filename} (version {mig.version}) introduced foreign key violations: {sample}"
                )

            conn.execute(
                "INSERT INTO _rf_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?);",
                (mig.version, mig.name, mig.checksum, utc_now_iso()),
            )
            conn.execute(
                "INSERT INTO _rf_meta (key, value) VALUES ('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                (str(mig.version),),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise

        applied.append(mig.version)
        if verify_each_step:
            check_db_integrity(conn, f"after migration {mig.filename}")

    schema_ver = int(
        conn.execute("SELECT value FROM _rf_meta WHERE key = 'schema_version';").fetchone()[0]
    )
    epoch = conn.execute("SELECT value FROM _rf_meta WHERE key = 'db_epoch';").fetchone()[0]
    return {
        "applied": applied,
        "already_applied": already_applied,
        "schema_version": schema_ver,
        "epoch": epoch,
    }


# ============================================================================
# Schema Introspection & Ledger
# ============================================================================


def introspect_schema(conn: sqlite3.Connection) -> Dict[str, Any]:
    tables: Dict[str, Any] = {}
    master_rows = conn.execute(
        "SELECT type, name, tbl_name, COALESCE(sql, '') "
        "FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rf_%' "
        "  AND tbl_name NOT LIKE '_rf_%' "
        "ORDER BY type ASC, name ASC;"
    ).fetchall()

    for obj_type, name, _tbl_name, _sql in master_rows:
        if obj_type in ("table", "view"):
            cols = []
            for cid, cname, ctype, notnull, dflt, pk, hidden in conn.execute(
                f'PRAGMA table_xinfo("{name}");'
            ).fetchall():
                if hidden == 1:
                    continue
                cols.append(
                    {
                        "name": cname,
                        "type": ctype or "",
                        "notnull": bool(notnull),
                        "default": dflt,
                        "pk": int(pk),
                    }
                )
            fks = []
            if obj_type == "table":
                for row in conn.execute(f'PRAGMA foreign_key_list("{name}");').fetchall():
                    fks.append(
                        {
                            "table": row[2],
                            "from": row[3],
                            "to": row[4],
                            "on_update": row[5],
                            "on_delete": row[6],
                        }
                    )
            idxs = []
            if obj_type == "table":
                for idx_row in conn.execute(f'PRAGMA index_list("{name}");').fetchall():
                    idx_name = idx_row[1]
                    idx_cols = [
                        ic[2]
                        for ic in conn.execute(f'PRAGMA index_info("{idx_name}");').fetchall()
                        if ic[2] is not None
                    ]
                    idxs.append(
                        {
                            "name": idx_name,
                            "unique": bool(idx_row[2]),
                            "origin": idx_row[3],
                            "columns": idx_cols,
                        }
                    )
            tables[name] = {
                "kind": obj_type,
                "columns": cols,
                "foreign_keys": fks,
                "indexes": sorted(idxs, key=lambda x: x["name"]),
            }

    canonical_master = [
        {"type": r[0], "name": r[1], "tbl_name": r[2], "sql": normalize_sql_text(r[3])}
        for r in master_rows
    ]
    schema_sha256 = compute_sha256_str(json.dumps(canonical_master, sort_keys=True, separators=(",", ":")))
    return {
        "schema_sha256": schema_sha256,
        "tables": dict(sorted(tables.items())),
    }


def build_ledger(migrations: Sequence[Migration]) -> Dict[str, Any]:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        ensure_internal_schema(conn, is_memory=True)
        apply_migrations(conn, migrations, verify_each_step=True)
        schema = introspect_schema(conn)
    finally:
        conn.close()

    return {
        "format_version": 1,
        "sqlite_version": sqlite3.sqlite_version,
        "schema_version": migrations[-1].version if migrations else 0,
        "schema_sha256": schema["schema_sha256"],
        "migrations": [
            {
                "version": m.version,
                "name": m.name,
                "filename": m.filename,
                "description": m.description,
                "checksum": m.checksum,
                "statement_count": len(m.statements),
            }
            for m in migrations
        ],
        "tables": schema["tables"],
    }


def verify_ledger_against_migrations(
    ledger_path: Path, migrations: Sequence[Migration]
) -> Dict[str, Any]:
    if not ledger_path.exists():
        raise DbToolError(f"Ledger file does not exist: {ledger_path}")
    recorded = json.loads(ledger_path.read_text(encoding="utf-8"))
    current = build_ledger(migrations)

    rec_migs = {m["version"]: m for m in recorded.get("migrations", [])}
    cur_migs = {m["version"]: m for m in current["migrations"]}

    for ver, rec in sorted(rec_migs.items()):
        if ver not in cur_migs:
            raise DbToolError(
                f"Ledger drift: recorded migration version {ver} ({rec['filename']}) was deleted"
            )
        if cur_migs[ver]["checksum"] != rec["checksum"]:
            raise DbToolError(
                f"Ledger drift: migration version {ver} ({rec['filename']}) checksum changed "
                f"(ledger={rec['checksum']}, current={cur_migs[ver]['checksum']})"
            )

    extra = sorted(set(cur_migs.keys()) - set(rec_migs.keys()))
    if extra:
        raise DbToolError(
            f"Ledger out of date: unrecorded migration version(s) {extra}; run 'tools/db.py ledger --write'"
        )

    if recorded.get("schema_sha256") != current["schema_sha256"]:
        raise DbToolError(
            f"Ledger schema_sha256 mismatch (ledger={recorded.get('schema_sha256')}, "
            f"current={current['schema_sha256']})"
        )
    return current


# ============================================================================
# Annotated Named Queries Parser & Build-Time SQL Checker
# ============================================================================


def parse_typed_json_spec(type_name: str) -> Optional[Tuple[str, str]]:
    m = TYPED_JSON_RE.match(type_name)
    if m:
        return (m.group(1), m.group(2))
    return None


def base_scalar_type(type_name: str) -> str:
    spec = parse_typed_json_spec(type_name)
    if spec:
        return spec[0]
    return type_name


def normalize_type_name(
    raw_type: str, where: str, declared_types: Optional[Set[str]] = None
) -> str:
    tm = TYPED_JSON_RE.match(raw_type)
    if tm:
        wrapper, target = tm.group(1), tm.group(2)
        if declared_types is not None and target not in declared_types:
            raise DbToolError(
                f"{where}: typed JSON references undeclared type '{target}'; "
                f"add '-- type: {target} = ...' above the query"
            )
        return f"{wrapper}({target})"
    canonical = TYPE_ALIASES.get(raw_type)
    if not canonical:
        valid = ", ".join(sorted(ROC_ROW_TYPE.keys())) + ", Json(<Type>), NullJson(<Type>)"
        raise DbToolError(f"{where}: unknown type '{raw_type}' (valid types: {valid})")
    return canonical


def discover_query_files(queries_path: Path) -> List[Path]:
    if not queries_path.exists():
        raise DbToolError(f"Queries path does not exist: {queries_path}")
    if queries_path.is_file():
        return [queries_path]
    files = sorted(p for p in queries_path.rglob("*.sql") if p.is_file())
    if not files:
        raise DbToolError(f"No .sql query files found in: {queries_path}")
    return files


def parse_query_suite(queries_path: Path) -> QuerySuite:
    files = discover_query_files(queries_path)
    type_defs: List[RocTypeDef] = []
    seen_types: Dict[str, str] = {}
    parsed: List[NamedQuery] = []
    seen_names: Dict[str, str] = {}

    # First pass collects all '-- type: Name = Expr' declarations across query files
    for qfile in files:
        lines = qfile.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n")
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("-- type:") or stripped.startswith("--type:"):
                mt = TYPE_ANNOT_RE.match(stripped)
                if not mt:
                    raise DbToolError(
                        f"{qfile}:{idx}: malformed '-- type:' declaration: '{stripped}' "
                        f"(expected '-- type: PascalName = <RocTypeExpr>')"
                    )
                tname, texpr = mt.group(1), mt.group(2).strip()
                if tname in seen_types:
                    raise DbToolError(
                        f"{qfile}:{idx}: duplicate type declaration '{tname}' "
                        f"(previously defined at {seen_types[tname]})"
                    )
                seen_types[tname] = f"{qfile}:{idx}"
                type_defs.append(RocTypeDef(name=tname, expr=texpr, source_file=str(qfile), line_no=idx))

    declared_type_names = set(seen_types.keys())

    for qfile in files:
        lines = qfile.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n")
        current_name: Optional[str] = None
        current_kind: Optional[str] = None
        current_line = 0
        current_docs: List[str] = []
        current_params: List[QueryParam] = []
        current_param_names: Set[str] = set()
        current_cols: List[QueryColumn] = []
        current_col_names: Set[str] = set()
        sql_lines: List[str] = []

        def finish_current() -> None:
            nonlocal current_name, current_kind, current_line, current_docs
            nonlocal current_params, current_param_names, current_cols, current_col_names, sql_lines
            if current_name is None:
                stray = normalize_sql_text("\n".join(sql_lines))
                if stray:
                    stmts = split_sql_statements(stray)
                    if stmts:
                        raise DbToolError(
                            f"{qfile}: found SQL statement without '-- name: <name> :<kind>' annotation"
                        )
                sql_lines = []
                return

            loc = f"{qfile}:{current_line}"
            sql_text = normalize_sql_text("\n".join(sql_lines))
            if not sql_text:
                raise DbToolError(f"{loc}: named query '{current_name}' has empty SQL body")
            stmts = split_sql_statements(sql_text)
            if len(stmts) != 1:
                raise DbToolError(
                    f"{loc}: named query '{current_name}' must contain exactly 1 SQL statement "
                    f"(found {len(stmts)})"
                )
            single_sql = stmts[0].rstrip(";").strip()
            parsed.append(
                NamedQuery(
                    name=current_name,
                    kind=current_kind or "",
                    sql=single_sql,
                    source_file=str(qfile),
                    line_no=current_line,
                    docs=tuple(current_docs),
                    params=tuple(current_params),
                    columns=tuple(current_cols),
                )
            )
            current_name = None
            current_kind = None
            current_line = 0
            current_docs = []
            current_params = []
            current_param_names = set()
            current_cols = []
            current_col_names = set()
            sql_lines = []

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("-- type:") or stripped.startswith("--type:"):
                continue

            if stripped.startswith("-- name:") or stripped.startswith("--name:"):
                finish_current()
                m = QUERY_NAME_RE.match(stripped)
                if not m:
                    raise DbToolError(
                        f"{qfile}:{idx}: malformed '-- name:' header: '{stripped}' "
                        f"(expected '-- name: <snake_case> :<one|many|exec|one_exec|many_exec>')"
                    )
                qname, qkind = m.group(1), m.group(2)
                if qkind not in VALID_QUERY_KINDS:
                    raise DbToolError(
                        f"{qfile}:{idx}: invalid query kind ':{qkind}' "
                        f"(expected one of {', '.join(sorted(VALID_QUERY_KINDS))})"
                    )
                if qname in seen_names:
                    raise DbToolError(
                        f"{qfile}:{idx}: duplicate query name '{qname}' (previously defined at {seen_names[qname]})"
                    )
                seen_names[qname] = f"{qfile}:{idx}"
                current_name = qname
                current_kind = qkind
                current_line = idx
                continue

            if current_name is not None and not sql_lines:
                mp = PARAM_ANNOT_RE.match(stripped)
                if mp:
                    pname = mp.group(1)
                    if not ROC_IDENT_RE.match(pname):
                        raise DbToolError(
                            f"{qfile}:{idx}: parameter name '{pname}' must be snake_case"
                        )
                    if pname in current_param_names:
                        raise DbToolError(f"{qfile}:{idx}: duplicate '-- param: {pname}'")
                    ptype = normalize_type_name(mp.group(2), f"{qfile}:{idx}", declared_type_names)
                    current_param_names.add(pname)
                    current_params.append(QueryParam(name=pname, type_name=ptype))
                    continue

                mc = COL_ANNOT_RE.match(stripped)
                if mc:
                    cname = mc.group(1)
                    if not ROC_IDENT_RE.match(cname):
                        raise DbToolError(
                            f"{qfile}:{idx}: column override name '{cname}' must be snake_case"
                        )
                    if cname in current_col_names:
                        raise DbToolError(f"{qfile}:{idx}: duplicate '-- col: {cname}'")
                    ctype = normalize_type_name(mc.group(2), f"{qfile}:{idx}", declared_type_names)
                    current_col_names.add(cname)
                    current_cols.append(QueryColumn(name=cname, type_name=ctype, inferred=False))
                    continue

                md = DOC_ANNOT_RE.match(stripped)
                if md:
                    current_docs.append(md.group(1).strip())
                    continue

                if stripped.startswith("-- param:") or stripped.startswith("-- col:"):
                    raise DbToolError(f"{qfile}:{idx}: malformed annotation: '{stripped}'")

            if stripped or sql_lines:
                if not (current_name is not None and not sql_lines and stripped.startswith("--")):
                    sql_lines.append(line)

        finish_current()

    return QuerySuite(types=tuple(type_defs), queries=tuple(parsed))


def parse_named_queries(queries_path: Path) -> List[NamedQuery]:
    return list(parse_query_suite(queries_path).queries)


def infer_roc_type_from_sqlite_column(col: TableColumnInfo, force_nullable: bool = False) -> str:
    t = col.sql_type.upper()
    nullable = force_nullable or (not col.notnull and col.pk == 0)

    if "BOOL" in t:
        return "NullBool" if nullable else "Bool"
    if "INT" in t:
        return "NullI64" if nullable else "I64"
    if any(k in t for k in ("REAL", "FLOA", "DOUB")):
        return "NullF64" if nullable else "F64"
    if "BLOB" in t:
        return "NullBlob" if nullable else "Blob"
    if "JSON" in t:
        return "NullStr" if nullable else "Str"
    return "NullStr" if nullable else "Str"


SQL_CLAUSE_KEYWORDS = {
    "WHERE",
    "JOIN",
    "LEFT",
    "RIGHT",
    "INNER",
    "OUTER",
    "CROSS",
    "ON",
    "USING",
    "GROUP",
    "ORDER",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "UNION",
    "EXCEPT",
    "INTERSECT",
    "SET",
    "VALUES",
    "RETURNING",
    "INTO",
}


def extract_referenced_tables(
    sql: str, known_tables: Set[str]
) -> Tuple[List[str], Set[str], Dict[str, str]]:
    """
    Identify referenced tables, LEFT JOINed tables, and table aliases
    (e.g. `FROM projects p LEFT JOIN tasks t` -> {'p': 'projects', 't': 'tasks'})
    for accurate column type inference.
    """
    cleaned = strip_sql_comments_and_strings(sql)
    ordered: List[str] = []
    left_joined: Set[str] = set()
    aliases: Dict[str, str] = {}

    for m in re.finditer(
        r"\b(FROM|INTO|UPDATE|LEFT\s+(?:OUTER\s+)?JOIN|INNER\s+JOIN|CROSS\s+JOIN|JOIN)\s+"
        r"([`\"\[\]]?[A-Za-z_][A-Za-z0-9_]*[`\"\[\]]?)"
        r"(?:\s+(?:AS\s+)?([A-Za-z_][A-Za-z0-9_]*))?",
        cleaned,
        flags=re.IGNORECASE,
    ):
        kw = m.group(1).upper()
        tname = m.group(2).strip('`"[]')
        maybe_alias = m.group(3)
        if tname in known_tables:
            if tname not in ordered:
                ordered.append(tname)
            aliases[tname] = tname
            if maybe_alias and maybe_alias.upper() not in SQL_CLAUSE_KEYWORDS:
                aliases[maybe_alias] = tname
            if kw.startswith("LEFT"):
                left_joined.add(tname)
    return ordered, left_joined, aliases


def infer_column_type(
    col_name: str,
    sql: str,
    schema_tables: Dict[str, Dict[str, TableColumnInfo]],
    ref_tables: List[str],
    left_joined: Set[str],
    aliases: Dict[str, str],
) -> str:
    cleaned = strip_sql_comments_and_strings(sql)

    # 0. Check for explicitly qualified column reference (e.g. `p.id` or `p.id AS col_name`)
    # Extract SELECT projection head before FROM when possible to avoid matching WHERE clauses
    select_head = cleaned
    m_sel = re.search(r"\bSELECT\b(.*?)\bFROM\b", cleaned, flags=re.IGNORECASE | re.DOTALL)
    if m_sel:
        select_head = m_sel.group(1)

    # Case 0a: `alias.src_col AS col_name`
    m_qual_alias = re.search(
        rf"\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\s+AS\s+{re.escape(col_name)}\b",
        select_head,
        flags=re.IGNORECASE,
    )
    if m_qual_alias:
        qual, src_col = m_qual_alias.group(1), m_qual_alias.group(2)
        tname = aliases.get(qual)
        if tname and src_col in schema_tables.get(tname, {}):
            return infer_roc_type_from_sqlite_column(
                schema_tables[tname][src_col], force_nullable=(tname in left_joined)
            )

    # Case 0b: `alias.col_name` directly in projection list
    m_qual_direct = re.search(
        rf"\b([A-Za-z_][A-Za-z0-9_]*)\.{re.escape(col_name)}\b",
        select_head,
        flags=re.IGNORECASE,
    )
    if m_qual_direct:
        qual = m_qual_direct.group(1)
        tname = aliases.get(qual)
        if tname and col_name in schema_tables.get(tname, {}):
            return infer_roc_type_from_sqlite_column(
                schema_tables[tname][col_name], force_nullable=(tname in left_joined)
            )

    # 1. Look up direct column match in referenced tables
    matches: List[Tuple[str, TableColumnInfo]] = []
    for tname in ref_tables:
        tcols = schema_tables.get(tname, {})
        if col_name in tcols:
            matches.append((tname, tcols[col_name]))
    if len(matches) == 1:
        tname, info = matches[0]
        return infer_roc_type_from_sqlite_column(info, force_nullable=(tname in left_joined))
    if len(matches) > 1:
        inferred_types = {
            infer_roc_type_from_sqlite_column(info, force_nullable=(tname in left_joined))
            for tname, info in matches
        }
        if len(inferred_types) == 1:
            return next(iter(inferred_types))

    # 2. Lightweight expression heuristics for common SQLite functions/aggregates
    alias_pat = re.compile(
        rf"([A-Za-z0-9_.*()'\" \t\n+\-/|]+?)\s+AS\s+{re.escape(col_name)}\b",
        flags=re.IGNORECASE,
    )
    m = alias_pat.search(cleaned)
    if m:
        expr = m.group(1).strip().lower()
        # Strip trailing comma-preceded prefix so we only inspect this select item
        if "," in expr:
            expr = expr.rsplit(",", 1)[-1].strip()
        if expr.startswith(("count(", "total_changes(", "changes(", "length(", "json_array_length(")):
            return "I64"
        if expr.startswith(("exists(",)):
            return "Bool"
        if expr.startswith(("avg(", "total(")):
            return "NullF64" if expr.startswith("avg(") else "F64"
        if expr.startswith("sum("):
            return "NullI64"
        if expr.startswith(
            (
                "json(",
                "json_object(",
                "json_array(",
                "json_group_array(",
                "json_group_object(",
                "json_patch(",
                "json_set(",
                "json_insert(",
                "json_replace(",
                "json_remove(",
                "json_type(",
                "group_concat(",
            )
        ):
            return "Str"
        if expr.startswith("json_extract(") or "->" in expr:
            return "NullStr"
        if expr.startswith("coalesce("):
            if "count(" in expr or "sum(" in expr or ", 0" in expr or ",0" in expr:
                return "I64"
            return "Str"

    # 3. Fallback across all tables if unique column name
    global_matches = [
        (tname, tcols[col_name])
        for tname, tcols in schema_tables.items()
        if col_name in tcols
    ]
    if len(global_matches) == 1:
        return infer_roc_type_from_sqlite_column(global_matches[0][1])

    return "Str"


def check_queries_against_db(
    conn: sqlite3.Connection, queries: Sequence[NamedQuery]
) -> List[NamedQuery]:
    """
    Validate every annotated named query against a live migrated SQLite database
    via EXPLAIN + rolled-back SAVEPOINT execution, and resolve complete typed columns.
    """
    schema_raw = introspect_schema(conn)["tables"]
    schema_tables: Dict[str, Dict[str, TableColumnInfo]] = {}
    for tname, tinfo in schema_raw.items():
        schema_tables[tname] = {
            c["name"]: TableColumnInfo(
                name=c["name"],
                sql_type=c["type"],
                notnull=c["notnull"],
                default=c["default"],
                pk=c["pk"],
            )
            for c in tinfo["columns"]
        }

    known_tables = set(schema_tables.keys())
    checked: List[NamedQuery] = []

    for q in queries:
        loc = f"{q.source_file}:{q.line_no} ({q.name})"
        sql_params, positional_count = extract_sql_params(q.sql)
        if positional_count > 0:
            raise DbToolError(
                f"{loc}: positional '?' parameters are not permitted in annotated named queries; "
                f"use named parameters like ':id'"
            )

        declared_map = {p.name: p.type_name for p in q.params}
        sql_param_set = set(sql_params)
        declared_set = set(declared_map.keys())

        missing_decls = [p for p in sql_params if p not in declared_set]
        if missing_decls:
            raise DbToolError(
                f"{loc}: SQL references undeclared parameter(s): {', '.join(missing_decls)}. "
                f"Add '-- param: <name> <Type>' annotations."
            )
        unused_decls = [p.name for p in q.params if p.name not in sql_param_set]
        if unused_decls:
            raise DbToolError(
                f"{loc}: declared parameter(s) not referenced in SQL: {', '.join(unused_decls)}"
            )

        dummy_bindings = {p.name: DUMMY_SQLITE_VALUE[base_scalar_type(p.type_name)] for p in q.params}

        # Step 1: Compile & bytecode-inspect with EXPLAIN (zero side effects!)
        try:
            explain_rows = conn.execute("EXPLAIN " + q.sql, dummy_bindings).fetchall()
        except sqlite3.Error as exc:
            raise DbToolError(f"{loc}: invalid SQL detected by SQLite: {exc}\n  SQL: {q.sql}") from exc

        opcodes = {row[1] for row in explain_rows}
        is_mutating = bool(opcodes & WRITE_OPCODES)
        if q.kind in READ_KINDS and is_mutating:
            raise DbToolError(
                f"{loc}: query marked ':{q.kind}' mutates database state; "
                f"use ':exec', ':one_exec', or ':many_exec'"
            )
        if q.kind in WRITE_KINDS and not is_mutating:
            raise DbToolError(
                f"{loc}: statement marked ':{q.kind}' is read-only; use ':one' or ':many'"
            )

        # Step 2: Execute inside rolled-back SAVEPOINT to obtain exact SQLite result columns
        # Disable FK & CHECK constraints transiently during dummy-value probe only!
        fk_prev = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.execute("PRAGMA ignore_check_constraints = ON;")
        conn.execute("SAVEPOINT _rf_query_check;")
        col_names: List[str] = []
        try:
            cur = conn.execute(q.sql, dummy_bindings)
            try:
                if cur.description:
                    col_names = [d[0] for d in cur.description]
                cur.fetchall()
            finally:
                cur.close()
        except sqlite3.Error as exc:
            raise DbToolError(
                f"{loc}: SQL runtime/schema check failed: {exc}\n  SQL: {q.sql}"
            ) from exc
        finally:
            conn.execute("ROLLBACK TO _rf_query_check;")
            conn.execute("RELEASE _rf_query_check;")
            conn.execute("PRAGMA ignore_check_constraints = OFF;")
            conn.execute(f"PRAGMA foreign_keys = {'ON' if fk_prev else 'OFF'};")

        # Validate returned columns against query kind
        if q.kind == "exec" and col_names:
            raise DbToolError(
                f"{loc}: ':exec' statement returns columns {col_names}; "
                f"use ':one_exec' or ':many_exec' for RETURNING statements"
            )
        if q.kind in ROW_RETURNING_KINDS and not col_names:
            raise DbToolError(
                f"{loc}: ':{q.kind}' query returned 0 columns (missing SELECT or RETURNING clause)"
            )

        seen_cols: Set[str] = set()
        for cname in col_names:
            if not ROC_IDENT_RE.match(cname):
                raise DbToolError(
                    f"{loc}: result column '{cname}' is not a valid snake_case Roc field name; "
                    f"add an explicit 'AS <field_name>' alias"
                )
            if cname in seen_cols:
                raise DbToolError(
                    f"{loc}: duplicate output column name '{cname}'; alias columns uniquely with AS"
                )
            seen_cols.add(cname)

        override_map = {c.name: c.type_name for c in q.columns}
        for cname in override_map:
            if cname not in seen_cols:
                raise DbToolError(
                    f"{loc}: '-- col: {cname}' does not match any returned column {col_names}"
                )

        ref_tables, left_joined, aliases = extract_referenced_tables(q.sql, known_tables)
        resolved_cols: List[QueryColumn] = []
        for cname in col_names:
            if cname in override_map:
                resolved_cols.append(QueryColumn(name=cname, type_name=override_map[cname], inferred=False))
            else:
                inferred_t = infer_column_type(cname, q.sql, schema_tables, ref_tables, left_joined, aliases)
                resolved_cols.append(QueryColumn(name=cname, type_name=inferred_t, inferred=True))

        checked.append(
            NamedQuery(
                name=q.name,
                kind=q.kind,
                sql=q.sql,
                source_file=q.source_file,
                line_no=q.line_no,
                docs=q.docs,
                params=q.params,
                columns=tuple(resolved_cols),
            )
        )

    return checked


def check_project(
    migrations_dir: Path,
    queries_path: Optional[Path] = None,
    ledger_path: Optional[Path] = None,
) -> Tuple[List[Migration], List[NamedQuery], Dict[str, Any], List[RocTypeDef]]:
    migrations = load_migrations(migrations_dir)
    if ledger_path is not None:
        ledger = verify_ledger_against_migrations(ledger_path, migrations)
    else:
        ledger = build_ledger(migrations)

    queries: List[NamedQuery] = []
    type_defs: List[RocTypeDef] = []
    if queries_path is not None:
        suite = parse_query_suite(queries_path)
        type_defs = list(suite.types)
        conn = sqlite3.connect(":memory:", isolation_level=None)
        try:
            ensure_internal_schema(conn, is_memory=True)
            apply_migrations(conn, migrations, verify_each_step=True)
            queries = check_queries_against_db(conn, suite.queries)
        finally:
            conn.close()

    return migrations, queries, ledger, type_defs


# ============================================================================
# Roc 0.1.0 Code Generator
# ============================================================================


def snake_to_pascal(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_") if part)


def roc_str_literal(s: str) -> str:
    escaped = (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
        .replace("${", "\\${")
    )
    return f'"{escaped}"'


def roc_param_type_str(ptype: str) -> str:
    spec = parse_typed_json_spec(ptype)
    if spec:
        wrapper, target = spec
        if wrapper == "Json":
            return target
        return f"[Null, Value({target})]"
    return ROC_PARAM_TYPE[ptype]


def roc_row_type_str(ctype: str) -> str:
    spec = parse_typed_json_spec(ctype)
    if spec:
        wrapper, target = spec
        if wrapper == "Json":
            return target
        return f"[Null, Value({target})]"
    return ROC_ROW_TYPE[ctype]


def roc_wire_row_type_str(ctype: str) -> str:
    spec = parse_typed_json_spec(ctype)
    if spec:
        wrapper, _target = spec
        return "Str" if wrapper == "Json" else "Db.NullStr"
    return ROC_ROW_TYPE[ctype]


def query_has_typed_json_columns(q: NamedQuery) -> bool:
    return any(parse_typed_json_spec(c.type_name) is not None for c in q.columns)


def roc_param_expr(pname: str, ptype: str) -> str:
    expr = f"params.{pname}"
    spec = parse_typed_json_spec(ptype)
    if spec:
        wrapper, _target = spec
        if wrapper == "Json":
            return f"Db.Param.Json(Encoding.Json.to_str({expr}))"
        return f"match {expr} {{\n                    Null => Db.Param.Null\n                    Value(v) => Db.Param.Json(Encoding.Json.to_str(v))\n                }}"
    if ptype == "I64":
        return f"Db.Param.Int({expr})"
    if ptype == "F64":
        return f"Db.Param.Real({expr})"
    if ptype == "Str":
        return f"Db.Param.Text({expr})"
    if ptype == "Json":
        return f"Db.Param.Json({expr})"
    if ptype == "Bool":
        return f"Db.Param.Bool({expr})"
    if ptype == "Blob":
        return f"Db.Param.Blob({expr}.blob_hex)"
    if ptype == "NullJson":
        return f"{expr}.to_json_param()"
    if ptype in ("NullI64", "NullF64", "NullStr", "NullBool", "NullBlob"):
        return f"{expr}.to_param()"
    raise DbToolError(f"Unsupported param type for Roc codegen: {ptype}")


def generate_roc_module(
    module_name: str,
    db_import: str,
    migrations: Sequence[Migration],
    queries: Sequence[NamedQuery],
    schema_sha256: str,
    type_defs: Sequence[RocTypeDef] = (),
) -> str:
    if not re.match(r"^[A-Z][A-Za-z0-9_]*$", module_name):
        raise DbToolError(f"Module name '{module_name}' must be PascalCase (e.g. TaskQueries)")

    lines: List[str] = [
        f"import {db_import}",
        "",
        "## Generated by tools/db.py — DO NOT EDIT BY HAND.",
        f"## Schema SHA-256: {schema_sha256}",
        f"## Migrations: {len(migrations)} | Checked queries: {len(queries)}",
        f"{module_name} :: [].{{",
    ]

    # 0. Declared Nested JSON / Tag-Union Domain Types
    if type_defs:
        for td in type_defs:
            lines.append(f"    {td.name} : {td.expr}")
            lines.append("")

    # 1. Embedded Migration Specifications (usable with Db.migrate!)
    lines.append("    migrations : List(Db.MigrationSpec)")
    if not migrations:
        lines.append("    migrations = []")
    else:
        lines.append("    migrations = [")
        for m in migrations:
            lines.append("        {")
            lines.append(f"            version: {m.version},")
            lines.append(f"            name: {roc_str_literal(m.name)},")
            lines.append(f"            checksum: {roc_str_literal(m.checksum)},")
            lines.append("            statements: [")
            for stmt in m.statements:
                lines.append(f"                {roc_str_literal(stmt)},")
            lines.append("            ],")
            lines.append("        },")
        lines.append("    ]")
    lines.append("")

    # 2. Checked Named Queries (Types, Pure Statement Builders, Pure Decoders, Effectful Runners)
    for q in queries:
        pascal = snake_to_pascal(q.name)
        sql_compact = " ".join(line.strip() for line in q.sql.splitlines() if line.strip())

        if q.docs:
            for d in q.docs:
                lines.append(f"    ## {d}")

        # Parameter type alias
        has_params = len(q.params) > 0
        if has_params:
            params_type = f"{pascal}Params"
            lines.append(f"    {params_type} : {{")
            for p in q.params:
                lines.append(f"        {p.name} : {roc_param_type_str(p.type_name)},")
            lines.append("    }")
            lines.append("")
        else:
            params_type = "()"

        # Row type alias (and WireRow + converter when typed JSON columns are present)
        row_type = f"{pascal}Row"
        has_typed_json = q.kind in ROW_RETURNING_KINDS and query_has_typed_json_columns(q)
        wire_row_type = f"{pascal}WireRow" if has_typed_json else row_type

        if q.kind in ROW_RETURNING_KINDS:
            lines.append(f"    {row_type} : {{")
            for c in q.columns:
                lines.append(f"        {c.name} : {roc_row_type_str(c.type_name)},")
            lines.append("    }")
            lines.append("")

            if has_typed_json:
                lines.append(f"    {wire_row_type} : {{")
                for c in q.columns:
                    lines.append(f"        {c.name} : {roc_wire_row_type_str(c.type_name)},")
                lines.append("    }")
                lines.append("")

                lines.append(f"    convert_{q.name}_row : {wire_row_type} -> Try({row_type}, Db.DbError)")
                lines.append(f"    convert_{q.name}_row = |wire| {{")
                for c in q.columns:
                    spec = parse_typed_json_spec(c.type_name)
                    if not spec:
                        continue
                    wrapper, target = spec
                    if wrapper == "Json":
                        lines.append(f"        parsed_{c.name} : Try({target}, [InvalidJson(Str)])")
                        lines.append(f"        parsed_{c.name} = Encoding.Json.parse(wire.{c.name})")
                        lines.append(f"        val_{c.name} =")
                        lines.append(f"            match parsed_{c.name} {{")
                        lines.append("                Ok(v) => v")
                        lines.append(f"                Err(InvalidJson(msg)) => return Err(DecodeError(\"column '{c.name}': ${{msg}}\"))")
                        lines.append("            }")
                    else:
                        lines.append(f"        val_{c.name} =")
                        lines.append(f"            match wire.{c.name} {{")
                        lines.append("                Null => Null")
                        lines.append("                Value(raw_col) => {")
                        lines.append(f"                    parsed_{c.name} : Try({target}, [InvalidJson(Str)])")
                        lines.append(f"                    parsed_{c.name} = Encoding.Json.parse(raw_col)")
                        lines.append(f"                    match parsed_{c.name} {{")
                        lines.append("                        Ok(v) => Value(v)")
                        lines.append(f"                        Err(InvalidJson(msg)) => return Err(DecodeError(\"column '{c.name}': ${{msg}}\"))")
                        lines.append("                    }")
                        lines.append("                }")
                        lines.append("            }")
                lines.append("        Ok({")
                for c in q.columns:
                    if parse_typed_json_spec(c.type_name):
                        lines.append(f"            {c.name}: val_{c.name},")
                    else:
                        lines.append(f"            {c.name}: wire.{c.name},")
                lines.append("        })")
                lines.append("    }")
                lines.append("")

        # Pure Db.Statement builder (usable standalone or inside Db.command!)
        lines.append(f"    stmt_{q.name} : {params_type} -> Db.Statement")
        if has_params:
            lines.append(f"    stmt_{q.name} = |params|")
            lines.append("        Db.stmt(")
            lines.append(f"            {roc_str_literal(sql_compact)},")
            lines.append("            [")
            for p in q.params:
                expr = roc_param_expr(p.name, p.type_name)
                lines.append(f"                ({roc_str_literal(p.name)}, {expr}),")
            lines.append("            ],")
            lines.append("        )")
        else:
            lines.append(f"    stmt_{q.name} = ||")
            lines.append(f"        Db.stmt({roc_str_literal(sql_compact)}, [])")
        lines.append("")

        # Pure concrete decoder + effectful runner
        if q.kind == "many":
            lines.append(f"    decode_{q.name}_result : Str -> Try(Db.QueryResult({row_type}), Db.DbError)")
            lines.append(f"    decode_{q.name}_result = |raw| {{")
            lines.append(f"        parsed : Try(Db.OkEnvelope(Db.QueryResult({wire_row_type})), [InvalidJson(Str)])")
            lines.append("        parsed = Encoding.Json.parse(raw)")
            lines.append("        match parsed {")
            if not has_typed_json:
                lines.append("            Ok(env) => Ok(env.ok)")
            else:
                lines.append("            Ok(env) => {")
                lines.append(f"                init : Try(List({row_type}), Db.DbError)")
                lines.append("                init = Ok([])")
                lines.append("                rows = env.ok.rows.fold(")
                lines.append("                    init,")
                lines.append("                    |acc, w|")
                lines.append("                        match acc {")
                lines.append("                            Err(e) => Err(e)")
                lines.append("                            Ok(list) =>")
                lines.append(f"                                match convert_{q.name}_row(w) {{")
                lines.append("                                    Ok(r) => Ok(list.append(r))")
                lines.append("                                    Err(e) => Err(e)")
                lines.append("                                }")
                lines.append("                        },")
                lines.append("                )?")
                lines.append("                Ok({ rows, row_count: env.ok.row_count, cursor: env.ok.cursor })")
                lines.append("            }")
            lines.append("            Err(InvalidJson(msg)) => Err(DecodeError(msg))")
            lines.append("        }")
            lines.append("    }")
            lines.append("")
            lines.append(f"    {q.name}! : {params_type} => Try(Db.QueryResult({row_type}), Db.DbError)")
            if has_params:
                lines.append(f"    {q.name}! = |params| Db.query_with!(stmt_{q.name}(params), decode_{q.name}_result)")
            else:
                lines.append(f"    {q.name}! = || Db.query_with!(stmt_{q.name}(), decode_{q.name}_result)")
            lines.append("")

        elif q.kind == "one":
            lines.append(f"    decode_{q.name}_result : Str -> Try(Db.OneResult({row_type}), Db.DbError)")
            lines.append(f"    decode_{q.name}_result = |raw| {{")
            lines.append("        probe = Db.decode_one_probe(raw)?")
            lines.append("        if !probe.found {")
            lines.append("            Ok({ row: NotFound, cursor: probe.cursor })")
            lines.append("        } else {")
            lines.append(f"            parsed : Try(Db.OkEnvelope({{ row : {wire_row_type}, cursor : Db.Cursor }}), [InvalidJson(Str)])")
            lines.append("            parsed = Encoding.Json.parse(raw)")
            lines.append("            match parsed {")
            if not has_typed_json:
                lines.append("                Ok(env) => Ok({ row: Found(env.ok.row), cursor: env.ok.cursor })")
            else:
                lines.append("                Ok(env) => {")
                lines.append(f"                    converted = convert_{q.name}_row(env.ok.row)?")
                lines.append("                    Ok({ row: Found(converted), cursor: env.ok.cursor })")
                lines.append("                }")
            lines.append("                Err(InvalidJson(msg)) => Err(DecodeError(msg))")
            lines.append("            }")
            lines.append("        }")
            lines.append("    }")
            lines.append("")
            lines.append(f"    {q.name}! : {params_type} => Try(Db.OneResult({row_type}), Db.DbError)")
            if has_params:
                lines.append(f"    {q.name}! = |params| Db.query_one_with!(stmt_{q.name}(params), decode_{q.name}_result)")
            else:
                lines.append(f"    {q.name}! = || Db.query_one_with!(stmt_{q.name}(), decode_{q.name}_result)")
            lines.append("")

        elif q.kind == "exec":
            lines.append(f"    {q.name}! : {params_type} => Try(Db.ExecResult, Db.DbError)")
            if has_params:
                lines.append(f"    {q.name}! = |params| Db.exec!(stmt_{q.name}(params))")
            else:
                lines.append(f"    {q.name}! = || Db.exec!(stmt_{q.name}())")
            lines.append("")

        elif q.kind == "many_exec":
            lines.append(f"    decode_{q.name}_result : Str -> Try(Db.ExecManyResult({row_type}), Db.DbError)")
            lines.append(f"    decode_{q.name}_result = |raw| {{")
            lines.append(f"        parsed : Try(Db.OkEnvelope(Db.ExecManyResult({wire_row_type})), [InvalidJson(Str)])")
            lines.append("        parsed = Encoding.Json.parse(raw)")
            lines.append("        match parsed {")
            if not has_typed_json:
                lines.append("            Ok(env) => Ok(env.ok)")
            else:
                lines.append("            Ok(env) => {")
                lines.append(f"                init : Try(List({row_type}), Db.DbError)")
                lines.append("                init = Ok([])")
                lines.append("                rows = env.ok.rows.fold(")
                lines.append("                    init,")
                lines.append("                    |acc, w|")
                lines.append("                        match acc {")
                lines.append("                            Err(e) => Err(e)")
                lines.append("                            Ok(list) =>")
                lines.append(f"                                match convert_{q.name}_row(w) {{")
                lines.append("                                    Ok(r) => Ok(list.append(r))")
                lines.append("                                    Err(e) => Err(e)")
                lines.append("                                }")
                lines.append("                        },")
                lines.append("                )?")
                lines.append("                Ok({")
                lines.append("                    changes: env.ok.changes,")
                lines.append("                    last_insert_rowid: env.ok.last_insert_rowid,")
                lines.append("                    rows,")
                lines.append("                    revision: env.ok.revision,")
                lines.append("                    epoch: env.ok.epoch,")
                lines.append("                    events: env.ok.events,")
                lines.append("                })")
                lines.append("            }")
            lines.append("            Err(InvalidJson(msg)) => Err(DecodeError(msg))")
            lines.append("        }")
            lines.append("    }")
            lines.append("")
            lines.append(f"    {q.name}! : {params_type} => Try(Db.ExecManyResult({row_type}), Db.DbError)")
            if has_params:
                lines.append(
                    f"    {q.name}! = |params| Db.exec_returning_with!(stmt_{q.name}(params), decode_{q.name}_result)"
                )
            else:
                lines.append(
                    f"    {q.name}! = || Db.exec_returning_with!(stmt_{q.name}(), decode_{q.name}_result)"
                )
            lines.append("")

        elif q.kind == "one_exec":
            lines.append(f"    decode_{q.name}_result : Str -> Try(Db.ExecOneResult({row_type}), Db.DbError)")
            lines.append(f"    decode_{q.name}_result = |raw| {{")
            lines.append(f"        parsed : Try(Db.OkEnvelope(Db.ExecManyResult({wire_row_type})), [InvalidJson(Str)])")
            lines.append("        parsed = Encoding.Json.parse(raw)")
            lines.append("        match parsed {")
            lines.append("            Ok(env) => {")
            lines.append("                row =")
            lines.append("                    match env.ok.rows.first() {")
            if not has_typed_json:
                lines.append("                        Ok(r) => Found(r)")
            else:
                lines.append("                        Ok(w) => Found(convert_" + q.name + "_row(w)?)")
            lines.append("                        Err(_) => NotFound")
            lines.append("                    }")
            lines.append("                Ok({")
            lines.append("                    changes: env.ok.changes,")
            lines.append("                    last_insert_rowid: env.ok.last_insert_rowid,")
            lines.append("                    row,")
            lines.append("                    revision: env.ok.revision,")
            lines.append("                    epoch: env.ok.epoch,")
            lines.append("                    events: env.ok.events,")
            lines.append("                })")
            lines.append("            }")
            lines.append("            Err(InvalidJson(msg)) => Err(DecodeError(msg))")
            lines.append("        }")
            lines.append("    }")
            lines.append("")
            lines.append(f"    {q.name}! : {params_type} => Try(Db.ExecOneResult({row_type}), Db.DbError)")
            if has_params:
                lines.append(
                    f"    {q.name}! = |params| Db.exec_returning_one_with!(stmt_{q.name}(params), decode_{q.name}_result)"
                )
            else:
                lines.append(
                    f"    {q.name}! = || Db.exec_returning_one_with!(stmt_{q.name}(), decode_{q.name}_result)"
                )
            lines.append("")

    while lines and lines[-1] == "":
        lines.pop()
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ============================================================================
# Upgrade Rehearsal & Deterministic Append-Only Transform Engine
# (Rehearsals never mutate source DBs!)
# ============================================================================


def count_user_table_rows(conn: sqlite3.Connection) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' "
        "AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rf_%' ORDER BY name;"
    ).fetchall()
    for (tname,) in rows:
        counts[tname] = int(conn.execute(f'SELECT COUNT(*) FROM "{tname}";').fetchone()[0])
    return counts


def _canonical_sql_cell(val: Any) -> Any:
    if val is None:
        return {"t": "null"}
    if isinstance(val, bool):
        return {"t": "int", "v": int(val)}
    if isinstance(val, int):
        return {"t": "int", "v": val}
    if isinstance(val, float):
        return {"t": "real", "v": repr(0.0 if val == 0.0 else val)}
    if isinstance(val, (bytes, bytearray, memoryview)):
        return {"t": "blob", "v": bytes(val).hex()}
    return {"t": "text", "v": str(val)}


def compute_db_content_sha256(conn: sqlite3.Connection) -> str:
    """
    Compute a deterministic SHA-256 digest over the user schema and every row
    in every user table (ordered deterministically), suitable for verifying
    idempotent & deterministic migration/transform replays.
    """
    schema = introspect_schema(conn)
    h = hashlib.sha256()
    h.update(b"rf-db-content-v1\x00")
    h.update(schema["schema_sha256"].encode("ascii"))
    h.update(b"\x00")

    for tname, tinfo in sorted(schema["tables"].items()):
        if tinfo["kind"] != "table":
            continue
        col_names = [c["name"] for c in tinfo["columns"]]
        h.update(f"TABLE:{tname}\x00".encode("utf-8"))
        quoted_cols = ", ".join(f'"{c}"' for c in col_names)
        rows = conn.execute(f'SELECT {quoted_cols} FROM "{tname}";').fetchall()
        encoded_rows = sorted(
            json.dumps([_canonical_sql_cell(cell) for cell in row], separators=(",", ":"))
            for row in rows
        )
        h.update(f"ROWS:{len(encoded_rows)}\x00".encode("ascii"))
        for rjson in encoded_rows:
            h.update(rjson.encode("utf-8"))
            h.update(b"\n")
    return h.hexdigest()


def snapshot_user_table_rows(conn: sqlite3.Connection) -> Dict[str, List[str]]:
    """Capture canonical encoded row lists per user table for append-only checks."""
    schema = introspect_schema(conn)
    snap: Dict[str, List[str]] = {}
    for tname, tinfo in sorted(schema["tables"].items()):
        if tinfo["kind"] != "table":
            continue
        col_names = [c["name"] for c in tinfo["columns"]]
        quoted_cols = ", ".join(f'"{c}"' for c in col_names)
        rows = conn.execute(f'SELECT {quoted_cols} FROM "{tname}";').fetchall()
        snap[tname] = sorted(
            json.dumps([_canonical_sql_cell(cell) for cell in row], separators=(",", ":"))
            for row in rows
        )
    return snap


def diff_schemas(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two introspect_schema() maps and classify whether the step is append-only."""
    bt = before.get("tables", {})
    at = after.get("tables", {})

    tables_added = sorted(k for k in at if k not in bt and at[k]["kind"] == "table")
    tables_removed = sorted(k for k in bt if k not in at and bt[k]["kind"] == "table")
    views_added = sorted(k for k in at if k not in bt and at[k]["kind"] == "view")
    views_removed = sorted(k for k in bt if k not in at and bt[k]["kind"] == "view")

    columns_added: List[str] = []
    columns_removed: List[str] = []
    indexes_added: List[str] = []
    indexes_removed: List[str] = []

    for name in sorted(set(bt.keys()) & set(at.keys())):
        bcols = {c["name"] for c in bt[name]["columns"]}
        acols = {c["name"] for c in at[name]["columns"]}
        for c in sorted(acols - bcols):
            columns_added.append(f"{name}.{c}")
        for c in sorted(bcols - acols):
            columns_removed.append(f"{name}.{c}")

        bidxs = {i["name"] for i in bt[name].get("indexes", [])}
        aidxs = {i["name"] for i in at[name].get("indexes", [])}
        for i in sorted(aidxs - bidxs):
            indexes_added.append(f"{name}.{i}")
        for i in sorted(bidxs - aidxs):
            indexes_removed.append(f"{name}.{i}")

    destructive_changes: List[str] = []
    for t in tables_removed:
        destructive_changes.append(f"dropped table '{t}'")
    for v in views_removed:
        destructive_changes.append(f"dropped view '{v}'")
    for c in columns_removed:
        destructive_changes.append(f"dropped column '{c}'")

    return {
        "tables_added": tables_added,
        "tables_removed": tables_removed,
        "views_added": views_added,
        "views_removed": views_removed,
        "columns_added": columns_added,
        "columns_removed": columns_removed,
        "indexes_added": indexes_added,
        "indexes_removed": indexes_removed,
        "destructive_changes": destructive_changes,
        "is_append_only": len(destructive_changes) == 0,
    }


def _copy_sqlite_online(src_path: Path, dst_path: Path) -> None:
    src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
    dst = sqlite3.connect(str(dst_path))
    try:
        src.backup(dst)
    finally:
        src.close()
        dst.close()


def rehearse_migrations(
    migrations_dir: Path,
    from_db: Optional[Path] = None,
    seed_sql_path: Optional[Path] = None,
    seed_at: int = 1,
    queries_path: Optional[Path] = None,
    ledger_path: Optional[Path] = None,
    strict_append_only: bool = False,
) -> Dict[str, Any]:
    migrations = load_migrations(migrations_dir)
    if not migrations:
        raise DbToolError(f"No migrations found in {migrations_dir}")

    expected_ledger = (
        verify_ledger_against_migrations(ledger_path, migrations)
        if ledger_path is not None
        else build_ledger(migrations)
    )
    parsed_queries = parse_named_queries(queries_path) if queries_path is not None else []

    report: Dict[str, Any] = {
        "ok": True,
        "migrations_total": len(migrations),
        "target_version": migrations[-1].version,
        "strict_append_only": strict_append_only,
        "schema_steps": [],
        "clean_rehearsal": {},
        "upgrade_rehearsal": None,
        "seeded_rehearsal": None,
    }

    with tempfile.TemporaryDirectory(prefix="roc_db_rehearse_") as td:
        tmp = Path(td)

        # 1. Clean rehearsal (step-by-step schema diff + append-only check + dual-run determinism)
        clean_path_1 = tmp / "clean_run1.db"
        clean_path_2 = tmp / "clean_run2.db"
        step_diffs: List[Dict[str, Any]] = []

        conn = sqlite3.connect(str(clean_path_1), isolation_level=None)
        try:
            ensure_internal_schema(conn)
            prev_schema = introspect_schema(conn)
            for mig in migrations:
                apply_migrations(conn, [mig], verify_each_step=True)
                next_schema = introspect_schema(conn)
                diff = diff_schemas(prev_schema, next_schema)
                step_entry = {
                    "version": mig.version,
                    "name": mig.name,
                    **diff,
                }
                if strict_append_only and not diff["is_append_only"]:
                    raise DbToolError(
                        f"Strict append-only rehearsal violation in migration {mig.filename}: "
                        f"{'; '.join(diff['destructive_changes'])}"
                    )
                step_diffs.append(step_entry)
                prev_schema = next_schema

            r2 = apply_migrations(conn, migrations, verify_each_step=True)
            if r2["applied"]:
                raise DbToolError(f"Rehearsal idempotency failure: second pass applied {r2['applied']}")
            schema = introspect_schema(conn)
            if schema["schema_sha256"] != expected_ledger["schema_sha256"]:
                raise DbToolError("Clean rehearsal schema_sha256 diverged from expected ledger")
            checked_q = check_queries_against_db(conn, parsed_queries) if parsed_queries else []
            clean_hash_1 = compute_db_content_sha256(conn)
        finally:
            conn.close()

        conn2 = sqlite3.connect(str(clean_path_2), isolation_level=None)
        try:
            ensure_internal_schema(conn2)
            apply_migrations(conn2, migrations, verify_each_step=True)
            clean_hash_2 = compute_db_content_sha256(conn2)
        finally:
            conn2.close()

        if clean_hash_1 != clean_hash_2:
            raise DbToolError(
                f"Non-deterministic clean migration rehearsal detected: {clean_hash_1} != {clean_hash_2}"
            )

        report["schema_steps"] = step_diffs
        report["clean_rehearsal"] = {
            "applied": [m.version for m in migrations],
            "replay_noop": True,
            "deterministic": True,
            "all_append_only": all(s["is_append_only"] for s in step_diffs),
            "schema_version": migrations[-1].version,
            "schema_sha256": expected_ledger["schema_sha256"],
            "content_sha256": clean_hash_1,
            "queries_checked": len(checked_q),
        }

        # 2. Existing DB upgrade rehearsal (two independent copies to verify determinism!)
        if from_db is not None:
            if not from_db.exists():
                raise DbToolError(f"Source database for rehearsal does not exist: {from_db}")
            copy_1 = tmp / "upgrade_copy_1.db"
            copy_2 = tmp / "upgrade_copy_2.db"
            _copy_sqlite_online(from_db, copy_1)
            _copy_sqlite_online(from_db, copy_2)

            conn = sqlite3.connect(str(copy_1), isolation_level=None)
            try:
                ensure_internal_schema(conn)
                before_ver = int(
                    conn.execute("SELECT value FROM _rf_meta WHERE key = 'schema_version';").fetchone()[0]
                )
                before_counts = count_user_table_rows(conn)
                check_db_integrity(conn, "rehearsal source snapshot before upgrade")

                up = apply_migrations(conn, migrations, verify_each_step=True)
                replay = apply_migrations(conn, migrations, verify_each_step=True)
                if replay["applied"]:
                    raise DbToolError("Upgrade rehearsal idempotency check failed")
                after_counts = count_user_table_rows(conn)
                if strict_append_only:
                    for tname, bcnt in before_counts.items():
                        if after_counts.get(tname, 0) < bcnt:
                            raise DbToolError(
                                f"Strict append-only upgrade violation: table '{tname}' row count "
                                f"dropped from {bcnt} to {after_counts.get(tname, 0)}"
                            )
                schema = introspect_schema(conn)
                if schema["schema_sha256"] != expected_ledger["schema_sha256"]:
                    raise DbToolError(
                        "Upgraded DB schema_sha256 differs from clean migration schema_sha256 "
                        f"(upgraded={schema['schema_sha256']}, clean={expected_ledger['schema_sha256']})"
                    )
                if parsed_queries:
                    check_queries_against_db(conn, parsed_queries)
                up_hash_1 = compute_db_content_sha256(conn)
            finally:
                conn.close()

            conn2 = sqlite3.connect(str(copy_2), isolation_level=None)
            try:
                ensure_internal_schema(conn2)
                apply_migrations(conn2, migrations, verify_each_step=True)
                up_hash_2 = compute_db_content_sha256(conn2)
            finally:
                conn2.close()

            if up_hash_1 != up_hash_2:
                raise DbToolError(
                    f"Non-deterministic upgrade rehearsal detected: {up_hash_1} != {up_hash_2}"
                )

            report["upgrade_rehearsal"] = {
                "source_db": str(from_db),
                "from_version": before_ver,
                "to_version": up["schema_version"],
                "applied": up["applied"],
                "already_applied": up["already_applied"],
                "replay_noop": True,
                "deterministic": True,
                "content_sha256": up_hash_1,
                "row_counts_before": before_counts,
                "row_counts_after": after_counts,
                "schema_matches_clean": True,
            }

        # 3. Seeded intermediate-version upgrade rehearsal (dual-run determinism check)
        if seed_sql_path is not None:
            if not seed_sql_path.exists():
                raise DbToolError(f"Seed SQL file does not exist: {seed_sql_path}")
            seed_stmts = split_sql_statements(normalize_sql_text(seed_sql_path.read_text(encoding="utf-8")))

            def run_seeded_once(path: Path) -> Tuple[Dict[str, Any], str]:
                c = sqlite3.connect(str(path), isolation_level=None)
                try:
                    ensure_internal_schema(c)
                    r_pre = apply_migrations(c, migrations, target_version=seed_at, verify_each_step=True)
                    c.execute("BEGIN IMMEDIATE;")
                    try:
                        for s in seed_stmts:
                            c.execute(s)
                        c.execute("COMMIT;")
                    except Exception:
                        c.execute("ROLLBACK;")
                        raise
                    check_db_integrity(c, f"after applying seed SQL at v{seed_at}")
                    b_counts = count_user_table_rows(c)
                    r_post = apply_migrations(c, migrations, verify_each_step=True)
                    a_counts = count_user_table_rows(c)
                    if strict_append_only:
                        for tname, bcnt in b_counts.items():
                            if a_counts.get(tname, 0) < bcnt:
                                raise DbToolError(
                                    f"Strict append-only seeded upgrade violation: table '{tname}' "
                                    f"dropped from {bcnt} to {a_counts.get(tname, 0)}"
                                )
                    if parsed_queries:
                        check_queries_against_db(c, parsed_queries)
                    chash = compute_db_content_sha256(c)
                    return (
                        {
                            "seed_file": str(seed_sql_path),
                            "seed_at_version": r_pre["schema_version"],
                            "upgraded_to_version": r_post["schema_version"],
                            "applied_after_seed": r_post["applied"],
                            "row_counts_before": b_counts,
                            "row_counts_after": a_counts,
                        },
                        chash,
                    )
                finally:
                    c.close()

            s_info_1, s_hash_1 = run_seeded_once(tmp / "seeded_1.db")
            _s_info_2, s_hash_2 = run_seeded_once(tmp / "seeded_2.db")
            if s_hash_1 != s_hash_2:
                raise DbToolError(
                    f"Non-deterministic seeded upgrade rehearsal detected: {s_hash_1} != {s_hash_2}"
                )
            report["seeded_rehearsal"] = {
                **s_info_1,
                "deterministic": True,
                "content_sha256": s_hash_1,
            }

    return report


def _run_transform_sql(conn: sqlite3.Connection, stmts: Sequence[str]) -> int:
    conn.execute("BEGIN IMMEDIATE;")
    total_changes = 0
    try:
        for idx, stmt in enumerate(stmts, start=1):
            before = conn.total_changes
            try:
                conn.execute(stmt)
            except sqlite3.Error as exc:
                raise DbToolError(f"Transform failed at statement #{idx}: {exc}") from exc
            total_changes += conn.total_changes - before
        check_db_integrity(conn, "inside transform before commit")
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise
    return total_changes


def rehearse_and_apply_transform(
    db_path: Path,
    sql_path: Path,
    rehearse: bool = True,
    dry_run: bool = False,
    strict_append_only: bool = True,
) -> Dict[str, Any]:
    """
    Execute (and optionally rehearse on an isolated online backup copy) a
    deterministic, idempotent, append-only SQL data/projection transform.

    When rehearse=True:
      1. Runs the transform on two separate isolated copies (determinism check).
      2. Re-runs the transform a second time on copy #1 (idempotency check:
         content_sha256 must be identical and 0 additional changes).
      3. When strict_append_only=True, verifies every pre-existing row in every
         user table is preserved (monotonic superset of rows).
    """
    if not db_path.exists():
        raise DbToolError(f"Database does not exist: {db_path}")
    if not sql_path.exists():
        raise DbToolError(f"Transform SQL file does not exist: {sql_path}")

    raw_sql = normalize_sql_text(sql_path.read_text(encoding="utf-8"))
    if not raw_sql:
        raise DbToolError(f"Transform SQL file is empty: {sql_path}")
    stmts = split_sql_statements(raw_sql)
    if not stmts:
        raise DbToolError(f"Transform SQL file has no executable statements: {sql_path}")
    transform_sha256 = compute_sha256_str(raw_sql)

    rehearsal_report: Optional[Dict[str, Any]] = None
    if rehearse or dry_run:
        with tempfile.TemporaryDirectory(prefix="roc_db_transform_") as td:
            tmp = Path(td)
            c1_path = tmp / "run1.db"
            c2_path = tmp / "run2.db"
            _copy_sqlite_online(db_path, c1_path)
            _copy_sqlite_online(db_path, c2_path)

            c1 = sqlite3.connect(str(c1_path), isolation_level=None)
            try:
                ensure_internal_schema(c1)
                before_hash = compute_db_content_sha256(c1)
                before_snap = snapshot_user_table_rows(c1)
                before_counts = {k: len(v) for k, v in before_snap.items()}

                ch1 = _run_transform_sql(c1, stmts)
                after_hash_1 = compute_db_content_sha256(c1)
                after_snap_1 = snapshot_user_table_rows(c1)
                after_counts = {k: len(v) for k, v in after_snap_1.items()}

                if strict_append_only:
                    for tname, old_rows in before_snap.items():
                        new_rows = after_snap_1.get(tname)
                        if new_rows is None:
                            raise DbToolError(
                                f"Strict append-only transform violation: table '{tname}' disappeared"
                            )
                        # Verify multiset inclusion (every pre-existing row still exists verbatim)
                        remaining: Dict[str, int] = {}
                        for r in new_rows:
                            remaining[r] = remaining.get(r, 0) + 1
                        for r in old_rows:
                            if remaining.get(r, 0) <= 0:
                                raise DbToolError(
                                    f"Strict append-only transform violation: pre-existing row in '{tname}' "
                                    f"was modified or deleted"
                                )
                            remaining[r] -= 1

                # Second pass on c1 must be strictly idempotent!
                ch2 = _run_transform_sql(c1, stmts)
                after_hash_replay = compute_db_content_sha256(c1)
                if after_hash_replay != after_hash_1:
                    raise DbToolError(
                        f"Transform is not idempotent: content hash changed on second pass "
                        f"({after_hash_1} -> {after_hash_replay})"
                    )
            finally:
                c1.close()

            c2 = sqlite3.connect(str(c2_path), isolation_level=None)
            try:
                ensure_internal_schema(c2)
                _run_transform_sql(c2, stmts)
                after_hash_2 = compute_db_content_sha256(c2)
            finally:
                c2.close()

            if after_hash_1 != after_hash_2:
                raise DbToolError(
                    f"Transform is not deterministic across independent runs: {after_hash_1} != {after_hash_2}"
                )

            rehearsal_report = {
                "before_content_sha256": before_hash,
                "after_content_sha256": after_hash_1,
                "changes_first_pass": ch1,
                "changes_second_pass": ch2,
                "idempotent": True,
                "deterministic": True,
                "append_only_verified": strict_append_only,
                "row_counts_before": before_counts,
                "row_counts_after": after_counts,
            }

    applied = False
    live_changes = 0
    live_hash = rehearsal_report["after_content_sha256"] if rehearsal_report else ""
    if not dry_run:
        conn = sqlite3.connect(str(db_path), isolation_level=None)
        try:
            ensure_internal_schema(conn)
            live_changes = _run_transform_sql(conn, stmts)
            live_hash = compute_db_content_sha256(conn)
            applied = True
        finally:
            conn.close()

    return {
        "ok": True,
        "db": str(db_path),
        "sql": str(sql_path),
        "transform_sha256": transform_sha256,
        "applied": applied,
        "dry_run": dry_run,
        "changes": live_changes,
        "content_sha256": live_hash,
        "rehearsal": rehearsal_report,
    }


# ============================================================================
# Backup / Restore / Status Helpers
# ============================================================================


def backup_db(db_path: Path, out_path: Path, verify: bool = True) -> Dict[str, Any]:
    if not db_path.exists():
        raise DbToolError(f"Database does not exist: {db_path}")
    if db_path.resolve() == out_path.resolve():
        raise DbToolError("Backup output path must differ from source database path")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f"{out_path.name}.tmp.{os.getpid()}")
    if tmp_path.exists():
        tmp_path.unlink()

    src = sqlite3.connect(str(db_path))
    dst = sqlite3.connect(str(tmp_path))
    try:
        src.backup(dst)
        dst.execute("PRAGMA journal_mode = DELETE;")
        epoch_row = dst.execute("SELECT value FROM _rf_meta WHERE key = 'db_epoch';").fetchone()
        rev_row = dst.execute("SELECT value FROM _rf_meta WHERE key = 'head_revision';").fetchone()
        ver_row = dst.execute("SELECT value FROM _rf_meta WHERE key = 'schema_version';").fetchone()
    except sqlite3.Error:
        epoch_row = rev_row = ver_row = None
    finally:
        src.close()
        dst.close()

    if verify:
        chk = sqlite3.connect(f"file:{tmp_path}?mode=ro", uri=True)
        try:
            check_db_integrity(chk, f"backup '{out_path}'")
        except Exception:
            chk.close()
            tmp_path.unlink(missing_ok=True)
            raise
        chk.close()

    os.replace(tmp_path, out_path)
    raw_bytes = out_path.read_bytes()
    return {
        "path": str(out_path),
        "bytes": len(raw_bytes),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "epoch": epoch_row[0] if epoch_row else "",
        "head_revision": int(rev_row[0]) if rev_row else 0,
        "schema_version": int(ver_row[0]) if ver_row else 0,
        "verified": verify,
    }


def restore_db(
    db_path: Path,
    src_path: Path,
    verify: bool = True,
    rotate_epoch: bool = True,
    expected_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    if not src_path.exists():
        raise DbToolError(f"Backup file does not exist: {src_path}")
    if db_path.exists() and db_path.resolve() == src_path.resolve():
        raise DbToolError("Restore source path must differ from destination database path")

    if expected_sha256:
        actual_sha = hashlib.sha256(src_path.read_bytes()).hexdigest()
        if actual_sha != expected_sha256:
            raise DbToolError(
                f"Restore checksum mismatch: expected {expected_sha256}, got {actual_sha}"
            )

    if verify:
        chk = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
        try:
            check_db_integrity(chk, f"restore source '{src_path}'")
        finally:
            chk.close()

    db_path.parent.mkdir(parents=True, exist_ok=True)
    prev_epoch = ""
    if db_path.exists():
        c = sqlite3.connect(str(db_path))
        try:
            row = c.execute("SELECT value FROM _rf_meta WHERE key = 'db_epoch';").fetchone()
            if row:
                prev_epoch = row[0]
        except sqlite3.Error:
            pass
        finally:
            c.close()

    src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
    dst = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        src.backup(dst)
        ensure_internal_schema(dst)
        if rotate_epoch:
            new_epoch = secrets.token_hex(16)
            with dst:
                dst.execute(
                    "INSERT INTO _rf_meta (key, value) VALUES ('db_epoch', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                    (new_epoch,),
                )
        cur_epoch = dst.execute("SELECT value FROM _rf_meta WHERE key = 'db_epoch';").fetchone()[0]
        head_rev = int(dst.execute("SELECT value FROM _rf_meta WHERE key = 'head_revision';").fetchone()[0])
        schema_ver = int(dst.execute("SELECT value FROM _rf_meta WHERE key = 'schema_version';").fetchone()[0])
    finally:
        src.close()
        dst.close()

    return {
        "restored_from": str(src_path),
        "previous_epoch": prev_epoch,
        "epoch": cur_epoch,
        "head_revision": head_rev,
        "schema_version": schema_ver,
        "verified": verify,
    }


def db_status(db_path: Path, migrations_dir: Optional[Path] = None) -> Dict[str, Any]:
    if not db_path.exists():
        raise DbToolError(f"Database does not exist: {db_path}")
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        ensure_internal_schema(conn)
        meta = dict(conn.execute("SELECT key, value FROM _rf_meta;").fetchall())
        applied_rows = conn.execute(
            "SELECT version, name, checksum, applied_at FROM _rf_migrations ORDER BY version ASC;"
        ).fetchall()
        event_count = int(conn.execute("SELECT COUNT(*) FROM _rf_events;").fetchone()[0])
        idem_count = int(conn.execute("SELECT COUNT(*) FROM _rf_idempotency;").fetchone()[0])
    finally:
        conn.close()

    applied_map = {r[0]: {"version": r[0], "name": r[1], "checksum": r[2], "applied_at": r[3]} for r in applied_rows}
    pending: List[int] = []
    drift: List[str] = []
    if migrations_dir is not None:
        migs = load_migrations(migrations_dir)
        for m in migs:
            if m.version not in applied_map:
                pending.append(m.version)
            elif applied_map[m.version]["checksum"] != m.checksum:
                drift.append(
                    f"version {m.version} ({m.name}): db={applied_map[m.version]['checksum']} file={m.checksum}"
                )

    return {
        "path": str(db_path),
        "epoch": meta.get("db_epoch", ""),
        "schema_version": int(meta.get("schema_version", "0")),
        "head_revision": int(meta.get("head_revision", "0")),
        "min_available_revision": int(meta.get("min_retained_revision", "1")),
        "event_count": event_count,
        "idempotency_count": idem_count,
        "applied_migrations": list(applied_map.values()),
        "pending_versions": pending,
        "checksum_drift": drift,
    }


# ============================================================================
# CLI Entrypoint
# ============================================================================


def emit_output(data: Dict[str, Any], as_json: bool, summary: str) -> None:
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        print(summary)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="db.py",
        description="SQLite migrations, ledger, upgrade rehearsal, and Roc 0.1.0 typed SQL codegen.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # check
    p_chk = sub.add_parser("check", help="Check migrations, optional ledger, and annotated SQL queries.")
    p_chk.add_argument("--migrations", required=True, type=Path)
    p_chk.add_argument("--queries", type=Path, default=None)
    p_chk.add_argument("--ledger", type=Path, default=None)
    p_chk.add_argument("--json", action="store_true")

    # generate
    p_gen = sub.add_parser("generate", help="Check SQL and generate a typed Roc 0.1.0 module.")
    p_gen.add_argument("--migrations", required=True, type=Path)
    p_gen.add_argument("--queries", required=True, type=Path)
    p_gen.add_argument("--out", required=True, type=Path)
    p_gen.add_argument("--module", default=None, help="Roc module name (default: stem of --out)")
    p_gen.add_argument("--db-import", default="pf.Db", help="Import path for Db module (default: pf.Db)")
    p_gen.add_argument("--ledger", type=Path, default=None)
    p_gen.add_argument("--json", action="store_true")

    # ledger
    p_led = sub.add_parser("ledger", help="Write or verify the schema migration ledger JSON.")
    p_led.add_argument("--migrations", required=True, type=Path)
    p_led.add_argument("--file", required=True, type=Path)
    p_led.add_argument("--write", action="store_true", help="Write/update ledger file")
    p_led.add_argument(
        "--allow-rewrite",
        action="store_true",
        help="Allow rewriting checksums of previously recorded migrations (dev only)",
    )
    p_led.add_argument("--json", action="store_true")

    # rehearse
    p_reh = sub.add_parser("rehearse", help="Rehearse clean and/or existing-DB upgrades safely in temp copies.")
    p_reh.add_argument("--migrations", required=True, type=Path)
    p_reh.add_argument("--from-db", type=Path, default=None)
    p_reh.add_argument("--seed", type=Path, default=None)
    p_reh.add_argument("--seed-at", type=int, default=1)
    p_reh.add_argument("--queries", type=Path, default=None)
    p_reh.add_argument("--ledger", type=Path, default=None)
    p_reh.add_argument(
        "--strict-append-only",
        action="store_true",
        help="Reject destructive DDL (dropped tables/views/columns) and row count decreases",
    )
    p_reh.add_argument("--json", action="store_true")

    # transform
    p_tr = sub.add_parser(
        "transform",
        help="Rehearse and apply a deterministic, idempotent, append-only SQL data transform.",
    )
    p_tr.add_argument("--db", required=True, type=Path)
    p_tr.add_argument("--sql", required=True, type=Path)
    p_tr.add_argument("--dry-run", action="store_true", help="Rehearse only without modifying --db")
    p_tr.add_argument("--no-rehearse", action="store_true", help="Skip pre-flight rehearsal")
    p_tr.add_argument(
        "--allow-mutations",
        action="store_true",
        help="Allow updates/deletes to existing rows (disables strict append-only check)",
    )
    p_tr.add_argument("--json", action="store_true")

    # migrate
    p_mig = sub.add_parser("migrate", help="Apply pending migrations to a SQLite database.")
    p_mig.add_argument("--db", required=True, type=Path)
    p_mig.add_argument("--migrations", required=True, type=Path)
    p_mig.add_argument("--target", type=int, default=None)
    p_mig.add_argument("--json", action="store_true")

    # status
    p_st = sub.add_parser("status", help="Inspect migration & revision status of a database.")
    p_st.add_argument("--db", required=True, type=Path)
    p_st.add_argument("--migrations", type=Path, default=None)
    p_st.add_argument("--json", action="store_true")

    # backup
    p_bk = sub.add_parser("backup", help="Create a verified online SQLite backup.")
    p_bk.add_argument("--db", required=True, type=Path)
    p_bk.add_argument("--out", required=True, type=Path)
    p_bk.add_argument("--no-verify", action="store_true")
    p_bk.add_argument("--json", action="store_true")

    # restore
    p_rs = sub.add_parser("restore", help="Restore a SQLite database from a verified backup.")
    p_rs.add_argument("--db", required=True, type=Path)
    p_rs.add_argument("--from", dest="src", required=True, type=Path)
    p_rs.add_argument("--expected-sha256", default=None)
    p_rs.add_argument("--no-verify", action="store_true")
    p_rs.add_argument("--keep-epoch", action="store_true")
    p_rs.add_argument("--json", action="store_true")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "check":
            migrations, queries, ledger, type_defs = check_project(
                args.migrations, args.queries, args.ledger
            )
            payload = {
                "ok": True,
                "migrations": [dataclasses.asdict(m) for m in migrations],
                "schema_version": ledger["schema_version"],
                "schema_sha256": ledger["schema_sha256"],
                "types": [dataclasses.asdict(t) for t in type_defs],
                "queries": [
                    {
                        "name": q.name,
                        "kind": q.kind,
                        "params": [dataclasses.asdict(p) for p in q.params],
                        "columns": [dataclasses.asdict(c) for c in q.columns],
                    }
                    for q in queries
                ],
            }
            for m in payload["migrations"]:
                m["path"] = str(m["path"])
            emit_output(
                payload,
                args.json,
                f"OK: {len(migrations)} migration(s) (v{ledger['schema_version']}, "
                f"schema={ledger['schema_sha256'][:12]}), {len(type_defs)} type(s), {len(queries)} checked query/queries.",
            )
            return 0

        if args.command == "generate":
            migrations, queries, ledger, type_defs = check_project(
                args.migrations, args.queries, args.ledger
            )
            module_name = args.module or args.out.stem
            roc_src = generate_roc_module(
                module_name=module_name,
                db_import=args.db_import,
                migrations=migrations,
                queries=queries,
                schema_sha256=ledger["schema_sha256"],
                type_defs=type_defs,
            )
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(roc_src, encoding="utf-8")
            payload = {
                "ok": True,
                "out": str(args.out),
                "module": module_name,
                "db_import": args.db_import,
                "migrations": len(migrations),
                "types": len(type_defs),
                "queries": len(queries),
                "schema_sha256": ledger["schema_sha256"],
            }
            emit_output(
                payload,
                args.json,
                f"Generated {args.out} (module {module_name}, {len(migrations)} migration(s), "
                f"{len(type_defs)} type(s), {len(queries)} query/queries).",
            )
            return 0

        if args.command == "ledger":
            migrations = load_migrations(args.migrations)
            if args.write:
                current = build_ledger(migrations)
                if args.file.exists() and not args.allow_rewrite:
                    existing = json.loads(args.file.read_text(encoding="utf-8"))
                    cur_by_ver = {m["version"]: m for m in current["migrations"]}
                    for old in existing.get("migrations", []):
                        ver = old["version"]
                        if ver not in cur_by_ver:
                            raise DbToolError(
                                f"Refusing to remove recorded migration version {ver} ({old['filename']}) "
                                f"from ledger; pass --allow-rewrite only in local dev"
                            )
                        if cur_by_ver[ver]["checksum"] != old["checksum"]:
                            raise DbToolError(
                                f"Refusing to alter checksum of recorded migration version {ver} "
                                f"({old['filename']}); pass --allow-rewrite only in local dev"
                            )
                args.file.parent.mkdir(parents=True, exist_ok=True)
                args.file.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                emit_output(
                    current,
                    args.json,
                    f"Wrote ledger {args.file} (v{current['schema_version']}, "
                    f"{len(migrations)} migration(s), schema={current['schema_sha256'][:12]}).",
                )
            else:
                verified = verify_ledger_against_migrations(args.file, migrations)
                emit_output(
                    verified,
                    args.json,
                    f"Ledger OK: {args.file} matches {len(migrations)} migration(s) "
                    f"(schema={verified['schema_sha256'][:12]}).",
                )
            return 0

        if args.command == "rehearse":
            report = rehearse_migrations(
                migrations_dir=args.migrations,
                from_db=args.from_db,
                seed_sql_path=args.seed,
                seed_at=args.seed_at,
                queries_path=args.queries,
                ledger_path=args.ledger,
                strict_append_only=args.strict_append_only,
            )
            emit_output(
                report,
                args.json,
                f"Rehearsal OK: clean v0->v{report['target_version']} verified (deterministic)"
                + (
                    f"; upgrade v{report['upgrade_rehearsal']['from_version']}->v{report['upgrade_rehearsal']['to_version']} verified"
                    if report["upgrade_rehearsal"]
                    else ""
                )
                + (
                    f"; seeded v{report['seeded_rehearsal']['seed_at_version']}->v{report['seeded_rehearsal']['upgraded_to_version']} verified"
                    if report["seeded_rehearsal"]
                    else ""
                )
                + ".",
            )
            return 0

        if args.command == "transform":
            report = rehearse_and_apply_transform(
                db_path=args.db,
                sql_path=args.sql,
                rehearse=not args.no_rehearse,
                dry_run=args.dry_run,
                strict_append_only=not args.allow_mutations,
            )
            emit_output(
                report,
                args.json,
                f"Transform {'rehearsed (dry-run)' if report['dry_run'] else 'applied'}: "
                f"changes={report['changes']}, content_sha256={report['content_sha256'][:12]}.",
            )
            return 0

        if args.command == "migrate":
            migrations = load_migrations(args.migrations)
            args.db.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(args.db), isolation_level=None)
            try:
                ensure_internal_schema(conn)
                res = apply_migrations(conn, migrations, target_version=args.target, verify_each_step=True)
            finally:
                conn.close()
            emit_output(
                res,
                args.json,
                f"Migrated {args.db}: applied={res['applied']}, already_applied={res['already_applied']}, "
                f"schema_version=v{res['schema_version']}.",
            )
            return 0

        if args.command == "status":
            st = db_status(args.db, args.migrations)
            emit_output(
                st,
                args.json,
                f"DB {st['path']}: schema=v{st['schema_version']}, head_revision={st['head_revision']}, "
                f"epoch={st['epoch'][:12]}, pending={st['pending_versions']}, drift={len(st['checksum_drift'])}.",
            )
            return 0 if not st["checksum_drift"] else 2

        if args.command == "backup":
            res = backup_db(args.db, args.out, verify=not args.no_verify)
            emit_output(
                res,
                args.json,
                f"Backup OK: {res['path']} ({res['bytes']} bytes, sha256={res['sha256'][:12]}, v{res['schema_version']}).",
            )
            return 0

        if args.command == "restore":
            res = restore_db(
                args.db,
                args.src,
                verify=not args.no_verify,
                rotate_epoch=not args.keep_epoch,
                expected_sha256=args.expected_sha256,
            )
            emit_output(
                res,
                args.json,
                f"Restore OK: {args.db} restored from {res['restored_from']} "
                f"(epoch={res['epoch'][:12]}, v{res['schema_version']}, rev={res['head_revision']}).",
            )
            return 0

        raise DbToolError(f"Unknown command: {args.command}")
    except DbToolError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
