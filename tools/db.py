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
QUERY_NAME_RE = re.compile(r"^--\s*name:\s*([a-z][a-z0-9_]*)\s+:([a-z_]+)(?:\(([^)]*)\))?\s*$")
PARAM_ANNOT_RE = re.compile(r"^--\s*param:\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+([A-Za-z0-9_]+(?:\([A-Z][A-Za-z0-9_]*\))?)\s*$")
COL_ANNOT_RE = re.compile(r"^--\s*col:\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+([A-Za-z0-9_]+(?:\([A-Z][A-Za-z0-9_]*\))?)\s*$")
ROW_ANNOT_RE = re.compile(r"^--\s*row:\s*([A-Za-z0-9_]+\([A-Z][A-Za-z0-9_]*\))\s*$")
TYPE_ANNOT_RE = re.compile(r"^--\s*type:\s*([A-Z][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
UNION_HEADER_RE = re.compile(
    r"^--\s*union:\s*([A-Z][A-Za-z0-9_]*)(?:\s+on\s+([A-Za-z_][A-Za-z0-9_]*))?\s+by\s+([a-z][a-z0-9_]*)\s*$"
)
UNION_VARIANT_RE = re.compile(
    r'^--\s*\|\s*([A-Z][A-Za-z0-9_]*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*(?:(\(\))|\{(.*)\})?\s*$'
)
TYPED_JSON_RE = re.compile(r"^(Json|NullJson)\(([A-Z][A-Za-z0-9_]*)\)$")
TYPED_UNION_RE = re.compile(r"^(Union|NullUnion)\(([A-Z][A-Za-z0-9_]*)\)$")
DOC_ANNOT_RE = re.compile(r"^--\s*doc:\s*(.*)$")

VALID_QUERY_KINDS = {"one", "many", "exec", "one_exec", "many_exec"}
READ_KINDS = {"one", "many"}
WRITE_KINDS = {"exec", "one_exec", "many_exec"}
ROW_RETURNING_KINDS = {"one", "many", "one_exec", "many_exec"}
CAPPABLE_KINDS = {"many", "many_exec"}
MAX_QUERY_ROW_CAP = 1_000_000

ROC_KEYWORDS = {
    "and",
    "app",
    "as",
    "break",
    "crash",
    "dbg",
    "else",
    "expect",
    "exposes",
    "exposing",
    "for",
    "hosted",
    "if",
    "import",
    "in",
    "interface",
    "is",
    "match",
    "module",
    "or",
    "package",
    "packages",
    "platform",
    "provides",
    "requires",
    "return",
    "targets",
    "then",
    "try",
    "var",
    "when",
    "where",
    "while",
}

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
class UnionVariantField:
    field_name: str
    column_name: str
    type_name: str


@dataclass(frozen=True)
class UnionVariant:
    tag_name: str
    tag_value: str
    fields: Tuple[UnionVariantField, ...]
    line_no: int


@dataclass(frozen=True)
class TableUnionDef:
    name: str
    table_name: Optional[str]
    discriminator_col: str
    variants: Tuple[UnionVariant, ...]
    source_file: str
    line_no: int

    def payload_columns(self) -> Tuple[str, ...]:
        cols: List[str] = []
        seen: Set[str] = set()
        for v in self.variants:
            for f in v.fields:
                if f.column_name not in seen:
                    seen.add(f.column_name)
                    cols.append(f.column_name)
        return tuple(cols)

    def all_columns(self) -> Tuple[str, ...]:
        return (self.discriminator_col,) + self.payload_columns()

    def column_wire_types(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for v in self.variants:
            for f in v.fields:
                out[f.column_name] = union_col_wire_type(f.type_name)
        return out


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
class QueryUnionColumn:
    field_name: str
    wrapper: str
    union_name: str
    col_mapping: Tuple[Tuple[str, str], ...] = ()
    is_row_union: bool = False


@dataclass(frozen=True)
class QueryUnionParamBinding:
    param_name: str
    wrapper: str
    union_name: str
    param_mapping: Tuple[Tuple[str, str], ...] = ()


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
    max_rows: Optional[int] = None
    row_union: Optional[Tuple[str, str]] = None
    union_cols: Tuple[QueryUnionColumn, ...] = ()
    union_param_bindings: Tuple[QueryUnionParamBinding, ...] = ()


@dataclass(frozen=True)
class QuerySuite:
    types: Tuple[RocTypeDef, ...]
    queries: Tuple[NamedQuery, ...]
    unions: Tuple[TableUnionDef, ...] = ()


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


def parse_typed_union_spec(type_name: str) -> Optional[Tuple[str, str]]:
    m = TYPED_UNION_RE.match(type_name)
    if m:
        return (m.group(1), m.group(2))
    return None


def base_scalar_type(type_name: str) -> str:
    spec = parse_typed_json_spec(type_name)
    if spec:
        return spec[0]
    return type_name


def union_col_wire_type(type_name: str) -> str:
    """Nullable wire type used to read any table-union payload column."""
    base = base_scalar_type(type_name)
    if base in ("I64", "NullI64"):
        return "NullI64"
    if base in ("F64", "NullF64"):
        return "NullF64"
    if base in ("Bool", "NullBool"):
        return "NullBool"
    if base in ("Blob", "NullBlob"):
        return "NullBlob"
    if base in ("Str", "NullStr", "Json", "NullJson"):
        return "NullStr"
    raise DbToolError(f"Unsupported union field type: {type_name}")


def union_field_is_nullable(type_name: str) -> bool:
    return base_scalar_type(type_name).startswith("Null")


def union_field_roc_type_str(type_name: str) -> str:
    """Unified Roc type for a union variant field (symmetric for reads and writes)."""
    spec = parse_typed_json_spec(type_name)
    if spec:
        wrapper, target = spec
        if wrapper == "Json":
            return target
        return f"[Null, Value({target})]"
    return ROC_PARAM_TYPE[type_name]


def sqlite_affinity_group(sql_type: str) -> Optional[str]:
    t = (sql_type or "").strip().upper()
    if not t:
        return None
    if "BOOL" in t or "INT" in t:
        return "INT"
    if any(k in t for k in ("REAL", "FLOA", "DOUB")):
        return "REAL"
    if "BLOB" in t:
        return "BLOB"
    if any(k in t for k in ("CHAR", "CLOB", "TEXT", "JSON")):
        return "TEXT"
    return None


def roc_type_affinity_group(type_name: str) -> str:
    base = base_scalar_type(type_name)
    if base in ("I64", "NullI64", "Bool", "NullBool"):
        return "INT"
    if base in ("F64", "NullF64"):
        return "REAL"
    if base in ("Blob", "NullBlob"):
        return "BLOB"
    return "TEXT"


def check_sqlite_type_compatible(declared_type: str, sql_type: str, where: str) -> None:
    actual = sqlite_affinity_group(sql_type)
    if actual is None:
        return
    expected = roc_type_affinity_group(declared_type)
    if actual != expected:
        raise DbToolError(
            f"{where}: declared type '{declared_type}' (expects SQLite {expected}) "
            f"is incompatible with SQLite column type '{sql_type}' ({actual})"
        )


def _unescape_quoted_str(raw: str, where: str) -> str:
    out: List[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\":
            if i + 1 >= n:
                raise DbToolError(f"{where}: trailing backslash in string literal")
            nxt = raw[i + 1]
            if nxt == '"':
                out.append('"')
            elif nxt == "\\":
                out.append("\\")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            else:
                raise DbToolError(f"{where}: unsupported escape '\\{nxt}' in discriminator tag string")
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def normalize_type_name(
    raw_type: str,
    where: str,
    declared_types: Optional[Set[str]] = None,
    declared_unions: Optional[Set[str]] = None,
    allow_union: bool = False,
) -> str:
    um = TYPED_UNION_RE.match(raw_type)
    if um:
        wrapper, target = um.group(1), um.group(2)
        if not allow_union:
            raise DbToolError(
                f"{where}: table union type '{raw_type}' is not allowed in this position"
            )
        if declared_unions is not None and target not in declared_unions:
            raise DbToolError(
                f"{where}: '{raw_type}' references undeclared table union '{target}'; "
                f"add '-- union: {target} [on <table>] by <discriminator_col>' above the query"
            )
        return f"{wrapper}({target})"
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
        if allow_union:
            valid += ", Union(<UnionName>), NullUnion(<UnionName>)"
        raise DbToolError(f"{where}: unknown type '{raw_type}' (valid types: {valid})")
    return canonical


def _parse_union_fields(
    raw_fields: str,
    disc_col: str,
    where: str,
    declared_types: Set[str],
) -> Tuple[UnionVariantField, ...]:
    body = raw_fields.strip()
    if not body:
        raise DbToolError(
            f"{where}: empty '{{}}' in union variant; omit '{{}}' or use '()' for a unit variant"
        )
    parts = [p.strip() for p in body.split(",")]
    fields: List[UnionVariantField] = []
    seen_field_names: Set[str] = set()
    seen_col_names: Set[str] = set()
    for part in parts:
        if not part:
            continue
        m_explicit = re.match(
            r"^([a-z][a-z0-9_]*)\s*:\s*([a-z][a-z0-9_]*)\s+([A-Za-z0-9_]+(?:\([A-Z][A-Za-z0-9_]*\))?)$",
            part,
        )
        m_short = re.match(
            r"^([a-z][a-z0-9_]*)\s+([A-Za-z0-9_]+(?:\([A-Z][A-Za-z0-9_]*\))?)$",
            part,
        )
        if m_explicit:
            fname, cname, raw_t = m_explicit.group(1), m_explicit.group(2), m_explicit.group(3)
        elif m_short:
            fname = m_short.group(1)
            cname = fname
            raw_t = m_short.group(2)
        else:
            raise DbToolError(
                f"{where}: malformed union variant field '{part}' "
                f"(expected '<field>: <sql_col> <Type>' or '<sql_col> <Type>')"
            )
        if fname in ROC_KEYWORDS:
            raise DbToolError(f"{where}: union field name '{fname}' is a reserved Roc keyword")
        if cname in ROC_KEYWORDS:
            raise DbToolError(f"{where}: union column name '{cname}' is a reserved Roc keyword")
        if cname == disc_col:
            raise DbToolError(
                f"{where}: union variant field '{fname}' cannot map to discriminator column '{disc_col}'"
            )
        if fname in seen_field_names:
            raise DbToolError(f"{where}: duplicate field name '{fname}' in union variant")
        if cname in seen_col_names:
            raise DbToolError(f"{where}: duplicate SQL column '{cname}' in union variant")
        norm_t = normalize_type_name(raw_t, where, declared_types=declared_types, allow_union=False)
        seen_field_names.add(fname)
        seen_col_names.add(cname)
        fields.append(UnionVariantField(field_name=fname, column_name=cname, type_name=norm_t))
    if not fields:
        raise DbToolError(f"{where}: union variant '{{...}}' declared zero fields")
    return tuple(fields)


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
    union_defs: List[TableUnionDef] = []
    seen_unions: Dict[str, str] = {}
    parsed: List[NamedQuery] = []
    seen_names: Dict[str, str] = {}

    # Pass 1a: collect all '-- type: Name = Expr' declarations across query files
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

    # Pass 1b: collect all '-- union: Name [on table] by disc_col' declarations and variants
    for qfile in files:
        lines = qfile.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n")
        active_header: Optional[Tuple[str, Optional[str], str, int]] = None
        active_variants: List[UnionVariant] = []
        active_tag_names: Set[str] = set()
        active_tag_values: Set[str] = set()
        active_col_wire: Dict[str, Tuple[str, str]] = {}

        def finish_union() -> None:
            nonlocal active_header, active_variants, active_tag_names, active_tag_values, active_col_wire
            if active_header is None:
                return
            uname, utable, udisc, uline = active_header
            if not active_variants:
                raise DbToolError(
                    f"{qfile}:{uline}: union '{uname}' must declare at least one '-- | Tag = \"value\"' variant"
                )
            union_defs.append(
                TableUnionDef(
                    name=uname,
                    table_name=utable,
                    discriminator_col=udisc,
                    variants=tuple(active_variants),
                    source_file=str(qfile),
                    line_no=uline,
                )
            )
            active_header = None
            active_variants = []
            active_tag_names = set()
            active_tag_values = set()
            active_col_wire = {}

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("-- union:") or stripped.startswith("--union:"):
                finish_union()
                mu = UNION_HEADER_RE.match(stripped)
                if not mu:
                    raise DbToolError(
                        f"{qfile}:{idx}: malformed '-- union:' declaration: '{stripped}' "
                        f"(expected '-- union: PascalName [on table_name] by disc_col')"
                    )
                uname, utable, udisc = mu.group(1), mu.group(2), mu.group(3)
                if udisc in ROC_KEYWORDS:
                    raise DbToolError(
                        f"{qfile}:{idx}: discriminator column '{udisc}' is a reserved Roc keyword"
                    )
                if uname in seen_types:
                    raise DbToolError(
                        f"{qfile}:{idx}: union name '{uname}' collides with '-- type:' declared at {seen_types[uname]}"
                    )
                if uname in seen_unions:
                    raise DbToolError(
                        f"{qfile}:{idx}: duplicate union declaration '{uname}' "
                        f"(previously defined at {seen_unions[uname]})"
                    )
                seen_unions[uname] = f"{qfile}:{idx}"
                active_header = (uname, utable, udisc, idx)
                continue

            if re.match(r"^--\s*\|", stripped):
                if active_header is None:
                    raise DbToolError(
                        f"{qfile}:{idx}: union variant line '{stripped}' without preceding '-- union:' declaration"
                    )
                mv = UNION_VARIANT_RE.match(stripped)
                if not mv:
                    raise DbToolError(
                        f"{qfile}:{idx}: malformed union variant: '{stripped}' "
                        f"(expected '-- | TagName = \"tag_value\"' or '-- | TagName = \"tag_value\" {{ field: col Type }}')"
                    )
                tag_name = mv.group(1)
                tag_value = _unescape_quoted_str(mv.group(2), f"{qfile}:{idx}")
                raw_fields = mv.group(4)
                if tag_name in active_tag_names:
                    raise DbToolError(
                        f"{qfile}:{idx}: duplicate variant tag '{tag_name}' in union '{active_header[0]}'"
                    )
                if tag_value in active_tag_values:
                    raise DbToolError(
                        f"{qfile}:{idx}: duplicate discriminator value '{tag_value}' in union '{active_header[0]}'"
                    )
                fields: Tuple[UnionVariantField, ...] = ()
                if raw_fields is not None:
                    fields = _parse_union_fields(
                        raw_fields, active_header[2], f"{qfile}:{idx}", declared_type_names
                    )
                for f in fields:
                    wtype = union_col_wire_type(f.type_name)
                    if f.column_name in active_col_wire:
                        prev_w, prev_t = active_col_wire[f.column_name]
                        if prev_w != wtype:
                            raise DbToolError(
                                f"{qfile}:{idx}: union '{active_header[0]}' column '{f.column_name}' "
                                f"has incompatible types across variants ('{prev_t}' -> {prev_w} vs '{f.type_name}' -> {wtype})"
                            )
                    else:
                        active_col_wire[f.column_name] = (wtype, f.type_name)
                active_tag_names.add(tag_name)
                active_tag_values.add(tag_value)
                active_variants.append(
                    UnionVariant(tag_name=tag_name, tag_value=tag_value, fields=fields, line_no=idx)
                )
                continue

            if active_header is not None:
                finish_union()

        finish_union()

    declared_union_names = set(seen_unions.keys())

    # Pass 2: parse named queries
    for qfile in files:
        lines = qfile.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n")
        current_name: Optional[str] = None
        current_kind: Optional[str] = None
        current_max_rows: Optional[int] = None
        current_row_union: Optional[Tuple[str, str]] = None
        current_line = 0
        current_docs: List[str] = []
        current_params: List[QueryParam] = []
        current_param_names: Set[str] = set()
        current_cols: List[QueryColumn] = []
        current_col_names: Set[str] = set()
        sql_lines: List[str] = []
        in_union_block = False

        def finish_current() -> None:
            nonlocal current_name, current_kind, current_max_rows, current_row_union, current_line, current_docs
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
                    max_rows=current_max_rows,
                    row_union=current_row_union,
                )
            )
            current_name = None
            current_kind = None
            current_max_rows = None
            current_row_union = None
            current_line = 0
            current_docs = []
            current_params = []
            current_param_names = set()
            current_cols = []
            current_col_names = set()
            sql_lines = []

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if in_union_block:
                if re.match(r"^--\s*\|", stripped):
                    continue
                in_union_block = False

            if stripped.startswith("-- type:") or stripped.startswith("--type:"):
                finish_current()
                continue

            if stripped.startswith("-- union:") or stripped.startswith("--union:"):
                finish_current()
                in_union_block = True
                continue

            if stripped.startswith("-- name:") or stripped.startswith("--name:"):
                finish_current()
                m = QUERY_NAME_RE.match(stripped)
                if not m:
                    raise DbToolError(
                        f"{qfile}:{idx}: malformed '-- name:' header: '{stripped}' "
                        f"(expected '-- name: <snake_case> :<one|many|many(N)|exec|one_exec|many_exec|many_exec(N)>')"
                    )
                qname, qkind, raw_cap = m.group(1), m.group(2), m.group(3)
                if qname in ROC_KEYWORDS:
                    raise DbToolError(f"{qfile}:{idx}: query name '{qname}' is a reserved Roc keyword")
                if qkind not in VALID_QUERY_KINDS:
                    raise DbToolError(
                        f"{qfile}:{idx}: invalid query kind ':{qkind}' "
                        f"(expected one of {', '.join(sorted(VALID_QUERY_KINDS))})"
                    )
                max_rows: Optional[int] = None
                if raw_cap is not None:
                    if qkind not in CAPPABLE_KINDS:
                        raise DbToolError(
                            f"{qfile}:{idx}: row cap '({raw_cap})' is only supported on ':many(N)' and ':many_exec(N)'"
                        )
                    cap_s = raw_cap.strip()
                    if not cap_s.isdigit():
                        raise DbToolError(
                            f"{qfile}:{idx}: invalid row cap '({raw_cap})' on ':{qkind}'; "
                            f"expected an integer between 1 and {MAX_QUERY_ROW_CAP}"
                        )
                    cap_val = int(cap_s)
                    if cap_val < 1 or cap_val > MAX_QUERY_ROW_CAP:
                        raise DbToolError(
                            f"{qfile}:{idx}: row cap {cap_val} out of range on ':{qkind}'; "
                            f"expected between 1 and {MAX_QUERY_ROW_CAP}"
                        )
                    max_rows = cap_val
                if qname in seen_names:
                    raise DbToolError(
                        f"{qfile}:{idx}: duplicate query name '{qname}' (previously defined at {seen_names[qname]})"
                    )
                seen_names[qname] = f"{qfile}:{idx}"
                current_name = qname
                current_kind = qkind
                current_max_rows = max_rows
                current_row_union = None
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
                    if pname in ROC_KEYWORDS:
                        raise DbToolError(
                            f"{qfile}:{idx}: parameter name '{pname}' is a reserved Roc keyword"
                        )
                    if pname in current_param_names:
                        raise DbToolError(f"{qfile}:{idx}: duplicate '-- param: {pname}'")
                    ptype = normalize_type_name(
                        mp.group(2),
                        f"{qfile}:{idx}",
                        declared_types=declared_type_names,
                        declared_unions=declared_union_names,
                        allow_union=True,
                    )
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
                    if cname in ROC_KEYWORDS:
                        raise DbToolError(
                            f"{qfile}:{idx}: column override name '{cname}' is a reserved Roc keyword"
                        )
                    if cname in current_col_names:
                        raise DbToolError(f"{qfile}:{idx}: duplicate '-- col: {cname}'")
                    ctype = normalize_type_name(
                        mc.group(2),
                        f"{qfile}:{idx}",
                        declared_types=declared_type_names,
                        declared_unions=declared_union_names,
                        allow_union=True,
                    )
                    current_col_names.add(cname)
                    current_cols.append(QueryColumn(name=cname, type_name=ctype, inferred=False))
                    continue

                mr = ROW_ANNOT_RE.match(stripped)
                if mr:
                    if current_row_union is not None:
                        raise DbToolError(f"{qfile}:{idx}: duplicate '-- row:' annotation on query '{current_name}'")
                    rtype = normalize_type_name(
                        mr.group(1),
                        f"{qfile}:{idx}",
                        declared_types=declared_type_names,
                        declared_unions=declared_union_names,
                        allow_union=True,
                    )
                    uspec = parse_typed_union_spec(rtype)
                    if not uspec:
                        raise DbToolError(
                            f"{qfile}:{idx}: '-- row:' requires Union(<UnionName>) or NullUnion(<UnionName>), got '{rtype}'"
                        )
                    current_row_union = uspec
                    continue

                md = DOC_ANNOT_RE.match(stripped)
                if md:
                    current_docs.append(md.group(1).strip())
                    continue

                if (
                    stripped.startswith("-- param:")
                    or stripped.startswith("-- col:")
                    or stripped.startswith("-- row:")
                ):
                    raise DbToolError(f"{qfile}:{idx}: malformed annotation: '{stripped}'")

            if stripped or sql_lines:
                if not (current_name is not None and not sql_lines and stripped.startswith("--")):
                    sql_lines.append(line)

        finish_current()

    return QuerySuite(types=tuple(type_defs), queries=tuple(parsed), unions=tuple(union_defs))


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


def resolve_result_column_info(
    col_name: str,
    sql: str,
    schema_tables: Dict[str, Dict[str, TableColumnInfo]],
    ref_tables: List[str],
    aliases: Dict[str, str],
) -> Optional[TableColumnInfo]:
    cleaned = strip_sql_comments_and_strings(sql)
    select_head = cleaned
    m_sel = re.search(r"\bSELECT\b(.*?)\bFROM\b", cleaned, flags=re.IGNORECASE | re.DOTALL)
    if m_sel:
        select_head = m_sel.group(1)

    m_qual_alias = re.search(
        rf"\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\s+AS\s+{re.escape(col_name)}\b",
        select_head,
        flags=re.IGNORECASE,
    )
    if m_qual_alias:
        qual, src_col = m_qual_alias.group(1), m_qual_alias.group(2)
        tname = aliases.get(qual)
        if tname and src_col in schema_tables.get(tname, {}):
            return schema_tables[tname][src_col]

    m_qual_direct = re.search(
        rf"\b([A-Za-z_][A-Za-z0-9_]*)\.{re.escape(col_name)}\b",
        select_head,
        flags=re.IGNORECASE,
    )
    if m_qual_direct:
        qual = m_qual_direct.group(1)
        tname = aliases.get(qual)
        if tname and col_name in schema_tables.get(tname, {}):
            return schema_tables[tname][col_name]

    matches = [
        schema_tables[tname][col_name]
        for tname in ref_tables
        if col_name in schema_tables.get(tname, {})
    ]
    if len(matches) == 1:
        return matches[0]
    return None


def validate_table_unions_against_schema(
    unions: Sequence[TableUnionDef],
    schema_tables: Dict[str, Dict[str, TableColumnInfo]],
) -> None:
    """Validate every '-- union: Name on table by disc_col' declaration against migrated SQLite tables."""
    for u in unions:
        if not u.table_name:
            continue
        loc = f"{u.source_file}:{u.line_no} (union {u.name})"
        if u.table_name not in schema_tables:
            raise DbToolError(
                f"{loc}: union '{u.name}' references unknown table '{u.table_name}'"
            )
        tcols = schema_tables[u.table_name]
        if u.discriminator_col not in tcols:
            raise DbToolError(
                f"{loc}: discriminator column '{u.discriminator_col}' does not exist on table '{u.table_name}'"
            )
        check_sqlite_type_compatible(
            "Str",
            tcols[u.discriminator_col].sql_type,
            f"{loc}: discriminator column '{u.discriminator_col}' on '{u.table_name}'",
        )

        # Count how many variants use each payload column
        col_variant_count: Dict[str, int] = {}
        for v in u.variants:
            for f in v.fields:
                col_variant_count[f.column_name] = col_variant_count.get(f.column_name, 0) + 1
                if f.column_name not in tcols:
                    raise DbToolError(
                        f"{u.source_file}:{v.line_no}: union '{u.name}' variant '{v.tag_name}' "
                        f"references unknown column '{f.column_name}' on table '{u.table_name}'"
                    )
                col_info = tcols[f.column_name]
                check_sqlite_type_compatible(
                    f.type_name,
                    col_info.sql_type,
                    f"{u.source_file}:{v.line_no}: union '{u.name}' variant '{v.tag_name}' "
                    f"field '{f.field_name}' (column '{f.column_name}')",
                )

        num_variants = len(u.variants)
        for col_name, used_by in col_variant_count.items():
            if used_by < num_variants:
                col_info = tcols[col_name]
                if col_info.notnull:
                    unused_tags = [
                        v.tag_name
                        for v in u.variants
                        if all(f.column_name != col_name for f in v.fields)
                    ]
                    raise DbToolError(
                        f"{loc}: column '{col_name}' on table '{u.table_name}' is NOT NULL, "
                        f"but variant(s) {', '.join(unused_tags)} do not use it "
                        f"(variant-specific columns must be nullable)"
                    )


def check_queries_against_db(
    conn: sqlite3.Connection,
    queries: Sequence[NamedQuery],
    unions: Sequence[TableUnionDef] = (),
) -> List[NamedQuery]:
    """
    Validate every annotated named query (and any table-union definitions) against
    a live migrated SQLite database via EXPLAIN + rolled-back SAVEPOINT execution,
    and resolve complete typed columns and union mappings.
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

    unions_by_name: Dict[str, TableUnionDef] = {u.name: u for u in unions}
    validate_table_unions_against_schema(unions, schema_tables)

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

        sql_param_set = set(sql_params)
        claimed_sql_params: Dict[str, str] = {}
        union_param_bindings: List[QueryUnionParamBinding] = []
        dummy_bindings: Dict[str, Any] = {}

        for p in q.params:
            uspec = parse_typed_union_spec(p.type_name)
            if uspec:
                wrapper, uname = uspec
                if uname not in unions_by_name:
                    raise DbToolError(f"{loc}: parameter '{p.name}' references undeclared union '{uname}'")
                u = unions_by_name[uname]
                u_cols = u.all_columns()
                prefixed = [(c, f"{p.name}_{c}") for c in u_cols]
                bare = [(c, c) for c in u_cols]
                prefixed_present = [ph for _, ph in prefixed if ph in sql_param_set]
                bare_present = [ph for _, ph in bare if ph in sql_param_set]

                if len(prefixed_present) == len(u_cols):
                    chosen = prefixed
                elif len(bare_present) == len(u_cols):
                    chosen = bare
                else:
                    if prefixed_present:
                        missing = [f":{ph}" for _, ph in prefixed if ph not in sql_param_set]
                        raise DbToolError(
                            f"{loc}: union parameter '{p.name}' ({uname}) is missing SQL parameter(s): "
                            f"{', '.join(missing)}"
                        )
                    missing_bare = [f":{ph}" for _, ph in bare if ph not in sql_param_set]
                    missing_pref = [f":{ph}" for _, ph in prefixed if ph not in sql_param_set]
                    raise DbToolError(
                        f"{loc}: union parameter '{p.name}' ({uname}) must bind every column of '{uname}' "
                        f"in SQL; missing {', '.join(missing_bare)} (or prefixed {', '.join(missing_pref)})"
                    )

                for _ucol, ph in chosen:
                    if ph in claimed_sql_params:
                        raise DbToolError(
                            f"{loc}: SQL parameter ':{ph}' is claimed by both '{claimed_sql_params[ph]}' "
                            f"and union parameter '{p.name}'; use prefixed placeholders ':{p.name}_<col>'"
                        )
                    claimed_sql_params[ph] = p.name

                union_param_bindings.append(
                    QueryUnionParamBinding(
                        param_name=p.name,
                        wrapper=wrapper,
                        union_name=uname,
                        param_mapping=tuple(chosen),
                    )
                )

                # Build valid typed dummy bindings using variant 0 (active fields typed, others NULL)
                v0 = u.variants[0]
                v0_fields = {f.column_name: f.type_name for f in v0.fields}
                for ucol, ph in chosen:
                    if ucol == u.discriminator_col:
                        dummy_bindings[ph] = v0.tag_value
                    elif ucol in v0_fields:
                        dummy_bindings[ph] = DUMMY_SQLITE_VALUE[base_scalar_type(v0_fields[ucol])]
                    else:
                        dummy_bindings[ph] = None
            else:
                if p.name not in sql_param_set:
                    raise DbToolError(
                        f"{loc}: declared parameter(s) not referenced in SQL: {p.name}"
                    )
                if p.name in claimed_sql_params:
                    raise DbToolError(
                        f"{loc}: SQL parameter ':{p.name}' collides with union parameter '{claimed_sql_params[p.name]}'"
                    )
                claimed_sql_params[p.name] = p.name
                dummy_bindings[p.name] = DUMMY_SQLITE_VALUE[base_scalar_type(p.type_name)]

        missing_decls = [p for p in sql_params if p not in claimed_sql_params]
        if missing_decls:
            raise DbToolError(
                f"{loc}: SQL references undeclared parameter(s): {', '.join(missing_decls)}. "
                f"Add '-- param: <name> <Type>' annotations."
            )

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
        if q.kind == "exec" and (q.row_union is not None or q.columns):
            raise DbToolError(
                f"{loc}: ':exec' statement cannot declare '-- row:' or '-- col:' result annotations"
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

        ref_tables, left_joined, aliases = extract_referenced_tables(q.sql, known_tables)

        # Partition '-- col:' annotations into scalar/JSON overrides vs table-union collapses
        scalar_overrides: Dict[str, str] = {}
        union_col_specs: List[Tuple[str, str, str]] = []
        for c in q.columns:
            uspec = parse_typed_union_spec(c.type_name)
            if uspec:
                union_col_specs.append((c.name, uspec[0], uspec[1]))
            else:
                scalar_overrides[c.name] = c.type_name

        if q.row_union is not None and (scalar_overrides or union_col_specs):
            raise DbToolError(
                f"{loc}: '-- row: {q.row_union[0]}({q.row_union[1]})' cannot be combined with '-- col:' annotations"
            )

        resolved_union_cols: List[QueryUnionColumn] = []
        consumed_by_union: Dict[str, Tuple[str, str]] = {}  # result_col -> (union_label, wire_type)

        def bind_union_result_columns(
            field_name: str, wrapper: str, uname: str, is_row_union: bool
        ) -> QueryUnionColumn:
            if uname not in unions_by_name:
                raise DbToolError(f"{loc}: references undeclared union '{uname}'")
            u = unions_by_name[uname]
            u_cols = u.all_columns()
            wire_map = u.column_wire_types()
            label = f"-- row: {wrapper}({uname})" if is_row_union else f"-- col: {field_name} {wrapper}({uname})"

            if not is_row_union and field_name:
                prefixed = [(c, f"{field_name}_{c}") for c in u_cols]
                bare = [(c, c) for c in u_cols]
                if all(rc in seen_cols for _, rc in prefixed):
                    chosen = prefixed
                elif all(rc in seen_cols for _, rc in bare):
                    chosen = bare
                else:
                    if any(rc in seen_cols for _, rc in prefixed):
                        missing = [rc for _, rc in prefixed if rc not in seen_cols]
                        raise DbToolError(
                            f"{loc}: {label} is missing result column(s): {', '.join(missing)}"
                        )
                    missing_bare = [rc for _, rc in bare if rc not in seen_cols]
                    raise DbToolError(
                        f"{loc}: {label} requires result column(s) {', '.join(missing_bare)} "
                        f"(returned: {col_names})"
                    )
            else:
                bare = [(c, c) for c in u_cols]
                missing = [rc for _, rc in bare if rc not in seen_cols]
                if missing:
                    raise DbToolError(
                        f"{loc}: {label} requires result column(s) {', '.join(missing)} "
                        f"(returned: {col_names})"
                    )
                extra = [c for c in col_names if c not in set(u_cols)]
                if extra:
                    raise DbToolError(
                        f"{loc}: {label} returned unmapped extra column(s) {extra}; "
                        f"select only {list(u_cols)} or use '-- col: <field> {wrapper}({uname})'"
                    )
                chosen = bare

            for ucol, rcol in chosen:
                if rcol in consumed_by_union:
                    raise DbToolError(
                        f"{loc}: result column '{rcol}' is claimed by both '{consumed_by_union[rcol][0]}' and '{label}'"
                    )
                if rcol in scalar_overrides:
                    raise DbToolError(
                        f"{loc}: result column '{rcol}' is part of '{label}' and cannot also have '-- col: {rcol}'"
                    )
                expected_wire = "NullStr" if ucol == u.discriminator_col else wire_map[ucol]
                col_info = resolve_result_column_info(rcol, q.sql, schema_tables, ref_tables, aliases)
                if col_info is not None:
                    check_sqlite_type_compatible(
                        expected_wire,
                        col_info.sql_type,
                        f"{loc}: {label} column '{rcol}'",
                    )
                consumed_by_union[rcol] = (label, expected_wire)

            return QueryUnionColumn(
                field_name=field_name,
                wrapper=wrapper,
                union_name=uname,
                col_mapping=tuple(chosen),
                is_row_union=is_row_union,
            )

        if q.row_union is not None:
            resolved_union_cols.append(
                bind_union_result_columns("", q.row_union[0], q.row_union[1], is_row_union=True)
            )
        else:
            for fname, wrapper, uname in union_col_specs:
                resolved_union_cols.append(
                    bind_union_result_columns(fname, wrapper, uname, is_row_union=False)
                )

        remaining_non_union_cols = {c for c in col_names if c not in consumed_by_union}
        for uc in resolved_union_cols:
            if not uc.is_row_union and uc.field_name in remaining_non_union_cols:
                raise DbToolError(
                    f"{loc}: union field '{uc.field_name}' collides with returned non-union column '{uc.field_name}'"
                )

        for cname in scalar_overrides:
            if cname not in seen_cols:
                raise DbToolError(
                    f"{loc}: '-- col: {cname}' does not match any returned column {col_names}"
                )

        resolved_cols: List[QueryColumn] = []
        for cname in col_names:
            if cname in consumed_by_union:
                resolved_cols.append(
                    QueryColumn(name=cname, type_name=consumed_by_union[cname][1], inferred=False)
                )
            elif cname in scalar_overrides:
                resolved_cols.append(
                    QueryColumn(name=cname, type_name=scalar_overrides[cname], inferred=False)
                )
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
                max_rows=q.max_rows,
                row_union=q.row_union,
                union_cols=tuple(resolved_union_cols),
                union_param_bindings=tuple(union_param_bindings),
            )
        )

    return checked


def check_project_full(
    migrations_dir: Path,
    queries_path: Optional[Path] = None,
    ledger_path: Optional[Path] = None,
) -> Tuple[List[Migration], List[NamedQuery], Dict[str, Any], List[RocTypeDef], List[TableUnionDef]]:
    migrations = load_migrations(migrations_dir)
    if ledger_path is not None:
        ledger = verify_ledger_against_migrations(ledger_path, migrations)
    else:
        ledger = build_ledger(migrations)

    queries: List[NamedQuery] = []
    type_defs: List[RocTypeDef] = []
    union_defs: List[TableUnionDef] = []
    if queries_path is not None:
        suite = parse_query_suite(queries_path)
        type_defs = list(suite.types)
        union_defs = list(suite.unions)
        conn = sqlite3.connect(":memory:", isolation_level=None)
        try:
            ensure_internal_schema(conn, is_memory=True)
            apply_migrations(conn, migrations, verify_each_step=True)
            queries = check_queries_against_db(conn, suite.queries, unions=suite.unions)
        finally:
            conn.close()

    return migrations, queries, ledger, type_defs, union_defs


def check_project(
    migrations_dir: Path,
    queries_path: Optional[Path] = None,
    ledger_path: Optional[Path] = None,
) -> Tuple[List[Migration], List[NamedQuery], Dict[str, Any], List[RocTypeDef]]:
    migrations, queries, ledger, type_defs, _union_defs = check_project_full(
        migrations_dir, queries_path, ledger_path
    )
    return migrations, queries, ledger, type_defs


# ============================================================================
# Roc 0.1.0 Code Generator
# ============================================================================


def snake_to_pascal(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("_") if part)


def pascal_to_snake(name: str) -> str:
    s1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1)
    return s2.lower()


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
    uspec = parse_typed_union_spec(ptype)
    if uspec:
        wrapper, target = uspec
        if wrapper == "Union":
            return target
        return f"[Null, Value({target})]"
    spec = parse_typed_json_spec(ptype)
    if spec:
        wrapper, target = spec
        if wrapper == "Json":
            return target
        return f"[Null, Value({target})]"
    return ROC_PARAM_TYPE[ptype]


def roc_row_type_str(ctype: str) -> str:
    uspec = parse_typed_union_spec(ctype)
    if uspec:
        wrapper, target = uspec
        if wrapper == "Union":
            return target
        return f"[Null, Value({target})]"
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


def query_needs_row_conversion(q: NamedQuery) -> bool:
    return q.kind in ROW_RETURNING_KINDS and (
        query_has_typed_json_columns(q) or len(q.union_cols) > 0
    )


def roc_param_expr(pname: str, ptype: str) -> str:
    expr = f"params.{pname}"
    return _roc_scalar_or_json_param_expr(expr, ptype, indent="                ")


def _roc_scalar_or_json_param_expr(expr: str, ptype: str, indent: str) -> str:
    spec = parse_typed_json_spec(ptype)
    if spec:
        wrapper, _target = spec
        if wrapper == "Json":
            return f"Db.Param.Json(Encoding.Json.to_str({expr}))"
        return (
            f"match {expr} {{\n"
            f"{indent}    Null => Db.Param.Null\n"
            f"{indent}    Value(v) => Db.Param.Json(Encoding.Json.to_str(v))\n"
            f"{indent}}}"
        )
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


def _emit_table_union_roc(lines: List[str], u: TableUnionDef) -> None:
    usnake = pascal_to_snake(u.name)
    payload_cols = u.payload_columns()
    wire_types = u.column_wire_types()

    # 1. Domain tag union type
    lines.append(f"    {u.name} : [")
    for v in u.variants:
        if not v.fields:
            lines.append(f"        {v.tag_name},")
        else:
            lines.append(f"        {v.tag_name}({{")
            for f in v.fields:
                lines.append(f"            {f.field_name} : {union_field_roc_type_str(f.type_name)},")
            lines.append("        }),")
    lines.append("    ]")
    lines.append("")

    # 2. Wire record type (all columns nullable on the wire for uniform decoding & foreign-field guards)
    lines.append(f"    {u.name}Wire : {{")
    lines.append(f"        {u.discriminator_col} : Db.NullStr,")
    for col in payload_cols:
        lines.append(f"        {col} : {ROC_ROW_TYPE[wire_types[col]]},")
    lines.append("    }")
    lines.append("")

    # 3. Encoded parameter record type (safe writes from any variant)
    lines.append(f"    {u.name}Params : {{")
    lines.append(f"        {u.discriminator_col} : Db.Param,")
    for col in payload_cols:
        lines.append(f"        {col} : Db.Param,")
    lines.append("    }")
    lines.append("")

    # 4. Strict discriminator + foreign-field guarded decoder
    lines.append(f"    decode_{usnake}_wire : {u.name}Wire -> Try({u.name}, Db.DbError)")
    lines.append(f"    decode_{usnake}_wire = |wire| {{")
    lines.append("        disc =")
    lines.append(f"            match wire.{u.discriminator_col} {{")
    lines.append(
        f'                Null => return Err(DecodeError("union \'{u.name}\': discriminator column \'{u.discriminator_col}\' is NULL"))'
    )
    lines.append("                Value(tag) => tag")
    lines.append("            }")
    for v_idx, v in enumerate(u.variants):
        cond_kw = "if" if v_idx == 0 else "} else if"
        lines.append(f"        {cond_kw} disc == {roc_str_literal(v.tag_value)} {{")
        used_cols = {f.column_name for f in v.fields}
        for col in payload_cols:
            if col not in used_cols:
                lines.append(f"            if !wire.{col}.is_null() {{")
                err_msg = (
                    f"union '{u.name}' variant '{v.tag_name}' ('{v.tag_value}'): "
                    f"unexpected non-NULL value in column '{col}'"
                )
                lines.append(f"                return Err(DecodeError({roc_str_literal(err_msg)}))")
                lines.append("            }")
        for f in v.fields:
            jspec = parse_typed_json_spec(f.type_name)
            if jspec:
                jwrap, jtarget = jspec
                if jwrap == "Json":
                    null_msg = (
                        f"union '{u.name}' variant '{v.tag_name}' ('{v.tag_value}'): "
                        f"required column '{f.column_name}' (field '{f.field_name}') is NULL"
                    )
                    bad_prefix = (
                        f"union '{u.name}' variant '{v.tag_name}' ('{v.tag_value}'): "
                        f"column '{f.column_name}' (field '{f.field_name}'): "
                    )
                    lines.append(f"            val_{f.field_name} =")
                    lines.append(f"                match wire.{f.column_name} {{")
                    lines.append(f"                    Null => return Err(DecodeError({roc_str_literal(null_msg)}))")
                    lines.append("                    Value(raw_col) => {")
                    lines.append(f"                        parsed_{f.field_name} : Try({jtarget}, [InvalidJson(Str)])")
                    lines.append(f"                        parsed_{f.field_name} = Encoding.Json.parse(raw_col)")
                    lines.append(f"                        match parsed_{f.field_name} {{")
                    lines.append("                            Ok(parsed_val) => parsed_val")
                    lines.append(
                        f"                            Err(InvalidJson(msg)) => return Err(DecodeError({roc_str_literal(bad_prefix)[:-1]}${{msg}}\"))"
                    )
                    lines.append("                        }")
                    lines.append("                    }")
                    lines.append("                }")
                else:
                    bad_prefix = (
                        f"union '{u.name}' variant '{v.tag_name}' ('{v.tag_value}'): "
                        f"column '{f.column_name}' (field '{f.field_name}'): "
                    )
                    lines.append(f"            val_{f.field_name} =")
                    lines.append(f"                match wire.{f.column_name} {{")
                    lines.append("                    Null => Null")
                    lines.append("                    Value(raw_col) => {")
                    lines.append(f"                        parsed_{f.field_name} : Try({jtarget}, [InvalidJson(Str)])")
                    lines.append(f"                        parsed_{f.field_name} = Encoding.Json.parse(raw_col)")
                    lines.append(f"                        match parsed_{f.field_name} {{")
                    lines.append("                            Ok(parsed_val) => Value(parsed_val)")
                    lines.append(
                        f"                            Err(InvalidJson(msg)) => return Err(DecodeError({roc_str_literal(bad_prefix)[:-1]}${{msg}}\"))"
                    )
                    lines.append("                        }")
                    lines.append("                    }")
                    lines.append("                }")
            elif union_field_is_nullable(f.type_name):
                lines.append(f"            val_{f.field_name} = wire.{f.column_name}")
            else:
                null_msg = (
                    f"union '{u.name}' variant '{v.tag_name}' ('{v.tag_value}'): "
                    f"required column '{f.column_name}' (field '{f.field_name}') is NULL"
                )
                lines.append(f"            val_{f.field_name} =")
                lines.append(f"                match wire.{f.column_name} {{")
                lines.append(f"                    Null => return Err(DecodeError({roc_str_literal(null_msg)}))")
                lines.append("                    Value(v) => v")
                lines.append("                }")
        if not v.fields:
            lines.append(f"            Ok({v.tag_name})")
        else:
            lines.append(f"            Ok({v.tag_name}({{")
            for f in v.fields:
                lines.append(f"                {f.field_name}: val_{f.field_name},")
            lines.append("            }))")
    lines.append("        } else {")
    lines.append(
        f'            Err(DecodeError("union \'{u.name}\': unknown tag \'${{disc}}\' in column \'{u.discriminator_col}\'"))'
    )
    lines.append("        }")
    lines.append("    }")
    lines.append("")

    # 5. Nullable union decoder (e.g. LEFT JOIN -> NullUnion(U))
    lines.append(f"    decode_{usnake}_opt_wire : {u.name}Wire -> Try([Null, Value({u.name})], Db.DbError)")
    lines.append(f"    decode_{usnake}_opt_wire = |wire|")
    lines.append(f"        match wire.{u.discriminator_col} {{")
    lines.append("            Null => {")
    for col in payload_cols:
        lines.append(f"                if !wire.{col}.is_null() {{")
        err_msg = (
            f"union '{u.name}': NULL discriminator column '{u.discriminator_col}' "
            f"with non-NULL value in column '{col}'"
        )
        lines.append(f"                    return Err(DecodeError({roc_str_literal(err_msg)}))")
        lines.append("                }")
    lines.append("                Ok(Null)")
    lines.append("            }")
    lines.append("            Value(_) => {")
    lines.append(f"                decoded = decode_{usnake}_wire(wire)?")
    lines.append("                Ok(Value(decoded))")
    lines.append("            }")
    lines.append("        }")
    lines.append("")

    # 6. Safe exhaustive variant-to-params encoder (zeros/NULLs all inactive variant columns)
    lines.append(f"    encode_{usnake}_params : {u.name} -> {u.name}Params")
    lines.append(f"    encode_{usnake}_params = |u|")
    lines.append("        match u {")
    for v in u.variants:
        pat = v.tag_name if not v.fields else f"{v.tag_name}(payload)"
        lines.append(f"            {pat} => {{")
        lines.append(f"                {u.discriminator_col}: Db.Param.Text({roc_str_literal(v.tag_value)}),")
        col_to_field = {f.column_name: f for f in v.fields}
        for col in payload_cols:
            if col in col_to_field:
                f = col_to_field[col]
                pexpr = _roc_scalar_or_json_param_expr(
                    f"payload.{f.field_name}", f.type_name, indent="                    "
                )
                if "\n" in pexpr:
                    lines.append(f"                {col}:")
                    lines.append(f"                    {pexpr},")
                else:
                    lines.append(f"                {col}: {pexpr},")
            else:
                lines.append(f"                {col}: Db.Param.Null,")
        lines.append("            }")
    lines.append("        }")
    lines.append("")

    # 7. Optional variant-to-params encoder (for NullUnion parameters)
    lines.append(f"    encode_{usnake}_opt_params : [Null, Value({u.name})] -> {u.name}Params")
    lines.append(f"    encode_{usnake}_opt_params = |opt|")
    lines.append("        match opt {")
    lines.append("            Null => {")
    lines.append(f"                {u.discriminator_col}: Db.Param.Null,")
    for col in payload_cols:
        lines.append(f"                {col}: Db.Param.Null,")
    lines.append("            }")
    lines.append(f"            Value(u) => encode_{usnake}_params(u)")
    lines.append("        }")
    lines.append("")


def generate_roc_module(
    module_name: str,
    db_import: str,
    migrations: Sequence[Migration],
    queries: Sequence[NamedQuery],
    schema_sha256: str,
    type_defs: Sequence[RocTypeDef] = (),
    union_defs: Sequence[TableUnionDef] = (),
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

    # 0a. Declared Nested JSON / Tag-Union Domain Types
    if type_defs:
        for td in type_defs:
            lines.append(f"    {td.name} : {td.expr}")
            lines.append("")

    # 0b. Declared Discriminator-Backed Multi-Column Table Tag Unions
    if union_defs:
        for u in union_defs:
            _emit_table_union_roc(lines, u)

    # 0c. Helper for queries that enforce a native per-request max_rows cap
    needs_capped_helper = any(
        q.kind == "one_exec" or q.max_rows is not None for q in queries
    )
    if needs_capped_helper:
        lines.append("    encode_capped_statement_json : Db.Statement, I64 -> Try(Str, Db.DbError)")
        lines.append("    encode_capped_statement_json = |st, max_rows| {")
        lines.append("        sql_json = Encoding.Json.to_str(st.sql)")
        lines.append("        params_json = Db.encode_params_json(st.params)?")
        lines.append("        max_json = Encoding.Json.to_str(max_rows)")
        lines.append('        Ok("{\\"sql\\":${sql_json},\\"params\\":${params_json},\\"max_rows\\":${max_json}}")')
        lines.append("    }")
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

        # Row type alias (and WireRow + converter when typed JSON or table unions are present)
        row_type = f"{pascal}Row"
        needs_conv = query_needs_row_conversion(q)
        wire_row_type = f"{pascal}WireRow" if needs_conv else row_type

        if q.kind in ROW_RETURNING_KINDS:
            if q.row_union is not None:
                rwrap, runion = q.row_union
                rtype_expr = runion if rwrap == "Union" else f"[Null, Value({runion})]"
                lines.append(f"    {row_type} : {rtype_expr}")
                lines.append("")
            elif q.union_cols:
                consumed_cols: Set[str] = set()
                disc_col_to_uc: Dict[str, QueryUnionColumn] = {}
                for uc in q.union_cols:
                    for idx_m, (_ucol, rcol) in enumerate(uc.col_mapping):
                        consumed_cols.add(rcol)
                        if idx_m == 0:
                            disc_col_to_uc[rcol] = uc
                lines.append(f"    {row_type} : {{")
                for c in q.columns:
                    if c.name in disc_col_to_uc:
                        uc = disc_col_to_uc[c.name]
                        utype = uc.union_name if uc.wrapper == "Union" else f"[Null, Value({uc.union_name})]"
                        lines.append(f"        {uc.field_name} : {utype},")
                    elif c.name in consumed_cols:
                        continue
                    else:
                        lines.append(f"        {c.name} : {roc_row_type_str(c.type_name)},")
                lines.append("    }")
                lines.append("")
            else:
                lines.append(f"    {row_type} : {{")
                for c in q.columns:
                    lines.append(f"        {c.name} : {roc_row_type_str(c.type_name)},")
                lines.append("    }")
                lines.append("")

            if needs_conv:
                lines.append(f"    {wire_row_type} : {{")
                for c in q.columns:
                    lines.append(f"        {c.name} : {roc_wire_row_type_str(c.type_name)},")
                lines.append("    }")
                lines.append("")

                lines.append(f"    convert_{q.name}_row : {wire_row_type} -> Try({row_type}, Db.DbError)")
                if q.row_union is not None:
                    uc = q.union_cols[0]
                    usnake = pascal_to_snake(uc.union_name)
                    dec_fn = f"decode_{usnake}_wire" if uc.wrapper == "Union" else f"decode_{usnake}_opt_wire"
                    lines.append(f"    convert_{q.name}_row = |wire|")
                    lines.append(f"        {dec_fn}({{")
                    for ucol, rcol in uc.col_mapping:
                        lines.append(f"            {ucol}: wire.{rcol},")
                    lines.append("        })")
                    lines.append("")
                else:
                    consumed_cols = set()
                    disc_col_to_uc = {}
                    for uc in q.union_cols:
                        for idx_m, (_ucol, rcol) in enumerate(uc.col_mapping):
                            consumed_cols.add(rcol)
                            if idx_m == 0:
                                disc_col_to_uc[rcol] = uc
                    lines.append(f"    convert_{q.name}_row = |wire| {{")
                    for c in q.columns:
                        if c.name in consumed_cols:
                            continue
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
                    for uc in q.union_cols:
                        usnake = pascal_to_snake(uc.union_name)
                        dec_fn = f"decode_{usnake}_wire" if uc.wrapper == "Union" else f"decode_{usnake}_opt_wire"
                        lines.append(f"        val_{uc.field_name} = {dec_fn}({{")
                        for ucol, rcol in uc.col_mapping:
                            lines.append(f"            {ucol}: wire.{rcol},")
                        lines.append("        })?")
                    lines.append("        Ok({")
                    for c in q.columns:
                        if c.name in disc_col_to_uc:
                            uc = disc_col_to_uc[c.name]
                            lines.append(f"            {uc.field_name}: val_{uc.field_name},")
                        elif c.name in consumed_cols:
                            continue
                        elif parse_typed_json_spec(c.type_name):
                            lines.append(f"            {c.name}: val_{c.name},")
                        else:
                            lines.append(f"            {c.name}: wire.{c.name},")
                    lines.append("        })")
                    lines.append("    }")
                    lines.append("")

        # Pure Db.Statement builder (usable standalone or inside Db.command! / Db.tx_*)
        lines.append(f"    stmt_{q.name} : {params_type} -> Db.Statement")
        if has_params:
            union_param_map = {ub.param_name: ub for ub in q.union_param_bindings}
            if union_param_map:
                lines.append(f"    stmt_{q.name} = |params| {{")
                for ub in q.union_param_bindings:
                    usnake = pascal_to_snake(ub.union_name)
                    enc_fn = (
                        f"encode_{usnake}_params"
                        if ub.wrapper == "Union"
                        else f"encode_{usnake}_opt_params"
                    )
                    lines.append(f"        u_{ub.param_name} = {enc_fn}(params.{ub.param_name})")
                lines.append("        Db.stmt(")
                lines.append(f"            {roc_str_literal(sql_compact)},")
                lines.append("            [")
                for p in q.params:
                    if p.name in union_param_map:
                        ub = union_param_map[p.name]
                        for ucol, ph in ub.param_mapping:
                            lines.append(f"                ({roc_str_literal(ph)}, u_{ub.param_name}.{ucol}),")
                    else:
                        expr = roc_param_expr(p.name, p.type_name)
                        lines.append(f"                ({roc_str_literal(p.name)}, {expr}),")
                lines.append("            ],")
                lines.append("        )")
                lines.append("    }")
            else:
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
            if not needs_conv and q.max_rows is None:
                lines.append("            Ok(env) => Ok(env.ok)")
            else:
                lines.append("            Ok(env) => {")
                if q.max_rows is not None:
                    lines.append(f"                if env.ok.rows.len() > {q.max_rows} {{")
                    lines.append(
                        f'                    return Err(LimitExceeded("result_rows_limit: query \'{q.name}\' returned ${{env.ok.rows.len().to_str()}} rows; cap is {q.max_rows}"))'
                    )
                    lines.append("                }")
                if not needs_conv:
                    lines.append("                Ok(env.ok)")
                else:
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
            if q.max_rows is not None:
                arg = "params" if has_params else ""
                call_arg = "params" if has_params else ""
                lines.append(f"    {q.name}! = |{arg}| {{")
                lines.append(
                    f"        req_json = encode_capped_statement_json(stmt_{q.name}({call_arg}), {q.max_rows})?"
                )
                lines.append('        ok_raw = Db.perform_db!("db.query", req_json)?')
                lines.append(f"        decode_{q.name}_result(ok_raw)")
                lines.append("    }")
            elif has_params:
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
            if not needs_conv:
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
            if not needs_conv and q.max_rows is None:
                lines.append("            Ok(env) => Ok(env.ok)")
            else:
                lines.append("            Ok(env) => {")
                if q.max_rows is not None:
                    lines.append(f"                if env.ok.rows.len() > {q.max_rows} {{")
                    lines.append(
                        f'                    return Err(LimitExceeded("result_rows_limit: query \'{q.name}\' returned ${{env.ok.rows.len().to_str()}} rows; cap is {q.max_rows}"))'
                    )
                    lines.append("                }")
                if not needs_conv:
                    lines.append("                Ok(env.ok)")
                else:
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
            if q.max_rows is not None:
                arg = "params" if has_params else ""
                call_arg = "params" if has_params else ""
                lines.append(f"    {q.name}! = |{arg}| {{")
                lines.append(
                    f"        req_json = encode_capped_statement_json(stmt_{q.name}({call_arg}), {q.max_rows})?"
                )
                lines.append('        ok_raw = Db.perform_db!("db.exec", req_json)?')
                lines.append(f"        decode_{q.name}_result(ok_raw)")
                lines.append("    }")
            elif has_params:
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
            lines.append("                if env.ok.rows.len() > 1 {")
            lines.append(
                f'                    return Err(LimitExceeded("result_rows_limit: query \'{q.name}\' (:one_exec) returned ${{env.ok.rows.len().to_str()}} rows; expected at most 1"))'
            )
            lines.append("                }")
            lines.append("                row =")
            lines.append("                    match env.ok.rows.first() {")
            if not needs_conv:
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
            arg = "params" if has_params else ""
            call_arg = "params" if has_params else ""
            lines.append(f"    {q.name}! = |{arg}| {{")
            lines.append(
                f"        req_json = encode_capped_statement_json(stmt_{q.name}({call_arg}), 1)?"
            )
            lines.append('        ok_raw = Db.perform_db!("db.exec", req_json)?')
            lines.append(f"        decode_{q.name}_result(ok_raw)")
            lines.append("    }")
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
    parsed_suite = parse_query_suite(queries_path) if queries_path is not None else None
    parsed_queries = list(parsed_suite.queries) if parsed_suite is not None else []
    parsed_unions = list(parsed_suite.unions) if parsed_suite is not None else []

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
            checked_q = (
                check_queries_against_db(conn, parsed_queries, unions=parsed_unions)
                if (parsed_queries or parsed_unions)
                else []
            )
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
                if parsed_queries or parsed_unions:
                    check_queries_against_db(conn, parsed_queries, unions=parsed_unions)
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
                    if parsed_queries or parsed_unions:
                        check_queries_against_db(c, parsed_queries, unions=parsed_unions)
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
            migrations, queries, ledger, type_defs, union_defs = check_project_full(
                args.migrations, args.queries, args.ledger
            )
            payload = {
                "ok": True,
                "migrations": [dataclasses.asdict(m) for m in migrations],
                "schema_version": ledger["schema_version"],
                "schema_sha256": ledger["schema_sha256"],
                "types": [dataclasses.asdict(t) for t in type_defs],
                "unions": [dataclasses.asdict(u) for u in union_defs],
                "queries": [
                    {
                        "name": q.name,
                        "kind": q.kind,
                        "max_rows": q.max_rows,
                        "row_union": list(q.row_union) if q.row_union else None,
                        "params": [dataclasses.asdict(p) for p in q.params],
                        "columns": [dataclasses.asdict(c) for c in q.columns],
                        "union_cols": [dataclasses.asdict(uc) for uc in q.union_cols],
                    }
                    for q in queries
                ],
            }
            for m in payload["migrations"]:
                m["path"] = str(m["path"])
            union_summary = f", {len(union_defs)} union(s)" if union_defs else ""
            emit_output(
                payload,
                args.json,
                f"OK: {len(migrations)} migration(s) (v{ledger['schema_version']}, "
                f"schema={ledger['schema_sha256'][:12]}), {len(type_defs)} type(s){union_summary}, {len(queries)} checked query/queries.",
            )
            return 0

        if args.command == "generate":
            migrations, queries, ledger, type_defs, union_defs = check_project_full(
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
                union_defs=union_defs,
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
                "unions": len(union_defs),
                "queries": len(queries),
                "schema_sha256": ledger["schema_sha256"],
            }
            union_summary = f", {len(union_defs)} union(s)" if union_defs else ""
            emit_output(
                payload,
                args.json,
                f"Generated {args.out} (module {module_name}, {len(migrations)} migration(s), "
                f"{len(type_defs)} type(s){union_summary}, {len(queries)} query/queries).",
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
