# Storage, Migrations, and Durable Changes

This document specifies the SQLite storage engine, migration ledger/rehearsal workflow, build-time checked Roc 0.1.0 SQL generator, and `platform/Db.roc` interface for the Roc web framework.

## Ownership & Files

| File | Role |
| --- | --- |
| `native/storage.h` | C ABI boundary (`rf_storage`, `rf_storage_free`, `rf_storage_shutdown`). |
| `native/storage.c` | Self-contained SQLite storage engine (JSON parser/builder, SHA-256, WAL writer + bounded reader pool, idempotency, event log, migrations, online backup/restore). |
| `platform/Db.roc` | Exposed Roc 0.1.0 `Db` module wired to private `Host.perform! : Str, Str => Str`. |
| `tools/db.py` | Zero-dependency Python stdlib CLI for SQL checking, typed Roc 0.1.0 codegen, schema ledger verification, upgrade rehearsal, migrations, and backups. |
| `tests/storage_c_test.c` | Native C unit + multi-threaded concurrency stress tests (ASan/UBSan/TSan clean). |
| `tests/storage_e2e.py` | Cross-layer E2E test suite covering writing, replay, restart durability, schema upgrades, bad-SQL rejection, and live C-to-Roc 0.1.0 wire round-trips. |
| `tests/storage_example/` | Complete working example: 3 migrations, `seed_v1.sql`, `queries.sql`, `schema.ledger.json`, and generated `TaskQueries.roc`. |

---

## 1. C Host Contract (`native/storage.h`)

The host routes any operation beginning with `"db."` directly to `rf_storage`:

```c
char *rf_storage(const char *operation, const char *json);
void  rf_storage_free(char *ptr);
void  rf_storage_shutdown(void);
```

- **Return value**: Always a `malloc`-owned UTF-8 JSON string (release with `free()` or `rf_storage_free()`), strictly one of:
  - `{"ok": <json-value>}`
  - `{"error": "<message>"}`
- **Lazy initialization**: On the first `rf_storage("db.*", ...)` call, storage opens the SQLite database specified by `ROC_WEB_DB` (default: `roc_web.db`).
- **Concurrency model**:
  - **Single writer**: One `SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE` handle protected by a dedicated mutex (`g_writer_mu`). Configured with `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, `PRAGMA temp_store = MEMORY`.
  - **Bounded reader pool**: Up to `ROC_WEB_DB_MAX_READERS` read-only handles (default `4`, clamped to `1..16`), lazily opened with `SQLITE_OPEN_READONLY` and `PRAGMA query_only = ON`. Concurrent reads share the bounded pool via a condition variable; `db.restore` and `rf_storage_shutdown` cleanly drain and close all pooled readers before modifying the database.
  - **`:memory:` fallback**: When `ROC_WEB_DB=:memory:` (or a memory URI), reads borrow the writer under lock while still rejecting mutating statements via `sqlite3_stmt_readonly`.
- **Internal metadata tables** (created automatically on first open):
  - `_rf_meta` — `db_epoch`, `head_revision`, `min_retained_revision`, `schema_version`
  - `_rf_migrations` — `version`, `name`, `checksum`, `applied_at`
  - `_rf_idempotency` — `(scope, idem_key)` primary key, `request_digest`, `response_json`, `revision`, `created_at`, `expires_at`
  - `_rf_events` — `revision INTEGER PRIMARY KEY AUTOINCREMENT`, `epoch`, `stream`, `event_type`, `entity_id`, `payload_json`, `idempotency_scope`, `idempotency_key`, `created_at`

---

## 2. Parameter Binding & Wire Types

All SQL execution in `native/storage.c` uses prepared statements (`sqlite3_prepare_v2`) and real `sqlite3_bind_*` calls. Single-statement operations (`db.query`, `db.query_one`, `db.exec`, and each element of `db.command.statements`) reject stacked multi-statement SQL.

`params` may be omitted / `null` (0 parameters), a **JSON array** (1-based positional `?` / `?N`), or a **JSON object** (named `:name`, `@name`, or `$name`; keys may omit the prefix). Missing required parameters, unknown named parameters, and positional count mismatches all return `{"error": ...}`.

| JSON input | SQLite binding | JSON output on read |
| --- | --- | --- |
| `null` | `SQLITE_NULL` | `null` |
| `42` (exact integer) | `SQLITE_INTEGER` | `42` |
| `3.25` (float) | `SQLITE_FLOAT` | `3.25` |
| `true` / `false` | `SQLITE_INTEGER` (`1` / `0`) | `1` / `0` (parsed by `Db.SqlBool`) |
| `"hello"` | `SQLITE_TEXT` | `"hello"` |
| `{"$type":"blob","hex":"deadbeef"}` or `{"$type":"blob","base64":"..."}` or `{"blob_hex":"deadbeef"}` | `SQLITE_BLOB` | `{"$type":"blob","hex":"deadbeef","blob_hex":"deadbeef"}` |
| `{"$type":"json","value":"{...}"}` or plain JSON object/array | `SQLITE_TEXT` (valid JSON for SQLite's native `json_*` functions) | JSON string |

---

## 3. Operations (`db.*`)

| Operation | Connection | Purpose |
| --- | --- | --- |
| `db.ping` / `db.info` | Reader | Returns `path`, `sqlite_version`, `journal_mode`, `epoch`, `head_revision`, `min_available_revision`, `schema_version`, and reader pool stats. |
| `db.cursor` | Reader | Returns current `{epoch, revision, min_available_revision}`. |
| `db.query` | Reader | Read-only `SELECT` inside a snapshot transaction. Returns `{columns, rows, row_count, cursor}` where `cursor` is snapshot-consistent with `rows`. Supports optional `row_format: "object" \| "array"`. |
| `db.query_one` | Reader | Read-only `SELECT` expecting 0 or 1 row (errors on >1 row). Returns `{columns, found, row, cursor}`. |
| `db.exec` | Writer | Single atomic write statement with optional `RETURNING` rows and optional single same-transaction `event`. Returns `{changes, last_insert_rowid, columns, rows, revision, epoch, events}`. |
| `db.command` | Writer | Atomic multi-statement command with scoped idempotency, canonical SHA-256 request digest, optional optimistic `expected_revision`, and same-transaction `events` + monotonic `revision`. |
| `db.events` | Reader | Cursor catch-up reader with `ok` / `gap` / `reset` semantics, `stream`/`event_type` filtering, and `limit` pagination (`1..1000`). |
| `db.prune_events` | Writer | Retention compaction (`{"before_revision": N}` or `{"keep_last": N}`) that deletes old events and advances `min_retained_revision`. |
| `db.migrate` | Writer | Applies ordered migrations atomically, verifies recorded SHA-256 checksums, and runs `PRAGMA foreign_key_check` before each commit. |
| `db.migrations` | Reader | Lists applied migrations from `_rf_migrations` and current `schema_version`. |
| `db.backup` | Writer | Hot online snapshot via `sqlite3_backup_*`, atomic rename, optional `PRAGMA integrity_check` verification, file size + SHA-256. |
| `db.restore` | Writer + Drained Readers | Verifies source backup with `PRAGMA integrity_check`, drains/closes all pooled readers, restores via `sqlite3_backup_*`, truncates WAL, and rotates `db_epoch` (default `rotate_epoch: true`). |
| `db.verify` | Reader | Runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check`. |

---

## 4. Atomic Commands, Scoped Idempotency, and Event Cursors

### `db.command` Transaction Semantics

```json
{
  "idempotency": {
    "scope": "tasks:complete",
    "key": "req-01J9...",
    "digest": null,
    "ttl_seconds": 86400
  },
  "expected_revision": 4,
  "statements": [
    {"sql": "UPDATE tasks SET done = 1 WHERE id = :id RETURNING id, title", "params": {"id": 1}}
  ],
  "events": [
    {"stream": "tasks", "type": "task.completed", "entity_id": "1", "payload": {"id": 1}}
  ]
}
```

Inside a single `BEGIN IMMEDIATE` transaction:
1. **Request digest**: If `idempotency.digest` is omitted, `storage.c` computes SHA-256 over canonicalized JSON (recursively sorted keys) of `{events, expected_revision, statements}`. Retries with reordered JSON keys or different whitespace yield the exact same digest.
2. **Idempotency check** (before optimistic revision check, so retrying a committed request with its original `expected_revision` succeeds cleanly):
   - Unexpired `(scope, key)` with matching `request_digest` -> returns the stored result immediately with `"replayed": true` and zero re-execution.
   - Unexpired `(scope, key)` with different `request_digest` -> rolls back and returns `{"error": "idempotency_conflict: ..."}` (mapped to `Db.DbError.Conflict` in Roc).
   - Same `key` under a different `scope` executes independently.
   - Failed/rolled-back commands never persist an idempotency record.
3. **Optimistic revision check**: If `expected_revision` is set and differs from `head_revision`, rolls back with `{"error": "revision_conflict: ..."}` (`Db.DbError.RevisionConflict`).
4. **Atomic execution**: Executes all `statements` in order (collecting `RETURNING` rows), inserts all `events` into `_rf_events` with sequential `revision` values, advances `_rf_meta.head_revision`, writes `_rf_idempotency`, and commits. Any SQL or constraint error rolls back the entire transaction.

### Cursor / Gap / Reset Semantics

Every `db.query` and `db.query_one` returns a snapshot-consistent `cursor: {epoch, revision}` from the same read transaction. Passing that cursor to `db.events` produces one of three states:

- **`"status": "ok"`**: Contiguous delivery of events with `revision > cursor.revision`, ordered ascending. When `has_more` is `true`, resume from `next_cursor`; when `has_more` is `false`, `next_cursor.revision` equals `head_revision`.
- **`"status": "gap"`** (`reason: "history_pruned"`): `cursor.revision + 1 < min_available_revision` because older events were compacted by `db.prune_events`. Includes `gap_from`, `gap_to`, `min_available_revision`, and `next_cursor` so subscribers know to reload a fresh snapshot. (A cursor at `min_available_revision - 1` is boundary-contiguous and returns `"ok"`.)
- **`"status": "reset"`**:
  - `reason: "epoch_mismatch"` when `cursor.epoch != current_epoch` (e.g., after `db.restore` rotates the database epoch).
  - `reason: "cursor_ahead_of_head"` when `cursor.revision > head_revision`.

---

## 5. Conventions & Build-Time Tooling (`tools/db.py`)

`tools/db.py` uses only Python's standard library and native `sqlite3`.

### Migration Conventions (`migrations/<NNN>_<slug>.sql`)

- Files must match `<NNN>_<slug>.sql` (e.g., `001_init.sql`, `002_tags_and_json.sql`, `003_archived_and_indexes.sql`) with strictly increasing positive integer versions and no duplicates.
- Optional `-- @description: ...` comment documents the migration in the ledger.
- Optional `-- @rollback` marker terminates forward SQL if down-migration notes follow.
- Checksums are SHA-256 digests of `\n`-normalized forward SQL and match identically between `tools/db.py`, `schema.ledger.json`, `TaskQueries.roc`, and `native/storage.c`.

### Annotated Named Query Conventions (`queries.sql`)

```sql
-- name: get_task_by_id :one
-- doc: Fetch a single task along with extracted JSON priority and tag count.
-- param: id I64
-- col: priority NullStr
-- col: tag_count I64
SELECT
    t.id,
    t.title,
    t.done,
    t.notes,
    t.attachment,
    json_extract(t.meta_json, '$.priority') AS priority,
    json_array_length(t.tags_json) AS tag_count
FROM tasks t
WHERE t.id = :id;
```

- **Query kinds**:
  - `:one` — read-only query returning 0 or 1 row (`Try(Db.OneResult(Row), Db.DbError)`)
  - `:many` — read-only query returning a list of rows (`Try(Db.QueryResult(Row), Db.DbError)`)
  - `:exec` — write statement returning no rows (`Try(Db.ExecResult, Db.DbError)`)
  - `:one_exec` — write statement with `RETURNING` (`Try(Db.ExecOneResult(Row), Db.DbError)`)
  - `:many_exec` — write statement with `RETURNING` (`Try(Db.ExecManyResult(Row), Db.DbError)`)
- **Parameter annotations**: Every `:name` parameter referenced in SQL must have a `-- param: <name> <Type>` annotation (and vice versa). Positional `?` parameters are rejected in named queries.
- **Column types**: Automatically inferred from the migrated SQLite schema (`PRAGMA table_xinfo`, table aliases in `JOIN`s, `NOT NULL` / `PRIMARY KEY`, `LEFT JOIN` nullability, and SQLite aggregate/JSON functions) and optionally refined with `-- col: <alias> <Type>`.
- **Supported types**:

| Annotation | Roc Parameter Type | Roc Row Field Type |
| --- | --- | --- |
| `I64` | `I64` | `I64` |
| `F64` | `F64` | `F64` |
| `Str` | `Str` | `Str` |
| `Json` | `Str` (bound as `$type: "json"`) | `Str` |
| `Bool` | `Bool` | `Db.SqlBool` |
| `Blob` | `Db.Blob` | `Db.Blob` |
| `NullI64` / `NullF64` / `NullStr` / `NullJson` / `NullBool` / `NullBlob` | `Db.Null*` (`NullJson` uses `Db.NullStr`) | `Db.Null*` |

- **Build-time bad SQL checks**: `tools/db.py check` replays all migrations in memory and runs SQLite `EXPLAIN` plus a rolled-back `SAVEPOINT` probe on every query, failing fast on syntax errors, unknown tables/columns, unknown SQLite functions, runtime JSON errors (e.g., odd-arg `json_object`), read/write kind mismatches (via VDBE write opcodes), missing/unused parameters, positional `?` params, stacked multi-statement SQL, duplicate or unaliased non-`snake_case` columns, and invalid `-- col:` overrides.

### CLI Workflow

```bash
# Write or verify the immutable migration ledger
python3 tools/db.py ledger --migrations tests/storage_example/migrations \
    --file tests/storage_example/schema.ledger.json --write

# Check migrations, ledger integrity, and all annotated named queries
python3 tools/db.py check \
    --migrations tests/storage_example/migrations \
    --queries tests/storage_example/queries.sql \
    --ledger tests/storage_example/schema.ledger.json

# Rehearse clean (v0->latest), seeded (v1->latest), and/or live-DB upgrades safely in temp copies
python3 tools/db.py rehearse \
    --migrations tests/storage_example/migrations \
    --seed tests/storage_example/seed_v1.sql --seed-at 1 \
    --queries tests/storage_example/queries.sql \
    --ledger tests/storage_example/schema.ledger.json

# Generate a Roc 0.1.0 typed query + migrations module
python3 tools/db.py generate \
    --migrations tests/storage_example/migrations \
    --queries tests/storage_example/queries.sql \
    --ledger tests/storage_example/schema.ledger.json \
    --db-import pf.Db \
    --out tests/storage_example/TaskQueries.roc

# Apply migrations, inspect status, or run verified backups/restores directly
python3 tools/db.py migrate --db app.sqlite --migrations tests/storage_example/migrations
python3 tools/db.py status  --db app.sqlite --migrations tests/storage_example/migrations
python3 tools/db.py backup  --db app.sqlite --out app.backup.sqlite
python3 tools/db.py restore --db app.sqlite --from app.backup.sqlite
```

---

## 6. Roc 0.1.0 Integration (`platform/Db.roc` & Generated Modules)

`platform/Db.roc` is a headerless Roc 0.1.0 type module (`Db :: [].{ ... }`) that imports the private platform module `Host` (`Host.perform! : Str, Str => Str`).

Each generated module (see the working generated example in `tests/storage_example/TaskQueries.roc`) provides:
1. **`migrations : List(Db.MigrationSpec)`** — ready for `Db.migrate!(TaskQueries.migrations)`.
2. **Typed param & row records** (`CreateTaskParams`, `CreateTaskRow`, `GetTaskByIdRow`, ...).
3. **Pure `Db.Statement` builders** (`stmt_<name>`) so checked queries compose cleanly into atomic multi-statement `Db.command!` calls with scoped idempotency and same-transaction events:

```roc
import pf.Db
import TaskQueries

complete_and_emit! : I64, Str, Str => Try(Db.CommandResult, Db.DbError)
complete_and_emit! = |task_id, actor, request_key|
    Db.command!({
        statements: [
            TaskQueries.stmt_complete_task({ id: task_id, actor }),
        ],
        events: [
            Db.event({
                stream: "tasks",
                type: "task.completed",
                entity_id: Db.NullStr.Value(Encoding.Json.to_str(task_id)),
                payload_json: "{\"id\":${Encoding.Json.to_str(task_id)}}",
            }),
        ],
        idempotency: Db.idempotent({ scope: "tasks:complete", key: request_key }),
        expected_revision: Db.NullI64.Null,
    })
```

4. **Pure concrete decoders (`decode_<name>_result`)** and **effectful runners (`<name>!`)** wired directly to `Db.query_with!`, `Db.query_one_with!`, `Db.exec!`, `Db.exec_returning_with!`, and `Db.exec_returning_one_with!`.

---

## 7. Running Tests

```bash
# Run the complete cross-layer E2E suite (C tests, ctypes writing/replay/upgrade,
# bad-SQL detection, and Roc 0.1.0 compilation + live C->Roc wire tests)
python3 tests/storage_e2e.py

# Run the native C suite directly under AddressSanitizer + UndefinedBehaviorSanitizer
cc -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -g -O1 \
   -fsanitize=address,undefined native/storage.c tests/storage_c_test.c \
   -lsqlite3 -lpthread -o .build/storage_c_test && .build/storage_c_test

# Run under ThreadSanitizer
cc -std=c11 -Wall -Wextra -Werror -g -O1 \
   -fsanitize=thread native/storage.c tests/storage_c_test.c \
   -lsqlite3 -lpthread -o .build/storage_c_test_tsan && .build/storage_c_test_tsan
```
