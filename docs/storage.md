# Storage, Migrations, and Durable Changes

This document specifies the portable SQLite storage engine, resource limits, single-statement authorizer, migration ledger/rehearsal/transform workflow, build-time checked Roc 0.1.0 SQL generator (including nested JSON records and tag unions), and `platform/Db.roc` interface for the Roc web framework.

## Ownership & Files

| File | Role |
| --- | --- |
| `native/storage.h` | C ABI boundary (`rf_storage`, `rf_storage_free`, `rf_storage_shutdown`) and env configuration reference. |
| `native/storage.c` | Portable C11 SQLite storage engine backed by `libuv` (macOS, Linux, native Windows x64): JSON parser/builder, FIPS 180-4 SHA-256, WAL single writer + bounded reader pool, bounded read/write wait queues with deadlines, statement duration/row/byte caps, SQLite authorizer, idempotency, event log, migrations, online backup/restore. |
| `platform/Db.roc` | Exposed Roc 0.1.0 `Db` module wired to private `Host.perform! : Str, Str => Str`. |
| `tools/db.py` | Zero-dependency Python stdlib CLI for SQL checking, typed Roc 0.1.0 codegen (with nested JSON & tag-union types), schema ledger verification, strict append-only rehearsal, deterministic append-only transforms, migrations, and verified backups/restores. |
| `tests/storage_c_test.c` | Portable `libuv` C test suite covering authorizer enforcement, collision-resistant digests, resource limits, bounded wait queues, multi-threaded stress, and seeded SQLite disk fault VFS injection (ASan/UBSan/TSan clean). |
| `tests/storage_e2e.py` | Cross-layer E2E suite covering benign writing/replay/restart, v1→v4 upgrades, rehearsal, deterministic transforms, corrupted-backup rejection, bad-SQL/drift checks, Roc 0.1.0 nested JSON/tag-union live wire tests, and Windows x64 / Linux musl cross-compilation gates. |
| `tests/storage_example/` | Complete working example: 4 append-only migrations, `seed_v1.sql`, `transform_backfill_history.sql`, `queries.sql`, `schema.ledger.json`, and generated `TaskQueries.roc`. |

---

## 1. C Host Contract & Portability (`native/storage.h`)

The host routes any operation beginning with `"db."` directly to `rf_storage`:

```c
char *rf_storage(const char *operation, const char *json);
void  rf_storage_free(char *ptr);
void  rf_storage_shutdown(void);
```

- **Return value**: Always a `malloc`-owned UTF-8 JSON string (release with `free()` or `rf_storage_free()`), strictly one of `{"ok": <json-value>}` or `{"error": "<message>"}`.
- **Cross-platform implementation (macOS, Linux, Windows x64)**: Uses `libuv` (`uv_once`, `uv_mutex_t`, `uv_cond_t`, `uv_cond_timedwait`, `uv_hrtime`, `uv_gettimeofday`, `uv_random`, `uv_os_getenv`, `uv_os_getpid`, `uv_fs_open/read/stat/unlink/rename`) with zero `<pthread.h>` or POSIX filesystem syscalls. Backup finalization uses `uv_fs_rename` (atomic replace via `MoveFileExW` on Windows and `rename(2)` on POSIX).
- **Lazy initialization**: Opens `ROC_WEB_DB` (default `roc_web.db`) on first call in WAL mode (`PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, `PRAGMA temp_store = MEMORY`).
- **Internal metadata tables**:
  - `_rf_meta` (`db_epoch`, `head_revision`, `min_retained_revision`, `schema_version`)
  - `_rf_migrations` (`version`, `name`, `checksum`, `applied_at`)
  - `_rf_idempotency` (`(scope, idem_key)` PK, `request_digest`, `response_json`, `revision`, `created_at`, `expires_at`)
  - `_rf_events` (`revision INTEGER PRIMARY KEY AUTOINCREMENT`, `epoch`, `stream`, `event_type`, `entity_id`, `payload_json`, `idempotency_scope`, `idempotency_key`, `created_at`)

---

## 2. Resource Limits, Bounded Wait Queues & SQLite Authorizer

### Configuration Environment Variables

| Env Var | Default | Bounds | Meaning |
| --- | --- | --- | --- |
| `ROC_WEB_DB` | `roc_web.db` | path / URI | SQLite file path or URI (supports `:memory:` and `file:...?vfs=...`). |
| `ROC_WEB_DB_MAX_READERS` | `4` | `1..16` | Maximum open read-only connections in the reader pool. |
| `ROC_WEB_DB_MAX_READ_WAITERS` | `32` | `0..1024` | Bounded reader wait queue capacity (`read_queue_full:`). |
| `ROC_WEB_DB_READ_WAIT_MS` | `5000` | `1..300000` | Monotonic deadline for waiting on a reader slot (`read_queue_timeout:`). |
| `ROC_WEB_DB_MAX_WRITE_WAITERS` | `32` | `0..1024` | Bounded writer wait queue capacity (`write_queue_full:`). |
| `ROC_WEB_DB_WRITE_WAIT_MS` | `5000` | `1..300000` | Monotonic deadline for waiting on the single writer (`write_queue_timeout:`). |
| `ROC_WEB_DB_MAX_STMT_MS` | `5000` | `1..300000` | Per-statement / per-command execution duration cap via `sqlite3_progress_handler` (`statement_timeout:`). |
| `ROC_WEB_DB_MAX_ROWS` | `10000` | `1..1000000` | Maximum rows returned per query or command (`result_rows_limit:`). |
| `ROC_WEB_DB_MAX_RESULT_BYTES` | `4194304` | `1024..67108864` | Maximum serialized JSON result bytes (`result_bytes_limit:`). |

Read/command payloads may also specify per-request `"timeout_ms"`, `"max_rows"`, and `"max_bytes"`, which are strictly clamped to never exceed the global caps. Neither the writer mutex nor the reader pool mutex is held across SQLite I/O, so queue bounds and deadlines are evaluated immediately under contention.

### Single-Statement SQLite Authorizer

Every application-supplied SQL statement is prepared with `sqlite3_set_authorizer` installed (and rejected if trailing statements follow `;`):

- **`db.query` / `db.query_one` (`RF_AUTH_READONLY`)**: Allows `SELECT`, `READ`, `RECURSIVE`, and built-in functions (denying `load_extension`). Denies all DML, DDL, `PRAGMA`, `ATTACH`/`DETACH`, `SAVEPOINT`, and `TRANSACTION` statements.
- **`db.exec` / `db.command` (`RF_AUTH_DML_COMMAND`)**: Allows `SELECT`/`INSERT`/`UPDATE`/`DELETE` on application tables (`sqlite_sequence` permitted for `AUTOINCREMENT`). Denies out-of-band `BEGIN`/`COMMIT`/`ROLLBACK`/`END`, `SAVEPOINT`/`RELEASE`, `ATTACH`/`DETACH`, `PRAGMA`, runtime DDL, and direct writes to `_rf_*` or `sqlite_master` tables. Also checks `sqlite3_get_autocommit() == 0` before committing as defense-in-depth.
- **`db.migrate` (`RF_AUTH_MIGRATION`)**: Allows application DDL and DML while still denying `TRANSACTION`, `SAVEPOINT`, `ATTACH`/`DETACH`, `PRAGMA`, and modifications to `_rf_*` internal tables.

Denied statements return `"authorizer_denied: ..."` (mapped to `Db.DbError.AuthorizerDenied` in Roc) and roll back any open atomic transaction cleanly.

---

## 3. Parameter Binding & Operations (`db.*`)

All SQL execution uses prepared statements and real `sqlite3_bind_*` calls. `params` may be omitted/`null`, a positional JSON array, or a named JSON object (`:name`, `@name`, `$name`, with or without prefix).

| JSON input | SQLite binding | JSON output on read |
| --- | --- | --- |
| `null` | `SQLITE_NULL` | `null` |
| `42` (exact integer) | `SQLITE_INTEGER` | `42` |
| `3.25` (float) | `SQLITE_FLOAT` | `3.25` |
| `true` / `false` | `SQLITE_INTEGER` (`1` / `0`) | `1` / `0` (parsed by `Db.SqlBool`) |
| `"hello"` | `SQLITE_TEXT` | `"hello"` |
| `{"$type":"blob","hex"\|"base64":"..."}` or `{"blob_hex":"..."}` | `SQLITE_BLOB` | `{"$type":"blob","hex":"...","blob_hex":"..."}` |
| `{"$type":"json","value":"..."}` or plain JSON object/array | `SQLITE_TEXT` (valid JSON) | JSON string |

### Operations Summary

- `db.ping` / `db.info` — Engine metadata, epoch, revision, schema version, reader/writer queue metrics, and configured limits.
- `db.cursor` — Current `{epoch, revision, min_available_revision}`.
- `db.query` / `db.query_one` — Read-only queries on the bounded reader pool returning snapshot-consistent `cursor: {epoch, revision}`.
- `db.exec` — Single atomic write statement with optional `RETURNING` rows and optional same-transaction `event`.
- `db.command` — Atomic multi-statement command with scoped `(scope, key)` idempotency, collision-resistant SHA-256 request digest, optional optimistic `expected_revision`, `RETURNING` rows, and same-transaction `events` + monotonic `revision`.
- `db.events` — Cursor catch-up (`status: "ok" | "gap" | "reset"`), `stream`/`event_type` filtering, and pagination (`limit`, `has_more`, `next_cursor`).
- `db.prune_events` — Event retention compaction (`before_revision` or `keep_last`) advancing `min_retained_revision`.
- `db.migrate` / `db.migrations` — Ordered atomic migrations with SHA-256 ledger verification and pre-commit `PRAGMA foreign_key_check`.
- `db.backup` — Hot online backup via `sqlite3_backup_*` with `PRAGMA integrity_check`, atomic file replace, size, and SHA-256.
- `db.restore` — Verifies source with optional constant-time `expected_sha256` and `PRAGMA integrity_check`, drains/closes pooled readers, restores via `sqlite3_backup_*`, truncates WAL, and rotates `db_epoch` (triggering `status: "reset"` for pre-restore cursors).
- `db.verify` — Runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check`.

### Collision-Resistant Idempotency Digest

When `idempotency.digest` is omitted, `native/storage.c` computes a domain-separated, type-tagged, length-prefixed FIPS 180-4 SHA-256 digest (`"rf-storage-idempotency-v1\0"`) over `{scope, expected_revision, statements, events}`:
- Object keys are canonically sorted and deduplicated (last-wins), so key-reordered replays match identically.
- Types carry distinct tags (`'N'` null, `'B'` bool, `'I'` 64-bit LE int, `'D'` IEEE-754 LE double with `-0.0` normalized to `+0.0`, `'S'` length-prefixed string, `'A'` length-prefixed array, `'O'` length-prefixed object), preventing type-confusion (`40` vs `40.0` vs `"40"`) and string-boundary concatenation collisions (`["ab","c"]` vs `["a","bc"]`).
- Digest comparisons use constant-time equality (`ct_str_eq`).

---

## 4. Build-Time Tooling, Nested JSON/Tag Unions & Transforms (`tools/db.py`)

`tools/db.py` uses only the Python standard library and native `sqlite3`.

### Annotated Named Queries with Nested JSON & Tag Unions

Declare reusable Roc 0.1.0 domain types (including nested records, lists, and multi-variant tag unions) directly in `queries.sql` and bind them with `Json(Type)` / `NullJson(Type)`:

```sql
-- type: Priority = [Low, Normal, High, Critical]
-- type: Assignee = { handle : Str, team : Str }
-- type: WorkflowState = [Queued, InProgress({ owner : Assignee, attempt : I64 }), Blocked({ reason : Str, blockers : List(I64) }), Completed({ actor : Str, verified : Bool })]
-- type: TaskSpec = { priority : Priority, state : WorkflowState, labels : List(Str), reviewers : List(Assignee) }

-- name: update_task_spec :one_exec
-- param: id I64
-- param: spec Json(TaskSpec)
-- col: spec_json Json(TaskSpec)
UPDATE tasks
SET spec_json = json(:spec)
WHERE id = :id
RETURNING id, title, spec_json;

-- name: get_task_spec :one
-- param: id I64
-- col: spec_json Json(TaskSpec)
-- col: last_state_json NullJson(WorkflowState)
SELECT
    t.id,
    t.title,
    t.spec_json,
    (
        SELECT h.spec_snapshot_json -> '$.state'
        FROM task_history h
        WHERE h.task_id = t.id
        ORDER BY h.id DESC
        LIMIT 1
    ) AS last_state_json
FROM tasks t
WHERE t.id = :id;
```

Note: When extracting a nested tag union that includes unit tags (like `"Queued"`), use SQLite's `->` operator (which returns valid JSON `'"Queued"'` or `'{"InProgress":...}'`, or SQL `NULL` when absent) rather than `json_extract` (which strips quotes from scalar JSON strings).

`tools/db.py generate` emits:
- Declared domain types (`Priority`, `Assignee`, `WorkflowState`, `TaskSpec`)
- Embedded `migrations : List(Db.MigrationSpec)` with SHA-256 checksums
- Typed parameter records encoding `Json(T)` via `Encoding.Json.to_str(...)`
- Typed row records + automatic `WireRow` -> `Row` concrete JSON converters for `Json(T)` and `NullJson(T)` columns
- Composable pure `stmt_<name>` builders for atomic `Db.command!` batches

### Schema Rehearsal & Deterministic Append-Only Transforms

```bash
# Verify immutable ledger
python3 tools/db.py ledger \
    --migrations tests/storage_example/migrations \
    --file tests/storage_example/schema.ledger.json

# Strict append-only rehearsal + dual-run determinism verification (clean + seeded v1->v4)
python3 tools/db.py rehearse \
    --migrations tests/storage_example/migrations \
    --seed tests/storage_example/seed_v1.sql --seed-at 1 \
    --queries tests/storage_example/queries.sql \
    --ledger tests/storage_example/schema.ledger.json \
    --strict-append-only

# Generate typed Roc 0.1.0 module
python3 tools/db.py generate \
    --migrations tests/storage_example/migrations \
    --queries tests/storage_example/queries.sql \
    --ledger tests/storage_example/schema.ledger.json \
    --db-import pf.Db \
    --out tests/storage_example/TaskQueries.roc

# Rehearse (dry-run) or apply a deterministic, idempotent, append-only SQL transform
python3 tools/db.py transform \
    --db app.sqlite \
    --sql tests/storage_example/transform_backfill_history.sql \
    --dry-run

# Verified backup & checksum-checked restore
python3 tools/db.py backup  --db app.sqlite --out app.backup.sqlite
python3 tools/db.py restore --db app.sqlite --from app.backup.sqlite --expected-sha256 <sha256>
```

- `rehearse --strict-append-only` classifies each migration step's schema diff and rejects destructive DDL (`DROP TABLE`, `DROP VIEW`, `DROP COLUMN`) or shrinking table row counts, while running two independent isolated temp rehearsals and asserting identical canonical content SHA-256 hashes.
- `transform` copies the target DB via SQLite online backup into isolated temp copies, verifies determinism (2 independent runs match), strict idempotency (pass 2 makes 0 content changes), and append-only preservation (every pre-existing row in every user table remains intact) before committing atomically to the live DB.

---

## 5. Verification & Release Gates

```bash
# Full 7-suite E2E test runner (C suite, writing/replay/restart, v1->v4 upgrade +
# corrupted-backup rejection, bad-SQL/drift, Roc 0.1.0 nested JSON/tag-union wire
# round-trips, append-only rehearsal/transforms, and Windows x64 + Linux musl cross-compile)
python3 tests/storage_e2e.py

# Native C suite with ASan + UBSan (includes seeded SQLite disk fault VFS tests)
cc -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -g -O1 \
   -fsanitize=address,undefined native/storage.c tests/storage_c_test.c \
   $(pkg-config --cflags --libs libuv) -lsqlite3 -o .build/storage_c_test \
   && .build/storage_c_test

# Native C suite with ThreadSanitizer
cc -std=c11 -Wall -Wextra -Werror -g -O1 \
   -fsanitize=thread native/storage.c tests/storage_c_test.c \
   $(pkg-config --cflags --libs libuv) -lsqlite3 -o .build/storage_c_test_tsan \
   && .build/storage_c_test_tsan

# Cross-compile gate for native Windows x64 (against vendored libuv + sqlite)
zig cc -target x86_64-windows-gnu -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -O2 \
   -I.build/vendor/libuv/include -I.build/vendor/sqlite -c native/storage.c -o .build/storage_win64.o

# Check platform/Db.roc directly against platform/Host.roc
roc check platform/Db.roc
```
