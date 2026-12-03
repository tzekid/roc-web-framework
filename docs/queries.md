# Typed SQL Queries and Table Tag Unions

`tools/db.py` checks SQL migrations and annotated named queries against a live SQLite database at build time (`EXPLAIN` + rolled-back `SAVEPOINT`) and generates a strongly typed Roc 0.1.0 module backed by `platform/Db.roc`.

When an application uses `./zal build`, `tools/project.py` automatically invokes `tools/db.py generate` for each query file in `db/` alongside `db/migrations/` (or `db/schema.sql`), emitting `generated/<ModuleName>.roc`.

---

## 1. Query Kinds & Row Cardinality Guarantees

Every SQL statement in a query file begins with `-- name: <snake_case> :<kind>`:

| Kind | SQL Direction | Roc Return Type | Cardinality & Enforcement |
| --- | --- | --- | --- |
| `:one` | Read-only (`SELECT`) | `Try(Db.OneResult(Row), Db.DbError)` | `0` rows -> `NotFound`; `1` row -> `Found(row)`; `>1` rows -> `Err(...)` (enforced by `db.query_one`). |
| `:many` | Read-only (`SELECT`) | `Try(Db.QueryResult(Row), Db.DbError)` | Bounded by global `ROC_WEB_DB_MAX_ROWS`. |
| `:many(N)` | Read-only (`SELECT`) | `Try(Db.QueryResult(Row), Db.DbError)` | `N` in `1..1000000`. Enforced natively via `"max_rows": N` in `db.query` **and** in `decode_<name>_result` -> `Err(LimitExceeded(...))` when more than `N` rows match. |
| `:exec` | Mutating (no `RETURNING`) | `Try(Db.ExecResult, Db.DbError)` | Rejects any statement returning columns at build time. |
| `:one_exec` | Mutating (`RETURNING`) | `Try(Db.ExecOneResult(Row), Db.DbError)` | `0` rows -> `NotFound`; `1` row -> `Found(row)`; `>1` rows -> **rolls back the write atomically** via `"max_rows": 1` in `db.exec` and returns `Err(LimitExceeded(...))` (also checked in `decode_<name>_result`). |
| `:many_exec` | Mutating (`RETURNING`) | `Try(Db.ExecManyResult(Row), Db.DbError)` | Returns all `RETURNING` rows up to global `ROC_WEB_DB_MAX_ROWS`. |
| `:many_exec(N)` | Mutating (`RETURNING`) | `Try(Db.ExecManyResult(Row), Db.DbError)` | `N` in `1..1000000`. Exceeding `N` rows **rolls back the write atomically** via `"max_rows": N` in `db.exec` and returns `Err(LimitExceeded(...))` (also checked in `decode_<name>_result`). |

Invalid row caps (`:many(0)`, `:many(-1)`, `:one(1)`, `:exec(5)`, `:one_exec(1)`) are rejected at build time.

---

## 2. Scalar, Nullable, and Nested JSON Column Types

Parameters are declared with `-- param: <name> <Type>` (positional `?` parameters are rejected). Result columns are inferred from the migrated SQLite schema and can be refined with `-- col: <name> <Type>`.

| Annotation Type | Roc Parameter Type | Roc Row / Union Field Type |
| --- | --- | --- |
| `I64` (`Int`, `Integer`) | `I64` | `I64` |
| `F64` (`Real`, `Float`) | `F64` | `F64` |
| `Str` (`Text`) | `Str` | `Str` |
| `Bool` (`SqlBool`) | `Bool` | `Db.SqlBool` (row) / `Bool` (union variant field) |
| `Blob` | `Db.Blob` | `Db.Blob` |
| `Json` | `Str` | `Str` |
| `NullI64` / `NullF64` / `NullStr` / `NullBool` / `NullBlob` / `NullJson` | `Db.Null*` | `Db.Null*` |
| `Json(T)` | `T` | `T` |
| `NullJson(T)` | `[Null, Value(T)]` | `[Null, Value(T)]` |

### Nested JSON Records and JSON-Column Tag Unions (`-- type:`)

Reusable domain types (nested records, lists, and JSON-encoded tag unions) are declared with `-- type:` and bound via `Json(T)` / `NullJson(T)`:

```sql
-- type: AccountTier = [Free, Pro({ seats : I64 }), Enterprise({ org : Str, sso : Bool })]
-- type: WebhookMeta = { timeout_ms : I64, verify_tls : Bool }

-- name: create_account :one_exec
-- param: slug Str
-- param: tier Json(AccountTier)
-- col: tier_json Json(AccountTier)
INSERT INTO accounts (slug, tier_json)
VALUES (:slug, json(:tier))
RETURNING id, slug, tier_json;
```

---

## 3. Discriminator-Backed Multi-Column Table Tag Unions (`-- union:`)

Normalized single-table sum types store a `TEXT` discriminator column alongside nullable variant-specific columns in a single SQLite `STRICT` table (no sidecar or duplicate database). Declare the mapping with `-- union:`:

```sql
-- union: DeliveryTarget on notifications by kind
--   | Noop = "noop"
--   | Email = "email" { to: email_to Str, subject: email_subject NullStr }
--   | Webhook = "webhook" { url: webhook_url Str, retries: webhook_retries I64, active: webhook_active Bool, meta: webhook_meta_json NullJson(WebhookMeta) }
```

### Syntax

- **Header**: `-- union: <PascalName> [on <table_name>] by <discriminator_col>`
  - When `on <table_name>` is provided, `tools/db.py check` validates the table, discriminator column (`TEXT` affinity), every variant column's existence and SQLite affinity, and verifies that columns not shared by every variant are nullable in SQLite.
  - Omit `on <table_name>` when mapping rows from a view, join, or CTE.
- **Variants**:
  - Unit variant: `--   | Noop = "noop"` (or `--   | Noop = "noop" ()`)
  - Record variant: `--   | Email = "email" { to: email_to Str, subject: email_subject NullStr }`
  - Shorthand when Roc field name matches SQL column name: `--   | Card = "card" { last4 Str, exp_year I64 }`
  - Variant fields may be any scalar, nullable scalar, `Json(T)`, or `NullJson(T)` type.

### Reading Table Unions (`-- col:` and `-- row:`)

1. **Embedded in a row record** (`-- col: <field> Union(U)` or `NullUnion(U)`):

```sql
-- name: get_notification :one
-- param: id I64
-- col: target Union(DeliveryTarget)
SELECT
    id, account_id,
    kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, webhook_meta_json,
    created_at
FROM notifications
WHERE id = :id;
```

`GetNotificationRow` collapses all union columns into `target : DeliveryTarget`, leaving `id`, `account_id`, and `created_at` untouched.

2. **Optional union from `LEFT JOIN`** (`-- col: default_target NullUnion(DeliveryTarget)`):

```sql
-- name: get_account_with_default :one
-- param: account_id I64
-- col: tier_json Json(AccountTier)
-- col: default_target NullUnion(DeliveryTarget)
SELECT
    a.id, a.slug, a.tier_json,
    n.kind, n.email_to, n.email_subject, n.webhook_url, n.webhook_retries, n.webhook_active, n.webhook_meta_json
FROM accounts a
LEFT JOIN notifications n ON n.id = a.default_notification_id
WHERE a.id = :account_id;
```

When the joined row is absent (`kind` and all variant columns are `NULL`), `default_target` decodes as `Null`; otherwise `Value(DeliveryTarget)`.

3. **Whole-row union** (`-- row: Union(DeliveryTarget)`):

```sql
-- name: get_target_only :one
-- param: id I64
-- row: Union(DeliveryTarget)
SELECT kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, webhook_meta_json
FROM notifications
WHERE id = :id;
```

`GetTargetOnlyRow` aliases `DeliveryTarget` directly (`Try(Db.OneResult(DeliveryTarget), Db.DbError)`). Any extra unmapped column is rejected at build time.

4. **Prefixed column aliases**: if a query selects multiple unions of the same type, prefix SQL aliases with `<field_name>_<col>` (e.g., `primary_kind`, `primary_email_to`, ...).

### Safe Writes from Each Variant (`-- param: <name> Union(U)`)

Bind a typed Roc union value directly into `INSERT` or `UPDATE` statements using either bare placeholders (`:kind`, `:email_to`, ...) or prefixed placeholders (`:<param>_kind`, `:<param>_email_to`, ...):

```sql
-- name: create_notification :one_exec
-- param: account_id I64
-- param: target Union(DeliveryTarget)
-- col: target Union(DeliveryTarget)
INSERT INTO notifications (
    account_id, kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, webhook_meta_json
)
VALUES (
    :account_id, :kind, :email_to, :email_subject, :webhook_url, :webhook_retries, :webhook_active, :webhook_meta_json
)
RETURNING id, account_id, kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, webhook_meta_json, created_at;

-- name: update_notification_target :one_exec
-- param: id I64
-- param: next Union(DeliveryTarget)
-- col: target Union(DeliveryTarget)
UPDATE notifications
SET
    kind = :next_kind,
    email_to = :next_email_to,
    email_subject = :next_email_subject,
    webhook_url = :next_webhook_url,
    webhook_retries = :next_webhook_retries,
    webhook_active = :next_webhook_active,
    webhook_meta_json = :next_webhook_meta_json
WHERE id = :id
RETURNING id, account_id, kind, email_to, email_subject, webhook_url, webhook_retries, webhook_active, webhook_meta_json, created_at;
```

The generated `encode_<union>_params` helper is exhaustive over every Roc tag: it sets the discriminator string, binds that variant's typed fields, and explicitly binds **`Db.Param.Null`** to every column belonging to inactive variants. Because `tools/db.py check` requires **all** union columns to appear in the SQL statement, an `UPDATE` that transitions a row from one variant to another cannot forget to clear the previous variant's columns.

---

## 4. Build-Time and Runtime Guards

### Build-Time Guards (`tools/db.py check` / `rehearse`)
- Undeclared union or JSON type names, duplicate tag names, duplicate discriminator values, reserved Roc keywords, and incompatible shared column wire types.
- Missing table, missing discriminator or variant column, non-`TEXT` discriminator, SQLite column affinity mismatch, or `NOT NULL` on a variant-specific column (`on <table>`).
- Any `SELECT` / `RETURNING` omitting a variant column, or any `INSERT` / `UPDATE` omitting a variant placeholder.
- Unmapped extra columns in `-- row: Union(U)` or invalid row caps.

### Runtime Guards (Generated Roc Decoders)
Every union generates reusable `decode_<union>_wire` and `decode_<union>_opt_wire` functions that return `Err(DecodeError(...))` with the union name, variant/tag, and exact column/field location when SQLite contains:
1. **An unknown discriminator tag** (for example, a newer v2 tag read by an older v1 binary or corrupt data):
   `union 'DeliveryTarget': unknown tag 'sms' in column 'kind'`
2. **A `NULL` discriminator** on a required `Union(U)`, or a `NULL` discriminator paired with any non-`NULL` payload column on `NullUnion(U)`.
3. **A `NULL` required variant column**:
   `union 'DeliveryTarget' variant 'Email' ('email'): required column 'email_to' (field 'to') is NULL`
4. **An unexpected non-`NULL` foreign column** belonging to another variant (including any non-`NULL` payload column on a unit variant):
   `union 'DeliveryTarget' variant 'Email' ('email'): unexpected non-NULL value in column 'webhook_url'`
5. **Malformed nested JSON** inside a variant's `Json(T)` / `NullJson(T)` column:
   `union 'DeliveryTarget' variant 'Webhook' ('webhook'): column 'webhook_meta_json' (field 'meta'): ...`

---

## 5. Additive Schema Evolution (v1 -> v2 Reopening)

Adding a new variant to a normalized table union is strictly append-only and requires no table rebuild or separate database:

1. **Add nullable variant columns in the next migration**:
   ```sql
   -- db/migrations/002_add_sms_variant.sql
   ALTER TABLE notifications ADD COLUMN sms_phone TEXT;
   ALTER TABLE notifications ADD COLUMN sms_urgent INTEGER CHECK (sms_urgent IS NULL OR sms_urgent IN (0, 1));
   ```
2. **Append the new variant line to `-- union:`**:
   ```sql
   --   | Sms = "sms" { phone: sms_phone Str, urgent: sms_urgent Bool }
   ```
3. **Add `sms_phone` and `sms_urgent` to read/write queries**: `tools/db.py check` flags every query that still needs the new columns.
4. **Rehearse the upgrade on a copy of the v1 database**:
   ```bash
   python3 tools/db.py rehearse \
       --migrations db/migrations \
       --from-db app.sqlite \
       --queries db/queries.sql \
       --strict-append-only
   ```
5. **Reopen the existing database with the v2 binary**: `Db.migrate!(Queries.migrations)` applies migration `002`. Pre-existing v1 rows automatically carry `NULL` in `sms_phone` and `sms_urgent`, so every historical row decodes cleanly under v2's strict foreign-column guards while new `Sms` writes and v1 <-> v2 row transitions keep inactive columns `NULL`.

---

## 6. CLI Reference & Verification

```bash
# Validate migrations, unions, row caps, and queries
python3 tools/db.py check --migrations db/migrations --queries db/queries.sql

# Generate typed Roc 0.1.0 module
python3 tools/db.py generate --migrations db/migrations --queries db/queries.sql --out generated/Queries.roc

# Rehearse clean + live-DB upgrade with strict append-only verification
python3 tools/db.py rehearse --migrations db/migrations --from-db app.sqlite --queries db/queries.sql --strict-append-only

# Run the dedicated normalized table tag union + cardinality E2E suite
python3 tests/sql_unions_e2e.py
```

See `tests/sql_unions_example/` (`v1/` and `v2/`) and `tests/sql_unions_e2e.py` for the full working fixture and end-to-end test suite, and `docs/storage.md` for the underlying `native/storage.c` engine, transaction leases, and backup/restore contracts.
