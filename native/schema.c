#include <ctype.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

static int run(sqlite3 *db, const char *sql, char **err) {
  if (*err)
    return 0;
  return sqlite3_exec(db, sql, NULL, NULL, err) == SQLITE_OK;
}
static void failure(char **out, const char *message) {
  if (!*out)
    *out = sqlite3_mprintf("%s", message);
}
static int sqlf(sqlite3 *db, char **err, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  char *s = sqlite3_vmprintf(fmt, ap);
  va_end(ap);
  if (!s) {
    failure(err, "out of memory");
    return 0;
  }
  int ok = run(db, s, err);
  sqlite3_free(s);
  return ok;
}
static sqlite3_stmt *prepare(sqlite3 *db, const char *sql, char **err) {
  sqlite3_stmt *s = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK)
    failure(err, sqlite3_errmsg(db));
  return s;
}
static int external_sql(void *mode, int action, const char *a, const char *b,
                        const char *c, const char *d) {
  (void)b;
  (void)c;
  (void)d;
  if (action == SQLITE_ATTACH || action == SQLITE_DETACH ||
      action == SQLITE_TRANSACTION || action == SQLITE_SAVEPOINT ||
      action == SQLITE_PRAGMA)
    return SQLITE_DENY;
  if (mode &&
      (action == SQLITE_INSERT || action == SQLITE_UPDATE ||
       action == SQLITE_DELETE || action == SQLITE_DROP_TABLE) &&
      a && (!strncmp(a, "_rf_", 4) || !strncmp(a, "__rf_", 5)))
    return SQLITE_DENY;
  return SQLITE_OK;
}
static int one_int(sqlite3 *db, const char *sql, sqlite3_int64 *value,
                   char **err) {
  sqlite3_stmt *s = prepare(db, sql, err);
  if (!s)
    return 0;
  int rc = sqlite3_step(s);
  if (rc == SQLITE_ROW)
    *value = sqlite3_column_int64(s, 0);
  else if (rc == SQLITE_DONE)
    *value = 0;
  else
    failure(err, sqlite3_errmsg(db));
  sqlite3_finalize(s);
  return !*err;
}
static const char *table_filter = "name NOT GLOB 'sqlite_*' AND name NOT GLOB "
                                  "'_rf_*' AND name NOT GLOB '__rf_*'";
static char *existing(sqlite3 *db, const char *kind, const char *name,
                      char **err) {
  sqlite3_stmt *s = prepare(
      db, "SELECT sql FROM sqlite_schema WHERE type=?1 AND name=?2", err);
  if (!s)
    return NULL;
  sqlite3_bind_text(s, 1, kind, -1, SQLITE_STATIC);
  sqlite3_bind_text(s, 2, name, -1, SQLITE_STATIC);
  int rc = sqlite3_step(s);
  char *copy = rc == SQLITE_ROW
                   ? sqlite3_mprintf("%s", sqlite3_column_text(s, 0))
                   : NULL;
  if (rc != SQLITE_DONE && rc != SQLITE_ROW)
    failure(err, sqlite3_errmsg(db));
  sqlite3_finalize(s);
  return copy;
}
/* Keep only files in our published backup namespace. libuv returns directory
 * entries in lexical order, which sorts the fixed-width UTC timestamps. */
static int ledger_snapshot_name(const char *s) {
  if (strlen(s) != 7 + 20 + 1 + 6 + 8 || strncmp(s, "backup-", 7) ||
      s[27] != '-' || strcmp(s + 34, ".sqlite3"))
    return 0;
  for (size_t i = 7; i < 27; i++)
    if (!isdigit((unsigned char)s[i]))
      return 0;
  for (size_t i = 28; i < 34; i++)
    if (!isalnum((unsigned char)s[i]))
      return 0;
  return 1;
}
static void rotate_ledger_backups(const char *dir) {
  uv_fs_t scan;
  int rc = uv_fs_scandir(NULL, &scan, dir, 0, NULL);
  char *last[4] = {0};
  size_t count = 0;
  uv_dirent_t e;
  while (rc >= 0 && uv_fs_scandir_next(&scan, &e) == 0) {
    if (e.type == UV_DIRENT_DIR || !ledger_snapshot_name(e.name))
      continue;
    char *file = sqlite3_mprintf("%s/%s", dir, e.name);
    if (!file)
      break;
    size_t i = count++ % 4;
    if (last[i]) {
      uv_fs_t req;
      uv_fs_unlink(NULL, &req, last[i], NULL);
      uv_fs_req_cleanup(&req);
      sqlite3_free(last[i]);
    }
    last[i] = file;
  }
  uv_fs_req_cleanup(&scan);
  for (size_t i = 0; i < 4; i++)
    sqlite3_free(last[i]);
}
/* Snapshot the last committed version before an existing database applies new
 * ledger steps. The other connection reads the pre-transaction WAL view. */
static int ledger_backup(sqlite3 *db, char **err) {
  const char *rehearse = getenv("ROC_WEB_REHEARSE");
  if (rehearse && !strcmp(rehearse, "1"))
    return 1;
  const char *path = sqlite3_db_filename(db, "main");
  if (!path || !*path) {
    failure(err, "ledger backup requires a disk database");
    return 0;
  }
  char *dir = sqlite3_mprintf("%s.before-ledger", path);
  if (!dir) {
    failure(err, "out of memory");
    return 0;
  }
  uv_fs_t req;
  int rc = uv_fs_mkdir(NULL, &req, dir, 0700, NULL);
  uv_fs_req_cleanup(&req);
  if (rc && rc != UV_EEXIST) {
    sqlite3_free(dir);
    failure(err, "cannot create ledger backup directory");
    return 0;
  }
  char *pattern = sqlite3_mprintf("%s/.snapshot-XXXXXX", dir);
  if (!pattern) {
    sqlite3_free(dir);
    failure(err, "out of memory");
    return 0;
  }
  int fd = uv_fs_mkstemp(NULL, &req, pattern, NULL);
  sqlite3_free(pattern);
  if (fd < 0) {
    sqlite3_free(dir);
    uv_fs_req_cleanup(&req);
    failure(err, "cannot create ledger backup");
    return 0;
  }
  char *dst = sqlite3_mprintf("%s", req.path);
  uv_fs_req_cleanup(&req);
  uv_fs_close(NULL, &req, fd, NULL);
  uv_fs_req_cleanup(&req);
  sqlite3 *source = NULL, *backup = NULL;
  int ok = 0;
  if (dst &&
      sqlite3_open_v2(path, &source, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
      sqlite3_open(dst, &backup) == SQLITE_OK) {
    sqlite3_backup *copy = sqlite3_backup_init(backup, "main", source, "main");
    if (copy) {
      rc = sqlite3_backup_step(copy, -1);
      ok = sqlite3_backup_finish(copy) == SQLITE_OK && rc == SQLITE_DONE;
    }
  }
  sqlite3_close(backup);
  sqlite3_close(source);
  if (ok) {
    uv_timeval64_t now;
    ok = uv_gettimeofday(&now) == 0;
    const sqlite3_uint64 micros =
        ok ? (sqlite3_uint64)now.tv_sec * 1000000 + now.tv_usec : 0;
    char *published = sqlite3_mprintf("%s/backup-%020llu-%s.sqlite3", dir,
                                      micros, dst + strlen(dst) - 6);
    if (ok && published) {
      ok = uv_fs_rename(NULL, &req, dst, published, NULL) == 0;
      uv_fs_req_cleanup(&req);
    } else
      ok = 0;
    sqlite3_free(published);
    if (ok)
      rotate_ledger_backups(dir);
  }
  sqlite3_free(dir);
  if (!ok) {
    if (dst)
      remove(dst);
    failure(err, "could not complete pre-ledger backup");
  }
  sqlite3_free(dst);
  return ok;
}
static int ledger_step(sqlite3 *db, size_t pos, const char *text, int fresh,
                       int *backed, char **err) {
  sqlite3_stmt *s =
      prepare(db, "SELECT statement FROM __rf_ledger WHERE position=?1", err);
  if (!s)
    return 0;
  sqlite3_bind_int64(s, 1, (sqlite3_int64)pos);
  int rc = sqlite3_step(s);
  if (rc == SQLITE_ROW) {
    if (strcmp((const char *)sqlite3_column_text(s, 0), text))
      failure(err, "an applied ledger step was changed");
    sqlite3_finalize(s);
    return !*err;
  }
  if (rc != SQLITE_DONE)
    failure(err, sqlite3_errmsg(db));
  sqlite3_finalize(s);
  if (!fresh && !*err) {
    if (!*backed) {
      if (!ledger_backup(db, err))
        return 0;
      *backed = 1;
    }
    sqlite3_set_authorizer(db, external_sql, (void *)1);
    run(db, text, err);
    sqlite3_set_authorizer(db, NULL, NULL);
  }
  return !*err &&
         sqlf(db, err,
              "INSERT INTO __rf_ledger(position,statement) VALUES(%llu,%Q)",
              (unsigned long long)pos, text);
}
static int ledger(sqlite3 *db, const char *input, int fresh, char **err) {
  const char *start = input;
  size_t pos = 0;
  int backed = 0;
  for (const char *p = input;; p++) {
    if (*p != ';' && *p)
      continue;
    const char *end = p + (*p != 0);
    while (start < end && isspace((unsigned char)*start))
      start++;
    if (start < end) {
      char *text = sqlite3_mprintf("%.*s", (int)(end - start), start);
      if (!text) {
        failure(err, "out of memory");
        return 0;
      }
      if (sqlite3_complete(text)) {
        if (!ledger_step(db, ++pos, text, fresh, &backed, err)) {
          sqlite3_free(text);
          return 0;
        }
        start = end;
      } else if (!*p) {
        sqlite3_stmt *tail = NULL;
        int rc = sqlite3_prepare_v2(db, text, -1, &tail, NULL);
        if (rc != SQLITE_OK || tail)
          failure(err, "terminate every ledger step with a semicolon");
        sqlite3_finalize(tail);
      }
      sqlite3_free(text);
    }
    if (!*p)
      break;
  }
  sqlite3_int64 applied = 0;
  one_int(db, "SELECT count(*) FROM __rf_ledger", &applied, err);
  if (applied > (sqlite3_int64)pos)
    failure(err, "database ledger is newer than the application");
  return !*err;
}
static int has_col(sqlite3 *db, const char *table, const char *col,
                   char **err) {
  sqlite3_stmt *s =
      prepare(db, "SELECT 1 FROM pragma_table_xinfo(?1) WHERE name=?2", err);
  if (!s)
    return 0;
  sqlite3_bind_text(s, 1, table, -1, SQLITE_STATIC);
  sqlite3_bind_text(s, 2, col, -1, SQLITE_STATIC);
  int rc = sqlite3_step(s);
  if (rc != SQLITE_ROW && rc != SQLITE_DONE)
    failure(err, sqlite3_errmsg(db));
  sqlite3_finalize(s);
  return rc == SQLITE_ROW;
}
static void rebuild(sqlite3 *db, sqlite3 *want, const char *table,
                    const char *ddl, char **err) {
  sqlite3_stmt *s = prepare(
      db, "SELECT name,hidden FROM pragma_table_xinfo(?1) ORDER BY cid", err);
  if (!s)
    return;
  sqlite3_bind_text(s, 1, table, -1, SQLITE_STATIC);
  sqlite3_str *cols = sqlite3_str_new(db);
  int used = 0, rc = SQLITE_DONE;
  while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
    const char *col = (const char *)sqlite3_column_text(s, 0);
    if (!has_col(want, table, col, err)) {
      failure(err, "dropping a column requires an explicit ledger step");
      break;
    }
    if (sqlite3_column_int(s, 1) == 0) {
      sqlite3_stmt *dst = prepare(
          want, "SELECT hidden FROM pragma_table_xinfo(?1) WHERE name=?2", err);
      if (!dst)
        break;
      sqlite3_bind_text(dst, 1, table, -1, SQLITE_STATIC);
      sqlite3_bind_text(dst, 2, col, -1, SQLITE_STATIC);
      int generated =
          sqlite3_step(dst) == SQLITE_ROW && sqlite3_column_int(dst, 0) != 0;
      sqlite3_finalize(dst);
      if (!generated) {
        sqlite3_str_appendf(cols, "%s\"%w\"", used ? "," : "", col);
        used++;
      }
    }
  }
  if (rc != SQLITE_DONE && rc != SQLITE_ROW)
    failure(err, sqlite3_errmsg(db));
  sqlite3_finalize(s);
  char *names = sqlite3_str_finish(cols);
  if (!names || !used)
    failure(err, "rebuild has no transferable columns");
  sqlite3_int64 seq = 0;
  char *sequence = existing(db, "table", "sqlite_sequence", err);
  if (sequence) {
    char *query =
        sqlite3_mprintf("SELECT seq FROM sqlite_sequence WHERE name=%Q", table);
    one_int(db, query, &seq, err);
    sqlite3_free(query);
    sqlite3_free(sequence);
  }
  if (!*err) {
    sqlf(db, err, "ALTER TABLE \"%w\" RENAME TO \"__rf_rebuild\"", table);
    run(db, ddl, err);
    sqlf(db, err, "INSERT INTO \"%w\" (%s) SELECT %s FROM __rf_rebuild", table,
         names, names);
    run(db, "DROP TABLE __rf_rebuild", err);
    if (seq > 0 && strstr(ddl, "AUTOINCREMENT")) {
      sqlf(db, err,
           "UPDATE sqlite_sequence SET seq=max(seq,%lld) WHERE name=%Q", seq,
           table);
      sqlf(db, err,
           "INSERT INTO sqlite_sequence(name,seq) SELECT %Q,%lld WHERE NOT "
           "EXISTS(SELECT 1 FROM sqlite_sequence WHERE name=%Q)",
           table, seq, table);
    }
  }
  sqlite3_free(names);
}
static int objects(sqlite3 *db, sqlite3 *other, int remove, char **err) {
  char *sql = sqlite3_mprintf(
      "SELECT type,name,sql FROM sqlite_schema WHERE %s AND sql IS NOT NULL "
      "AND type IN ('view','index','trigger') ORDER BY rowid",
      table_filter);
  sqlite3_stmt *s = prepare(remove ? db : other, sql, err);
  sqlite3_free(sql);
  if (!s)
    return 0;
  sqlite3_str *actions = sqlite3_str_new(db);
  int rc;
  while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
    if (remove)
      sqlite3_str_appendf(actions, "DROP %s \"%w\";", sqlite3_column_text(s, 0),
                          sqlite3_column_text(s, 1));
    else
      sqlite3_str_appendf(actions, "%s;", sqlite3_column_text(s, 2));
  }
  if (rc != SQLITE_DONE)
    failure(err, "cannot enumerate schema objects");
  sqlite3_finalize(s);
  char *batch = sqlite3_str_finish(actions);
  if (batch) {
    run(db, batch, err);
    sqlite3_free(batch);
  }
  return !*err;
}
static int schema_equal(sqlite3 *db, sqlite3 *want, char **err) {
  char *q = sqlite3_mprintf("SELECT type,name,sql FROM sqlite_schema WHERE sql "
                            "IS NOT NULL AND %s ORDER BY type,name",
                            table_filter);
  sqlite3_stmt *a = prepare(db, q, err), *b = prepare(want, q, err);
  sqlite3_free(q);
  int same = 1;
  if (!a || !b)
    same = 0;
  while (same) {
    int l = sqlite3_step(a), r = sqlite3_step(b);
    if (l == SQLITE_DONE && r == SQLITE_DONE)
      break;
    if (l != SQLITE_ROW || r != SQLITE_ROW) {
      same = 0;
      break;
    }
    for (int i = 0; i < 3; i++)
      if (strcmp((const char *)sqlite3_column_text(a, i),
                 (const char *)sqlite3_column_text(b, i))) {
        same = 0;
        break;
      }
  }
  sqlite3_finalize(a);
  sqlite3_finalize(b);
  return same;
}
/* Run a pure Roc projection inside the same transaction as the surrounding
 * ledger. Snapshot the bounded input rows before touching its source tables. */
typedef char *(*row_mapper)(void *, const char *, const char *, int *);
typedef struct {
  void *ctx;
  row_mapper convert;
} mapper;
static void transform_rows(sqlite3_context *context, int argc,
                           sqlite3_value **args) {
  (void)argc;
  mapper *m = sqlite3_user_data(context);
  sqlite3 *db = sqlite3_context_db_handle(context);
  const char *name = (const char *)sqlite3_value_text(args[0]),
             *read = (const char *)sqlite3_value_text(args[1]),
             *write = (const char *)sqlite3_value_text(args[2]);
  sqlite3_stmt *input = NULL, *output = NULL;
  char **rows = NULL;
  int count = 0, rc = SQLITE_OK;
  size_t bytes = 0;
  const char *tail = NULL;
  const char *err = NULL;
  if (!name || !read || !write || !*name) {
    err = "roc_transform requires a name, SELECT and update";
    goto end;
  }
  if (sqlite3_prepare_v2(db, read, -1, &input, &tail) != SQLITE_OK || !input) {
    err = sqlite3_errmsg(db);
    goto end;
  }
  while (isspace((unsigned char)*tail))
    tail++;
  if (*tail || !sqlite3_stmt_readonly(input) ||
      sqlite3_column_count(input) != 1 || sqlite3_bind_parameter_count(input)) {
    err = "transform input must be one SELECT returning JSON text";
    goto end;
  }
  if (sqlite3_prepare_v2(db, write, -1, &output, &tail) != SQLITE_OK ||
      !output) {
    err = sqlite3_errmsg(db);
    goto end;
  }
  while (isspace((unsigned char)*tail))
    tail++;
  if (*tail || sqlite3_stmt_readonly(output) ||
      sqlite3_bind_parameter_count(output) != 1 ||
      sqlite3_column_count(output)) {
    err = "transform output must be a single write with one JSON parameter";
    goto end;
  }
  rows = calloc(10000, sizeof(*rows));
  if (!rows) {
    err = "out of memory";
    goto end;
  }
  while ((rc = sqlite3_step(input)) == SQLITE_ROW) {
    int len = sqlite3_column_bytes(input, 0);
    const char *row = (const char *)sqlite3_column_text(input, 0);
    if (sqlite3_column_type(input, 0) != SQLITE_TEXT || !row ||
        memchr(row, 0, (size_t)len) || count == 10000 ||
        (bytes += (size_t)len + 1) > 8 * 1024 * 1024) {
      err = "transform input type or batch limit exceeded";
      goto end;
    }
    rows[count] = sqlite3_mprintf("%s", row);
    if (!rows[count]) {
      err = "out of memory";
      goto end;
    }
    count++;
  }
  if (rc != SQLITE_DONE) {
    err = sqlite3_errmsg(db);
    goto end;
  }
  for (int i = 0; i < count; i++) {
    int ok = 0;
    char *result = m->convert(m->ctx, name, rows[i], &ok);
    if (!result || !ok) {
      sqlite3_result_error(
          context, result ? result : "Roc transform allocation failed", -1);
      free(result);
      goto cleanup;
    }
    rc = sqlite3_bind_text(output, 1, result, -1, SQLITE_TRANSIENT);
    free(result);
    if (rc != SQLITE_OK || sqlite3_step(output) != SQLITE_DONE) {
      err = sqlite3_errmsg(db);
      goto end;
    }
    sqlite3_reset(output);
    sqlite3_clear_bindings(output);
  }
end:
  if (err)
    sqlite3_result_error(context, err, -1);
  else
    sqlite3_result_int(context, count);
cleanup:
  for (int i = 0; i < count; i++)
    sqlite3_free(rows[i]);
  free(rows);
  sqlite3_finalize(input);
  sqlite3_finalize(output);
}
char *rf_schema_apply_mapped(const char *schema, const char *steps, void *ctx,
                             row_mapper convert) {
  sqlite3 *db = NULL, *want = NULL;
  char *err = NULL;
  const char *file = getenv("ROC_WEB_DB");
  if (!file || !*file)
    file = "roc_web.db";
  if (sqlite3_open(":memory:", &want) != SQLITE_OK) {
    failure(&err, "cannot create reference schema");
    goto done;
  }
  sqlite3_set_authorizer(want, external_sql, NULL);
  run(want, schema, &err);
  sqlite3_set_authorizer(want, NULL, NULL);
  sqlite3_int64 invalid = 0;
  one_int(want,
          "SELECT count(*) FROM pragma_table_list WHERE schema='main' AND name "
          "NOT GLOB 'sqlite_*' AND (name GLOB '_rf_*' OR name GLOB '__rf_*' OR "
          "type='virtual' OR (type='table' AND strict=0))",
          &invalid, &err);
  if (invalid)
    failure(
        &err,
        "use STRICT tables and reserve _rf_ and __rf_ names for the platform");
  if (err)
    goto done;
  if (sqlite3_open(file, &db) != SQLITE_OK) {
    failure(&err, "cannot open application database");
    goto done;
  }
  mapper mapping = {ctx, convert};
  if (convert && sqlite3_create_function_v2(
                     db, "roc_transform", 3, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                     &mapping, transform_rows, NULL, NULL, NULL) != SQLITE_OK) {
    failure(&err, sqlite3_errmsg(db));
    goto done;
  }
  sqlite3_busy_timeout(db, 3000);
  run(db,
      "PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON; BEGIN IMMEDIATE;",
      &err);
  char *list = sqlite3_mprintf(
      "SELECT count(*) FROM sqlite_schema WHERE type='table' AND %s",
      table_filter);
  sqlite3_int64 count = 0;
  one_int(db, list, &count, &err);
  sqlite3_free(list);
  run(db,
      "CREATE TABLE IF NOT EXISTS __rf_ledger(position INTEGER PRIMARY KEY, "
      "statement TEXT NOT NULL) STRICT",
      &err);
  if (!err)
    ledger(db, steps, count == 0, &err);
  if (!err && !schema_equal(db, want, &err)) {
    /* Verify that every live table still has an owner before rebuilding
     * anything. */
    char *q = sqlite3_mprintf(
        "SELECT name FROM sqlite_schema WHERE type='table' AND %s",
        table_filter);
    sqlite3_stmt *s = prepare(db, q, &err);
    sqlite3_free(q);
    while (s && !err && sqlite3_step(s) == SQLITE_ROW) {
      char *sql = existing(want, "table",
                           (const char *)sqlite3_column_text(s, 0), &err);
      if (!sql)
        failure(&err, "dropping a table requires an explicit ledger step");
      sqlite3_free(sql);
    }
    sqlite3_finalize(s);
    if (!err)
      objects(db, want, 1, &err);
    q = sqlite3_mprintf("SELECT name,sql FROM sqlite_schema WHERE type='table' "
                        "AND %s ORDER BY rowid",
                        table_filter);
    s = prepare(want, q, &err);
    sqlite3_free(q);
    while (s && !err && sqlite3_step(s) == SQLITE_ROW) {
      const char *name = (const char *)sqlite3_column_text(s, 0),
                 *ddl = (const char *)sqlite3_column_text(s, 1);
      char *live = existing(db, "table", name, &err);
      if (!live)
        run(db, ddl, &err);
      else if (strcmp(live, ddl))
        rebuild(db, want, name, ddl, &err);
      sqlite3_free(live);
    }
    sqlite3_finalize(s);
    if (!err)
      objects(db, want, 0, &err);
    if (!err && !schema_equal(db, want, &err))
      failure(&err, "reconciled schema differs from declaration");
  }
  if (!err) {
    sqlite3_stmt *s = prepare(db, "PRAGMA foreign_key_check", &err);
    if (s && sqlite3_step(s) != SQLITE_DONE)
      failure(&err, "foreign key check failed");
    sqlite3_finalize(s);
  }
  if (!err)
    run(db, "COMMIT", &err);
  if (err)
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
done:
  sqlite3_close(db);
  sqlite3_close(want);
  return err;
}

char *rf_schema_apply(const char *schema, const char *steps) {
  return rf_schema_apply_mapped(schema, steps, NULL, NULL);
}
char *rf_rehearse_prepare(void) {
  char dir[4096];
  size_t len = sizeof(dir);
  if (uv_os_tmpdir(dir, &len))
    return NULL;
  char pattern[4200];
  if (snprintf(pattern, sizeof(pattern), "%s/roc-web-rehearsal-XXXXXX", dir) >=
      (int)sizeof(pattern))
    return NULL;
  uv_fs_t tmp;
  int fd = uv_fs_mkstemp(NULL, &tmp, pattern, NULL);
  if (fd < 0) {
    uv_fs_req_cleanup(&tmp);
    return NULL;
  }
  char *path = sqlite3_mprintf("%s", tmp.path);
  uv_fs_req_cleanup(&tmp);
  uv_fs_t closer;
  uv_fs_close(NULL, &closer, fd, NULL);
  uv_fs_req_cleanup(&closer);
  if (!path)
    return NULL;
  const char *live = getenv("ROC_WEB_DB");
  if (!live || !*live)
    live = "roc_web.db";
  uv_fs_t stat;
  int exists = uv_fs_stat(NULL, &stat, live, NULL);
  uv_fs_req_cleanup(&stat);
  int ok = exists == UV_ENOENT;
  if (exists == 0) {
    sqlite3 *source = NULL, *dest = NULL;
    if (sqlite3_open_v2(live, &source, SQLITE_OPEN_READONLY, NULL) ==
            SQLITE_OK &&
        sqlite3_open(path, &dest) == SQLITE_OK) {
      sqlite3_backup *b = sqlite3_backup_init(dest, "main", source, "main");
      if (b) {
        int rc = sqlite3_backup_step(b, -1);
        int end = sqlite3_backup_finish(b);
        ok = rc == SQLITE_DONE && end == SQLITE_OK;
      }
    }
    sqlite3_close(source);
    sqlite3_close(dest);
  }
  if (!ok || uv_os_setenv("ROC_WEB_DB", path)) {
    remove(path);
    sqlite3_free(path);
    return NULL;
  }
  return path;
}
void rf_rehearse_end(char *path) {
  const char *tails[] = {"", "-wal", "-shm", "-journal"};
  for (size_t i = 0; i < 4; i++) {
    char *name = sqlite3_mprintf("%s%s", path, tails[i]);
    if (name) {
      remove(name);
      sqlite3_free(name);
    }
  }
  sqlite3_free(path);
}
