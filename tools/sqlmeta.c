/* Prepare and explain one query with the same SQLite build as the runtime. */
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char *read_text(const char *path, long limit) {
  FILE *f = fopen(path, "rb");
  if (!f)
    return NULL;
  if (fseek(f, 0, SEEK_END)) {
    fclose(f);
    return NULL;
  }
  long n = ftell(f);
  if (n < 0 || n > limit) {
    fclose(f);
    return NULL;
  }
  rewind(f);
  char *text = malloc((size_t)n + 1);
  if (text && fread(text, 1, (size_t)n, f) == (size_t)n)
    text[n] = 0;
  else {
    free(text);
    text = NULL;
  }
  fclose(f);
  return text;
}
int main(int argc, char **argv) {
  if (argc != 3) {
    fputs("usage: sqlmeta SCHEMA-SQL QUERY-FILE\n", stderr);
    return 2;
  }
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  char *schema = read_text(argv[1], 16 * 1024 * 1024),
       *sql = read_text(argv[2], 1024 * 1024), *plan = NULL;
  int result = 1;
  if (!schema || !sql) {
    fputs("invalid schema or query file\n", stderr);
    goto end;
  }
  if (sqlite3_open(":memory:", &db) != SQLITE_OK ||
      sqlite3_exec(db, schema, NULL, NULL, NULL) != SQLITE_OK)
    goto fail;
  if (sqlite3_prepare_v3(db, sql, -1, SQLITE_PREPARE_PERSISTENT, &stmt, NULL) !=
          SQLITE_OK ||
      !stmt)
    goto fail;
  printf("%s\t%d\t%d\t%d\n", sqlite3_libversion(), sqlite3_stmt_readonly(stmt),
         sqlite3_bind_parameter_count(stmt), sqlite3_column_count(stmt));
  for (int i = 0; i < sqlite3_column_count(stmt); i++) {
    const char *table = sqlite3_column_table_name(stmt, i),
               *origin = sqlite3_column_origin_name(stmt, i),
               *decl = sqlite3_column_decltype(stmt, i);
    printf("%s\t%s\t%s\t%s\n", sqlite3_column_name(stmt, i), table ? table : "",
           origin ? origin : "", decl ? decl : "");
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  plan = sqlite3_mprintf("EXPLAIN QUERY PLAN %s", sql);
  if (!plan || sqlite3_prepare_v2(db, plan, -1, &stmt, NULL) != SQLITE_OK)
    goto fail;
  int rc;
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
    printf("%s\n", sqlite3_column_text(stmt, 3));
  if (rc != SQLITE_DONE)
    goto fail;
  result = 0;
  goto end;
fail:
  fprintf(stderr, "%s: %s\n", argv[2],
          db ? sqlite3_errmsg(db) : "database open failed");
end:
  free(schema);
  free(sql);
  sqlite3_free(plan);
  sqlite3_finalize(stmt);
  sqlite3_close(db);
  return result;
}
