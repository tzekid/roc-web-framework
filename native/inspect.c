#ifdef RF_DEV_HOST
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

/* The loopback inspector opens an existing database read-only. Expose schema
 * names, column types and watermarks, never row values or arbitrary SQL. */
char *rf_inspect_database(void) {
  const char *path = getenv("ROC_WEB_DB");
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  const char *result = "{\"state\":\"unconfigured\",\"tables\":[]}";
  char *copy = NULL;
  if (path && *path) {
    result = "{\"state\":\"unavailable\",\"tables\":[]}";
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
      sqlite3_busy_timeout(db, 100);
      sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 1024 * 1024);
      const char *sql =
          "SELECT "
          "json_object('state','open','tables',json_group_array(json_object("
          "'name',s.name,'columns',json((SELECT json_group_array(json_object("
          "'name',name,'type',type,'primary_key',pk)) FROM "
          "(SELECT name,type,pk FROM pragma_table_info(s.name) LIMIT 128)))))) "
          "FROM (SELECT name FROM sqlite_schema WHERE type='table' AND "
          "name NOT GLOB 'sqlite_*' AND name NOT GLOB '_rf_*' AND name NOT "
          "GLOB '__rf_*' "
          "ORDER BY name LIMIT 128) s";
      if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
          sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_text(stmt, 0) &&
          sqlite3_column_bytes(stmt, 0) <= 1024 * 1024)
        result = (const char *)sqlite3_column_text(stmt, 0);
    }
  }
  size_t n = strlen(result) + 1;
  copy = malloc(n);
  if (copy)
    memcpy(copy, result, n);
  sqlite3_finalize(stmt);
  sqlite3_close(db);
  return copy;
}
#endif
