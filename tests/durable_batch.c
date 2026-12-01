/* Exercise the production writer and recover only synced bytes at each I/O
 * boundary. */
#include "../native/storage.h"
#include "sim_vfs.h"
#include <uv.h>

static rf_sim_disk live, frozen, base;
static sqlite3_io_methods counted_io;
static unsigned wal_calls;

static int count_sync(sqlite3_file *f, int flags) {
  const char *name = rf_sim_of(f)->entry->name;
  size_t n = strlen(name);
  if (n >= 4 && strcmp(name + n - 4, "-wal") == 0)
    wal_calls++;
  return rf_sim_sync(f, flags);
}

static int counted_open(sqlite3_vfs *v, const char *name, sqlite3_file *f,
                        int flags, int *result) {
  int rc = rf_sim_open(v, name, f, flags, result);
  if (rc == SQLITE_OK)
    f->pMethods = &counted_io;
  return rc;
}

static void check(char *result, const char *fragment) {
  if (!result || !strstr(result, fragment)) {
    fprintf(stderr, "expected %s, got %s\n", fragment,
            result ? result : "(null)");
    abort();
  }
  rf_storage_free(result);
}

#define COMMAND(key, sql)                                                      \
  "{\"statements\":[{\"sql\":\"" sql "\"}],"                                   \
  "\"idempotency\":{\"scope\":\"batch\",\"key\":\"" key "\"},"                 \
  "\"events\":[{\"stream\":\"test\",\"type\":\"change\",\"payload\":{}}]}"

static const char *first = COMMAND("1", "INSERT INTO items VALUES(1)");
static const char *second = COMMAND("2", "INSERT INTO items VALUES(2)");
static const char *invalid = COMMAND("bad", "INSERT INTO items VALUES(-1)");
static const char *conflict = COMMAND("1", "INSERT INTO items VALUES(99)");

static unsigned stored(const char *vfs) {
  sqlite3 *db;
  sqlite3_stmt *s;
  assert(sqlite3_open_v2("test.db", &db, SQLITE_OPEN_READWRITE, vfs) ==
         SQLITE_OK);
  const char *sql = "SELECT (SELECT count(*) FROM items),"
                    "(SELECT count(*) FROM _rf_events),(SELECT count(*) FROM "
                    "_rf_idempotency),"
                    "(SELECT integrity_check FROM pragma_integrity_check)";
  assert(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
  assert(sqlite3_step(s) == SQLITE_ROW);
  int n = sqlite3_column_int(s, 0);
  assert(sqlite3_column_int(s, 1) == n && sqlite3_column_int(s, 2) == n);
  assert(!strcmp((const char *)sqlite3_column_text(s, 3), "ok"));
  sqlite3_finalize(s);
  sqlite3_close(db);
  return (unsigned)n;
}

static void restore_base(void) {
  rf_sim_disk_snapshot(&base, &live);
  check(rf_storage("db.command", COMMAND("0", "INSERT INTO items VALUES(0)")),
        "\"replayed\":false");
  wal_calls = 0; /* Exclude opening and writing the initial WAL header. */
}

int main(void) {
  sqlite3_vfs a = rf_sim_make_vfs("batch-live", &live);
  sqlite3_vfs b = rf_sim_make_vfs("batch-reopen", &frozen);
  counted_io = rf_sim_io_methods;
  counted_io.xSync = count_sync;
  a.xOpen = counted_open;
  assert(sqlite3_vfs_register(&a, 0) == SQLITE_OK &&
         sqlite3_vfs_register(&b, 0) == SQLITE_OK);
  uv_os_setenv("ROC_WEB_DB", "file:test.db?vfs=batch-live");
  uv_os_setenv("ROC_WEB_DB_SYNCHRONOUS", "FULL");
  check(rf_storage("db.migrate",
                   "{\"migrations\":[{\"version\":1,\"name\":\"items\","
                   "\"statements\":[\"CREATE TABLE items(v INTEGER PRIMARY KEY "
                   "CHECK(v>=0))\"]}]}"),
        "{\"ok\":");
  rf_storage_shutdown();
  rf_sim_disk_sync_all(&live);
  rf_sim_disk_snapshot(&live, &base);

  /* Two writes, one invalid request, one replay, and a conflicting idempotency
   * key. */
  const char *requests[] = {first, invalid, first, conflict, second};
  char *out[5] = {0};
  unsigned before = 0, after = 0;
  for (unsigned cut = 1;; cut++) {
    restore_base();
    live.ticks = 0;
    live.cut = cut;
    live.cut_fired = 0;
    live.snapshot = &frozen;
    assert(rf_storage_command_group(requests, out, 5) == RF_GROUP_COMMITTED);
    assert(wal_calls == 1);
    check(out[0], "\"replayed\":false");
    check(out[1], "CHECK constraint failed");
    check(out[2], "\"replayed\":true");
    check(out[3], "idempotency_conflict");
    check(out[4], "\"replayed\":false");
    int fired = live.cut_fired;
    live.snapshot = NULL;
    if (!fired)
      rf_sim_disk_snapshot(&live, &frozen);
    unsigned count = stored(b.zName);
    assert(count == 1 || count == 3);
    if (count == 1)
      before++;
    else
      after++;
    /* The returned successes must survive a cut immediately after the call. */
    if (!fired)
      assert(count == 3);
    rf_storage_shutdown();
    if (!fired)
      break;
  }
  assert(before && after);

  restore_base();
  live.fail_sync_once = SQLITE_IOERR_FSYNC;
  assert(rf_storage_command_group(requests, out, 5) == RF_GROUP_FAILED);
  assert(wal_calls == 1);
  for (int i = 0; i < 5; i++)
    check(out[i], "{\"error\":");
  rf_sim_disk_snapshot(&live, &frozen);
  assert(stored(b.zName) == 1);
  assert(rf_storage_command_group(requests, out, 5) == RF_GROUP_COMMITTED);
  for (int i = 0; i < 5; i++)
    rf_storage_free(out[i]);
  assert(stored(a.zName) == 3);

  /* Interrupting a write can roll back the outer transaction in SQLite. The
   * caller may run these commands separately only after that rollback. */
  const char *long_write = "{\"statements\":[{\"sql\":\"INSERT INTO items SELECT sum(x) FROM "
      "(WITH RECURSIVE numbers(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM numbers WHERE x<100000000) SELECT x FROM numbers)\"}],"
      "\"timeout_ms\":1,\"idempotency\":{\"scope\":\"batch\",\"key\":\"slow\"}}";
  const char *interrupted[] = {COMMAND("3", "INSERT INTO items VALUES(3)"), long_write};
  int disposition = rf_storage_command_group(interrupted, out, 2);
  if (disposition == RF_GROUP_UNAVAILABLE) {
    assert(stored(a.zName) == 3);
    out[0] = rf_storage("db.command", interrupted[0]);
    out[1] = rf_storage("db.command", interrupted[1]);
  } else {
    assert(disposition == RF_GROUP_COMMITTED);
  }
  check(out[0], "\"replayed\":false");
  check(out[1], "statement_timeout");
  assert(stored(a.zName) == 4);

  /* No command executes during preflight for a transactional conflict policy,
   * a caller-supplied revision, an interactive lease or a deferred schema. */
  const char *unsupported[] = {
      first, COMMAND("undo", "INSERT OR ROLLBACK INTO items VALUES(3)")};
  assert(rf_storage_command_group(unsupported, out, 2) == RF_GROUP_UNAVAILABLE);
  unsupported[1] = "{\"expected_revision\":3,\"statements\":[],\"idempotency\":"
                   "{\"scope\":\"s\",\"key\":\"r\"}}";
  assert(rf_storage_command_group(unsupported, out, 2) == RF_GROUP_UNAVAILABLE);
  uint64_t scope = rf_storage_scope_enter(1);
  check(rf_storage("db.tx_begin", "{\"mode\":\"read\"}"), "{\"ok\":");
  assert(rf_storage_command_group(requests, out, 5) == RF_GROUP_UNAVAILABLE);
  rf_storage_scope_leave(scope);
  check(
      rf_storage(
          "db.migrate",
          "{\"migrations\":[{\"version\":2,\"name\":\"child\",\"statements\":["
          "\"CREATE TABLE child(p INTEGER REFERENCES items(v) DEFERRABLE "
          "INITIALLY DEFERRED)\"]}]}"),
      "{\"ok\":");
  assert(rf_storage_command_group(requests, out, 5) == RF_GROUP_UNAVAILABLE);
  rf_storage_shutdown();
  sqlite3_vfs_unregister(&a);
  sqlite3_vfs_unregister(&b);
  rf_sim_disk_reset(&live);
  rf_sim_disk_reset(&base);
  rf_sim_disk_reset(&frozen);
  printf("One FULL WAL sync, isolated failures, replay, rollback and %u "
         "power-cut boundaries passed.\n",
         before + after);
  return 0;
}
