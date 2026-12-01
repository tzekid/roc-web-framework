/*
 * A deterministic single-process SQLite WAL power-cut test against the
 * volatile/synced virtual test disk in tests/sim_vfs.h.
 */
#include "sim_vfs.h"

static void execute(sqlite3 *db, const char *sql) {
  char *err = NULL;
  if (sqlite3_exec(db, sql, NULL, NULL, &err)) {
    fprintf(stderr, "%s: %s\n", sql, err);
    abort();
  }
}
static int scalar(sqlite3 *db, const char *sql) {
  sqlite3_stmt *s = NULL;
  assert(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
  assert(sqlite3_step(s) == SQLITE_ROW);
  int val = sqlite3_column_int(s, 0);
  sqlite3_finalize(s);
  return val;
}
static sqlite3 *open_db(const char *vfs) {
  sqlite3 *d = NULL;
  assert(sqlite3_open_v2("sim.db", &d,
                         SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                         vfs) == SQLITE_OK);
  return d;
}
int main(void) {
  rf_sim_disk live = {0}, frozen = {0}, base = {0};
  sqlite3_vfs a = rf_sim_make_vfs("rf-live", &live),
              b = rf_sim_make_vfs("rf-recovered", &frozen);
  assert(sqlite3_vfs_register(&a, 0) == SQLITE_OK &&
         sqlite3_vfs_register(&b, 0) == SQLITE_OK);
  sqlite3 *d = open_db(a.zName);
  execute(d, "PRAGMA page_size=512;PRAGMA journal_mode=WAL;PRAGMA "
             "synchronous=FULL;CREATE TABLE items(value BLOB);CREATE TABLE "
             "revision(value INTEGER);");
  assert(scalar(d, "SELECT journal_mode='wal' FROM pragma_journal_mode") == 1);
  sqlite3_close(d);
  /* Start every trial from a cleanly shut down disk, including directory
   * metadata for the removed setup journal and checkpointed WAL. */
  rf_sim_disk_sync_all(&live);
  rf_sim_disk_snapshot(&live, &base);
  unsigned before = 0, after = 0;
  for (unsigned seed = 1; seed <= 1000; seed++) {
    rf_sim_disk_snapshot(&base, &live);
    live.seed = seed;
    d = open_db(a.zName);
    execute(d, "PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0");
    live.ticks = 0;
    live.cut = 1 + (seed % 72);
    live.cut_fired = 0;
    live.snapshot = &frozen;
    execute(d, "BEGIN IMMEDIATE; INSERT INTO items VALUES(zeroblob(4096)); "
               "INSERT INTO revision VALUES(1); COMMIT;");
    if (!live.cut_fired)
      rf_sim_disk_snapshot(&live, &frozen);
    live.snapshot = NULL;
    sqlite3_close(d);
    sqlite3 *r = open_db(b.zName);
    int items = scalar(r, "SELECT count(*) FROM items"),
        revs = scalar(r, "SELECT count(*) FROM revision");
    assert(items == revs && (items == 0 || items == 1));
    assert(
        scalar(r, "SELECT integrity_check='ok' FROM pragma_integrity_check") ==
        1);
    if (items)
      after++;
    else
      before++;
    sqlite3_close(r);
  }
  assert(before && after);
  printf("1000 simulated WAL power cuts: %u before durable commit, %u after; "
         "data and revision agree after every reopen.\n",
         before, after);
  sqlite3_vfs_unregister(&a);
  sqlite3_vfs_unregister(&b);
  rf_sim_disk_reset(&live);
  rf_sim_disk_reset(&frozen);
  rf_sim_disk_reset(&base);
  return 0;
}
