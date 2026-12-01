/*
 * Focused native test suite for native/checkpoint.h:
 *   - Wake coalescing under a pinned reader (explicit attempt watermark +
 *     bounded time recheck) and eventual checkpoint after reader release.
 *   - Large single transaction (> 1,000 WAL pages) and WAL wrap detection.
 *   - Shutdown / reopen handshake, re-attach (restore path), and recovered DB
 *     integrity & checkpointing.
 *   - Custom VFS fallback retaining SQLite inline autocheckpoint.
 *   - rf_checkpoint_metrics_format formatting & truncation safety.
 */
#include "checkpoint.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

static uint64_t parse_metric(const char *text, const char *name) {
  char needle[128];
  int n = snprintf(needle, sizeof(needle), "roc_web_checkpoint_%s ", name);
  assert(n > 0 && (size_t)n < sizeof(needle));
  const char *p = strstr(text, needle);
  assert(p != NULL);
  return strtoull(p + n, NULL, 10);
}

static void read_metrics(uint64_t *wakes, uint64_t *coalesced, uint64_t *runs,
                         uint64_t *busy, uint64_t *wraps, uint64_t *backfilled,
                         uint64_t *last_log, uint64_t *last_ckpt) {
  char buf[2048];
  size_t len = rf_checkpoint_metrics_format(buf, sizeof(buf));
  assert(len > 0 && len < sizeof(buf));
  buf[len] = '\0';
  if (wakes) *wakes = parse_metric(buf, "wakes_total");
  if (coalesced) *coalesced = parse_metric(buf, "coalesced_total");
  if (runs) *runs = parse_metric(buf, "runs_total");
  if (busy) *busy = parse_metric(buf, "busy_total");
  if (wraps) *wraps = parse_metric(buf, "wraps_total");
  if (backfilled) *backfilled = parse_metric(buf, "backfilled_frames_total");
  if (last_log) *last_log = parse_metric(buf, "last_log_frames");
  if (last_ckpt) *last_ckpt = parse_metric(buf, "last_ckpt_frames");
}

static void exec_ok(sqlite3 *db, const char *sql) {
  char *err = NULL;
  int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "SQL failed (%d): %s\nSQL: %s\n", rc,
            err ? err : sqlite3_errmsg(db), sql);
    sqlite3_free(err);
    abort();
  }
}

static int query_int(sqlite3 *db, const char *sql) {
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  int v = sqlite3_column_int(st, 0);
  sqlite3_finalize(st);
  return v;
}

static void assert_integrity_ok(sqlite3 *db) {
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &st, NULL) ==
         SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  const unsigned char *txt = sqlite3_column_text(st, 0);
  assert(txt != NULL && strcmp((const char *)txt, "ok") == 0);
  sqlite3_finalize(st);
}

static void wal_status(sqlite3 *db, int *out_log, int *out_ckpt) {
#ifdef SQLITE_CHECKPOINT_NOOP
  int n_log = -1, n_ckpt = -1;
  int rc = sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_NOOP, &n_log,
                                     &n_ckpt);
  assert(rc == SQLITE_OK);
  if (out_log) *out_log = n_log;
  if (out_ckpt) *out_ckpt = n_ckpt;
#else
  (void)db;
  uint64_t last_log = 0, last_ckpt = 0;
  read_metrics(NULL, NULL, NULL, NULL, NULL, NULL, &last_log, &last_ckpt);
  if (out_log) *out_log = (int)last_log;
  if (out_ckpt) *out_ckpt = (int)last_ckpt;
#endif
}

static int last_seen_wal_pages(void) {
  uv_mutex_lock(&rf_checkpoints.mutex);
  int pages = rf_checkpoints.last_seen_pages;
  uv_mutex_unlock(&rf_checkpoints.mutex);
  return pages;
}

static int wait_for_runs(uint64_t target_runs, unsigned timeout_ms) {
  uint64_t deadline = uv_hrtime() + (uint64_t)timeout_ms * 1000000ULL;
  while (uv_hrtime() < deadline) {
    uint64_t runs = 0;
    read_metrics(NULL, NULL, &runs, NULL, NULL, NULL, NULL, NULL);
    if (runs >= target_runs)
      return 1;
    uv_sleep(5);
  }
  return 0;
}

static int wait_for_caught_up(sqlite3 *db, int min_frames,
                              unsigned timeout_ms) {
  uint64_t deadline = uv_hrtime() + (uint64_t)timeout_ms * 1000000ULL;
  while (uv_hrtime() < deadline) {
    int n_log = -1, n_ckpt = -1;
    wal_status(db, &n_log, &n_ckpt);
    if (n_log >= min_frames && n_ckpt == n_log)
      return 1;
    uv_sleep(5);
  }
  return 0;
}

static void insert_pages_tx(sqlite3 *db, int start_id, int page_rows) {
  static unsigned char payload[3900];
  if (payload[0] == 0)
    memset(payload, 'A', sizeof(payload));
  sqlite3_stmt *st = NULL;
  exec_ok(db, "BEGIN IMMEDIATE;");
  assert(sqlite3_prepare_v2(db, "INSERT INTO items(id, body) VALUES(?1, ?2);",
                            -1, &st, NULL) == SQLITE_OK);
  for (int i = 0; i < page_rows; i++) {
    sqlite3_bind_int(st, 1, start_id + i);
    sqlite3_bind_blob(st, 2, payload, (int)sizeof(payload), SQLITE_STATIC);
    assert(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_reset(st);
  }
  sqlite3_finalize(st);
  exec_ok(db, "COMMIT;");
}

static void remove_db_files(const char *path) {
  char wal[600], shm[600];
  snprintf(wal, sizeof(wal), "%s-wal", path);
  snprintf(shm, sizeof(shm), "%s-shm", path);
  uv_fs_t req;
  uv_fs_unlink(NULL, &req, path, NULL);
  uv_fs_req_cleanup(&req);
  uv_fs_unlink(NULL, &req, wal, NULL);
  uv_fs_req_cleanup(&req);
  uv_fs_unlink(NULL, &req, shm, NULL);
  uv_fs_req_cleanup(&req);
}

static sqlite3 *open_wal_full(const char *path, const char *vfs) {
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2(
             path, &db,
             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
             vfs) == SQLITE_OK);
  sqlite3_busy_timeout(db, 5000);
  exec_ok(db, "PRAGMA journal_mode = WAL;");
  exec_ok(db, "PRAGMA synchronous = FULL;");
  assert(query_int(db, "PRAGMA synchronous;") == 2);
  exec_ok(db, "CREATE TABLE IF NOT EXISTS items("
              "id INTEGER PRIMARY KEY, body BLOB NOT NULL);");
  return db;
}

static void test_metrics_formatting(void) {
  assert(rf_checkpoint_metrics_format(NULL, 0) == 0);
  char tiny[16];
  assert(rf_checkpoint_metrics_format(tiny, sizeof(tiny)) == sizeof(tiny));
  uint64_t wakes = 99, runs = 99;
  read_metrics(&wakes, NULL, &runs, NULL, NULL, NULL, NULL, NULL);
  assert(wakes == 0 && runs == 0);
}

static void test_pinned_reader_release_large_tx_and_reopen(const char *path) {
  remove_db_files(path);
  sqlite3 *db = open_wal_full(path, NULL);
  assert(checkpoint_attach(db) == 1);

  /* Pin a reader at an early snapshot so PASSIVE checkpoint cannot finish. */
  sqlite3 *pinned = NULL;
  assert(sqlite3_open_v2(path, &pinned,
                         SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX,
                         NULL) == SQLITE_OK);
  exec_ok(pinned, "BEGIN;");
  assert(query_int(pinned, "SELECT COUNT(*) FROM items;") == 0);

  /* Cross 1,000 WAL pages while the reader pins backfill at 0. */
  int next_id = 1;
  insert_pages_tx(db, next_id, 1050);
  next_id += 1050;
  assert(wait_for_runs(1, 3000));

  uint64_t wakes1 = 0, coalesced1 = 0, runs1 = 0, busy1 = 0;
  read_metrics(&wakes1, &coalesced1, &runs1, &busy1, NULL, NULL, NULL, NULL);
  assert(wakes1 == 1 && runs1 == 1 && busy1 >= 1);
  int n_log = -1, n_ckpt = -1;
  wal_status(db, &n_log, &n_ckpt);
  assert(n_log >= 1000 && n_ckpt < n_log);

  /* Issue 60 rapid commits while reader remains pinned (< 250ms recheck).
   * A naive (pages - last_ckpt >= 1000) rule wakes on every commit here;
   * watermark + bounded time recheck must coalesce almost all of them. */
  uint64_t burst_start = uv_hrtime();
  for (int i = 0; i < 60; i++) {
    insert_pages_tx(db, next_id++, 1);
  }
  uint64_t burst_ms = (uv_hrtime() - burst_start) / 1000000ULL;
  uv_sleep(20);

  uint64_t wakes2 = 0, coalesced2 = 0, runs2 = 0, busy2 = 0;
  read_metrics(&wakes2, &coalesced2, &runs2, &busy2, NULL, NULL, NULL, NULL);
  printf("pinned-reader burst: 60 commits in %llums -> wakes=%llu runs=%llu "
         "coalesced=%llu busy=%llu (wal=%d/%d)\n",
         (unsigned long long)burst_ms, (unsigned long long)wakes2,
         (unsigned long long)runs2, (unsigned long long)coalesced2,
         (unsigned long long)busy2, n_ckpt, n_log);
  assert(coalesced2 >= 50);
  assert(runs2 <= 1 + (burst_ms / 200) + 1);
  assert(runs2 < 10);

  /* Pushing past a full +1,000-page stride while the reader is STILL pinned
   * should trigger one bounded stride re-attempt, then coalesce again. */
  insert_pages_tx(db, next_id, 1050);
  next_id += 1050;
  assert(wait_for_runs(runs2 + 1, 3000));
  uint64_t runs3 = 0, coalesced3 = 0;
  read_metrics(NULL, &coalesced3, &runs3, NULL, NULL, NULL, NULL, NULL);
  for (int i = 0; i < 20; i++) {
    insert_pages_tx(db, next_id++, 1);
  }
  uv_sleep(15);
  uint64_t runs4 = 0, coalesced4 = 0;
  read_metrics(NULL, &coalesced4, &runs4, NULL, NULL, NULL, NULL, NULL);
  assert(coalesced4 >= coalesced3 + 15);
  assert(runs4 <= runs3 + 1);

  /* Release the pinned reader, wait past the 250ms bounded recheck interval,
   * and perform ONE small commit: checkpoint must run and catch up fully. */
  exec_ok(pinned, "COMMIT;");
  sqlite3_close(pinned);
  pinned = NULL;

  uv_sleep(300);
  insert_pages_tx(db, next_id++, 1);
  assert(wait_for_runs(runs4 + 1, 3000));
  assert(wait_for_caught_up(db, 2000, 3000));

  uint64_t last_log = 0, last_ckpt = 0, backfilled = 0;
  read_metrics(NULL, NULL, NULL, NULL, NULL, &backfilled, &last_log,
               &last_ckpt);
  assert(last_log >= 1000 && last_ckpt == last_log);
  assert(backfilled >= 1000);

  /* One more commit must wrap the WAL back near frame 1. */
  insert_pages_tx(db, next_id++, 1);
  uint64_t wraps = 0;
  read_metrics(NULL, NULL, NULL, NULL, &wraps, NULL, NULL, NULL);
  assert(wraps >= 1);
  assert(last_seen_wal_pages() < 100);

  /* Mid-WAL pinned reader (~800 frames backfilled, ~250 uncheckpointed):
   * rapid commits coalesce while pinned, and after release + 250ms a single
   * small commit catches up fully even though uncheckpointed < 1,000. */
  insert_pages_tx(db, next_id, 800);
  next_id += 800;
  assert(sqlite3_open_v2(path, &pinned,
                         SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX,
                         NULL) == SQLITE_OK);
  exec_ok(pinned, "BEGIN;");
  assert(query_int(pinned, "SELECT COUNT(*) FROM items;") == next_id - 1);
  uint64_t runs_mid0 = 0;
  read_metrics(NULL, NULL, &runs_mid0, NULL, NULL, NULL, NULL, NULL);
  insert_pages_tx(db, next_id, 300);
  next_id += 300;
  assert(wait_for_runs(runs_mid0 + 1, 3000));
  uint64_t runs_mid1 = 0, coalesced_mid1 = 0;
  read_metrics(NULL, &coalesced_mid1, &runs_mid1, NULL, NULL, NULL, NULL, NULL);
  for (int i = 0; i < 20; i++) {
    insert_pages_tx(db, next_id++, 1);
  }
  uv_sleep(15);
  uint64_t runs_mid2 = 0, coalesced_mid2 = 0;
  read_metrics(NULL, &coalesced_mid2, &runs_mid2, NULL, NULL, NULL, NULL, NULL);
  assert(coalesced_mid2 >= coalesced_mid1 + 15);
  assert(runs_mid2 <= runs_mid1 + 1);
  exec_ok(pinned, "COMMIT;");
  sqlite3_close(pinned);
  pinned = NULL;
  uv_sleep(300);
  insert_pages_tx(db, next_id++, 1);
  assert(wait_for_runs(runs_mid2 + 1, 3000));
  assert(wait_for_caught_up(db, 1000, 3000));
  insert_pages_tx(db, next_id++, 1);
  assert(last_seen_wal_pages() < 100);

  /* Large single transaction (> 1,200 pages) immediately triggers checkpoint
   * and subsequent commit wraps WAL cleanly across multiple back-to-back cycles
   * (exercising wrap detection and in-flight resets). */
  read_metrics(NULL, NULL, NULL, NULL, &wraps, NULL, NULL, NULL);
  for (int cycle = 0; cycle < 3; cycle++) {
    uint64_t runs_before_large = 0;
    read_metrics(NULL, NULL, &runs_before_large, NULL, NULL, NULL, NULL, NULL);
    insert_pages_tx(db, next_id, 1250);
    next_id += 1250;
    assert(wait_for_runs(runs_before_large + 1, 3000));
    assert(wait_for_caught_up(db, 1200, 3000));
    insert_pages_tx(db, next_id++, 1);
    assert(last_seen_wal_pages() < 100);
  }
  uint64_t wraps_after_cycles = 0;
  read_metrics(NULL, NULL, NULL, NULL, &wraps_after_cycles, NULL, NULL, NULL);
  assert(wraps_after_cycles >= wraps + 3);

  /* Back-to-back growing large tx without an intervening small commit:
   * 1,050 pages (full checkpoint), then 1,250 pages (WAL wraps past 1,050).
   * After bounded recheck, one commit catches up and allows WAL wrap. */
  uint64_t runs_grow0 = 0;
  read_metrics(NULL, NULL, &runs_grow0, NULL, NULL, NULL, NULL, NULL);
  insert_pages_tx(db, next_id, 1050);
  next_id += 1050;
  assert(wait_for_runs(runs_grow0 + 1, 3000));
  assert(wait_for_caught_up(db, 1000, 3000));
  insert_pages_tx(db, next_id, 1250);
  next_id += 1250;
  uv_sleep(300);
  uint64_t runs_grow1 = 0;
  read_metrics(NULL, NULL, &runs_grow1, NULL, NULL, NULL, NULL, NULL);
  insert_pages_tx(db, next_id++, 1);
  assert(wait_for_runs(runs_grow1 + 1, 3000));
  assert(wait_for_caught_up(db, 1200, 3000));
  insert_pages_tx(db, next_id++, 1);
  assert(last_seen_wal_pages() < 100);

  /* Re-attach while running (restore path): truncate WAL and re-attach. */
  assert(sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE, NULL,
                                   NULL) == SQLITE_OK);
  assert(checkpoint_attach(db) == 1);
  uint64_t runs_before_restore = 0;
  read_metrics(NULL, NULL, &runs_before_restore, NULL, NULL, NULL, NULL, NULL);
  insert_pages_tx(db, next_id, 1050);
  next_id += 1050;
  assert(wait_for_runs(runs_before_restore + 1, 3000));
  assert(wait_for_caught_up(db, 1000, 3000));

  /* Verify FULL durability pragma never changed. */
  assert(query_int(db, "PRAGMA synchronous;") == 2);
  int expected_rows = next_id - 1;
  assert(query_int(db, "SELECT COUNT(*) FROM items;") == expected_rows);
  assert_integrity_ok(db);

  /* Shutdown handshake + idempotent double close. */
  checkpoint_close();
  checkpoint_close();
  assert(sqlite3_close(db) == SQLITE_OK);
  db = NULL;

  /* Reopen the recovered DB and verify data + fresh checkpointing. */
  db = open_wal_full(path, NULL);
  assert(query_int(db, "SELECT COUNT(*) FROM items;") == expected_rows);
  assert_integrity_ok(db);
  assert(checkpoint_attach(db) == 1);

  insert_pages_tx(db, next_id, 1050);
  next_id += 1050;
  assert(wait_for_runs(1, 3000));
  assert(wait_for_caught_up(db, 1000, 3000));
  expected_rows = next_id - 1;
  assert(query_int(db, "SELECT COUNT(*) FROM items;") == expected_rows);
  assert_integrity_ok(db);

  uint64_t final_wakes = 0, final_runs = 0, final_backfilled = 0;
  read_metrics(&final_wakes, NULL, &final_runs, NULL, NULL, &final_backfilled,
               NULL, NULL);
  printf("reopened DB check: rows=%d wakes=%llu runs=%llu backfilled=%llu\n",
         expected_rows, (unsigned long long)final_wakes,
         (unsigned long long)final_runs, (unsigned long long)final_backfilled);
  assert(final_runs >= 1 && final_backfilled >= 1000);

  checkpoint_close();
  assert(sqlite3_close(db) == SQLITE_OK);
  remove_db_files(path);
}

/* Custom VFS passthrough to confirm non-unix/win32 keeps inline autocheckpoint. */
static sqlite3_vfs *g_base_vfs = NULL;
static sqlite3_vfs g_custom_vfs;

static int cv_open(sqlite3_vfs *v, sqlite3_filename z, sqlite3_file *f,
                   int flags, int *o) {
  (void)v;
  return g_base_vfs->xOpen(g_base_vfs, z, f, flags, o);
}
static int cv_delete(sqlite3_vfs *v, const char *z, int s) {
  (void)v;
  return g_base_vfs->xDelete(g_base_vfs, z, s);
}
static int cv_access(sqlite3_vfs *v, const char *z, int f, int *r) {
  (void)v;
  return g_base_vfs->xAccess(g_base_vfs, z, f, r);
}
static int cv_fullpathname(sqlite3_vfs *v, const char *z, int n, char *o) {
  (void)v;
  return g_base_vfs->xFullPathname(g_base_vfs, z, n, o);
}
static int cv_randomness(sqlite3_vfs *v, int n, char *o) {
  (void)v;
  return g_base_vfs->xRandomness(g_base_vfs, n, o);
}
static int cv_sleep(sqlite3_vfs *v, int u) {
  (void)v;
  return g_base_vfs->xSleep(g_base_vfs, u);
}
static int cv_currenttime(sqlite3_vfs *v, double *t) {
  (void)v;
  return g_base_vfs->xCurrentTime(g_base_vfs, t);
}
static int cv_currenttime64(sqlite3_vfs *v, sqlite3_int64 *t) {
  (void)v;
  return g_base_vfs->xCurrentTimeInt64(g_base_vfs, t);
}
static int cv_getlasterror(sqlite3_vfs *v, int n, char *b) {
  (void)v;
  return g_base_vfs->xGetLastError(g_base_vfs, n, b);
}

static void test_custom_vfs_fallback(const char *path) {
  remove_db_files(path);
  g_base_vfs = sqlite3_vfs_find(NULL);
  assert(g_base_vfs != NULL);
  memset(&g_custom_vfs, 0, sizeof(g_custom_vfs));
  g_custom_vfs.iVersion = 2;
  g_custom_vfs.szOsFile = g_base_vfs->szOsFile;
  g_custom_vfs.mxPathname = g_base_vfs->mxPathname;
  g_custom_vfs.zName = "rf_test_custom_vfs";
  g_custom_vfs.xOpen = cv_open;
  g_custom_vfs.xDelete = cv_delete;
  g_custom_vfs.xAccess = cv_access;
  g_custom_vfs.xFullPathname = cv_fullpathname;
  g_custom_vfs.xRandomness = cv_randomness;
  g_custom_vfs.xSleep = cv_sleep;
  g_custom_vfs.xCurrentTime = cv_currenttime;
  g_custom_vfs.xCurrentTimeInt64 = cv_currenttime64;
  g_custom_vfs.xGetLastError = cv_getlasterror;
  assert(sqlite3_vfs_register(&g_custom_vfs, 0) == SQLITE_OK);

  sqlite3 *db = open_wal_full(path, "rf_test_custom_vfs");
  assert(checkpoint_attach(db) == 1);
  assert(rf_checkpoints.running == 0);
  assert(query_int(db, "PRAGMA wal_autocheckpoint;") == RF_CHECKPOINT_PAGES);
  insert_pages_tx(db, 1, 1050);
#ifdef SQLITE_CHECKPOINT_NOOP
  int n_log = -1, n_ckpt = -1;
  wal_status(db, &n_log, &n_ckpt);
  assert(n_log >= 1000 && n_ckpt == n_log);
#endif
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(sqlite3_vfs_unregister(&g_custom_vfs) == SQLITE_OK);
  remove_db_files(path);
}

int main(void) {
  char tmpdir[384];
  size_t len = sizeof(tmpdir);
  assert(uv_os_tmpdir(tmpdir, &len) == 0);
  char db1[512], db2[512];
  unsigned pid = (unsigned)uv_os_getpid();
  snprintf(db1, sizeof(db1), "%s/rf_checkpoint_test_%u_a.sqlite", tmpdir, pid);
  snprintf(db2, sizeof(db2), "%s/rf_checkpoint_test_%u_b.sqlite", tmpdir, pid);

  test_metrics_formatting();
  test_pinned_reader_release_large_tx_and_reopen(db1);
  test_custom_vfs_fallback(db2);
  printf("checkpoint_test: all assertions passed.\n");
  return 0;
}
