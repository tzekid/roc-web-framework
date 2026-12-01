#ifndef RF_CHECKPOINT_H
#define RF_CHECKPOINT_H
/* SQLite's WAL commit hook runs on the writer. Copy committed WAL pages into
 * the main database from a separate connection so filesystem checkpoint I/O
 * cannot occupy the application writer. The writer still syncs FULL commits. */
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

#define RF_CHECKPOINT_PAGES 1000
#define RF_CHECKPOINT_RECHECK_NS 250000000ULL

#ifdef __cplusplus
extern "C" {
#endif
size_t rf_checkpoint_metrics_format(char *out, size_t cap);
#ifdef __cplusplus
}
#endif

typedef struct {
  uint64_t wakes_total;
  uint64_t coalesced_total;
  uint64_t runs_total;
  uint64_t busy_total;
  uint64_t wraps_total;
  uint64_t backfilled_frames_total;
  uint64_t work_ns_total;
  uint64_t work_ns_max;
  uint64_t last_log_frames;
  uint64_t last_ckpt_frames;
} rf_checkpoint_stats;

static struct {
  uv_mutex_t mutex;
  uv_cond_t ready;
  uv_thread_t worker;
  char *path;
  int running, pending, in_flight, reopen, stop;
  int last_seen_pages, last_attempt_pages, last_log_pages, last_ckpt_pages;
  uint64_t last_attempt_ns;
  uint64_t wrap_gen;
  rf_checkpoint_stats stats;
} rf_checkpoints;
static uv_once_t checkpoint_once = UV_ONCE_INIT;

static void checkpoint_init(void) {
  if (uv_mutex_init(&rf_checkpoints.mutex) ||
      uv_cond_init(&rf_checkpoints.ready))
    abort();
}

static void checkpoint_reset_watermarks_locked(void) {
  rf_checkpoints.last_seen_pages = 0;
  rf_checkpoints.last_attempt_pages = 0;
  rf_checkpoints.last_log_pages = 0;
  rf_checkpoints.last_ckpt_pages = 0;
  rf_checkpoints.last_attempt_ns = 0;
  rf_checkpoints.wrap_gen++;
}

static int checkpoint_should_wake_locked(int pages, uint64_t now) {
  if (pages < RF_CHECKPOINT_PAGES)
    return 0;
  if (pages <= rf_checkpoints.last_ckpt_pages)
    return 0;
  if (pages - rf_checkpoints.last_attempt_pages >= RF_CHECKPOINT_PAGES)
    return 1;
  if (rf_checkpoints.last_attempt_ns > 0 &&
      now >= rf_checkpoints.last_attempt_ns &&
      (now - rf_checkpoints.last_attempt_ns) >= RF_CHECKPOINT_RECHECK_NS)
    return 1;
  return 0;
}

static void checkpoint_worker(void *arg) {
  (void)arg;
  sqlite3 *reader = NULL;
  uv_mutex_lock(&rf_checkpoints.mutex);
  for (;;) {
    while (!rf_checkpoints.stop && !rf_checkpoints.pending)
      uv_cond_wait(&rf_checkpoints.ready, &rf_checkpoints.mutex);
    if (rf_checkpoints.stop)
      break;
    int do_reopen = rf_checkpoints.reopen;
    rf_checkpoints.reopen = 0;
    char *path_copy = (!reader || do_reopen) && rf_checkpoints.path
                          ? sqlite3_mprintf("%s", rf_checkpoints.path)
                          : NULL;
    uint64_t attempt_gen = rf_checkpoints.wrap_gen;
    int attempt_pages = rf_checkpoints.last_seen_pages;
    int prev_ckpt = rf_checkpoints.last_ckpt_pages;
    rf_checkpoints.pending = 0;
    rf_checkpoints.in_flight = 1;
    uv_mutex_unlock(&rf_checkpoints.mutex);

    if (do_reopen && reader) {
      sqlite3_close(reader);
      reader = NULL;
    }
    if (!reader && path_copy) {
      if (sqlite3_open_v2(path_copy, &reader, SQLITE_OPEN_READWRITE, NULL) !=
              SQLITE_OK ||
          sqlite3_exec(reader, "PRAGMA user_version", NULL, NULL, NULL) !=
              SQLITE_OK) {
        sqlite3_close(reader);
        reader = NULL;
      }
    }
    sqlite3_free(path_copy);

    int n_log = -1, n_ckpt = -1;
    int rc = SQLITE_ERROR;
    uint64_t begin_ns = uv_hrtime();
    if (reader) {
      rc = sqlite3_wal_checkpoint_v2(reader, "main", SQLITE_CHECKPOINT_PASSIVE,
                                     &n_log, &n_ckpt);
      if (rc != SQLITE_OK && rc != SQLITE_BUSY) {
        sqlite3_close(reader);
        reader = NULL;
      }
    }
    uint64_t finish_ns = uv_hrtime();
    uint64_t work_ns = finish_ns >= begin_ns ? (finish_ns - begin_ns) : 0;

    uv_mutex_lock(&rf_checkpoints.mutex);
    rf_checkpoints.in_flight = 0;
    rf_checkpoints.stats.runs_total++;
    rf_checkpoints.stats.work_ns_total += work_ns;
    if (work_ns > rf_checkpoints.stats.work_ns_max)
      rf_checkpoints.stats.work_ns_max = work_ns;
    if (rc != SQLITE_OK || n_log < 0 || n_ckpt < 0 ||
        (n_log > 0 && n_ckpt < n_log))
      rf_checkpoints.stats.busy_total++;
    if (rc == SQLITE_OK && n_log >= 0 && n_ckpt >= 0) {
      rf_checkpoints.stats.last_log_frames = (uint64_t)n_log;
      rf_checkpoints.stats.last_ckpt_frames = (uint64_t)n_ckpt;
      if (n_ckpt > prev_ckpt)
        rf_checkpoints.stats.backfilled_frames_total +=
            (uint64_t)(n_ckpt - prev_ckpt);
      else if (n_ckpt > 0 && n_log < prev_ckpt)
        rf_checkpoints.stats.backfilled_frames_total += (uint64_t)n_ckpt;
    }
    if (attempt_gen == rf_checkpoints.wrap_gen) {
      if (rc == SQLITE_OK && n_log >= 0 && n_ckpt >= 0) {
        if (n_log == 0) {
          rf_checkpoints.last_log_pages = 0;
          rf_checkpoints.last_ckpt_pages = 0;
          rf_checkpoints.last_attempt_pages = 0;
          rf_checkpoints.last_attempt_ns = 0;
        } else {
          rf_checkpoints.last_log_pages = n_log;
          rf_checkpoints.last_ckpt_pages = n_ckpt;
          rf_checkpoints.last_attempt_pages = n_log;
          rf_checkpoints.last_attempt_ns = finish_ns;
        }
      } else {
        rf_checkpoints.last_attempt_pages = attempt_pages;
        rf_checkpoints.last_attempt_ns = finish_ns;
      }
    }
    if (!rf_checkpoints.stop && !rf_checkpoints.pending &&
        checkpoint_should_wake_locked(rf_checkpoints.last_seen_pages,
                                      finish_ns)) {
      rf_checkpoints.pending = 1;
      rf_checkpoints.stats.wakes_total++;
    }
  }
  uv_mutex_unlock(&rf_checkpoints.mutex);
  sqlite3_close(reader);
}

static int checkpoint_wake(void *arg, sqlite3 *writer, const char *name,
                           int pages) {
  (void)arg;
  (void)writer;
  if (strcmp(name, "main") != 0)
    return SQLITE_OK;
  uint64_t now = uv_hrtime();
  uv_mutex_lock(&rf_checkpoints.mutex);
  if (rf_checkpoints.last_seen_pages > 0 &&
      pages <= rf_checkpoints.last_seen_pages) {
    rf_checkpoints.stats.wraps_total++;
    checkpoint_reset_watermarks_locked();
    if (!rf_checkpoints.in_flight && pages < RF_CHECKPOINT_PAGES)
      rf_checkpoints.pending = 0;
  }
  rf_checkpoints.last_seen_pages = pages;
  if (pages >= RF_CHECKPOINT_PAGES) {
    if (!rf_checkpoints.in_flight && !rf_checkpoints.pending &&
        checkpoint_should_wake_locked(pages, now)) {
      rf_checkpoints.pending = 1;
      rf_checkpoints.stats.wakes_total++;
      uv_cond_signal(&rf_checkpoints.ready);
    } else {
      rf_checkpoints.stats.coalesced_total++;
    }
  }
  uv_mutex_unlock(&rf_checkpoints.mutex);
  return SQLITE_OK;
}

static int checkpoint_attach(sqlite3 *db) {
  sqlite3_vfs *vfs = NULL;
  if (sqlite3_file_control(db, "main", SQLITE_FCNTL_VFS_POINTER, &vfs) !=
          SQLITE_OK ||
      !vfs || (strcmp(vfs->zName, "unix") && strcmp(vfs->zName, "win32")))
    return sqlite3_wal_autocheckpoint(db, RF_CHECKPOINT_PAGES) == SQLITE_OK;
  const char *fname = sqlite3_db_filename(db, "main");
  if (!fname || !*fname)
    return sqlite3_wal_autocheckpoint(db, RF_CHECKPOINT_PAGES) == SQLITE_OK;
  uv_once(&checkpoint_once, checkpoint_init);
  uv_mutex_lock(&rf_checkpoints.mutex);
  if (!rf_checkpoints.running) {
    rf_checkpoints.path = sqlite3_mprintf("%s", fname);
    if (rf_checkpoints.path) {
      rf_checkpoints.stop = 0;
      rf_checkpoints.pending = 0;
      rf_checkpoints.in_flight = 0;
      rf_checkpoints.reopen = 0;
      checkpoint_reset_watermarks_locked();
      memset(&rf_checkpoints.stats, 0, sizeof(rf_checkpoints.stats));
      rf_checkpoints.running = uv_thread_create(&rf_checkpoints.worker,
                                                checkpoint_worker, NULL) == 0;
      if (!rf_checkpoints.running) {
        sqlite3_free(rf_checkpoints.path);
        rf_checkpoints.path = NULL;
      }
    }
  } else {
    char *next_path = sqlite3_mprintf("%s", fname);
    if (next_path) {
      sqlite3_free(rf_checkpoints.path);
      rf_checkpoints.path = next_path;
    }
    rf_checkpoints.reopen = 1;
    rf_checkpoints.pending = 0;
    checkpoint_reset_watermarks_locked();
  }
  int ok = rf_checkpoints.running;
  uv_mutex_unlock(&rf_checkpoints.mutex);
  if (ok)
    sqlite3_wal_hook(db, checkpoint_wake, NULL);
  return ok;
}

static void checkpoint_close(void) {
  uv_once(&checkpoint_once, checkpoint_init);
  uv_mutex_lock(&rf_checkpoints.mutex);
  int running = rf_checkpoints.running;
  if (running) {
    rf_checkpoints.stop = 1;
    rf_checkpoints.pending = 0;
    checkpoint_reset_watermarks_locked();
    uv_cond_signal(&rf_checkpoints.ready);
  }
  uv_mutex_unlock(&rf_checkpoints.mutex);
  if (running) {
    uv_thread_join(&rf_checkpoints.worker);
    uv_mutex_lock(&rf_checkpoints.mutex);
    sqlite3_free(rf_checkpoints.path);
    rf_checkpoints.path = NULL;
    rf_checkpoints.running = 0;
    rf_checkpoints.stop = 0;
    rf_checkpoints.pending = 0;
    rf_checkpoints.in_flight = 0;
    rf_checkpoints.reopen = 0;
    checkpoint_reset_watermarks_locked();
    uv_mutex_unlock(&rf_checkpoints.mutex);
  }
}

size_t rf_checkpoint_metrics_format(char *out, size_t cap) {
  if (!out || cap == 0)
    return 0;
  uv_once(&checkpoint_once, checkpoint_init);
  uv_mutex_lock(&rf_checkpoints.mutex);
  rf_checkpoint_stats snap = rf_checkpoints.stats;
  uv_mutex_unlock(&rf_checkpoints.mutex);
  const struct {
    const char *name;
    uint64_t value;
  } values[] = {
      {"wakes_total", snap.wakes_total},
      {"coalesced_total", snap.coalesced_total},
      {"runs_total", snap.runs_total},
      {"busy_total", snap.busy_total},
      {"wraps_total", snap.wraps_total},
      {"backfilled_frames_total", snap.backfilled_frames_total},
      {"work_nanoseconds_total", snap.work_ns_total},
      {"work_nanoseconds_max", snap.work_ns_max},
      {"last_log_frames", snap.last_log_frames},
      {"last_ckpt_frames", snap.last_ckpt_frames},
  };
  size_t used = 0;
  for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
    int n = snprintf(out + used, cap - used, "roc_web_checkpoint_%s %llu\n",
                     values[i].name, (unsigned long long)values[i].value);
    if (n < 0 || (size_t)n >= cap - used)
      return cap;
    used += (size_t)n;
  }
  return used;
}
#endif
