#ifndef RF_CHECKPOINT_H
#define RF_CHECKPOINT_H
/* SQLite's WAL commit hook runs on the writer. Copy committed WAL pages into
 * the main database from a separate connection so filesystem checkpoint I/O
 * cannot occupy the application writer. The writer still syncs FULL commits. */
#include <sqlite3.h>
#include <string.h>
#include <uv.h>

static struct {
  uv_mutex_t mutex;
  uv_cond_t ready;
  uv_thread_t worker;
  char *path;
  int running, pending, stop;
} rf_checkpoints;
static uv_once_t checkpoint_once = UV_ONCE_INIT;

static void checkpoint_init(void) {
  if (uv_mutex_init(&rf_checkpoints.mutex) ||
      uv_cond_init(&rf_checkpoints.ready))
    abort();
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
    rf_checkpoints.pending = 0;
    uv_mutex_unlock(&rf_checkpoints.mutex);
    if (!reader) {
      if (sqlite3_open_v2(rf_checkpoints.path, &reader, SQLITE_OPEN_READWRITE,
                          NULL) != SQLITE_OK ||
          sqlite3_exec(reader, "PRAGMA user_version", NULL, NULL, NULL) !=
              SQLITE_OK) {
        sqlite3_close(reader);
        reader = NULL;
      }
    }
    if (reader)
      (void)sqlite3_wal_checkpoint_v2(reader, "main", SQLITE_CHECKPOINT_PASSIVE,
                                      NULL, NULL);
    uv_mutex_lock(&rf_checkpoints.mutex);
  }
  uv_mutex_unlock(&rf_checkpoints.mutex);
  sqlite3_close(reader);
}
static int checkpoint_wake(void *arg, sqlite3 *writer, const char *name,
                           int pages) {
  (void)arg;
  (void)writer;
  if (pages >= 1000 && !strcmp(name, "main")) {
    uv_mutex_lock(&rf_checkpoints.mutex);
    rf_checkpoints.pending = 1;
    uv_cond_signal(&rf_checkpoints.ready);
    uv_mutex_unlock(&rf_checkpoints.mutex);
  }
  return SQLITE_OK;
}
static int checkpoint_attach(sqlite3 *db) {
  sqlite3_vfs *vfs = NULL;
  if (sqlite3_file_control(db, "main", SQLITE_FCNTL_VFS_POINTER, &vfs) !=
          SQLITE_OK ||
      !vfs || (strcmp(vfs->zName, "unix") && strcmp(vfs->zName, "win32")))
    return sqlite3_wal_autocheckpoint(db, 1000) == SQLITE_OK;
  uv_once(&checkpoint_once, checkpoint_init);
  uv_mutex_lock(&rf_checkpoints.mutex);
  if (!rf_checkpoints.running) {
    rf_checkpoints.path =
        sqlite3_mprintf("%s", sqlite3_db_filename(db, "main"));
    if (rf_checkpoints.path) {
      rf_checkpoints.stop = 0;
      rf_checkpoints.pending = 0;
      rf_checkpoints.running = uv_thread_create(&rf_checkpoints.worker,
                                                checkpoint_worker, NULL) == 0;
      if (!rf_checkpoints.running) {
        sqlite3_free(rf_checkpoints.path);
        rf_checkpoints.path = NULL;
      }
    }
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
  rf_checkpoints.stop = 1;
  uv_cond_signal(&rf_checkpoints.ready);
  uv_mutex_unlock(&rf_checkpoints.mutex);
  if (running) {
    uv_thread_join(&rf_checkpoints.worker);
    sqlite3_free(rf_checkpoints.path);
    rf_checkpoints.path = NULL;
    rf_checkpoints.running = 0;
  }
}
#endif
