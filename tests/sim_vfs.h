#ifndef ROC_WEB_SIM_VFS_H
#define ROC_WEB_SIM_VFS_H

/*
 * Reusable deterministic in-process virtual SQLite disk VFS.
 *
 * Each virtual file maintains both a volatile image (`now`) and the last
 * durably synced image (`synced`). Crash snapshots (`rf_sim_disk_snapshot`)
 * copy synced bytes only and start with empty WAL shared memory and cleared
 * lock tables, accurately modeling sudden power loss and reboot recovery.
 *
 * Supports multi-connection WAL access (writer + pooled readers), faithful
 * SQLite file/SHM locking, deterministic PRNG/clock, armed power-cut tick
 * snapshots, and optional one-shot write/sync I/O fault injection.
 */

#include <assert.h>
#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RF_SIM_DISK_FILES 32u
#define RF_SIM_DISK_REGIONS 16
#define RF_SIM_DISK_MAX_BYTES (16u * 1024u * 1024u)

typedef struct {
  unsigned char *p;
  size_t n;
  int exists;
} rf_sim_image;

typedef struct {
  char name[256];
  rf_sim_image now;
  rf_sim_image synced;
  void *shm[RF_SIM_DISK_REGIONS];
  uint32_t open_count;
  uint32_t file_shared;
  uint8_t file_reserved;
  uint8_t file_pending;
  uint8_t file_excl;
  uint32_t shm_shared[SQLITE_SHM_NLOCK];
  uint8_t shm_excl_mask;
} rf_sim_entry;

typedef struct rf_sim_disk {
  rf_sim_entry files[RF_SIM_DISK_FILES];
  unsigned seed;
  unsigned clock;
  unsigned cut;
  unsigned ticks;
  unsigned temp;
  int cut_fired;
  int fail_write_once;
  int fail_sync_once;
  struct rf_sim_disk *snapshot;
} rf_sim_disk;

typedef struct {
  sqlite3_file base;
  rf_sim_disk *owner;
  rf_sim_entry *entry;
  int remove;
  int lock;
  uint8_t shm_shared_mask;
  uint8_t shm_excl_mask;
} rf_sim_file;

static void rf_sim_replace(rf_sim_image *img, const unsigned char *p, size_t n,
                           int exists) {
  unsigned char *v = NULL;
  if (n > 0) {
    v = (unsigned char *)malloc(n);
    assert(v != NULL);
    memcpy(v, p, n);
  }
  free(img->p);
  img->p = v;
  img->n = n;
  img->exists = exists;
}

static void rf_sim_disk_reset(rf_sim_disk *d) {
  for (unsigned i = 0; i < RF_SIM_DISK_FILES; i++) {
    free(d->files[i].now.p);
    free(d->files[i].synced.p);
    for (int j = 0; j < RF_SIM_DISK_REGIONS; j++) {
      free(d->files[i].shm[j]);
    }
  }
  memset(d, 0, sizeof(*d));
}

static void rf_sim_disk_sync_all(rf_sim_disk *d) {
  for (unsigned i = 0; i < RF_SIM_DISK_FILES; i++) {
    rf_sim_entry *e = &d->files[i];
    rf_sim_replace(&e->synced, e->now.p, e->now.n, e->now.exists);
  }
}

static void rf_sim_disk_snapshot(const rf_sim_disk *src, rf_sim_disk *dst) {
  if (src == dst) {
    return;
  }
  rf_sim_disk_reset(dst);
  dst->seed = src->seed;
  dst->clock = src->clock;
  for (unsigned i = 0; i < RF_SIM_DISK_FILES; i++) {
    const rf_sim_entry *a = &src->files[i];
    rf_sim_entry *b = &dst->files[i];
    memcpy(b->name, a->name, sizeof(b->name));
    rf_sim_replace(&b->now, a->synced.p, a->synced.n, a->synced.exists);
    rf_sim_replace(&b->synced, a->synced.p, a->synced.n, a->synced.exists);
  }
}

static void rf_sim_tick(rf_sim_disk *d) {
  d->ticks++;
  if (d->snapshot && !d->cut_fired && d->ticks == d->cut) {
    rf_sim_disk_snapshot(d, d->snapshot);
    d->cut_fired = 1;
  }
}

static rf_sim_entry *rf_sim_find(rf_sim_disk *d, const char *name, int create) {
  rf_sim_entry *unused = NULL;
  for (unsigned i = 0; i < RF_SIM_DISK_FILES; i++) {
    rf_sim_entry *e = &d->files[i];
    if (name && e->name[0] && strcmp(e->name, name) == 0) {
      return e;
    }
    if (!e->name[0] && !unused) {
      unused = e;
    }
  }
  if (!create || !unused || !name || strlen(name) >= sizeof(unused->name)) {
    return NULL;
  }
  strcpy(unused->name, name);
  return unused;
}

static rf_sim_file *rf_sim_of(sqlite3_file *f) { return (rf_sim_file *)f; }

static void rf_sim_release_shm_locks(rf_sim_file *o) {
  rf_sim_entry *e = o->entry;
  if (!e) {
    return;
  }
  if (o->shm_excl_mask) {
    e->shm_excl_mask &= (uint8_t)~o->shm_excl_mask;
    o->shm_excl_mask = 0;
  }
  if (o->shm_shared_mask) {
    for (int i = 0; i < SQLITE_SHM_NLOCK; i++) {
      uint8_t bit = (uint8_t)(1u << (unsigned)i);
      if (o->shm_shared_mask & bit) {
        if (e->shm_shared[i] > 0) {
          e->shm_shared[i]--;
        }
      }
    }
    o->shm_shared_mask = 0;
  }
}

static int rf_sim_unlock(sqlite3_file *f, int level) {
  rf_sim_file *o = rf_sim_of(f);
  rf_sim_entry *e = o->entry;
  if (o->lock <= level) {
    return SQLITE_OK;
  }
  if (o->lock >= SQLITE_LOCK_EXCLUSIVE && level < SQLITE_LOCK_EXCLUSIVE) {
    e->file_excl = 0;
  }
  if (o->lock >= SQLITE_LOCK_PENDING && level < SQLITE_LOCK_PENDING) {
    e->file_pending = 0;
  }
  if (o->lock >= SQLITE_LOCK_RESERVED && level < SQLITE_LOCK_RESERVED) {
    e->file_reserved = 0;
  }
  if (o->lock >= SQLITE_LOCK_SHARED && level < SQLITE_LOCK_SHARED) {
    if (e->file_shared > 0) {
      e->file_shared--;
    }
  }
  o->lock = level;
  return SQLITE_OK;
}

static int rf_sim_lock(sqlite3_file *f, int level) {
  rf_sim_file *o = rf_sim_of(f);
  rf_sim_entry *e = o->entry;
  if (o->lock >= level) {
    return SQLITE_OK;
  }
  if (o->lock == SQLITE_LOCK_NONE) {
    if (e->file_pending || e->file_excl) {
      return SQLITE_BUSY;
    }
    e->file_shared++;
    o->lock = SQLITE_LOCK_SHARED;
    if (level == SQLITE_LOCK_SHARED) {
      return SQLITE_OK;
    }
  }
  if (level == SQLITE_LOCK_RESERVED) {
    if (e->file_reserved) {
      return SQLITE_BUSY;
    }
    e->file_reserved = 1;
    o->lock = SQLITE_LOCK_RESERVED;
    return SQLITE_OK;
  }
  if (level >= SQLITE_LOCK_PENDING && o->lock < SQLITE_LOCK_PENDING) {
    if (e->file_pending) {
      return SQLITE_BUSY;
    }
    e->file_pending = 1;
    o->lock = SQLITE_LOCK_PENDING;
  }
  if (level == SQLITE_LOCK_EXCLUSIVE) {
    if (e->file_excl || e->file_shared > 1u) {
      return SQLITE_BUSY;
    }
    e->file_excl = 1;
    o->lock = SQLITE_LOCK_EXCLUSIVE;
  }
  return SQLITE_OK;
}

static int rf_sim_reserved(sqlite3_file *f, int *out) {
  rf_sim_entry *e = rf_sim_of(f)->entry;
  *out = (e->file_reserved != 0 || e->file_pending != 0 || e->file_excl != 0)
             ? 1
             : 0;
  return SQLITE_OK;
}

static int rf_sim_close(sqlite3_file *f) {
  rf_sim_file *o = rf_sim_of(f);
  rf_sim_unlock(f, SQLITE_LOCK_NONE);
  rf_sim_release_shm_locks(o);
  if (o->entry && o->entry->open_count > 0) {
    o->entry->open_count--;
  }
  if (o->remove && o->entry) {
    rf_sim_replace(&o->entry->now, NULL, 0, 0);
    rf_sim_replace(&o->entry->synced, NULL, 0, 0);
  }
  o->base.pMethods = NULL;
  return SQLITE_OK;
}

static int rf_sim_read(sqlite3_file *f, void *out, int count,
                       sqlite3_int64 off) {
  rf_sim_image *img = &rf_sim_of(f)->entry->now;
  if (off < 0 || count < 0) {
    return SQLITE_IOERR_READ;
  }
  size_t pos = (size_t)off;
  size_t n = pos < img->n ? img->n - pos : 0;
  if (n > (size_t)count) {
    n = (size_t)count;
  }
  if (n > 0) {
    memcpy(out, img->p + pos, n);
  }
  if (n < (size_t)count) {
    memset((unsigned char *)out + n, 0, (size_t)count - n);
    return SQLITE_IOERR_SHORT_READ;
  }
  return SQLITE_OK;
}

static int rf_sim_resize(rf_sim_image *img, size_t n) {
  if (n > RF_SIM_DISK_MAX_BYTES) {
    return SQLITE_FULL;
  }
  if (n == img->n) {
    return SQLITE_OK;
  }
  unsigned char *p = (unsigned char *)realloc(img->p, n ? n : 1u);
  if (!p) {
    return SQLITE_NOMEM;
  }
  if (n > img->n) {
    memset(p + img->n, 0, n - img->n);
  }
  img->p = p;
  img->n = n;
  return SQLITE_OK;
}

static int rf_sim_write(sqlite3_file *f, const void *in, int n,
                        sqlite3_int64 off) {
  rf_sim_file *o = rf_sim_of(f);
  if (o->owner->fail_write_once != 0) {
    int rc = o->owner->fail_write_once;
    o->owner->fail_write_once = 0;
    return rc;
  }
  rf_sim_image *img = &o->entry->now;
  if (off < 0 || n < 0 || (uint64_t)off > RF_SIM_DISK_MAX_BYTES ||
      (uint64_t)n > RF_SIM_DISK_MAX_BYTES - (uint64_t)off) {
    return SQLITE_FULL;
  }
  size_t end = (size_t)off + (size_t)n;
  if (end > img->n) {
    int rc = rf_sim_resize(img, end);
    if (rc != SQLITE_OK) {
      return rc;
    }
  }
  if (n > 0) {
    memcpy(img->p + off, in, (size_t)n);
  }
  rf_sim_tick(o->owner);
  return SQLITE_OK;
}

static int rf_sim_truncate(sqlite3_file *f, sqlite3_int64 n) {
  if (n < 0) {
    return SQLITE_IOERR_TRUNCATE;
  }
  int rc = rf_sim_resize(&rf_sim_of(f)->entry->now, (size_t)n);
  rf_sim_tick(rf_sim_of(f)->owner);
  return rc;
}

static int rf_sim_sync(sqlite3_file *f, int flags) {
  (void)flags;
  rf_sim_file *o = rf_sim_of(f);
  if (o->owner->fail_sync_once != 0) {
    int rc = o->owner->fail_sync_once;
    o->owner->fail_sync_once = 0;
    return rc;
  }
  rf_sim_image *img = &o->entry->now;
  rf_sim_replace(&o->entry->synced, img->p, img->n, img->exists);
  rf_sim_tick(o->owner);
  return SQLITE_OK;
}

static int rf_sim_filesize(sqlite3_file *f, sqlite3_int64 *n) {
  *n = (sqlite3_int64)rf_sim_of(f)->entry->now.n;
  return SQLITE_OK;
}

static int rf_sim_control(sqlite3_file *f, int op, void *p) {
  (void)f;
  (void)op;
  (void)p;
  return SQLITE_NOTFOUND;
}

static int rf_sim_sector(sqlite3_file *f) {
  (void)f;
  return 512;
}

static int rf_sim_caps(sqlite3_file *f) {
  (void)f;
  return 0;
}

static int rf_sim_shmmap(sqlite3_file *f, int region, int sz, int grow,
                         void volatile **out) {
  rf_sim_entry *e = rf_sim_of(f)->entry;
  if (region < 0 || region >= RF_SIM_DISK_REGIONS || sz <= 0) {
    return SQLITE_IOERR_SHMMAP;
  }
  if (!e->shm[region] && grow) {
    e->shm[region] = calloc(1u, (size_t)sz);
    if (!e->shm[region]) {
      return SQLITE_NOMEM;
    }
  }
  *out = e->shm[region];
  return SQLITE_OK;
}

static int rf_sim_shmlock(sqlite3_file *f, int offset, int n, int flags) {
  rf_sim_file *o = rf_sim_of(f);
  rf_sim_entry *e = o->entry;
  if (offset < 0 || n <= 0 || offset + n > SQLITE_SHM_NLOCK) {
    return SQLITE_IOERR_SHMLOCK;
  }
  uint8_t mask = (uint8_t)(((1u << (unsigned)n) - 1u) << (unsigned)offset);
  if (flags & SQLITE_SHM_UNLOCK) {
    if (flags & SQLITE_SHM_EXCLUSIVE) {
      e->shm_excl_mask &= (uint8_t)~(mask & o->shm_excl_mask);
      o->shm_excl_mask &= (uint8_t)~mask;
    } else {
      for (int i = offset; i < offset + n; i++) {
        uint8_t bit = (uint8_t)(1u << (unsigned)i);
        if (o->shm_shared_mask & bit) {
          if (e->shm_shared[i] > 0) {
            e->shm_shared[i]--;
          }
          o->shm_shared_mask &= (uint8_t)~bit;
        }
      }
    }
    return SQLITE_OK;
  }
  if (flags & SQLITE_SHM_EXCLUSIVE) {
    for (int i = offset; i < offset + n; i++) {
      uint8_t bit = (uint8_t)(1u << (unsigned)i);
      if ((e->shm_excl_mask & bit) && !(o->shm_excl_mask & bit)) {
        return SQLITE_BUSY;
      }
      if (e->shm_shared[i] > ((o->shm_shared_mask & bit) ? 1u : 0u)) {
        return SQLITE_BUSY;
      }
    }
    e->shm_excl_mask |= mask;
    o->shm_excl_mask |= mask;
    return SQLITE_OK;
  }
  for (int i = offset; i < offset + n; i++) {
    uint8_t bit = (uint8_t)(1u << (unsigned)i);
    if ((e->shm_excl_mask & bit) && !(o->shm_excl_mask & bit)) {
      return SQLITE_BUSY;
    }
  }
  for (int i = offset; i < offset + n; i++) {
    uint8_t bit = (uint8_t)(1u << (unsigned)i);
    if (!(o->shm_shared_mask & bit)) {
      e->shm_shared[i]++;
      o->shm_shared_mask |= bit;
    }
  }
  return SQLITE_OK;
}

static void rf_sim_shmbarrier(sqlite3_file *f) { (void)f; }

static int rf_sim_shmunmap(sqlite3_file *f, int remove) {
  rf_sim_file *o = rf_sim_of(f);
  rf_sim_release_shm_locks(o);
  if (remove) {
    for (int j = 0; j < RF_SIM_DISK_REGIONS; j++) {
      free(o->entry->shm[j]);
      o->entry->shm[j] = NULL;
    }
  }
  return SQLITE_OK;
}

static const sqlite3_io_methods rf_sim_io_methods = {
    .iVersion = 2,
    .xClose = rf_sim_close,
    .xRead = rf_sim_read,
    .xWrite = rf_sim_write,
    .xTruncate = rf_sim_truncate,
    .xSync = rf_sim_sync,
    .xFileSize = rf_sim_filesize,
    .xLock = rf_sim_lock,
    .xUnlock = rf_sim_unlock,
    .xCheckReservedLock = rf_sim_reserved,
    .xFileControl = rf_sim_control,
    .xSectorSize = rf_sim_sector,
    .xDeviceCharacteristics = rf_sim_caps,
    .xShmMap = rf_sim_shmmap,
    .xShmLock = rf_sim_shmlock,
    .xShmBarrier = rf_sim_shmbarrier,
    .xShmUnmap = rf_sim_shmunmap,
};

static int rf_sim_open(sqlite3_vfs *v, const char *name, sqlite3_file *f,
                       int flags, int *result) {
  rf_sim_disk *d = (rf_sim_disk *)v->pAppData;
  char tmp[32];
  if (!name) {
    snprintf(tmp, sizeof(tmp), "temp-%u", ++d->temp);
    name = tmp;
  }
  rf_sim_entry *e = rf_sim_find(d, name, (flags & SQLITE_OPEN_CREATE) != 0);
  if (!e || (!e->now.exists && !(flags & SQLITE_OPEN_CREATE))) {
    return SQLITE_CANTOPEN;
  }
  if ((flags & SQLITE_OPEN_EXCLUSIVE) && e->now.exists) {
    return SQLITE_CANTOPEN;
  }
  e->now.exists = 1;
  e->open_count++;
  rf_sim_file *o = rf_sim_of(f);
  memset(o, 0, sizeof(*o));
  o->base.pMethods = &rf_sim_io_methods;
  o->owner = d;
  o->entry = e;
  o->remove = (flags & SQLITE_OPEN_DELETEONCLOSE) != 0;
  if (result) {
    *result = flags;
  }
  return SQLITE_OK;
}

static int rf_sim_delete(sqlite3_vfs *v, const char *name, int dirsync) {
  rf_sim_disk *d = (rf_sim_disk *)v->pAppData;
  rf_sim_entry *e = rf_sim_find(d, name, 0);
  if (!e || !e->now.exists) {
    return SQLITE_IOERR_DELETE_NOENT;
  }
  rf_sim_replace(&e->now, NULL, 0, 0);
  if (dirsync) {
    rf_sim_replace(&e->synced, NULL, 0, 0);
  }
  rf_sim_tick(d);
  return SQLITE_OK;
}

static int rf_sim_access(sqlite3_vfs *v, const char *name, int flag, int *out) {
  (void)flag;
  rf_sim_entry *e = rf_sim_find((rf_sim_disk *)v->pAppData, name, 0);
  *out = (e != NULL && e->now.exists) ? 1 : 0;
  return SQLITE_OK;
}

static int rf_sim_fullpathname(sqlite3_vfs *v, const char *name, int len,
                               char *out) {
  (void)v;
  if (!name || strlen(name) >= (size_t)len) {
    return SQLITE_CANTOPEN;
  }
  strcpy(out, name);
  return SQLITE_OK;
}

static int rf_sim_randomness(sqlite3_vfs *v, int n, char *out) {
  rf_sim_disk *d = (rf_sim_disk *)v->pAppData;
  for (int i = 0; i < n; i++) {
    d->seed = 1664525u * d->seed + 1013904223u;
    out[i] = (char)(d->seed >> 24);
  }
  return n;
}

static int rf_sim_sleep(sqlite3_vfs *v, int us) {
  ((rf_sim_disk *)v->pAppData)->clock += (unsigned)(us / 1000);
  return us;
}

static int rf_sim_current_time_i64(sqlite3_vfs *v, sqlite3_int64 *out) {
  *out = 212630000000000LL + (sqlite3_int64)((rf_sim_disk *)v->pAppData)->clock;
  return SQLITE_OK;
}

static int rf_sim_current_time(sqlite3_vfs *v, double *out) {
  sqlite3_int64 t = 0;
  rf_sim_current_time_i64(v, &t);
  *out = (double)t / 86400000.0;
  return SQLITE_OK;
}

static sqlite3_vfs rf_sim_make_vfs(const char *name, rf_sim_disk *d) {
  sqlite3_vfs vfs;
  memset(&vfs, 0, sizeof(vfs));
  vfs.iVersion = 2;
  vfs.szOsFile = (int)sizeof(rf_sim_file);
  vfs.mxPathname = 255;
  vfs.zName = name;
  vfs.pAppData = d;
  vfs.xOpen = rf_sim_open;
  vfs.xDelete = rf_sim_delete;
  vfs.xAccess = rf_sim_access;
  vfs.xFullPathname = rf_sim_fullpathname;
  vfs.xRandomness = rf_sim_randomness;
  vfs.xSleep = rf_sim_sleep;
  vfs.xCurrentTime = rf_sim_current_time;
  vfs.xCurrentTimeInt64 = rf_sim_current_time_i64;
  return vfs;
}

#endif /* ROC_WEB_SIM_VFS_H */
