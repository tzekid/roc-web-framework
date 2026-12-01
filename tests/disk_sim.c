/*
 * A deterministic single-process SQLite test disk. Each virtual file has a
 * volatile image and an image at its last successful sync. Crash snapshots
 * contain the synced bytes only and start with empty WAL shared memory.
 */
#include <assert.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define FILES 12
#define REGIONS 8
typedef struct {
  unsigned char *p;
  size_t n;
  int exists;
} image;
typedef struct {
  char name[256];
  image now, synced;
  void *shm[REGIONS];
} entry;
typedef struct disk {
  entry files[FILES];
  unsigned seed, clock, cut, ticks, temp;
  struct disk *snapshot;
} disk;
typedef struct {
  sqlite3_file base;
  disk *owner;
  entry *entry;
  int remove;
  int lock;
} opened;
static void replace(image *i, const unsigned char *p, size_t n, int exists) {
  unsigned char *v = NULL;
  if (n) {
    v = malloc(n);
    assert(v);
    memcpy(v, p, n);
  }
  free(i->p);
  *i = (image){v, n, exists};
}
static void reset(disk *d) {
  for (unsigned i = 0; i < FILES; i++) {
    free(d->files[i].now.p);
    free(d->files[i].synced.p);
    for (int j = 0; j < REGIONS; j++)
      free(d->files[i].shm[j]);
  }
  memset(d, 0, sizeof(*d));
}
static void snapshot(disk *src, disk *dst) {
  reset(dst);
  dst->seed = src->seed;
  dst->clock = src->clock;
  for (unsigned i = 0; i < FILES; i++) {
    entry *a = &src->files[i], *b = &dst->files[i];
    strcpy(b->name, a->name);
    replace(&b->now, a->synced.p, a->synced.n, a->synced.exists);
    replace(&b->synced, a->synced.p, a->synced.n, a->synced.exists);
  }
}
static void tick(disk *d) {
  d->ticks++;
  if (d->snapshot && d->ticks == d->cut)
    snapshot(d, d->snapshot);
}
static entry *find(disk *d, const char *name, int create) {
  entry *unused = NULL;
  for (int i = 0; i < FILES; i++) {
    entry *e = &d->files[i];
    if (name && e->name[0] && !strcmp(e->name, name))
      return e;
    if (!e->name[0] && !unused)
      unused = e;
  }
  if (!create || !unused || strlen(name) >= sizeof(unused->name))
    return NULL;
  strcpy(unused->name, name);
  return unused;
}
static opened *of(sqlite3_file *f) { return (opened *)f; }
static int closer(sqlite3_file *f) {
  opened *o = of(f);
  if (o->remove) {
    replace(&o->entry->now, NULL, 0, 0);
    replace(&o->entry->synced, NULL, 0, 0);
  }
  o->base.pMethods = NULL;
  return SQLITE_OK;
}
static int rd(sqlite3_file *f, void *out, int count, sqlite3_int64 off) {
  image *i = &of(f)->entry->now;
  if (off < 0)
    return SQLITE_IOERR_READ;
  size_t pos = (size_t)off;
  size_t n = pos < i->n ? i->n - pos : 0;
  if (n > (size_t)count)
    n = (size_t)count;
  if (n)
    memcpy(out, i->p + pos, n);
  if (n < (size_t)count) {
    memset((unsigned char *)out + n, 0, count - n);
    return SQLITE_IOERR_SHORT_READ;
  }
  return SQLITE_OK;
}
static int resize(image *i, size_t n) {
  if (n > 4 * 1024 * 1024)
    return SQLITE_FULL;
  if (n == i->n)
    return SQLITE_OK;
  unsigned char *p = realloc(i->p, n ? n : 1);
  if (!p)
    return SQLITE_NOMEM;
  if (n > i->n)
    memset(p + i->n, 0, n - i->n);
  i->p = p;
  i->n = n;
  return SQLITE_OK;
}
static int wr(sqlite3_file *f, const void *in, int n, sqlite3_int64 off) {
  opened *o = of(f);
  image *i = &o->entry->now;
  if (off < 0 || off > 4 * 1024 * 1024 || n < 0)
    return SQLITE_FULL;
  size_t end = (size_t)off + (size_t)n;
  if (end > i->n) {
    int rc = resize(i, end);
    if (rc != SQLITE_OK)
      return rc;
  }
  memcpy(i->p + off, in, n);
  tick(o->owner);
  return SQLITE_OK;
}
static int truncfile(sqlite3_file *f, sqlite3_int64 n) {
  if (n < 0)
    return SQLITE_IOERR_TRUNCATE;
  int rc = resize(&of(f)->entry->now, (size_t)n);
  tick(of(f)->owner);
  return rc;
}
static int syncfile(sqlite3_file *f, int flags) {
  (void)flags;
  opened *o = of(f);
  image *i = &o->entry->now;
  replace(&o->entry->synced, i->p, i->n, i->exists);
  tick(o->owner);
  return SQLITE_OK;
}
static int sizefile(sqlite3_file *f, sqlite3_int64 *n) {
  *n = (sqlite3_int64)of(f)->entry->now.n;
  return SQLITE_OK;
}
static int lockfile(sqlite3_file *f, int l) {
  of(f)->lock = l;
  return SQLITE_OK;
}
static int reserved(sqlite3_file *f, int *out) {
  *out = of(f)->lock >= SQLITE_LOCK_RESERVED;
  return SQLITE_OK;
}
static int control(sqlite3_file *f, int op, void *p) {
  (void)f;
  (void)op;
  (void)p;
  return SQLITE_NOTFOUND;
}
static int sector(sqlite3_file *f) {
  (void)f;
  return 512;
}
static int caps(sqlite3_file *f) {
  (void)f;
  return 0;
}
static int shmmap(sqlite3_file *f, int i, int n, int grow,
                  void volatile **out) {
  entry *e = of(f)->entry;
  if (i < 0 || i >= REGIONS)
    return SQLITE_IOERR_SHMMAP;
  if (!e->shm[i] && grow) {
    e->shm[i] = calloc(1, n);
    if (!e->shm[i])
      return SQLITE_NOMEM;
  }
  *out = e->shm[i];
  return SQLITE_OK;
}
static int shmlock(sqlite3_file *f, int a, int n, int flags) {
  (void)f;
  (void)a;
  (void)n;
  (void)flags;
  return SQLITE_OK;
}
static void barrier(sqlite3_file *f) { (void)f; }
static int unmap(sqlite3_file *f, int remove) {
  if (remove)
    for (int j = 0; j < REGIONS; j++) {
      free(of(f)->entry->shm[j]);
      of(f)->entry->shm[j] = NULL;
    }
  return SQLITE_OK;
}
static const sqlite3_io_methods methods = {.iVersion = 2,
                                           .xClose = closer,
                                           .xRead = rd,
                                           .xWrite = wr,
                                           .xTruncate = truncfile,
                                           .xSync = syncfile,
                                           .xFileSize = sizefile,
                                           .xLock = lockfile,
                                           .xUnlock = lockfile,
                                           .xCheckReservedLock = reserved,
                                           .xFileControl = control,
                                           .xSectorSize = sector,
                                           .xDeviceCharacteristics = caps,
                                           .xShmMap = shmmap,
                                           .xShmLock = shmlock,
                                           .xShmBarrier = barrier,
                                           .xShmUnmap = unmap};
static int op(sqlite3_vfs *v, const char *name, sqlite3_file *f, int flags,
              int *result) {
  disk *d = v->pAppData;
  char tmp[32];
  if (!name) {
    snprintf(tmp, sizeof(tmp), "temp-%u", ++d->temp);
    name = tmp;
  }
  entry *e = find(d, name, flags & SQLITE_OPEN_CREATE);
  if (!e || (!e->now.exists && !(flags & SQLITE_OPEN_CREATE)))
    return SQLITE_CANTOPEN;
  if ((flags & SQLITE_OPEN_EXCLUSIVE) && e->now.exists)
    return SQLITE_CANTOPEN;
  e->now.exists = 1;
  opened *o = of(f);
  *o = (opened){.base = {&methods},
                .owner = d,
                .entry = e,
                .remove = (flags & SQLITE_OPEN_DELETEONCLOSE) != 0};
  if (result)
    *result = flags;
  return SQLITE_OK;
}
static int del(sqlite3_vfs *v, const char *name, int dirsync) {
  disk *d = v->pAppData;
  entry *e = find(d, name, 0);
  if (!e)
    return SQLITE_IOERR_DELETE_NOENT;
  replace(&e->now, NULL, 0, 0);
  if (dirsync)
    replace(&e->synced, NULL, 0, 0);
  tick(d);
  return SQLITE_OK;
}
static int accessfile(sqlite3_vfs *v, const char *n, int flag, int *r) {
  (void)flag;
  entry *e = find(v->pAppData, n, 0);
  *r = e && e->now.exists;
  return SQLITE_OK;
}
static int full(sqlite3_vfs *v, const char *n, int len, char *out) {
  (void)v;
  if (strlen(n) >= (size_t)len)
    return SQLITE_CANTOPEN;
  strcpy(out, n);
  return SQLITE_OK;
}
static int rng(sqlite3_vfs *v, int n, char *out) {
  disk *d = v->pAppData;
  for (int i = 0; i < n; i++) {
    d->seed = 1664525u * d->seed + 1013904223u;
    out[i] = (char)(d->seed >> 24);
  }
  return n;
}
static int sleeping(sqlite3_vfs *v, int us) {
  ((disk *)v->pAppData)->clock += (unsigned)(us / 1000);
  return us;
}
static int now(sqlite3_vfs *v, sqlite3_int64 *out) {
  *out = 212630000000000LL + ((disk *)v->pAppData)->clock;
  return SQLITE_OK;
}
static int now_double(sqlite3_vfs *v, double *r) {
  sqlite3_int64 t;
  now(v, &t);
  *r = (double)t / 86400000.;
  return SQLITE_OK;
}
static sqlite3_vfs make_vfs(const char *n, disk *d) {
  return (sqlite3_vfs){.iVersion = 2,
                       .szOsFile = sizeof(opened),
                       .mxPathname = 255,
                       .zName = n,
                       .pAppData = d,
                       .xOpen = op,
                       .xDelete = del,
                       .xAccess = accessfile,
                       .xFullPathname = full,
                       .xRandomness = rng,
                       .xSleep = sleeping,
                       .xCurrentTime = now_double,
                       .xCurrentTimeInt64 = now};
}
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
  disk live = {0}, frozen = {0}, base = {0};
  sqlite3_vfs a = make_vfs("rf-live", &live),
              b = make_vfs("rf-recovered", &frozen);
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
  for (int j = 0; j < FILES; j++) {
    entry *e = &live.files[j];
    replace(&e->synced, e->now.p, e->now.n, e->now.exists);
  }
  snapshot(&live, &base);
  unsigned before = 0, after = 0;
  for (unsigned seed = 1; seed <= 1000; seed++) {
    snapshot(&base, &live);
    live.seed = seed;
    d = open_db(a.zName);
    execute(d, "PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0");
    live.ticks = 0;
    live.cut = 1 + (seed % 72);
    live.snapshot = &frozen;
    execute(d, "BEGIN IMMEDIATE; INSERT INTO items VALUES(zeroblob(4096)); "
               "INSERT INTO revision VALUES(1); COMMIT;");
    if (live.ticks < live.cut)
      snapshot(&live, &frozen);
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
  reset(&live);
  reset(&frozen);
  reset(&base);
  return 0;
}
