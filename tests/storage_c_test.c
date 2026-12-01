#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "../native/storage.h"

#include <inttypes.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <uv.h>

static int g_checks = 0;

static void die(const char *msg, const char *detail) {
    fprintf(stderr, "FAIL: %s\n  detail: %s\n", msg, detail ? detail : "(null)");
    exit(1);
}

#define CHECK(cond, msg, detail)                                               \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) die((msg), (detail));                                     \
    } while (0)

static char *call_db(const char *op, const char *json) {
    char *res = rf_storage(op, json);
    CHECK(res != NULL, "rf_storage returned NULL", op);
    return res;
}

static bool has_substr(const char *hay, const char *needle) {
    return hay && needle && strstr(hay, needle) != NULL;
}

static bool extract_json_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return *p == '"';
}

static bool extract_json_i64(const char *json, const char *key, long long *out) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    if (end == p) return false;
    *out = v;
    return true;
}

static void reset_default_env(const char *db_path) {
    uv_os_setenv("ROC_WEB_DB", db_path);
    uv_os_setenv("ROC_WEB_DB_MAX_READERS", "3");
    uv_os_setenv("ROC_WEB_DB_MAX_READ_WAITERS", "32");
    uv_os_setenv("ROC_WEB_DB_READ_WAIT_MS", "5000");
    uv_os_setenv("ROC_WEB_DB_MAX_WRITE_WAITERS", "32");
    uv_os_setenv("ROC_WEB_DB_WRITE_WAIT_MS", "5000");
    uv_os_setenv("ROC_WEB_DB_MAX_STMT_MS", "5000");
    uv_os_setenv("ROC_WEB_DB_MAX_ROWS", "10000");
    uv_os_setenv("ROC_WEB_DB_MAX_RESULT_BYTES", "4194304");
}

static void unlink_db_files(const char *db_path) {
    char wal[600], shm[600];
    snprintf(wal, sizeof(wal), "%s-wal", db_path);
    snprintf(shm, sizeof(shm), "%s-shm", db_path);
    uv_fs_t r;
    uv_fs_unlink(NULL, &r, wal, NULL); uv_fs_req_cleanup(&r);
    uv_fs_unlink(NULL, &r, shm, NULL); uv_fs_req_cleanup(&r);
    uv_fs_unlink(NULL, &r, db_path, NULL); uv_fs_req_cleanup(&r);
}

/* ============================================================================
 * Deterministic Seeded SQLite Fault-Injecting VFS (Sanctioned sqlite3_vfs API)
 * ============================================================================ */

typedef struct {
    sqlite3_file base;
    sqlite3_file *real_file;
    bool is_db_or_wal;
} rf_fault_file;

typedef struct {
    sqlite3_vfs *parent;
    uv_mutex_t mu;
    bool enabled;
    uint64_t rng;
    int fail_write_rc;      /* e.g. SQLITE_IOERR_WRITE or SQLITE_FULL */
    int fail_sync_rc;       /* e.g. SQLITE_IOERR_FSYNC */
    int fail_read_rc;       /* e.g. SQLITE_IOERR_READ */
    int write_countdown;    /* >0: fail once countdown hits 0; -1: probabilistic */
    int sync_countdown;     /* >0: fail once countdown hits 0 */
    int read_countdown;     /* >0: fail once countdown hits 0 */
    unsigned prob_pct;      /* 0..100 probability when write_countdown == -1 */
    int injected_count;
} rf_fault_state;

static rf_fault_state g_fault;
static sqlite3_vfs g_fault_vfs;
static sqlite3_io_methods g_fault_io;
static bool g_fault_vfs_registered = false;

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s ? *s : 0x9e3779b97f4a7c15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void fault_reset(uint64_t seed) {
    uv_mutex_lock(&g_fault.mu);
    g_fault.enabled = false;
    g_fault.rng = seed;
    g_fault.fail_write_rc = SQLITE_OK;
    g_fault.fail_sync_rc = SQLITE_OK;
    g_fault.fail_read_rc = SQLITE_OK;
    g_fault.write_countdown = 0;
    g_fault.sync_countdown = 0;
    g_fault.read_countdown = 0;
    g_fault.prob_pct = 0;
    g_fault.injected_count = 0;
    uv_mutex_unlock(&g_fault.mu);
}

static void fault_arm_write(int rc, int countdown) {
    uv_mutex_lock(&g_fault.mu);
    g_fault.enabled = true;
    g_fault.fail_write_rc = rc;
    g_fault.write_countdown = countdown;
    g_fault.prob_pct = 0;
    uv_mutex_unlock(&g_fault.mu);
}

static void fault_arm_sync(int rc, int countdown) {
    uv_mutex_lock(&g_fault.mu);
    g_fault.enabled = true;
    g_fault.fail_sync_rc = rc;
    g_fault.sync_countdown = countdown;
    uv_mutex_unlock(&g_fault.mu);
}

static void fault_arm_read(int rc, int countdown) {
    uv_mutex_lock(&g_fault.mu);
    g_fault.enabled = true;
    g_fault.fail_read_rc = rc;
    g_fault.read_countdown = countdown;
    uv_mutex_unlock(&g_fault.mu);
}

static void fault_arm_seeded_sweep(uint64_t seed, int rc, unsigned prob_pct) {
    uv_mutex_lock(&g_fault.mu);
    g_fault.enabled = true;
    g_fault.rng = seed;
    g_fault.fail_write_rc = rc;
    g_fault.fail_sync_rc = SQLITE_OK;
    g_fault.fail_read_rc = SQLITE_OK;
    g_fault.write_countdown = -1;
    g_fault.sync_countdown = 0;
    g_fault.read_countdown = 0;
    g_fault.prob_pct = prob_pct;
    g_fault.injected_count = 0;
    uv_mutex_unlock(&g_fault.mu);
}

static int fault_injected_count(void) {
    uv_mutex_lock(&g_fault.mu);
    int c = g_fault.injected_count;
    uv_mutex_unlock(&g_fault.mu);
    return c;
}

static int ff_close(sqlite3_file *f) {
    rf_fault_file *ff = (rf_fault_file *)f;
    return ff->real_file->pMethods->xClose(ff->real_file);
}

static int ff_read(sqlite3_file *f, void *buf, int amt, sqlite3_int64 off) {
    rf_fault_file *ff = (rf_fault_file *)f;
    if (ff->is_db_or_wal) {
        int inject_rc = SQLITE_OK;
        uv_mutex_lock(&g_fault.mu);
        if (g_fault.enabled && g_fault.fail_read_rc != SQLITE_OK && g_fault.read_countdown > 0) {
            g_fault.read_countdown--;
            if (g_fault.read_countdown == 0) {
                inject_rc = g_fault.fail_read_rc;
                g_fault.injected_count++;
            }
        }
        uv_mutex_unlock(&g_fault.mu);
        if (inject_rc != SQLITE_OK) return inject_rc;
    }
    return ff->real_file->pMethods->xRead(ff->real_file, buf, amt, off);
}

static int ff_write(sqlite3_file *f, const void *buf, int amt, sqlite3_int64 off) {
    rf_fault_file *ff = (rf_fault_file *)f;
    if (ff->is_db_or_wal) {
        int inject_rc = SQLITE_OK;
        uv_mutex_lock(&g_fault.mu);
        if (g_fault.enabled && g_fault.fail_write_rc != SQLITE_OK) {
            if (g_fault.write_countdown > 0) {
                g_fault.write_countdown--;
                if (g_fault.write_countdown == 0) {
                    inject_rc = g_fault.fail_write_rc;
                    g_fault.injected_count++;
                }
            } else if (g_fault.write_countdown == -1 && g_fault.prob_pct > 0) {
                if ((xorshift64(&g_fault.rng) % 100ULL) < g_fault.prob_pct) {
                    inject_rc = g_fault.fail_write_rc;
                    g_fault.injected_count++;
                }
            }
        }
        uv_mutex_unlock(&g_fault.mu);
        if (inject_rc != SQLITE_OK) return inject_rc;
    }
    return ff->real_file->pMethods->xWrite(ff->real_file, buf, amt, off);
}

static int ff_truncate(sqlite3_file *f, sqlite3_int64 sz) {
    rf_fault_file *ff = (rf_fault_file *)f;
    return ff->real_file->pMethods->xTruncate(ff->real_file, sz);
}

static int ff_sync(sqlite3_file *f, int flags) {
    rf_fault_file *ff = (rf_fault_file *)f;
    if (ff->is_db_or_wal) {
        int inject_rc = SQLITE_OK;
        uv_mutex_lock(&g_fault.mu);
        if (g_fault.enabled && g_fault.fail_sync_rc != SQLITE_OK && g_fault.sync_countdown > 0) {
            g_fault.sync_countdown--;
            if (g_fault.sync_countdown == 0) {
                inject_rc = g_fault.fail_sync_rc;
                g_fault.injected_count++;
            }
        }
        uv_mutex_unlock(&g_fault.mu);
        if (inject_rc != SQLITE_OK) return inject_rc;
    }
    return ff->real_file->pMethods->xSync(ff->real_file, flags);
}

static int ff_filesize(sqlite3_file *f, sqlite3_int64 *sz) {
    return ((rf_fault_file *)f)->real_file->pMethods->xFileSize(((rf_fault_file *)f)->real_file, sz);
}
static int ff_lock(sqlite3_file *f, int l) {
    return ((rf_fault_file *)f)->real_file->pMethods->xLock(((rf_fault_file *)f)->real_file, l);
}
static int ff_unlock(sqlite3_file *f, int l) {
    return ((rf_fault_file *)f)->real_file->pMethods->xUnlock(((rf_fault_file *)f)->real_file, l);
}
static int ff_check_reserved(sqlite3_file *f, int *out) {
    return ((rf_fault_file *)f)->real_file->pMethods->xCheckReservedLock(((rf_fault_file *)f)->real_file, out);
}
static int ff_file_control(sqlite3_file *f, int op, void *arg) {
    return ((rf_fault_file *)f)->real_file->pMethods->xFileControl(((rf_fault_file *)f)->real_file, op, arg);
}
static int ff_sector_size(sqlite3_file *f) {
    return ((rf_fault_file *)f)->real_file->pMethods->xSectorSize(((rf_fault_file *)f)->real_file);
}
static int ff_device_chars(sqlite3_file *f) {
    return ((rf_fault_file *)f)->real_file->pMethods->xDeviceCharacteristics(((rf_fault_file *)f)->real_file);
}
static int ff_shm_map(sqlite3_file *f, int pg, int pgsz, int ext, void volatile **pp) {
    return ((rf_fault_file *)f)->real_file->pMethods->xShmMap(((rf_fault_file *)f)->real_file, pg, pgsz, ext, pp);
}
static int ff_shm_lock(sqlite3_file *f, int off, int n, int flags) {
    return ((rf_fault_file *)f)->real_file->pMethods->xShmLock(((rf_fault_file *)f)->real_file, off, n, flags);
}
static void ff_shm_barrier(sqlite3_file *f) {
    ((rf_fault_file *)f)->real_file->pMethods->xShmBarrier(((rf_fault_file *)f)->real_file);
}
static int ff_shm_unmap(sqlite3_file *f, int del) {
    return ((rf_fault_file *)f)->real_file->pMethods->xShmUnmap(((rf_fault_file *)f)->real_file, del);
}

static int fv_open(sqlite3_vfs *vfs, const char *name, sqlite3_file *file, int flags, int *out_flags) {
    rf_fault_state *st = (rf_fault_state *)vfs->pAppData;
    rf_fault_file *ff = (rf_fault_file *)file;
    memset(ff, 0, sizeof(*ff));
    ff->real_file = (sqlite3_file *)((char *)ff + ((sizeof(rf_fault_file) + 7) & ~(size_t)7));
    ff->is_db_or_wal = ((flags & (SQLITE_OPEN_MAIN_DB | SQLITE_OPEN_WAL | SQLITE_OPEN_MAIN_JOURNAL)) != 0);

    int rc = st->parent->xOpen(st->parent, name, ff->real_file, flags, out_flags);
    if (rc != SQLITE_OK) return rc;

    memset(&g_fault_io, 0, sizeof(g_fault_io));
    g_fault_io.iVersion = ff->real_file->pMethods->iVersion >= 2 ? 2 : 1;
    g_fault_io.xClose = ff_close;
    g_fault_io.xRead = ff_read;
    g_fault_io.xWrite = ff_write;
    g_fault_io.xTruncate = ff_truncate;
    g_fault_io.xSync = ff_sync;
    g_fault_io.xFileSize = ff_filesize;
    g_fault_io.xLock = ff_lock;
    g_fault_io.xUnlock = ff_unlock;
    g_fault_io.xCheckReservedLock = ff_check_reserved;
    g_fault_io.xFileControl = ff_file_control;
    g_fault_io.xSectorSize = ff_sector_size;
    g_fault_io.xDeviceCharacteristics = ff_device_chars;
    if (g_fault_io.iVersion >= 2 && ff->real_file->pMethods->xShmMap) {
        g_fault_io.xShmMap = ff_shm_map;
        g_fault_io.xShmLock = ff_shm_lock;
        g_fault_io.xShmBarrier = ff_shm_barrier;
        g_fault_io.xShmUnmap = ff_shm_unmap;
    }
    ff->base.pMethods = &g_fault_io;
    return SQLITE_OK;
}

static int fv_delete(sqlite3_vfs *vfs, const char *z, int sync) {
    return ((rf_fault_state *)vfs->pAppData)->parent->xDelete(((rf_fault_state *)vfs->pAppData)->parent, z, sync);
}
static int fv_access(sqlite3_vfs *vfs, const char *z, int fl, int *res) {
    return ((rf_fault_state *)vfs->pAppData)->parent->xAccess(((rf_fault_state *)vfs->pAppData)->parent, z, fl, res);
}
static int fv_fullpathname(sqlite3_vfs *vfs, const char *z, int n, char *out) {
    return ((rf_fault_state *)vfs->pAppData)->parent->xFullPathname(((rf_fault_state *)vfs->pAppData)->parent, z, n, out);
}
static int fv_randomness(sqlite3_vfs *vfs, int n, char *out) {
    return ((rf_fault_state *)vfs->pAppData)->parent->xRandomness(((rf_fault_state *)vfs->pAppData)->parent, n, out);
}
static int fv_sleep(sqlite3_vfs *vfs, int us) {
    return ((rf_fault_state *)vfs->pAppData)->parent->xSleep(((rf_fault_state *)vfs->pAppData)->parent, us);
}
static int fv_current_time(sqlite3_vfs *vfs, double *out) {
    return ((rf_fault_state *)vfs->pAppData)->parent->xCurrentTime(((rf_fault_state *)vfs->pAppData)->parent, out);
}

static void register_fault_vfs(void) {
    if (g_fault_vfs_registered) return;
    uv_mutex_init(&g_fault.mu);
    g_fault.parent = sqlite3_vfs_find(NULL);
    CHECK(g_fault.parent != NULL, "find default sqlite3 vfs", "");

    memset(&g_fault_vfs, 0, sizeof(g_fault_vfs));
    g_fault_vfs.iVersion = 1;
    g_fault_vfs.szOsFile = (int)(((sizeof(rf_fault_file) + 7) & ~(size_t)7) + (size_t)g_fault.parent->szOsFile);
    g_fault_vfs.mxPathname = g_fault.parent->mxPathname;
    g_fault_vfs.zName = "rf_fault_vfs";
    g_fault_vfs.pAppData = &g_fault;
    g_fault_vfs.xOpen = fv_open;
    g_fault_vfs.xDelete = fv_delete;
    g_fault_vfs.xAccess = fv_access;
    g_fault_vfs.xFullPathname = fv_fullpathname;
    g_fault_vfs.xRandomness = fv_randomness;
    g_fault_vfs.xSleep = fv_sleep;
    g_fault_vfs.xCurrentTime = fv_current_time;

    CHECK(sqlite3_vfs_register(&g_fault_vfs, 0) == SQLITE_OK, "register rf_fault_vfs", "");
    g_fault_vfs_registered = true;
}

/* ============================================================================
 * Portable libuv Multi-Threaded Stress Helpers
 * ============================================================================ */

typedef struct {
    int worker_id;
    int iterations;
    bool ok;
    char err[256];
} worker_ctx;

static void writer_thread(void *arg) {
    worker_ctx *ctx = (worker_ctx *)arg;
    ctx->ok = true;
    for (int i = 0; i < ctx->iterations; i++) {
        char payload[1024];
        snprintf(
            payload, sizeof(payload),
            "{"
            "\"idempotency\":{\"scope\":\"stress:write\",\"key\":\"w%d-i%d\"},"
            "\"statements\":["
            "  {\"sql\":\"INSERT INTO stress_items (worker_id, seq, tag) VALUES (:w, :s, :t)\","
            "   \"params\":{\"w\":%d,\"s\":%d,\"t\":\"ok\"}}"
            "],"
            "\"events\":["
            "  {\"stream\":\"stress\",\"type\":\"item.added\",\"entity_id\":\"w%d-i%d\","
            "   \"payload\":{\"worker\":%d,\"seq\":%d}}"
            "]"
            "}",
            ctx->worker_id, i, ctx->worker_id, i, ctx->worker_id, i, ctx->worker_id, i);

        char *r = rf_storage("db.command", payload);
        if (!r || !has_substr(r, "\"ok\":") || !has_substr(r, "\"replayed\":false")) {
            ctx->ok = false;
            snprintf(ctx->err, sizeof(ctx->err), "writer %d iter %d failed: %s",
                     ctx->worker_id, i, r ? r : "NULL");
            rf_storage_free(r);
            return;
        }
        rf_storage_free(r);
    }
}

static void reader_thread(void *arg) {
    worker_ctx *ctx = (worker_ctx *)arg;
    ctx->ok = true;
    for (int i = 0; i < ctx->iterations; i++) {
        char *r1 = rf_storage("db.query", "{\"sql\":\"SELECT COUNT(*) AS cnt FROM stress_items\"}");
        if (!r1 || !has_substr(r1, "\"ok\":")) {
            ctx->ok = false;
            snprintf(ctx->err, sizeof(ctx->err), "reader %d query failed: %s",
                     ctx->worker_id, r1 ? r1 : "NULL");
            rf_storage_free(r1);
            return;
        }
        rf_storage_free(r1);

        char *r2 = rf_storage("db.events", "{\"stream\":\"stress\",\"limit\":10}");
        if (!r2 || !has_substr(r2, "\"status\":\"ok\"")) {
            ctx->ok = false;
            snprintf(ctx->err, sizeof(ctx->err), "reader %d events failed: %s",
                     ctx->worker_id, r2 ? r2 : "NULL");
            rf_storage_free(r2);
            return;
        }
        rf_storage_free(r2);

        char *r3 = rf_storage("db.info", "{}");
        long long open_r = 0, max_r = 0;
        if (!r3 || !extract_json_i64(r3, "open_readers", &open_r) ||
            !extract_json_i64(r3, "max_readers", &max_r) || open_r > max_r) {
            ctx->ok = false;
            snprintf(ctx->err, sizeof(ctx->err), "reader %d bound violated: %s",
                     ctx->worker_id, r3 ? r3 : "NULL");
            rf_storage_free(r3);
            return;
        }
        rf_storage_free(r3);
    }
}

typedef struct {
    const char *op;
    const char *payload;
    char *response;
} queue_probe_ctx;

static void queue_probe_thread(void *arg) {
    queue_probe_ctx *ctx = (queue_probe_ctx *)arg;
    ctx->response = rf_storage(ctx->op, ctx->payload);
}

/* ============================================================================
 * Test Cases
 * ============================================================================ */

static void test_envelope_and_lazy_init(const char *db_path) {
    reset_default_env(db_path);

    char *r = call_db("http.get", "{}");
    CHECK(has_substr(r, "\"error\":"), "expected error for non-db prefix", r);
    rf_storage_free(r);

    r = call_db(NULL, "{}");
    CHECK(has_substr(r, "\"error\":"), "expected error for NULL op", r);
    rf_storage_free(r);

    r = call_db("db.info", "{bad json");
    CHECK(has_substr(r, "\"error\":"), "expected error for malformed JSON", r);
    rf_storage_free(r);

    r = call_db("db.info", "[1,2,3]");
    CHECK(has_substr(r, "\"error\":"), "expected error for array root", r);
    rf_storage_free(r);

    r = call_db("db.unknown_op", "{}");
    CHECK(has_substr(r, "\"error\":"), "expected error for unknown db op", r);
    rf_storage_free(r);

    r = call_db("db.ping", NULL);
    CHECK(has_substr(r, "\"ok\":"), "db.ping ok", r);
    CHECK(has_substr(r, "\"journal_mode\":\"wal\""), "WAL enabled", r);
    CHECK(has_substr(r, "\"max_readers\":3"), "max_readers respected", r);
    CHECK(has_substr(r, "\"max_read_waiters\":32"), "max_read_waiters reported", r);
    CHECK(has_substr(r, "\"max_write_waiters\":32"), "max_write_waiters reported", r);
    CHECK(has_substr(r, "\"max_stmt_ms\":5000"), "max_stmt_ms reported", r);
    CHECK(has_substr(r, "\"max_rows\":10000"), "max_rows reported", r);
    CHECK(has_substr(r, "\"max_result_bytes\":4194304"), "max_result_bytes reported", r);
    char epoch[64];
    CHECK(extract_json_str(r, "epoch", epoch, sizeof(epoch)) && strlen(epoch) == 32,
          "epoch is 32-char hex", r);
    rf_storage_free(r);
}

static void test_migrations_and_benign_binding(void) {
    char *r = call_db(
        "db.migrate",
        "{"
        "\"migrations\":["
        "  {\"version\":1,\"name\":\"001_ledger\",\"checksum\":\"chk-v1\",\"statements\":["
        "    \"CREATE TABLE accounts (id TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK(balance >= 0))\","
        "    \"CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, "
        "      price REAL, active INTEGER NOT NULL, note TEXT, raw BLOB, meta TEXT NOT NULL CHECK(json_valid(meta)))\""
        "  ]}"
        "]"
        "}");
    CHECK(has_substr(r, "\"applied\":[1]"), "v1 applied", r);
    CHECK(has_substr(r, "\"schema_version\":1"), "schema_version 1", r);
    rf_storage_free(r);

    r = call_db(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"001_ledger\",\"checksum\":\"chk-v1\",\"statements\":[\"SELECT 1\"]}]}");
    CHECK(has_substr(r, "\"applied\":[]") && has_substr(r, "\"already_applied\":[1]"),
          "v1 replay noop", r);
    rf_storage_free(r);

    r = call_db(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"001_ledger\",\"checksum\":\"TAMPERED\",\"statements\":[\"SELECT 1\"]}]}");
    CHECK(has_substr(r, "migration_checksum_mismatch"), "checksum drift rejected", r);
    rf_storage_free(r);

    /* Benign positional parameter binding with quotes, punctuation, UTF-16 surrogate emoji, blobs, nested JSON */
    r = call_db(
        "db.exec",
        "{"
        "\"sql\":\"INSERT INTO items (name, price, active, note, raw, meta) VALUES (?1, ?2, ?3, ?4, ?5, json(?6)) RETURNING id, name, price, active, note, raw, meta\","
        "\"params\":[\"O'Brien's \\\"Starter\\\" Kit \\uD83D\\uDE80\", 19.75, true, null, {\"$type\":\"blob\",\"hex\":\"deadbeef\"}, {\"tags\":[\"books\",\"office\"],\"nested\":{\"tier\":2}}]"
        "}");
    CHECK(has_substr(r, "\"ok\":"), "positional insert ok", r);
    CHECK(has_substr(r, "\"changes\":1"), "1 change", r);
    CHECK(has_substr(r, "O'Brien's"), "apostrophe preserved cleanly", r);
    CHECK(has_substr(r, "\"hex\":\"deadbeef\""), "blob hex round-trip", r);
    CHECK(has_substr(r, "\"blob_hex\":\"deadbeef\""), "blob_hex round-trip", r);
    rf_storage_free(r);

    r = call_db(
        "db.exec",
        "{"
        "\"sql\":\"INSERT INTO items (name, price, active, note, raw, meta) VALUES (:name, :price, :active, :note, :raw, :meta)\","
        "\"params\":{\"name\":\"notebook\",\"price\":3.5,\"active\":false,\"note\":\"lined\",\"raw\":{\"$type\":\"blob\",\"base64\":\"yv4=\"},\"meta\":{\"$type\":\"json\",\"value\":\"{\\\"category\\\":\\\"stationery\\\"}\"}}"
        "}");
    CHECK(has_substr(r, "\"changes\":1"), "named insert ok", r);
    rf_storage_free(r);

    r = call_db(
        "db.query_one",
        "{"
        "\"sql\":\"SELECT name, raw, json_extract(meta, '$.category') AS category FROM items WHERE name = :n OR note = :n\","
        "\"params\":{\"n\":\"notebook\"}"
        "}");
    CHECK(has_substr(r, "\"found\":true"), "query_one found", r);
    CHECK(has_substr(r, "\"category\":\"stationery\""), "json_extract worked", r);
    CHECK(has_substr(r, "\"hex\":\"cafe\""), "base64 blob decoded to 0xcafe", r);
    CHECK(has_substr(r, "\"cursor\":"), "snapshot cursor included", r);
    rf_storage_free(r);

    r = call_db(
        "db.query_one",
        "{\"sql\":\"SELECT id FROM items WHERE name = :n\",\"params\":{\"n\":\"missing-sku\"}}");
    CHECK(has_substr(r, "\"found\":false") && has_substr(r, "\"row\":null"),
          "query_one not found", r);
    rf_storage_free(r);

    r = call_db("db.query_one", "{\"sql\":\"SELECT id FROM items\"}");
    CHECK(has_substr(r, "more than one row"), "query_one >1 row error", r);
    rf_storage_free(r);

    r = call_db("db.query", "{\"sql\":\"SELECT * FROM items WHERE name = :a AND active = :b\",\"params\":{\"a\":\"x\"}}");
    CHECK(has_substr(r, "missing required parameter"), "missing named param rejected", r);
    rf_storage_free(r);

    r = call_db("db.query", "{\"sql\":\"SELECT * FROM items WHERE name = :a\",\"params\":{\"a\":\"x\",\"extra\":1}}");
    CHECK(has_substr(r, "unknown named parameter"), "unknown named param rejected", r);
    rf_storage_free(r);

    r = call_db("db.query", "{\"sql\":\"SELECT * FROM items WHERE name = ?1\",\"params\":[\"a\",\"b\"]}");
    CHECK(has_substr(r, "count mismatch"), "positional count mismatch rejected", r);
    rf_storage_free(r);
}

static void test_authorizer_enforcement(void) {
    /* Seed accounts for verifying zero out-of-band commit */
    char *r = call_db(
        "db.command",
        "{"
        "\"statements\":["
        "  {\"sql\":\"INSERT INTO accounts (id, balance) VALUES ('alice', 100)\"},"
        "  {\"sql\":\"INSERT INTO accounts (id, balance) VALUES ('bob', 50)\"}"
        "]"
        "}");
    CHECK(has_substr(r, "\"ok\":"), "seed accounts ok", r);
    rf_storage_free(r);

    /* 1. Out-of-band COMMIT inside atomic db.command MUST be denied and roll back statement #0! */
    r = call_db(
        "db.command",
        "{"
        "\"statements\":["
        "  {\"sql\":\"UPDATE accounts SET balance = balance + 500 WHERE id = 'bob'\"},"
        "  {\"sql\":\"COMMIT\"}"
        "]"
        "}");
    CHECK(has_substr(r, "authorizer_denied:") && has_substr(r, "TRANSACTION"),
          "COMMIT denied in db.command", r);
    rf_storage_free(r);

    /* Confirm bob's balance was NOT committed out of band */
    r = call_db("db.query_one", "{\"sql\":\"SELECT balance FROM accounts WHERE id = 'bob'\"}");
    CHECK(has_substr(r, "\"balance\":50"), "bob balance rolled back cleanly after denied COMMIT", r);
    rf_storage_free(r);

    /* 2. Out-of-band ROLLBACK, BEGIN, SAVEPOINT denied */
    const char *tx_stmts[] = { "ROLLBACK", "BEGIN", "SAVEPOINT s1", "RELEASE s1" };
    for (size_t i = 0; i < sizeof(tx_stmts) / sizeof(tx_stmts[0]); i++) {
        char req[256];
        snprintf(req, sizeof(req), "{\"statements\":[{\"sql\":\"%s\"}]}", tx_stmts[i]);
        r = call_db("db.command", req);
        CHECK(has_substr(r, "authorizer_denied:"), "tx control denied in db.command", r);
        rf_storage_free(r);
    }

    /* 3. ATTACH, PRAGMA, and runtime DDL denied in db.command & db.query */
    r = call_db("db.exec", "{\"sql\":\"ATTACH DATABASE ':memory:' AS ext\"}");
    CHECK(has_substr(r, "authorizer_denied:"), "ATTACH denied", r);
    rf_storage_free(r);

    r = call_db("db.exec", "{\"sql\":\"PRAGMA foreign_keys = OFF\"}");
    CHECK(has_substr(r, "authorizer_denied:"), "PRAGMA denied in db.exec", r);
    rf_storage_free(r);

    r = call_db("db.query", "{\"sql\":\"PRAGMA table_info(accounts)\"}");
    CHECK(has_substr(r, "authorizer_denied:"), "PRAGMA denied in db.query", r);
    rf_storage_free(r);

    r = call_db("db.exec", "{\"sql\":\"CREATE TABLE adhoc (id INTEGER)\"}");
    CHECK(has_substr(r, "authorizer_denied:"), "runtime DDL denied in db.exec", r);
    rf_storage_free(r);

    /* 4. Direct mutations of internal framework tables denied */
    r = call_db("db.exec", "{\"sql\":\"DELETE FROM _rf_events\"}");
    CHECK(has_substr(r, "authorizer_denied:"), "DELETE _rf_events denied", r);
    rf_storage_free(r);

    r = call_db("db.exec", "{\"sql\":\"UPDATE _rf_meta SET value = '0' WHERE key = 'head_revision'\"}");
    CHECK(has_substr(r, "authorizer_denied:"), "UPDATE _rf_meta denied", r);
    rf_storage_free(r);

    /* 5. Read-only operation denies writes and multi-statement SQL */
    r = call_db("db.query", "{\"sql\":\"DELETE FROM accounts\"}");
    CHECK(has_substr(r, "authorizer_denied:"), "write denied on db.query", r);
    rf_storage_free(r);

    r = call_db("db.query", "{\"sql\":\"SELECT 1; SELECT 2;\"}");
    CHECK(has_substr(r, "multi-statement"), "stacked SQL denied on db.query", r);
    rf_storage_free(r);

    /* 6. Migration authorizer also denies out-of-band COMMIT */
    r = call_db(
        "db.migrate",
        "{\"migrations\":[{\"version\":99,\"name\":\"bad_commit\",\"statements\":[\"COMMIT\"]}]}");
    CHECK(has_substr(r, "authorizer_denied:"), "out-of-band COMMIT denied in db.migrate", r);
    rf_storage_free(r);
}

static void test_atomic_commands_and_collision_resistant_digest(void) {
    /* Atomic transfer with scoped idempotency + same-transaction events + expected_revision=0 */
    const char *transfer_cmd_1 =
        "{"
        "\"idempotency\":{\"scope\":\"ledger:transfer\",\"key\":\"tx-100\"},"
        "\"expected_revision\":0,"
        "\"statements\":["
        "  {\"sql\":\"UPDATE accounts SET balance = balance - :amt WHERE id = :from RETURNING id, balance\","
        "   \"params\":{\"amt\":40,\"from\":\"alice\"}},"
        "  {\"sql\":\"UPDATE accounts SET balance = balance + :amt WHERE id = :to RETURNING id, balance\","
        "   \"params\":{\"amt\":40,\"to\":\"bob\"}}"
        "],"
        "\"events\":["
        "  {\"stream\":\"ledger\",\"type\":\"account.debited\",\"entity_id\":\"alice\",\"payload\":{\"amount\":40}},"
        "  {\"stream\":\"ledger\",\"type\":\"account.credited\",\"entity_id\":\"bob\",\"payload\":{\"amount\":40}}"
        "]"
        "}";

    char *r = call_db("db.command", transfer_cmd_1);
    CHECK(has_substr(r, "\"replayed\":false") && has_substr(r, "\"revision\":2"),
          "first transfer committed at rev 2", r);
    char digest1[80];
    CHECK(extract_json_str(r, "digest", digest1, sizeof(digest1)) && strlen(digest1) == 64,
          "64-hex SHA-256 digest computed", r);
    rf_storage_free(r);

    /* Replay with reordered JSON object keys + duplicate key matching last-wins */
    const char *transfer_cmd_reordered =
        "{"
        "\"events\":["
        "  {\"payload\":{\"amount\":999,\"amount\":40},\"entity_id\":\"alice\",\"type\":\"account.debited\",\"stream\":\"ledger\"},"
        "  {\"payload\":{\"amount\":40},\"entity_id\":\"bob\",\"type\":\"account.credited\",\"stream\":\"ledger\"}"
        "],"
        "\"expected_revision\":0,"
        "\"idempotency\":{\"key\":\"tx-100\",\"scope\":\"ledger:transfer\"},"
        "\"statements\":["
        "  {\"params\":{\"from\":\"alice\",\"amt\":40},\"sql\":\"UPDATE accounts SET balance = balance - :amt WHERE id = :from RETURNING id, balance\"},"
        "  {\"params\":{\"to\":\"bob\",\"amt\":40},\"sql\":\"UPDATE accounts SET balance = balance + :amt WHERE id = :to RETURNING id, balance\"}"
        "]"
        "}";
    r = call_db("db.command", transfer_cmd_reordered);
    CHECK(has_substr(r, "\"replayed\":true") && has_substr(r, "\"revision\":2"),
          "reordered replay succeeded", r);
    char digest2[80];
    CHECK(extract_json_str(r, "digest", digest2, sizeof(digest2)) && strcmp(digest1, digest2) == 0,
          "canonical digest matched", r);
    rf_storage_free(r);

    /* Type-tagged collision resistance: int 40 vs double 40.0 vs string "40" MUST conflict! */
    const char *transfer_float_amt =
        "{"
        "\"idempotency\":{\"scope\":\"ledger:transfer\",\"key\":\"tx-100\"},"
        "\"expected_revision\":0,"
        "\"statements\":["
        "  {\"sql\":\"UPDATE accounts SET balance = balance - :amt WHERE id = :from RETURNING id, balance\","
        "   \"params\":{\"amt\":40.0,\"from\":\"alice\"}},"
        "  {\"sql\":\"UPDATE accounts SET balance = balance + :amt WHERE id = :to RETURNING id, balance\","
        "   \"params\":{\"amt\":40,\"to\":\"bob\"}}"
        "],"
        "\"events\":["
        "  {\"stream\":\"ledger\",\"type\":\"account.debited\",\"entity_id\":\"alice\",\"payload\":{\"amount\":40}},"
        "  {\"stream\":\"ledger\",\"type\":\"account.credited\",\"entity_id\":\"bob\",\"payload\":{\"amount\":40}}"
        "]"
        "}";
    r = call_db("db.command", transfer_float_amt);
    CHECK(has_substr(r, "idempotency_conflict:"), "int 40 vs double 40.0 distinguished by typed digest", r);
    rf_storage_free(r);

    /* Length-prefixed boundary collision resistance: ("ab","c") vs ("a","bc") MUST conflict! */
    r = call_db(
        "db.command",
        "{"
        "\"idempotency\":{\"scope\":\"boundary\",\"key\":\"k1\"},"
        "\"statements\":[{\"sql\":\"UPDATE accounts SET balance = balance + 0 WHERE id = :a OR id = :b\",\"params\":{\"a\":\"ab\",\"b\":\"c\"}}]"
        "}");
    CHECK(has_substr(r, "\"replayed\":false"), "boundary cmd 1 ok", r);
    rf_storage_free(r);

    r = call_db(
        "db.command",
        "{"
        "\"idempotency\":{\"scope\":\"boundary\",\"key\":\"k1\"},"
        "\"statements\":[{\"sql\":\"UPDATE accounts SET balance = balance + 0 WHERE id = :a OR id = :b\",\"params\":{\"a\":\"a\",\"b\":\"bc\"}}]"
        "}");
    CHECK(has_substr(r, "idempotency_conflict:"), "length-prefixed boundary collision rejected", r);
    rf_storage_free(r);

    /* Same key under DIFFERENT scope executes independently */
    r = call_db(
        "db.command",
        "{"
        "\"idempotency\":{\"scope\":\"ledger:bonus\",\"key\":\"tx-100\"},"
        "\"statements\":[{\"sql\":\"UPDATE accounts SET balance = balance + 5 WHERE id = 'bob'\"}],"
        "\"events\":[{\"stream\":\"bonus\",\"type\":\"bonus.granted\",\"entity_id\":\"bob\",\"payload\":{\"amount\":5}}]"
        "}");
    CHECK(has_substr(r, "\"replayed\":false") && has_substr(r, "\"revision\":3"),
          "different scope executes independently", r);
    rf_storage_free(r);

    /* Stale expected_revision -> revision_conflict */
    r = call_db(
        "db.command",
        "{\"expected_revision\":1,\"statements\":[{\"sql\":\"UPDATE accounts SET balance = balance + 1 WHERE id = 'bob'\"}]}");
    CHECK(has_substr(r, "revision_conflict:"), "stale expected_revision rejected", r);
    rf_storage_free(r);

    /* Benign overdraft CHECK(balance >= 0) failure rolls back entire command & does not poison key */
    r = call_db(
        "db.command",
        "{"
        "\"idempotency\":{\"scope\":\"ledger:transfer\",\"key\":\"tx-overdraft\"},"
        "\"statements\":["
        "  {\"sql\":\"UPDATE accounts SET balance = balance + 1000 WHERE id = 'bob'\"},"
        "  {\"sql\":\"UPDATE accounts SET balance = balance - 1000 WHERE id = 'alice'\"}"
        "],"
        "\"events\":[{\"stream\":\"ledger\",\"type\":\"never.emitted\",\"payload\":{}}]"
        "}");
    CHECK(has_substr(r, "\"error\":"), "overdraft command failed", r);
    rf_storage_free(r);

    r = call_db("db.query_one", "{\"sql\":\"SELECT balance FROM accounts WHERE id = 'bob'\"}");
    CHECK(has_substr(r, "\"balance\":95") && has_substr(r, "\"revision\":3"),
          "bob rollback verified", r);
    rf_storage_free(r);

    r = call_db(
        "db.command",
        "{"
        "\"idempotency\":{\"scope\":\"ledger:transfer\",\"key\":\"tx-overdraft\"},"
        "\"statements\":[{\"sql\":\"UPDATE accounts SET balance = balance + 1 WHERE id = 'alice'\"}],"
        "\"events\":[{\"stream\":\"ledger\",\"type\":\"alice.topup\",\"payload\":{\"amount\":1}}]"
        "}");
    CHECK(has_substr(r, "\"replayed\":false") && has_substr(r, "\"revision\":4"),
          "failed key not poisoned", r);
    rf_storage_free(r);
}

static void test_cursor_gap_reset_and_backup_restore(const char *backup_path, const char *corrupt_path) {
    char *r = call_db("db.cursor", "{}");
    char epoch1[64];
    long long rev_now = 0;
    CHECK(extract_json_str(r, "epoch", epoch1, sizeof(epoch1)), "cursor epoch", r);
    CHECK(extract_json_i64(r, "revision", &rev_now) && rev_now == 4, "cursor rev == 4", r);
    rf_storage_free(r);

    char req[512];
    snprintf(req, sizeof(req), "{\"cursor\":{\"epoch\":\"%s\",\"revision\":0},\"limit\":2}", epoch1);
    r = call_db("db.events", req);
    CHECK(has_substr(r, "\"status\":\"ok\"") && has_substr(r, "\"has_more\":true"), "page 1 has_more", r);
    rf_storage_free(r);

    snprintf(req, sizeof(req), "{\"cursor\":{\"epoch\":\"%s\",\"revision\":2},\"limit\":10}", epoch1);
    r = call_db("db.events", req);
    CHECK(has_substr(r, "\"status\":\"ok\"") && has_substr(r, "\"has_more\":false"), "page 2 caught up", r);
    rf_storage_free(r);

    snprintf(req, sizeof(req), "{\"path\":\"%s\",\"verify\":true}", backup_path);
    r = call_db("db.backup", req);
    CHECK(has_substr(r, "\"ok\":") && has_substr(r, "\"verified\":true") && has_substr(r, "\"head_revision\":4"),
          "backup ok", r);
    rf_storage_free(r);

    /* Overwrite same backup path to confirm portable replace semantics (Windows MoveFileExW / POSIX rename) */
    r = call_db("db.backup", req);
    CHECK(has_substr(r, "\"ok\":") && has_substr(r, "\"verified\":true"), "backup overwrite ok", r);
    rf_storage_free(r);

    r = call_db(
        "db.command",
        "{"
        "\"statements\":[{\"sql\":\"UPDATE accounts SET balance = balance + 1 WHERE id = 'alice'\"}],"
        "\"events\":["
        "  {\"stream\":\"ledger\",\"type\":\"ev.5\",\"payload\":{\"n\":5}},"
        "  {\"stream\":\"ledger\",\"type\":\"ev.6\",\"payload\":{\"n\":6}}"
        "]"
        "}");
    CHECK(has_substr(r, "\"revision\":6"), "revision 6", r);
    rf_storage_free(r);

    r = call_db("db.prune_events", "{\"keep_last\":2}");
    CHECK(has_substr(r, "\"deleted\":4") && has_substr(r, "\"min_available_revision\":5"),
          "pruned 4 events", r);
    rf_storage_free(r);

    snprintf(req, sizeof(req), "{\"cursor\":{\"epoch\":\"%s\",\"revision\":4},\"limit\":10}", epoch1);
    r = call_db("db.events", req);
    CHECK(has_substr(r, "\"status\":\"ok\"") && has_substr(r, "\"type\":\"ev.5\""),
          "boundary cursor rev=4 has no gap", r);
    rf_storage_free(r);

    snprintf(req, sizeof(req), "{\"cursor\":{\"epoch\":\"%s\",\"revision\":2},\"limit\":10}", epoch1);
    r = call_db("db.events", req);
    CHECK(has_substr(r, "\"status\":\"gap\"") && has_substr(r, "\"gap_from\":3") && has_substr(r, "\"gap_to\":4"),
          "gap semantics exact", r);
    rf_storage_free(r);

    snprintf(req, sizeof(req), "{\"cursor\":{\"epoch\":\"%s\",\"revision\":99},\"limit\":10}", epoch1);
    r = call_db("db.events", req);
    CHECK(has_substr(r, "\"status\":\"reset\"") && has_substr(r, "\"reason\":\"cursor_ahead_of_head\""),
          "future cursor reset", r);
    rf_storage_free(r);

    FILE *fp = fopen(corrupt_path, "wb");
    CHECK(fp != NULL, "create corrupt file", corrupt_path);
    fwrite("not a sqlite database", 1, 21, fp);
    fclose(fp);

    snprintf(req, sizeof(req), "{\"path\":\"%s\",\"verify\":true}", corrupt_path);
    r = call_db("db.restore", req);
    CHECK(has_substr(r, "\"error\":"), "corrupt restore rejected", r);
    rf_storage_free(r);

    snprintf(req, sizeof(req), "{\"path\":\"%s\",\"verify\":true,\"rotate_epoch\":true}", backup_path);
    r = call_db("db.restore", req);
    CHECK(has_substr(r, "\"ok\":") && has_substr(r, "\"head_revision\":4"), "restore ok", r);
    char epoch2[64];
    CHECK(extract_json_str(r, "epoch", epoch2, sizeof(epoch2)) && strcmp(epoch1, epoch2) != 0,
          "epoch rotated on restore", r);
    rf_storage_free(r);

    snprintf(req, sizeof(req), "{\"cursor\":{\"epoch\":\"%s\",\"revision\":4},\"limit\":10}", epoch1);
    r = call_db("db.events", req);
    CHECK(has_substr(r, "\"status\":\"reset\"") && has_substr(r, "\"reason\":\"epoch_mismatch\""),
          "stale epoch triggers reset", r);
    rf_storage_free(r);
}

static void test_resource_limits_and_bounded_queues(const char *db_path) {
    /* 1. Statement duration cap via SQLite progress handler */
    char *r = call_db(
        "db.query",
        "{\"sql\":\"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r) SELECT COUNT(*) AS n FROM r\","
        " \"timeout_ms\":40}");
    CHECK(has_substr(r, "statement_timeout:"), "runaway recursive CTE aborted by duration cap", r);
    rf_storage_free(r);

    /* 2. Row cap enforcement on db.query */
    r = call_db(
        "db.query",
        "{\"sql\":\"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 25) SELECT x FROM r\","
        " \"max_rows\":10}");
    CHECK(has_substr(r, "result_rows_limit:"), "row cap enforced on db.query", r);
    rf_storage_free(r);

    /* 3. Result bytes cap enforcement on db.query */
    r = call_db(
        "db.query",
        "{\"sql\":\"SELECT printf('%02048d', 1) AS pad\", \"max_bytes\":1024}");
    CHECK(has_substr(r, "result_bytes_limit:"), "result bytes cap enforced on db.query", r);
    rf_storage_free(r);

    /* 4. Bounded reader queue & wait deadline (1 reader, 1 waiter max, 60ms deadline) */
    rf_storage_shutdown();
    reset_default_env(db_path);
    uv_os_setenv("ROC_WEB_DB_MAX_READERS", "1");
    uv_os_setenv("ROC_WEB_DB_MAX_READ_WAITERS", "1");
    uv_os_setenv("ROC_WEB_DB_READ_WAIT_MS", "60");
    uv_os_setenv("ROC_WEB_DB_MAX_STMT_MS", "350");

    /* Warm init */
    r = call_db("db.info", "{}");
    CHECK(has_substr(r, "\"max_readers\":1") && has_substr(r, "\"max_read_waiters\":1"),
          "tight reader queue configured", r);
    rf_storage_free(r);

    const char *slow_read_json =
        "{\"sql\":\"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r) SELECT COUNT(*) AS n FROM r\","
        " \"timeout_ms\":260}";
    queue_probe_ctx r1 = { "db.query", slow_read_json, NULL };
    queue_probe_ctx r2 = { "db.query", "{\"sql\":\"SELECT 1 AS a\"}", NULL };
    queue_probe_ctx r3 = { "db.query", "{\"sql\":\"SELECT 2 AS b\"}", NULL };

    uv_thread_t t1, t2, t3;
    CHECK(uv_thread_create(&t1, queue_probe_thread, &r1) == 0, "spawn slow reader", "");
    uv_sleep(25);
    CHECK(uv_thread_create(&t2, queue_probe_thread, &r2) == 0, "spawn queued reader 1", "");
    CHECK(uv_thread_create(&t3, queue_probe_thread, &r3) == 0, "spawn queued reader 2", "");
    uv_thread_join(&t1);
    uv_thread_join(&t2);
    uv_thread_join(&t3);

    CHECK(has_substr(r1.response, "statement_timeout:"), "slow reader hit statement_timeout", r1.response);
    bool r2_bounded = has_substr(r2.response, "read_queue_full:") || has_substr(r2.response, "read_queue_timeout:");
    bool r3_bounded = has_substr(r3.response, "read_queue_full:") || has_substr(r3.response, "read_queue_timeout:");
    CHECK(r2_bounded && r3_bounded, "bounded reader queue rejected/timed out both excess readers", r2.response);
    rf_storage_free(r1.response);
    rf_storage_free(r2.response);
    rf_storage_free(r3.response);

    /* Confirm pool fully recovered with zero leaked slots */
    r = call_db("db.query_one", "{\"sql\":\"SELECT 42 AS answer\"}");
    CHECK(has_substr(r, "\"answer\":42"), "reader pool recovered cleanly", r);
    rf_storage_free(r);

    /* 5. Bounded writer queue & wait deadline (1 waiter max, 60ms deadline) */
    rf_storage_shutdown();
    reset_default_env(db_path);
    uv_os_setenv("ROC_WEB_DB_MAX_WRITE_WAITERS", "1");
    uv_os_setenv("ROC_WEB_DB_WRITE_WAIT_MS", "60");
    uv_os_setenv("ROC_WEB_DB_MAX_STMT_MS", "350");

    r = call_db("db.info", "{}");
    CHECK(has_substr(r, "\"max_write_waiters\":1"), "tight writer queue configured", r);
    rf_storage_free(r);

    const char *slow_write_json =
        "{\"statements\":[{\"sql\":\"UPDATE accounts SET balance = balance + (WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r) SELECT COUNT(*) FROM r) WHERE id = 'alice'\"}],"
        " \"timeout_ms\":260}";
    queue_probe_ctx w1 = { "db.command", slow_write_json, NULL };
    queue_probe_ctx w2 = { "db.exec", "{\"sql\":\"UPDATE accounts SET balance = balance + 0 WHERE id = 'bob'\"}", NULL };
    queue_probe_ctx w3 = { "db.exec", "{\"sql\":\"UPDATE accounts SET balance = balance + 0 WHERE id = 'bob'\"}", NULL };

    CHECK(uv_thread_create(&t1, queue_probe_thread, &w1) == 0, "spawn slow writer", "");
    uv_sleep(25);
    CHECK(uv_thread_create(&t2, queue_probe_thread, &w2) == 0, "spawn queued writer 1", "");
    CHECK(uv_thread_create(&t3, queue_probe_thread, &w3) == 0, "spawn queued writer 2", "");
    uv_thread_join(&t1);
    uv_thread_join(&t2);
    uv_thread_join(&t3);

    CHECK(has_substr(w1.response, "statement_timeout:"), "slow writer hit statement_timeout", w1.response);
    bool w2_bounded = has_substr(w2.response, "write_queue_full:") || has_substr(w2.response, "write_queue_timeout:");
    bool w3_bounded = has_substr(w3.response, "write_queue_full:") || has_substr(w3.response, "write_queue_timeout:");
    CHECK(w2_bounded && w3_bounded, "bounded writer queue rejected/timed out both excess writers", w2.response);
    rf_storage_free(w1.response);
    rf_storage_free(w2.response);
    rf_storage_free(w3.response);

    /* Confirm writer recovered cleanly with zero leaked busy state */
    r = call_db("db.exec", "{\"sql\":\"UPDATE accounts SET balance = balance + 0 WHERE id = 'bob'\"}");
    CHECK(has_substr(r, "\"ok\":"), "writer recovered cleanly", r);
    rf_storage_free(r);

    /* Restore default limits */
    rf_storage_shutdown();
    reset_default_env(db_path);
}

static void test_concurrency_stress(void) {
    char *r = call_db(
        "db.migrate",
        "{\"migrations\":[{\"version\":2,\"name\":\"002_stress\",\"checksum\":\"chk-v2\",\"statements\":["
        "  \"CREATE TABLE stress_items (id INTEGER PRIMARY KEY AUTOINCREMENT, worker_id INTEGER NOT NULL, seq INTEGER NOT NULL, tag TEXT NOT NULL)\""
        "]}]}");
    CHECK(has_substr(r, "\"applied\":[2]"), "stress table migrated", r);
    rf_storage_free(r);

    enum { N_WRITERS = 4, N_READERS = 8, WRITE_ITERS = 25, READ_ITERS = 40 };
    uv_thread_t writers[N_WRITERS];
    uv_thread_t readers[N_READERS];
    worker_ctx wctx[N_WRITERS];
    worker_ctx rctx[N_READERS];

    for (int i = 0; i < N_WRITERS; i++) {
        wctx[i].worker_id = i;
        wctx[i].iterations = WRITE_ITERS;
        wctx[i].ok = false;
        wctx[i].err[0] = '\0';
        CHECK(uv_thread_create(&writers[i], writer_thread, &wctx[i]) == 0, "spawn writer", "");
    }
    for (int i = 0; i < N_READERS; i++) {
        rctx[i].worker_id = i;
        rctx[i].iterations = READ_ITERS;
        rctx[i].ok = false;
        rctx[i].err[0] = '\0';
        CHECK(uv_thread_create(&readers[i], reader_thread, &rctx[i]) == 0, "spawn reader", "");
    }

    for (int i = 0; i < N_WRITERS; i++) {
        uv_thread_join(&writers[i]);
        CHECK(wctx[i].ok, "writer thread succeeded", wctx[i].err);
    }
    for (int i = 0; i < N_READERS; i++) {
        uv_thread_join(&readers[i]);
        CHECK(rctx[i].ok, "reader thread succeeded", rctx[i].err);
    }

    r = call_db("db.query_one", "{\"sql\":\"SELECT COUNT(*) AS cnt FROM stress_items\"}");
    long long cnt = 0;
    CHECK(extract_json_i64(r, "cnt", &cnt) && cnt == N_WRITERS * WRITE_ITERS,
          "all 100 concurrent writes committed", r);
    rf_storage_free(r);

    r = call_db("db.verify", "{}");
    CHECK(has_substr(r, "\"integrity\":\"ok\""), "integrity ok after stress test", r);
    rf_storage_free(r);
}

static void test_seeded_sqlite_disk_faults(const char *tmpdir) {
    register_fault_vfs();

    char fdb_path[512], fdb_uri[600];
    snprintf(fdb_path, sizeof(fdb_path), "%s/fault_test.sqlite", tmpdir);
    snprintf(fdb_uri, sizeof(fdb_uri), "file:%s?vfs=rf_fault_vfs", fdb_path);

    rf_storage_shutdown();
    unlink_db_files(fdb_path);
    fault_reset(0x5EEDCAFE12345678ULL);
    reset_default_env(fdb_uri);

    char *r = call_db(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"001_faults\",\"checksum\":\"chk-f1\",\"statements\":["
        "  \"CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT NOT NULL UNIQUE, cents INTEGER NOT NULL)\""
        "]}]}");
    CHECK(has_substr(r, "\"applied\":[1]"), "fault DB migrated v1", r);
    rf_storage_free(r);

    /* 1. Inject deterministic SQLITE_IOERR_WRITE during db.command -> atomic rollback + clean retry */
    fault_arm_write(SQLITE_IOERR_WRITE, 1);
    const char *cmd_ioerr =
        "{"
        "\"idempotency\":{\"scope\":\"orders:create\",\"key\":\"ord-1\"},"
        "\"statements\":[{\"sql\":\"INSERT INTO orders (ref, cents) VALUES ('ord-1', 1500)\"}],"
        "\"events\":[{\"stream\":\"orders\",\"type\":\"order.created\",\"entity_id\":\"ord-1\",\"payload\":{\"cents\":1500}}]"
        "}";
    r = call_db("db.command", cmd_ioerr);
    CHECK(has_substr(r, "\"error\":"), "SQLITE_IOERR_WRITE surfaced cleanly", r);
    CHECK(fault_injected_count() >= 1, "write fault was actually injected", r);
    rf_storage_free(r);

    fault_reset(1);
    r = call_db("db.verify", "{}");
    CHECK(has_substr(r, "\"integrity\":\"ok\""), "DB intact after SQLITE_IOERR_WRITE", r);
    rf_storage_free(r);
    r = call_db("db.query_one", "{\"sql\":\"SELECT COUNT(*) AS cnt FROM orders\"}");
    CHECK(has_substr(r, "\"cnt\":0") && has_substr(r, "\"revision\":0"),
          "zero partial rows/events after disk write fault", r);
    rf_storage_free(r);

    /* Retry same idempotency key after disk recovers -> succeeds cleanly! */
    r = call_db("db.command", cmd_ioerr);
    CHECK(has_substr(r, "\"replayed\":false") && has_substr(r, "\"revision\":1"),
          "retry succeeded after write fault cleared", r);
    rf_storage_free(r);

    /* 2. Inject deterministic SQLITE_FULL (disk full) during db.command */
    fault_arm_write(SQLITE_FULL, 1);
    const char *cmd_full =
        "{"
        "\"idempotency\":{\"scope\":\"orders:create\",\"key\":\"ord-2\"},"
        "\"statements\":[{\"sql\":\"INSERT INTO orders (ref, cents) VALUES ('ord-2', 2500)\"}],"
        "\"events\":[{\"stream\":\"orders\",\"type\":\"order.created\",\"entity_id\":\"ord-2\",\"payload\":{\"cents\":2500}}]"
        "}";
    r = call_db("db.command", cmd_full);
    CHECK(has_substr(r, "\"error\":"), "SQLITE_FULL surfaced cleanly", r);
    rf_storage_free(r);

    fault_reset(2);
    r = call_db("db.verify", "{}");
    CHECK(has_substr(r, "\"integrity\":\"ok\""), "DB intact after SQLITE_FULL", r);
    rf_storage_free(r);
    r = call_db("db.command", cmd_full);
    CHECK(has_substr(r, "\"replayed\":false") && has_substr(r, "\"revision\":2"),
          "retry succeeded after SQLITE_FULL cleared", r);
    rf_storage_free(r);

    /* 3. Inject deterministic SQLITE_IOERR_FSYNC during db.command */
    fault_arm_sync(SQLITE_IOERR_FSYNC, 1);
    const char *cmd_fsync =
        "{"
        "\"idempotency\":{\"scope\":\"orders:create\",\"key\":\"ord-3\"},"
        "\"statements\":[{\"sql\":\"INSERT INTO orders (ref, cents) VALUES ('ord-3', 3500)\"}],"
        "\"events\":[{\"stream\":\"orders\",\"type\":\"order.created\",\"entity_id\":\"ord-3\",\"payload\":{\"cents\":3500}}]"
        "}";
    r = call_db("db.command", cmd_fsync);
    CHECK(has_substr(r, "\"error\":"), "SQLITE_IOERR_FSYNC surfaced cleanly", r);
    rf_storage_free(r);

    fault_reset(3);
    r = call_db("db.verify", "{}");
    CHECK(has_substr(r, "\"integrity\":\"ok\""), "DB intact after SQLITE_IOERR_FSYNC", r);
    rf_storage_free(r);
    r = call_db("db.command", cmd_fsync);
    CHECK(has_substr(r, "\"replayed\":false") && has_substr(r, "\"revision\":3"),
          "retry succeeded after SQLITE_IOERR_FSYNC cleared", r);
    rf_storage_free(r);

    /* 4. Inject deterministic SQLITE_IOERR_READ on reader -> no leaked reader slot */
    fault_arm_read(SQLITE_IOERR_READ, 1);
    r = call_db("db.query", "{\"sql\":\"SELECT * FROM orders ORDER BY id\"}");
    /* Reader might hit cached page on first open; ensure pool active_readers == 0 regardless */
    rf_storage_free(r);
    fault_reset(4);
    r = call_db("db.info", "{}");
    CHECK(has_substr(r, "\"active_readers\":0"), "zero leaked reader slots after read fault", r);
    rf_storage_free(r);

    /* 5. Inject deterministic disk fault during migration v2 -> atomic rollback, retry succeeds */
    fault_arm_write(SQLITE_IOERR_WRITE, 1);
    const char *mig_v2 =
        "{\"migrations\":[{\"version\":2,\"name\":\"002_add_note\",\"checksum\":\"chk-f2\",\"statements\":["
        "  \"ALTER TABLE orders ADD COLUMN note TEXT\""
        "]}]}";
    r = call_db("db.migrate", mig_v2);
    CHECK(has_substr(r, "\"error\":"), "migration v2 failed cleanly on disk fault", r);
    rf_storage_free(r);

    fault_reset(5);
    r = call_db("db.info", "{}");
    CHECK(has_substr(r, "\"schema_version\":1"), "schema_version remained 1 after failed migration", r);
    rf_storage_free(r);
    r = call_db("db.migrate", mig_v2);
    CHECK(has_substr(r, "\"applied\":[2]") && has_substr(r, "\"schema_version\":2"),
          "migration v2 retry succeeded after fault cleared", r);
    rf_storage_free(r);

    /* 6. Seeded deterministic fault sweep across seeds 1..4 */
    int expected_orders = 3;
    for (uint64_t seed = 1; seed <= 4; seed++) {
        fault_arm_seeded_sweep(seed * 0x9E3779B97F4A7C15ULL,
                               (seed % 2 == 0) ? SQLITE_FULL : SQLITE_IOERR_WRITE, 35);
        int committed = 0;
        int failed = 0;
        for (int k = 0; k < 12; k++) {
            char payload[512];
            snprintf(
                payload, sizeof(payload),
                "{"
                "\"idempotency\":{\"scope\":\"sweep:%" PRIu64 "\",\"key\":\"k-%d\"},"
                "\"statements\":[{\"sql\":\"INSERT INTO orders (ref, cents) VALUES ('s%" PRIu64 "-%d', %d)\"}],"
                "\"events\":[{\"stream\":\"orders\",\"type\":\"order.created\",\"payload\":{\"k\":%d}}]"
                "}",
                seed, k, seed, k, 100 + k, k);
            r = call_db("db.command", payload);
            if (has_substr(r, "\"ok\":")) {
                committed++;
            } else {
                failed++;
            }
            rf_storage_free(r);
        }
        fault_reset(seed);
        expected_orders += committed;

        /* Verify DB integrity and exact row/event invariant: orders count == head_revision! */
        r = call_db("db.verify", "{}");
        CHECK(has_substr(r, "\"integrity\":\"ok\"") && has_substr(r, "\"foreign_key_violations\":[]"),
              "integrity clean after seeded fault sweep", r);
        rf_storage_free(r);

        r = call_db("db.query_one", "{\"sql\":\"SELECT COUNT(*) AS cnt FROM orders\"}");
        long long cnt = 0, rev = 0;
        CHECK(extract_json_i64(r, "cnt", &cnt) && cnt == expected_orders,
              "row count exact after seeded fault sweep", r);
        CHECK(extract_json_i64(r, "revision", &rev) && rev == expected_orders,
              "event revision matches row count 1:1 after seeded fault sweep", r);
        rf_storage_free(r);
        (void)failed;
    }

    rf_storage_shutdown();
    unlink_db_files(fdb_path);
}

static void test_memory_mode(void) {
    rf_storage_shutdown();
    reset_default_env(":memory:");

    char *r = call_db("db.info", "{}");
    CHECK(has_substr(r, "\"path\":\":memory:\""), "memory mode initialized", r);
    rf_storage_free(r);

    r = call_db(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"001_mem\",\"statements\":[\"CREATE TABLE m (id INTEGER PRIMARY KEY, v TEXT)\"]}]}");
    CHECK(has_substr(r, "\"applied\":[1]"), "memory migration ok", r);
    rf_storage_free(r);

    r = call_db(
        "db.command",
        "{\"statements\":[{\"sql\":\"INSERT INTO m (v) VALUES (:v)\",\"params\":{\"v\":\"mem-ok\"}}],"
        " \"events\":[{\"stream\":\"m\",\"type\":\"m.created\",\"payload\":{\"v\":\"mem-ok\"}}]}");
    CHECK(has_substr(r, "\"revision\":1"), "memory command ok", r);
    rf_storage_free(r);

    r = call_db("db.query", "{\"sql\":\"DELETE FROM m\"}");
    CHECK(has_substr(r, "authorizer_denied:"), "write rejected on db.query in memory mode", r);
    rf_storage_free(r);

    r = call_db("db.query_one", "{\"sql\":\"SELECT v FROM m WHERE id = 1\"}");
    CHECK(has_substr(r, "\"v\":\"mem-ok\""), "memory query_one ok", r);
    rf_storage_free(r);

    rf_storage_shutdown();
}

int main(void) {
    char base_tmp[512];
    size_t tlen = sizeof(base_tmp);
    if (uv_os_tmpdir(base_tmp, &tlen) != 0) {
        snprintf(base_tmp, sizeof(base_tmp), "/tmp");
    }

    char tmpdir[640];
    snprintf(tmpdir, sizeof(tmpdir), "%s/rf_storage_ctest_%lld_%llu",
             base_tmp, (long long)uv_os_getpid(), (unsigned long long)(uv_hrtime() & 0xfffffffULL));

    uv_fs_t mk;
    if (uv_fs_mkdir(NULL, &mk, tmpdir, 0700, NULL) != 0) {
        fprintf(stderr, "mkdir failed: %s\n", tmpdir);
        uv_fs_req_cleanup(&mk);
        return 1;
    }
    uv_fs_req_cleanup(&mk);

    char db_path[768], backup_path[768], corrupt_path[768];
    snprintf(db_path, sizeof(db_path), "%s/app.sqlite", tmpdir);
    snprintf(backup_path, sizeof(backup_path), "%s/backup.sqlite", tmpdir);
    snprintf(corrupt_path, sizeof(corrupt_path), "%s/corrupt.sqlite", tmpdir);

    test_envelope_and_lazy_init(db_path);
    test_migrations_and_benign_binding();
    test_authorizer_enforcement();
    test_atomic_commands_and_collision_resistant_digest();
    test_cursor_gap_reset_and_backup_restore(backup_path, corrupt_path);
    test_resource_limits_and_bounded_queues(db_path);
    test_concurrency_stress();
    test_seeded_sqlite_disk_faults(tmpdir);
    test_memory_mode();

    unlink_db_files(db_path);
    uv_fs_t rm;
    uv_fs_unlink(NULL, &rm, backup_path, NULL); uv_fs_req_cleanup(&rm);
    uv_fs_unlink(NULL, &rm, corrupt_path, NULL); uv_fs_req_cleanup(&rm);
    uv_fs_rmdir(NULL, &rm, tmpdir, NULL); uv_fs_req_cleanup(&rm);

    printf("storage_c_test: ALL %d CHECKS PASSED!\n", g_checks);
    return 0;
}
