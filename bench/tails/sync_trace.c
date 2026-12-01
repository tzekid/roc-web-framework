/*
 * Linux benchmark-only LD_PRELOAD tracer for fsync(2) and fdatasync(2).
 *
 * Scope:
 *   - Loaded ONLY in the benchmarked child server process.
 *   - Intercepts ONLY fsync() and fdatasync() and forwards the exact libc
 *     symbol with preserved return value and errno (never skips/defers syncs).
 *   - Records CLOCK_MONOTONIC start/end timestamps, op, file class
 *     (wal / main / other), fd, pid, tid, rc, and errno into bounded
 *     preallocated anonymous mmap memory (no heap allocations or logging on
 *     the sync path).
 *   - Classifies fds on first access via /proc/self/fd/<fd> readlink, cached
 *     per fd and validated against (dev, ino, mode_type, btime) via statx(2)
 *     (with fstat(2) fallback) so fd reuse via close/dup2/dup3/close_range or
 *     raw SYS_close is detected immediately without hooking close().
 *   - Fork-safe (pthread_atfork + owner PID guard), recursion-safe, and strips
 *     itself from LD_PRELOAD + unsets RF_SYNC_TRACE during init so subprocesses
 *     are not instrumented and cannot clobber the parent trace file.
 *   - Flushes compact NDJSON once at process exit to RF_SYNC_TRACE.
 *
 * Build (Linux):
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -fvisibility=hidden \
 *      -shared -pthread bench/tails/sync_trace.c -o .build/sync_trace.so -ldl
 *
 * Environment variables:
 *   RF_SYNC_TRACE            Required output path; if unset/empty, tracer stays
 *                            dormant with ~1ns pass-through overhead.
 *   RF_SYNC_TRACE_MAX_EVENTS Optional ring/buffer cap (default 262144, range
 *                            1..4194304). Summary counters stay exact if capped.
 *   RF_SYNC_TRACE_COMM       Optional executable basename filter (e.g.
 *                            "approvals" or "analytics"). Non-matching launcher
 *                            processes stay dormant and preserve env vars.
 *   RF_SYNC_TRACE_KEEP_ENV   If set to "1", keep LD_PRELOAD / RF_SYNC_TRACE in
 *                            the process environment after init.
 *   ROC_WEB_DB               Optional SQLite DB path; exact matches classify as
 *                            "main" and "<path>-wal" as "wal" even without a
 *                            standard .sqlite/.db suffix.
 */
#ifndef __linux__
#error "bench/tails/sync_trace.c is Linux-only (LD_PRELOAD + /proc/self/fd)"
#endif

#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define RF_DEFAULT_MAX_EVENTS 262144u
#define RF_HARD_MAX_EVENTS    4194304u
#define RF_FD_CACHE_CAP       65536u
#define RF_OUT_BUF_SIZE       65536u

/* Operation codes stored in rf_sync_event.op (0 == uncommitted slot). */
#define RF_OP_UNCOMMITTED 0u
#define RF_OP_FSYNC       1u
#define RF_OP_FDATASYNC   2u

/* File class codes. */
#define RF_CLS_OTHER 0u
#define RF_CLS_WAL   1u
#define RF_CLS_MAIN  2u
#define RF_CLS_COUNT 3u

/* Linux kernel UAPI constants & struct for statx(2) (avoids libc header drift). */
#define RF_AT_EMPTY_PATH      0x1000
#define RF_AT_STATX_DONT_SYNC 0x4000
#define RF_STATX_TYPE         0x0001u
#define RF_STATX_INO          0x0100u
#define RF_STATX_BTIME        0x0800u

struct rf_statx_timestamp {
    int64_t  tv_sec;
    uint32_t tv_nsec;
    int32_t  __reserved;
};

struct rf_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t __spare0[1];
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    struct rf_statx_timestamp stx_atime;
    struct rf_statx_timestamp stx_btime;
    struct rf_statx_timestamp stx_ctime;
    struct rf_statx_timestamp stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t stx_mnt_id;
    uint32_t stx_dio_mem_align;
    uint32_t stx_dio_offset_align;
    uint64_t __spare3[12];
};

_Static_assert(sizeof(struct rf_statx) == 256, "rf_statx ABI size mismatch");

typedef int (*rf_sync_fn)(int);

typedef struct {
    uint64_t        start_ns;
    uint64_t        end_ns;
    uint32_t        tid;
    int32_t         fd;
    int32_t         err;
    int16_t         rc;
    uint8_t         cls;
    _Atomic uint8_t op; /* written last with release; 0 == uncommitted */
} rf_sync_event;

_Static_assert(sizeof(rf_sync_event) == 32, "rf_sync_event should remain 32 bytes");

typedef struct {
    uint64_t dev;
    uint64_t ino;
    int64_t  btime_sec;
    uint32_t btime_nsec;
    uint32_t mode_type;
    uint8_t  btime_valid;
} rf_fd_id;

typedef struct {
    _Atomic uint64_t seq; /* even = stable, odd = writer in progress */
    _Atomic uint64_t dev;
    _Atomic uint64_t ino;
    _Atomic int64_t  btime_sec;
    _Atomic uint32_t btime_nsec;
    _Atomic uint32_t mode_type;
    _Atomic uint8_t  btime_valid;
    _Atomic uint8_t  cls;
    _Atomic uint8_t  valid;
} rf_fd_cache_slot;

typedef struct {
    _Atomic uint64_t count;
    _Atomic uint64_t err_count;
    _Atomic uint64_t sum_ns;
    _Atomic uint64_t max_ns;
} rf_op_cls_summary;

/* Forward declarations for self-check in dlsym resolution. */
__attribute__((visibility("default"))) int fsync(int fd);
__attribute__((visibility("default"))) int fdatasync(int fd);

static _Atomic uintptr_t g_real_fsync = 0;
static _Atomic uintptr_t g_real_fdatasync = 0;

static _Atomic int      g_enabled = 0;
static _Atomic int      g_flushed = 0;
static _Atomic uint64_t g_fork_gen = 1;
static pid_t            g_owner_pid = 0;

static rf_sync_event    *g_events = NULL;
static uint64_t          g_event_cap = 0;
static _Atomic uint64_t  g_event_seq = 0;

static rf_fd_cache_slot *g_fd_cache = NULL;
static _Atomic uint64_t  g_readlinks = 0;
static _Atomic uint64_t  g_cache_hits = 0;
static _Atomic uint64_t  g_statx_fallbacks = 0;

/* summary[op_index][cls] where op_index 0 = fsync, 1 = fdatasync. */
static rf_op_cls_summary g_summary[2][RF_CLS_COUNT];

static uint64_t g_init_mono_ns = 0;
static uint64_t g_init_realtime_ns = 0;

static char g_trace_path[PATH_MAX];
static char g_db_path[PATH_MAX];
static char g_db_realpath[PATH_MAX];
static char g_out_buf[RF_OUT_BUF_SIZE];

static _Thread_local int      t_in_hook = 0;
static _Thread_local int      t_in_dlsym = 0;
static _Thread_local uint32_t t_tid = 0;
static _Thread_local uint64_t t_tid_gen = 0;

static inline uint64_t rf_now_ns(clockid_t clk) {
    struct timespec ts;
    if (clock_gettime(clk, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static inline uint32_t rf_get_tid(void) {
    uint64_t gen = atomic_load_explicit(&g_fork_gen, memory_order_relaxed);
    if (t_tid == 0 || t_tid_gen != gen) {
        long tid = syscall(SYS_gettid);
        t_tid = (tid > 0) ? (uint32_t)tid : (uint32_t)getpid();
        t_tid_gen = gen;
    }
    return t_tid;
}

static rf_sync_fn rf_resolve_real(uint8_t op) {
    _Atomic uintptr_t *slot = (op == RF_OP_FSYNC) ? &g_real_fsync : &g_real_fdatasync;
    uintptr_t cached = atomic_load_explicit(slot, memory_order_acquire);
    if (cached != 0) {
        return (rf_sync_fn)cached;
    }
    if (t_in_dlsym) {
        return NULL;
    }

    int saved = errno;
    t_in_dlsym = 1;
    const char *sym = (op == RF_OP_FSYNC) ? "fsync" : "fdatasync";
    void *ptr = dlsym(RTLD_NEXT, sym);
    t_in_dlsym = 0;
    errno = saved;

    if (ptr == (void *)fsync || ptr == (void *)fdatasync) {
        ptr = NULL;
    }
    if (ptr != NULL) {
        atomic_store_explicit(slot, (uintptr_t)ptr, memory_order_release);
    }
    return (rf_sync_fn)ptr;
}

static inline int rf_call_real(int fd, uint8_t op) {
    rf_sync_fn fn = rf_resolve_real(op);
    if (fn != NULL) {
        return fn(fd);
    }
    return (int)syscall(op == RF_OP_FSYNC ? SYS_fsync : SYS_fdatasync, fd);
}

static int rf_fd_identity(int fd, rf_fd_id *out) {
#ifdef SYS_statx
    struct rf_statx stx;
    long rc = syscall(SYS_statx, fd, "",
                      RF_AT_EMPTY_PATH | RF_AT_STATX_DONT_SYNC,
                      RF_STATX_TYPE | RF_STATX_INO | RF_STATX_BTIME,
                      &stx);
    if (rc == 0) {
        out->dev = ((uint64_t)stx.stx_dev_major << 32) | (uint64_t)stx.stx_dev_minor;
        out->ino = stx.stx_ino;
        out->mode_type = (uint32_t)(stx.stx_mode & S_IFMT);
        if ((stx.stx_mask & RF_STATX_BTIME) != 0) {
            out->btime_valid = 1u;
            out->btime_sec = stx.stx_btime.tv_sec;
            out->btime_nsec = stx.stx_btime.tv_nsec;
        } else {
            out->btime_valid = 0u;
            out->btime_sec = 0;
            out->btime_nsec = 0;
        }
        return 0;
    }
    if (errno != ENOSYS && errno != EPERM) {
        return -1;
    }
    atomic_fetch_add_explicit(&g_statx_fallbacks, 1, memory_order_relaxed);
#endif
    struct stat st;
    if (fstat(fd, &st) != 0) {
        return -1;
    }
    out->dev = (uint64_t)st.st_dev;
    out->ino = (uint64_t)st.st_ino;
    out->mode_type = (uint32_t)(st.st_mode & S_IFMT);
    out->btime_valid = 0u;
    out->btime_sec = 0;
    out->btime_nsec = 0;
    return 0;
}

static int rf_cache_lookup(int fd, const rf_fd_id *id, uint8_t *cls_out) {
    if (g_fd_cache == NULL || fd < 0 || (uint32_t)fd >= RF_FD_CACHE_CAP) {
        return 0;
    }
    rf_fd_cache_slot *slot = &g_fd_cache[(uint32_t)fd];
    uint64_t s1 = atomic_load_explicit(&slot->seq, memory_order_acquire);
    if ((s1 & 1ull) != 0) {
        return 0;
    }

    uint8_t  valid       = atomic_load_explicit(&slot->valid, memory_order_relaxed);
    uint64_t dev         = atomic_load_explicit(&slot->dev, memory_order_relaxed);
    uint64_t ino         = atomic_load_explicit(&slot->ino, memory_order_relaxed);
    uint32_t mode_type   = atomic_load_explicit(&slot->mode_type, memory_order_relaxed);
    uint8_t  btime_valid = atomic_load_explicit(&slot->btime_valid, memory_order_relaxed);
    int64_t  btime_sec   = atomic_load_explicit(&slot->btime_sec, memory_order_relaxed);
    uint32_t btime_nsec  = atomic_load_explicit(&slot->btime_nsec, memory_order_relaxed);
    uint8_t  cls         = atomic_load_explicit(&slot->cls, memory_order_relaxed);

    atomic_thread_fence(memory_order_acquire);
    uint64_t s2 = atomic_load_explicit(&slot->seq, memory_order_relaxed);
    if (s1 != s2 || valid == 0) {
        return 0;
    }
    if (dev != id->dev || ino != id->ino || mode_type != id->mode_type ||
        btime_valid != id->btime_valid) {
        return 0;
    }
    if (id->btime_valid && (btime_sec != id->btime_sec || btime_nsec != id->btime_nsec)) {
        return 0;
    }
    *cls_out = cls;
    return 1;
}

static void rf_cache_store(int fd, const rf_fd_id *id, uint8_t cls) {
    if (g_fd_cache == NULL || fd < 0 || (uint32_t)fd >= RF_FD_CACHE_CAP) {
        return;
    }
    rf_fd_cache_slot *slot = &g_fd_cache[(uint32_t)fd];
    uint64_t s = atomic_load_explicit(&slot->seq, memory_order_relaxed);
    if ((s & 1ull) != 0) {
        return;
    }
    if (!atomic_compare_exchange_strong_explicit(&slot->seq, &s, s + 1ull,
                                                 memory_order_acquire,
                                                 memory_order_relaxed)) {
        return;
    }
    atomic_store_explicit(&slot->dev, id->dev, memory_order_relaxed);
    atomic_store_explicit(&slot->ino, id->ino, memory_order_relaxed);
    atomic_store_explicit(&slot->mode_type, id->mode_type, memory_order_relaxed);
    atomic_store_explicit(&slot->btime_valid, id->btime_valid, memory_order_relaxed);
    atomic_store_explicit(&slot->btime_sec, id->btime_sec, memory_order_relaxed);
    atomic_store_explicit(&slot->btime_nsec, id->btime_nsec, memory_order_relaxed);
    atomic_store_explicit(&slot->cls, cls, memory_order_relaxed);
    atomic_store_explicit(&slot->valid, 1u, memory_order_relaxed);
    atomic_store_explicit(&slot->seq, s + 2ull, memory_order_release);
}

static int rf_ends_with_ci(const char *str, size_t len, const char *suffix) {
    size_t slen = strlen(suffix);
    if (len < slen) {
        return 0;
    }
    const char *p = str + (len - slen);
    for (size_t i = 0; i < slen; ++i) {
        unsigned char a = (unsigned char)p[i];
        unsigned char b = (unsigned char)suffix[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

static int rf_matches_db_path(const char *path, size_t len, const char *db, uint8_t *cls_out) {
    size_t dlen = strlen(db);
    if (dlen == 0) {
        return 0;
    }
    if (len == dlen && memcmp(path, db, dlen) == 0) {
        *cls_out = RF_CLS_MAIN;
        return 1;
    }
    if (len == dlen + 4 && memcmp(path, db, dlen) == 0 && memcmp(path + dlen, "-wal", 4) == 0) {
        *cls_out = RF_CLS_WAL;
        return 1;
    }
    return 0;
}

static uint8_t rf_classify_path(const char *path, size_t len) {
    static const char deleted_suffix[] = " (deleted)";
    const size_t del_len = sizeof(deleted_suffix) - 1;
    if (len > del_len && memcmp(path + (len - del_len), deleted_suffix, del_len) == 0) {
        len -= del_len;
    }
    if (len == 0) {
        return RF_CLS_OTHER;
    }

    uint8_t cls = RF_CLS_OTHER;
    if (g_db_realpath[0] != '\0' && rf_matches_db_path(path, len, g_db_realpath, &cls)) {
        return cls;
    }
    if (g_db_path[0] != '\0' && rf_matches_db_path(path, len, g_db_path, &cls)) {
        return cls;
    }

    /* Inspect basename for standard SQLite WAL and main DB suffixes. */
    const char *base = path;
    size_t base_len = len;
    for (size_t i = len; i > 0; --i) {
        if (path[i - 1] == '/') {
            base = path + i;
            base_len = len - i;
            break;
        }
    }
    if (base_len > 4 && memcmp(base + (base_len - 4), "-wal", 4) == 0) {
        return RF_CLS_WAL;
    }
    if ((base_len > 7 && rf_ends_with_ci(base, base_len, ".sqlite")) ||
        (base_len > 8 && rf_ends_with_ci(base, base_len, ".sqlite3")) ||
        (base_len > 3 && rf_ends_with_ci(base, base_len, ".db")) ||
        (base_len > 4 && rf_ends_with_ci(base, base_len, ".db3"))) {
        return RF_CLS_MAIN;
    }
    return RF_CLS_OTHER;
}

static size_t rf_format_proc_fd(int fd, char *buf, size_t cap) {
    static const char prefix[] = "/proc/self/fd/";
    const size_t plen = sizeof(prefix) - 1;
    if (fd < 0 || cap < plen + 12) {
        return 0;
    }
    memcpy(buf, prefix, plen);
    char digits[16];
    size_t n = 0;
    unsigned int v = (unsigned int)fd;
    do {
        digits[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0);
    size_t pos = plen;
    while (n > 0) {
        buf[pos++] = digits[--n];
    }
    buf[pos] = '\0';
    return pos;
}

static uint8_t rf_classify_fd(int fd) {
    if (fd < 0) {
        return RF_CLS_OTHER;
    }
    rf_fd_id id;
    if (rf_fd_identity(fd, &id) != 0) {
        return RF_CLS_OTHER;
    }
    /* Non-regular fds (directories, pipes, sockets, devices) are always "other". */
    if (!S_ISREG(id.mode_type)) {
        return RF_CLS_OTHER;
    }
    uint8_t cls = RF_CLS_OTHER;
    if (rf_cache_lookup(fd, &id, &cls)) {
        atomic_fetch_add_explicit(&g_cache_hits, 1, memory_order_relaxed);
        return cls;
    }

    char proc_path[32];
    if (rf_format_proc_fd(fd, proc_path, sizeof(proc_path)) == 0) {
        return RF_CLS_OTHER;
    }
    char resolved[PATH_MAX];
    ssize_t n = readlink(proc_path, resolved, sizeof(resolved) - 1);
    atomic_fetch_add_explicit(&g_readlinks, 1, memory_order_relaxed);
    if (n <= 0 || n >= (ssize_t)(sizeof(resolved) - 1)) {
        return RF_CLS_OTHER;
    }
    resolved[n] = '\0';
    cls = rf_classify_path(resolved, (size_t)n);
    rf_cache_store(fd, &id, cls);
    return cls;
}

static void rf_record_summary(uint8_t op, uint8_t cls, int rc, uint64_t dur_ns) {
    unsigned op_idx = (op == RF_OP_FSYNC) ? 0u : 1u;
    if (cls >= RF_CLS_COUNT) {
        cls = RF_CLS_OTHER;
    }
    rf_op_cls_summary *s = &g_summary[op_idx][cls];
    atomic_fetch_add_explicit(&s->count, 1, memory_order_relaxed);
    if (rc != 0) {
        atomic_fetch_add_explicit(&s->err_count, 1, memory_order_relaxed);
    }
    atomic_fetch_add_explicit(&s->sum_ns, dur_ns, memory_order_relaxed);
    uint64_t prev = atomic_load_explicit(&s->max_ns, memory_order_relaxed);
    while (dur_ns > prev &&
           !atomic_compare_exchange_weak_explicit(&s->max_ns, &prev, dur_ns,
                                                  memory_order_relaxed,
                                                  memory_order_relaxed)) {
    }
}

static int rf_intercept_sync(int fd, uint8_t op) {
    if (t_in_hook || !atomic_load_explicit(&g_enabled, memory_order_acquire)) {
        return rf_call_real(fd, op);
    }

    int entry_errno = errno;
    t_in_hook = 1;

    rf_sync_fn real_fn = rf_resolve_real(op);
    uint64_t start_ns = rf_now_ns(CLOCK_MONOTONIC);

    errno = entry_errno;
    int rc;
    if (real_fn != NULL) {
        rc = real_fn(fd);
    } else {
        rc = (int)syscall(op == RF_OP_FSYNC ? SYS_fsync : SYS_fdatasync, fd);
    }
    int call_errno = errno;
    uint64_t end_ns = rf_now_ns(CLOCK_MONOTONIC);
    uint64_t dur_ns = (end_ns >= start_ns) ? (end_ns - start_ns) : 0;

    uint8_t cls = (rc != 0 && call_errno == EBADF) ? RF_CLS_OTHER : rf_classify_fd(fd);
    rf_record_summary(op, cls, rc, dur_ns);

    if (g_events != NULL) {
        uint64_t idx = atomic_fetch_add_explicit(&g_event_seq, 1, memory_order_relaxed);
        if (idx < g_event_cap) {
            rf_sync_event *ev = &g_events[idx];
            ev->start_ns = start_ns;
            ev->end_ns   = end_ns;
            ev->tid      = rf_get_tid();
            ev->fd       = (int32_t)fd;
            ev->err      = (rc == 0) ? 0 : (int32_t)call_errno;
            if (rc > INT16_MAX) {
                ev->rc = INT16_MAX;
            } else if (rc < INT16_MIN) {
                ev->rc = INT16_MIN;
            } else {
                ev->rc = (int16_t)rc;
            }
            ev->cls = cls;
            atomic_store_explicit(&ev->op, op, memory_order_release);
        }
    }

    t_in_hook = 0;
    errno = call_errno;
    return rc;
}

__attribute__((visibility("default")))
int fsync(int fd) {
    return rf_intercept_sync(fd, RF_OP_FSYNC);
}

__attribute__((visibility("default")))
int fdatasync(int fd) {
    return rf_intercept_sync(fd, RF_OP_FDATASYNC);
}

/* --- Initialization helpers (single-threaded constructor only) --- */

static const char *rf_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

static int rf_matches_comm_filter(const char *filter) {
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n > 0 && n < (ssize_t)sizeof(exe)) {
        exe[n] = '\0';
        const char *base = rf_basename(exe);
        /* Strip Linux " (deleted)" suffix if exe was replaced. */
        static const char del[] = " (deleted)";
        size_t blen = strlen(base);
        size_t dlen = sizeof(del) - 1;
        if (blen > dlen && memcmp(base + blen - dlen, del, dlen) == 0) {
            size_t flen = strlen(filter);
            return flen == blen - dlen && memcmp(base, filter, flen) == 0;
        }
        return strcmp(base, filter) == 0;
    }

    int fd = open("/proc/self/comm", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    char comm[128];
    ssize_t r = read(fd, comm, sizeof(comm) - 1);
    close(fd);
    if (r <= 0) {
        return 0;
    }
    while (r > 0 && (comm[r - 1] == '\n' || comm[r - 1] == '\r')) {
        --r;
    }
    comm[r] = '\0';
    return strcmp(comm, filter) == 0;
}

static int rf_make_abs_path(const char *in, char *out, size_t out_cap) {
    size_t in_len = strlen(in);
    if (in_len == 0 || in_len >= out_cap) {
        return -1;
    }
    if (in[0] == '/') {
        memcpy(out, in, in_len + 1);
        return 0;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        return -1;
    }
    size_t cwd_len = strlen(cwd);
    int need_slash = (cwd_len > 0 && cwd[cwd_len - 1] != '/');
    size_t total = cwd_len + (size_t)need_slash + in_len;
    if (total >= out_cap) {
        return -1;
    }
    memcpy(out, cwd, cwd_len);
    size_t pos = cwd_len;
    if (need_slash) {
        out[pos++] = '/';
    }
    memcpy(out + pos, in, in_len + 1);
    return 0;
}

static void rf_init_db_paths(void) {
    const char *db = getenv("ROC_WEB_DB");
    if (db == NULL || db[0] == '\0' || strcmp(db, ":memory:") == 0 ||
        strncmp(db, "file:", 5) == 0) {
        return;
    }
    if (rf_make_abs_path(db, g_db_path, sizeof(g_db_path)) != 0) {
        return;
    }

    char resolved[PATH_MAX];
    if (realpath(g_db_path, resolved) != NULL) {
        size_t len = strlen(resolved);
        if (len < sizeof(g_db_realpath)) {
            memcpy(g_db_realpath, resolved, len + 1);
        }
        return;
    }

    /* DB file may not exist yet at constructor time; resolve parent directory. */
    const char *slash = strrchr(g_db_path, '/');
    if (slash == NULL) {
        return;
    }
    size_t dir_len = (slash == g_db_path) ? 1u : (size_t)(slash - g_db_path);
    char dir_buf[PATH_MAX];
    if (dir_len >= sizeof(dir_buf)) {
        return;
    }
    memcpy(dir_buf, g_db_path, dir_len);
    dir_buf[dir_len] = '\0';

    if (realpath(dir_buf, resolved) == NULL) {
        return;
    }
    const char *base = slash + 1;
    size_t rlen = strlen(resolved);
    size_t blen = strlen(base);
    int need_slash = (rlen > 0 && resolved[rlen - 1] != '/');
    if (rlen + (size_t)need_slash + blen < sizeof(g_db_realpath)) {
        memcpy(g_db_realpath, resolved, rlen);
        size_t pos = rlen;
        if (need_slash) {
            g_db_realpath[pos++] = '/';
        }
        memcpy(g_db_realpath + pos, base, blen + 1);
    }
}

static uint64_t rf_parse_max_events(void) {
    const char *raw = getenv("RF_SYNC_TRACE_MAX_EVENTS");
    if (raw == NULL || raw[0] == '\0') {
        return RF_DEFAULT_MAX_EVENTS;
    }
    uint64_t val = 0;
    for (const char *p = raw; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return RF_DEFAULT_MAX_EVENTS;
        }
        uint64_t digit = (uint64_t)(*p - '0');
        if (val > (RF_HARD_MAX_EVENTS - digit) / 10ull) {
            return RF_HARD_MAX_EVENTS;
        }
        val = val * 10ull + digit;
    }
    if (val == 0) {
        return RF_DEFAULT_MAX_EVENTS;
    }
    if (val > RF_HARD_MAX_EVENTS) {
        return RF_HARD_MAX_EVENTS;
    }
    return val;
}

static int rf_same_file_or_name(const char *tok, size_t tok_len,
                                const char *self_path,
                                const struct stat *self_st, int have_self_st) {
    if (self_path != NULL && strlen(self_path) == tok_len &&
        memcmp(tok, self_path, tok_len) == 0) {
        return 1;
    }
    if (tok_len >= PATH_MAX) {
        return 0;
    }
    char copy[PATH_MAX];
    memcpy(copy, tok, tok_len);
    copy[tok_len] = '\0';

    if (have_self_st) {
        struct stat st;
        if (stat(copy, &st) == 0 &&
            st.st_dev == self_st->st_dev && st.st_ino == self_st->st_ino) {
            return 1;
        }
    }
    if (self_path != NULL) {
        const char *self_base = rf_basename(self_path);
        const char *tok_base = rf_basename(copy);
        if (strcmp(self_base, tok_base) == 0) {
            return 1;
        }
    }
    return 0;
}

static void rf_after_fork_child(void);
static __attribute__((constructor)) void rf_sync_trace_init(void);

static void rf_strip_self_from_env(void) {
    const char *keep = getenv("RF_SYNC_TRACE_KEEP_ENV");
    if (keep != NULL && strcmp(keep, "1") == 0) {
        return;
    }

    unsetenv("RF_SYNC_TRACE");
    unsetenv("RF_SYNC_TRACE_COMM");

    const char *preload = getenv("LD_PRELOAD");
    if (preload == NULL || preload[0] == '\0') {
        return;
    }

    Dl_info dli;
    const char *self_path = NULL;
    struct stat self_st;
    int have_self_st = 0;
    if (dladdr((void *)rf_sync_trace_init, &dli) != 0 &&
        dli.dli_fname != NULL && dli.dli_fname[0] != '\0') {
        self_path = dli.dli_fname;
        if (stat(self_path, &self_st) == 0) {
            have_self_st = 1;
        }
    }

    char filtered[PATH_MAX * 2];
    size_t out_len = 0;
    const char *p = preload;
    while (*p != '\0') {
        while (*p == ':' || *p == ' ' || *p == '\t') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != ':' && *p != ' ' && *p != '\t') {
            ++p;
        }
        size_t tlen = (size_t)(p - start);
        if (tlen == 0) {
            continue;
        }
        if (rf_same_file_or_name(start, tlen, self_path, &self_st, have_self_st)) {
            continue;
        }
        size_t need = (out_len > 0 ? 1u : 0u) + tlen;
        if (out_len + need >= sizeof(filtered)) {
            /* Do not truncate unrelated LD_PRELOAD entries. */
            return;
        }
        if (out_len > 0) {
            filtered[out_len++] = ':';
        }
        memcpy(filtered + out_len, start, tlen);
        out_len += tlen;
    }
    filtered[out_len] = '\0';

    if (out_len == 0) {
        unsetenv("LD_PRELOAD");
    } else {
        setenv("LD_PRELOAD", filtered, 1);
    }
}

static void rf_after_fork_child(void) {
    /*
     * Never duplicate parent events or clobber the parent's RF_SYNC_TRACE
     * file from a forked child. Child syncs pass straight through to libc.
     */
    atomic_store_explicit(&g_enabled, 0, memory_order_release);
    atomic_fetch_add_explicit(&g_fork_gen, 1, memory_order_relaxed);
    g_owner_pid = 0;
    g_trace_path[0] = '\0';
    atomic_store_explicit(&g_event_seq, 0, memory_order_relaxed);
}

static __attribute__((constructor)) void rf_sync_trace_init(void) {
    int saved = errno;

    (void)rf_resolve_real(RF_OP_FSYNC);
    (void)rf_resolve_real(RF_OP_FDATASYNC);

    const char *trace_path = getenv("RF_SYNC_TRACE");
    if (trace_path == NULL || trace_path[0] == '\0') {
        errno = saved;
        return;
    }

    const char *comm_filter = getenv("RF_SYNC_TRACE_COMM");
    if (comm_filter != NULL && comm_filter[0] != '\0') {
        if (!rf_matches_comm_filter(comm_filter)) {
            errno = saved;
            return;
        }
    }

    if (rf_make_abs_path(trace_path, g_trace_path, sizeof(g_trace_path)) != 0) {
        g_trace_path[0] = '\0';
        errno = saved;
        return;
    }

    rf_init_db_paths();
    uint64_t cap = rf_parse_max_events();

    size_t ev_bytes = (size_t)cap * sizeof(rf_sync_event);
    void *ev_mem = mmap(NULL, ev_bytes, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ev_mem == MAP_FAILED) {
        g_trace_path[0] = '\0';
        errno = saved;
        return;
    }

    size_t cache_bytes = (size_t)RF_FD_CACHE_CAP * sizeof(rf_fd_cache_slot);
    void *cache_mem = mmap(NULL, cache_bytes, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cache_mem == MAP_FAILED) {
        munmap(ev_mem, ev_bytes);
        g_trace_path[0] = '\0';
        errno = saved;
        return;
    }

    g_events = (rf_sync_event *)ev_mem;
    g_event_cap = cap;
    g_fd_cache = (rf_fd_cache_slot *)cache_mem;
    g_owner_pid = getpid();
    g_init_mono_ns = rf_now_ns(CLOCK_MONOTONIC);
    g_init_realtime_ns = rf_now_ns(CLOCK_REALTIME);

    (void)pthread_atfork(NULL, NULL, rf_after_fork_child);
    rf_strip_self_from_env();

    atomic_store_explicit(&g_enabled, 1, memory_order_release);
    errno = saved;
}

/* --- Zero-malloc buffered NDJSON writer used only in destructor --- */

typedef struct {
    int    fd;
    size_t len;
    int    had_err;
} rf_writer;

static void rf_w_flush(rf_writer *w) {
    if (w->had_err || w->len == 0) {
        w->len = 0;
        return;
    }
    size_t off = 0;
    while (off < w->len) {
        ssize_t n = write(w->fd, g_out_buf + off, w->len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            w->had_err = 1;
            break;
        }
        if (n == 0) {
            w->had_err = 1;
            break;
        }
        off += (size_t)n;
    }
    w->len = 0;
}

static void rf_w_bytes(rf_writer *w, const char *s, size_t n) {
    if (w->had_err || n == 0) {
        return;
    }
    while (n > 0) {
        size_t avail = sizeof(g_out_buf) - w->len;
        if (avail == 0) {
            rf_w_flush(w);
            if (w->had_err) {
                return;
            }
            avail = sizeof(g_out_buf);
        }
        size_t chunk = (n < avail) ? n : avail;
        memcpy(g_out_buf + w->len, s, chunk);
        w->len += chunk;
        s += chunk;
        n -= chunk;
    }
}

static inline void rf_w_str(rf_writer *w, const char *s) {
    rf_w_bytes(w, s, strlen(s));
}

static void rf_w_u64(rf_writer *w, uint64_t v) {
    char tmp[24];
    size_t n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10ull));
        v /= 10ull;
    } while (v != 0);
    char rev[24];
    for (size_t i = 0; i < n; ++i) {
        rev[i] = tmp[n - 1 - i];
    }
    rf_w_bytes(w, rev, n);
}

static void rf_w_i64(rf_writer *w, int64_t v) {
    if (v < 0) {
        rf_w_bytes(w, "-", 1);
        /* Avoid UB on INT64_MIN. */
        uint64_t uv = (uint64_t)(-(v + 1)) + 1ull;
        rf_w_u64(w, uv);
    } else {
        rf_w_u64(w, (uint64_t)v);
    }
}

static void rf_w_json_str(rf_writer *w, const char *s) {
    static const char hex[] = "0123456789abcdef";
    rf_w_bytes(w, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        unsigned char c = *p;
        if (c == '"') {
            rf_w_bytes(w, "\\\"", 2);
        } else if (c == '\\') {
            rf_w_bytes(w, "\\\\", 2);
        } else if (c == '\b') {
            rf_w_bytes(w, "\\b", 2);
        } else if (c == '\f') {
            rf_w_bytes(w, "\\f", 2);
        } else if (c == '\n') {
            rf_w_bytes(w, "\\n", 2);
        } else if (c == '\r') {
            rf_w_bytes(w, "\\r", 2);
        } else if (c == '\t') {
            rf_w_bytes(w, "\\t", 2);
        } else if (c < 0x20u) {
            char esc[6] = { '\\', 'u', '0', '0', hex[(c >> 4) & 0xfu], hex[c & 0xfu] };
            rf_w_bytes(w, esc, 6);
        } else {
            rf_w_bytes(w, (const char *)p, 1);
        }
    }
    rf_w_bytes(w, "\"", 1);
}

static const char *rf_cls_name(uint8_t cls) {
    switch (cls) {
        case RF_CLS_WAL:  return "wal";
        case RF_CLS_MAIN: return "main";
        default:          return "other";
    }
}

static const char *rf_op_name(uint8_t op) {
    return (op == RF_OP_FDATASYNC) ? "fdatasync" : "fsync";
}

static void rf_w_summary_entry(rf_writer *w, const char *cls_label,
                               const rf_op_cls_summary *s, int trailing_comma) {
    rf_w_str(w, "\"");
    rf_w_str(w, cls_label);
    rf_w_str(w, "\":{\"count\":");
    rf_w_u64(w, atomic_load_explicit(&s->count, memory_order_relaxed));
    rf_w_str(w, ",\"err\":");
    rf_w_u64(w, atomic_load_explicit(&s->err_count, memory_order_relaxed));
    rf_w_str(w, ",\"sum_ns\":");
    rf_w_u64(w, atomic_load_explicit(&s->sum_ns, memory_order_relaxed));
    rf_w_str(w, ",\"max_ns\":");
    rf_w_u64(w, atomic_load_explicit(&s->max_ns, memory_order_relaxed));
    rf_w_str(w, trailing_comma ? "}," : "}");
}

static void rf_w_op_summary(rf_writer *w, const char *op_label,
                            const rf_op_cls_summary arr[RF_CLS_COUNT],
                            int trailing_comma) {
    rf_w_str(w, "\"");
    rf_w_str(w, op_label);
    rf_w_str(w, "\":{");
    rf_w_summary_entry(w, "wal",   &arr[RF_CLS_WAL],   1);
    rf_w_summary_entry(w, "main",  &arr[RF_CLS_MAIN],  1);
    rf_w_summary_entry(w, "other", &arr[RF_CLS_OTHER], 0);
    rf_w_str(w, trailing_comma ? "}," : "}");
}

static __attribute__((destructor)) void rf_sync_trace_fini(void) {
    if (g_owner_pid <= 0 || getpid() != g_owner_pid) {
        return;
    }
    if (atomic_exchange_explicit(&g_flushed, 1, memory_order_acq_rel) != 0) {
        return;
    }

    int saved = errno;
    atomic_store_explicit(&g_enabled, 0, memory_order_release);
    t_in_hook = 1;

    if (g_trace_path[0] == '\0' || g_events == NULL) {
        t_in_hook = 0;
        errno = saved;
        return;
    }

    uint64_t total_seq = atomic_load_explicit(&g_event_seq, memory_order_acquire);
    uint64_t dropped = (total_seq > g_event_cap) ? (total_seq - g_event_cap) : 0;
    uint64_t scan_n = (total_seq < g_event_cap) ? total_seq : g_event_cap;

    uint64_t recorded = 0;
    uint64_t uncommitted = 0;
    for (uint64_t i = 0; i < scan_n; ++i) {
        uint8_t op = atomic_load_explicit(&g_events[i].op, memory_order_acquire);
        if (op == RF_OP_UNCOMMITTED) {
            ++uncommitted;
        } else {
            ++recorded;
        }
    }

    int fd = open(g_trace_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        rf_writer w = { .fd = fd, .len = 0, .had_err = 0 };

        rf_w_str(&w, "{\"type\":\"meta\",\"version\":1,\"pid\":");
        rf_w_i64(&w, (int64_t)g_owner_pid);
        rf_w_str(&w, ",\"clock\":\"CLOCK_MONOTONIC\",\"init_mono_ns\":");
        rf_w_u64(&w, g_init_mono_ns);
        rf_w_str(&w, ",\"init_realtime_ns\":");
        rf_w_u64(&w, g_init_realtime_ns);
        rf_w_str(&w, ",\"cap\":");
        rf_w_u64(&w, g_event_cap);
        rf_w_str(&w, ",\"total\":");
        rf_w_u64(&w, total_seq);
        rf_w_str(&w, ",\"recorded\":");
        rf_w_u64(&w, recorded);
        rf_w_str(&w, ",\"dropped\":");
        rf_w_u64(&w, dropped);
        rf_w_str(&w, ",\"uncommitted\":");
        rf_w_u64(&w, uncommitted);
        rf_w_str(&w, ",\"readlinks\":");
        rf_w_u64(&w, atomic_load_explicit(&g_readlinks, memory_order_relaxed));
        rf_w_str(&w, ",\"cache_hits\":");
        rf_w_u64(&w, atomic_load_explicit(&g_cache_hits, memory_order_relaxed));
        rf_w_str(&w, ",\"statx_fallbacks\":");
        rf_w_u64(&w, atomic_load_explicit(&g_statx_fallbacks, memory_order_relaxed));
        rf_w_str(&w, ",\"db_path\":");
        rf_w_json_str(&w, g_db_realpath[0] != '\0' ? g_db_realpath : g_db_path);
        rf_w_str(&w, ",\"summary\":{");
        rf_w_op_summary(&w, "fsync",     g_summary[0], 1);
        rf_w_op_summary(&w, "fdatasync", g_summary[1], 0);
        rf_w_str(&w, "}}\n");

        for (uint64_t i = 0; i < scan_n && !w.had_err; ++i) {
            rf_sync_event *ev = &g_events[i];
            uint8_t op = atomic_load_explicit(&ev->op, memory_order_acquire);
            if (op == RF_OP_UNCOMMITTED) {
                continue;
            }
            uint64_t dur_ns = (ev->end_ns >= ev->start_ns) ? (ev->end_ns - ev->start_ns) : 0;
            rf_w_str(&w, "{\"type\":\"sync\",\"op\":\"");
            rf_w_str(&w, rf_op_name(op));
            rf_w_str(&w, "\",\"cls\":\"");
            rf_w_str(&w, rf_cls_name(ev->cls));
            rf_w_str(&w, "\",\"start_ns\":");
            rf_w_u64(&w, ev->start_ns);
            rf_w_str(&w, ",\"end_ns\":");
            rf_w_u64(&w, ev->end_ns);
            rf_w_str(&w, ",\"dur_ns\":");
            rf_w_u64(&w, dur_ns);
            rf_w_str(&w, ",\"fd\":");
            rf_w_i64(&w, (int64_t)ev->fd);
            rf_w_str(&w, ",\"pid\":");
            rf_w_i64(&w, (int64_t)g_owner_pid);
            rf_w_str(&w, ",\"tid\":");
            rf_w_u64(&w, (uint64_t)ev->tid);
            rf_w_str(&w, ",\"rc\":");
            rf_w_i64(&w, (int64_t)ev->rc);
            rf_w_str(&w, ",\"err\":");
            rf_w_i64(&w, (int64_t)ev->err);
            rf_w_str(&w, "}\n");
        }

        rf_w_flush(&w);
        close(fd);
    }

    t_in_hook = 0;
    errno = saved;
}
