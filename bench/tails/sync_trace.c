/*
 * Linux LD_PRELOAD tracer for fsync(2) and fdatasync(2) in benchmark child
 * processes. Build:
 *   cc -O2 -shared -fPIC -o sync_trace.so bench/tails/sync_trace.c -ldl -pthread
 */
#ifndef __linux__
#error "bench/tails/sync_trace.c is Linux-only"
#endif

#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define RF_MAX_EVENTS 16384u

enum { RF_OP_NONE = 0, RF_OP_FSYNC = 1, RF_OP_FDATASYNC = 2 };
enum { RF_CLS_OTHER = 0, RF_CLS_WAL = 1, RF_CLS_MAIN = 2, RF_CLS_COUNT = 3 };

typedef int (*rf_sync_fn)(int);

typedef struct {
    uint64_t start_ns, end_ns;
    uint32_t tid;
    int32_t  fd, err;
    int16_t  rc;
    uint8_t  cls;
    _Atomic uint8_t op; /* written last with release; 0 == uncommitted */
} rf_event;

static rf_sync_fn       g_real_fsync, g_real_fdatasync;
static _Atomic int      g_enabled, g_flushed;
static _Atomic uint64_t g_seq, g_counts[2][RF_CLS_COUNT];
static pid_t            g_owner_pid;
static uint64_t         g_init_mono_ns, g_init_realtime_ns;
static char             g_trace_path[PATH_MAX], g_db_path[PATH_MAX];
static rf_event         g_events[RF_MAX_EVENTS];

static _Thread_local int t_in_hook;

static uint64_t now_ns(clockid_t clk) {
    struct timespec ts;
    return clock_gettime(clk, &ts) == 0
        ? (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec
        : 0;
}

static int call_real(int fd, uint8_t op) {
    rf_sync_fn fn = (op == RF_OP_FSYNC) ? g_real_fsync : g_real_fdatasync;
    return fn ? fn(fd) : (int)syscall(op == RF_OP_FSYNC ? SYS_fsync : SYS_fdatasync, fd);
}

static int has_suffix(const char *s, size_t len, const char *suf) {
    size_t slen = strlen(suf);
    return len > slen && memcmp(s + len - slen, suf, slen) == 0;
}

static uint8_t classify_fd(int fd) {
    if (fd < 0) return RF_CLS_OTHER;
    char link[32], path[PATH_MAX];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof(path) - 1);
    if (n <= 0 || n >= (ssize_t)(sizeof(path) - 1)) return RF_CLS_OTHER;
    size_t len = (size_t)n;
    path[len] = '\0';
    if (len > 10 && memcmp(path + len - 10, " (deleted)", 10) == 0) path[len -= 10] = '\0';

    if (g_db_path[0]) {
        size_t dlen = strlen(g_db_path);
        if (len == dlen && memcmp(path, g_db_path, dlen) == 0) return RF_CLS_MAIN;
        if (len == dlen + 4 && memcmp(path, g_db_path, dlen) == 0 &&
            memcmp(path + dlen, "-wal", 4) == 0) return RF_CLS_WAL;
    }

    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    size_t blen = strlen(base);
    if (has_suffix(base, blen, "-wal")) return RF_CLS_WAL;
    if (has_suffix(base, blen, ".sqlite") || has_suffix(base, blen, ".sqlite3") ||
        has_suffix(base, blen, ".db") || has_suffix(base, blen, ".db3")) return RF_CLS_MAIN;
    return RF_CLS_OTHER;
}

static int intercept(int fd, uint8_t op) {
    if (t_in_hook || !atomic_load_explicit(&g_enabled, memory_order_acquire)) {
        return call_real(fd, op);
    }

    int entry_errno = errno;
    t_in_hook = 1;
    uint64_t start_ns = now_ns(CLOCK_MONOTONIC);
    errno = entry_errno;
    int rc = call_real(fd, op);
    int call_errno = errno;
    uint64_t end_ns = now_ns(CLOCK_MONOTONIC);

    uint8_t cls = (rc != 0 && call_errno == EBADF) ? RF_CLS_OTHER : classify_fd(fd);
    atomic_fetch_add_explicit(&g_counts[op == RF_OP_FDATASYNC][cls], 1, memory_order_relaxed);

    uint64_t idx = atomic_fetch_add_explicit(&g_seq, 1, memory_order_relaxed);
    if (idx < RF_MAX_EVENTS) {
        rf_event *ev = &g_events[idx];
        ev->start_ns = start_ns;
        ev->end_ns   = end_ns;
        ev->tid      = (uint32_t)syscall(SYS_gettid);
        ev->fd       = (int32_t)fd;
        ev->err      = (rc == 0) ? 0 : (int32_t)call_errno;
        ev->rc       = (int16_t)rc;
        ev->cls      = cls;
        atomic_store_explicit(&ev->op, op, memory_order_release);
    }

    t_in_hook = 0;
    errno = call_errno;
    return rc;
}

int fsync(int fd) { return intercept(fd, RF_OP_FSYNC); }
int fdatasync(int fd) { return intercept(fd, RF_OP_FDATASYNC); }

static int matches_comm(const char *want) {
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n <= 0 || n >= (ssize_t)sizeof(exe)) return 0;
    exe[n] = '\0';
    if (n > 10 && memcmp(exe + n - 10, " (deleted)", 10) == 0) exe[n - 10] = '\0';
    const char *slash = strrchr(exe, '/');
    return strcmp(slash ? slash + 1 : exe, want) == 0;
}

static int copy_abs_path(const char *in, char *out, size_t cap) {
    char cwd[PATH_MAX];
    int n = (in[0] == '/')
        ? snprintf(out, cap, "%s", in)
        : (getcwd(cwd, sizeof(cwd)) ? snprintf(out, cap, "%s/%s", cwd, in) : -1);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static void after_fork_child(void) {
    atomic_store_explicit(&g_enabled, 0, memory_order_release);
    atomic_store_explicit(&g_seq, 0, memory_order_relaxed);
    g_owner_pid = 0;
    g_trace_path[0] = '\0';
}

static __attribute__((constructor)) void sync_trace_init(void) {
    int saved = errno;
    void *fn = dlsym(RTLD_NEXT, "fsync");
    g_real_fsync = (fn != (void *)fsync) ? (rf_sync_fn)fn : NULL;
    fn = dlsym(RTLD_NEXT, "fdatasync");
    g_real_fdatasync = (fn != (void *)fdatasync) ? (rf_sync_fn)fn : NULL;

    const char *trace = getenv("RF_SYNC_TRACE");
    const char *comm = getenv("RF_SYNC_TRACE_COMM");
    if (!trace || !trace[0] || (comm && comm[0] && !matches_comm(comm)) ||
        copy_abs_path(trace, g_trace_path, sizeof(g_trace_path)) != 0) {
        g_trace_path[0] = '\0';
        errno = saved;
        return;
    }

    const char *db = getenv("ROC_WEB_DB");
    if (db && db[0] && strcmp(db, ":memory:") != 0) {
        (void)copy_abs_path(db, g_db_path, sizeof(g_db_path));
    }

    g_owner_pid = getpid();
    g_init_mono_ns = now_ns(CLOCK_MONOTONIC);
    g_init_realtime_ns = now_ns(CLOCK_REALTIME);
    (void)pthread_atfork(NULL, NULL, after_fork_child);
    unsetenv("LD_PRELOAD");
    unsetenv("RF_SYNC_TRACE");
    unsetenv("RF_SYNC_TRACE_COMM");
    atomic_store_explicit(&g_enabled, 1, memory_order_release);
    errno = saved;
}

static __attribute__((destructor)) void sync_trace_fini(void) {
    if (g_owner_pid <= 0 || getpid() != g_owner_pid) return;
    if (atomic_exchange_explicit(&g_flushed, 1, memory_order_acq_rel) != 0) return;

    int saved = errno;
    atomic_store_explicit(&g_enabled, 0, memory_order_release);
    t_in_hook = 1;

    uint64_t total = atomic_load_explicit(&g_seq, memory_order_acquire);
    uint64_t scan_n = (total < RF_MAX_EVENTS) ? total : RF_MAX_EVENTS;
    uint64_t dropped = (total > RF_MAX_EVENTS) ? (total - RF_MAX_EVENTS) : 0;
    uint64_t recorded = 0;
    for (uint64_t i = 0; i < scan_n; ++i)
        if (atomic_load_explicit(&g_events[i].op, memory_order_acquire) != RF_OP_NONE) ++recorded;

    FILE *f = g_trace_path[0] ? fopen(g_trace_path, "w") : NULL;
    if (f) {
        unsigned long long c[2][RF_CLS_COUNT];
        for (int op = 0; op < 2; ++op)
            for (int k = 0; k < RF_CLS_COUNT; ++k)
                c[op][k] = atomic_load_explicit(&g_counts[op][k], memory_order_relaxed);
        fprintf(f,
                "{\"type\":\"meta\",\"version\":1,\"pid\":%ld,\"clock\":\"CLOCK_MONOTONIC\","
                "\"init_mono_ns\":%llu,\"init_realtime_ns\":%llu,\"cap\":%u,"
                "\"total\":%llu,\"recorded\":%llu,\"dropped\":%llu,"
                "\"summary\":{\"fsync\":{\"wal\":%llu,\"main\":%llu,\"other\":%llu},"
                "\"fdatasync\":{\"wal\":%llu,\"main\":%llu,\"other\":%llu}}}\n",
                (long)g_owner_pid, (unsigned long long)g_init_mono_ns,
                (unsigned long long)g_init_realtime_ns, RF_MAX_EVENTS,
                (unsigned long long)total, (unsigned long long)recorded, (unsigned long long)dropped,
                c[0][RF_CLS_WAL], c[0][RF_CLS_MAIN], c[0][RF_CLS_OTHER],
                c[1][RF_CLS_WAL], c[1][RF_CLS_MAIN], c[1][RF_CLS_OTHER]);

        static const char *cls_names[RF_CLS_COUNT] = { "other", "wal", "main" };
        for (uint64_t i = 0; i < scan_n; ++i) {
            rf_event *ev = &g_events[i];
            uint8_t op = atomic_load_explicit(&ev->op, memory_order_acquire);
            if (op == RF_OP_NONE) continue;
            uint64_t dur = (ev->end_ns >= ev->start_ns) ? (ev->end_ns - ev->start_ns) : 0;
            fprintf(f,
                    "{\"type\":\"sync\",\"op\":\"%s\",\"cls\":\"%s\","
                    "\"start_ns\":%llu,\"end_ns\":%llu,\"dur_ns\":%llu,"
                    "\"fd\":%d,\"pid\":%ld,\"tid\":%u,\"rc\":%d,\"err\":%d}\n",
                    op == RF_OP_FDATASYNC ? "fdatasync" : "fsync",
                    cls_names[ev->cls < RF_CLS_COUNT ? ev->cls : RF_CLS_OTHER],
                    (unsigned long long)ev->start_ns, (unsigned long long)ev->end_ns,
                    (unsigned long long)dur, (int)ev->fd, (long)g_owner_pid,
                    (unsigned)ev->tid, (int)ev->rc, (int)ev->err);
        }
        fclose(f);
    }

    t_in_hook = 0;
    errno = saved;
}
