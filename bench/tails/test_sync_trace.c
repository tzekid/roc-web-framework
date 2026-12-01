/* Focused Linux unit test driver for bench/tails/sync_trace.c. */
#ifndef __linux__
#error "bench/tails/test_sync_trace.c is Linux-only"
#endif

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static int create_file(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) die(path);
    if (write(fd, "x", 1) != 1) die("write");
    return fd;
}

typedef struct { int fd_main, fd_wal; long tid; } worker_arg;

static void *worker_fn(void *p) {
    worker_arg *a = (worker_arg *)p;
    a->tid = syscall(SYS_gettid);
    for (int i = 0; i < 5; ++i) {
        if (fdatasync(a->fd_wal) != 0) die("worker fdatasync");
        if (fsync(a->fd_main) != 0) die("worker fsync");
    }
    return NULL;
}

static int run_noop(const char *path) {
    int fd = create_file(path);
    if (fsync(fd) != 0 || fdatasync(fd) != 0) die("noop sync");
    close(fd);
    printf("NOOP_PID=%d\n", (int)getpid());
    return 0;
}

static int run_suite(const char *self, const char *dir) {
    if (getenv("RF_SYNC_TRACE") || getenv("LD_PRELOAD") || getenv("RF_SYNC_TRACE_COMM")) {
        die("tracer env vars were not stripped in matched child");
    }

    char p_main[PATH_MAX], p_wal[PATH_MAX], p_jrn[PATH_MAX], p_tmp[PATH_MAX];
    char p_del[PATH_MAX], p_cmain[PATH_MAX], p_cwal[PATH_MAX], p_exec[PATH_MAX];
    snprintf(p_main,  sizeof(p_main),  "%s/app.sqlite",           dir);
    snprintf(p_wal,   sizeof(p_wal),   "%s/app.sqlite-wal",       dir);
    snprintf(p_jrn,   sizeof(p_jrn),   "%s/app.sqlite-journal",   dir);
    snprintf(p_tmp,   sizeof(p_tmp),   "%s/notes.tmp",            dir);
    snprintf(p_del,   sizeof(p_del),   "%s/ephemeral.sqlite-wal", dir);
    snprintf(p_cmain, sizeof(p_cmain), "%s/custom_store",         dir);
    snprintf(p_cwal,  sizeof(p_cwal),  "%s/custom_store-wal",     dir);
    snprintf(p_exec,  sizeof(p_exec),  "%s/exec_child.tmp",       dir);

    int fd_main = create_file(p_main);
    int fd_wal  = create_file(p_wal);
    close(create_file(p_jrn));
    close(create_file(p_tmp));

    /* 1. Exact rc & errno forwarding (including preserving pre-existing errno). */
    errno = EAGAIN;
    if (fsync(fd_main) != 0 || errno != EAGAIN) die("fsync errno preserve");
    errno = EAGAIN;
    if (fdatasync(fd_wal) != 0 || errno != EAGAIN) die("fdatasync errno preserve");
    errno = 0;
    if (fsync(-1) != -1 || errno != EBADF) die("fsync(-1)");
    errno = 0;
    if (fdatasync(99999) != -1 || errno != EBADF) die("fdatasync(99999)");

    /* 2. FD reuse on same numeric fd via close+open, dup2, raw SYS_close, unlink. */
    int fd_r = open(p_main, O_RDWR);
    if (fd_r < 0 || fsync(fd_r) != 0) die("reuse 1");
    close(fd_r);
    if (open(p_wal, O_RDWR) != fd_r || fdatasync(fd_r) != 0) die("reuse 2");
    close(fd_r);
    if (open(p_tmp, O_RDWR) != fd_r || fsync(fd_r) != 0) die("reuse 3");
    if (dup2(fd_wal, fd_r) != fd_r || fdatasync(fd_r) != 0) die("dup2 wal");
    if (dup2(fd_main, fd_r) != fd_r || fsync(fd_r) != 0) die("dup2 main");
    if (syscall(SYS_close, fd_r) != 0) die("SYS_close");
    if (open(p_jrn, O_RDWR) != fd_r || fsync(fd_r) != 0) die("reuse SYS_close");
    close(fd_r);
    if (create_file(p_del) != fd_r || unlink(p_del) != 0 || fdatasync(fd_r) != 0) die("deleted wal");
    close(fd_r);

    /* 3. Directory fd and custom ROC_WEB_DB path without .sqlite suffix. */
    int fd_dir = open(dir, O_RDONLY | O_DIRECTORY);
    if (fd_dir < 0 || fsync(fd_dir) != 0) die("fsync dir");
    close(fd_dir);
    int fd_cm = create_file(p_cmain), fd_cw = create_file(p_cwal);
    if (fsync(fd_cm) != 0 || fdatasync(fd_cw) != 0) die("custom db");
    close(fd_cm);
    close(fd_cw);

    /* 4. Fork safety: child syncs and calls exit(0) (runs child destructor). */
    pid_t pid = fork();
    if (pid < 0) die("fork");
    if (pid == 0) {
        if (fsync(fd_main) != 0 || fdatasync(fd_wal) != 0) _exit(10);
        errno = 0;
        if (fsync(-1) != -1 || errno != EBADF) _exit(11);
        exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) die("fork child");
    if (fsync(fd_main) != 0) die("post-fork parent fsync");

    /* 5. Concurrent threads (4 workers x 10 syncs = 40). */
    pthread_t th[4];
    worker_arg wa[4];
    for (int i = 0; i < 4; ++i) {
        wa[i] = (worker_arg){ .fd_main = fd_main, .fd_wal = fd_wal, .tid = 0 };
        if (pthread_create(&th[i], NULL, worker_fn, &wa[i]) != 0) die("pthread_create");
    }
    for (int i = 0; i < 4; ++i) pthread_join(th[i], NULL);

    /* 6. Unrelated fork+exec child must not inherit tracer. */
    pid = fork();
    if (pid < 0) die("fork exec");
    if (pid == 0) { execl(self, self, "noop", p_exec, (char *)NULL); _exit(127); }
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) die("exec child");

    close(fd_main);
    close(fd_wal);
    printf("PARENT_PID=%d\nMAIN_TID=%ld\nREUSE_FD=%d\nWORKER_TIDS=%ld,%ld,%ld,%ld\n",
           (int)getpid(), (long)syscall(SYS_gettid), fd_r,
           wa[0].tid, wa[1].tid, wa[2].tid, wa[3].tid);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "suite") == 0) return run_suite(argv[0], argv[2]);
    if (argc == 3 && strcmp(argv[1], "noop") == 0) return run_noop(argv[2]);
    if (argc == 4 && strcmp(argv[1], "overflow") == 0) {
        int fd = create_file(argv[2]), n = atoi(argv[3]);
        for (int i = 0; i < n; ++i) if (fdatasync(fd) != 0) die("overflow");
        close(fd);
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "chdir-rel") == 0) {
        int fd = create_file(argv[2]);
        if (chdir("/") != 0 || fsync(fd) != 0) die("chdir-rel");
        close(fd);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "comm-launcher") == 0) {
        int fd = create_file(argv[3]);
        if (fsync(fd) != 0) die("launcher fsync");
        close(fd);
        execl(argv[2], argv[2], "noop", argv[3], (char *)NULL);
        die("execl");
    }
    return 2;
}
