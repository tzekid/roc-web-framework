/* Controlled slow-disk experiment on macOS. Forward every sync to the OS. */
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <time.h>
#include <unistd.h>

static _Atomic unsigned delayed;
static int delayed_fsync(int fd) {
  int saved = errno;
  if (getenv("ROC_WEB_DB") && getenv("RF_TEST_SYNC_REPORT")) {
    char path[MAXPATHLEN];
    if (!fcntl(fd, F_GETPATH, path)) {
      size_t n = strlen(path);
      if (n > 4 && !strcmp(path + n - 4, "-wal")) {
        struct timespec wait = {0, 28000000};
        while (nanosleep(&wait, &wait) && errno == EINTR) {
        }
        atomic_fetch_add(&delayed, 1);
      }
    }
  }
  errno = saved;
  return fsync(fd);
}
__attribute__((used, section("__DATA,__interpose"))) static struct {
  int (*replacement)(int);
  int (*original)(int);
} hook = {delayed_fsync, fsync};
__attribute__((destructor)) static void report(void) {
  const char *path = getenv("RF_TEST_SYNC_REPORT");
  if (path && delayed) {
    FILE *f = fopen(path, "w");
    if (f) {
      fprintf(f, "%u\n", delayed);
      fclose(f);
    }
  }
}
