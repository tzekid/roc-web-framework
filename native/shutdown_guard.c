#include <stdio.h>
#include <stdlib.h>
#include <uv.h>

static struct {
  uv_mutex_t mutex;
  uv_cond_t wake;
  uv_thread_t thread;
  uint64_t deadline;
  int running, finished;
} guard;
static uv_once_t once = UV_ONCE_INIT;
static void init(void) {
  if (uv_mutex_init(&guard.mutex) || uv_cond_init(&guard.wake))
    abort();
}
static unsigned seconds_ms(const char *key, unsigned def) {
  const char *s = getenv(key);
  if (!s || !*s)
    return def;
  char *end = NULL;
  unsigned long value = strtoul(s, &end, 10);
  return *end || value < 1 || value > 3600000 ? def : (unsigned)value;
}
static void watchdog(void *unused) {
  (void)unused;
  uv_mutex_lock(&guard.mutex);
  while (!guard.finished) {
    uint64_t now = uv_hrtime();
    if (now >= guard.deadline) {
      fputs("shutdown deadline expired\n", stderr);
      _Exit(124);
    }
    uv_cond_timedwait(&guard.wake, &guard.mutex, guard.deadline - now);
  }
  uv_mutex_unlock(&guard.mutex);
}
static void arm(unsigned ms) {
  uv_once(&once, init);
  uv_mutex_lock(&guard.mutex);
  guard.deadline = uv_hrtime() + (uint64_t)ms * 1000000;
  if (!guard.running) {
    guard.running = uv_thread_create(&guard.thread, watchdog, NULL) == 0;
    if (!guard.running)
      abort();
  }
  uv_cond_signal(&guard.wake);
  uv_mutex_unlock(&guard.mutex);
}
void rf_drain_started(void) { arm(seconds_ms("ROC_WEB_DRAIN_MS", 30000)); }
void rf_hook_started(void) { arm(seconds_ms("ROC_WEB_SHUTDOWN_MS", 10000)); }
void rf_guard_finished(void) {
  if (!guard.running)
    return;
  uv_mutex_lock(&guard.mutex);
  guard.finished = 1;
  uv_cond_signal(&guard.wake);
  uv_mutex_unlock(&guard.mutex);
  uv_thread_join(&guard.thread);
}
