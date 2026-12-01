/* Release free allocator pages after a large wave of connections subsides.
 * The loop samples the active count on its existing timer. Trimming happens
 * off-loop and never retains a pointer to a connection, stream or server. */
#include <stdint.h>
#include <stdlib.h>
#include <uv.h>
#if defined(__GLIBC__)
#include <malloc.h>
#elif defined(__APPLE__)
#include <malloc/malloc.h>
#endif
#if defined(__GLIBC__) || defined(__APPLE__)
static uv_once_t once = UV_ONCE_INIT;
static uv_mutex_t mutex;
static uint64_t high, last;
static int running;
static void init(void) {
  if (uv_mutex_init(&mutex))
    abort();
}
static void trim(void *unused) {
  (void)unused;
#ifdef __GLIBC__
  malloc_trim(0);
#else
  malloc_zone_pressure_relief(NULL, 0);
#endif
  uv_mutex_lock(&mutex);
  running = 0;
  uv_mutex_unlock(&mutex);
}
#endif
void rf_heap_pressure(uint64_t active) {
#if defined(__GLIBC__) || defined(__APPLE__)
  uv_once(&once, init);
  uv_mutex_lock(&mutex);
  if (active > high)
    high = active;
  uint64_t now = uv_hrtime();
  if (high >= 4096 && active <= high / 128 &&
      (!last || now - last > 10000000000ull) && !running) {
    high = active;
    last = now;
    running = 1;
    uv_thread_t worker;
    if (!uv_thread_create(&worker, trim, NULL))
      uv_thread_detach(&worker);
    else
      running = 0;
  }
  uv_mutex_unlock(&mutex);
#else
  (void)active;
#endif
}
