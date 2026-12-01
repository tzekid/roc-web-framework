#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

/* Bounded in-process background job scheduler.
 *
 * All jobs are staged during init!, never executed on the libuv network event
 * loop, suppressed during rehearsal, discarded if init! fails, bounded in
 * count/delay/errors, and synchronously joined and dropped before generation
 * retirement or process shutdown completes. */

#define RF_JOBS_MAX_COUNT 16u
#define RF_JOBS_MAX_WORKERS 4u
#define RF_JOBS_MAX_NAME_LEN 64u
#define RF_JOBS_MIN_DELAY_MS 10ull
#define RF_JOBS_MAX_DELAY_MS 86400000ull
#define RF_JOBS_MAX_ERROR_BACKOFF_MS 60000ull
#define RF_JOBS_MAX_CONSECUTIVE_ERRORS 5u
#define RF_JOBS_ERROR_BUF_LEN 512u

typedef enum {
  RF_JOB_STEP_CONTINUE = 0,
  RF_JOB_STEP_STOP = 1,
  RF_JOB_STEP_ERROR = 2
} rf_job_step_kind;

typedef struct {
  uint32_t kind;
  uint32_t has_next_handle;
  uint64_t delay_ms;
  void *next_handle;
  char error_msg[RF_JOBS_ERROR_BUF_LEN];
} rf_job_step_result;

_Static_assert(offsetof(rf_job_step_result, kind) == 0, "kind offset");
_Static_assert(offsetof(rf_job_step_result, has_next_handle) == 4,
               "has_next_handle offset");
_Static_assert(offsetof(rf_job_step_result, delay_ms) == 8, "delay_ms offset");
_Static_assert(offsetof(rf_job_step_result, next_handle) == 16,
               "next_handle offset");

typedef void (*rf_job_exec_fn)(void *ctx, void *handle, uint64_t tick,
                               rf_job_step_result *out);
typedef void (*rf_job_drop_fn)(void *ctx, void *handle);

typedef struct {
  char name[RF_JOBS_MAX_NAME_LEN + 1u];
  void *handle;
  int has_handle;
  int in_flight;
  int done;
  uint64_t initial_delay_ms;
  uint64_t base_delay_ms;
  uint64_t next_run_ns;
  uint64_t tick;
  uint32_t consecutive_errors;
} rf_bg_job;

typedef struct rf_jobs_runner {
  struct rf_jobs_runner *global_next;
  uv_mutex_t lock;
  uv_cond_t cond;
  uv_thread_t threads[RF_JOBS_MAX_WORKERS];
  unsigned thread_count;
  unsigned count;
  int started;
  int stopping;
  int registered;
  void *exec_ctx;
  rf_job_exec_fn exec_fn;
  rf_job_drop_fn drop_fn;
  rf_bg_job jobs[RF_JOBS_MAX_COUNT];
} rf_jobs_runner;

static uv_once_t g_jobs_once = UV_ONCE_INIT;
static uv_mutex_t g_jobs_lock;
static int g_draining = 0;
static rf_jobs_runner *g_runners_head = NULL;

static void rf_jobs_global_init(void) {
  if (uv_mutex_init(&g_jobs_lock) != 0) {
    abort();
  }
}

static uint64_t rf_jobs_backoff_ms(uint64_t base_ms,
                                   uint32_t consecutive_errors) {
  uint64_t base = base_ms;
  if (base < RF_JOBS_MIN_DELAY_MS) {
    base = 100ull;
  }
  if (base > RF_JOBS_MAX_DELAY_MS) {
    base = RF_JOBS_MAX_DELAY_MS;
  }
  uint64_t cap = RF_JOBS_MAX_ERROR_BACKOFF_MS;
  if (base > cap) {
    cap = base;
  }
  if (cap > RF_JOBS_MAX_DELAY_MS) {
    cap = RF_JOBS_MAX_DELAY_MS;
  }
  uint32_t shift = consecutive_errors > 1u ? (consecutive_errors - 1u) : 0u;
  if (shift > 10u) {
    shift = 10u;
  }
  uint64_t delay = base;
  for (uint32_t i = 0; i < shift; i++) {
    if (delay >= cap / 2ull) {
      delay = cap;
      break;
    }
    delay *= 2ull;
  }
  if (delay < RF_JOBS_MIN_DELAY_MS) {
    delay = RF_JOBS_MIN_DELAY_MS;
  }
  if (delay > cap) {
    delay = cap;
  }
  return delay;
}

static void rf_jobs_worker(void *arg) {
  rf_jobs_runner *r = (rf_jobs_runner *)arg;
  uv_mutex_lock(&r->lock);
  for (;;) {
    if (r->stopping) {
      break;
    }

    uint64_t now = uv_hrtime();
    int best = -1;
    uint64_t earliest = UINT64_MAX;
    int any_active = 0;

    for (unsigned i = 0; i < r->count; i++) {
      rf_bg_job *j = &r->jobs[i];
      if (j->done) {
        continue;
      }
      any_active = 1;
      if (j->in_flight) {
        continue;
      }
      if (j->next_run_ns <= now) {
        if (best < 0 || j->next_run_ns < r->jobs[best].next_run_ns) {
          best = (int)i;
        }
      } else if (j->next_run_ns < earliest) {
        earliest = j->next_run_ns;
      }
    }

    if (best >= 0) {
      rf_bg_job *j = &r->jobs[best];
      void *handle = j->handle;
      if (!j->has_handle || !handle) {
        j->done = 1;
        j->has_handle = 0;
        j->handle = NULL;
        continue;
      }
      j->handle = NULL;
      j->has_handle = 0;
      j->in_flight = 1;
      uint64_t tick = ++j->tick;
      const char *name = j->name;
      uv_mutex_unlock(&r->lock);

      rf_job_step_result res;
      memset(&res, 0, sizeof(res));
      r->exec_fn(r->exec_ctx, handle, tick, &res);
      res.error_msg[RF_JOBS_ERROR_BUF_LEN - 1u] = '\0';

      void *drop_handle = NULL;
      int exit_worker = 0;

      uv_mutex_lock(&r->lock);
      j->in_flight = 0;

      if (r->stopping) {
        if (res.has_next_handle && res.next_handle) {
          drop_handle = res.next_handle;
        }
        exit_worker = 1;
      } else if (res.kind == RF_JOB_STEP_CONTINUE) {
        if (!res.has_next_handle || !res.next_handle) {
          j->done = 1;
        } else if (res.delay_ms < RF_JOBS_MIN_DELAY_MS ||
                   res.delay_ms > RF_JOBS_MAX_DELAY_MS) {
          j->consecutive_errors++;
          fprintf(stderr,
                  "background job '%s' returned out-of-range delay %llu ms "
                  "(error %u/%u)\n",
                  name, (unsigned long long)res.delay_ms,
                  j->consecutive_errors, RF_JOBS_MAX_CONSECUTIVE_ERRORS);
          fflush(stderr);
          if (j->consecutive_errors >= RF_JOBS_MAX_CONSECUTIVE_ERRORS) {
            fprintf(stderr,
                    "background job '%s' stopped after %u consecutive errors\n",
                    name, j->consecutive_errors);
            fflush(stderr);
            j->done = 1;
            drop_handle = res.next_handle;
          } else {
            uint64_t backoff =
                rf_jobs_backoff_ms(j->base_delay_ms, j->consecutive_errors);
            j->handle = res.next_handle;
            j->has_handle = 1;
            j->next_run_ns = uv_hrtime() + backoff * 1000000ull;
          }
        } else {
          j->consecutive_errors = 0;
          j->base_delay_ms = res.delay_ms;
          j->handle = res.next_handle;
          j->has_handle = 1;
          j->next_run_ns = uv_hrtime() + res.delay_ms * 1000000ull;
        }
      } else if (res.kind == RF_JOB_STEP_STOP) {
        j->done = 1;
        if (res.has_next_handle && res.next_handle) {
          drop_handle = res.next_handle;
        }
      } else {
        j->consecutive_errors++;
        fprintf(stderr, "background job '%s' failed (%u/%u): %s\n", name,
                j->consecutive_errors, RF_JOBS_MAX_CONSECUTIVE_ERRORS,
                res.error_msg[0] ? res.error_msg : "error");
        fflush(stderr);
        if (j->consecutive_errors >= RF_JOBS_MAX_CONSECUTIVE_ERRORS ||
            !res.has_next_handle || !res.next_handle) {
          if (j->consecutive_errors >= RF_JOBS_MAX_CONSECUTIVE_ERRORS) {
            fprintf(stderr,
                    "background job '%s' stopped after %u consecutive errors\n",
                    name, j->consecutive_errors);
            fflush(stderr);
          }
          j->done = 1;
          if (res.has_next_handle && res.next_handle) {
            drop_handle = res.next_handle;
          }
        } else {
          uint64_t backoff =
              rf_jobs_backoff_ms(j->base_delay_ms, j->consecutive_errors);
          j->handle = res.next_handle;
          j->has_handle = 1;
          j->next_run_ns = uv_hrtime() + backoff * 1000000ull;
        }
      }

      uv_cond_broadcast(&r->cond);
      uv_mutex_unlock(&r->lock);

      if (drop_handle) {
        r->drop_fn(r->exec_ctx, drop_handle);
      }
      if (exit_worker) {
        return;
      }

      uv_mutex_lock(&r->lock);
      continue;
    }

    if (!any_active) {
      break;
    }

    if (earliest == UINT64_MAX) {
      uv_cond_wait(&r->cond, &r->lock);
    } else {
      uint64_t wait_ns = earliest > now ? (earliest - now) : 1ull;
      uv_cond_timedwait(&r->cond, &r->lock, wait_ns);
    }
  }
  uv_mutex_unlock(&r->lock);
}

rf_jobs_runner *rf_jobs_create(void *exec_ctx, rf_job_exec_fn exec_fn,
                               rf_job_drop_fn drop_fn) {
  if (!exec_fn || !drop_fn) {
    return NULL;
  }
  rf_jobs_runner *r = (rf_jobs_runner *)calloc(1u, sizeof(*r));
  if (!r) {
    return NULL;
  }
  if (uv_mutex_init(&r->lock) != 0) {
    free(r);
    return NULL;
  }
  if (uv_cond_init(&r->cond) != 0) {
    uv_mutex_destroy(&r->lock);
    free(r);
    return NULL;
  }
  r->exec_ctx = exec_ctx;
  r->exec_fn = exec_fn;
  r->drop_fn = drop_fn;
  return r;
}

const char *rf_jobs_register(rf_jobs_runner *r, const char *name,
                             size_t name_len, uint64_t initial_delay_ms,
                             void *handle) {
  if (!r || !handle) {
    return "invalid background job registration";
  }
  if (name_len == 0 || !name) {
    return "background job name must not be empty";
  }
  if (name_len > RF_JOBS_MAX_NAME_LEN) {
    return "background job name exceeds 64 bytes";
  }
  for (size_t i = 0; i < name_len; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c < 0x20u || c == 0x7fu) {
      return "background job name contains invalid control characters";
    }
  }
  if (initial_delay_ms > RF_JOBS_MAX_DELAY_MS) {
    return "background job delay exceeds 86400000 milliseconds";
  }

  uv_mutex_lock(&r->lock);
  if (r->started || r->stopping) {
    uv_mutex_unlock(&r->lock);
    return "background jobs must be registered during init!";
  }
  if (r->count >= RF_JOBS_MAX_COUNT) {
    uv_mutex_unlock(&r->lock);
    return "maximum background jobs (16) reached";
  }
  for (unsigned i = 0; i < r->count; i++) {
    if (strlen(r->jobs[i].name) == name_len &&
        memcmp(r->jobs[i].name, name, name_len) == 0) {
      uv_mutex_unlock(&r->lock);
      return "duplicate background job name";
    }
  }

  rf_bg_job *j = &r->jobs[r->count++];
  memset(j, 0, sizeof(*j));
  memcpy(j->name, name, name_len);
  j->name[name_len] = '\0';
  j->handle = handle;
  j->has_handle = 1;
  j->initial_delay_ms = initial_delay_ms;
  j->base_delay_ms =
      initial_delay_ms >= RF_JOBS_MIN_DELAY_MS ? initial_delay_ms : 100ull;
  uv_mutex_unlock(&r->lock);
  return NULL;
}

int rf_jobs_start(rf_jobs_runner *r) {
  if (!r) {
    return 0;
  }
  uv_once(&g_jobs_once, rf_jobs_global_init);
  uv_mutex_lock(&g_jobs_lock);
  if (g_draining) {
    uv_mutex_unlock(&g_jobs_lock);
    return 0;
  }
  uv_mutex_lock(&r->lock);
  if (r->started || r->stopping || r->count == 0) {
    uv_mutex_unlock(&r->lock);
    uv_mutex_unlock(&g_jobs_lock);
    return 0;
  }

  uint64_t now = uv_hrtime();
  for (unsigned i = 0; i < r->count; i++) {
    r->jobs[i].next_run_ns = now + r->jobs[i].initial_delay_ms * 1000000ull;
  }

  unsigned workers =
      r->count < RF_JOBS_MAX_WORKERS ? r->count : RF_JOBS_MAX_WORKERS;
  unsigned spawned = 0;
  for (unsigned i = 0; i < workers; i++) {
    if (uv_thread_create(&r->threads[i], rf_jobs_worker, r) != 0) {
      r->stopping = 1;
      uv_cond_broadcast(&r->cond);
      uv_mutex_unlock(&r->lock);
      uv_mutex_unlock(&g_jobs_lock);
      for (unsigned k = 0; k < spawned; k++) {
        uv_thread_join(&r->threads[k]);
      }
      return -1;
    }
    spawned++;
  }

  r->thread_count = spawned;
  r->started = 1;
  r->global_next = g_runners_head;
  g_runners_head = r;
  r->registered = 1;
  uv_mutex_unlock(&r->lock);
  uv_mutex_unlock(&g_jobs_lock);
  return 0;
}

void rf_jobs_begin_drain(void) {
  uv_once(&g_jobs_once, rf_jobs_global_init);
  uv_mutex_lock(&g_jobs_lock);
  g_draining = 1;
  for (rf_jobs_runner *r = g_runners_head; r != NULL; r = r->global_next) {
    uv_mutex_lock(&r->lock);
    r->stopping = 1;
    uv_cond_broadcast(&r->cond);
    uv_mutex_unlock(&r->lock);
  }
  uv_mutex_unlock(&g_jobs_lock);
}

void rf_jobs_reset_drain(void) {
  uv_once(&g_jobs_once, rf_jobs_global_init);
  uv_mutex_lock(&g_jobs_lock);
  g_draining = 0;
  uv_mutex_unlock(&g_jobs_lock);
}

void rf_jobs_stop(rf_jobs_runner *r) {
  if (!r) {
    return;
  }
  uv_once(&g_jobs_once, rf_jobs_global_init);
  uv_mutex_lock(&g_jobs_lock);
  if (r->registered) {
    rf_jobs_runner **pp = &g_runners_head;
    while (*pp) {
      if (*pp == r) {
        *pp = r->global_next;
        r->global_next = NULL;
        break;
      }
      pp = &(*pp)->global_next;
    }
    r->registered = 0;
  }
  uv_mutex_lock(&r->lock);
  r->stopping = 1;
  uv_cond_broadcast(&r->cond);
  unsigned nthreads = r->thread_count;
  r->thread_count = 0;
  uv_mutex_unlock(&r->lock);
  uv_mutex_unlock(&g_jobs_lock);

  for (unsigned i = 0; i < nthreads; i++) {
    uv_thread_join(&r->threads[i]);
  }

  for (unsigned i = 0; i < r->count; i++) {
    if (r->jobs[i].has_handle) {
      void *h = r->jobs[i].handle;
      r->jobs[i].handle = NULL;
      r->jobs[i].has_handle = 0;
      if (h) {
        r->drop_fn(r->exec_ctx, h);
      }
    }
  }
}

void rf_jobs_destroy(rf_jobs_runner *r) {
  if (!r) {
    return;
  }
  rf_jobs_stop(r);
  uv_cond_destroy(&r->cond);
  uv_mutex_destroy(&r->lock);
  free(r);
}
