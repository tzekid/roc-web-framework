#include <assert.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

/* Direct ABI declarations matching native/jobs.c */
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
  char error_msg[512];
} rf_job_step_result;

typedef void (*rf_job_exec_fn)(void *ctx, void *handle, uint64_t tick,
                               rf_job_step_result *out);
typedef void (*rf_job_drop_fn)(void *ctx, void *handle);
typedef struct rf_jobs_runner rf_jobs_runner;

extern rf_jobs_runner *rf_jobs_create(void *exec_ctx, rf_job_exec_fn exec_fn,
                                      rf_job_drop_fn drop_fn);
extern const char *rf_jobs_register(rf_jobs_runner *r, const char *name,
                                    size_t name_len, uint64_t initial_delay_ms,
                                    void *handle);
extern int rf_jobs_start(rf_jobs_runner *r);
extern void rf_jobs_begin_drain(void);
extern void rf_jobs_reset_drain(void);
extern void rf_jobs_stop(rf_jobs_runner *r);
extern void rf_jobs_destroy(rf_jobs_runner *r);

typedef enum {
  MODE_COUNT_CONTINUE = 0,
  MODE_STOP_AFTER_N,
  MODE_ALWAYS_ERROR,
  MODE_TRANSIENT_THEN_STOP,
  MODE_BAD_RUNTIME_DELAY,
  MODE_SLOW_DRAIN
} job_mode;

typedef struct {
  atomic_int live_handles;
  atomic_int created_handles;
  atomic_int dropped_handles;
  atomic_int total_execs;
  atomic_int reentrancy_violations;
  atomic_int post_stop_violations;
  atomic_int stopped_flag;
} tracker;

typedef struct {
  tracker *tr;
  job_mode mode;
  int id;
  int limit;
  uint64_t delay_ms;
  atomic_int *job_ticks;
  atomic_int *job_in_flight;
  atomic_int *entered_flag;
  atomic_int *completed_flag;
} mock_handle;

static mock_handle *make_handle(tracker *tr, job_mode mode, int id, int limit,
                                uint64_t delay_ms, atomic_int *job_ticks,
                                atomic_int *job_in_flight,
                                atomic_int *entered_flag,
                                atomic_int *completed_flag) {
  mock_handle *h = (mock_handle *)calloc(1u, sizeof(*h));
  assert(h != NULL);
  h->tr = tr;
  h->mode = mode;
  h->id = id;
  h->limit = limit;
  h->delay_ms = delay_ms;
  h->job_ticks = job_ticks;
  h->job_in_flight = job_in_flight;
  h->entered_flag = entered_flag;
  h->completed_flag = completed_flag;
  atomic_fetch_add(&tr->live_handles, 1);
  atomic_fetch_add(&tr->created_handles, 1);
  return h;
}

static void free_handle(mock_handle *h) {
  assert(h != NULL);
  int prev = atomic_fetch_sub(&h->tr->live_handles, 1);
  assert(prev > 0);
  atomic_fetch_add(&h->tr->dropped_handles, 1);
  free(h);
}

static void mock_drop(void *ctx, void *raw) {
  (void)ctx;
  free_handle((mock_handle *)raw);
}

static void mock_exec(void *ctx, void *raw, uint64_t tick,
                      rf_job_step_result *out) {
  (void)ctx;
  mock_handle *h = (mock_handle *)raw;
  tracker *tr = h->tr;

  if (atomic_load(&tr->stopped_flag)) {
    atomic_fetch_add(&tr->post_stop_violations, 1);
  }
  atomic_fetch_add(&tr->total_execs, 1);

  if (h->job_in_flight) {
    int prev = atomic_fetch_add(h->job_in_flight, 1);
    if (prev != 0) {
      atomic_fetch_add(&tr->reentrancy_violations, 1);
    }
  }
  int n = h->job_ticks ? (atomic_fetch_add(h->job_ticks, 1) + 1) : (int)tick;

  if (h->mode == MODE_COUNT_CONTINUE) {
    uv_sleep(5);
    out->kind = RF_JOB_STEP_CONTINUE;
    out->has_next_handle = 1;
    out->delay_ms = h->delay_ms;
    out->next_handle =
        make_handle(tr, h->mode, h->id, h->limit, h->delay_ms, h->job_ticks,
                    h->job_in_flight, h->entered_flag, h->completed_flag);
  } else if (h->mode == MODE_STOP_AFTER_N) {
    if (n >= h->limit) {
      out->kind = RF_JOB_STEP_STOP;
      out->has_next_handle = 0;
      out->next_handle = NULL;
    } else {
      out->kind = RF_JOB_STEP_CONTINUE;
      out->has_next_handle = 1;
      out->delay_ms = h->delay_ms;
      out->next_handle =
          make_handle(tr, h->mode, h->id, h->limit, h->delay_ms, h->job_ticks,
                      h->job_in_flight, h->entered_flag, h->completed_flag);
    }
  } else if (h->mode == MODE_ALWAYS_ERROR) {
    out->kind = RF_JOB_STEP_ERROR;
    out->has_next_handle = 1;
    out->next_handle =
        make_handle(tr, h->mode, h->id, h->limit, h->delay_ms, h->job_ticks,
                    h->job_in_flight, h->entered_flag, h->completed_flag);
    snprintf(out->error_msg, sizeof(out->error_msg), "mock failure #%d", n);
  } else if (h->mode == MODE_TRANSIENT_THEN_STOP) {
    /* Ticks 1,2 fail -> tick 3 succeeds (resets error count) -> ticks 4,5 fail
     * -> tick 6 stops! Proves consecutive error counter resets on success. */
    if (n == 1 || n == 2 || n == 4 || n == 5) {
      out->kind = RF_JOB_STEP_ERROR;
      out->has_next_handle = 1;
      out->next_handle =
          make_handle(tr, h->mode, h->id, h->limit, h->delay_ms, h->job_ticks,
                      h->job_in_flight, h->entered_flag, h->completed_flag);
      snprintf(out->error_msg, sizeof(out->error_msg), "transient #%d", n);
    } else if (n == 3) {
      out->kind = RF_JOB_STEP_CONTINUE;
      out->has_next_handle = 1;
      out->delay_ms = h->delay_ms;
      out->next_handle =
          make_handle(tr, h->mode, h->id, h->limit, h->delay_ms, h->job_ticks,
                      h->job_in_flight, h->entered_flag, h->completed_flag);
    } else {
      out->kind = RF_JOB_STEP_STOP;
      out->has_next_handle = 0;
      out->next_handle = NULL;
    }
  } else if (h->mode == MODE_BAD_RUNTIME_DELAY) {
    out->kind = RF_JOB_STEP_CONTINUE;
    out->has_next_handle = 1;
    out->delay_ms = 2; /* below 10ms min */
    out->next_handle =
        make_handle(tr, h->mode, h->id, h->limit, h->delay_ms, h->job_ticks,
                    h->job_in_flight, h->entered_flag, h->completed_flag);
  } else if (h->mode == MODE_SLOW_DRAIN) {
    if (h->entered_flag) {
      atomic_store(h->entered_flag, 1);
    }
    uv_sleep(120);
    if (h->completed_flag) {
      atomic_fetch_add(h->completed_flag, 1);
    }
    out->kind = RF_JOB_STEP_CONTINUE;
    out->has_next_handle = 1;
    out->delay_ms = 10;
    out->next_handle =
        make_handle(tr, h->mode, h->id, h->limit, h->delay_ms, h->job_ticks,
                    h->job_in_flight, h->entered_flag, h->completed_flag);
  }

  if (h->job_in_flight) {
    atomic_fetch_sub(h->job_in_flight, 1);
  }
  /* Consuming the input handle mirrors Roc's affine ownership semantics. */
  free_handle(h);
}

static void init_tracker(tracker *tr) {
  atomic_init(&tr->live_handles, 0);
  atomic_init(&tr->created_handles, 0);
  atomic_init(&tr->dropped_handles, 0);
  atomic_init(&tr->total_execs, 0);
  atomic_init(&tr->reentrancy_violations, 0);
  atomic_init(&tr->post_stop_violations, 0);
  atomic_init(&tr->stopped_flag, 0);
}

static void test_registration_bounds_and_failed_init(void) {
  rf_jobs_reset_drain();
  tracker tr;
  init_tracker(&tr);
  rf_jobs_runner *r = rf_jobs_create(&tr, mock_exec, mock_drop);
  assert(r != NULL);

  mock_handle *h = make_handle(&tr, MODE_COUNT_CONTINUE, 0, 0, 20, NULL, NULL,
                               NULL, NULL);
  assert(rf_jobs_register(r, "", 0, 20, h) != NULL);
  assert(rf_jobs_register(r, "bad\nname", 8, 20, h) != NULL);
  assert(rf_jobs_register(r, "bad\x01", 4, 20, h) != NULL);
  char long_name[66];
  memset(long_name, 'a', 65);
  long_name[65] = '\0';
  assert(rf_jobs_register(r, long_name, 65, 20, h) != NULL);
  assert(rf_jobs_register(r, "huge", 4, 86400001ull, h) != NULL);
  free_handle(h);

  /* Register 16 valid jobs, then verify duplicate and 17th are rejected. */
  for (int i = 0; i < 16; i++) {
    char name[32];
    int len = snprintf(name, sizeof(name), "job-%d", i);
    mock_handle *jh = make_handle(&tr, MODE_COUNT_CONTINUE, i, 0, 20, NULL,
                                  NULL, NULL, NULL);
    const char *err = rf_jobs_register(r, name, (size_t)len, 20, jh);
    assert(err == NULL);
  }
  mock_handle *extra = make_handle(&tr, MODE_COUNT_CONTINUE, 99, 0, 20, NULL,
                                   NULL, NULL, NULL);
  assert(rf_jobs_register(r, "job-16", 6, 20, extra) != NULL);
  free_handle(extra);

  /* Duplicate check on a fresh runner. */
  rf_jobs_runner *r2 = rf_jobs_create(&tr, mock_exec, mock_drop);
  mock_handle *d1 = make_handle(&tr, MODE_COUNT_CONTINUE, 1, 0, 20, NULL, NULL,
                                NULL, NULL);
  mock_handle *d2 = make_handle(&tr, MODE_COUNT_CONTINUE, 2, 0, 20, NULL, NULL,
                                NULL, NULL);
  assert(rf_jobs_register(r2, "dup", 3, 20, d1) == NULL);
  assert(rf_jobs_register(r2, "dup", 3, 20, d2) != NULL);
  free_handle(d2);

  /* Destroy both without starting (simulates failed init / rehearsal). */
  rf_jobs_destroy(r);
  rf_jobs_destroy(r2);

  assert(atomic_load(&tr.total_execs) == 0);
  assert(atomic_load(&tr.live_handles) == 0);
  assert(atomic_load(&tr.created_handles) == atomic_load(&tr.dropped_handles));
}

static void test_concurrency_fairness_and_non_reentrancy(void) {
  rf_jobs_reset_drain();
  tracker tr;
  init_tracker(&tr);
  atomic_int ticks[6];
  atomic_int inflight[6];
  for (int i = 0; i < 6; i++) {
    atomic_init(&ticks[i], 0);
    atomic_init(&inflight[i], 0);
  }

  rf_jobs_runner *r = rf_jobs_create(&tr, mock_exec, mock_drop);
  for (int i = 0; i < 6; i++) {
    char name[32];
    int len = snprintf(name, sizeof(name), "fair-%d", i);
    mock_handle *h = make_handle(&tr, MODE_COUNT_CONTINUE, i, 0, 15, &ticks[i],
                                 &inflight[i], NULL, NULL);
    assert(rf_jobs_register(r, name, (size_t)len, 0, h) == NULL);
  }
  assert(rf_jobs_start(r) == 0);
  uv_sleep(180);
  rf_jobs_stop(r);
  atomic_store(&tr.stopped_flag, 1);
  uv_sleep(60);
  rf_jobs_destroy(r);

  for (int i = 0; i < 6; i++) {
    assert(atomic_load(&ticks[i]) >= 3);
  }
  assert(atomic_load(&tr.reentrancy_violations) == 0);
  assert(atomic_load(&tr.post_stop_violations) == 0);
  assert(atomic_load(&tr.live_handles) == 0);
  assert(atomic_load(&tr.created_handles) == atomic_load(&tr.dropped_handles));
}

static void test_errors_backoff_stop_and_runtime_delay(void) {
  rf_jobs_reset_drain();
  tracker tr;
  init_tracker(&tr);
  atomic_int err_ticks, trans_ticks, bad_delay_ticks, healthy_ticks;
  atomic_init(&err_ticks, 0);
  atomic_init(&trans_ticks, 0);
  atomic_init(&bad_delay_ticks, 0);
  atomic_init(&healthy_ticks, 0);

  rf_jobs_runner *r = rf_jobs_create(&tr, mock_exec, mock_drop);
  assert(rf_jobs_register(
             r, "always-err", 10, 15,
             make_handle(&tr, MODE_ALWAYS_ERROR, 0, 0, 15, &err_ticks, NULL,
                         NULL, NULL)) == NULL);
  assert(rf_jobs_register(
             r, "transient", 9, 15,
             make_handle(&tr, MODE_TRANSIENT_THEN_STOP, 1, 0, 15, &trans_ticks,
                         NULL, NULL, NULL)) == NULL);
  assert(rf_jobs_register(
             r, "bad-delay", 9, 15,
             make_handle(&tr, MODE_BAD_RUNTIME_DELAY, 2, 0, 15,
                         &bad_delay_ticks, NULL, NULL, NULL)) == NULL);
  assert(rf_jobs_register(
             r, "healthy", 7, 15,
             make_handle(&tr, MODE_STOP_AFTER_N, 3, 4, 20, &healthy_ticks, NULL,
                         NULL, NULL)) == NULL);

  assert(rf_jobs_start(r) == 0);
  /* 15+30+60+120+240 = ~465ms; wait 700ms so all 4 jobs finish naturally! */
  uv_sleep(700);
  rf_jobs_destroy(r);

  assert(atomic_load(&err_ticks) == 5);
  assert(atomic_load(&bad_delay_ticks) == 5);
  assert(atomic_load(&trans_ticks) == 6);
  assert(atomic_load(&healthy_ticks) == 4);
  assert(atomic_load(&tr.live_handles) == 0);
  assert(atomic_load(&tr.created_handles) == atomic_load(&tr.dropped_handles));
}

static void test_graceful_drain_and_no_post_retirement_callbacks(void) {
  rf_jobs_reset_drain();
  tracker tr;
  init_tracker(&tr);
  atomic_int slow_ticks, entered, completed;
  atomic_init(&slow_ticks, 0);
  atomic_init(&entered, 0);
  atomic_init(&completed, 0);

  rf_jobs_runner *r = rf_jobs_create(&tr, mock_exec, mock_drop);
  assert(rf_jobs_register(
             r, "slow", 4, 0,
             make_handle(&tr, MODE_SLOW_DRAIN, 0, 0, 10, &slow_ticks, NULL,
                         &entered, &completed)) == NULL);
  assert(rf_jobs_start(r) == 0);

  for (int i = 0; i < 200 && !atomic_load(&entered); i++) {
    uv_sleep(5);
  }
  assert(atomic_load(&entered) == 1);

  rf_jobs_begin_drain();
  rf_jobs_stop(r);
  atomic_store(&tr.stopped_flag, 1);

  assert(atomic_load(&completed) == 1);
  assert(atomic_load(&slow_ticks) == 1);
  uv_sleep(80);
  assert(atomic_load(&slow_ticks) == 1);
  assert(atomic_load(&tr.post_stop_violations) == 0);

  /* A new runner started while g_draining == 1 must not run any callbacks. */
  rf_jobs_runner *r_after = rf_jobs_create(&tr, mock_exec, mock_drop);
  atomic_int late_ticks;
  atomic_init(&late_ticks, 0);
  assert(rf_jobs_register(
             r_after, "late", 4, 0,
             make_handle(&tr, MODE_COUNT_CONTINUE, 9, 0, 10, &late_ticks, NULL,
                         NULL, NULL)) == NULL);
  assert(rf_jobs_start(r_after) == 0);
  uv_sleep(50);
  rf_jobs_destroy(r_after);
  rf_jobs_destroy(r);

  assert(atomic_load(&late_ticks) == 0);
  assert(atomic_load(&tr.live_handles) == 0);
  assert(atomic_load(&tr.created_handles) == atomic_load(&tr.dropped_handles));
}

int main(void) {
  test_registration_bounds_and_failed_init();
  test_concurrency_fairness_and_non_reentrancy();
  test_errors_backoff_stop_and_runtime_delay();
  test_graceful_drain_and_no_post_retirement_callbacks();
  printf("native/jobs.c unit tests passed (handles, bounds, errors, drain, "
         "retirement).\n");
  return 0;
}
