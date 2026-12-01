/*
 * Native unit, concurrency, and storage-integration test suite for
 * native/cancel.{h,c} (ASan/UBSan and TSan clean).
 */
#include "cancel.h"
#include "storage.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

/* ---- Test 1: Basic lifecycle, refcounting, idempotency, off-thread hook ---- */

typedef struct {
    uv_mutex_t mu;
    uv_cond_t cond;
    int call_count;
    uint64_t last_arg;
    uv_thread_t caller_thread;
    bool ran_off_caller_thread;
} hook_probe_t;

static hook_probe_t g_probe;

static void probe_hook(uint64_t arg) {
    uv_thread_t self = uv_thread_self();
    uv_mutex_lock(&g_probe.mu);
    g_probe.call_count++;
    g_probe.last_arg = arg;
    g_probe.ran_off_caller_thread = !uv_thread_equal(&self, &g_probe.caller_thread);
    uv_cond_broadcast(&g_probe.cond);
    uv_mutex_unlock(&g_probe.mu);
}

static void test_basic_lifecycle(void) {
    /* NULL safety */
    assert(rf_cancel_is_canceled(NULL) == 0);
    assert(rf_cancel_token_poll(NULL) == 0);
    assert(rf_cancel_ref(NULL) == NULL);
    rf_cancel_release(NULL);
    rf_cancel_token *null_slot = NULL;
    rf_cancel_unref(&null_slot);
    rf_cancel_fire(NULL);
    assert(rf_cancel_attach_hook(NULL, probe_hook, 1) == 1);
    rf_cancel_detach_hook(NULL, 1);

    /* Happy path: create -> ref -> unref without firing */
    rf_cancel_token *t1 = rf_cancel_create();
    assert(t1 != NULL);
    assert(rf_cancel_is_canceled(t1) == 0);
    rf_cancel_token *t1_ref = rf_cancel_ref(t1);
    assert(t1_ref == t1);
    rf_cancel_unref(&t1_ref);
    assert(t1_ref == NULL);
    rf_cancel_unref(&t1);
    assert(t1 == NULL);

    /* Detach before fire prevents hook execution */
    assert(uv_mutex_init(&g_probe.mu) == 0);
    assert(uv_cond_init(&g_probe.cond) == 0);
    g_probe.call_count = 0;
    g_probe.last_arg = 0;
    g_probe.caller_thread = uv_thread_self();
    g_probe.ran_off_caller_thread = false;

    rf_cancel_token *t2 = rf_cancel_create();
    assert(t2 != NULL);
    assert(rf_cancel_attach_hook(t2, probe_hook, 42) == 1);
    rf_cancel_detach_hook(t2, 999); /* mismatched arg does not detach */
    rf_cancel_detach_hook(t2, 42);  /* matching arg detaches */
    rf_cancel_fire(t2);
    assert(rf_cancel_is_canceled(t2) == 1);
    /* Attach after fire fails immediately with 0 */
    assert(rf_cancel_attach_hook(t2, probe_hook, 43) == 0);
    rf_cancel_drain_and_stop();
    uv_mutex_lock(&g_probe.mu);
    assert(g_probe.call_count == 0);
    uv_mutex_unlock(&g_probe.mu);
    rf_cancel_unref(&t2);

    /* Fire invokes attached hook exactly once, off the caller thread */
    rf_cancel_runtime_acquire();
    rf_cancel_token *t3 = rf_cancel_create();
    assert(t3 != NULL);
    assert(rf_cancel_attach_hook(t3, probe_hook, 777) == 1);
    g_probe.caller_thread = uv_thread_self();
    rf_cancel_fire(t3);
    rf_cancel_fire(t3); /* idempotent second fire */
    assert(rf_cancel_is_canceled(t3) == 1);

    uv_mutex_lock(&g_probe.mu);
    uint64_t dl = uv_hrtime() + 2000000000ULL;
    while (g_probe.call_count == 0 && uv_hrtime() < dl) {
        uv_cond_timedwait(&g_probe.cond, &g_probe.mu, 50000000ULL);
    }
    assert(g_probe.call_count == 1);
    assert(g_probe.last_arg == 777);
    assert(g_probe.ran_off_caller_thread);
    uv_mutex_unlock(&g_probe.mu);

    /* TLS current token nesting */
    assert(rf_cancel_current() == NULL);
    rf_cancel_token *prev0 = rf_cancel_set_current(t3);
    assert(prev0 == NULL);
    assert(rf_cancel_current() == t3);
    rf_cancel_token *prev1 = rf_cancel_set_current(prev0);
    assert(prev1 == t3);
    assert(rf_cancel_current() == NULL);

    rf_cancel_unref(&t3);
    rf_cancel_runtime_release();
    uv_cond_destroy(&g_probe.cond);
    uv_mutex_destroy(&g_probe.mu);
    printf("[pass] test_basic_lifecycle\n");
}

/* ---- Test 2: High-concurrency attach/detach/fire/unref race torture ---- */

#define RACE_TOKENS 400
#define RACE_THREADS 8

typedef struct {
    rf_cancel_token *tokens[RACE_TOKENS];
    uv_mutex_t counts_mu;
    int hook_runs[RACE_TOKENS];
} race_ctx_t;

static race_ctx_t g_race;

static void race_hook(uint64_t idx) {
    assert(idx < RACE_TOKENS);
    uv_mutex_lock(&g_race.counts_mu);
    g_race.hook_runs[idx]++;
    uv_mutex_unlock(&g_race.counts_mu);
}

typedef struct {
    int tid;
} race_worker_arg_t;

static void race_worker(void *arg) {
    int tid = ((race_worker_arg_t *)arg)->tid;
    for (int i = 0; i < RACE_TOKENS; i++) {
        rf_cancel_token *tok = g_race.tokens[i];
        int role = (tid + i) % 4;
        if (role == 0) {
            (void)rf_cancel_attach_hook(tok, race_hook, (uint64_t)i);
        } else if (role == 1) {
            rf_cancel_fire(tok);
        } else if (role == 2) {
            rf_cancel_detach_hook(tok, (uint64_t)i);
        } else {
            rf_cancel_token *r = rf_cancel_ref(tok);
            (void)rf_cancel_is_canceled(r);
            rf_cancel_release(r);
        }
    }
}

static void test_concurrency_races(void) {
    assert(uv_mutex_init(&g_race.counts_mu) == 0);
    memset(g_race.hook_runs, 0, sizeof(g_race.hook_runs));
    rf_cancel_runtime_acquire();

    for (int i = 0; i < RACE_TOKENS; i++) {
        g_race.tokens[i] = rf_cancel_create();
        assert(g_race.tokens[i] != NULL);
    }

    uv_thread_t threads[RACE_THREADS];
    race_worker_arg_t args[RACE_THREADS];
    for (int t = 0; t < RACE_THREADS; t++) {
        args[t].tid = t;
        assert(uv_thread_create(&threads[t], race_worker, &args[t]) == 0);
    }
    for (int t = 0; t < RACE_THREADS; t++) {
        uv_thread_join(&threads[t]);
    }
    for (int i = 0; i < RACE_TOKENS; i++) {
        rf_cancel_unref(&g_race.tokens[i]);
    }
    rf_cancel_runtime_release();

    for (int i = 0; i < RACE_TOKENS; i++) {
        assert(g_race.hook_runs[i] <= 1);
    }
    uv_mutex_destroy(&g_race.counts_mu);
    printf("[pass] test_concurrency_races (%d tokens x %d threads)\n", RACE_TOKENS, RACE_THREADS);
}

/* ---- Test 3: End-to-end storage write lease rollback + competing writer ---- */

typedef struct {
    rf_cancel_token *tok;
    uv_mutex_t mu;
    uv_cond_t cond;
    bool lease_held;
    bool commit_failed;
    bool finished;
    char commit_reply[512];
} holder_ctx_t;

static void extract_json_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    assert(p != NULL);
    p += strlen(pat);
    size_t i = 0;
    while (p[i] && p[i] != '"' && i + 1 < cap) {
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
}

static void lease_holder_thread(void *arg) {
    holder_ctx_t *h = (holder_ctx_t *)arg;
    uint64_t sid = rf_storage_scope_enter(1);
    assert(sid != 0);
    assert(rf_cancel_attach_hook(h->tok, rf_storage_scope_leave, sid) == 1);

    char *r1 = rf_storage("db.tx_begin", "{\"mode\":\"write\",\"timeout_ms\":4500}");
    assert(r1 != NULL && strstr(r1, "\"ok\":") != NULL);
    char lease[128];
    extract_json_str(r1, "lease", lease, sizeof(lease));
    rf_storage_free(r1);

    char exec_req[256];
    snprintf(exec_req, sizeof(exec_req),
             "{\"lease\":\"%s\",\"sql\":\"INSERT INTO t(v) VALUES ('stale_canceled')\"}",
             lease);
    char *r2 = rf_storage("db.tx_exec", exec_req);
    assert(r2 != NULL && strstr(r2, "\"ok\":") != NULL);
    rf_storage_free(r2);

    /* Signal test driver that write lease is held with uncommitted change. */
    uv_mutex_lock(&h->mu);
    h->lease_held = true;
    uv_cond_broadcast(&h->cond);
    uv_mutex_unlock(&h->mu);

    /* Simulate slow work while holding the lease (client cancels during this sleep). */
    uv_sleep(600);

    /* Attempt to commit stale changes after client cancellation. */
    char commit_req[256];
    snprintf(commit_req, sizeof(commit_req), "{\"lease\":\"%s\"}", lease);
    char *r3 = rf_storage("db.tx_commit", commit_req);
    assert(r3 != NULL);
    snprintf(h->commit_reply, sizeof(h->commit_reply), "%s", r3);
    bool rejected = strstr(r3, "\"error\":") != NULL;
    rf_storage_free(r3);

    rf_cancel_detach_hook(h->tok, sid);
    rf_storage_scope_leave(sid);

    uv_mutex_lock(&h->mu);
    h->commit_failed = rejected;
    h->finished = true;
    uv_cond_broadcast(&h->cond);
    uv_mutex_unlock(&h->mu);
}

typedef struct {
    bool ok;
    uint64_t elapsed_ms;
} competitor_ctx_t;

static void competing_writer_thread(void *arg) {
    competitor_ctx_t *c = (competitor_ctx_t *)arg;
    uint64_t t0 = uv_hrtime();
    char *r = rf_storage("db.exec", "{\"sql\":\"INSERT INTO t(v) VALUES ('competing_winner')\"}");
    uint64_t t1 = uv_hrtime();
    c->elapsed_ms = (t1 - t0) / 1000000ULL;
    c->ok = (r != NULL && strstr(r, "\"ok\":") != NULL);
    rf_storage_free(r);
}

static void test_storage_write_lease_cancel(void) {
    rf_storage_shutdown();
#ifdef _WIN32
    _putenv("ROC_WEB_DB=:memory:");
#else
    setenv("ROC_WEB_DB", ":memory:", 1);
#endif
    char *mig = rf_storage(
        "db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"init\",\"checksum\":\"c1\","
        "\"statements\":[\"CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT NOT NULL)\"]}]}");
    assert(mig != NULL && strstr(mig, "\"ok\":") != NULL);
    rf_storage_free(mig);

    rf_cancel_runtime_acquire();

    holder_ctx_t holder;
    memset(&holder, 0, sizeof(holder));
    assert(uv_mutex_init(&holder.mu) == 0);
    assert(uv_cond_init(&holder.cond) == 0);
    holder.tok = rf_cancel_create();
    assert(holder.tok != NULL);

    uv_thread_t t_holder, t_comp;
    assert(uv_thread_create(&t_holder, lease_holder_thread, &holder) == 0);

    /* Wait until holder owns the write lease. */
    uv_mutex_lock(&holder.mu);
    while (!holder.lease_held) {
        uv_cond_wait(&holder.cond, &holder.mu);
    }
    uv_mutex_unlock(&holder.mu);

    /* Start competing writer (will block on g_writer_cond). */
    competitor_ctx_t comp = {false, 0};
    assert(uv_thread_create(&t_comp, competing_writer_thread, &comp) == 0);
    uv_sleep(40);

    /* Fire cancellation from the "event loop" thread: must not block on rollback. */
    uint64_t fire_t0 = uv_hrtime();
    rf_cancel_fire(holder.tok);
    uint64_t fire_ms = (uv_hrtime() - fire_t0) / 1000000ULL;
    assert(fire_ms < 50);

    /* Competing writer must proceed promptly (well before 600ms sleep / 4500ms lease). */
    uv_thread_join(&t_comp);
    assert(comp.ok);
    assert(comp.elapsed_ms < 450);

    /* Wait for holder to wake up and fail its stale commit attempt. */
    uv_thread_join(&t_holder);
    assert(holder.commit_failed);

    /* Verify final DB contents: only competing_winner committed, stale_canceled rolled back. */
    char *q = rf_storage("db.query", "{\"sql\":\"SELECT v FROM t ORDER BY id\"}");
    assert(q != NULL);
    assert(strstr(q, "competing_winner") != NULL);
    assert(strstr(q, "stale_canceled") == NULL);
    rf_storage_free(q);

    rf_cancel_unref(&holder.tok);
    rf_cancel_runtime_release();
    uv_cond_destroy(&holder.cond);
    uv_mutex_destroy(&holder.mu);
    rf_storage_shutdown();
    printf("[pass] test_storage_write_lease_cancel (fire=%llums, competitor=%llums)\n",
           (unsigned long long)fire_ms, (unsigned long long)comp.elapsed_ms);
}

int main(void) {
    test_basic_lifecycle();
    test_concurrency_races();
    test_storage_write_lease_cancel();
    printf("ALL cancel_native_test PASSED!\n");
    return 0;
}
