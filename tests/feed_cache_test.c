#include "../native/feed_cache.h"
#include "../native/storage.h"

#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

static void expect_contains(const char *haystack, const char *needle, const char *label) {
    if (!haystack || !strstr(haystack, needle)) {
        fprintf(stderr, "FAIL [%s]: expected %s in:\n%s\n", label, needle, haystack ? haystack : "(null)");
        abort();
    }
}

static int64_t extract_i64(const char *json, const char *key) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    assert(p != NULL);
    p += strlen(pat);
    return (int64_t)strtoll(p, NULL, 10);
}

static void extract_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    assert(p != NULL);
    p += strlen(pat);
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < cap) {
        out[n++] = *p++;
    }
    out[n] = '\0';
}

/* ---- Test 1: Basic lookup/store/hit, commit_gen semantics, and independent keys ---- */
static void test_basic_and_commit_gen(void) {
    rf_feed_invalidate();

    /* Cold miss -> leader ticket */
    char *r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":10,\"limit\":64}");
    expect_contains(r, "\"hit\":false", "cold miss");
    int64_t ticket = extract_i64(r, "ticket");
    int64_t cg = extract_i64(r, "commit_gen");
    int64_t ig = extract_i64(r, "invalidation_gen");
    assert(ticket > 0);
    rf_feed_free(r);

    /* Store non-empty ok batch */
    char store_req[512];
    snprintf(store_req, sizeof(store_req),
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":10,\"limit\":64,"
        "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
        "\"status\":\"ok\",\"event\":\"update\",\"next_epoch\":\"ep1\",\"next_revision\":15,"
        "\"has_events\":true,\"has_more\":false,\"data\":\"{\\\"revs\\\":[11,12,13,14,15]}\"}",
        ticket, cg, ig);
    r = rf_feed_call("feed.store", store_req);
    expect_contains(r, "\"stored\":true", "store ok batch");
    rf_feed_free(r);

    /* Immediate hit with has_more=false */
    r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":10,\"limit\":64}");
    expect_contains(r, "\"hit\":true", "warm hit");
    expect_contains(r, "\"has_more\":false", "warm hit has_more false");
    expect_contains(r, "\"next_revision\":15", "warm hit next_revision");
    expect_contains(r, "[11,12,13,14,15]", "warm hit data");
    rf_feed_free(r);

    /* Different cursor / topic / projection must NOT collide */
    r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v2\",\"epoch\":\"ep1\",\"after_revision\":10,\"limit\":64}");
    expect_contains(r, "\"hit\":false", "different projection misses");
    int64_t t2 = extract_i64(r, "ticket");
    rf_feed_free(r);
    char cancel_req[128];
    snprintf(cancel_req, sizeof(cancel_req), "{\"ticket\":%" PRId64 "}", t2);
    r = rf_feed_call("feed.cancel", cancel_req);
    rf_feed_free(r);

    /* Store an empty wait entry at revision 15 */
    r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":15,\"limit\":64}");
    expect_contains(r, "\"hit\":false", "empty wait miss");
    int64_t wt = extract_i64(r, "ticket");
    int64_t wcg = extract_i64(r, "commit_gen");
    int64_t wig = extract_i64(r, "invalidation_gen");
    rf_feed_free(r);

    snprintf(store_req, sizeof(store_req),
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":15,\"limit\":64,"
        "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
        "\"status\":\"ok\",\"event\":\"\",\"next_epoch\":\"ep1\",\"next_revision\":15,"
        "\"has_events\":false,\"has_more\":false,\"data\":\"\"}",
        wt, wcg, wig);
    r = rf_feed_call("feed.store", store_req);
    expect_contains(r, "\"stored\":true", "store empty wait");
    rf_feed_free(r);

    r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":15,\"limit\":64}");
    expect_contains(r, "\"hit\":true", "empty wait hits at same commit_gen");
    expect_contains(r, "\"has_events\":false", "empty wait has_events false");
    rf_feed_free(r);

    /* New durable commit lands! */
    rf_feed_on_commit();

    /* Empty wait MUST now miss so streams never miss a new commit */
    r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":15,\"limit\":64}");
    expect_contains(r, "\"hit\":false", "empty wait invalidated after commit");
    int64_t wt2 = extract_i64(r, "ticket");
    rf_feed_free(r);
    snprintf(cancel_req, sizeof(cancel_req), "{\"ticket\":%" PRId64 "}", wt2);
    r = rf_feed_call("feed.cancel", cancel_req);
    rf_feed_free(r);

    /* Immutable non-empty batch (10 -> 15) MUST STILL hit, with has_more flipped to true! */
    r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":10,\"limit\":64}");
    expect_contains(r, "\"hit\":true", "non-empty immutable batch survives normal commit");
    expect_contains(r, "\"has_more\":true", "has_more flips true after newer commit");
    rf_feed_free(r);

    /* Invalidation (restore/prune) MUST evict even non-empty immutable batches */
    rf_feed_invalidate();
    r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":10,\"limit\":64}");
    expect_contains(r, "\"hit\":false", "non-empty batch evicted by invalidate");
    int64_t t3 = extract_i64(r, "ticket");
    rf_feed_free(r);

    /* ABA race: leader from pre-invalidation tries to store after another invalidate -> discarded */
    int64_t ig3 = 0;
    snprintf(cancel_req, sizeof(cancel_req), "{\"ticket\":%" PRId64 "}", t3);
    r = rf_feed_call("feed.cancel", cancel_req);
    rf_feed_free(r);

    r = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":20,\"limit\":64}");
    int64_t aba_t = extract_i64(r, "ticket");
    int64_t aba_cg = extract_i64(r, "commit_gen");
    ig3 = extract_i64(r, "invalidation_gen");
    rf_feed_free(r);

    rf_feed_invalidate(); /* simulate concurrent restore/prune while leader was reading */

    snprintf(store_req, sizeof(store_req),
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":20,\"limit\":64,"
        "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
        "\"status\":\"ok\",\"event\":\"update\",\"next_epoch\":\"ep1\",\"next_revision\":21,"
        "\"has_events\":true,\"has_more\":false,\"data\":\"stale\"}",
        aba_t, aba_cg, ig3);
    r = rf_feed_call("feed.store", store_req);
    expect_contains(r, "\"stored\":false", "ABA stale store discarded");
    rf_feed_free(r);

    r = rf_feed_call("feed.stats", "{}");
    assert(extract_i64(r, "stale_discards") >= 1);
    rf_feed_free(r);
}

/* ---- Test 2: Single-flight concurrency stress (24 threads on same cold key) ---- */
typedef struct {
    uv_barrier_t *barrier;
    int leader_count;
    int hit_count;
} sf_ctx;

static void sf_worker(void *arg) {
    sf_ctx *ctx = (sf_ctx *)arg;
    uv_barrier_wait(ctx->barrier);
    char *r = rf_feed_call("feed.lookup",
        "{\"topic\":\"sf_topic\",\"projection\":\"v1\",\"epoch\":\"ep_sf\",\"after_revision\":0,\"limit\":64}");
    if (strstr(r, "\"hit\":false")) {
        int64_t t = extract_i64(r, "ticket");
        int64_t cg = extract_i64(r, "commit_gen");
        int64_t ig = extract_i64(r, "invalidation_gen");
        rf_feed_free(r);
        /* Hold leadership briefly so followers pile onto single-flight condvar */
        uv_sleep(15);
        char req[512];
        snprintf(req, sizeof(req),
            "{\"topic\":\"sf_topic\",\"projection\":\"v1\",\"epoch\":\"ep_sf\",\"after_revision\":0,\"limit\":64,"
            "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
            "\"status\":\"ok\",\"event\":\"update\",\"next_epoch\":\"ep_sf\",\"next_revision\":1,"
            "\"has_events\":true,\"has_more\":false,\"data\":\"shared-frame\"}",
            t, cg, ig);
        char *sr = rf_feed_call("feed.store", req);
        expect_contains(sr, "\"stored\":true", "sf leader store");
        rf_feed_free(sr);
        ctx->leader_count = 1;
    } else {
        expect_contains(r, "\"hit\":true", "sf follower hit");
        expect_contains(r, "shared-frame", "sf follower payload");
        rf_feed_free(r);
        ctx->hit_count = 1;
    }
}

static void test_singleflight_concurrency(void) {
    rf_feed_invalidate();
    enum { N = 24 };
    uv_barrier_t barrier;
    assert(uv_barrier_init(&barrier, N) == 0);
    uv_thread_t threads[N];
    sf_ctx ctxs[N];
    memset(ctxs, 0, sizeof(ctxs));
    for (int i = 0; i < N; i++) {
        ctxs[i].barrier = &barrier;
        assert(uv_thread_create(&threads[i], sf_worker, &ctxs[i]) == 0);
    }
    int leaders = 0, hits = 0;
    for (int i = 0; i < N; i++) {
        uv_thread_join(&threads[i]);
        leaders += ctxs[i].leader_count;
        hits += ctxs[i].hit_count;
    }
    uv_barrier_destroy(&barrier);
    assert(leaders == 1);
    assert(hits == N - 1);

    char *st = rf_feed_call("feed.stats", "{}");
    assert(extract_i64(st, "singleflight_hits") >= N - 1);
    rf_feed_free(st);
}

/* ---- Test 3: Bounded LRU memory eviction & oversized entry bypass ---- */
static void test_bounded_eviction(void) {
    rf_feed_invalidate();
    /* Insert 600 distinct keys (default max_entries is 512) -> verify bounded <= max_entries */
    for (int i = 0; i < 600; i++) {
        char req[512];
        snprintf(req, sizeof(req),
            "{\"topic\":\"evict\",\"projection\":\"v1\",\"epoch\":\"ep_ev\",\"after_revision\":%d,\"limit\":64}", i);
        char *r = rf_feed_call("feed.lookup", req);
        int64_t t = extract_i64(r, "ticket");
        int64_t cg = extract_i64(r, "commit_gen");
        int64_t ig = extract_i64(r, "invalidation_gen");
        rf_feed_free(r);

        snprintf(req, sizeof(req),
            "{\"topic\":\"evict\",\"projection\":\"v1\",\"epoch\":\"ep_ev\",\"after_revision\":%d,\"limit\":64,"
            "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
            "\"status\":\"ok\",\"event\":\"update\",\"next_epoch\":\"ep_ev\",\"next_revision\":%d,"
            "\"has_events\":true,\"has_more\":false,\"data\":\"payload-%d\"}",
            i, t, cg, ig, i + 1, i);
        r = rf_feed_call("feed.store", req);
        expect_contains(r, "\"stored\":true", "eviction store");
        rf_feed_free(r);
    }
    char *st = rf_feed_call("feed.stats", "{}");
    int64_t entries = extract_i64(st, "entries");
    int64_t max_entries = extract_i64(st, "max_entries");
    int64_t bytes = extract_i64(st, "bytes");
    int64_t max_bytes = extract_i64(st, "max_bytes");
    int64_t evictions = extract_i64(st, "evictions");
    assert(entries <= max_entries);
    assert(bytes <= max_bytes);
    assert(evictions >= 600 - max_entries);
    rf_feed_free(st);
}

/* ---- Test 4: Real SQLite storage integration across commit, prune -> gap, backup/restore -> reset ---- */
static void test_storage_gap_and_restore_reset(void) {
    char db_path[256], bak_path[256];
    uint64_t nonce = uv_hrtime();
    snprintf(db_path, sizeof(db_path), "/tmp/rf_feed_test_%" PRIu64 ".sqlite", nonce);
    snprintf(bak_path, sizeof(bak_path), "/tmp/rf_feed_test_%" PRIu64 ".bak.sqlite", nonce);

    setenv("ROC_WEB_DB", db_path, 1);
    rf_storage_shutdown();
    rf_feed_invalidate();

    char *r = rf_storage("db.migrate",
        "{\"migrations\":[{\"version\":1,\"name\":\"init\",\"checksum\":\"c1\",\"statements\":[\"CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT NOT NULL) STRICT;\"]}]}");
    expect_contains(r, "\"ok\":", "migrate");
    rf_storage_free(r);

    /* Backup at revision 0 (epoch1) */
    char bak_req[384];
    snprintf(bak_req, sizeof(bak_req), "{\"path\":\"%s\",\"verify\":true}", bak_path);
    r = rf_storage("db.backup", bak_req);
    expect_contains(r, "\"verified\":true", "backup");
    char ep1[96];
    extract_str(r, "epoch", ep1, sizeof(ep1));
    rf_storage_free(r);

    /* Commit 5 durable events */
    for (int i = 1; i <= 5; i++) {
        char cmd[512];
        snprintf(cmd, sizeof(cmd),
            "{\"statements\":[{\"sql\":\"INSERT INTO items(val) VALUES(:v)\",\"params\":{\"v\":\"x%d\"}}],"
            "\"events\":[{\"stream\":\"analytics\",\"type\":\"batch\",\"payload\":{\"n\":%d}}]}",
            i, i);
        r = rf_storage("db.command", cmd);
        expect_contains(r, "\"ok\":", "commit event");
        rf_storage_free(r);
        rf_feed_on_commit();
    }

    /* Populate cache for cursor (ep1, 0) -> revisions 1..5 */
    char req[512];
    snprintf(req, sizeof(req),
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"%s\",\"after_revision\":0,\"limit\":64}", ep1);
    r = rf_feed_call("feed.lookup", req);
    int64_t t = extract_i64(r, "ticket");
    int64_t cg = extract_i64(r, "commit_gen");
    int64_t ig = extract_i64(r, "invalidation_gen");
    rf_feed_free(r);

    snprintf(req, sizeof(req),
        "{\"cursor\":{\"epoch\":\"%s\",\"revision\":0},\"stream\":\"analytics\",\"limit\":64}", ep1);
    char *ev = rf_storage("db.events", req);
    expect_contains(ev, "\"status\":\"ok\"", "db.events ok");
    rf_storage_free(ev);

    snprintf(req, sizeof(req),
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"%s\",\"after_revision\":0,\"limit\":64,"
        "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
        "\"status\":\"ok\",\"event\":\"update\",\"next_epoch\":\"%s\",\"next_revision\":5,"
        "\"has_events\":true,\"has_more\":false,\"data\":\"1..5\"}",
        ep1, t, cg, ig, ep1);
    r = rf_feed_call("feed.store", req);
    expect_contains(r, "\"stored\":true", "store 1..5");
    rf_feed_free(r);

    /* Prune revisions before 4 -> must invalidate cache and surface gap for cursor 0! */
    r = rf_storage("db.prune_events", "{\"before_revision\":4}");
    expect_contains(r, "\"ok\":", "prune");
    rf_storage_free(r);
    rf_feed_invalidate();

    snprintf(req, sizeof(req),
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"%s\",\"after_revision\":0,\"limit\":64}", ep1);
    r = rf_feed_call("feed.lookup", req);
    expect_contains(r, "\"hit\":false", "post-prune cursor 0 misses cache");
    int64_t pt = extract_i64(r, "ticket");
    rf_feed_free(r);
    snprintf(req, sizeof(req), "{\"ticket\":%" PRId64 "}", pt);
    rf_feed_free(rf_feed_call("feed.cancel", req));

    snprintf(req, sizeof(req),
        "{\"cursor\":{\"epoch\":\"%s\",\"revision\":0},\"stream\":\"analytics\",\"limit\":64}", ep1);
    ev = rf_storage("db.events", req);
    expect_contains(ev, "\"status\":\"gap\"", "db.events gap after prune");
    rf_storage_free(ev);

    /* Restore backup with rotate_epoch=true -> must invalidate cache and surface reset for ep1! */
    snprintf(bak_req, sizeof(bak_req), "{\"path\":\"%s\",\"verify\":true,\"rotate_epoch\":true}", bak_path);
    r = rf_storage("db.restore", bak_req);
    expect_contains(r, "\"verified\":true", "restore");
    char ep2[96];
    extract_str(r, "epoch", ep2, sizeof(ep2));
    assert(strcmp(ep1, ep2) != 0);
    rf_storage_free(r);
    rf_feed_invalidate();

    snprintf(req, sizeof(req),
        "{\"cursor\":{\"epoch\":\"%s\",\"revision\":5},\"stream\":\"analytics\",\"limit\":64}", ep1);
    ev = rf_storage("db.events", req);
    expect_contains(ev, "\"status\":\"reset\"", "db.events reset after restore");
    rf_storage_free(ev);

    rf_storage_shutdown();
    rf_feed_shutdown();
    remove(db_path);
    remove(bak_path);
    char wal[280], shm[280];
    snprintf(wal, sizeof(wal), "%s-wal", db_path);
    snprintf(shm, sizeof(shm), "%s-shm", db_path);
    remove(wal);
    remove(shm);
}

int main(void) {
    test_basic_and_commit_gen();
    test_singleflight_concurrency();
    test_bounded_eviction();
    test_storage_gap_and_restore_reset();
    printf("PASS: all feed_cache tests passed\n");
    return 0;
}
