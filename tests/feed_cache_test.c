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

typedef struct {
    char status[64];
    char event[64];
    char next_epoch[128];
    char data[512];
    size_t status_len;
    size_t event_len;
    size_t next_epoch_len;
    size_t data_len;
    int64_t next_revision;
    uint8_t has_events;
    uint8_t has_more;
    int fail_copy;
} captured_hit;

static int capture_hit_cb(const rf_feed_hit_view *v, void *ctx) {
    captured_hit *out = (captured_hit *)ctx;
    if (out->fail_copy) return 0;
    assert(v->status_len < sizeof(out->status));
    assert(v->event_len < sizeof(out->event));
    assert(v->next_epoch_len < sizeof(out->next_epoch));
    assert(v->data_len < sizeof(out->data));
    if (v->status_len) memcpy(out->status, v->status, v->status_len);
    out->status[v->status_len] = '\0';
    out->status_len = v->status_len;
    if (v->event_len) memcpy(out->event, v->event, v->event_len);
    out->event[v->event_len] = '\0';
    out->event_len = v->event_len;
    if (v->next_epoch_len) memcpy(out->next_epoch, v->next_epoch, v->next_epoch_len);
    out->next_epoch[v->next_epoch_len] = '\0';
    out->next_epoch_len = v->next_epoch_len;
    if (v->data_len) memcpy(out->data, v->data, v->data_len);
    out->data[v->data_len] = '\0';
    out->data_len = v->data_len;
    out->next_revision = v->next_revision;
    out->has_events = v->has_events;
    out->has_more = v->has_more;
    return 1;
}

static void store_entry_scoped(uint64_t gen, const char *topic, const char *proj,
                               const char *epoch, int64_t rev, int64_t lim,
                               const char *status, const char *event_name,
                               const char *next_epoch, int64_t next_rev,
                               bool has_events, bool has_more, const char *data_json_escaped) {
    char req[2048];
    snprintf(req, sizeof(req),
        "{\"topic\":\"%s\",\"projection\":\"%s\",\"epoch\":\"%s\",\"after_revision\":%" PRId64 ",\"limit\":%" PRId64 "}",
        topic, proj, epoch, rev, lim);
    char *r = rf_feed_call_scoped(gen, "feed.lookup", req);
    expect_contains(r, "\"hit\":false", "store helper cold miss");
    int64_t t = extract_i64(r, "ticket");
    int64_t cg = extract_i64(r, "commit_gen");
    int64_t ig = extract_i64(r, "invalidation_gen");
    rf_feed_free(r);

    snprintf(req, sizeof(req),
        "{\"topic\":\"%s\",\"projection\":\"%s\",\"epoch\":\"%s\",\"after_revision\":%" PRId64 ",\"limit\":%" PRId64 ","
        "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
        "\"status\":\"%s\",\"event\":\"%s\",\"next_epoch\":\"%s\",\"next_revision\":%" PRId64 ","
        "\"has_events\":%s,\"has_more\":%s,\"data\":\"%s\"}",
        topic, proj, epoch, rev, lim, t, cg, ig,
        status, event_name, next_epoch, next_rev,
        has_events ? "true" : "false", has_more ? "true" : "false",
        data_json_escaped);
    r = rf_feed_call_scoped(gen, "feed.store", req);
    expect_contains(r, "\"stored\":true", "store helper stored");
    rf_feed_free(r);
}

/* ---- Test 5: Typed fast hit path, JSON equivalence, has_more/empty/gap/reset semantics ---- */
static void test_typed_fast_hit_and_semantics(void) {
    rf_feed_shutdown();
    rf_feed_invalidate();

    captured_hit cap;
    memset(&cap, 0, sizeof(cap));

    /* Cold miss via rf_feed_hit_scoped must NOT increment misses or hits */
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 10, 64, capture_hit_cb, &cap) == 0);
    char *st = rf_feed_call("feed.stats", "{}");
    assert(extract_i64(st, "hits") == 0);
    assert(extract_i64(st, "fast_hits") == 0);
    assert(extract_i64(st, "misses") == 0);
    rf_feed_free(st);

    /* Store rich payload with quotes, backslashes, control chars, and UTF-8 */
    store_entry_scoped(0, "analytics", "v1", "ep1", 10, 64,
                       "ok", "update", "ep1", 15, true, false,
                       "{\\\"msg\\\":\\\"line1\\nline2\\t\\\\caf\\u00e9\\u0001\\\"}");

    /* Typed fast hit returns exact unescaped canonical payload */
    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 10, 64, capture_hit_cb, &cap) == 1);
    assert(strcmp(cap.status, "ok") == 0);
    assert(strcmp(cap.event, "update") == 0);
    assert(strcmp(cap.next_epoch, "ep1") == 0);
    assert(cap.next_revision == 15);
    assert(cap.has_events == 1);
    assert(cap.has_more == 0);
    const char expected_raw[] = "{\"msg\":\"line1\nline2\t\\caf\xc3\xa9\x01\"}";
    assert(cap.data_len == sizeof(expected_raw) - 1u);
    assert(memcmp(cap.data, expected_raw, cap.data_len) == 0);

    /* Legacy JSON lookup formats the same canonical entry on demand */
    char *legacy = rf_feed_call("feed.lookup",
        "{\"topic\":\"analytics\",\"projection\":\"v1\",\"epoch\":\"ep1\",\"after_revision\":10,\"limit\":64}");
    expect_contains(legacy, "\"hit\":true", "legacy on-demand hit");
    expect_contains(legacy, "\"has_more\":false", "legacy on-demand has_more");
    expect_contains(legacy, "\\u0001", "legacy escapes control char");
    expect_contains(legacy, "\\\"msg\\\":\\\"line1\\nline2\\t\\\\caf\xc3\xa9\\u0001\\\"", "legacy escapes quotes/newlines");
    rf_feed_free(legacy);

    /* Callback returning 0 must NOT increment hits/fast_hits */
    st = rf_feed_call("feed.stats", "{}");
    int64_t hits_before = extract_i64(st, "hits");
    int64_t fast_before = extract_i64(st, "fast_hits");
    rf_feed_free(st);
    assert(fast_before == 1);
    assert(hits_before == 2);

    memset(&cap, 0, sizeof(cap));
    cap.fail_copy = 1;
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 10, 64, capture_hit_cb, &cap) == 0);
    st = rf_feed_call("feed.stats", "{}");
    assert(extract_i64(st, "hits") == hits_before);
    assert(extract_i64(st, "fast_hits") == fast_before);
    rf_feed_free(st);

    /* Store empty wait and gap entries at current commit_gen */
    store_entry_scoped(0, "analytics", "v1", "ep1", 15, 64, "ok", "", "ep1", 15, false, false, "");
    store_entry_scoped(0, "analytics", "v1", "ep1", 0, 64, "gap", "gap", "ep1", 10, true, false, "{\\\"status\\\":\\\"gap\\\"}");
    /* Empty epoch entry */
    store_entry_scoped(0, "analytics", "v1", "", 0, 64, "ok", "update", "ep1", 1, true, false, "empty-epoch");

    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 15, 64, capture_hit_cb, &cap) == 1);
    assert(cap.has_events == 0 && cap.has_more == 0 && cap.event_len == 0 && cap.data_len == 0);

    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 0, 64, capture_hit_cb, &cap) == 1);
    assert(strcmp(cap.status, "gap") == 0 && cap.has_more == 0);

    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, NULL, 0, 0, 64, capture_hit_cb, &cap) == 1);
    assert(strcmp(cap.data, "empty-epoch") == 0);

    /* New commit lands -> empty wait & gap invalidate on fast read; non-empty ok batch flips has_more=1 */
    rf_feed_on_commit();

    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 15, 64, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 0, 64, capture_hit_cb, &cap) == 0);

    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 10, 64, capture_hit_cb, &cap) == 1);
    assert(cap.has_events == 1 && cap.has_more == 1 && cap.next_revision == 15);

    /* Invalidation evicts everything including immutable ok batches */
    rf_feed_invalidate();
    assert(rf_feed_hit_scoped(0, "analytics", 9, "v1", 2, "ep1", 3, 10, 64, capture_hit_cb, &cap) == 0);
    st = rf_feed_call("feed.stats", "{}");
    assert(extract_i64(st, "entries") == 0);
    assert(extract_i64(st, "bytes") == 0);
    rf_feed_free(st);
}

/* ---- Test 6: Validation & length bounds ---- */
static void test_validation_and_bounds(void) {
    rf_feed_invalidate();
    captured_hit cap;
    memset(&cap, 0, sizeof(cap));

    char max_str[RF_FEED_MAX_TOPIC_LEN + 2];
    memset(max_str, 'a', RF_FEED_MAX_TOPIC_LEN + 1);
    max_str[RF_FEED_MAX_TOPIC_LEN + 1] = '\0';

    /* Reject null callback, empty/oversized/null strings, negative rev, out-of-range limit, embedded NUL */
    assert(rf_feed_hit_scoped(0, "t", 1, "p", 1, "e", 1, 0, 1, NULL, &cap) == 0);
    assert(rf_feed_hit_scoped(0, NULL, 1, "p", 1, "e", 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "", 0, "p", 1, "e", 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, max_str, RF_FEED_MAX_TOPIC_LEN + 1, "p", 1, "e", 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, NULL, 1, "e", 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, "", 0, "e", 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, max_str, RF_FEED_MAX_PROJECTION_LEN + 1, "e", 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, "p", 1, NULL, 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, "p", 1, max_str, RF_FEED_MAX_EPOCH_LEN + 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, "p", 1, "e", 1, -1, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, "p", 1, "e", 1, 0, 0, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, "p", 1, "e", 1, 0, RF_FEED_MAX_LIMIT + 1, capture_hit_cb, &cap) == 0);

    const char nul_topic[] = {'a', '\0', 'b'};
    assert(rf_feed_hit_scoped(0, nul_topic, 3, "p", 1, "e", 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, nul_topic, 3, "e", 1, 0, 1, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0, "t", 1, "p", 1, nul_topic, 3, 0, 1, capture_hit_cb, &cap) == 0);

    /* Exact boundary lengths and max limit work cleanly */
    char exact_key[RF_FEED_MAX_TOPIC_LEN + 1];
    memset(exact_key, 'k', RF_FEED_MAX_TOPIC_LEN);
    exact_key[RF_FEED_MAX_TOPIC_LEN] = '\0';
    store_entry_scoped(7, exact_key, exact_key, exact_key, 0, RF_FEED_MAX_LIMIT,
                       "ok", "update", "ep_max", 1, true, false, "boundary-ok");
    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(7, exact_key, RF_FEED_MAX_TOPIC_LEN,
                              exact_key, RF_FEED_MAX_PROJECTION_LEN,
                              exact_key, RF_FEED_MAX_EPOCH_LEN,
                              0, RF_FEED_MAX_LIMIT, capture_hit_cb, &cap) == 1);
    assert(strcmp(cap.data, "boundary-ok") == 0);

    /* Legacy lookup rejects oversized topic and limit */
    char *err = rf_feed_call("feed.lookup",
        "{\"topic\":\"t\",\"projection\":\"p\",\"epoch\":\"e\",\"after_revision\":0,\"limit\":999999}");
    expect_contains(err, "\"error\":\"invalid_argument:", "legacy rejects over-limit");
    rf_feed_free(err);
}

/* ---- Test 7: Scope isolation across generations ---- */
static void test_generation_scope_isolation(void) {
    rf_feed_invalidate();
    captured_hit cap;

    store_entry_scoped(0x1001ULL, "analytics", "v1", "ep1", 5, 64,
                       "ok", "update", "ep1", 6, true, false, "gen-1001");
    store_entry_scoped(0x2002ULL, "analytics", "v1", "ep1", 5, 64,
                       "ok", "update", "ep1", 7, true, false, "gen-2002");

    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0x1001ULL, "analytics", 9, "v1", 2, "ep1", 3, 5, 64, capture_hit_cb, &cap) == 1);
    assert(strcmp(cap.data, "gen-1001") == 0 && cap.next_revision == 6);

    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0x2002ULL, "analytics", 9, "v1", 2, "ep1", 3, 5, 64, capture_hit_cb, &cap) == 1);
    assert(strcmp(cap.data, "gen-2002") == 0 && cap.next_revision == 7);

    assert(rf_feed_hit_scoped(0ULL, "analytics", 9, "v1", 2, "ep1", 3, 5, 64, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0x3003ULL, "analytics", 9, "v1", 2, "ep1", 3, 5, 64, capture_hit_cb, &cap) == 0);

    rf_feed_invalidate();
    assert(rf_feed_hit_scoped(0x1001ULL, "analytics", 9, "v1", 2, "ep1", 3, 5, 64, capture_hit_cb, &cap) == 0);
    assert(rf_feed_hit_scoped(0x2002ULL, "analytics", 9, "v1", 2, "ep1", 3, 5, 64, capture_hit_cb, &cap) == 0);
}

/* ---- Test 8: Fast hit LRU promotion & oversized entry bypass ---- */
static void test_fast_hit_lru_and_oversized_bypass(void) {
    rf_feed_invalidate();
    captured_hit cap;

    char *st = rf_feed_call("feed.stats", "{}");
    int64_t max_entries = extract_i64(st, "max_entries");
    int64_t bypasses_before = extract_i64(st, "bypasses");
    rf_feed_free(st);

    /* Fill cache to exact capacity: keys 0 .. max_entries-1 */
    for (int64_t i = 0; i < max_entries; i++) {
        char payload[64];
        snprintf(payload, sizeof(payload), "item-%" PRId64, i);
        store_entry_scoped(0, "lru", "v1", "ep", i, 64,
                           "ok", "update", "ep", i + 1, true, false, payload);
    }

    /* Promote key 0 (currently oldest / LRU tail) using the typed fast hit path! */
    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0, "lru", 3, "v1", 2, "ep", 2, 0, 64, capture_hit_cb, &cap) == 1);
    assert(strcmp(cap.data, "item-0") == 0);

    /* Insert one more key -> key 1 (now LRU tail) must be evicted, key 0 must survive! */
    store_entry_scoped(0, "lru", "v1", "ep", max_entries, 64,
                       "ok", "update", "ep", max_entries + 1, true, false, "item-new");

    memset(&cap, 0, sizeof(cap));
    assert(rf_feed_hit_scoped(0, "lru", 3, "v1", 2, "ep", 2, 0, 64, capture_hit_cb, &cap) == 1);
    assert(strcmp(cap.data, "item-0") == 0);
    assert(rf_feed_hit_scoped(0, "lru", 3, "v1", 2, "ep", 2, 1, 64, capture_hit_cb, &cap) == 0);

    /* Oversized entry (>256 KiB default max_entry_bytes) must bypass cleanly */
    size_t big_len = 270000u;
    char *big_req = (char *)malloc(big_len + 512u);
    assert(big_req != NULL);
    char *r = rf_feed_call("feed.lookup",
        "{\"topic\":\"big\",\"projection\":\"v1\",\"epoch\":\"ep\",\"after_revision\":0,\"limit\":64}");
    int64_t t = extract_i64(r, "ticket");
    int64_t cg = extract_i64(r, "commit_gen");
    int64_t ig = extract_i64(r, "invalidation_gen");
    rf_feed_free(r);

    int off = snprintf(big_req, big_len + 512u,
        "{\"topic\":\"big\",\"projection\":\"v1\",\"epoch\":\"ep\",\"after_revision\":0,\"limit\":64,"
        "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
        "\"status\":\"ok\",\"event\":\"update\",\"next_epoch\":\"ep\",\"next_revision\":1,"
        "\"has_events\":true,\"has_more\":false,\"data\":\"",
        t, cg, ig);
    memset(big_req + off, 'x', big_len);
    memcpy(big_req + off + big_len, "\"}", 3u);
    r = rf_feed_call("feed.store", big_req);
    expect_contains(r, "\"stored\":false", "oversized entry bypassed");
    rf_feed_free(r);
    free(big_req);

    assert(rf_feed_hit_scoped(0, "big", 3, "v1", 2, "ep", 2, 0, 64, capture_hit_cb, &cap) == 0);
    st = rf_feed_call("feed.stats", "{}");
    assert(extract_i64(st, "bypasses") > bypasses_before);
    assert(extract_i64(st, "entries") <= max_entries);
    rf_feed_free(st);
}

/* ---- Test 9: Concurrent fast hits + stores + commits + invalidations ---- */
typedef struct {
    int id;
    uv_barrier_t *barrier;
    int fast_hits;
} stress_ctx;

static void stress_worker(void *arg) {
    stress_ctx *ctx = (stress_ctx *)arg;
    uv_barrier_wait(ctx->barrier);
    uint64_t gen = (uint64_t)(100 + (ctx->id % 2));
    for (int iter = 0; iter < 400; iter++) {
        int64_t rev = iter % 8;
        captured_hit cap;
        memset(&cap, 0, sizeof(cap));
        if (rf_feed_hit_scoped(gen, "stress", 6, "v1", 2, "ep", 2, rev, 64, capture_hit_cb, &cap) == 1) {
            assert(strcmp(cap.status, "ok") == 0);
            assert(cap.next_revision == rev + 1);
            char expect_prefix[32];
            snprintf(expect_prefix, sizeof(expect_prefix), "g%" PRIu64 "-r%" PRId64, gen, rev);
            assert(strcmp(cap.data, expect_prefix) == 0);
            ctx->fast_hits++;
        } else {
            char req[512];
            snprintf(req, sizeof(req),
                "{\"topic\":\"stress\",\"projection\":\"v1\",\"epoch\":\"ep\",\"after_revision\":%" PRId64 ",\"limit\":64}",
                rev);
            char *r = rf_feed_call_scoped(gen, "feed.lookup", req);
            if (strstr(r, "\"hit\":false")) {
                int64_t t = extract_i64(r, "ticket");
                int64_t cg = extract_i64(r, "commit_gen");
                int64_t ig = extract_i64(r, "invalidation_gen");
                rf_feed_free(r);
                snprintf(req, sizeof(req),
                    "{\"topic\":\"stress\",\"projection\":\"v1\",\"epoch\":\"ep\",\"after_revision\":%" PRId64 ",\"limit\":64,"
                    "\"ticket\":%" PRId64 ",\"commit_gen\":%" PRId64 ",\"invalidation_gen\":%" PRId64 ","
                    "\"status\":\"ok\",\"event\":\"update\",\"next_epoch\":\"ep\",\"next_revision\":%" PRId64 ","
                    "\"has_events\":true,\"has_more\":false,\"data\":\"g%" PRIu64 "-r%" PRId64 "\"}",
                    rev, t, cg, ig, rev + 1, gen, rev);
                char *sr = rf_feed_call_scoped(gen, "feed.store", req);
                rf_feed_free(sr);
            } else {
                rf_feed_free(r);
            }
        }
        if (ctx->id == 0 && (iter % 25) == 0) {
            rf_feed_on_commit();
        }
        if (ctx->id == 1 && (iter % 100) == 50) {
            rf_feed_invalidate();
        }
    }
}

static void test_concurrent_fast_hit_stress(void) {
    rf_feed_invalidate();
    enum { N = 16 };
    uv_barrier_t barrier;
    assert(uv_barrier_init(&barrier, N) == 0);
    uv_thread_t threads[N];
    stress_ctx ctxs[N];
    memset(ctxs, 0, sizeof(ctxs));
    for (int i = 0; i < N; i++) {
        ctxs[i].id = i;
        ctxs[i].barrier = &barrier;
        assert(uv_thread_create(&threads[i], stress_worker, &ctxs[i]) == 0);
    }
    int total_fast = 0;
    for (int i = 0; i < N; i++) {
        uv_thread_join(&threads[i]);
        total_fast += ctxs[i].fast_hits;
    }
    uv_barrier_destroy(&barrier);
    assert(total_fast > 1000);
    rf_feed_shutdown();
}

int main(void) {
    test_basic_and_commit_gen();
    test_singleflight_concurrency();
    test_bounded_eviction();
    test_storage_gap_and_restore_reset();
    test_typed_fast_hit_and_semantics();
    test_validation_and_bounds();
    test_generation_scope_isolation();
    test_fast_hit_lru_and_oversized_bypass();
    test_concurrent_fast_hit_stress();
    printf("PASS: all feed_cache tests passed\n");
    return 0;
}
